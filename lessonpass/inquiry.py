"""身份查证工单：把争议绑定到曾验证过的席位与认证动作。

工单只面向教学点复核员。证据在受理时按当时的审计与席位历史冻结，后续凭据轮换、
终端更换或名册调整都不会改变已冻结的内容；跨教学点的事件仅保留原因类别与时间范围。
"""

from __future__ import annotations

import hashlib
import json
from sqlite3 import Row

from . import audit, crypto
from . import protocol as p
from .protocol import conflict, expired, forbidden, invalid, missing
from .sessions import StaffActor
from .storage import Transaction

INQUIRY_AGE = 7 * 24 * 3600
WINDOW = 2 * 3600
MATERIAL_LIMIT = 4_000

# 复核员在工单中可解释的退席原因，以及它们与系统席位结束原因的对应关系。
CATEGORIES = {
    "signed_out": ("signed_out",),
    "timeout": ("idle_timeout", "expired"),
    "staff_handoff": ("staff_handoff",),
    "remote_credential": ("credential_changed", "credential_held"),
    "other": (
        "identity_changed", "site_disabled", "terminal_retired",
        "terminal_key_changed", "registration_disabled",
    ),
}
REMOTE_REASONS = ("credential_changed", "credential_held")
MATERIAL_VIEW = ("material_id", "kind", "digest", "created_by", "created_at")


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False).encode("utf-8")


def digest_of(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def reviewer(tx: Transaction, actor: StaffActor, site: str) -> str:
    if actor.owner:
        return "reviewer"
    return actor.role(tx, site, "reviewer")


def require_site(tx: Transaction, site: str) -> None:
    row = tx.one("SELECT enabled FROM site WHERE code=?", (site,))
    if row is None:
        raise missing("教学点")
    if not row["enabled"]:
        raise forbidden()


def get_inquiry(tx: Transaction, inquiry_id: str) -> Row:
    row = tx.one("SELECT * FROM inquiry WHERE inquiry_id=?", (inquiry_id,))
    if row is None:
        raise missing("查证工单")
    return row


def require_handler(tx: Transaction, actor: StaffActor, inquiry: Row) -> None:
    """承办资格按当前授权实时判断，改岗后立即失去访问权。"""
    if actor.owner:
        return
    if inquiry["handler"] != actor.username:
        raise forbidden()
    grant = tx.one(
        "SELECT 1 FROM staff_assignment JOIN staff ON staff.username=staff_assignment.username "
        "JOIN site ON site.code=staff_assignment.site "
        "WHERE staff_assignment.username=? AND staff_assignment.site=? "
        "AND staff_assignment.role='reviewer' AND staff.enabled=1 AND site.enabled=1",
        (actor.username, inquiry["site"]),
    )
    if grant is None:
        raise forbidden()


def require_open(tx: Transaction, inquiry: Row) -> None:
    if inquiry["state"] != "open":
        raise conflict("inquiry_delivered", "工单已经交付，不能再变更承办材料")
    if inquiry["deadline"] <= tx.now:
        raise expired("inquiry_expired", "查证工单已超过办理期限")


def seat_events(tx: Transaction, site: str, receipt: str) -> list[Row]:
    seat = tx.one(
        "SELECT * FROM member_session WHERE site=? AND receipt=?",
        (site, receipt),
    )
    if seat is None:
        raise missing("席位记录")
    return [
        tx.one(
            "SELECT sequence FROM audit WHERE site=? AND action='member_session_started' "
            "AND subject=? AND occurred_at=? ORDER BY sequence LIMIT 1",
            (site, seat["member_id"], seat["started_at"]),
        ),
        tx.one(
            "SELECT sequence FROM audit WHERE site=? AND action='member_session_ended' "
            "AND json_extract(detail, '$.terminal_id')=? AND occurred_at=? "
            "ORDER BY sequence LIMIT 1",
            (site, seat["terminal_id"], seat["ended_at"]),
        ) if seat["ended_at"] is not None else None,
    ]


def redact_remote(event: Row) -> dict:
    """异地事件只保留原因类别与时间范围，不含另一点人员资料或完整身份。"""
    detail = json.loads(event["detail"])
    reason = detail.get("reason", "unknown")
    return {
        "sequence": event["sequence"],
        "occurred_at": event["occurred_at"],
        "site": event["site"],
        "scope": "remote",
        "action": event["action"],
        "category": "remote_credential" if reason in REMOTE_REASONS else "other",
        "reason": reason,
        "withheld": ["display_name", "badge", "member_identity", "current_credential_state", "roster_data"],
    }


def local_event(event: Row, seat: Row | None = None) -> dict:
    item = {
        "sequence": event["sequence"],
        "occurred_at": event["occurred_at"],
        "site": event["site"],
        "scope": "local",
        "action": event["action"],
        "actor": event["actor"],
        "subject": event["subject"],
        "outcome": event["outcome"],
        "detail": json.loads(event["detail"]),
    }
    # 本站席位因异地凭据动作而结束：原因可核验，但不携带另一点的资料。
    if (
        seat is not None and event["action"] == "member_session_ended"
        and item["detail"].get("reason") in REMOTE_REASONS
    ):
        item["scope"] = "remote_trigger"
        item["category"] = "remote_credential"
        item["withheld"] = [
            "remote_site_roster", "display_name", "badge", "member_identity",
            "current_credential_state",
        ]
    return item


def build_evidence(tx: Transaction, seat: Row) -> dict:
    """冻结受理时可查的资料：同终端相邻席位、认证动作与同点审计。"""
    bound = {
        "receipt": seat["receipt"],
        "site": seat["site"],
        "terminal_id": seat["terminal_id"],
        "terminal_revision_at_login": seat["terminal_revision"],
        "member_id": seat["member_id"],
        "credential_epoch_at_login": seat["epoch"],
        "registration_revision_at_login": seat["registration_revision"],
        "started_at": seat["started_at"],
        "last_seen": seat["last_seen"],
        "expires_at": seat["expires_at"],
        "ended_at": seat["ended_at"],
        "end_reason": seat["end_reason"],
    }
    neighbors = tx.rows(
        "SELECT receipt, member_id, epoch, terminal_revision, started_at, ended_at, end_reason "
        "FROM member_session WHERE terminal_id=? AND site=? "
        "AND started_at BETWEEN ? AND ? ORDER BY started_at, receipt",
        (seat["terminal_id"], seat["site"], seat["started_at"] - WINDOW, seat["started_at"] + WINDOW),
    )
    adjacent = [dict(row) for row in neighbors]
    sequences = seat_events(tx, seat["site"], seat["receipt"])
    anchors = [row["sequence"] for row in sequences if row is not None]
    low = min(anchors) if anchors else 0
    high = max(anchors) if anchors else low
    events = []
    # 异地凭据停用可能发生在席位结束之后，按受理时间窗口取审计事件，
    # 但不查询另一点的名册或人员资料。
    for event in tx.rows(
        "SELECT sequence, occurred_at, site, action, actor, subject, outcome, detail FROM audit "
        "WHERE occurred_at BETWEEN ? AND ? AND sequence >= ? ORDER BY sequence",
        (seat["started_at"] - WINDOW, tx.now, low),
    ):
        if event["site"] == seat["site"] and event["sequence"] <= high:
            events.append(local_event(event, seat))
        elif event["site"] != seat["site"] and event["subject"] == seat["member_id"] and event["action"] in {
            "member_session_ended", "credential_hold_received",
        }:
            events.append(redact_remote(event))
    identity = tx.one(
        "SELECT m.member_id, m.display_name, m.badge, r.enabled AS registered, r.revision "
        "FROM member AS m JOIN registration AS r ON r.member_id=m.member_id "
        "WHERE m.member_id=? AND r.site=?",
        (seat["member_id"], seat["site"]),
    )
    return {
        "schema": "lessonpass-inquiry-evidence/v1",
        "captured_at": tx.now,
        "bound_seat": bound,
        "same_terminal_seats": adjacent,
        "identity_at_site": dict(identity) if identity is not None else None,
        "events": events,
        "remote_access": {
            "allowed": False,
            "note": "异地教学点资料不在本工单承办范围，仅核验原因类别与时间范围",
        },
    }


def open_inquiry(
    tx: Transaction,
    actor: StaffActor,
    *,
    site: str,
    terminal_id: str,
    receipt: str,
    summary: str,
) -> dict:
    reviewer(tx, actor, site)
    require_site(tx, site)
    seat = tx.one(
        "SELECT * FROM member_session WHERE site=? AND terminal_id=? AND receipt=?",
        (site, terminal_id, receipt),
    )
    if seat is None:
        raise missing("席位记录")
    existing = tx.one(
        "SELECT inquiry_id FROM inquiry WHERE site=? AND terminal_id=? AND receipt=?",
        (site, terminal_id, receipt),
    )
    if existing is not None:
        # 重复开立不泄露新内容：仅当前承办范围内的复核员可取回原工单。
        raise conflict("inquiry_exists", "该席位已存在查证工单，请在工单列表中检索")
    inquiry_id = crypto.random_id()
    deadline = tx.now + INQUIRY_AGE
    tx.execute(
        "INSERT INTO inquiry(inquiry_id, site, terminal_id, receipt, member_id, summary, "
        "opened_by, handler, opened_at, deadline) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (inquiry_id, site, terminal_id, receipt, seat["member_id"], summary,
         actor.username, actor.username, tx.now, deadline),
    )
    evidence = build_evidence(tx, seat)
    material_id = add_material(
        tx, inquiry_id, kind="evidence", content=evidence,
        created_by=actor.username,
    )
    audit.record(
        tx, "inquiry_opened", actor=actor.username, subject=inquiry_id, site=site,
        detail={
            "receipt": receipt, "terminal_id": terminal_id, "member_id": seat["member_id"],
            "evidence": material_id, "deadline": deadline,
        },
    )
    return view(tx, get_inquiry(tx, inquiry_id), actor)


def add_material(
    tx: Transaction,
    inquiry_id: str,
    *,
    kind: str,
    content: object,
    created_by: str,
) -> str:
    material_id = crypto.random_id()
    encoded = canonical(content)
    if len(encoded) > MATERIAL_LIMIT:
        raise invalid("材料内容过长")
    tx.execute(
        "INSERT INTO inquiry_material(material_id, inquiry_id, kind, content, digest, created_by, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (material_id, inquiry_id, kind, encoded.decode("utf-8"),
         hashlib.sha256(encoded).hexdigest(), created_by, tx.now),
    )
    return material_id


def record_finding(
    tx: Transaction,
    actor: StaffActor,
    *,
    inquiry_id: str,
    category: str,
    explanation: str,
) -> dict:
    inquiry = get_inquiry(tx, inquiry_id)
    require_handler(tx, actor, inquiry)
    require_open(tx, inquiry)
    seat = tx.one(
        "SELECT end_reason FROM member_session WHERE site=? AND receipt=?",
        (inquiry["site"], inquiry["receipt"]),
    )
    accepted = CATEGORIES.get(category)
    if accepted is None:
        raise invalid("退席原因类别无效")
    if seat["end_reason"] not in accepted:
        raise conflict(
            "finding_reason_mismatch",
            f"该席位系统记录的退席原因为 {seat['end_reason']}，与所选类别不符",
        )
    tx.execute("DELETE FROM inquiry_finding WHERE inquiry_id=?", (inquiry_id,))
    tx.execute(
        "INSERT INTO inquiry_finding(inquiry_id, category, seat_reason, explanation, recorded_by, recorded_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (inquiry_id, category, seat["end_reason"], explanation, actor.username, tx.now),
    )
    add_material(
        tx, inquiry_id, kind="finding",
        content={
            "category": category, "seat_reason": seat["end_reason"], "explanation": explanation,
        },
        created_by=actor.username,
    )
    audit.record(
        tx, "inquiry_finding_recorded", actor=actor.username, subject=inquiry_id,
        site=inquiry["site"], detail={"category": category, "seat_reason": seat["end_reason"]},
    )
    return view(tx, inquiry, actor)


def append_note(
    tx: Transaction,
    actor: StaffActor,
    *,
    inquiry_id: str,
    text: str,
    stage: str,
) -> dict:
    inquiry = get_inquiry(tx, inquiry_id)
    require_handler(tx, actor, inquiry)
    kind = "supplemental" if stage == "later" or inquiry["state"] == "delivered" else "note"
    material_id = add_material(
        tx, inquiry_id, kind=kind,
        content={"text": text, "stage": stage, "inquiry_state": inquiry["state"]},
        created_by=actor.username,
    )
    audit.record(
        tx, "inquiry_note_added", actor=actor.username, subject=inquiry_id,
        site=inquiry["site"], detail={"material": material_id, "kind": kind, "stage": stage},
    )
    return view(tx, inquiry, actor)


def handover(
    tx: Transaction,
    actor: StaffActor,
    *,
    inquiry_id: str,
    to_username: str,
    note: str,
) -> dict:
    inquiry = get_inquiry(tx, inquiry_id)
    require_handler(tx, actor, inquiry)
    if to_username == inquiry["handler"]:
        raise conflict("handler_unchanged", "工单已在该承办人名下")
    target = tx.one(
        "SELECT staff.enabled FROM staff "
        "JOIN staff_assignment ON staff_assignment.username=staff.username "
        "JOIN site ON site.code=staff_assignment.site "
        "WHERE staff.username=? AND staff_assignment.site=? AND staff_assignment.role='reviewer' "
        "AND staff.enabled=1 AND site.enabled=1",
        (to_username, inquiry["site"]),
    )
    if target is None:
        raise conflict("successor_ineligible", "接班人须为本站启用中的复核员")
    if inquiry["state"] == "open" and inquiry["deadline"] <= tx.now:
        raise expired("inquiry_expired", "查证工单已超过办理期限，不能再移交")
    previous = inquiry["handler"]
    tx.execute(
        "UPDATE inquiry SET handler=? WHERE inquiry_id=?",
        (to_username, inquiry_id),
    )
    add_material(
        tx, inquiry_id, kind="note",
        content={"type": "handover", "from": previous, "to": to_username, "note": note},
        created_by=actor.username,
    )
    audit.record(
        tx, "inquiry_handed_over", actor=actor.username, subject=inquiry_id,
        site=inquiry["site"], detail={"from": previous, "to": to_username},
    )
    refreshed = get_inquiry(tx, inquiry_id)
    result = view(tx, refreshed, actor)
    if not actor.owner:
        # 移交已提交；原承办人此刻起不在承办范围内，立即拒绝其继续访问。
        raise p.CommittedDenial(403, "outside_scope", "工单已移交，原承办人不再具有访问权", result)
    return result


def materials(tx: Transaction, inquiry_id: str) -> list[Row]:
    return tx.rows(
        "SELECT * FROM inquiry_material WHERE inquiry_id=? ORDER BY created_at, material_id",
        (inquiry_id,),
    )


def deliver(tx: Transaction, actor: StaffActor, *, inquiry_id: str, summary: str) -> dict:
    inquiry = get_inquiry(tx, inquiry_id)
    require_handler(tx, actor, inquiry)
    require_open(tx, inquiry)
    items = materials(tx, inquiry_id)
    manifest = {
        "schema": "lessonpass-inquiry-manifest/v1",
        "inquiry_id": inquiry_id,
        "site": inquiry["site"],
        "receipt": inquiry["receipt"],
        "terminal_id": inquiry["terminal_id"],
        "delivered_by": actor.username,
        "delivered_at": tx.now,
        "summary": summary,
        "materials": [
            {"material_id": row["material_id"], "kind": row["kind"], "digest": row["digest"],
             "created_at": row["created_at"], "created_by": row["created_by"]}
            for row in items
        ],
    }
    encoded = canonical(manifest)
    manifest_digest = hashlib.sha256(encoded).hexdigest()
    tx.execute(
        "INSERT INTO inquiry_delivery(inquiry_id, delivered_by, manifest, manifest_digest, delivered_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (inquiry_id, actor.username, encoded.decode("utf-8"), manifest_digest, tx.now),
    )
    tx.execute(
        "UPDATE inquiry SET state='delivered', delivered_at=?, manifest_digest=? WHERE inquiry_id=?",
        (tx.now, manifest_digest, inquiry_id),
    )
    audit.record(
        tx, "inquiry_delivered", actor=actor.username, subject=inquiry_id,
        site=inquiry["site"],
        detail={"materials": len(items), "manifest_digest": manifest_digest},
    )
    return view(tx, get_inquiry(tx, inquiry_id), actor)


def download(tx: Transaction, actor: StaffActor, *, inquiry_id: str, material_id: str) -> dict:
    inquiry = get_inquiry(tx, inquiry_id)
    require_handler(tx, actor, inquiry)
    row = tx.one(
        "SELECT * FROM inquiry_material WHERE inquiry_id=? AND material_id=?",
        (inquiry_id, material_id),
    )
    if row is None:
        raise missing("工单材料")
    content = json.loads(row["content"])
    check = digest_of(content)
    if check != row["digest"]:
        raise RuntimeError("工单材料摘要校验失败")
    audit.record(
        tx, "inquiry_material_downloaded", actor=actor.username, subject=inquiry_id,
        site=inquiry["site"], detail={"material": material_id, "kind": row["kind"]},
    )
    return {
        "material_id": material_id,
        "inquiry_id": inquiry_id,
        "kind": row["kind"],
        "content": content,
        "digest": row["digest"],
        "digest_matches": True,
        "downloaded_at": tx.now,
        "delivery": {
            "state": inquiry["state"],
            "delivered_at": inquiry["delivered_at"],
            "manifest_digest": inquiry["manifest_digest"],
        },
    }


def view(tx: Transaction, inquiry: Row, actor: StaffActor) -> dict:
    finding = tx.one("SELECT * FROM inquiry_finding WHERE inquiry_id=?", (inquiry["inquiry_id"],))
    items = [
        {key: row[key] for key in MATERIAL_VIEW}
        for row in materials(tx, inquiry["inquiry_id"])
    ]
    delivery = tx.one(
        "SELECT delivered_by, delivered_at, manifest_digest FROM inquiry_delivery WHERE inquiry_id=?",
        (inquiry["inquiry_id"],),
    )
    return {
        "inquiry_id": inquiry["inquiry_id"],
        "site": inquiry["site"],
        "terminal_id": inquiry["terminal_id"],
        "receipt": inquiry["receipt"],
        "member_id": inquiry["member_id"],
        "summary": inquiry["summary"],
        "state": inquiry["state"],
        "opened_by": inquiry["opened_by"],
        "handler": inquiry["handler"],
        "opened_at": inquiry["opened_at"],
        "deadline": inquiry["deadline"],
        "delivered_at": inquiry["delivered_at"],
        "manifest_digest": inquiry["manifest_digest"],
        "finding": dict(finding) if finding is not None else None,
        "materials": items,
        "delivery": dict(delivery) if delivery is not None else None,
        "can_edit": inquiry["state"] == "open" and inquiry["deadline"] > tx.now
        and (actor.owner or inquiry["handler"] == actor.username),
    }


def detail(tx: Transaction, actor: StaffActor, *, inquiry_id: str) -> dict:
    inquiry = get_inquiry(tx, inquiry_id)
    require_handler(tx, actor, inquiry)
    return view(tx, inquiry, actor)


def list_inquiries(
    tx: Transaction,
    actor: StaffActor,
    *,
    site: str,
    after: str,
    limit: int,
    state: str | None,
) -> dict:
    reviewer(tx, actor, site)
    query = "SELECT * FROM inquiry WHERE site=? AND inquiry_id>?"
    params: list = [site, after]
    if state is not None:
        query += " AND state=?"
        params.append(state)
    params.append(limit + 1)
    rows = tx.rows(query + " ORDER BY inquiry_id LIMIT ?", tuple(params))
    items = [view(tx, row, actor) for row in rows[:limit]]
    return {"inquiries": items, "next_after": items[-1]["inquiry_id"] if len(rows) > limit else None}
