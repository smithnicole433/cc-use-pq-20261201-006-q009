from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import audit, desk, directory, inquiry, intake, interventions, protocol as p, sessions, signin, throttle
from .storage import Store, Transaction

AUTH_STAFF = "staff"
AUTH_TERMINAL = "terminal"
AUTH_SEAT = "seat"
NO_AUTH = "public"


@dataclass(frozen=True)
class Credentials:
    staff: str | None = None
    terminal: str | None = None
    member: str | None = None

    def check(self, scheme: str) -> None:
        fields = {
            AUTH_STAFF: (True, False, False),
            AUTH_TERMINAL: (False, True, False),
            AUTH_SEAT: (False, True, True),
            NO_AUTH: (False, False, False),
        }[scheme]
        values = (self.staff, self.terminal, self.member)
        if any(required and value is None for required, value in zip(fields, values)):
            raise p.unauthenticated()
        if any(not required and value is not None for required, value in zip(fields, values)):
            raise p.invalid("请求包含与操作不符的凭据")


@dataclass(frozen=True)
class Operation:
    auth: str
    handler: Callable[..., dict]
    schema: dict
    status: int = 200


PAGE_SIZE = p.OptionalField(p.number(1, 100), 30)
AFTER_ID = p.OptionalField(p.ID, "")
AFTER_SITE = p.OptionalField(p.SITE, "")
SEQUENCE = p.number(0, 2 ** 63 - 1)
PERMIT_STATE = p.option("submitted", "approved", "collected", "cancelled", "expired")
INQUIRY_STATE = p.option("open", "delivered")
NOTE_STAGE = p.option("at_time", "later")
FINDING_CATEGORY = p.option("signed_out", "timeout", "staff_handoff", "remote_credential", "other")


def register_staff(
    tx: Transaction, actor: sessions.StaffActor, *, username: str, name: str, password: str,
) -> dict:
    actor.require_owner()
    return directory.add_staff(tx, actor.username, username, name, password)


def remove_assignment(tx: Transaction, actor: sessions.StaffActor, *, username: str, site: str) -> dict:
    return directory.assign(tx, actor, username=username, site=site, role=None)


def audit_page(
    tx: Transaction,
    actor: sessions.StaffActor,
    *,
    site: str | None,
    subject: str | None,
    after: int,
    through: int | None,
    limit: int,
) -> dict:
    if not actor.owner:
        if site is None:
            raise p.forbidden()
        actor.role(tx, site, "reviewer")
    if through is not None and through < after:
        raise p.invalid("结束序号不能小于起始序号")
    return audit.page(tx, site=site, subject=subject, after=after, through=through, limit=limit)


def who_am_i(tx: Transaction, actor: sessions.StaffActor) -> dict:
    staff = directory.staff_view(directory.get_staff(tx, actor.username))
    staff["session_type"] = "staff"
    return staff


def sweep(tx: Transaction, actor: sessions.StaffActor, *, batch: int) -> dict:
    actor.require_owner()
    ended = sessions.sweep(tx, batch=batch)
    ended["permits"] = desk.expire_pending(tx, batch=batch)
    ended["throttle_buckets"] = throttle.prune(tx, batch=batch)
    return ended


OPERATIONS = {
    "staff/login": Operation(NO_AUTH, signin.staff_login, {
        "username": p.USERNAME,
        "password": p.password,
    }),
    "staff/logout": Operation(AUTH_STAFF, signin.staff_logout, {}),
    "staff/profile": Operation(AUTH_STAFF, who_am_i, {}),
    "staff/create": Operation(AUTH_STAFF, register_staff, {
        "username": p.USERNAME,
        "name": p.NAME,
        "password": p.password,
    }, 201),
    "staff/password": Operation(AUTH_STAFF, directory.change_password, {
        "username": p.USERNAME,
        "password": p.password,
    }),
    "staff/availability": Operation(AUTH_STAFF, directory.set_staff_enabled, {
        "username": p.USERNAME,
        "enabled": p.truth,
    }),
    "staff/assign": Operation(AUTH_STAFF, directory.assign, {
        "username": p.USERNAME,
        "site": p.SITE,
        "role": p.ROLE,
    }),
    "staff/unassign": Operation(AUTH_STAFF, remove_assignment, {
        "username": p.USERNAME,
        "site": p.SITE,
    }),
    "sites/create": Operation(AUTH_STAFF, directory.add_site, {
        "site": p.SITE,
        "name": p.NAME,
    }, 201),
    "sites/availability": Operation(AUTH_STAFF, directory.set_site_enabled, {
        "site": p.SITE,
        "enabled": p.truth,
    }),
    "sites/list": Operation(AUTH_STAFF, directory.list_sites, {
        "after": AFTER_SITE,
        "limit": PAGE_SIZE,
    }),
    "roster/create": Operation(AUTH_STAFF, directory.create_member, {
        "site": p.SITE,
        "name": p.NAME,
    }, 201),
    "intake/import": Operation(AUTH_STAFF, intake.add_intake, {
        "site": p.SITE,
        "entries": intake.applications,
    }),
    "intake/find": Operation(AUTH_STAFF, intake.find, {
        "site": p.SITE,
        "reference": intake.REFERENCE,
    }),
    "roster/link": Operation(AUTH_STAFF, directory.link_registration, {
        "site": p.SITE,
        "member_id": p.ID,
    }, 201),
    "roster/availability": Operation(AUTH_STAFF, directory.set_registration, {
        "site": p.SITE,
        "member_id": p.ID,
        "enabled": p.truth,
    }),
    "roster/list": Operation(AUTH_STAFF, directory.roster, {
        "site": p.SITE,
        "after": AFTER_ID,
        "limit": PAGE_SIZE,
        "badge": p.OptionalField(p.BADGE, None),
    }),
    "terminals/provision": Operation(AUTH_STAFF, directory.provision_terminal, {
        "site": p.SITE,
        "label": p.NAME,
    }, 201),
    "terminals/retire": Operation(AUTH_STAFF, directory.retire_terminal, {
        "terminal_id": p.ID,
    }),
    "terminals/rotate": Operation(AUTH_STAFF, directory.rotate_terminal, {
        "terminal_id": p.ID,
    }),
    "terminals/list": Operation(AUTH_STAFF, directory.list_terminals, {
        "site": p.SITE,
        "after": AFTER_ID,
        "limit": PAGE_SIZE,
    }),
    "permits/create": Operation(AUTH_STAFF, desk.create, {
        "site": p.SITE,
        "member_id": p.ID,
        "terminal_id": p.ID,
        "kind": p.PERMIT_KIND,
        "reason": p.REASON,
    }, 201),
    "permits/approve": Operation(AUTH_STAFF, desk.approve, {
        "site": p.SITE,
        "permit_id": p.ID,
    }),
    "permits/cancel": Operation(AUTH_STAFF, desk.cancel, {
        "site": p.SITE,
        "permit_id": p.ID,
    }),
    "permits/list": Operation(AUTH_STAFF, desk.queue, {
        "site": p.SITE,
        "after": AFTER_ID,
        "limit": PAGE_SIZE,
        "state": p.OptionalField(PERMIT_STATE, None),
    }),
    "roster/hold": Operation(AUTH_STAFF, interventions.hold, {
        "site": p.SITE,
        "member_id": p.ID,
        "reason": p.REASON,
    }),
    "terminals/status": Operation(AUTH_STAFF, interventions.terminal_status, {
        "site": p.SITE,
        "terminal_id": p.ID,
    }),
    "terminals/release": Operation(AUTH_STAFF, interventions.release_terminal, {
        "site": p.SITE,
        "terminal_id": p.ID,
        "receipt": p.ID,
        "reason": p.REASON,
    }),
    "sites/workload": Operation(AUTH_STAFF, interventions.workload, {
        "site": p.SITE,
    }),
    "member/collect": Operation(AUTH_TERMINAL, desk.collect, {
        "code": p.PICKUP,
        "badge": p.BADGE,
        "next_pin": p.new_pin,
    }),
    "member/begin": Operation(AUTH_TERMINAL, signin.begin, {}),
    "member/login": Operation(AUTH_TERMINAL, signin.member_login, {
        "challenge": p.BEARER,
        "badge": p.BADGE,
        "pin": p.pin,
    }),
    "member/profile": Operation(AUTH_SEAT, sessions.member_profile, {}),
    "member/logout": Operation(AUTH_SEAT, sessions.leave, {}),
    "audit/list": Operation(AUTH_STAFF, audit_page, {
        "site": p.OptionalField(p.SITE, None),
        "subject": p.OptionalField(p.text(100), None),
        "after": p.OptionalField(SEQUENCE, 0),
        "through": p.OptionalField(SEQUENCE, None),
        "limit": PAGE_SIZE,
    }),
    "maintenance/sweep": Operation(AUTH_STAFF, sweep, {
        "batch": p.OptionalField(p.number(1, 500), 100),
    }),
    "inquiries/open": Operation(AUTH_STAFF, inquiry.open_inquiry, {
        "site": p.SITE,
        "terminal_id": p.ID,
        "receipt": p.ID,
        "summary": p.REASON,
    }, 201),
    "inquiries/list": Operation(AUTH_STAFF, inquiry.list_inquiries, {
        "site": p.SITE,
        "after": AFTER_ID,
        "limit": PAGE_SIZE,
        "state": p.OptionalField(INQUIRY_STATE, None),
    }),
    "inquiries/detail": Operation(AUTH_STAFF, inquiry.detail, {
        "inquiry_id": p.ID,
    }),
    "inquiries/finding": Operation(AUTH_STAFF, inquiry.record_finding, {
        "inquiry_id": p.ID,
        "category": FINDING_CATEGORY,
        "explanation": p.REASON,
    }),
    "inquiries/note": Operation(AUTH_STAFF, inquiry.append_note, {
        "inquiry_id": p.ID,
        "text": p.REASON,
        "stage": NOTE_STAGE,
    }),
    "inquiries/handover": Operation(AUTH_STAFF, inquiry.handover, {
        "inquiry_id": p.ID,
        "to_username": p.USERNAME,
        "note": p.REASON,
    }),
    "inquiries/deliver": Operation(AUTH_STAFF, inquiry.deliver, {
        "inquiry_id": p.ID,
        "summary": p.REASON,
    }),
    "inquiries/material": Operation(AUTH_STAFF, inquiry.download, {
        "inquiry_id": p.ID,
        "material_id": p.ID,
    }),
}


class Service:
    def __init__(self, store: Store):
        self.store = store

    def handle(self, action: str, body: object, credentials: Credentials) -> tuple[int, dict]:
        operation = OPERATIONS.get(action)
        if operation is None:
            raise p.missing("操作")
        credentials.check(operation.auth)
        payload = p.fields(body, operation.schema)
        with self.store.transaction() as tx:
            if operation.auth == NO_AUTH:
                return operation.status, operation.handler(tx, **payload)
            if operation.auth == AUTH_STAFF:
                actor = sessions.staff_actor(tx, credentials.staff)
                try:
                    return operation.status, operation.handler(tx, actor, **payload)
                except p.CommittedDenial as done:
                    # 业务改动已随事务提交，仅当前身份失去继续访问权。
                    return operation.status, done.result
            terminal = sessions.terminal_actor(tx, credentials.terminal)
            if operation.auth == AUTH_SEAT:
                return operation.status, operation.handler(tx, terminal, credentials.member, **payload)
            return operation.status, operation.handler(tx, terminal, **payload)
