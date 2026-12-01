from __future__ import annotations

import json
import selectors
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from lessonpass.client import Client
from lessonpass.protocol import Problem

from support import FIXTURE, NEXT_PIN, OTHER, PASSWORDS, PIN, SITE, Lab


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def denied(client: Client, action: str, **payload) -> None:
    try:
        client.call(action, **payload)
    except Problem as error:
        if error.code == "identity_unavailable":
            return
        raise
    raise RuntimeError("退席或更新凭据后旧身份仍有效")


def sign_in(device: Client, member: dict, pin: str) -> Client:
    token = device.call("member/begin")["challenge"]
    login = device.call("member/login", badge=member["badge"], pin=pin, challenge=token)
    return device.at_terminal(device.credentials.terminal, login["member_session"])


def prepare(api: Client, fixture: dict) -> tuple:
    owner = api.as_staff(Lab.login(api, "owner"))
    for site in fixture["sites"]:
        owner.call("sites/create", **site)
    for worker in fixture["staff"]:
        username = worker["username"]
        owner.call("staff/create", username=username, name=worker["name"], password=PASSWORDS[username])
        for site in (SITE, OTHER):
            owner.call("staff/assign", site=site, username=username, role=worker["role"])
    clerk = api.as_staff(Lab.login(api, "clerk01"))
    reviewer = api.as_staff(Lab.login(api, "review01"))
    return owner, clerk, reviewer


def grant(clerk: Client, reviewer: Client, member: dict, terminal: dict, kind: str) -> dict:
    request = clerk.call(
        "permits/create", site=terminal["site"], member_id=member["member_id"],
        terminal_id=terminal["terminal_id"], kind=kind, reason="接待读书学员",
    )
    return reviewer.call("permits/approve", site=terminal["site"], permit_id=request["permit_id"])


def exercise(api: Client, fixture: dict) -> dict:
    owner, clerk, reviewer = prepare(api, fixture)
    source = owner.call("terminals/provision", site=SITE, label=fixture["terminal_label"])
    target = owner.call("terminals/provision", site=OTHER, label="桥边备用终端")
    first = api.at_terminal(source["terminal_secret"])
    second = api.at_terminal(target["terminal_secret"])
    enrollment = reviewer.call("intake/import", site=SITE, entries=fixture["learners"])
    member, other = [item["member"] for item in enrollment["entries"]]
    check(member["badge"] != other["badge"], "同名学员共用卡号")
    owner.call("roster/link", site=OTHER, member_id=member["member_id"])
    issued = grant(clerk, reviewer, member, source, "initial")
    first.call("member/collect", code=issued["pickup_code"], badge=member["badge"], next_pin=PIN)
    old_seat = sign_in(first, member, PIN)
    check(old_seat.call("member/profile")["site"] == SITE, "当前席位归属错误")
    recovery = grant(clerk, reviewer, member, target, "recovery")
    check(old_seat.call("member/profile")["member_id"] == member["member_id"], "复核过早结束旧席位")
    second.call("member/collect", code=recovery["pickup_code"], badge=member["badge"], next_pin=NEXT_PIN)
    denied(old_seat, "member/profile")
    denied(second, "member/collect", code=recovery["pickup_code"], badge=member["badge"], next_pin=NEXT_PIN)
    new_seat = sign_in(second, member, NEXT_PIN)
    check(new_seat.call("member/profile")["site"] == OTHER, "补发后在目标站无法核验")
    new_seat.call("member/logout")
    denied(new_seat, "member/profile")
    events = reviewer.call("audit/list", subject=member["member_id"], site=SITE)["events"]
    check(events[-1]["detail"].get("reason") == "credential_changed", "源教学点无补发退出记录")
    inquiry_result = inquiry_flow(api, fixture, source, member, other)
    return {
        "same_name_badges_distinct": True,
        "prior_seat_ended_after_pickup": True,
        "pickup_code_replay_denied": True,
        "new_site_login_and_logout": True,
        "source_audit_events": [event["action"] for event in events],
        **inquiry_result,
    }


def inquiry_flow(api: Client, fixture: dict, source: dict, member: dict, other: dict) -> dict:
    """端到端核验：开立、接办、交付身份查证工单。

    receipt 在席位占用期间即可由复核员通过 terminals/status 取得，
    这是现场受理争议的现实入口；退席后该 receipt 仍可绑定工单。
    """
    owner = api.as_staff(Lab.login(api, "owner"))
    reviewer = api.as_staff(Lab.login(api, "review01"))
    clerk = api.as_staff(Lab.login(api, "clerk01"))
    device = api.at_terminal(source["terminal_secret"])
    seat = sign_in(device, member, NEXT_PIN)
    occupied = reviewer.call(
        "terminals/status", site=SITE, terminal_id=source["terminal_id"],
    )
    check(occupied["occupied"], "占用状态应可见")
    receipt = occupied["seat"]["receipt"]
    seat.call("member/logout")
    # 经办员无权受理查证。
    try:
        clerk.call("inquiries/list", site=SITE)
    except Problem as error:
        check(error.code == "outside_scope", "经办员可越权访问查证工单")
    else:
        raise RuntimeError("经办员越权访问查证工单")
    # 猜测 receipt 只能得到 not_found，不泄露任何记录。
    try:
        reviewer.call(
            "inquiries/open", site=SITE, terminal_id=source["terminal_id"],
            receipt="0" * 32, summary="探测不存在的席位",
        )
    except Problem as error:
        check(error.code == "not_found", "工单未校验席位归属")
    else:
        raise RuntimeError("工单可绑定不存在的席位")
    ticket = reviewer.call(
        "inquiries/open", site=SITE, terminal_id=source["terminal_id"],
        receipt=receipt, summary="学员对退席归属提出异议",
    )
    check(ticket["state"] == "open", "新工单应为办理中")
    # 重复开立被拒绝且不回传工单编号。
    try:
        reviewer.call(
            "inquiries/open", site=SITE, terminal_id=source["terminal_id"],
            receipt=receipt, summary="重复开立",
        )
    except Problem as error:
        check(error.code == "inquiry_exists", "重复开立未被拦截")
        check(ticket["inquiry_id"] not in error.message, "重复开立泄露工单编号")
    else:
        raise RuntimeError("同一席位可重复开工单")
    detail = reviewer.call("inquiries/detail", inquiry_id=ticket["inquiry_id"])
    evidence_meta = [m for m in detail["materials"] if m["kind"] == "evidence"][0]
    evidence = reviewer.call(
        "inquiries/material", inquiry_id=ticket["inquiry_id"],
        material_id=evidence_meta["material_id"],
    )
    check(evidence["digest_matches"], "受理证据摘要无法重现")
    check(
        evidence["content"]["bound_seat"]["member_id"] == member["member_id"],
        "工单席位归属错误",
    )
    reviewer.call(
        "inquiries/finding", inquiry_id=ticket["inquiry_id"], category="signed_out",
        explanation="学员本人在终端现场签退",
    )
    # 接班人接办。
    owner.call("staff/create", username="review02", name="复核员丁", password="sample reviewer phrase 4")
    owner.call("staff/assign", username="review02", site=SITE, role="reviewer")
    handed = reviewer.call(
        "inquiries/handover", inquiry_id=ticket["inquiry_id"],
        to_username="review02", note="交班给下一值班组",
    )
    check(handed["handler"] == "review02", "移交后承办人未更新")
    try:
        reviewer.call("inquiries/detail", inquiry_id=ticket["inquiry_id"])
    except Problem as error:
        check(error.code == "outside_scope", "原承办人移交后仍可访问")
    else:
        raise RuntimeError("原承办人移交后仍可访问工单")
    successor = api.as_staff(api.call(
        "staff/login", username="review02", password="sample reviewer phrase 4",
    )["staff_session"])
    delivered = successor.call(
        "inquiries/deliver", inquiry_id=ticket["inquiry_id"], summary="查证结论交付",
    )
    check(delivered["state"] == "delivered", "工单未进入交付状态")
    replay = successor.call(
        "inquiries/material", inquiry_id=ticket["inquiry_id"],
        material_id=evidence_meta["material_id"],
    )
    check(replay["digest"] == evidence_meta["digest"], "交付后历史凭证摘要变化")
    return {
        "inquiry_opened_and_bound": True,
        "evidence_reproducible": True,
        "handover_revokes_previous_handler": True,
        "delivered_history_verifiable": True,
    }


def main() -> None:
    fixtures = json.loads(FIXTURE.read_text(encoding="utf-8"))
    with TemporaryDirectory() as directory:
        root = Path(directory)
        base = [sys.executable, "-B", "-m", "lessonpass", "--db", str(root / "lesson.sqlite"),
                "--key", str(root / "service.pepper")]
        subprocess.run(
            [*base, "init", "--owner", "owner", "--name", "值班运维", "--password-stdin"],
            input=PASSWORDS["owner"] + "\n", text=True, check=True, capture_output=True, timeout=10,
        )
        worker = subprocess.Popen([*base, "serve", "--port", "0"], stdout=subprocess.PIPE, text=True)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(worker.stdout, selectors.EVENT_READ)
                if not selector.select(8):
                    raise TimeoutError("服务未能及时启动")
                binding = worker.stdout.readline().strip()
            host, _, port = binding.partition(":")
            check(host == "127.0.0.1" and port.isdecimal(), "服务未在回环地址启动")
            print(json.dumps(exercise(Client(int(port)), fixtures), ensure_ascii=False))
        finally:
            worker.terminate()
            try:
                worker.wait(6)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()
            worker.stdout.close()


if __name__ == "__main__":
    main()
