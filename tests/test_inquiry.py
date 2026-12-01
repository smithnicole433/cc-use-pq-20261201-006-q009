from lessonpass import inquiry, sessions
from lessonpass.protocol import Problem

from support import PASSWORDS, DeskCase, NEXT_PIN, OTHER, SITE


class InquiryDesk(DeskCase):
    def second_reviewer(self, site=SITE):
        username = "review02"
        password = "sample reviewer phrase 4"
        self.owner.call(
            "staff/create", username=username, name="复核员丁", password=password,
        )
        self.owner.call("staff/assign", username=username, site=site, role="reviewer")
        return self.api.as_staff(
            self.api.call("staff/login", username=username, password=password)["staff_session"]
        )

    def receipt_of(self, spec, member):
        with self.lab.store.transaction() as tx:
            row = tx.one(
                "SELECT receipt FROM member_session WHERE terminal_id=? AND member_id=? "
                "ORDER BY started_at DESC LIMIT 1",
                (spec["terminal_id"], member["member_id"]),
            )
        return row["receipt"]

    def fresh(self, username="review01"):
        if username == "review02":
            password = "sample reviewer phrase 4"
        else:
            password = PASSWORDS[username]
        return self.api.as_staff(
            self.api.call("staff/login", username=username, password=password)["staff_session"]
        )

    def activate_with(self, spec, device, clerk, review, pin=None):
        from support import PIN
        pin = pin or PIN
        member = review.call("roster/create", site=spec["site"], name="小禾")
        request = clerk.call(
            "permits/create", site=spec["site"], terminal_id=spec["terminal_id"],
            member_id=member["member_id"], kind="initial", reason="学员本人到场",
        )
        voucher = review.call("permits/approve", site=spec["site"], permit_id=request["permit_id"])
        device.call(
            "member/collect", code=voucher["pickup_code"], badge=member["badge"], next_pin=pin,
        )
        return member

    def two_namesakes_on_one_terminal(self):
        """同一终端前后两位同名学员，各占一个席位。"""
        spec, device = self.terminal()
        first = self.activate(spec, device)
        second = self.activate(spec, device)
        self.assertEqual(first["display_name"], second["display_name"])
        self.assertNotEqual(first["member_id"], second["member_id"])
        seat_a, _ = self.login(device, first)
        self.assertTrue(seat_a.call("member/logout")["signed_out"])
        seat_b, _ = self.login(device, second)
        return spec, first, second, seat_b, self.receipt_of(spec, first), self.receipt_of(spec, second)

    def open_for(self, client, spec, receipt):
        return client.call(
            "inquiries/open", site=spec["site"], terminal_id=spec["terminal_id"],
            receipt=receipt, summary="学员对退席归属提出异议",
        )

    def evidence_of(self, ticket, client=None):
        client = client or self.review
        detail = client.call("inquiries/detail", inquiry_id=ticket["inquiry_id"])
        [meta] = [item for item in detail["materials"] if item["kind"] == "evidence"]
        material = client.call(
            "inquiries/material", inquiry_id=ticket["inquiry_id"], material_id=meta["material_id"],
        )
        return detail, material

    def assert_vacant(self, spec):
        status = self.review.call("terminals/status", site=SITE, terminal_id=spec["terminal_id"])
        self.assertFalse(status["occupied"])


class SameTerminalAttribution(InquiryDesk):
    def test_two_learners_on_same_terminal_get_stable_attribution(self):
        spec, first, second, seat_b, receipt_a, receipt_b = self.two_namesakes_on_one_terminal()
        ticket = self.open_for(self.review, spec, receipt_a)
        self.assertEqual("open", ticket["state"])
        self.assertEqual(first["member_id"], ticket["member_id"])
        _, evidence = self.evidence_of(ticket)
        bound = evidence["content"]["bound_seat"]
        self.assertEqual(receipt_a, bound["receipt"])
        self.assertEqual(first["member_id"], bound["member_id"])
        self.assertEqual("signed_out", bound["end_reason"])
        # 同一终端前后两位学员都在冻结的相邻席位里，但各自身份不串。
        seats = evidence["content"]["same_terminal_seats"]
        owners = {item["receipt"]: item["member_id"] for item in seats}
        self.assertIn(receipt_a, owners)
        self.assertIn(receipt_b, owners)
        self.assertEqual(first["member_id"], owners[receipt_a])
        self.assertEqual(second["member_id"], owners[receipt_b])
        # 同点身份资料仅包含本站学员，且不含口令等现行凭据。
        identity = evidence["content"]["identity_at_site"]
        self.assertEqual(first["member_id"], identity["member_id"])
        self.assertNotIn("pin", identity)
        self.assertNotIn("held", identity)
        # 认证动作（登录与退席审计序号）被固定下来。
        actions = [event["action"] for event in evidence["content"]["events"]]
        self.assertIn("member_session_started", actions)
        self.assertIn("member_session_ended", actions)
        # 后一个席位仍在使用，工单证据不得影响继任学员。
        self.assertEqual(second["member_id"], seat_b.call("member/profile")["member_id"])

    def test_credential_change_and_terminal_swap_keep_original_attribution(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        seat.call("member/logout")
        receipt = self.receipt_of(spec, member)
        ticket = self.open_for(self.review, spec, receipt)
        _, before = self.evidence_of(ticket)
        # 学员后来改了凭据，终端也轮换了设备。
        other, other_device = self.terminal(OTHER)
        self.owner.call("roster/link", site=OTHER, member_id=member["member_id"])
        voucher = self.approve(self.submit(member, other, "recovery"))
        self.collect(other_device, member, voucher, NEXT_PIN)
        self.owner.call("terminals/rotate", terminal_id=spec["terminal_id"])
        _, after = self.evidence_of(ticket)
        # 受理时冻结的身份判断保持不变，且摘要可重现。
        self.assertEqual(before["content"], after["content"])
        self.assertEqual(before["digest"], after["digest"])
        self.assertTrue(after["digest_matches"])
        bound = after["content"]["bound_seat"]
        self.assertEqual(1, bound["credential_epoch_at_login"])
        self.assertEqual(1, bound["terminal_revision_at_login"])

    def test_late_dispute_after_seat_closed_is_still_acceptable(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        self.lab.clock.advance(sessions.IDLE_AGE)
        self.error("identity_unavailable", seat, "member/profile")
        self.assert_vacant(spec)
        receipt = self.receipt_of(spec, member)
        self.lab.clock.advance(3 * 24 * 3600)
        review = self.fresh()
        ticket = self.open_for(review, spec, receipt)
        _, evidence = self.evidence_of(ticket, review)
        self.assertEqual("idle_timeout", evidence["content"]["bound_seat"]["end_reason"])
        recorded = review.call(
            "inquiries/finding", inquiry_id=ticket["inquiry_id"], category="timeout",
            explanation="连续空闲四分钟，系统自动结束",
        )
        self.assertEqual("timeout", recorded["finding"]["category"])

    def test_finding_category_must_match_recorded_seat_reason(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        seat.call("member/logout")
        receipt = self.receipt_of(spec, member)
        ticket = self.open_for(self.review, spec, receipt)
        self.error(
            "finding_reason_mismatch", self.review, "inquiries/finding",
            inquiry_id=ticket["inquiry_id"], category="timeout", explanation="误填为超时",
        )
        ok = self.review.call(
            "inquiries/finding", inquiry_id=ticket["inquiry_id"], category="signed_out",
            explanation="学员本人在终端现场签退",
        )
        self.assertEqual("signed_out", ok["finding"]["category"])
        self.assertEqual("signed_out", ok["finding"]["seat_reason"])


class RemoteReasonRedaction(InquiryDesk):
    def test_remote_credential_stop_exposes_only_reason_and_window(self):
        spec, device = self.terminal()
        other, other_device = self.terminal(OTHER)
        member = self.activate(spec, device)
        self.owner.call("roster/link", site=OTHER, member_id=member["member_id"])
        seat, _ = self.login(device, member)
        voucher = self.approve(self.submit(member, other, "recovery"))
        self.collect(other_device, member, voucher, NEXT_PIN)
        # 旧席位因异地凭据更换而结束。
        self.error("identity_unavailable", seat, "member/profile")
        receipt = self.receipt_of(spec, member)
        ticket = self.open_for(self.review, spec, receipt)
        _, evidence = self.evidence_of(ticket)
        triggered = [
            event for event in evidence["content"]["events"]
            if event["scope"] == "remote_trigger"
        ]
        self.assertTrue(triggered)
        for event in triggered:
            self.assertEqual(SITE, event["site"])
            self.assertIn(event["detail"]["reason"], inquiry.REMOTE_REASONS)
            self.assertEqual("remote_credential", event["category"])
            # 只可核验原因与时间范围，现行凭据状态与另一点资料均被扣留。
            self.assertIn("occurred_at", event)
            self.assertIn("current_credential_state", event["withheld"])
            self.assertIn("remote_site_roster", event["withheld"])
        # 本站不能借工单读另一点的终端、人员资料或另一位学员身份。
        self.assertNotIn(other["terminal_id"], str(evidence))
        # 工单不包含口令密文或 held 等现行凭据状态。
        self.assertNotIn('"pin"', str(evidence))

    def test_cross_site_hold_event_is_redacted_to_reason_and_time(self):
        spec, device = self.terminal()
        _, other_device = self.terminal(OTHER)
        member = self.activate(spec, device)
        self.owner.call("roster/link", site=OTHER, member_id=member["member_id"])
        seat, _ = self.login(device, member)
        self.review.call("roster/hold", site=SITE, member_id=member["member_id"], reason="异地报失")
        self.error("identity_unavailable", seat, "member/profile")
        receipt = self.receipt_of(spec, member)
        ticket = self.open_for(self.review, spec, receipt)
        _, evidence = self.evidence_of(ticket)
        remote = [event for event in evidence["content"]["events"] if event["scope"] == "remote"]
        self.assertTrue(remote)
        for event in remote:
            self.assertEqual(OTHER, event["site"])
            self.assertNotIn("subject", event)
            self.assertNotIn("actor", event)
            self.assertNotIn("detail", event)
            self.assertIn("occurred_at", event)
            self.assertIn("badge", event["withheld"])

    def test_remote_site_reviewer_cannot_open_local_inquiry(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        seat.call("member/logout")
        receipt = self.receipt_of(spec, member)
        self.owner.call("staff/unassign", username="review01", site=SITE)
        self.error(
            "outside_scope", self.review, "inquiries/open",
            site=SITE, terminal_id=spec["terminal_id"], receipt=receipt, summary="越站尝试",
        )
        self.error("outside_scope", self.review, "inquiries/list", site=SITE)


class HandoverAndDelivery(InquiryDesk):
    def test_handover_moves_scope_and_undelivered_material_follows_duty(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        seat.call("member/logout")
        receipt = self.receipt_of(spec, member)
        ticket = self.open_for(self.review, spec, receipt)
        self.second_reviewer()
        # 接班人必须是本站启用中的复核员。
        self.error(
            "successor_ineligible", self.review, "inquiries/handover",
            inquiry_id=ticket["inquiry_id"], to_username="clerk01", note="不能交给经办员",
        )
        # 移交成功并返回新工单视图，原承办人随即失去访问权。
        moved_now = self.review.call(
            "inquiries/handover",
            inquiry_id=ticket["inquiry_id"], to_username="review02", note="交班给下一值班组",
        )
        self.assertEqual("review02", moved_now["handler"])
        self.error("outside_scope", self.review, "inquiries/detail", inquiry_id=ticket["inquiry_id"])
        successor = self.fresh("review02")
        moved = successor.call("inquiries/detail", inquiry_id=ticket["inquiry_id"])
        self.assertEqual("review02", moved["handler"])
        # 接班人按职责取证：可以查看并下载尚未交付的材料。
        evidence_meta = [m for m in moved["materials"] if m["kind"] == "evidence"][0]
        evidence = successor.call(
            "inquiries/material", inquiry_id=ticket["inquiry_id"], material_id=evidence_meta["material_id"],
        )
        self.assertEqual(member["member_id"], evidence["content"]["bound_seat"]["member_id"])

    def test_role_change_blocks_download_but_delivered_history_stays_verifiable(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        seat.call("member/logout")
        receipt = self.receipt_of(spec, member)
        ticket = self.open_for(self.review, spec, receipt)
        detail = self.review.call("inquiries/detail", inquiry_id=ticket["inquiry_id"])
        evidence_meta = [m for m in detail["materials"] if m["kind"] == "evidence"][0]
        delivered = self.review.call(
            "inquiries/deliver", inquiry_id=ticket["inquiry_id"], summary="查证结论随材料交付",
        )
        self.assertEqual("delivered", delivered["state"])
        self.assertIsNotNone(delivered["manifest_digest"])
        # 交付后重复交付被拒绝。
        self.error(
            "inquiry_delivered", self.review, "inquiries/deliver",
            inquiry_id=ticket["inquiry_id"], summary="重复交付",
        )
        # 先准备接班人，再让原承办人改岗。
        self.second_reviewer()
        self.owner.call("staff/unassign", username="review01", site=SITE)
        # 原承办人改岗后不能再下载。
        self.error(
            "outside_scope", self.review, "inquiries/material",
            inquiry_id=ticket["inquiry_id"], material_id=evidence_meta["material_id"],
        )
        # 管理员把已交付工单的承办关系转给接班人，历史凭证仍可核对。
        owner_view = self.owner.call(
            "inquiries/handover", inquiry_id=ticket["inquiry_id"],
            to_username="review02", note="原承办人改岗，历史核对转交",
        )
        self.assertEqual("review02", owner_view["handler"])
        successor = self.fresh("review02")
        replay = successor.call(
            "inquiries/material", inquiry_id=ticket["inquiry_id"],
            material_id=evidence_meta["material_id"],
        )
        self.assertTrue(replay["digest_matches"])
        self.assertEqual(evidence_meta["digest"], replay["digest"])
        self.assertEqual("delivered", replay["delivery"]["state"])

    def test_later_supplemental_facts_are_distinguished_from_original_evidence(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        seat.call("member/logout")
        receipt = self.receipt_of(spec, member)
        ticket = self.open_for(self.review, spec, receipt)
        self.review.call(
            "inquiries/note", inquiry_id=ticket["inquiry_id"],
            text="受理时现场登记的说明", stage="at_time",
        )
        delivered = self.review.call(
            "inquiries/deliver", inquiry_id=ticket["inquiry_id"], summary="首次交付",
        )
        self.review.call(
            "inquiries/note", inquiry_id=ticket["inquiry_id"],
            text="请求人之后补交的新事实", stage="later",
        )
        detail = self.review.call("inquiries/detail", inquiry_id=ticket["inquiry_id"])
        kinds = [m["kind"] for m in detail["materials"]]
        self.assertIn("evidence", kinds)
        self.assertIn("note", kinds)
        self.assertIn("supplemental", kinds)
        # 原始证据的摘要不随后续说明改变。
        evidence_meta = [m for m in detail["materials"] if m["kind"] == "evidence"][0]
        again = self.review.call(
            "inquiries/material", inquiry_id=ticket["inquiry_id"],
            material_id=evidence_meta["material_id"],
        )
        self.assertEqual(evidence_meta["digest"], again["digest"])
        self.assertEqual(delivered["manifest_digest"], detail["manifest_digest"])

    def test_handover_after_deadline_is_refused_but_history_remains_readable(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        seat.call("member/logout")
        receipt = self.receipt_of(spec, member)
        ticket = self.open_for(self.review, spec, receipt)
        self.second_reviewer()
        self.lab.clock.advance(inquiry.INQUIRY_AGE + 1)
        review = self.fresh()
        # 未交付工单到期后不能再移交或补录。
        self.error(
            "inquiry_expired", review, "inquiries/handover",
            inquiry_id=ticket["inquiry_id"], to_username="review02", note="超期交班",
        )
        detail = review.call("inquiries/detail", inquiry_id=ticket["inquiry_id"])
        self.assertFalse(detail["can_edit"])
        self.error(
            "inquiry_expired", review, "inquiries/finding",
            inquiry_id=ticket["inquiry_id"], category="signed_out", explanation="超期补录",
        )
        # 已交付工单到期后仍可移交给接班人核对历史。
        owner = self.fresh("owner")
        clerk = self.fresh("clerk01")
        another_spec = owner.call(
            "terminals/provision", site=SITE,
            label=self.lab.fixture["terminal_label"],
        )
        another_device = self.api.at_terminal(another_spec["terminal_secret"])
        another = self.activate_with(another_spec, another_device, clerk, review)
        another_seat, _ = self.login(another_device, another)
        another_seat.call("member/logout")
        another_receipt = self.receipt_of(another_spec, another)
        delivered_ticket = self.open_for(review, another_spec, another_receipt)
        review.call(
            "inquiries/deliver", inquiry_id=delivered_ticket["inquiry_id"], summary="限期内交付",
        )
        self.lab.clock.advance(inquiry.INQUIRY_AGE + 1)
        owner = self.fresh("owner")
        owner_view = owner.call(
            "inquiries/handover", inquiry_id=delivered_ticket["inquiry_id"],
            to_username="review02", note="到期后历史核对交接",
        )
        self.assertEqual("review02", owner_view["handler"])


class InquiryGuards(InquiryDesk):
    def test_duplicate_open_and_unknown_records_do_not_leak(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        seat.call("member/logout")
        receipt = self.receipt_of(spec, member)
        ticket = self.open_for(self.review, spec, receipt)
        problem = self.error(
            "inquiry_exists", self.review, "inquiries/open",
            site=SITE, terminal_id=spec["terminal_id"], receipt=receipt, summary="重复开立",
        )
        self.assertNotIn(ticket["inquiry_id"], problem.message)
        self.error(
            "not_found", self.review, "inquiries/open",
            site=SITE, terminal_id=spec["terminal_id"], receipt="0" * 32, summary="猜席位",
        )
        self.error("not_found", self.review, "inquiries/detail", inquiry_id="0" * 32)

    def test_clerk_and_terminal_credentials_are_rejected(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        seat.call("member/logout")
        receipt = self.receipt_of(spec, member)
        self.error(
            "outside_scope", self.clerk, "inquiries/open",
            site=SITE, terminal_id=spec["terminal_id"], receipt=receipt, summary="经办员无权受理",
        )
        # 设备凭据与操作要求的工作人员凭据不符，按统一身份失败处理。
        self.error("identity_unavailable", device, "inquiries/list", site=SITE)
        # 无凭据同样拒绝，且不返回任何工单内容。
        self.error("identity_unavailable", self.api, "inquiries/list", site=SITE)

    def test_staff_handoff_reason_maps_to_handoff_category(self):
        spec, device = self.terminal()
        first = self.activate(spec, device)
        second = self.activate(spec, device)
        seat_a, _ = self.login(device, first)
        receipt_a = self.receipt_of(spec, first)
        self.review.call(
            "terminals/release", site=SITE, terminal_id=spec["terminal_id"],
            receipt=receipt_a, reason="管理员确认上位学员离场",
        )
        self.error("identity_unavailable", seat_a, "member/profile")
        self.login(device, second)
        ticket = self.open_for(self.review, spec, receipt_a)
        recorded = self.review.call(
            "inquiries/finding", inquiry_id=ticket["inquiry_id"], category="staff_handoff",
            explanation="教室交接时复核员结束席位",
        )
        self.assertEqual("staff_handoff", recorded["finding"]["category"])
        self.assertEqual("staff_handoff", recorded["finding"]["seat_reason"])

    def test_owner_can_run_full_inquiry_and_list_filters_state(self):
        spec, device = self.terminal()
        member = self.activate(spec, device)
        seat, _ = self.login(device, member)
        seat.call("member/logout")
        receipt = self.receipt_of(spec, member)
        # 管理员可跨职责开立并查看本站工单。
        ticket = self.owner.call(
            "inquiries/open", site=SITE, terminal_id=spec["terminal_id"],
            receipt=receipt, summary="管理员直接受理",
        )
        self.assertEqual("owner", ticket["handler"])
        self.second_reviewer()
        # 管理员移交正常返回（不触发对原承办人的拒绝）。
        moved = self.owner.call(
            "inquiries/handover", inquiry_id=ticket["inquiry_id"],
            to_username="review02", note="管理员分派",
        )
        self.assertEqual("review02", moved["handler"])
        # 状态过滤只返回对应工单。
        open_list = self.owner.call("inquiries/list", site=SITE, state="open")
        self.assertTrue(all(item["state"] == "open" for item in open_list["inquiries"]))
        delivered_list = self.owner.call("inquiries/list", site=SITE, state="delivered")
        self.assertEqual([], delivered_list["inquiries"])
        successor = self.fresh("review02")
        successor.call(
            "inquiries/deliver", inquiry_id=ticket["inquiry_id"], summary="交付",
        )
        delivered_list = self.owner.call("inquiries/list", site=SITE, state="delivered")
        self.assertEqual(ticket["inquiry_id"], delivered_list["inquiries"][0]["inquiry_id"])
