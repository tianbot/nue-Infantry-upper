#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_rmver.py -- 只读版本查询客户端的离线验证（TASK-UP-20261211-001）。

覆盖六例八份输入，外加任务卡第 35 行要求的两个附加场景：
  A. 软件重连后补入旧回应，验证旧回应无法触发成功
  B. 一次只允许一个待决查询

运行：
    python -m pytest tests/test_rmver.py -v
或
    python tests/test_rmver.py            （无 pytest 时按 unittest 跑）

输入目录默认取环境变量 RMVER_FIXTURES；
未设置时用下方 DEFAULT_FIXTURES 的相对路径。
"""

import hashlib
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SCRIPT = os.path.join(REPO, "scripts", "rmver.py")

sys.path.insert(0, os.path.join(REPO, "scripts"))

import rmver  # noqa: E402

DEFAULT_FIXTURES = os.path.join(
    os.path.dirname(os.path.dirname(REPO)),
    "camera_evidence_20261210", "round4_fixtures")

FIXTURES = os.environ.get("RMVER_FIXTURES", DEFAULT_FIXTURES)


def fixture(*parts):
    return os.path.join(FIXTURES, *parts)


def load(path):
    with open(path, "rb") as f:
        return f.read()


class Base(unittest.TestCase):
    def setUp(self):
        if not os.path.isdir(FIXTURES):
            self.skipTest("输入目录不存在: %s" % FIXTURES)


# ---------------------------------------------------------------- 六例
class TestSixCases(Base):
    """六例八份输入：判定、退出码、命中位置。"""

    def test_case1_normal_reply(self):
        r = rmver.run_case(fixture("case1_normal_reply", "input.bin"),
                           seq=1, case_id="case1")
        self.assertEqual(r["verdict"], rmver.PASS)
        self.assertEqual(r["exit_status"], 0)
        self.assertTrue(r["reply"]["found"])
        self.assertEqual(r["reply"]["seq"], 1)
        self.assertEqual(r["reply"]["sender"], 0x01)
        self.assertEqual(r["reply"]["payload_u32"], rmver.FIRMWARE_VERSION_SOURCE)
        # 命中最后一条 ACK，而不是周期帧
        self.assertEqual(r["reply"]["offset_in_capture"], 335)
        self.assertEqual(r["rejected_summary"].get(rmver.R_PERIODIC_CHASSIS), 5)
        self.assertEqual(r["rejected_summary"].get(rmver.R_PERIODIC_GIMBAL), 5)

    def test_case2_periodic_only(self):
        r = rmver.run_case(fixture("case2_periodic_only", "input.bin"),
                           seq=2, case_id="case2", timeout_ms=120.0)
        self.assertEqual(r["verdict"], rmver.FAIL_NO_REPLY)
        self.assertEqual(r["exit_status"], 2)
        self.assertFalse(r["reply"]["found"])
        self.assertEqual(r["link_status"], "alive")
        self.assertEqual(r["rejected_summary"].get(rmver.R_PERIODIC_CHASSIS), 5)
        self.assertEqual(r["rejected_summary"].get(rmver.R_PERIODIC_GIMBAL), 5)
        self.assertGreaterEqual(r["elapsed_ms"], 120.0 - 1.0)

    def test_case3_other_source(self):
        r = rmver.run_case(fixture("case3_other_source", "input.bin"),
                           seq=3, case_id="case3")
        self.assertEqual(r["verdict"], rmver.FAIL_MISMATCH)
        self.assertEqual(r["exit_status"], 3)
        self.assertFalse(r["reply"]["found"])
        self.assertEqual(r["rejected_summary"].get(rmver.R_SOURCE_MISMATCH), 1)
        bad = [x for x in r["rejected_frames"]
               if x["reason"] == rmver.R_SOURCE_MISMATCH][0]
        self.assertEqual(bad["sender"], 0x02)

    def test_case4_stale_then_current(self):
        """重点：旧回应先到，成功必须由新回应触发。"""
        r = rmver.run_case(fixture("case4_stale_reply", "input.bin"),
                           seq=5, case_id="case4")
        self.assertEqual(r["verdict"], rmver.PASS)
        self.assertEqual(r["exit_status"], 0)

        # 最终命中的是 offset 355 / seq 5
        self.assertTrue(r["reply"]["found"])
        self.assertEqual(r["reply"]["offset_in_capture"], 355)
        self.assertEqual(r["reply"]["seq"], 5)

        # 旧回应 offset 335 / seq 4 被明确拒绝
        self.assertEqual(r["rejected_summary"].get(rmver.R_SEQ_MISMATCH), 1)
        stale = [x for x in r["rejected_frames"]
                 if x["reason"] == rmver.R_SEQ_MISMATCH][0]
        self.assertEqual(stale["offset_in_capture"], 335)
        self.assertEqual(stale["seq"], 4)

        # 两条 ACK 都在事件流里，按到达顺序
        acks = [e for e in r["events"] if e["pack_type"] == 1]
        self.assertEqual(len(acks), 2)
        self.assertEqual([a["seq"] for a in acks], [4, 5])
        self.assertLess(acks[0]["offset_in_capture"], acks[1]["offset_in_capture"])

        # 两次事件的到达时刻可比较（同一时钟）
        self.assertLessEqual(acks[0]["arrived_at_ms"], acks[1]["arrived_at_ms"])

    def test_case5a_timeout_link_alive(self):
        r = rmver.run_case(fixture("case5_timeout", "input_periodic_only.bin"),
                           seq=6, case_id="case5a", timeout_ms=120.0)
        self.assertEqual(r["verdict"], rmver.FAIL_NO_REPLY)
        self.assertEqual(r["exit_status"], 2)
        self.assertEqual(r["link_status"], "alive")
        self.assertGreater(r["recv_bytes_total"], 0)
        self.assertEqual(r["deadline"]["reason"], "timeout_only_rejected")
        self.assertGreaterEqual(r["elapsed_ms"], 120.0 - 1.0)

    def test_case5b_timeout_link_dead(self):
        r = rmver.run_case(fixture("case5_timeout", "input_empty.bin"),
                           seq=6, case_id="case5b", timeout_ms=120.0)
        self.assertEqual(r["verdict"], rmver.FAIL_NO_REPLY)
        self.assertEqual(r["exit_status"], 2)
        self.assertEqual(r["link_status"], "dead")
        self.assertEqual(r["recv_bytes_total"], 0)
        self.assertEqual(r["deadline"]["reason"], "timeout_no_bytes")
        # 与 5a 的关键差别
        self.assertNotEqual(
            r["deadline"]["reason"],
            "timeout_only_rejected")

    def test_case6_two_phases(self):
        a = rmver.run_case(fixture("case6_reconnect", "input_segment_a.bin"),
                           seq=10, case_id="case6A")
        b = rmver.run_case(fixture("case6_reconnect", "input_segment_b.bin"),
                           seq=11, case_id="case6B")
        self.assertEqual(a["verdict"], rmver.PASS)
        self.assertEqual(a["reply"]["seq"], 10)
        self.assertEqual(b["verdict"], rmver.PASS)
        self.assertEqual(b["reply"]["seq"], 11)
        # 两段用不同 seq，不可复用
        self.assertNotEqual(a["request"]["seq"], b["request"]["seq"])


# ---------------------------------------------------------------- 附加场景
class TestReconnectStaleReply(Base):
    """任务卡第 35 行：软件重连后用替身补入旧回应，旧回应不得触发成功。

    构造：重连后先喂一段「只有旧 seq=10 的 ACK」，再喂「seq=11 的新 ACK」。
    期望：客户端拒绝 seq=10，最终由 seq=11 命中。
    """

    def test_stale_then_new_after_reconnect(self):
        old_ack = rmver.build_ack_frame(10, rmver.FIRMWARE_VERSION_SOURCE,
                                        session=1, sender=0x01)
        new_ack = rmver.build_ack_frame(11, rmver.FIRMWARE_VERSION_SOURCE,
                                        session=1, sender=0x01)
        bg = load(fixture("case2_periodic_only", "input.bin"))

        chunks = [bg + old_ack, new_ack]
        tr = rmver.FileReplayTransport(chunks, label="reconnect_stale")
        cli = rmver.VersionQueryClient(tr, timeout_ms=200.0)
        r = cli.query(seq=11)

        self.assertEqual(r["verdict"], rmver.PASS)
        self.assertEqual(r["reply"]["seq"], 11)
        self.assertEqual(r["rejected_summary"].get(rmver.R_SEQ_MISMATCH), 1)
        stale = [x for x in r["rejected_frames"]
                 if x["reason"] == rmver.R_SEQ_MISMATCH][0]
        self.assertEqual(stale["seq"], 10)

    def test_only_stale_after_reconnect_must_fail(self):
        """重连后只补入旧回应，不得报告成功。"""
        old_ack = rmver.build_ack_frame(10, rmver.FIRMWARE_VERSION_SOURCE)
        tr = rmver.FileReplayTransport([old_ack], label="stale_only")
        cli = rmver.VersionQueryClient(tr, timeout_ms=120.0)
        r = cli.query(seq=11)

        self.assertNotEqual(r["verdict"], rmver.PASS)
        self.assertFalse(r["reply"]["found"])
        self.assertEqual(r["rejected_summary"].get(rmver.R_SEQ_MISMATCH), 1)


class TestOnePendingQuery(Base):
    """一次只允许一个待决查询，且 seq 必须严格递增。"""

    def test_second_query_rejected_while_pending(self):
        bg = load(fixture("case2_periodic_only", "input.bin"))
        tr = rmver.FileReplayTransport([bg], label="pending")
        cli = rmver.VersionQueryClient(tr, timeout_ms=60.0)
        cli._pending = 7                       # 模拟未收口
        with self.assertRaises(RuntimeError):
            cli.query(seq=8)

    def test_seq_must_increase(self):
        bg = load(fixture("case2_periodic_only", "input.bin"))
        tr = rmver.FileReplayTransport([bg, bg], label="seq")
        cli = rmver.VersionQueryClient(tr, timeout_ms=40.0)
        cli.query(seq=5)
        with self.assertRaises(RuntimeError):
            cli.query(seq=5)
        with self.assertRaises(RuntimeError):
            cli.query(seq=4)

    def test_pending_cleared_after_completion(self):
        bg = load(fixture("case2_periodic_only", "input.bin"))
        tr = rmver.FileReplayTransport([bg, bg], label="clear")
        cli = rmver.VersionQueryClient(tr, timeout_ms=40.0)
        cli.query(seq=1)
        self.assertIsNone(cli.pending)
        # 可继续发第二个
        cli.query(seq=2)
        self.assertIsNone(cli.pending)


class TestDeadlineBasis(Base):
    """截止时刻锚定请求写出时刻，不被周期帧续命。"""

    def test_periodic_frames_do_not_extend_deadline(self):
        bg = load(fixture("case2_periodic_only", "input.bin"))
        # 把同一段周期帧拆成很多块，模拟持续到达
        chunks = [bg[i:i + 40] for i in range(0, len(bg), 40)]
        tr = rmver.FileReplayTransport(chunks, label="drip")
        cli = rmver.VersionQueryClient(tr, timeout_ms=150.0)
        r = cli.query(seq=1)
        self.assertEqual(r["verdict"], rmver.FAIL_NO_REPLY)
        # 仍在超时附近结束，而不是被无限延长
        self.assertLess(r["elapsed_ms"], 150.0 + 200.0)


class TestFrameCodec(unittest.TestCase):
    """组帧/切帧自洽。"""

    def test_request_roundtrip(self):
        req = rmver.build_version_request(42)
        self.assertEqual(len(req), 18)
        frames, _ = rmver.extract_frames(req)
        self.assertEqual(len(frames), 1)
        f = frames[0]
        self.assertEqual(f["pack_type"], 0)
        self.assertEqual(f["seq"], 42)
        self.assertEqual(f["cmd"], rmver.CMD_REPORT_VERSION)
        self.assertEqual(f["sender"], rmver.MANIFOLD2_ADDRESS)
        self.assertEqual(f["reciver"], rmver.CHASSIS_ADDRESS)

    def test_ack_has_no_cmd(self):
        ack = rmver.build_ack_frame(9, 0x03000001)
        self.assertEqual(len(ack), 20)
        frames, _ = rmver.extract_frames(ack)
        self.assertEqual(len(frames), 1)
        f = frames[0]
        self.assertEqual(f["pack_type"], 1)
        self.assertIsNone(f["cmd"])            # ACK 无 cmd 字段
        self.assertEqual(f["seq"], 9)
        self.assertEqual(int.from_bytes(f["payload"][:4], "little"),
                         0x03000001)

    def test_crc_rejects_corruption(self):
        req = bytearray(rmver.build_version_request(7))
        req[14] ^= 0xFF                        # 破坏 crc32
        frames, _ = rmver.extract_frames(bytes(req))
        self.assertEqual(len(frames), 0)


class TestCliContract(Base):
    """命令行正常入口的退出码与 JSON 输出。"""

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, SCRIPT] + list(args),
            capture_output=True, text=True, timeout=180)

    def test_cli_exit_codes(self):
        cases = [
            (fixture("case1_normal_reply", "input.bin"), "1", 0),
            (fixture("case2_periodic_only", "input.bin"), "2", 2),
            (fixture("case3_other_source", "input.bin"), "3", 3),
            (fixture("case4_stale_reply", "input.bin"), "5", 0),
            (fixture("case5_timeout", "input_empty.bin"), "6", 2),
        ]
        for path, seq, want in cases:
            p = self._run("--input", path, "--seq", seq,
                          "--timeout-ms", "100", "--quiet")
            self.assertEqual(p.returncode, want,
                             "%s -> rc=%d want=%d err=%s"
                             % (os.path.basename(os.path.dirname(path)),
                                p.returncode, want, p.stderr[-300:]))

    def test_cli_json_out(self):
        out = os.path.join(HERE, "_tmp_case4.json")
        try:
            p = self._run("--input", fixture("case4_stale_reply", "input.bin"),
                          "--seq", "5", "--case-id", "case4",
                          "--json-out", out, "--quiet")
            self.assertEqual(p.returncode, 0)
            with open(out, encoding="utf-8") as f:
                r = json.load(f)
            self.assertEqual(r["verdict"], "PASS")
            self.assertEqual(r["reply"]["offset_in_capture"], 355)
            self.assertEqual(r["input_sha256"][:32],
                             "4a61205892b913942e45c89741d24ff7")
        finally:
            if os.path.exists(out):
                os.remove(out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
