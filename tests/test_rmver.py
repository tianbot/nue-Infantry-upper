#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_rmver.py -- 只读版本查询客户端的离线验证（TASK-UP-20261211-001）。

覆盖六例八份输入，外加：
  A. 软件重连后补入旧回应，验证旧回应无法触发成功
  B. 一次只允许一个待决查询
  C. 跨进程复用请求标识：第二个进程只收到旧回应时不得报告成功
  D. 新请求标识仍可正常成功

运行：
    python -m pytest tests/test_rmver.py -v

输入目录默认取环境变量 RMVER_FIXTURES；未设置时用下方 DEFAULT_FIXTURES。
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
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
    """每个测试方法一个独立状态目录，保证可重复运行、互不污染。"""

    def setUp(self):
        if not os.path.isdir(FIXTURES):
            self.skipTest("输入目录不存在: %s" % FIXTURES)
        self._tmpdir = tempfile.mkdtemp(prefix="rmver_test_")
        self._n = 0

    def tearDown(self):
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def fresh_state(self):
        """返回一个尚不存在的状态文件路径。"""
        self._n += 1
        return os.path.join(self._tmpdir, "state_%03d.json" % self._n)


# ---------------------------------------------------------------- 六例
class TestSixCases(Base):
    """六例八份输入：判定、退出码、命中位置。"""

    def test_case1_normal_reply(self):
        r = rmver.run_case(fixture("case1_normal_reply", "input.bin"),
                           seq=1, case_id="case1",
                           state_path=self.fresh_state(), fresh_start=True)
        self.assertEqual(r["verdict"], rmver.PASS)
        self.assertEqual(r["exit_status"], 0)
        self.assertTrue(r["reply"]["found"])
        self.assertEqual(r["reply"]["seq"], 1)
        self.assertEqual(r["reply"]["sender"], 0x01)
        self.assertEqual(r["reply"]["payload_u32"], rmver.FIRMWARE_VERSION_SOURCE)
        self.assertEqual(r["reply"]["offset_in_capture"], 335)
        self.assertEqual(r["rejected_summary"].get(rmver.R_PERIODIC_CHASSIS), 5)
        self.assertEqual(r["rejected_summary"].get(rmver.R_PERIODIC_GIMBAL), 5)
        self.assertFalse(r["attribution"]["identity_reused"])

    def test_case2_periodic_only(self):
        r = rmver.run_case(fixture("case2_periodic_only", "input.bin"),
                           seq=2, case_id="case2", timeout_ms=120.0,
                           state_path=self.fresh_state(), fresh_start=True)
        self.assertEqual(r["verdict"], rmver.FAIL_NO_REPLY)
        self.assertEqual(r["exit_status"], 2)
        self.assertFalse(r["reply"]["found"])
        self.assertEqual(r["link_status"], "alive")
        self.assertEqual(r["rejected_summary"].get(rmver.R_PERIODIC_CHASSIS), 5)
        self.assertEqual(r["rejected_summary"].get(rmver.R_PERIODIC_GIMBAL), 5)
        self.assertGreaterEqual(r["elapsed_ms"], 120.0 - 1.0)

    def test_case3_other_source(self):
        r = rmver.run_case(fixture("case3_other_source", "input.bin"),
                           seq=3, case_id="case3",
                           state_path=self.fresh_state(), fresh_start=True)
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
                           seq=5, case_id="case4",
                           state_path=self.fresh_state(), fresh_start=True)
        self.assertEqual(r["verdict"], rmver.PASS)
        self.assertEqual(r["exit_status"], 0)

        self.assertTrue(r["reply"]["found"])
        self.assertEqual(r["reply"]["offset_in_capture"], 355)
        self.assertEqual(r["reply"]["seq"], 5)

        self.assertEqual(r["rejected_summary"].get(rmver.R_SEQ_MISMATCH), 1)
        stale = [x for x in r["rejected_frames"]
                 if x["reason"] == rmver.R_SEQ_MISMATCH][0]
        self.assertEqual(stale["offset_in_capture"], 335)
        self.assertEqual(stale["seq"], 4)

        acks = [e for e in r["events"] if e["pack_type"] == 1]
        self.assertEqual(len(acks), 2)
        self.assertEqual([a["seq"] for a in acks], [4, 5])
        self.assertLess(acks[0]["offset_in_capture"], acks[1]["offset_in_capture"])

    def test_case5a_timeout_link_alive(self):
        r = rmver.run_case(fixture("case5_timeout", "input_periodic_only.bin"),
                           seq=6, case_id="case5a", timeout_ms=120.0,
                           state_path=self.fresh_state(), fresh_start=True)
        self.assertEqual(r["verdict"], rmver.FAIL_NO_REPLY)
        self.assertEqual(r["exit_status"], 2)
        self.assertEqual(r["link_status"], "alive")
        self.assertGreater(r["recv_bytes_total"], 0)
        self.assertEqual(r["deadline"]["reason"], "timeout_only_rejected")
        self.assertGreaterEqual(r["elapsed_ms"], 120.0 - 1.0)

    def test_case5b_timeout_link_dead(self):
        r = rmver.run_case(fixture("case5_timeout", "input_empty.bin"),
                           seq=6, case_id="case5b", timeout_ms=120.0,
                           state_path=self.fresh_state(), fresh_start=True)
        self.assertEqual(r["verdict"], rmver.FAIL_NO_REPLY)
        self.assertEqual(r["exit_status"], 2)
        self.assertEqual(r["link_status"], "dead")
        self.assertEqual(r["recv_bytes_total"], 0)
        self.assertEqual(r["deadline"]["reason"], "timeout_no_bytes")
        self.assertNotEqual(r["deadline"]["reason"], "timeout_only_rejected")

    def test_case6_two_phases(self):
        a = rmver.run_case(fixture("case6_reconnect", "input_segment_a.bin"),
                           seq=10, case_id="case6A",
                           state_path=self.fresh_state(), fresh_start=True)
        b = rmver.run_case(fixture("case6_reconnect", "input_segment_b.bin"),
                           seq=11, case_id="case6B",
                           state_path=self.fresh_state(), fresh_start=True)
        self.assertEqual(a["verdict"], rmver.PASS)
        self.assertEqual(a["reply"]["seq"], 10)
        self.assertEqual(b["verdict"], rmver.PASS)
        self.assertEqual(b["reply"]["seq"], 11)
        self.assertNotEqual(a["request"]["seq"], b["request"]["seq"])


# ---------------------------------------------------------------- 跨进程
class TestCrossProcessIdentityReuse(Base):
    """C 第 4 节打回点：新进程复用同一请求标识不得报告成功。

    全部经 CLI（客户端正常入口）在独立子进程中运行。
    """

    def _cli(self, *args):
        return subprocess.run(
            [sys.executable, SCRIPT] + list(args),
            capture_output=True, text=True, timeout=180)

    def test_reused_identity_with_only_stale_reply_is_not_success(self):
        """进程 1 成功；进程 2 复用同一 seq 且只收到上一次的回应。"""
        state = self.fresh_state()
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")

        p1 = self._cli("--input", seg_a, "--seq", "10", "--case-id", "p1",
                       "--state-path", state, "--fresh-start", "--quiet")
        self.assertEqual(p1.returncode, 0, p1.stderr[-400:])

        out2 = os.path.join(self._tmpdir, "p2.json")
        p2 = self._cli("--input", seg_a, "--seq", "10", "--case-id", "p2",
                       "--state-path", state, "--json-out", out2, "--quiet")
        # 归属无法确认 → 非成功 + 非零退出码
        self.assertNotEqual(p2.returncode, 0,
                            "复用请求标识仍返回 0：%s" % p2.stderr[-300:])
        self.assertEqual(p2.returncode, rmver.EXIT_CODES[rmver.INCONCLUSIVE])

        with open(out2, encoding="utf-8") as f:
            r2 = json.load(f)
        self.assertEqual(r2["verdict"], rmver.INCONCLUSIVE)
        self.assertNotEqual(r2["verdict"], rmver.PASS)
        self.assertEqual(r2["deadline"]["reason"],
                         "identity_reused_unattributable")
        self.assertTrue(r2["attribution"]["identity_reused"])
        # 证据仍保留：确实看到那条 ACK，只是不认它
        self.assertTrue(r2["reply"]["found"])
        self.assertEqual(r2["reply"]["offset_in_capture"], 335)

    def test_new_request_identity_still_succeeds(self):
        """验收第二项：能确认属于新请求的回应仍可成功。"""
        state = self.fresh_state()
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")
        seg_b = fixture("case6_reconnect", "input_segment_b.bin")

        # 1) 干净起点 + seq=10 → 成功
        self.assertEqual(
            self._cli("--input", seg_a, "--seq", "10",
                      "--state-path", state, "--fresh-start",
                      "--quiet").returncode, 0)
        # 2) 同一历史、复用 seq=10（不带 fresh-start）→ 必须失败
        self.assertNotEqual(
            self._cli("--input", seg_a, "--seq", "10",
                      "--state-path", state, "--quiet").returncode, 0)

        # 3) 新请求 seq=11 → 仍可成功（历史完好，seq 11 未被用过）
        out = os.path.join(self._tmpdir, "new.json")
        p3 = self._cli("--input", seg_b, "--seq", "11",
                       "--state-path", state, "--json-out", out, "--quiet")
        self.assertEqual(p3.returncode, 0,
                         "新请求标识被误判：%s" % p3.stderr[-300:])
        with open(out, encoding="utf-8") as f:
            r = json.load(f)
        self.assertEqual(r["verdict"], rmver.PASS)
        self.assertFalse(r["attribution"]["identity_reused"])
        self.assertEqual(r["attribution"]["basis"],
                         "request_identity_not_seen_before")
        self.assertEqual(r["reply"]["seq"], 11)

    def test_reset_state_allows_clean_rerun(self):
        """--reset-state 是 --fresh-start 的别名，提供干净起点。"""
        state = self.fresh_state()
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")

        self.assertEqual(
            self._cli("--input", seg_a, "--seq", "10",
                      "--state-path", state, "--fresh-start",
                      "--quiet").returncode, 0)
        self.assertNotEqual(
            self._cli("--input", seg_a, "--seq", "10",
                      "--state-path", state, "--quiet").returncode, 0)
        self.assertEqual(
            self._cli("--input", seg_a, "--seq", "10", "--state-path", state,
                      "--reset-state", "--quiet").returncode, 0)

    def test_repeatable_independent_runs(self):
        """同一测试重复运行：每次新状态目录 + 显式干净起点，均成功。"""
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")
        for _ in range(2):
            s = self.fresh_state()
            p = self._cli("--input", seg_a, "--seq", "10",
                          "--state-path", s, "--fresh-start", "--quiet")
            self.assertEqual(p.returncode, 0, p.stderr[-300:])

    # ---------- 本轮新增：历史缺失 / 损坏 ----------

    def test_missing_history_same_seq_is_unattributable(self):
        """延续同一连接历史，但历史文件被删：归属未知，不得报成功。"""
        state = self.fresh_state()
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")
        out = os.path.join(self._tmpdir, "missing.json")

        # 第一次：干净起点，成功
        p1 = self._cli("--input", seg_a, "--seq", "10",
                       "--state-path", state, "--fresh-start", "--quiet")
        self.assertEqual(p1.returncode, 0, p1.stderr[-300:])

        # 模拟历史记录丢失（保留同一状态路径与序号）
        os.remove(state)
        self.assertFalse(os.path.exists(state))

        # 第二次：不带 fresh-start，只回放旧回应 → 归属无法确认
        p2 = self._cli("--input", seg_a, "--seq", "10",
                       "--state-path", state, "--json-out", out, "--quiet")
        self.assertNotEqual(p2.returncode, 0,
                            "历史缺失时仍返回 0：%s" % p2.stderr[-300:])
        self.assertEqual(p2.returncode, rmver.EXIT_CODES[rmver.INCONCLUSIVE])

        with open(out, encoding="utf-8") as f:
            r = json.load(f)
        self.assertEqual(r["verdict"], rmver.INCONCLUSIVE)
        self.assertEqual(r["deadline"]["reason"], "history_unattributable")
        self.assertEqual(r["attribution"]["history_status"], "missing")
        self.assertTrue(r["attribution"]["history_unattributable"])
        self.assertEqual(r["attribution"]["basis"],
                         "history_missing_unattributable")
        # 证据保留：确实看到了那条 ACK
        self.assertTrue(r["reply"]["found"])
        self.assertEqual(r["reply"]["offset_in_capture"], 335)

    def test_corrupt_history_is_unattributable(self):
        """延续同一连接历史，但历史文件内容损坏：归属未知，不得报成功。"""
        state = self.fresh_state()
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")
        out = os.path.join(self._tmpdir, "corrupt.json")

        p1 = self._cli("--input", seg_a, "--seq", "10",
                       "--state-path", state, "--fresh-start", "--quiet")
        self.assertEqual(p1.returncode, 0, p1.stderr[-300:])

        # 用不完整 JSON 替换历史
        with open(state, "w", encoding="utf-8") as f:
            f.write('{"version": 1, "used": {')

        p2 = self._cli("--input", seg_a, "--seq", "10",
                       "--state-path", state, "--json-out", out, "--quiet")
        self.assertNotEqual(p2.returncode, 0,
                            "历史损坏时仍返回 0：%s" % p2.stderr[-300:])
        self.assertEqual(p2.returncode, rmver.EXIT_CODES[rmver.INCONCLUSIVE])

        with open(out, encoding="utf-8") as f:
            r = json.load(f)
        self.assertEqual(r["verdict"], rmver.INCONCLUSIVE)
        self.assertEqual(r["deadline"]["reason"], "history_unattributable")
        self.assertEqual(r["attribution"]["history_status"], "corrupt")
        self.assertEqual(r["attribution"]["basis"],
                         "history_corrupt_unattributable")
        self.assertTrue(r["reply"]["found"])

    def test_corrupt_history_basis_differs_from_reuse(self):
        """历史损坏与「标识复用」必须给出可区分的 reason，不得混为一谈。"""
        state = self.fresh_state()
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")

        p1 = self._cli("--input", seg_a, "--seq", "10",
                       "--state-path", state, "--fresh-start", "--quiet")
        self.assertEqual(p1.returncode, 0)

        # 复用（历史完好）
        out_reuse = os.path.join(self._tmpdir, "reuse.json")
        self._cli("--input", seg_a, "--seq", "10", "--state-path", state,
                  "--json-out", out_reuse, "--quiet")
        with open(out_reuse, encoding="utf-8") as f:
            r_reuse = json.load(f)

        self.assertEqual(r_reuse["deadline"]["reason"],
                         "identity_reused_unattributable")
        self.assertEqual(r_reuse["attribution"]["basis"],
                         "request_identity_previously_used")

        # 历史损坏
        with open(state, "w", encoding="utf-8") as f:
            f.write("NOT JSON")
        out_bad = os.path.join(self._tmpdir, "bad.json")
        self._cli("--input", seg_a, "--seq", "10", "--state-path", state,
                  "--json-out", out_bad, "--quiet")
        with open(out_bad, encoding="utf-8") as f:
            r_bad = json.load(f)

        self.assertNotEqual(r_reuse["deadline"]["reason"],
                            r_bad["deadline"]["reason"])
        self.assertNotEqual(r_reuse["attribution"]["basis"],
                            r_bad["attribution"]["basis"])

    def test_disabled_history_tracking_without_fresh_is_not_success(self):
        """关闭跟踪且未声明干净起点：归属不可确认，不得报成功。"""
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")
        out = os.path.join(self._tmpdir, "disabled.json")
        p = self._cli("--input", seg_a, "--seq", "10",
                      "--state-path=", "--json-out", out, "--quiet")
        with open(out, encoding="utf-8") as f:
            r = json.load(f)
        self.assertEqual(r["attribution"]["history_status"], "disabled")
        self.assertEqual(r["attribution"]["basis"],
                         "history_disabled_unattributable")
        self.assertEqual(r["verdict"], rmver.INCONCLUSIVE)
        self.assertEqual(p.returncode, rmver.EXIT_CODES[rmver.INCONCLUSIVE],
                         "关闭跟踪且未声明干净起点时不应返回 0")

    def test_disabled_history_tracking_with_fresh_succeeds(self):
        """关闭跟踪 + 显式声明干净起点：正常成功。"""
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")
        out = os.path.join(self._tmpdir, "disabled_fresh.json")
        p = self._cli("--input", seg_a, "--seq", "10", "--state-path=",
                      "--fresh-start", "--json-out", out, "--quiet")
        self.assertEqual(p.returncode, 0, p.stderr[-300:])
        with open(out, encoding="utf-8") as f:
            r = json.load(f)
        self.assertEqual(r["verdict"], rmver.PASS)
        self.assertEqual(r["attribution"]["basis"], "explicit_fresh_start")

    # ---------- 本轮新增：历史不完整时连续查询不得自我修复 ----------

    def test_three_step_missing_history_cannot_self_heal(self):
        """任务卡三轮复现：0 / 4 / 4。

        s1 干净起点 seq=10 -> 0
        s2 历史丢失后 seq=11 -> 4（登记 11）
        s3 仅重放最初的 seq=10 旧回应 -> 必须仍为 4，
           不能因为 s2 登记过 11 就把文件当成「完整历史」。
        """
        state = self.fresh_state()
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")
        seg_b = fixture("case6_reconnect", "input_segment_b.bin")

        p1 = self._cli("--input", seg_a, "--seq", "10",
                       "--state-path", state, "--fresh-start", "--quiet")
        self.assertEqual(p1.returncode, 0, p1.stderr[-300:])

        os.remove(state)          # 历史丢失

        p2 = self._cli("--input", seg_b, "--seq", "11",
                       "--state-path", state, "--quiet")
        self.assertEqual(p2.returncode, rmver.EXIT_CODES[rmver.INCONCLUSIVE],
                         "s2 应为 4，实际 %d" % p2.returncode)

        out3 = os.path.join(self._tmpdir, "s3.json")
        p3 = self._cli("--input", seg_a, "--seq", "10",
                       "--state-path", state, "--json-out", out3, "--quiet")
        self.assertNotEqual(p3.returncode, 0,
                            "s3 仍误报成功：历史不完整时登记新请求不能恢复旧记录")
        self.assertEqual(p3.returncode, rmver.EXIT_CODES[rmver.INCONCLUSIVE])
        with open(out3, encoding="utf-8") as f:
            r3 = json.load(f)
        self.assertEqual(r3["verdict"], rmver.INCONCLUSIVE)
        self.assertEqual(r3["attribution"]["history_status"], "compromised")
        self.assertEqual(r3["attribution"]["basis"],
                         "history_compromised_unattributable")

    def test_three_step_corrupt_history_cannot_self_heal(self):
        """历史损坏后继续查询，同样不得自我修复。"""
        state = self.fresh_state()
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")
        seg_b = fixture("case6_reconnect", "input_segment_b.bin")

        self.assertEqual(
            self._cli("--input", seg_a, "--seq", "10",
                      "--state-path", state, "--fresh-start",
                      "--quiet").returncode, 0)

        with open(state, "w", encoding="utf-8") as f:
            f.write('{"version": 1, "used": {')

        self.assertEqual(
            self._cli("--input", seg_b, "--seq", "11",
                      "--state-path", state, "--quiet").returncode,
            rmver.EXIT_CODES[rmver.INCONCLUSIVE])
        self.assertEqual(
            self._cli("--input", seg_a, "--seq", "10",
                      "--state-path", state, "--quiet").returncode,
            rmver.EXIT_CODES[rmver.INCONCLUSIVE])

    def test_fresh_start_after_compromised_restores_success(self):
        """后续显式建立干净起点，可恢复正常查询。"""
        state = self.fresh_state()
        seg_a = fixture("case6_reconnect", "input_segment_a.bin")
        seg_b = fixture("case6_reconnect", "input_segment_b.bin")

        self.assertEqual(
            self._cli("--input", seg_a, "--seq", "10",
                      "--state-path", state, "--fresh-start",
                      "--quiet").returncode, 0)
        os.remove(state)
        self.assertEqual(
            self._cli("--input", seg_b, "--seq", "11",
                      "--state-path", state, "--quiet").returncode,
            rmver.EXIT_CODES[rmver.INCONCLUSIVE])

        # 显式重建可信历史（输入只含 seq=10 的回应，故重建后用回 10）
        out = os.path.join(self._tmpdir, "rebuild.json")
        p = self._cli("--input", seg_a, "--seq", "10",
                      "--state-path", state, "--fresh-start",
                      "--json-out", out, "--quiet")
        self.assertEqual(p.returncode, 0, p.stderr[-300:])
        with open(out, encoding="utf-8") as f:
            r = json.load(f)
        self.assertEqual(r["verdict"], rmver.PASS)
        self.assertEqual(r["attribution"]["basis"], "explicit_fresh_start")


# ---------------------------------------------------------------- 同进程
class TestReconnectStaleReply(Base):
    """同进程内：重连后补入旧回应不得触发成功。"""

    def test_stale_then_new_after_reconnect(self):
        old_ack = rmver.build_ack_frame(10, rmver.FIRMWARE_VERSION_SOURCE,
                                        session=1, sender=0x01)
        new_ack = rmver.build_ack_frame(11, rmver.FIRMWARE_VERSION_SOURCE,
                                        session=1, sender=0x01)
        bg = load(fixture("case2_periodic_only", "input.bin"))

        tr = rmver.FileReplayTransport([bg + old_ack, new_ack],
                                       label="reconnect_stale")
        cli = rmver.VersionQueryClient(tr, timeout_ms=200.0,
                                       state_path=self.fresh_state(), fresh_start=True)
        r = cli.query(seq=11)

        self.assertEqual(r["verdict"], rmver.PASS)
        self.assertEqual(r["reply"]["seq"], 11)
        self.assertEqual(r["rejected_summary"].get(rmver.R_SEQ_MISMATCH), 1)
        stale = [x for x in r["rejected_frames"]
                 if x["reason"] == rmver.R_SEQ_MISMATCH][0]
        self.assertEqual(stale["seq"], 10)

    def test_only_stale_after_reconnect_must_fail(self):
        old_ack = rmver.build_ack_frame(10, rmver.FIRMWARE_VERSION_SOURCE)
        tr = rmver.FileReplayTransport([old_ack], label="stale_only")
        cli = rmver.VersionQueryClient(tr, timeout_ms=120.0,
                                       state_path=self.fresh_state(), fresh_start=True)
        r = cli.query(seq=11)

        self.assertNotEqual(r["verdict"], rmver.PASS)
        self.assertFalse(r["reply"]["found"])
        self.assertEqual(r["rejected_summary"].get(rmver.R_SEQ_MISMATCH), 1)


class TestOnePendingQuery(Base):
    """一次只允许一个待决查询，且 seq 必须严格递增。"""

    def test_second_query_rejected_while_pending(self):
        bg = load(fixture("case2_periodic_only", "input.bin"))
        tr = rmver.FileReplayTransport([bg], label="pending")
        cli = rmver.VersionQueryClient(tr, timeout_ms=60.0,
                                       state_path=self.fresh_state(), fresh_start=True)
        cli._pending = 7
        with self.assertRaises(RuntimeError):
            cli.query(seq=8)

    def test_seq_must_increase(self):
        bg = load(fixture("case2_periodic_only", "input.bin"))
        tr = rmver.FileReplayTransport([bg, bg], label="seq")
        cli = rmver.VersionQueryClient(tr, timeout_ms=40.0,
                                       state_path=self.fresh_state(), fresh_start=True)
        cli.query(seq=5)
        with self.assertRaises(RuntimeError):
            cli.query(seq=5)
        with self.assertRaises(RuntimeError):
            cli.query(seq=4)

    def test_pending_cleared_after_completion(self):
        bg = load(fixture("case2_periodic_only", "input.bin"))
        tr = rmver.FileReplayTransport([bg, bg], label="clear")
        cli = rmver.VersionQueryClient(tr, timeout_ms=40.0,
                                       state_path=self.fresh_state(), fresh_start=True)
        cli.query(seq=1)
        self.assertIsNone(cli.pending)
        cli.query(seq=2)
        self.assertIsNone(cli.pending)


class TestDeadlineBasis(Base):
    """截止时刻锚定请求写出时刻，不被周期帧续命。"""

    def test_periodic_frames_do_not_extend_deadline(self):
        bg = load(fixture("case2_periodic_only", "input.bin"))
        chunks = [bg[i:i + 40] for i in range(0, len(bg), 40)]
        tr = rmver.FileReplayTransport(chunks, label="drip")
        cli = rmver.VersionQueryClient(tr, timeout_ms=150.0,
                                       state_path=self.fresh_state(), fresh_start=True)
        r = cli.query(seq=1)
        self.assertEqual(r["verdict"], rmver.FAIL_NO_REPLY)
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
        self.assertIsNone(f["cmd"])
        self.assertEqual(f["seq"], 9)
        self.assertEqual(int.from_bytes(f["payload"][:4], "little"), 0x03000001)

    def test_crc_rejects_corruption(self):
        req = bytearray(rmver.build_version_request(7))
        req[14] ^= 0xFF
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
                          "--timeout-ms", "100", "--quiet",
                          "--state-path", self.fresh_state(), "--fresh-start")
            self.assertEqual(p.returncode, want,
                             "%s -> rc=%d want=%d err=%s"
                             % (os.path.basename(os.path.dirname(path)),
                                p.returncode, want, p.stderr[-300:]))

    def test_cli_json_out(self):
        out = os.path.join(self._tmpdir, "case4.json")
        p = self._run("--input", fixture("case4_stale_reply", "input.bin"),
                      "--seq", "5", "--case-id", "case4",
                      "--json-out", out, "--quiet",
                      "--state-path", self.fresh_state(), "--fresh-start")
        self.assertEqual(p.returncode, 0)
        with open(out, encoding="utf-8") as f:
            r = json.load(f)
        self.assertEqual(r["verdict"], "PASS")
        self.assertEqual(r["reply"]["offset_in_capture"], 355)
        self.assertEqual(r["input_sha256"][:32],
                         "4a61205892b913942e45c89741d24ff7")


if __name__ == "__main__":
    unittest.main(verbosity=2)
