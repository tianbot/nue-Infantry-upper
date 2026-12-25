#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rmver.py -- 只读固件版本查询的离线入口（TASK-UP-20261211-001）。

范围
----
* 全程离线。通过「文件回放替身」承接一次版本请求，不打开任何串口，
  不触碰车载设备。
* 一次只允许一个待决查询。上一请求未收口时再次发起会被拒绝。
* 排除周期上报（0x0201 / 0x0301）、他板来源、旧回应。
  只有 session + seq + sender 三项同时匹配的 ACK 才可以报告成功。

截止时刻基准
------------
截止时刻锚定在**请求写出时刻**，不是最后一个接收字节。

    deadline = request_sent_monotonic + timeout_ms

理由：若按「最后接收事件」续命，则 100 Hz 周期上报会让查询永不超时，
超时用例永远观察不到。周期帧只能证明链路活着，不能延长本次查询。

配对规则（四条全中才算成功）
----------------------------
P1 pack_type == 1（ACK 包）
P2 session   == 本次请求的 session
P3 seq       == 本次请求的 seq
P4 sender    == 0x01（底盘板）

ACK 包**没有 cmd 字段**：载荷直接在偏移 12，长度 4 字节。
（protocol_transmit.c:310-314）

退出码
------
0 PASS / 2 FAIL_NO_REPLY / 3 FAIL_MISMATCH / 4 INCONCLUSIVE / 1 内部错误
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time

# ---------------------------------------------------------------- 协议常量
PROTOCOL_HEADER = 0xAA
PROTOCOL_VERSION = 0
HEAD_TAIL_SIZE = 16          # protocol_pack_desc_t(12) + crc32(4)
CMD_SIZE = 2
CMD_REPORT_VERSION = 0x0002
CMD_PUSH_CHASSIS_INFO = 0x0201
CMD_PUSH_GIMBAL_INFO = 0x0301
ACK_PAYLOAD_SIZE = 4

MANIFOLD2_ADDRESS = 0x00
CHASSIS_ADDRESS = 0x01
GIMBAL_ADDRESS = 0x02

FIRMWARE_VERSION_SOURCE = 0x03000001   # infantry_cmd.h:23-28

CLIENT_VERSION = "1.0.0"

# 判定
PASS = "PASS"
FAIL_NO_REPLY = "FAIL_NO_REPLY"
FAIL_MISMATCH = "FAIL_MISMATCH"
INCONCLUSIVE = "INCONCLUSIVE"

EXIT_CODES = {
    PASS: 0,
    FAIL_NO_REPLY: 2,
    FAIL_MISMATCH: 3,
    INCONCLUSIVE: 4,
    "ERROR": 1,
}

# 拒绝原因
R_PERIODIC_CHASSIS = "periodic_0x0201"
R_PERIODIC_GIMBAL = "periodic_0x0301"
R_SEQ_MISMATCH = "seq_mismatch"
R_SOURCE_MISMATCH = "source_mismatch"
R_SESSION_MISMATCH = "session_mismatch"
R_OTHER = "other_frame"


# ---------------------------------------------------------------- CRC
def _build_crc16_table():
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xA001 if c & 1 else c >> 1
        table.append(c)
    return table


def _build_crc32_table():
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)
    return table


_CRC16 = _build_crc16_table()
_CRC32 = _build_crc32_table()


def crc16(data, init=0x3AA3):
    c = init
    for b in data:
        c = (c >> 8) ^ _CRC16[(c ^ b) & 0xFF]
    return c & 0xFFFF


def crc32(data, init=0x3AA3):
    c = init
    for b in data:
        c = (c >> 8) ^ _CRC32[(c ^ b) & 0xFF]
    return c & 0xFFFFFFFF


# ---------------------------------------------------------------- 组帧
def build_version_request(seq, session=1, sender=MANIFOLD2_ADDRESS,
                          reciver=CHASSIS_ADDRESS):
    """构造 18 字节 NOR 包：头(12) + cmd(2) + crc32(4)。"""
    data_len = HEAD_TAIL_SIZE + CMD_SIZE
    head = bytearray()
    head.append(PROTOCOL_HEADER)
    head += bytes([data_len & 0xFF, (data_len >> 8) & 0xFF])
    # S_A_R_c: session 低 5 位, pack_type(bit5)=0, res(bit6-7)=0
    head.append((session & 0x1F) | (0 << 5))
    head.append(sender & 0xFF)
    head.append(reciver & 0xFF)
    head += b"\x00\x00"                      # res1
    head += bytes([seq & 0xFF, (seq >> 8) & 0xFF])
    head += bytes([crc16(head) & 0xFF, (crc16(head) >> 8) & 0xFF])
    body = head + bytes([CMD_REPORT_VERSION & 0xFF,
                         (CMD_REPORT_VERSION >> 8) & 0xFF])
    body += bytes([crc32(body) & 0xFF, (crc32(body) >> 8) & 0xFF,
                   (crc32(body) >> 16) & 0xFF, (crc32(body) >> 24) & 0xFF])
    return bytes(body)


def build_ack_frame(seq, payload_u32, session=1, sender=CHASSIS_ADDRESS,
                    reciver=MANIFOLD2_ADDRESS):
    """构造 20 字节 ACK 包。仅供测试构造场景，客户端自身从不发 ACK。"""
    data_len = HEAD_TAIL_SIZE + ACK_PAYLOAD_SIZE
    head = bytearray()
    head.append(PROTOCOL_HEADER)
    head += bytes([data_len & 0xFF, (data_len >> 8) & 0xFF])
    head.append((session & 0x1F) | (1 << 5))     # pack_type = ACK
    head.append(sender & 0xFF)
    head.append(reciver & 0xFF)
    head += b"\x00\x00"
    head += bytes([seq & 0xFF, (seq >> 8) & 0xFF])
    head += bytes([crc16(head) & 0xFF, (crc16(head) >> 8) & 0xFF])
    body = head + bytes([(payload_u32 >> (8 * i)) & 0xFF for i in range(4)])
    c = crc32(body)
    body += bytes([(c >> (8 * i)) & 0xFF for i in range(4)])
    return bytes(body)


# ---------------------------------------------------------------- 切帧
def extract_frames(buf, start=0):
    """从 buf[start:] 提取完整且通过双 CRC 的帧。

    返回 (frames, next_pos)。帧内 offset 为相对 buf 起点的绝对偏移。
    未消费的尾部留在 next_pos 之后，等待更多字节。
    """
    frames = []
    pos = start
    n = len(buf)
    while pos < n:
        # 找 SOF
        if buf[pos] != PROTOCOL_HEADER:
            pos += 1
            continue
        if pos + 12 > n:
            break
        calc16 = crc16(buf[pos:pos + 10])
        got16 = buf[pos + 10] | (buf[pos + 11] << 8)
        if calc16 != got16:
            pos += 1
            continue
        vdl = buf[pos + 1] | (buf[pos + 2] << 8)
        data_len = vdl & 0x3FF
        if data_len < 16 or data_len > 4096 or pos + data_len > n:
            if pos + data_len > n:
                break              # 帧未收全，等待
            pos += 1
            continue
        total = data_len
        body = buf[pos:pos + total]
        calc32 = crc32(body[:total - 4])
        got32 = int.from_bytes(body[total - 4:total], "little")
        if calc32 != got32:
            pos += 1
            continue
        pack_type = (buf[pos + 3] >> 5) & 1
        session = buf[pos + 3] & 0x1F
        cmd = None
        payload_start = 12
        if pack_type == 0 and total >= 18:
            cmd = body[12] | (body[13] << 8)
            payload_start = 14
        frames.append({
            "offset": pos,
            "len": total,
            "pack_type": pack_type,
            "session": session,
            "sender": buf[pos + 4],
            "reciver": buf[pos + 5],
            "seq": buf[pos + 8] | (buf[pos + 9] << 8),
            "cmd": cmd,
            "payload": bytes(body[payload_start:total - 4]),
            "raw": bytes(body),
        })
        pos += total
    return frames, pos


def hexline(b):
    return " ".join("%02x" % x for x in b)


# ---------------------------------------------------------------- 传输替身
class FileReplayTransport:
    """测试替身：从字节流回放，承接请求写入。

    不打开任何设备。chunks 按给定顺序吐出；吐完后静默（read 返回 b""）。
    """

    def __init__(self, chunks, label="replay"):
        self._chunks = list(chunks)
        self.label = label
        self.written = bytearray()
        self.chunks_served = 0

    def write(self, data):
        """记录客户端写入的字节。替身不校验，由测试断言。"""
        self.written += data
        return len(data)

    def read_chunk(self, max_bytes=65536):
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        self.chunks_served += 1
        return chunk[:max_bytes]

    @property
    def exhausted(self):
        return not self._chunks

    def remaining_chunks(self):
        return len(self._chunks)


def chunks_by_frame(data):
    """把字节流按帧边界切块；帧前杂散字节并入下一块。"""
    frames, _ = extract_frames(data)
    if not frames:
        return [data] if data else []
    chunks = []
    prev_end = 0
    for f in frames:
        start = f["offset"]
        if start > prev_end:
            pass  # 杂散字节留在上一块尾部
        chunk_start = prev_end if not chunks else start
        # 起点为本帧起点（前面若有余量已在上一块）
        if chunks:
            chunk_start = start
        else:
            chunk_start = 0
        chunks.append(data[chunk_start:f["offset"] + f["len"]])
        prev_end = f["offset"] + f["len"]
    if prev_end < len(data):
        if chunks:
            chunks[-1] = chunks[-1] + data[prev_end:]
        else:
            chunks.append(data[prev_end:])
    return chunks


# ---------------------------------------------------------------- 客户端
class VersionQueryClient:
    """一次只处理一个待决查询的只读版本查询客户端。"""

    def __init__(self, transport, timeout_ms=500.0, state_path=None,
                 fresh_start=False):
        self.transport = transport
        self.timeout_ms = float(timeout_ms)
        self.state_path = state_path   # 跨进程请求标识记录；None = 不启用
        self.fresh_start = bool(fresh_start)   # 显式声明「独立回放的干净起点」
        self._pending = None       # 待决查询序号
        self._last_seq = 0         # 本进程内已发出的最大 seq
        self._buf = bytearray()
        self._pos = 0
        self._events = []
        self._identity_reused = False
        self._reused_detail = None
        self._history_status = None
        self._history_unattributable = False
        self._history_detail = None

    # -- 状态查询 -------------------------------------------------
    @property
    def pending(self):
        return self._pending

    @property
    def identity_reused(self):
        return self._identity_reused

    def _attribution_basis(self):
        """给出本次判定所依据的归属结论，供调用者审计。"""
        if self._identity_reused:
            return "request_identity_previously_used"
        if self._history_unattributable:
            return "history_%s_unattributable" % self._history_status
        if self.fresh_start:
            return "explicit_fresh_start"
        if self._history_status == "disabled":
            return "history_tracking_disabled"
        return "request_identity_not_seen_before"

    # -- 跨进程请求标识记录 ---------------------------------------
    def _load_state(self):
        """读持久化的请求标识记录。

        返回 (state, status)，status 取 "ok" / "missing" / "corrupt" / "disabled"。

        关键：**「缺失」与「损坏」不等于「首次查询」**。
        状态文件可能被清理、被写坏、或根本是另一个调用者留下的。
        在这种情况下，客户端无法区分「独立回放的干净起点」与
        「延续上一次查询但历史丢了」，归属未知。
        只有调用者用 fresh_start 显式声明干净起点，才允许按首次处理。
        """
        if not self.state_path:
            return {"version": 1, "used": {}}, "disabled"
        if not os.path.exists(self.state_path):
            return {"version": 1, "used": {}}, "missing"
        try:
            with open(self.state_path, encoding="utf-8") as f:
                st = json.load(f)
            if (not isinstance(st, dict) or "used" not in st
                    or not isinstance(st["used"], dict)):
                return {"version": 1, "used": {}}, "corrupt"
            # 文件结构完好不代表历史完整：若上次是在历史不可信时登记的，
            # 该文件只记录了「此后」的请求，之前用过什么已不可知
            if st.get("trust") == "compromised":
                return st, "compromised"
            return st, "ok"
        except (OSError, ValueError):
            return {"version": 1, "used": {}}, "corrupt"

    def _reset_state_file(self):
        """fresh_start 时清空历史，确保本次是真正的干净起点。"""
        if self.state_path and os.path.exists(self.state_path):
            try:
                os.remove(self.state_path)
            except OSError:
                pass

    def _save_state(self, state):
        """原子写回状态。失败时抛出，由调用方决定如何看待。"""
        if not self.state_path:
            return
        d = os.path.dirname(os.path.abspath(self.state_path))
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.state_path)

    def _check_identity_reuse(self, seq, request_sha256):
        """判断本次请求标识是否在【此前进程】用过。

        跨进程复用的 seq 会让「旧回应」在 P1-P4 上全部命中，
        客户端无法证明因果关系。此时必须记下，供判定段降级。

        若历史记录缺失或损坏，且调用者未声明 fresh_start，
        同样记入「归属未知」：不能当作首次查询。
        """
        state, status = self._load_state()
        self._history_status = status

        # 历史不可信的三种情形：文件缺失、文件损坏、显式关闭跟踪。
        # 都必须由调用者用 fresh_start 显式重建，否则归属未知。
        if status in ("missing", "corrupt", "compromised", "disabled") \
                and not self.fresh_start:
            self._history_unattributable = True
            self._history_detail = {
                "status": status,
                "state_file": self.state_path,
                "hint": ("历史缺失/损坏/不可信或未启用时，无法区分独立回放"
                         "与延续上次查询；确认是干净起点请显式使用 "
                         "fresh_start/--fresh-start，并重建可信历史"),
            }

        rec = state.get("used", {}).get(str(seq))
        reused = rec is not None
        self._identity_reused = reused
        if reused:
            self._reused_detail = {
                "seq": seq,
                "previous_request_sha256": rec.get("request_sha256"),
                "same_request": rec.get("request_sha256") == request_sha256,
                "previously_seen_at": rec.get("last_seen"),
            }
        return reused

    # -- 主流程 ---------------------------------------------------
    def query(self, seq, session=1, sender=MANIFOLD2_ADDRESS,
              reciver=CHASSIS_ADDRESS):
        if self._pending is not None:
            raise RuntimeError(
                "已有待决查询 seq=%s，一次只允许一个" % self._pending)
        if not (1 <= seq <= 0xFFFF):
            raise ValueError("seq 必须在 1..65535")
        if seq <= self._last_seq:
            raise RuntimeError(
                "seq 必须严格递增：上次 %d，本次 %d" % (self._last_seq, seq))

        request = build_version_request(seq, session, sender, reciver)
        req_sha = hashlib.sha256(request).hexdigest()

        # fresh_start：调用者显式声明这是「独立回放的干净起点」，
        # 先清空历史，使本次成为真正的首次查询
        if self.fresh_start:
            self._reset_state_file()

        # 跨进程归属检查必须在发出前完成：若此 seq 已被前一次进程用过，
        # 或历史缺失/损坏但未声明 fresh_start，则本次即便 P1-P4 全中
        # 也无法证明「这是回应我」
        reused = self._check_identity_reuse(seq, req_sha)

        self._pending = seq
        self._last_seq = seq

        # 立即登记，避免中途崩溃后再次复用
        if self.state_path:
            state, status0 = self._load_state()
            state.setdefault("used", {})[str(seq)] = {
                "request_sha256": req_sha,
                "last_seen": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "process_pid": os.getpid(),
            }
            # 关键：历史不可信时，把这一事实固化进文件。
            # 否则「登记一个新请求」会伪造出「历史完整」的假象，
            # 下一次查询旧 seq 就会被当成首次使用而误报成功。
            if self.fresh_start:
                state["trust"] = "trusted"
            elif self._history_unattributable or status0 == "compromised":
                state["trust"] = "compromised"
            else:
                state.setdefault("trust", "trusted")
            try:
                self._save_state(state)
            except OSError as exc:
                # 写不进去意味着下次无法判定复用，属不安全状态
                raise RuntimeError(
                    "无法写入请求标识状态文件 %s: %s；"
                    "在无状态文件的情况下无法保证跨进程归属"
                    % (self.state_path, exc))

        t_sent = time.monotonic()
        deadline = t_sent + self.timeout_ms / 1000.0

        self.transport.write(request)

        reply = None
        rejects = []
        mismatch_hit = None
        recv_bytes = 0
        silent_after_exhaust = 0

        while True:
            now = time.monotonic()
            if now >= deadline:
                break

            chunk = self.transport.read_chunk()
            if chunk:
                self._buf += chunk
                recv_bytes += len(chunk)
                arrived_ms = round((time.monotonic() - t_sent) * 1000.0, 3)
                frames, self._pos = extract_frames(self._buf, self._pos)
                for f in frames:
                    ev = {
                        "offset_in_capture": f["offset"],
                        "seq": f["seq"],
                        "sender": f["sender"],
                        "reciver": f["reciver"],
                        "pack_type": f["pack_type"],
                        "session": f["session"],
                        "cmd": f["cmd"],
                        "len": f["len"],
                        "arrived_at_ms": arrived_ms,
                    }
                    self._events.append(ev)

                    if f["pack_type"] != 1:
                        # 周期上报或其它 NOR 包
                        if f["cmd"] == CMD_PUSH_CHASSIS_INFO:
                            reason = R_PERIODIC_CHASSIS
                        elif f["cmd"] == CMD_PUSH_GIMBAL_INFO:
                            reason = R_PERIODIC_GIMBAL
                        else:
                            reason = R_OTHER
                        rejects.append(dict(ev, reason=reason))
                        continue

                    # ACK 包
                    if f["session"] != session:
                        rejects.append(dict(ev, reason=R_SESSION_MISMATCH))
                        continue
                    if f["seq"] != seq:
                        rejects.append(dict(ev, reason=R_SEQ_MISMATCH))
                        continue
                    if f["sender"] != CHASSIS_ADDRESS:
                        rejects.append(dict(ev, reason=R_SOURCE_MISMATCH))
                        mismatch_hit = ev
                        continue

                    # 四项全中
                    payload_u32 = int.from_bytes(f["payload"][:4], "little")
                    reply = dict(
                        ev,
                        found=True,
                        payload_u32=payload_u32,
                        payload_hex=hexline(f["payload"]),
                        bytes_hex=hexline(f["raw"]),
                        bytes_sha256=hashlib.sha256(f["raw"]).hexdigest(),
                    )
                    break
                if reply is not None:
                    break
                if mismatch_hit is not None:
                    break
            else:
                if self.transport.exhausted:
                    silent_after_exhaust += 1
                # 避免空转
                time.sleep(0.001)

        t_end = time.monotonic()
        self._pending = None

        elapsed_ms = round((t_end - t_sent) * 1000.0, 3)

        # -- 判定 -------------------------------------------------
        if reply is not None:
            if self._identity_reused:
                # 请求标识在本进程之前已被用过：即便 P1-P4 全中，
                # 也无法证明这条回应是回应「刚刚发出的这一帧」。
                # 该 ACK 可能来自上一次进程留下的缓冲残留。
                verdict = INCONCLUSIVE
                deadline_reason = "identity_reused_unattributable"
            elif self._history_unattributable:
                # 历史缺失或损坏，且调用者未声明干净起点：
                # 无法区分「独立回放」与「延续上次查询但历史丢了」，
                # 归属未知，不得报成功
                verdict = INCONCLUSIVE
                deadline_reason = "history_unattributable"
            else:
                verdict = PASS
                deadline_reason = "matched"
        elif mismatch_hit is not None:
            verdict = FAIL_MISMATCH
            deadline_reason = "source_mismatch"
        elif recv_bytes == 0:
            verdict = FAIL_NO_REPLY
            deadline_reason = "timeout_no_bytes"
        elif any(r["reason"] == R_SESSION_MISMATCH for r in rejects):
            verdict = FAIL_MISMATCH
            deadline_reason = "session_mismatch"
        else:
            verdict = FAIL_NO_REPLY
            deadline_reason = "timeout_only_rejected"

        # 证据不足时的保守处理：收到了数据但无法归属，且没有任何
        # 明确的不匹配证据，则降为 INCONCLUSIVE。
        if verdict == FAIL_NO_REPLY and recv_bytes > 0 and not rejects:
            verdict = INCONCLUSIVE
            deadline_reason = "unattributable_bytes"

        summary = {}
        for r in rejects:
            summary[r["reason"]] = summary.get(r["reason"], 0) + 1

        attribution = {
            "identity_reused": self._identity_reused,
            "reused_detail": self._reused_detail,
            "history_status": self._history_status,
            "history_unattributable": self._history_unattributable,
            "history_detail": self._history_detail,
            "fresh_start": self.fresh_start,
            "state_file": self.state_path,
            "basis": self._attribution_basis(),
        }

        result = {
            "client_version": CLIENT_VERSION,
            "request": {
                "seq": seq,
                "session": session,
                "sender": sender,
                "reciver": reciver,
                "cmd": hex(CMD_REPORT_VERSION),
                "bytes_hex": hexline(request),
                "bytes_sha256": hashlib.sha256(request).hexdigest(),
            },
            "reply": reply if reply is not None else {"found": False},
            "rejected_frames": rejects,
            "rejected_summary": summary,
            "recv_bytes_total": recv_bytes,
            "link_status": "alive" if recv_bytes > 0 else "dead",
            "elapsed_ms": elapsed_ms,
            "timeout_ms": self.timeout_ms,
            "deadline": {
                "basis": "request_sent_monotonic + timeout_ms",
                "sent_at_ms": 0.0,
                "expired_at_ms": round(deadline - t_sent, 3)
                                 if deadline - t_sent >= 0 else None,
                "observed_end_ms": elapsed_ms,
                "reason": deadline_reason,
            },
            "events": self._events,
            "attribution": attribution,
            "verdict": verdict,
            "exit_status": EXIT_CODES[verdict],
        }
        return result

    def reset_events(self):
        self._events = []


# ---------------------------------------------------------------- 用例驱动
def default_state_path(input_path):
    """为某份输入派生默认请求标识记录路径。

    按输入文件分桶，使得：
      * 同一份输入在不同进程里重复回放时，第二次能被识别为「标识复用」；
      * 不同输入（即便 seq 相同）互不影响，不会误伤正常用例。
    """
    import tempfile
    key = hashlib.sha256(os.path.abspath(input_path).encode("utf-8")).hexdigest()[:16]
    d = os.path.join(tempfile.gettempdir(), "rmver_state")
    return os.path.join(d, key + ".json")


def run_case(input_path, seq, case_id=None, timeout_ms=500.0,
             session=1, payload_expect=FIRMWARE_VERSION_SOURCE,
             extra_chunks=None, state_path="auto", fresh_start=False):
    """读一份输入，跑一次查询，返回结果 dict。

    state_path: "auto" = 按输入文件派生；None = 不启用持久化；
                其它字符串 = 显式指定（测试用，保证隔离）。
    fresh_start: True 表示调用者确知这是独立回放的干净起点。
                 False（默认）时，历史缺失或损坏会被判为归属未知。
    """
    if state_path == "auto":
        state_path = default_state_path(input_path)

    with open(input_path, "rb") as f:
        data = f.read()

    chunks = chunks_by_frame(data) if data else []
    if extra_chunks:
        chunks = list(extra_chunks) + chunks

    transport = FileReplayTransport(chunks, label=input_path)
    client = VersionQueryClient(transport, timeout_ms=timeout_ms,
                                state_path=state_path,
                                fresh_start=fresh_start)
    result = client.query(seq, session=session)

    result["case_id"] = case_id or input_path
    result["input_file"] = input_path
    result["input_bytes"] = len(data)
    result["input_sha256"] = hashlib.sha256(data).hexdigest()
    result["transport"] = {
        "label": transport.label,
        "chunks_served": transport.chunks_served,
        "chunks_left": transport.remaining_chunks(),
        "request_written_hex": hexline(bytes(transport.written)),
    }
    reply = result["reply"]
    result["payload_matches_source"] = (
        reply.get("payload_u32") == payload_expect if reply.get("found") else None
    )
    return result


# ---------------------------------------------------------------- CLI
def _print_summary(result):
    rid = result.get("case_id", "-")
    v = result["verdict"]
    print("[%s] verdict=%s exit=%d".strip() % (rid, v, result["exit_status"]))
    print("  input      : %d B  sha256=%s"
          % (result["input_bytes"], result["input_sha256"][:32]))
    print("  request    : seq=%d  %s"
          % (result["request"]["seq"], result["request"]["bytes_hex"]))
    print("  recv_bytes : %d   link=%s"
          % (result["recv_bytes_total"], result["link_status"]))
    print("  elapsed_ms : %.3f   timeout_ms=%.1f   reason=%s"
          % (result["elapsed_ms"], result["timeout_ms"],
             result["deadline"]["reason"]))
    att = result.get("attribution") or {}
    print("  attribution: reused=%s history=%s basis=%s"
          % (att.get("identity_reused"), att.get("history_status"),
             att.get("basis")))
    reply = result["reply"]
    if reply.get("found"):
        print("  reply      : offset=%d seq=%d sender=0x%02x payload=0x%08x"
              % (reply["offset_in_capture"], reply["seq"], reply["sender"],
                 reply["payload_u32"]))
    else:
        print("  reply      : none")
    if result["rejected_frames"]:
        print("  rejected   : %s" % result["rejected_summary"])
        for r in result["rejected_frames"]:
            print("               offset=%-4d seq=%-3d sender=0x%02x %s"
                  % (r["offset_in_capture"], r["seq"], r["sender"], r["reason"]))


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="只读固件版本查询离线入口（不打开串口）")
    ap.add_argument("--input", required=True, help="输入字节流文件")
    ap.add_argument("--seq", type=int, required=True, help="请求序号 1..65535")
    ap.add_argument("--session", type=int, default=1)
    ap.add_argument("--timeout-ms", type=float, default=500.0)
    ap.add_argument("--case-id", default=None)
    ap.add_argument("--json-out", default=None, help="结果 JSON 输出路径")
    ap.add_argument("--state-path", default="auto",
                    help="请求标识记录文件；auto=按输入文件派生，'' = 不启用")
    ap.add_argument("--fresh-start", action="store_true",
                    help="声明本次是独立回放的干净起点（会先清空历史）。"
                         "不传此参数时，历史缺失或损坏将被判为归属未知")
    ap.add_argument("--reset-state", action="store_true",
                    help="--fresh-start 的旧别名，保留兼容")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    state_path = args.state_path
    if state_path == "auto":
        state_path = default_state_path(args.input)
    elif state_path == "":
        state_path = None

    fresh_start = bool(args.fresh_start or args.reset_state)
    if fresh_start and state_path and os.path.exists(state_path):
        os.remove(state_path)

    try:
        result = run_case(
            args.input, args.seq, case_id=args.case_id,
            timeout_ms=args.timeout_ms, session=args.session,
            state_path=state_path, fresh_start=fresh_start)
    except Exception as exc:                      # noqa: BLE001
        import traceback
        err = {
            "verdict": "ERROR",
            "exit_status": EXIT_CODES["ERROR"],
            "error": "%s: %s" % (type(exc).__name__, exc),
            "traceback": traceback.format_exc(),
        }
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as f:
                json.dump(err, f, indent=2, ensure_ascii=False)
        if not args.quiet:
            print("ERROR: %s" % err["error"])
        return EXIT_CODES["ERROR"]

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
    if not args.quiet:
        _print_summary(result)
    return result["exit_status"]


if __name__ == "__main__":
    sys.exit(main())
