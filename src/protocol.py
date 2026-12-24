import struct
import time
import zlib

MAGIC = b"RJ"
VERSION = 2

WORKER_JOIN = 1
HEARTBEAT = 2
TASK_DISPATCH = 3
TASK_RESULT = 4
ACK_RESULT = 5
STOP = 6

NAMES = {
    WORKER_JOIN: "WORKER_JOIN",
    HEARTBEAT: "HEARTBEAT",
    TASK_DISPATCH: "TASK_DISPATCH",
    TASK_RESULT: "TASK_RESULT",
    ACK_RESULT: "ACK_RESULT",
    STOP: "STOP",
}

FORMAT = "!2sBBIHHHBBI"
HEADER_SIZE = struct.calcsize(FORMAT)
MAX_PAYLOAD = 512
MAX_FRAGMENTS = 255
REASSEMBLY_TIMEOUT = 2.0


def encode_packet(msg_type, task_id=0, worker_id=0, attempt=1,
                  payload=b"", frag_index=0, frag_count=1):
    if isinstance(payload, str):
        payload = payload.encode()
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("Payload exceeds 512 bytes")
    if not 1 <= frag_count <= MAX_FRAGMENTS or not 0 <= frag_index < frag_count:
        raise ValueError("Invalid fragment fields")
    header = struct.pack(
        FORMAT, MAGIC, VERSION, msg_type, task_id, worker_id, attempt,
        len(payload), frag_index, frag_count, zlib.crc32(payload)
    )
    return header + payload


def decode_packet(data):
    if len(data) < HEADER_SIZE:
        raise ValueError("Packet too short")
    (magic, version, msg_type, task_id, worker_id, attempt,
     length, frag_index, frag_count, checksum) = struct.unpack(FORMAT, data[:HEADER_SIZE])
    payload = data[HEADER_SIZE:]
    if magic != MAGIC or version != VERSION:
        raise ValueError("Invalid protocol")
    if msg_type not in NAMES:
        raise ValueError("Unknown message type")
    if length != len(payload) or length > MAX_PAYLOAD:
        raise ValueError("Invalid payload length")
    if frag_count == 0 or frag_index >= frag_count:
        raise ValueError("Invalid fragment fields")
    if zlib.crc32(payload) != checksum:
        raise ValueError("Checksum mismatch")
    return {
        "type": msg_type,
        "task_id": task_id,
        "worker_id": worker_id,
        "attempt": attempt,
        "frag_index": frag_index,
        "frag_count": frag_count,
        "payload": payload,
    }


def encode_message(msg_type, task_id=0, worker_id=0, attempt=1, payload=b""):
    if isinstance(payload, str):
        payload = payload.encode()
    chunks = [payload[i:i + MAX_PAYLOAD] for i in range(0, len(payload), MAX_PAYLOAD)] or [b""]
    if len(chunks) > MAX_FRAGMENTS:
        raise ValueError("Message too large")
    return [
        encode_packet(msg_type, task_id, worker_id, attempt, chunk, index, len(chunks))
        for index, chunk in enumerate(chunks)
    ]


class Reassembler:
    def __init__(self, timeout=REASSEMBLY_TIMEOUT):
        self.timeout = timeout
        self.buffers = {}

    def add(self, packet, source=None, now=None):
        if packet["frag_count"] == 1:
            return packet
        now = time.monotonic() if now is None else now
        self.expire(now)
        key = (source, packet["type"], packet["task_id"], packet["worker_id"], packet["attempt"])
        entry = self.buffers.setdefault(key, {"count": packet["frag_count"], "parts": {}, "time": now})
        if entry["count"] != packet["frag_count"]:
            del self.buffers[key]
            return None
        entry["parts"][packet["frag_index"]] = packet["payload"]
        if len(entry["parts"]) < entry["count"]:
            return None
        del self.buffers[key]
        whole = dict(packet)
        whole["payload"] = b"".join(entry["parts"][i] for i in range(entry["count"]))
        whole["frag_index"] = 0
        whole["frag_count"] = 1
        return whole

    def expire(self, now):
        for key in [k for k, v in self.buffers.items() if now - v["time"] > self.timeout]:
            del self.buffers[key]

    def pending(self):
        return len(self.buffers)
