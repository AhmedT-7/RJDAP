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


def encode_packet(msg_type, task_id=0, worker_id=0,
                  attempt=1, payload=b"",
                  frag_index=0, frag_count=1):

    if isinstance(payload, str):
        payload = payload.encode()

    payload_length = len(payload)

    if payload_length > MAX_PAYLOAD:
        raise ValueError("Payload exceeds 512 bytes")

    if not (1 <= frag_count and frag_count <= MAX_FRAGMENTS):
        raise ValueError("Invalid fragment fields")

    if not (0 <= frag_index and frag_index < frag_count):
        raise ValueError("Invalid fragment fields")

    checksum = zlib.crc32(payload)

    header = struct.pack(
        FORMAT, MAGIC, VERSION, msg_type, task_id,
        worker_id, attempt, payload_length,
        frag_index, frag_count, checksum
    )

    packet = header + payload
    return packet


def decode_packet(data):

    if len(data) < HEADER_SIZE:
        raise ValueError("Packet too short")

    header = data[:HEADER_SIZE]
    payload = data[HEADER_SIZE:]

    fields = struct.unpack(FORMAT, header)

    magic = fields[0]
    version = fields[1]
    msg_type = fields[2]
    task_id = fields[3]
    worker_id = fields[4]
    attempt = fields[5]
    length = fields[6]
    frag_index = fields[7]
    frag_count = fields[8]
    checksum = fields[9]

    if magic != MAGIC or version != VERSION:
        raise ValueError("Invalid protocol")

    if msg_type not in NAMES:
        raise ValueError("Unknown message type")

    if length != len(payload) or length > MAX_PAYLOAD:
        raise ValueError("Invalid payload length")

    if frag_count == 0 or frag_index >= frag_count:
        raise ValueError("Invalid fragment fields")

    calculated_checksum = zlib.crc32(payload)

    if calculated_checksum != checksum:
        raise ValueError("Checksum mismatch")

    packet = {
        "type": msg_type,
        "task_id": task_id,
        "worker_id": worker_id,
        "attempt": attempt,
        "frag_index": frag_index,
        "frag_count": frag_count,
        "payload": payload,
    }

    return packet


def encode_message(msg_type, task_id=0, worker_id=0,
                   attempt=1, payload=b""):

    if isinstance(payload, str):
        payload = payload.encode()

    chunks = []

    for i in range(0, len(payload), MAX_PAYLOAD):
        chunk = payload[i:i + MAX_PAYLOAD]
        chunks.append(chunk)

    if len(chunks) == 0:
        chunks.append(b"")

    frag_count = len(chunks)

    if frag_count > MAX_FRAGMENTS:
        raise ValueError("Message too large")

    packets = []

    for index in range(len(chunks)):
        chunk = chunks[index]

        packet = encode_packet(
            msg_type, task_id, worker_id, attempt,
            chunk, index, frag_count
        )

        packets.append(packet)

    return packets


class Reassembler:

    def __init__(self, timeout=REASSEMBLY_TIMEOUT):
        self.timeout = timeout
        self.buffers = {}

    def add(self, packet, source=None, now=None):

        if packet["frag_count"] == 1:
            return packet

        if now is None:
            now = time.monotonic()

        self.expire(now)

        key = (
            source,
            packet["type"],
            packet["task_id"],
            packet["worker_id"],
            packet["attempt"]
        )

        if key not in self.buffers:
            self.buffers[key] = {
                "count": packet["frag_count"],
                "parts": {},
                "time": now
            }

        entry = self.buffers[key]

        if entry["count"] != packet["frag_count"]:
            del self.buffers[key]
            return None

        index = packet["frag_index"]
        entry["parts"][index] = packet["payload"]

        if len(entry["parts"]) < entry["count"]:
            return None

        del self.buffers[key]

        whole = dict(packet)

        ordered_parts = []

        for i in range(entry["count"]):
            part = entry["parts"][i]
            ordered_parts.append(part)

        whole["payload"] = b"".join(ordered_parts)
        whole["frag_index"] = 0
        whole["frag_count"] = 1

        return whole

    def expire(self, now):

        expired_keys = []

        for key in self.buffers:
            entry = self.buffers[key]
            elapsed = now - entry["time"]

            if elapsed > self.timeout:
                expired_keys.append(key)

        for key in expired_keys:
            del self.buffers[key]

    def pending(self):
        return len(self.buffers)
