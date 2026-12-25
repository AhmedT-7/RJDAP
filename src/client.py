import argparse
import hashlib
import socket
import threading
import time

from .logger import get_logger
from .protocol import (
    encode_message, decode_packet, Reassembler,
    WORKER_JOIN, HEARTBEAT, TASK_DISPATCH, TASK_RESULT, ACK_RESULT, STOP
)

HEARTBEAT_INTERVAL = 1.0
JOIN_INTERVAL = 0.5
JOIN_LIMIT = 40
RESULT_RTO = 0.3
RESULT_MAX_RTO = 2.4
RESULT_RETRIES = 5
SERVER_SILENCE_LIMIT = 15.0


def solve(payload):
    start, end, target = payload.decode().split(":")
    for number in range(int(start), int(end)):
        if hashlib.sha256(str(number).encode()).hexdigest() == target:
            return number
    return -1


class Worker:
    def __init__(self, worker_id, server, log_dir=None):
        self.worker_id = worker_id
        self.server = server
        self.out = get_logger(f"worker_{worker_id}", log_dir)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(0.05)
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.reassembler = Reassembler()
        self.results = {}
        self.pending = {}
        self.joined = False
        self.last_from_server = None
        self.compute_s = 0.0
        self.tasks_computed = 0
        self.cache_hits = 0
        self.result_retransmits = 0
        self.gave_up = 0
        self.join_sent = 0
        self.started_at = None
        self.ended_at = None

    def log(self, message):
        self.out.log(message)

    def send(self, msg_type, task_id=0, attempt=1, payload=b""):
        for packet in encode_message(msg_type, task_id, self.worker_id, attempt, payload):
            self.sock.sendto(packet, self.server)

    def heartbeat_loop(self):
        while not self.stop_event.wait(HEARTBEAT_INTERVAL):
            with self.lock:
                load = len(self.pending)
            self.send(HEARTBEAT, payload=f"load={load}")
            self.log(f"SEND HEARTBEAT worker={self.worker_id} load={load}")

    def send_result(self, task_id, attempt, result, now):
        self.send(TASK_RESULT, task_id, attempt, str(result))
        with self.lock:
            self.pending[task_id] = {"attempt": attempt, "result": result, "tries": 1,
                                     "rto": RESULT_RTO, "next": now + RESULT_RTO}
        self.log(f"SEND TASK_RESULT task={task_id} attempt={attempt} result={result}")

    def retransmit_results(self, now):
        with self.lock:
            due = [(t, p) for t, p in self.pending.items() if now >= p["next"]]
        for task_id, entry in due:
            if entry["tries"] > RESULT_RETRIES:
                with self.lock:
                    self.pending.pop(task_id, None)
                self.gave_up += 1
                self.log(f"GIVE_UP TASK_RESULT task={task_id} after {RESULT_RETRIES} retransmits")
                continue
            self.send(TASK_RESULT, task_id, entry["attempt"], str(entry["result"]))
            entry["tries"] += 1
            entry["rto"] = min(RESULT_MAX_RTO, entry["rto"] * 2)
            entry["next"] = now + entry["rto"]
            self.result_retransmits += 1
            self.log(f"RETRANSMIT TASK_RESULT task={task_id} try={entry['tries']} next_rto={entry['rto']:.2f}")

    def handle(self, packet, now):
        msg_type = packet["type"]
        task_id = packet["task_id"]
        if msg_type == STOP:
            self.log(f"RECV STOP worker={self.worker_id}")
            return False
        if msg_type == HEARTBEAT:
            self.log(f"RECV HEARTBEAT worker={self.worker_id}")
            return True
        if msg_type == ACK_RESULT:
            with self.lock:
                known = self.pending.pop(task_id, None)
            self.log(f"RECV ACK_RESULT task={task_id}{'' if known else ' (already acked)'}")
            return True
        if msg_type == TASK_DISPATCH:
            attempt = packet["attempt"]
            if task_id in self.results:
                self.cache_hits += 1
                self.log(f"RECV TASK_DISPATCH task={task_id} attempt={attempt} (repeat, answering from cache)")
                self.send_result(task_id, attempt, self.results[task_id], now)
                return True
            self.log(f"RECV TASK_DISPATCH task={task_id} attempt={attempt}")
            began = time.monotonic()
            result = solve(packet["payload"])
            self.compute_s += time.monotonic() - began
            self.tasks_computed += 1
            self.results[task_id] = result
            self.send_result(task_id, attempt, result, time.monotonic())
        return True

    def run(self):
        threading.Thread(target=self.heartbeat_loop, daemon=True).start()
        next_join = 0.0
        running = True
        code = 0
        try:
            while running:
                now = time.monotonic()
                if not self.joined and now >= next_join:
                    if self.join_sent >= JOIN_LIMIT:
                        self.log("JOIN FAIL: server never answered")
                        code = 1
                        break
                    self.send(WORKER_JOIN)
                    self.join_sent += 1
                    next_join = now + JOIN_INTERVAL
                    self.log(f"SEND WORKER_JOIN worker={self.worker_id} try={self.join_sent}")
                if self.joined and now - self.last_from_server > SERVER_SILENCE_LIMIT:
                    with self.lock:
                        unacked = len(self.pending)
                    self.log(f"SERVER_SILENT: no packet for {SERVER_SILENCE_LIMIT:.0f} s, "
                             f"treating as shutdown (unacknowledged results={unacked})")
                    code = 1 if unacked else 0
                    break
                try:
                    data, address = self.sock.recvfrom(4096)
                except (socket.timeout, ConnectionResetError):
                    self.retransmit_results(time.monotonic())
                    continue
                if address != self.server:
                    continue
                try:
                    packet = decode_packet(data)
                except ValueError as error:
                    self.log(f"DROP invalid packet: {error}")
                    continue
                packet = self.reassembler.add(packet, address)
                if packet is None:
                    continue
                now = time.monotonic()
                self.last_from_server = now
                if not self.joined:
                    self.joined = True
                    self.started_at = now
                    self.log(f"JOINED worker={self.worker_id}")
                running = self.handle(packet, now)
                self.retransmit_results(time.monotonic())
        finally:
            self.ended_at = time.monotonic()
            self.stop_event.set()
            self.sock.close()
            self.report()
        return code

    def report(self):
        active = (self.ended_at - self.started_at) if self.started_at else 0.0
        metrics = {
            "worker_id": self.worker_id,
            "tasks_computed": self.tasks_computed,
            "cache_hits": self.cache_hits,
            "result_retransmits": self.result_retransmits,
            "results_given_up": self.gave_up,
            "join_attempts": self.join_sent,
            "active_time_ms": round(active * 1000, 1),
            "compute_time_ms": round(self.compute_s * 1000, 1),
            "worker_idle_time_ms": round(max(0.0, active - self.compute_s) * 1000, 1),
        }
        for key, value in metrics.items():
            self.log(f"METRIC {key}={value}")
        self.out.write_metrics(f"worker_{self.worker_id}_metrics.csv", metrics)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("worker_id", type=int)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--log-dir", default=None)
    args = parser.parse_args()
    worker = Worker(args.worker_id, (args.host, args.port), args.log_dir)
    raise SystemExit(worker.run())


if __name__ == "__main__":
    main()
