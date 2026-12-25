import argparse
import socket
import time

from .logger import get_logger
from .protocol import (
    encode_message, decode_packet, Reassembler, NAMES,
    WORKER_JOIN, HEARTBEAT, TASK_DISPATCH, TASK_RESULT, ACK_RESULT, STOP
)
from .task_manager import TaskManager
from .worker_registry import WorkerRegistry

HOST = "127.0.0.1"
PORT = 5000
STOP_REPEATS = 5


def parse_load(payload):
    try:
        text = payload.decode()
        return int(text.split("=", 1)[1]) if text.startswith("load=") else None
    except (UnicodeDecodeError, ValueError, IndexError):
        return None


class Server:
    def __init__(self, args):
        self.args = args
        self.out = get_logger("server", args.log_dir)
        self.manager = TaskManager(total=args.tasks, seed=args.seed, initial_rto=args.initial_rto,
                                   min_rto=args.min_rto, retry_budget=args.retry_budget,
                                   adaptive=args.timer == "adaptive")
        self.registry = WorkerRegistry(dead_after=args.dead_after)
        self.reassembler = Reassembler()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((args.host, args.port))
        self.sock.settimeout(0.02)
        self.started_at = None
        self.finished_at = None
        self.packets_in = 0
        self.packets_out = 0
        self.dropped_invalid = 0
        self.dead_events = 0

    def log(self, message):
        self.out.log(message)

    def send(self, msg_type, worker, task_id=0, attempt=1, payload=b""):
        for packet in encode_message(msg_type, task_id, worker.worker_id, attempt, payload):
            self.sock.sendto(packet, worker.address)
            self.packets_out += 1

    def dispatch(self, worker, task, now, resend=False):
        worker.tasks.add(task.task_id)
        self.send(TASK_DISPATCH, worker, task.task_id, task.attempt, task.payload())
        kind = "RESEND" if resend else "SEND"
        self.log(f"{kind} TASK_DISPATCH task={task.task_id} worker={worker.worker_id} "
                 f"attempt={task.attempt} rto={self.manager.timer(worker.worker_id).rto:.3f}")

    def fill_workers(self, now):
        if self.started_at is None:
            return
        while True:
            free = self.registry.available_workers(self.args.window)
            task = self.manager.peek()
            if not free or task is None:
                return
            previous = task.history[-1] if task.history else None
            choice = next((w for w in free if w.worker_id != previous), free[0])
            self.dispatch(choice, self.manager.next_task(choice.worker_id, now), now)

    def handle(self, data, address, now):
        self.packets_in += 1
        try:
            packet = decode_packet(data)
        except ValueError as error:
            self.dropped_invalid += 1
            self.log(f"DROP invalid packet from={address}: {error}")
            return
        packet = self.reassembler.add(packet, address, now)
        if packet is None:
            return
        msg_type = packet["type"]
        worker_id = packet["worker_id"]

        if msg_type == WORKER_JOIN:
            status = self.registry.register(worker_id, address, now)
            self.log(f"RECV WORKER_JOIN worker={worker_id} status={status}")
            if status == "revived":
                self.log(f"WORKER_REVIVED worker={worker_id}")
            return

        if not self.registry.owns(worker_id, address):
            self.log(f"DROP {NAMES[msg_type]} from unregistered worker={worker_id}")
            return

        worker = self.registry.get(worker_id)
        load = parse_load(packet["payload"]) if msg_type == HEARTBEAT else None
        if self.registry.seen(worker_id, now, load):
            self.log(f"WORKER_REVIVED worker={worker_id}")

        if msg_type == HEARTBEAT:
            self.log(f"RECV HEARTBEAT worker={worker_id} load={worker.load_hint}")
            self.send(HEARTBEAT, worker, payload="alive")
            self.log(f"SEND HEARTBEAT worker={worker_id}")
            return

        if msg_type != TASK_RESULT:
            return

        task_id = packet["task_id"]
        try:
            result = int(packet["payload"].decode())
        except ValueError:
            self.dropped_invalid += 1
            return

        status = self.manager.complete(task_id, worker_id, result, now)
        self.log(f"RECV TASK_RESULT task={task_id} worker={worker_id} attempt={packet['attempt']} status={status}")
        if status in ("accepted", "duplicate"):
            self.send(ACK_RESULT, worker, task_id, packet["attempt"])
            self.log(f"SEND ACK_RESULT task={task_id} worker={worker_id}")
            if status == "accepted":
                worker.tasks_done += 1
                self.finished_at = now
            for holder in self.registry:
                holder.tasks.discard(task_id)

    def check_workers(self, now):
        for worker in self.registry.newly_dead(now):
            self.dead_events += 1
            lost = self.manager.worker_lost(worker.worker_id)
            self.log(f"WORKER_DEAD worker={worker.worker_id} silent_for={now - worker.last_seen:.2f}s "
                     f"requeued={[t.task_id for t in lost]}")

    def check_tasks(self, now):
        for action, task in self.manager.check_timeouts(now, self.registry.is_alive):
            worker = self.registry.get(task.worker)
            if action == "resend":
                self.log(f"TIMEOUT task={task.task_id} worker={task.worker} -> resend")
                self.dispatch(worker, task, now, resend=True)
            elif action == "reassign":
                self.log(f"TIMEOUT task={task.task_id} worker={task.worker} -> reassign, worker marked suspect")
                if worker:
                    worker.suspect = True
                    worker.tasks.discard(task.task_id)
            else:
                self.log(f"FAILED task={task.task_id} retry budget exhausted")
                if worker:
                    worker.tasks.discard(task.task_id)

    def run(self):
        self.log(f"RJDAP server started on {self.args.host}:{self.args.port} "
                 f"tasks={self.args.tasks} workers={self.args.workers} seed={self.args.seed} "
                 f"window={self.args.window} timer={self.args.timer}")
        deadline = time.monotonic() + self.args.max_runtime
        last_status = 0.0
        while not self.manager.finished():
            now = time.monotonic()
            if now > deadline:
                self.log("RUN FAIL: max runtime exceeded")
                break
            try:
                data, address = self.sock.recvfrom(4096)
                self.handle(data, address, time.monotonic())
            except (socket.timeout, ConnectionResetError):
                pass
            now = time.monotonic()
            if self.started_at is None and self.registry.alive_count() >= self.args.workers:
                self.started_at = now
                self.log(f"All {self.args.workers} workers registered, dispatch starts")
            if self.started_at is not None:
                self.check_workers(now)
                self.check_tasks(now)
                self.fill_workers(now)
                if now - last_status > 1.0:
                    last_status = now
                    self.log(f"STATUS completed={self.manager.completed()} alive={self.registry.alive_count()}")
        return self.shutdown()

    def shutdown(self):
        for _ in range(STOP_REPEATS):
            for worker in self.registry:
                self.send(STOP, worker)
                self.log(f"SEND STOP worker={worker.worker_id}")
            time.sleep(0.05)
        stats = self.manager.stats()
        elapsed = (self.finished_at or time.monotonic()) - (self.started_at or time.monotonic())
        metrics = {
            "total_completion_time_s": round(elapsed, 4),
            **stats,
            "workers_registered": len(self.registry),
            "worker_dead_events": self.dead_events,
            "packets_in": self.packets_in,
            "packets_out": self.packets_out,
            "invalid_packets_dropped": self.dropped_invalid,
        }
        for key, value in metrics.items():
            self.log(f"METRIC {key}={value}")
        self.out.write_metrics("server_metrics.csv", metrics)
        self.out.write_csv("tasks.csv", ["task_id", "state", "completed_by", "attempts",
                                         "worker_history", "reassigned", "latency_ms"],
                           self.manager.task_rows())
        ok = stats["completed"] == self.args.tasks and stats["failed"] == 0
        self.log(f"RESULT {'PASS' if ok else 'FAIL'} completed={stats['completed']}/{self.args.tasks} "
                 f"duplicates_counted=0 duplicate_results_dropped={stats['duplicate_results_dropped']}")
        self.sock.close()
        return ok


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--tasks", type=int, default=1000)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--initial-rto", type=float, default=1.0)
    parser.add_argument("--min-rto", type=float, default=0.2)
    parser.add_argument("--retry-budget", type=int, default=8)
    parser.add_argument("--window", type=int, default=1)
    parser.add_argument("--timer", choices=["adaptive", "fixed"], default="adaptive")
    parser.add_argument("--dead-after", type=float, default=3.0)
    parser.add_argument("--max-runtime", type=float, default=300.0)
    parser.add_argument("--log-dir", default=None)
    args = parser.parse_args()
    server = Server(args)
    raise SystemExit(0 if server.run() else 1)


if __name__ == "__main__":
    main()
