import hashlib
import random
from collections import deque

RANGE_SIZE = 20000

PENDING = "PENDING"
ASSIGNED = "ASSIGNED"
DONE = "DONE"
FAILED = "FAILED"


def hash_number(number):
    return hashlib.sha256(str(number).encode()).hexdigest()


class RetransmissionTimer:
    def __init__(self, initial, minimum, maximum, adaptive=True):
        self.adaptive = adaptive
        self.srtt = None
        self.rttvar = None
        self.rto = initial if adaptive else minimum
        self.minimum = minimum
        self.maximum = maximum

    def sample(self, rtt):
        if not self.adaptive:
            return
        if self.srtt is None:
            self.srtt = rtt
            self.rttvar = rtt / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - rtt)
            self.srtt = 0.875 * self.srtt + 0.125 * rtt
        self.rto = min(self.maximum, max(self.minimum, self.srtt + 4 * self.rttvar))

    def backoff(self):
        if self.adaptive:
            self.rto = min(self.maximum, self.rto * 2)


class Task:
    def __init__(self, task_id, start, end, target, secret):
        self.task_id = task_id
        self.start = start
        self.end = end
        self.target = target
        self.secret = secret
        self.state = PENDING
        self.worker = None
        self.attempt = 0
        self.same_worker_retries = 0
        self.timed_out = False
        self.sent_at = 0.0
        self.first_sent_at = None
        self.deadline = 0.0
        self.completed_at = None
        self.completed_by = None
        self.history = []

    def payload(self):
        return f"{self.start}:{self.end}:{self.target}"


class TaskManager:
    def __init__(self, total=1000, seed=17, initial_rto=1.0, min_rto=0.2, max_rto=4.0,
                 retry_budget=8, same_worker_retries=1, adaptive=True):
        rng = random.Random(seed)
        self.tasks = {}
        for task_id in range(1, total + 1):
            start = (task_id - 1) * RANGE_SIZE
            secret = start + rng.randrange(RANGE_SIZE)
            self.tasks[task_id] = Task(task_id, start, start + RANGE_SIZE, hash_number(secret), secret)
        self.queue = deque(range(1, total + 1))
        self.total = total
        self.initial_rto = initial_rto
        self.min_rto = min_rto
        self.max_rto = max_rto
        self.retry_budget = retry_budget
        self.same_worker_retries = same_worker_retries
        self.adaptive = adaptive
        self.timers = {}
        self.reassigned_tasks = set()
        self.reassignment_events = 0
        self.dispatch_retransmits = 0
        self.duplicate_results_dropped = 0
        self.invalid_results = 0
        self.late_results_accepted = 0

    def timer(self, worker_id):
        if worker_id not in self.timers:
            self.timers[worker_id] = RetransmissionTimer(
                self.initial_rto, self.min_rto, self.max_rto, self.adaptive)
        return self.timers[worker_id]

    def peek(self):
        while self.queue and self.tasks[self.queue[0]].state != PENDING:
            self.queue.popleft()
        return self.tasks[self.queue[0]] if self.queue else None

    def next_task(self, worker_id, now):
        while self.queue:
            task = self.tasks[self.queue.popleft()]
            if task.state == PENDING:
                self._assign(task, worker_id, now)
                return task
        return None

    def _assign(self, task, worker_id, now):
        if task.history and task.history[-1] != worker_id:
            self.reassigned_tasks.add(task.task_id)
            self.reassignment_events += 1
        task.state = ASSIGNED
        task.worker = worker_id
        task.attempt += 1
        task.same_worker_retries = 0
        task.sent_at = now
        if task.first_sent_at is None:
            task.first_sent_at = now
        task.deadline = now + self.timer(worker_id).rto
        task.history.append(worker_id)

    def complete(self, task_id, worker_id, result, now):
        task = self.tasks.get(task_id)
        if task is None:
            return "unknown"
        if task.state == DONE:
            self.duplicate_results_dropped += 1
            return "duplicate"
        if result != task.secret:
            self.invalid_results += 1
            return "invalid"
        if task.state == ASSIGNED and task.worker == worker_id and not task.timed_out:
            self.timer(worker_id).sample(now - task.sent_at)
        if task.worker != worker_id:
            self.late_results_accepted += 1
        task.state = DONE
        task.completed_at = now
        task.completed_by = worker_id
        return "accepted"

    def check_timeouts(self, now, is_alive):
        actions = []
        for task in self.tasks.values():
            if task.state != ASSIGNED or now < task.deadline:
                continue
            task.timed_out = True
            self.timer(task.worker).backoff()
            if task.attempt >= self.retry_budget:
                task.state = FAILED
                actions.append(("failed", task))
            elif is_alive(task.worker) and task.same_worker_retries < self.same_worker_retries:
                task.same_worker_retries += 1
                task.attempt += 1
                task.sent_at = now
                task.deadline = now + self.timer(task.worker).rto
                self.dispatch_retransmits += 1
                actions.append(("resend", task))
            else:
                actions.append(("reassign", task))
                self._requeue(task)
        return actions

    def worker_lost(self, worker_id):
        lost = []
        for task in self.tasks.values():
            if task.state == ASSIGNED and task.worker == worker_id:
                self._requeue(task)
                lost.append(task)
        self.timers.pop(worker_id, None)
        return lost

    def _requeue(self, task):
        task.state = PENDING
        self.queue.appendleft(task.task_id)

    def finished(self):
        return all(t.state in (DONE, FAILED) for t in self.tasks.values())

    def completed(self):
        return sum(1 for t in self.tasks.values() if t.state == DONE)

    def failed(self):
        return sum(1 for t in self.tasks.values() if t.state == FAILED)

    def stats(self):
        return {
            "completed": self.completed(),
            "failed": self.failed(),
            "reassigned_task_count": len(self.reassigned_tasks),
            "reassignment_events": self.reassignment_events,
            "dispatch_retransmits": self.dispatch_retransmits,
            "duplicate_results_dropped": self.duplicate_results_dropped,
            "invalid_results": self.invalid_results,
            "late_results_accepted": self.late_results_accepted,
        }

    def task_rows(self):
        rows = []
        for t in self.tasks.values():
            rows.append([
                t.task_id, t.state, t.completed_by or "", t.attempt,
                "|".join(str(w) for w in t.history),
                int(t.task_id in self.reassigned_tasks),
                round((t.completed_at - t.first_sent_at) * 1000, 3) if t.completed_at and t.first_sent_at else "",
            ])
        return rows
