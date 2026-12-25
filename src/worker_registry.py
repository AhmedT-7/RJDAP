class WorkerInfo:
    def __init__(self, worker_id, address, now):
        self.worker_id = worker_id
        self.address = address
        self.joined_at = now
        self.last_seen = now
        self.alive = True
        self.load_hint = 0
        self.suspect = False
        self.tasks = set()
        self.tasks_done = 0


class WorkerRegistry:
    def __init__(self, dead_after=3.0):
        self.dead_after = dead_after
        self.workers = {}

    def register(self, worker_id, address, now):
        worker = self.workers.get(worker_id)
        if worker is None:
            self.workers[worker_id] = WorkerInfo(worker_id, address, now)
            return "new"
        worker.address = address
        worker.last_seen = now
        worker.suspect = False
        revived = not worker.alive
        worker.alive = True
        return "revived" if revived else "known"

    def get(self, worker_id):
        return self.workers.get(worker_id)

    def owns(self, worker_id, address):
        worker = self.workers.get(worker_id)
        return worker is not None and worker.address == address

    def seen(self, worker_id, now, load_hint=None):
        worker = self.workers[worker_id]
        worker.last_seen = now
        worker.suspect = False
        if load_hint is not None:
            worker.load_hint = load_hint
        if not worker.alive:
            worker.alive = True
            return True
        return False

    def is_alive(self, worker_id):
        worker = self.workers.get(worker_id)
        return worker is not None and worker.alive

    def newly_dead(self, now):
        dead = []
        for worker in self.workers.values():
            if worker.alive and now - worker.last_seen > self.dead_after:
                worker.alive = False
                worker.tasks.clear()
                dead.append(worker)
        return dead

    def available_workers(self, window=1):
        free = [w for w in self.workers.values() if w.alive and not w.suspect and len(w.tasks) < window]
        return sorted(free, key=lambda w: (len(w.tasks), w.load_hint, w.worker_id))

    def alive_count(self):
        return sum(1 for w in self.workers.values() if w.alive)

    def __len__(self):
        return len(self.workers)

    def __iter__(self):
        return iter(self.workers.values())
