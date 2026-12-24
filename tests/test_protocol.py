import socket
import threading
import unittest

from src.protocol import (
    encode_packet, decode_packet, encode_message, Reassembler, HEADER_SIZE, MAX_PAYLOAD,
    WORKER_JOIN, TASK_DISPATCH, TASK_RESULT
)
from src.task_manager import TaskManager, RetransmissionTimer, hash_number, DONE, FAILED, PENDING
from src.worker_registry import WorkerRegistry
from src.client import solve


class TestHeader(unittest.TestCase):
    def test_header_size(self):
        self.assertEqual(HEADER_SIZE, 20)

    def test_roundtrip(self):
        packet = decode_packet(encode_packet(TASK_DISPATCH, task_id=10, worker_id=3, attempt=2, payload="10"))
        self.assertEqual((packet["type"], packet["task_id"], packet["worker_id"], packet["attempt"]),
                         (TASK_DISPATCH, 10, 3, 2))
        self.assertEqual((packet["frag_index"], packet["frag_count"], packet["payload"]), (0, 1, b"10"))

    def test_corrupted_payload(self):
        data = bytearray(encode_packet(TASK_RESULT, task_id=1, payload="100"))
        data[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            decode_packet(bytes(data))

    def test_bad_magic(self):
        with self.assertRaises(ValueError):
            decode_packet(b"XX" + encode_packet(WORKER_JOIN)[2:])

    def test_old_version_rejected(self):
        data = bytearray(encode_packet(WORKER_JOIN))
        data[2] = 1
        with self.assertRaises(ValueError):
            decode_packet(bytes(data))

    def test_short_packet(self):
        with self.assertRaises(ValueError):
            decode_packet(b"RJ")

    def test_length_mismatch(self):
        with self.assertRaises(ValueError):
            decode_packet(encode_packet(TASK_RESULT, payload="100") + b"x")

    def test_payload_too_large_for_one_packet(self):
        with self.assertRaises(ValueError):
            encode_packet(TASK_RESULT, payload=b"x" * (MAX_PAYLOAD + 1))


class TestFragmentation(unittest.TestCase):
    def test_small_message_is_one_packet(self):
        self.assertEqual(len(encode_message(TASK_RESULT, 1, 1, 1, "17104")), 1)

    def test_split_and_reassemble(self):
        payload = bytes(range(256)) * 6
        packets = encode_message(TASK_DISPATCH, 7, 2, 1, payload)
        self.assertEqual(len(packets), 3)
        self.assertTrue(all(len(p) <= HEADER_SIZE + MAX_PAYLOAD for p in packets))
        reassembler = Reassembler()
        results = [reassembler.add(decode_packet(p), "a", now=0.0) for p in reversed(packets)]
        self.assertIsNone(results[0])
        self.assertEqual(results[-1]["payload"], payload)
        self.assertEqual(reassembler.pending(), 0)

    def test_missing_fragment_expires(self):
        packets = encode_message(TASK_DISPATCH, 7, 2, 1, b"y" * 1200)
        reassembler = Reassembler(timeout=1.0)
        reassembler.add(decode_packet(packets[0]), "a", now=0.0)
        self.assertEqual(reassembler.pending(), 1)
        reassembler.expire(now=2.0)
        self.assertEqual(reassembler.pending(), 0)

    def test_fragmented_message_over_real_udp(self):
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(2)
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        payload = b"".join(str(n).encode() + b"," for n in range(400))
        for packet in encode_message(TASK_RESULT, 9, 1, 1, payload):
            sender.sendto(packet, receiver.getsockname())
        reassembler = Reassembler()
        whole = None
        while whole is None:
            data, address = receiver.recvfrom(4096)
            whole = reassembler.add(decode_packet(data), address)
        self.assertEqual(whole["payload"], payload)
        sender.close()
        receiver.close()


class TestTaskManager(unittest.TestCase):
    def setUp(self):
        self.manager = TaskManager(total=4, initial_rto=0.5, min_rto=0.2, retry_budget=4)

    def secret(self, task):
        return self.manager.tasks[task.task_id].secret

    def test_worker_solves_task(self):
        task = self.manager.next_task(1, 0.0)
        self.assertEqual(solve(task.payload().encode()), self.secret(task))

    def test_same_seed_same_tasks(self):
        a, b = TaskManager(total=5), TaskManager(total=5)
        self.assertEqual([t.target for t in a.tasks.values()], [t.target for t in b.tasks.values()])
        self.assertEqual(hash_number(a.tasks[1].secret), a.tasks[1].target)

    def test_duplicate_result_dropped(self):
        task = self.manager.next_task(1, 0.0)
        self.assertEqual(self.manager.complete(task.task_id, 1, self.secret(task), 0.1), "accepted")
        self.assertEqual(self.manager.complete(task.task_id, 1, self.secret(task), 0.4), "duplicate")
        self.assertEqual(self.manager.duplicate_results_dropped, 1)
        self.assertEqual(self.manager.completed(), 1)

    def test_wrong_result_rejected(self):
        task = self.manager.next_task(1, 0.0)
        self.assertEqual(self.manager.complete(task.task_id, 1, -1, 0.1), "invalid")
        self.assertNotEqual(task.state, DONE)

    def test_timeout_resends_then_reassigns(self):
        task = self.manager.next_task(1, 0.0)
        actions = self.manager.check_timeouts(0.6, lambda w: True)
        self.assertEqual(actions, [("resend", task)])
        self.assertEqual(task.attempt, 2)
        actions = self.manager.check_timeouts(5.0, lambda w: True)
        self.assertEqual(actions, [("reassign", task)])
        self.assertEqual(task.state, PENDING)
        again = self.manager.next_task(2, 5.0)
        self.assertIs(again, task)
        self.assertEqual(self.manager.stats()["reassigned_task_count"], 1)

    def test_dead_worker_reassigns_immediately(self):
        task = self.manager.next_task(1, 0.0)
        self.assertEqual(self.manager.check_timeouts(0.6, lambda w: False), [("reassign", task)])

    def test_late_result_after_reassignment_counted_once(self):
        task = self.manager.next_task(1, 0.0)
        self.manager.check_timeouts(0.6, lambda w: False)
        self.manager.next_task(2, 0.6)
        self.assertEqual(self.manager.complete(task.task_id, 1, self.secret(task), 0.7), "accepted")
        self.assertEqual(self.manager.complete(task.task_id, 2, self.secret(task), 0.8), "duplicate")
        self.assertEqual(self.manager.completed(), 1)

    def test_retry_budget(self):
        task = self.manager.next_task(1, 0.0)
        now = 0.0
        while task.state not in (FAILED,):
            now += 10
            self.manager.check_timeouts(now, lambda w: True)
            if task.state == PENDING:
                self.manager.next_task(1, now)
        self.assertEqual(task.attempt, 4)
        self.assertEqual(self.manager.failed(), 1)

    def test_worker_lost(self):
        task = self.manager.next_task(1, 0.0)
        self.assertEqual(self.manager.worker_lost(1), [task])
        self.assertEqual(task.state, PENDING)

    def test_finished(self):
        now = 0.0
        while not self.manager.finished():
            task = self.manager.next_task(1, now)
            self.manager.complete(task.task_id, 1, self.secret(task), now + 0.01)
            now += 0.02
        self.assertEqual(self.manager.completed(), 4)


class TestTimer(unittest.TestCase):
    def test_rto_tracks_rtt_and_clamps(self):
        timer = RetransmissionTimer(1.0, 0.2, 4.0)
        for _ in range(20):
            timer.sample(0.01)
        self.assertAlmostEqual(timer.rto, 0.2)
        for _ in range(20):
            timer.sample(0.16)
        self.assertGreater(timer.rto, 0.16)
        self.assertLess(timer.rto, 0.4)

    def test_fixed_timer_never_changes(self):
        timer = RetransmissionTimer(1.0, 0.2, 4.0, adaptive=False)
        timer.sample(0.5)
        timer.backoff()
        self.assertEqual(timer.rto, 0.2)

    def test_backoff_doubles_up_to_max(self):
        timer = RetransmissionTimer(1.0, 0.2, 4.0)
        timer.backoff()
        timer.backoff()
        timer.backoff()
        self.assertEqual(timer.rto, 4.0)


class TestRegistry(unittest.TestCase):
    def test_heartbeat_timeout_and_revival(self):
        registry = WorkerRegistry(dead_after=3.0)
        registry.register(1, ("127.0.0.1", 1), 0.0)
        registry.register(2, ("127.0.0.1", 2), 0.0)
        registry.seen(2, 2.5, load_hint=0)
        dead = registry.newly_dead(3.5)
        self.assertEqual([w.worker_id for w in dead], [1])
        self.assertTrue(registry.seen(1, 4.0))
        self.assertTrue(registry.is_alive(1))

    def test_load_hint_orders_idle_workers(self):
        registry = WorkerRegistry()
        for wid in (1, 2, 3):
            registry.register(wid, ("127.0.0.1", wid), 0.0)
        registry.seen(1, 0.1, load_hint=2)
        registry.seen(2, 0.1, load_hint=0)
        registry.seen(3, 0.1, load_hint=1)
        self.assertEqual([w.worker_id for w in registry.available_workers()], [2, 3, 1])

    def test_window_limits_outstanding_tasks(self):
        registry = WorkerRegistry()
        for wid in (1, 2):
            registry.register(wid, ("127.0.0.1", wid), 0.0)
        registry.get(1).tasks.update({10, 11})
        registry.get(2).tasks.add(12)
        self.assertEqual([w.worker_id for w in registry.available_workers(1)], [])
        self.assertEqual([w.worker_id for w in registry.available_workers(2)], [2])
        self.assertEqual([w.worker_id for w in registry.available_workers(3)], [2, 1])

    def test_suspect_worker_not_given_tasks(self):
        registry = WorkerRegistry()
        registry.register(1, ("127.0.0.1", 1), 0.0)
        registry.get(1).suspect = True
        self.assertEqual(registry.available_workers(), [])
        registry.seen(1, 0.5)
        self.assertEqual([w.worker_id for w in registry.available_workers()], [1])


if __name__ == "__main__":
    unittest.main()
