import argparse
import csv
import datetime
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = 5000


def loss(percent):
    return [["qdisc", "add", "dev", "lo", "root", "netem", "loss", f"{percent}%"]]


def server_delay(ms):
    return [
        ["qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio"],
        ["qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:", "netem", "delay", f"{ms}ms"],
        ["filter", "add", "dev", "lo", "parent", "1:0", "protocol", "ip", "prio", "1",
         "u32", "match", "ip", "sport", str(PORT), "0xffff", "flowid", "1:3"],
    ]


CONFIGS = {
    "baseline": {},
    "crash": {"crash": True},
    "loss": {"netem": loss(10)},
    "delay": {"netem": server_delay(150)},
    "loss_2": {"netem": loss(2)},
    "loss_5": {"netem": loss(5)},
    "loss_15": {"netem": loss(15)},
    "loss_20": {"netem": loss(20)},
    "loss_window2": {"netem": loss(10), "window": 2},
    "loss_window4": {"netem": loss(10), "window": 4},
    "delay_window2": {"netem": server_delay(150), "window": 2},
    "delay_window4": {"netem": server_delay(150), "window": 4},
    "delay250_adaptive": {"netem": server_delay(250)},
    "delay250_fixed": {"netem": server_delay(250), "timer": "fixed"},
}

GROUPS = {
    "required": ["baseline", "crash", "loss", "delay"],
    "sweep": ["loss_2", "loss_5", "loss_15", "loss_20"],
    "window": ["loss_window2", "loss_window4", "delay_window2", "delay_window4"],
    "timer": ["delay250_adaptive", "delay250_fixed"],
}
GROUPS["all"] = [name for group in ("required", "sweep", "window", "timer") for name in GROUPS[group]]


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def linux_tools():
    return platform.system() == "Linux" and shutil.which("tc") is not None and (is_root() or shutil.which("sudo"))


def tc_prefix():
    return ["tc"] if is_root() else ["sudo", "tc"]


def run_tc(args, check=True):
    return subprocess.run(tc_prefix() + args, check=check, capture_output=True, text=True)


def clear_netem():
    if linux_tools():
        run_tc(["qdisc", "del", "dev", "lo", "root"], check=False)


def start_capture(path):
    if not linux_tools():
        return None
    cmd = [sys.executable, "-m", "tests.capture", "--interface", "lo", "--port", str(PORT), "--out", str(path)]
    if not is_root():
        cmd = ["sudo", "-E"] + cmd
    proc = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.8)
    return proc


def stop_capture(proc):
    if proc is None:
        return
    time.sleep(0.5)
    proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def count_results(log_path):
    try:
        with open(log_path) as f:
            return sum(1 for line in f if "SEND TASK_RESULT" in line)
    except FileNotFoundError:
        return 0


def read_metrics(path):
    with open(path) as f:
        return {row["metric"]: row["value"] for row in csv.DictReader(f)}


def run_once(name, config, out, args):
    netem = config.get("netem", [])
    if netem and not linux_tools():
        raise SystemExit(f"'{name}' needs Linux with tc (netem) and root or sudo")
    out.mkdir(parents=True)
    clear_netem()
    commands = []
    for command in netem:
        run_tc(command)
        commands.append("sudo tc " + " ".join(command))
    (out / "netem_commands.txt").write_text(
        ("\n".join(commands) if commands else "# no netem impairment") +
        "\n# cleanup: sudo tc qdisc del dev lo root\n")
    if linux_tools():
        shown = run_tc(["qdisc", "show", "dev", "lo"], check=False).stdout.strip()
        (out / "netem_state.txt").write_text(shown + "\n")

    capture = start_capture(out / f"{name}.pcap")
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    server_log = open(out / "server.log", "w")
    files = [server_log]
    server = subprocess.Popen([sys.executable, "-m", "src.server", "--tasks", str(args.tasks),
                               "--workers", str(args.workers), "--seed", str(args.seed),
                               "--window", str(config.get("window", 1)),
                               "--timer", config.get("timer", "adaptive"), "--log-dir", str(out)],
                              cwd=ROOT, stdout=server_log, stderr=subprocess.STDOUT, env=env)
    time.sleep(0.5)
    clients = {}
    for worker_id in range(1, args.workers + 1):
        log = open(out / f"worker_{worker_id}.log", "w")
        files.append(log)
        clients[worker_id] = subprocess.Popen([sys.executable, "-m", "src.client", str(worker_id),
                                               "--log-dir", str(out)],
                                              cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, env=env)
    began = time.monotonic()
    killed = False
    while server.poll() is None and time.monotonic() - began < args.timeout:
        if config.get("crash") and not killed and count_results(out / "worker_1.log") >= args.crash_after:
            clients[1].kill()
            killed = True
            (out / "crash.txt").write_text(
                f"{datetime.datetime.now().isoformat()} worker 1 hard-killed after {args.crash_after} results\n")
        time.sleep(0.02)
    if server.poll() is None:
        server.kill()
    codes = {}
    for worker_id, proc in clients.items():
        try:
            codes[worker_id] = proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            codes[worker_id] = "hung"
    for f in files:
        f.close()
    stop_capture(capture)
    clear_netem()
    return verdict(name, config, out, server.returncode, codes, args.tasks, killed)


def verdict(name, config, out, server_code, codes, tasks, killed):
    metrics = read_metrics(out / "server_metrics.csv") if (out / "server_metrics.csv").exists() else {}
    server_log = (out / "server.log").read_text()
    accepted = {}
    for task in re.findall(r"RECV TASK_RESULT task=(\d+) .*status=accepted", server_log):
        accepted[task] = accepted.get(task, 0) + 1
    executions = 0
    retransmits = {}
    for path in out.glob("worker_*.log"):
        for line in path.read_text().splitlines():
            if "RECV TASK_DISPATCH" in line and "repeat" not in line:
                executions += 1
            elif "RETRANSMIT TASK_RESULT" in line:
                key = (path.name, line.split("task=")[1].split()[0])
                retransmits[key] = retransmits.get(key, 0) + 1
    most_retransmits = max(retransmits.values(), default=0)
    workers = {}
    for path in sorted(out.glob("worker_*_metrics.csv")):
        m = read_metrics(path)
        workers[m["worker_id"]] = m
    reassigned = int(metrics.get("reassigned_task_count", 0))
    crash = bool(config.get("crash"))
    checks = {
        "every_task_accepted_exactly_once": len(accepted) == tasks and set(accepted.values()) == {1},
        "no_failed_tasks": metrics.get("failed") == "0",
        "server_exit_ok": server_code == 0,
        "workers_exit_ok": all(codes[w] == 0 for w in codes if not (crash and w == 1)),
        "result_retransmits_bounded": most_retransmits <= 5,
    }
    if crash:
        checks["worker_1_killed"] = killed
        checks["failure_detected"] = "worker=1 -> reassign" in server_log or "WORKER_DEAD worker=1" in server_log
        checks["pending_tasks_reassigned"] = reassigned >= 1
    if name == "loss":
        checks["duplicate_suppression_triggered"] = int(metrics.get("duplicate_results_dropped", 0)) >= 1
    if name == "baseline":
        checks["zero_duplicate_executions"] = executions == tasks
    summary = {"config": name, "passed": all(checks.values()), "checks": checks,
               "window": config.get("window", 1), "timer": config.get("timer", "adaptive"),
               "duplicate_executions": executions - tasks,
               "max_result_retransmits_per_task": most_retransmits,
               "server_exit": server_code, "worker_exit": codes,
               "metrics": metrics, "workers": workers}
    (out / "verdict.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def finished_runs(folder):
    return {int(p.parent.name.split("_")[1]) for p in folder.glob("run_*/verdict.json")}


def main():
    parser = argparse.ArgumentParser(description="Run RJDAP experiments. Names: " + ", ".join(CONFIGS) +
                                                 ". Groups: " + ", ".join(GROUPS))
    parser.add_argument("names", nargs="*", default=["required"])
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--out", default="results")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--tasks", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--crash-after", type=int, default=60)
    parser.add_argument("--timeout", type=float, default=300)
    args = parser.parse_args()
    names = [n for given in args.names for n in GROUPS.get(given, [given])]
    unknown = [n for n in names if n not in CONFIGS]
    if unknown:
        parser.error(f"unknown experiment: {unknown}")
    if is_root() and shutil.which("ip"):
        subprocess.run(["ip", "link", "set", "lo", "up"], check=False)
    failed = []
    try:
        for name in names:
            folder = ROOT / args.out / name
            done = finished_runs(folder) if args.resume else set()
            if not args.resume and folder.exists():
                shutil.rmtree(folder)
            for number in range(1, args.repeats + 1):
                if number in done:
                    continue
                stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                out = folder / f"run_{number}_seed{args.seed}_{stamp}"
                summary = run_once(name, CONFIGS[name], out, args)
                m = summary["metrics"]
                if not summary["passed"]:
                    failed.append(out.name)
                print(f"{name:<18} run {number}  {'PASS' if summary['passed'] else 'FAIL'}  "
                      f"time={m.get('total_completion_time_s')}s  reassigned={m.get('reassigned_task_count')}  "
                      f"dup_dropped={m.get('duplicate_results_dropped')}  "
                      f"dup_executions={summary['duplicate_executions']}", flush=True)
                if not summary["passed"]:
                    print("   failed checks:", [k for k, ok in summary["checks"].items() if not ok], flush=True)
    finally:
        clear_netem()
    print("ALL PASS" if not failed else f"FAILED: {failed}")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
