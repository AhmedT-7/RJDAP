import argparse
import csv
import datetime
import json
import re
import statistics
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = ["baseline", "crash", "loss", "delay"]
LABELS = {"baseline": "Baseline", "crash": "Worker crash", "loss": "Loss 10%", "delay": "Delay 150 ms"}
SWEEP = [(0, "baseline"), (2, "loss_2"), (5, "loss_5"), (10, "loss"), (15, "loss_15"), (20, "loss_20")]
WINDOWS = {"Loss 10%": [(1, "loss"), (2, "loss_window2"), (4, "loss_window4")],
           "Delay 150 ms": [(1, "delay"), (2, "delay_window2"), (4, "delay_window4")]}
TIMERS = [("Adaptive", "delay250_adaptive"), ("Fixed 200 ms", "delay250_fixed")]
METRICS = ["total_completion_time_s", "reassigned_task_count", "duplicate_results_dropped",
           "worker_idle_time_ms", "worker_compute_time_ms", "idle_share_percent", "dispatch_retransmits",
           "result_retransmits", "duplicate_executions", "packets_total"]
NAMES = {1: "WORKER_JOIN", 2: "HEARTBEAT", 3: "TASK_DISPATCH", 4: "TASK_RESULT", 5: "ACK_RESULT", 6: "STOP"}
HEADER = "!2sBBIHHHBBI"
HEADER_SIZE = struct.calcsize(HEADER)

INK = "#191919"
INK_2 = "#666666"
GRID = "#e6e6e6"
SERIES_1 = "#257de0"
SERIES_2 = "#f47230"


def num(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def load_runs(results):
    runs = {}
    for path in sorted(results.glob("*/run_*/verdict.json")):
        verdict = json.loads(path.read_text())
        runs.setdefault(verdict["config"], []).append((path.parent, verdict))
    for name in runs:
        runs[name].sort(key=lambda item: int(item[0].name.split("_")[1]))
    return runs


def run_row(name, folder, verdict):
    m = verdict["metrics"]
    workers = verdict["workers"].values()
    idle = sum(num(w["worker_idle_time_ms"]) for w in workers)
    compute = sum(num(w["compute_time_ms"]) for w in workers)
    return {
        "config": name,
        "run": int(folder.name.split("_")[1]),
        "folder": f"{name}/{folder.name}",
        "passed": verdict["passed"],
        "window": verdict["window"],
        "timer": verdict["timer"],
        "completed": int(m["completed"]),
        "total_completion_time_s": num(m["total_completion_time_s"]),
        "reassigned_task_count": int(m["reassigned_task_count"]),
        "duplicate_results_dropped": int(m["duplicate_results_dropped"]),
        "worker_idle_time_ms": round(idle, 1),
        "worker_compute_time_ms": round(compute, 1),
        "idle_share_percent": round(100 * idle / (idle + compute), 1) if idle + compute else 0,
        "dispatch_retransmits": int(m["dispatch_retransmits"]),
        "result_retransmits": int(sum(num(w["result_retransmits"]) for w in workers)),
        "duplicate_executions": verdict["duplicate_executions"],
        "worker_dead_events": int(m["worker_dead_events"]),
        "packets_total": int(m["packets_in"]) + int(m["packets_out"]),
    }


def summarise(rows):
    out = []
    for name in dict.fromkeys(r["config"] for r in rows):
        group = [r for r in rows if r["config"] == name]
        entry = {"config": name, "runs": len(group), "passed": sum(r["passed"] for r in group)}
        for metric in METRICS:
            values = [r[metric] for r in group]
            entry[f"{metric}_min"] = min(values)
            entry[f"{metric}_median"] = round(statistics.median(values), 4)
            entry[f"{metric}_max"] = max(values)
        out.append(entry)
    return out


def write_csv(path, rows):
    if not rows:
        return
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def read_pcap(path):
    data = path.read_bytes()
    if len(data) < 24:
        return []
    magic = struct.unpack("<I", data[:4])[0]
    endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    packets = []
    offset = 24
    first = None
    while offset + 16 <= len(data):
        sec, usec, incl, _ = struct.unpack(endian + "IIII", data[offset:offset + 16])
        frame = data[offset + 16:offset + 16 + incl]
        offset += 16 + incl
        if len(frame) < 42 or frame[12:14] != b"\x08\x00":
            continue
        ihl = (frame[14] & 0x0F) * 4
        sport, dport = struct.unpack("!HH", frame[14 + ihl:18 + ihl])
        body = frame[14 + ihl + 8:]
        if len(body) < HEADER_SIZE or body[:2] != b"RJ":
            continue
        fields = struct.unpack(HEADER, body[:HEADER_SIZE])
        t = sec + usec / 1e6
        first = t if first is None else first
        packets.append({
            "t": t - first, "sport": sport, "dport": dport, "type": NAMES.get(fields[2], str(fields[2])),
            "task": fields[3], "worker": fields[4], "attempt": fields[5], "length": fields[6],
            "frag": f"{fields[7] + 1}/{fields[8]}", "checksum": f"{fields[9]:08x}",
            "payload": body[HEADER_SIZE:HEADER_SIZE + 24].decode(errors="replace"),
        })
    return packets


def excerpt(packets, task_id, title):
    lines = [title, f"{'time_s':>9}  {'src->dst':<13} {'type':<13} {'task':>5} {'wkr':>3} {'att':>3} "
                    f"{'frag':>4} {'len':>4}  {'crc32':<8}  payload"]
    for p in packets:
        if p["task"] != task_id or p["type"] in ("HEARTBEAT", "WORKER_JOIN", "STOP"):
            continue
        direction = "server->wkr" if p["sport"] == 5000 else "wkr->server"
        lines.append(f"{p['t']:9.3f}  {direction:<13} {p['type']:<13} {p['task']:>5} {p['worker']:>3} "
                     f"{p['attempt']:>3} {p['frag']:>4} {p['length']:>4}  {p['checksum']}  {p['payload'][:20]}")
    return lines


EXPECTED = {
    "duplicate": [("TASK_DISPATCH", 1), ("TASK_RESULT", 1), ("TASK_RESULT", 1), ("ACK_RESULT", 1)],
    "redispatch": [("TASK_DISPATCH", 2), ("TASK_RESULT", 2), ("ACK_RESULT", 2)],
    "reassigned": [("TASK_DISPATCH", 1), ("TASK_DISPATCH", 2), ("TASK_DISPATCH", 3), ("TASK_RESULT", 3),
                   ("ACK_RESULT", 3)],
    "delayed": [("TASK_RESULT", 1), ("ACK_RESULT", 1)],
}


def pick_task(kind, folder, packets):
    accepted_first = set()
    for line in (folder / "server.log").read_text().splitlines():
        if "status=accepted" in line:
            accepted_first.add(int(line.split("task=")[1].split()[0]))
    by_task = {}
    for p in packets:
        if p["task"]:
            by_task.setdefault(p["task"], []).append((p["type"], p["attempt"]))
    for task, sequence in by_task.items():
        if kind == "delayed" and sequence[-2:] == EXPECTED[kind] and len(sequence) == 3:
            return task
        if sequence == EXPECTED[kind] and task in accepted_first:
            return task
    return None


def pcap_excerpts(results, runs):
    out = ["RJDAP pcap excerpts, decoded from the captured .pcap files by tests/analyzer.py",
           "The capture sees packets as they are delivered: a packet dropped by netem never appears.", ""]
    for name, kind, title in [
        ("loss", "duplicate", "Lost ACK (10% loss): the worker resends its result; the server drops the duplicate and ACKs again"),
        ("loss", "redispatch", "Lost dispatch (10% loss): attempt 1 never arrives; the server times out and sends attempt 2"),
        ("crash", "reassigned", "Worker crash: resend to dead worker 1 (attempt 2), then reassignment to a live worker (attempt 3)"),
        ("delay", "delayed", "Delayed ACK (150 ms on server outbound): the ACK is late but no retransmission is needed"),
    ]:
        for folder, _ in runs.get(name, []):
            pcap = folder / f"{name}.pcap"
            if not pcap.exists():
                continue
            packets = read_pcap(pcap)
            task = pick_task(kind, folder, packets)
            if task is not None:
                out += excerpt(packets, task, f"{title}\nsource: {name}/{folder.name}") + [""]
                break
    (results / "pcap_excerpts.txt").write_text("\n".join(out) + "\n")


def style(ax, grid="y"):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK_2, labelsize=9, length=0)
    ax.grid(True, axis=grid, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def stats(rows, name, metric):
    values = [r[metric] for r in rows if r["config"] == name]
    return (min(values), statistics.median(values), max(values), values) if values else None


def ranged_line(ax, points, color, label=None):
    x = [p[0] for p in points]
    ax.fill_between(x, [p[1][0] for p in points], [p[1][2] for p in points], color=color, alpha=0.18, linewidth=0)
    ax.plot(x, [p[1][1] for p in points], color=color, linewidth=2, marker="o", markersize=6,
            markeredgecolor="white", markeredgewidth=1.5, label=label)


def range_bars(ax, labels, data, fmt, color=SERIES_1):
    for i, (low, mid, high, values) in enumerate(data):
        ax.bar(i, mid, width=0.5, color=color)
        ax.vlines(i, low, high, color=INK, linewidth=1.5)
        ax.annotate(fmt.format(mid), (i, high), textcoords="offset points", xytext=(0, 5),
                    ha="center", fontsize=9, color=INK)
    ax.set_xticks(range(len(labels)), labels)
    ax.set_ylim(0, max(d[2] for d in data) * 1.15 or 1)


def timestamp(line):
    return datetime.datetime.fromisoformat(line[1:line.index("]")]).timestamp()


def progress(folder):
    lines = (folder / "server.log").read_text().splitlines()
    start = next(timestamp(l) for l in lines if "dispatch starts" in l)
    done = {}
    for line in lines:
        match = re.search(r"RECV TASK_RESULT task=\d+ worker=(\d+) .*status=accepted", line)
        if match:
            done.setdefault(int(match.group(1)), []).append(timestamp(line) - start)
    return start, done, lines


def plots(results, rows, runs):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "DejaVu Sans", "text.color": INK, "axes.labelcolor": INK_2})
    folder = results / "plots"
    folder.mkdir(exist_ok=True)

    def save(fig, name):
        fig.tight_layout()
        fig.savefig(folder / name, dpi=170)
        plt.close(fig)

    have = [n for n in REQUIRED if n in runs]
    if have:
        fig, axes = plt.subplots(1, 2, figsize=(10, 3.4))
        labels = [LABELS[n] for n in have]
        range_bars(axes[0], labels, [stats(rows, n, "total_completion_time_s") for n in have], "{:.1f} s")
        axes[0].set_title("Completion time (s)", fontsize=11, loc="left")
        range_bars(axes[1], labels, [stats(rows, n, "idle_share_percent") for n in have], "{:.0f}%")
        axes[1].set_title("Worker time spent idle (%)", fontsize=11, loc="left")
        axes[1].set_ylim(0, 115)
        axes[1].set_yticks(range(0, 101, 20))
        for ax in axes:
            style(ax)
        save(fig, "scenarios.png")

    points = [(rate, name) for rate, name in SWEEP if name in runs]
    if len(points) > 2:
        fig, axes = plt.subplots(1, 3, figsize=(11, 3.3))
        for ax, (metric, title) in zip(axes, [("total_completion_time_s", "Completion time (s)"),
                                              ("reassigned_task_count", "Tasks reassigned"),
                                              ("duplicate_results_dropped", "Duplicate results dropped")]):
            ranged_line(ax, [(rate, stats(rows, name, metric)) for rate, name in points], SERIES_1)
            ax.set_title(title, fontsize=11, loc="left")
            ax.set_xlabel("netem loss (%)", fontsize=9)
            ax.set_xticks([rate for rate, _ in points])
            ax.set_ylim(bottom=0)
            style(ax)
        save(fig, "loss_sweep.png")

    present = {k: [(w, n) for w, n in v if n in runs] for k, v in WINDOWS.items()}
    if all(len(v) > 1 for v in present.values()):
        fig, axes = plt.subplots(1, 2, figsize=(9, 3.3))
        for ax, (label, configs) in zip(axes, present.items()):
            range_bars(ax, [str(w) for w, _ in configs],
                       [stats(rows, n, "total_completion_time_s") for _, n in configs], "{:.1f} s")
            ax.set_title(f"{label}: completion time (s)", fontsize=11, loc="left")
            ax.set_xlabel("tasks outstanding per worker (window)", fontsize=9)
            style(ax)
        save(fig, "window.png")

    if all(n in runs for _, n in TIMERS):
        fig, axes = plt.subplots(1, 3, figsize=(11, 3.3))
        for ax, (metric, title, fmt) in zip(axes, [
                ("dispatch_retransmits", "Dispatches resent", "{:.0f}"),
                ("duplicate_results_dropped", "Duplicate results dropped", "{:.0f}"),
                ("total_completion_time_s", "Completion time (s)", "{:.1f} s")]):
            range_bars(ax, [label for label, _ in TIMERS], [stats(rows, n, metric) for _, n in TIMERS], fmt)
            ax.set_title(title, fontsize=11, loc="left")
            style(ax)
        save(fig, "timer.png")

    if "crash" in runs:
        run = runs["crash"][0][0]
        start, done, lines = progress(run)
        killed = datetime.datetime.fromisoformat((run / "crash.txt").read_text().split()[0]).timestamp() - start
        reassigned = next((timestamp(l) - start for l in lines if "worker=1 -> reassign" in l), None)
        fig, ax = plt.subplots(figsize=(7.5, 3.4))
        for worker, times in sorted(done.items()):
            color = SERIES_2 if worker == 1 else SERIES_1
            ax.step(times, range(1, len(times) + 1), where="post", color=color, linewidth=2 if worker == 1 else 1.5)
        ax.annotate("Worker 1 (killed)", (done[1][-1], len(done[1])), textcoords="offset points",
                    xytext=(38, -14), fontsize=9, color=INK)
        last = max((w for w in done if w != 1), key=lambda w: len(done[w]))
        ax.annotate("Workers 2, 3, 4", (done[last][-1], len(done[last])), textcoords="offset points",
                    xytext=(-8, 0), ha="right", fontsize=9, color=INK)
        for when, text in ((killed, "killed"), (reassigned, "its task is reassigned")):
            if when is not None:
                ax.axvline(when, color=INK_2, linewidth=1, linestyle=(0, (3, 3)))
                ax.annotate(text, (when, ax.get_ylim()[1] * 0.93), textcoords="offset points",
                            xytext=(4, 0), fontsize=9, color=INK_2)
        ax.set_xlabel("seconds since dispatch started", fontsize=9)
        ax.set_title("Tasks completed by each worker, crash run 1", fontsize=11, loc="left")
        style(ax)
        save(fig, "crash_timeline.png")

    if "baseline" in runs and "loss" in runs and "delay" in runs:
        fig, ax = plt.subplots(figsize=(7.5, 3.4))
        for name, color, dash in (("baseline", INK_2, "-"), ("loss", SERIES_1, "-"), ("delay", SERIES_2, "-")):
            values = []
            for run, _ in runs[name]:
                with open(run / "tasks.csv") as f:
                    values += [num(r["latency_ms"]) for r in csv.DictReader(f)]
            values.sort()
            ax.plot(values, [100 * (i + 1) / len(values) for i in range(len(values))], color=color,
                    linewidth=2, linestyle=dash, label=LABELS[name])
        ax.set_xscale("log")
        ax.set_xticks([1, 10, 100, 1000], ["1", "10", "100", "1000"])
        ax.set_xlabel("time from first dispatch to accepted result (ms, log scale)", fontsize=9)
        ax.set_ylim(0, 102)
        ax.set_title("Share of tasks finished within a given time (%)", fontsize=11, loc="left")
        ax.legend(frameon=False, fontsize=9, loc="lower right")
        style(ax, "both")
        save(fig, "latency_cdf.png")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", default="results")
    parser.add_argument("--no-plots", action="store_true")
    args = parser.parse_args()
    results = ROOT / args.results
    runs = load_runs(results)
    rows = [run_row(name, folder, verdict) for name in runs for folder, verdict in runs[name]]
    summary = summarise(rows)
    distribution = [{"config": name, "run": int(folder.name.split("_")[1]), **w}
                    for name in runs for folder, verdict in runs[name]
                    for w in sorted(verdict["workers"].values(), key=lambda w: int(w["worker_id"]))]
    write_csv(results / "all_runs.csv", rows)
    write_csv(results / "summary.csv", summary)
    write_csv(results / "task_distribution.csv", distribution)
    pcap_excerpts(results, runs)
    if not args.no_plots:
        plots(results, rows, runs)
    print(f"{'config':<18} {'pass':>5}  {'time s (min/med/max)':<24} {'reassigned':<14} {'dup dropped':<16} idle %")
    for s in summary:
        def span(metric, fmt="{:g}"):
            return "/".join(fmt.format(s[f"{metric}_{k}"]) for k in ("min", "median", "max"))
        print(f"{s['config']:<18} {s['passed']}/{s['runs']}  {span('total_completion_time_s', '{:.2f}'):<24} "
              f"{span('reassigned_task_count'):<14} {span('duplicate_results_dropped'):<16} "
              f"{span('idle_share_percent')}")


if __name__ == "__main__":
    main()
