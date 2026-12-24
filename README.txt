RJDAP - Reliable Job Dispatch & Aggregation Protocol
Team 17 - CSE361 Project 2 - Phase 3 (Final Report & Presentation)

DOCUMENTS (docs/):
  RFC.pdf                Final Mini-RFC, sections 1-9
  Technical_Report.pdf   Methodology, plots, interpretation, limitations
  Slides.pdf             Presentation, 10 slides

REQUIREMENTS:
  Python 3.10 or later. The protocol uses only the standard library.
  netem experiments: Linux with tc (iproute2), and root, sudo or unshare.
  Plots: matplotlib (pip install matplotlib).

QUICK START (Windows, Linux or macOS):
  python -m unittest tests.test_protocol     29 unit tests
  python -m tests.run_baseline               baseline: 4 workers, 1000 tasks
Expected: "PASS ... ALL PASS". Output goes to local_results/.

EXPERIMENTS (Linux):
  ./run_experiment.sh required 5      the four required scenarios, 5 runs each
  ./run_experiment.sh all 5           every configuration in the report
  ./run_experiment.sh loss 1          a single experiment, once
New results go to my_results/, so the submitted results/ folder is not overwritten.
The script uses "unshare -rn" (a private network namespace, no password needed).
If your system blocks that, run it with sudo:  sudo ./run_experiment.sh required 5
Rebuild the tables and plots from the submitted data:
  python3 -m tests.analyzer
Experiment names: baseline crash loss delay loss_2 loss_5 loss_15 loss_20
  loss_window2 loss_window4 delay_window2 delay_window4 delay250_adaptive delay250_fixed
Groups: required sweep window timer all

MANUAL RUN:
  Terminal 1:     python -m src.server
  Terminals 2-5:  python -m src.client 1     (then 2, 3, 4)
  Server options: --window N (tasks per worker, default 1)
                  --timer adaptive|fixed (default adaptive)

NETEM COMMANDS (remove with: sudo tc qdisc del dev lo root):
  Loss:   sudo tc qdisc add dev lo root netem loss 10%          (sweep: 2, 5, 15, 20%)
  Delay:  sudo tc qdisc add dev lo root handle 1: prio
          sudo tc qdisc add dev lo parent 1:3 handle 30: netem delay 150ms      (timer test: 250ms)
          sudo tc filter add dev lo parent 1:0 protocol ip prio 1 u32 match ip sport 5000 0xffff flowid 1:3
          (only packets sent by the server are delayed)
  Crash:  no netem; worker 1 is killed after sending 60 results
Each run folder also holds its own netem_commands.txt.

RESULTS (results/), min / median / max of 5 runs:
  Configuration                 Time (s)                Reassigned     Duplicates dropped
  Baseline                      7.29 / 7.84 / 8.17      0 / 0 / 0      0 / 0 / 0
  Worker crash                  7.74 / 8.15 / 8.45      1 / 1 / 1      0 / 0 / 0
  Loss 10%                      19.73 / 20.45 / 22.16   8 / 10 / 13    97 / 106 / 120
  Delay 150 ms                  39.77 / 40.49 / 40.70   0 / 0 / 0      0 / 0 / 0
  Loss 20%                      70.53 / 77.45 / 83.46   38 / 41 / 45   255 / 261 / 285
  Loss 10%, window 4            8.97 / 9.18 / 11.93     10 / 15 / 22   111 / 127 / 145
  Delay 150 ms, window 4        10.75 / 11.40 / 11.84   0 / 0 / 0      13 / 29 / 33
  Delay 250 ms, adaptive timer  65.35 / 65.44 / 65.55   0 / 0 / 0      2 / 4 / 9
  Delay 250 ms, fixed timer     65.08 / 65.38 / 65.74   0 / 0 / 0      996 / 997 / 998
  All 70 runs completed 1000/1000 tasks with no result counted twice.
  all_runs.csv            one row per run
  summary.csv             min, median and max per configuration
  task_distribution.csv   work done by each worker in each run
  pcap_excerpts.txt       decoded packets: lost ACK, lost dispatch, crash, delayed ACK
  plots/                  every figure in the report
  <configuration>/run_<n>_seed17_<time>/   logs, CSVs, netem commands, verdict
  Packet captures (.pcap) are kept for runs 1 and 2 of each configuration; logs are kept for all runs.
Environment: Linux 6.8.12 (Ubuntu source built as User-Mode Linux with netem), 1 virtual CPU,
  Python 3.13.18, iproute2 6.1.0, seed 17. netem's random losses are not seeded.
  results_laptop/ holds 5 baseline and 5 crash runs from a 4-core laptop for comparison.

FILES:
  src/protocol.py          header, encode/decode, fragmentation
  src/server.py            Command Hub: dispatch, recovery, metrics
  src/worker_registry.py   worker liveness, load hint, task window
  src/task_manager.py      task states, timers, retry budget, duplicate suppression
  src/client.py            worker: compute, cache, retransmission
  src/logger.py            timestamped logs and CSV output
  tests/run_scenarios.py   experiment runner with acceptance checks
  tests/capture.py         packet capture to standard .pcap
  tests/analyzer.py        tables, plots, pcap excerpts
  tests/test_protocol.py   unit tests

DEMO VIDEO:
