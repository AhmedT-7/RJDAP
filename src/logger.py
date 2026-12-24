import csv
import datetime
from pathlib import Path


class Logger:
    def __init__(self, name, log_dir=None):
        self.name = name
        self.log_dir = Path(log_dir) if log_dir else None
        if self.log_dir:
            self.log_dir.mkdir(parents=True, exist_ok=True)

    def log(self, message):
        timestamp = datetime.datetime.now().isoformat(timespec="microseconds")
        print(f"[{timestamp}] {message}", flush=True)

    def write_csv(self, filename, header, rows):
        if not self.log_dir:
            return
        with open(self.log_dir / filename, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(header)
            writer.writerows(rows)

    def write_metrics(self, filename, metrics):
        self.write_csv(filename, ["metric", "value"], list(metrics.items()))


def get_logger(name, log_dir=None):
    return Logger(name, log_dir)
