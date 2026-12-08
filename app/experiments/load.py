"""Long-lived SSH load protocol with an explicit remote shutdown handshake."""
import base64
import json
from pathlib import Path
import subprocess
import threading

from app.experiments.harness import Runner
from app.experiments.load_worker import SUFFIXES, validate
from lab.cli import environment


class LoadSession:
    def __init__(self, config, lab, output: Path, rps, seed, allow_ranges, env_file):
        self.config, self.lab, self.output = config, lab, output
        self.job = dict(enable_real_load=True, source_ip=lab["host2_ip"], target=lab["web_addresses"][0],
            port=8080, interface=config.harness.host2_interface, web_addresses=lab["web_addresses"],
            allow_ranges=list(allow_ranges), rps=rps, users=config.users, seed=seed,
            max_seconds=config.harness.scenario_timeout + config.shipping_delay_seconds + 600 + config.baseline_seconds,
            locustfile=config.host2_locustfile, lab_config=config.host2_lab_config,
            **environment(env_file or output / "missing.env", ("SHOP_USERNAME", "SHOP_PASSWORD")))
        validate(self.job)
        remote_config = config.harness.model_copy(update={"host2_worker": config.host2_load_worker})
        self.args = Runner(remote_config, lab).remote("--enable-real-load")
        self.ready, self.done = threading.Event(), threading.Event()
        self.error, self.summary, self.process, self.thread = None, None, None, None
        self.details = {}

    def _read(self):
        total = 0
        try:
            for line in iter(lambda: self.process.stdout.readline(1024 * 1024), b""):
                total += len(line)
                if total > 256 * 1024**2 or len(line) >= 1024 * 1024:
                    raise RuntimeError("load protocol output budget exceeded")
                record = json.loads(line)
                if record["type"] == "ready":
                    self.details = record
                    self.ready.set()
                elif record["type"] == "completed":
                    self.summary = record
                elif record["type"] == "artifact":
                    if record["name"] not in {s + ".csv" for s in SUFFIXES}:
                        raise ValueError("unexpected load artifact")
                    with (self.output / record["name"]).open("ab") as handle:
                        handle.write(base64.b64decode(record["data"], validate=True))
                elif record["type"] == "error":
                    raise RuntimeError("Host 2 load worker failed: " + record["error_type"])
            if self.process.wait(timeout=5) or self.summary is None:
                raise RuntimeError("load session ended without complete statistics")
        except Exception as error:
            self.error = error
        finally:
            self.ready.set()
            self.done.set()

    def start(self):
        self.output.mkdir(parents=True, mode=0o700)
        self.process = subprocess.Popen(self.args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()
        self.process.stdin.write((json.dumps(self.job) + "\n").encode())
        self.process.stdin.flush()
        self.job.pop("SHOP_USERNAME", None)
        self.job.pop("SHOP_PASSWORD", None)
        if not self.ready.wait(40) or self.error or self.done.is_set():
            self.stop()
            raise RuntimeError("Host 2 load did not become ready")
        return self

    def check(self):
        if self.done.is_set():
            raise RuntimeError("background load ended before the measurement completed") from self.error

    def stop(self):
        if not self.process:
            return None
        try:
            if self.process.poll() is None:
                try:
                    self.process.stdin.write(b"stop\n")
                    self.process.stdin.flush()
                except (BrokenPipeError, OSError, ValueError):
                    pass
                self.process.stdin.close()
            if not self.done.wait(45):
                self.process.kill()
                self.process.wait(timeout=5)
                self.done.wait(5)
                raise RuntimeError("remote load shutdown acknowledgement missing")
            if self.error:
                raise self.error
            return {**self.details, **self.summary}
        finally:
            if self.process.poll() is None:
                try:
                    self.process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)
            if self.thread:
                self.thread.join(timeout=5)
            self.process.stdout.close()
