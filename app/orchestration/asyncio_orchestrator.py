from __future__ import annotations

import asyncio
from collections import deque
from contextlib import suppress, aclosing
from datetime import datetime, timezone
import time

from app.agents.graph_observer import GraphObserver
from app.detection.base import Detector
from app.detection.isolation_forest import IsolationForestDetector
from app.models import Finding, NetworkEvent
from app.policies.enforcement import DryRunEnforcer
from app.telemetry.base import TelemetrySource
from app.storage import store_call
from app.metrics.resources import StageMeter, ResourceSampler


class Orchestrator:
    def __init__(self, source: TelemetrySource, observer: GraphObserver | None = None,
                 detector: Detector | None = None, enforcer: DryRunEnforcer | None = None,
                 queue_size: int = 4096, retention: int = 10000, store=None, sample_resources=True) -> None:
        self.source = source
        self.observer = observer or GraphObserver(retention)
        self.detector = detector or IsolationForestDetector()
        self.enforcer = enforcer or DryRunEnforcer(store=store)
        self.policy_lock = asyncio.Lock()
        self.events = deque(maxlen=retention)
        self.alerts = deque(maxlen=retention)
        self.scores = deque(maxlen=retention)
        self.queue_size, self.retention, self.store = queue_size, retention, store
        self.metrics = {"events_total": 0, "alerts_total": 0, "queue_high_water": 0,
                        "analysis_queue_dropped": 0, "unresolved_policy_skipped": 0,
                        "last_queue_wait_seconds": 0.0, "last_inference_seconds": 0.0}
        self.status = "idle"
        self.error: str | None = None
        self.stage_meter = StageMeter()
        self.sample_resources = sample_resources

    async def policy_action(self, action: str, argument):
        """Serialize kernel mutations; finish an in-flight action on cancellation."""
        async with self.policy_lock:
            if action in {"approve", "rollback"} and self.status != "running":
                raise ValueError("policy changes require a running pipeline")
            return await store_call(self.stage_meter.call, "enforcement", getattr(self.enforcer, action), argument)

    async def observe_event(self, event):
        if not self.stage_meter.call("graph_observer", self.observer.observe, event):
            return False
        self.events.append(event)
        self.metrics["events_total"] += 1
        if self.store:
            await store_call(self.store.append, "events", event)
        return True

    async def analyze_event(self, event, queued):
        started = time.monotonic()
        self.metrics["last_queue_wait_seconds"] = started - queued
        finding = await asyncio.to_thread(self.stage_meter.call, "threat_analysis", self.detector.observe, event)
        completed = time.monotonic()
        completed_wall = datetime.now(timezone.utc)
        self.metrics["last_inference_seconds"] = completed - started
        score = getattr(self.detector, "last_score", None)
        if score:
            score = {**score, "queue_wait_seconds": self.metrics["last_queue_wait_seconds"],
                "inference_seconds": self.metrics["last_inference_seconds"],
                "analysis_started_mono": started, "detection_completed_mono": completed,
                "detection_completed_wall": completed_wall.isoformat()}
            self.scores.append(score)
            if self.store:
                await store_call(self.store.append, "scores", score)
        if finding:
            finding = finding.model_copy(update={"detected_mono": completed, "timestamp": completed_wall})
        return finding

    async def enforce_finding(self, finding):
        if not finding:
            return
        self.alerts.append(finding)
        self.metrics["alerts_total"] += 1
        if self.store:
            await store_call(self.store.append, "findings", finding)
        if finding.attribution != "resolved" or finding.evidence_layer != "connection":
            self.metrics["unresolved_policy_skipped"] += 1
            return
        await self.policy_action("propose", finding)
        if len(self.enforcer.policies) > self.retention and self.enforcer.mode == "dry-run":
            expired = next(iter(self.enforcer.policies))
            del self.enforcer.policies[expired]
            self.enforcer.triggers.pop(expired, None)
        del self.enforcer.audit[:-self.retention]

    async def process_analysis(self, event, queued):
        await self.enforce_finding(await self.analyze_event(event, queued))

    async def run(self) -> None:
        if self.status == "running":
            raise RuntimeError("orchestrator is already running")
        queue = asyncio.Queue(maxsize=self.queue_size)
        self.status, self.error = "running", None

        async def ingest() -> None:
            async with aclosing(self.source.events()) as stream:
                async for event in stream:
                    if await self.observe_event(event):
                        if event.counts_as_connection:
                            try:
                                queue.put_nowait((event, time.monotonic()))
                                self.metrics["queue_high_water"] = max(self.metrics["queue_high_water"], queue.qsize())
                            except asyncio.QueueFull:
                                self.metrics["analysis_queue_dropped"] += 1
                    await asyncio.sleep(0)
            await queue.put(None)

        async def analyze() -> None:
            while (item := await queue.get()) is not None:
                await self.process_analysis(*item)

        tasks = [asyncio.create_task(ingest()), asyncio.create_task(analyze())]
        sampler = ResourceSampler(self.store.path / "resources.jsonl", self.source) if (
            self.store and self.sample_resources and hasattr(self.store, "path")) else None
        resource_task = asyncio.create_task(sampler.run()) if sampler else None
        try:
            await asyncio.gather(*tasks)
            self.status = "completed"
        except asyncio.CancelledError:
            self.status = "stopped"
            raise
        except Exception as error:
            self.status, self.error = "failed", str(error)
            raise
        finally:
            if resource_task:
                resource_task.cancel()
                await asyncio.gather(resource_task, return_exceptions=True)
            for task in tasks:
                task.cancel()
            for task in tasks:
                with suppress(asyncio.CancelledError, Exception):
                    await task
            try:
                async with self.policy_lock:
                    await store_call(self.stage_meter.call, "enforcement", self.enforcer.close)
            except Exception as error:
                self.status, self.error = "failed", f"enforcement cleanup failed: {error}"
                raise
            finally:
                if self.store:
                    if sampler:
                        await store_call(sampler.sample)
                    await store_call(self.store.summary, "summary", {
                        "status": self.status, "error": self.error, "metrics": self.metrics,
                        "rotations": self.store.rotations, "mode": self.enforcer.mode,
                        "queue_unconsumed": queue.qsize(), "duplicates": self.observer.duplicates,
                        "agent_resources": self.stage_meter.snapshot(),
                        "resource_sample_errors": sampler.errors if sampler else None})
                    self.store.close()
