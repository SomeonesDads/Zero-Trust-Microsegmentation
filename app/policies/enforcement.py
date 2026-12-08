from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import time

from app.models import Finding, NetworkEvent, Policy


class EnforcementBackend:
    """In-memory tc/eBPF boundary for simulation, never a kernel attachment."""
    name = "tc-ebpf-simulated"
    real = False

    def __init__(self) -> None:
        self.active: dict[str, Policy] = {}
        self.evidence: dict[str, dict] = {}

    def start(self) -> None:
        pass

    def validate(self, policy: Policy) -> None:
        pass

    def close(self) -> None:
        pass

    def apply(self, policy: Policy) -> Policy:
        applied = policy.model_copy(update={"state": "applied"})
        self.active[policy.policy_id] = applied
        return applied

    def verify(self, policy: Policy) -> bool:
        return policy.policy_id in self.active

    def rollback(self, policy: Policy) -> Policy:
        self.active.pop(policy.policy_id, None)
        return policy.model_copy(update={"state": "rolled_back"})

    def permits(self, event: NetworkEvent) -> bool:
        """Evaluate simulated rules for acceptance tests; no traffic is sent."""
        return not any(
            policy.source in (event.src_service, event.src_container)
            and policy.destination in (event.dst_service, event.dst_container)
            and (policy.port is None or policy.port == event.dst_port)
            and policy.protocol == event.protocol
            and (policy.src_container_id is None or policy.src_container_id == event.src_container_id)
            and (policy.dst_container_id is None or policy.dst_container_id == event.dst_container_id)
            for policy in self.active.values())


class DryRunEnforcer:
    """Shared policy agent; the historical name retains M1 client compatibility."""

    def __init__(self, mode: str = "dry-run", backend: EnforcementBackend | None = None, store=None) -> None:
        if mode not in {"dry-run", "manual-approve", "auto-approve"}:
            raise ValueError("unsupported enforcement mode")
        self.mode, self.backend = mode, backend or EnforcementBackend()
        if mode == "dry-run" and self.backend.real:
            raise ValueError("dry-run cannot use a real enforcement backend")
        self.store = store
        self.policies: dict[str, Policy] = {}
        self.audit: list[dict] = []
        self.triggers: dict[str, dict] = {}

    def propose(self, finding: Finding) -> Policy:
        if finding.evidence_layer != "connection":
            raise ValueError("application indicator alone does not establish a malicious connection")
        if finding.attribution != "resolved":
            raise ValueError("policy requires resolved container attribution")
        source = finding.src_container or finding.source
        destination = finding.dst_container or finding.destination
        if not source or not destination or source == destination:
            raise ValueError("a policy requires distinct, identified source and destination")
        key = f"{finding.src_container_id or source}|{finding.dst_container_id or destination}|{finding.dst_port}|{finding.protocol}|{finding.src_ip}|{finding.dst_ip}|scoped"
        policy_id = sha256(key.encode()).hexdigest()[:16]
        if policy_id in self.policies:
            return self.policies[policy_id]
        policy = Policy(policy_id=policy_id, source=source, destination=destination,
                        port=finding.dst_port, protocol=finding.protocol,
                        mode=self.mode, reason=finding.explanation,
                        src_container_id=finding.src_container_id, dst_container_id=finding.dst_container_id,
                        src_ip=finding.src_ip, dst_ip=finding.dst_ip)
        self.policies[policy_id] = policy
        self.triggers[policy_id] = {"event_id": finding.event_id, "detected_wall": finding.timestamp.isoformat(),
            "detected_mono": finding.detected_mono, "indicator_mono": finding.timestamp_mono,
            "indicator_wall": finding.indicator_timestamp.isoformat() if finding.indicator_timestamp else None}
        self._audit(policy, "proposed")
        if self.mode == "auto-approve":
            return self.approve(policy_id)
        return policy

    def approve(self, policy_id: str) -> Policy:
        if self.mode == "dry-run":
            raise ValueError("dry-run policies cannot be applied")
        policy = self.policies[policy_id]
        if policy.state == "verified":
            return policy
        if policy.state != "proposed":
            raise ValueError("only proposed policies can be approved")
        try:
            self.backend.validate(policy)
            for state in ("validated", "approved"):
                policy = policy.model_copy(update={"state": state})
                self.policies[policy_id] = policy
                self._audit(policy, state)
            policy = self.backend.apply(policy)
            self.policies[policy_id] = policy
            self._audit(policy, "applied")
            if not self.backend.verify(policy):
                raise RuntimeError("enforcement verification failed")
            policy = policy.model_copy(update={"state": "verified"})
            self.policies[policy_id] = policy
            self._audit(policy, "verified")
            return policy
        except Exception as error:
            try:
                if policy_id in self.backend.active:
                    self.rollback(policy_id)
                elif policy.state != "applied":
                    self.policies[policy_id] = policy.model_copy(update={"state": "failed"})
            finally:
                self._audit(self.policies[policy_id], "failed", str(error))
            raise

    def rollback(self, policy_id: str) -> Policy:
        policy = self.policies[policy_id]
        if policy.state == "rolled_back":
            return policy
        try:
            policy = self.backend.rollback(policy)
        except Exception as error:
            self._audit(policy, "rollback_failed", str(error))
            raise
        self.policies[policy_id] = policy
        self._audit(policy, "rolled_back")
        return policy

    def close(self) -> None:
        if self.backend.real:
            errors = []
            try:
                for policy_id in list(self.backend.active):
                    try:
                        self.rollback(policy_id)
                    except Exception as error:
                        errors.append(str(error))
            finally:
                self.backend.close()
            if errors:
                raise RuntimeError("enforcement rollback verification failed: " + "; ".join(errors))

    def _audit(self, policy: Policy, transition: str, error: str | None = None) -> None:
        entry = {"timestamp": datetime.now(timezone.utc).isoformat(), "timestamp_mono": time.monotonic(),
                 "policy_id": policy.policy_id, "transition": transition,
                 "backend": self.backend.name, "mode": self.mode}
        if policy.policy_id in self.triggers:
            entry["trigger"] = self.triggers[policy.policy_id]
        if error:
            entry["error"] = error
        if evidence := self.backend.evidence.get(policy.policy_id):
            entry["verification"] = dict(evidence)
        self.audit.append(entry)
        if self.store:
            self.store.append("policies", policy)
            self.store.append("audit", entry)
            if self.backend.real:
                self.store.sync()
