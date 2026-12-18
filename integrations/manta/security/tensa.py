"""
MANTA Phase 9 — TENSA Security Integration with SHA3-512.

Wire Manta's security layer to the main TENSA system.
SHA3-512 migration for cryptographic audit trail.

Changes from Phase 0 stub:
  1. SHA3-512 hashing (was sha256)
  2. Audit entries published to main TENSA blockchain
  3. World integrity verification with SHA3-512
  4. Anomaly detection feeds into TENSA threat scoring
"""

import hashlib
import time
import json
import os
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class AuditEntry:
    """Cryptographic audit entry with SHA3-512 hash chain."""
    tick: int = 0
    entity_id: int = 0
    action: str = ""
    timestamp: float = 0.0
    hash: str = ""
    prev_hash: str = ""
    chain_index: int = 0


@dataclass
class ThreatEvent:
    """Threat event for TENSA scoring pipeline."""
    entity_id: int = 0
    event_type: str = ""  # rate_limit, integrity, anomaly, injection
    severity: float = 0.0  # 0.0–1.0
    details: dict = field(default_factory=dict)
    timestamp: float = 0.0


class MantaTENSA:
    """
    TENSA security for Manta, wired to main TENSA blockchain.

    Features:
    - SHA3-512 audit chain (genesis-backed hash linking)
    - Rate limiting per entity
    - World integrity verification
    - Anomaly detection
    - Threat events published to TENSA scoring pipeline

    If main TENSA is unavailable, operates in standalone mode
    with local hash chain.
    """

    def __init__(self, max_actions: int = 100, window: float = 1.0):
        self.max_actions = max_actions
        self.window = window
        self._action_counts: dict[int, int] = {}
        self._window_start: float = time.perf_counter()
        self._audit_log: list[AuditEntry] = []
        self._world_hash: str = ""
        self._violations: int = 0
        self._anomaly_scores: dict[int, float] = {}
        self._threat_events: list[ThreatEvent] = []
        self._chain_index: int = 0

        self._tensa_available = False
        self._try_connect_tensa()

    def _try_connect_tensa(self):
        """Try to connect to main TENSA blockchain."""
        try:
            tensa_path = os.path.expanduser("~/tensa/python")
            if tensa_path not in __import__("sys").path:
                __import__("sys").path.insert(0, tensa_path)
            from tensa_core import get_tensa_instance
            tensa = get_tensa_instance()
            if tensa:
                self._tensa_available = True
                print("[MANTA-TENSA] Connected to main TENSA blockchain")
        except ImportError:
            print("[MANTA-TENSA] Main TENSA not available — standalone mode")
        except Exception as e:
            print(f"[MANTA-TENSA] TENSA connect failed: {e}")

    def _sha3_512_hash(self, data: str) -> str:
        """SHA3-512 hash for cryptographic audit trail."""
        return hashlib.sha3_512(data.encode("utf-8")).hexdigest()

    def _sha3_512_hash_short(self, data: str) -> str:
        """Short SHA3-512 hash for audit entries (first 16 hex chars)."""
        return self._sha3_512_hash(data)[:16]

    def check_rate_limit(self, entity_id: int) -> bool:
        """Check if entity is within rate limit. Returns True if allowed."""
        now = time.perf_counter()
        if now - self._window_start > self.window:
            self._action_counts.clear()
            self._window_start = now

        count = self._action_counts.get(entity_id, 0)
        if count >= self.max_actions:
            self._violations += 1
            self._log_threat(ThreatEvent(
                entity_id=entity_id,
                event_type="rate_limit",
                severity=min(1.0, (count - self.max_actions) / self.max_actions),
                details={"count": count, "limit": self.max_actions},
                timestamp=time.time(),
            ))
            return False

        self._action_counts[entity_id] = count + 1
        return True

    def check_integrity(self, world) -> bool:
        """Verify world state integrity via SHA3-512."""
        try:
            entities = list(world.entities.values())
            state_parts = [f"{e.id}:" for e in entities]
            for e in entities:
                if e.has("transform"):
                    t = e.get("transform")
                    state_parts.append(f"{t.x:.4f},{t.y:.4f}")
                if e.has("velocity"):
                    v = e.get("velocity")
                    state_parts.append(f"{v.vx:.4f},{v.vy:.4f}")
            state = "|".join(state_parts)
        except Exception:
            state = f"{world.count()}_{getattr(world, '_next_id', 0)}"

        new_hash = self._sha3_512_hash(state)
        old_hash = self._world_hash

        if old_hash and new_hash != old_hash:
            self._violations += 1
            self._log_threat(ThreatEvent(
                entity_id=-1,
                event_type="integrity",
                severity=0.95,
                details={"old_hash": old_hash[:16], "new_hash": new_hash[:16]},
                timestamp=time.time(),
            ))
            self._world_hash = new_hash
            return False

        self._world_hash = new_hash
        return True

    def audit(self, tick: int, entity_id: int, action: str) -> str:
        """Create SHA3-512 audited entry. Returns the full SHA3-512 hex digest."""
        prev_hash = self._audit_log[-1].hash if self._audit_log else ""
        self._chain_index += 1

        content = f"{tick}:{entity_id}:{action}:{self._chain_index}:{prev_hash}"
        entry_hash = self._sha3_512_hash(content)

        entry = AuditEntry(
            tick=tick,
            entity_id=entity_id,
            action=action,
            timestamp=time.perf_counter(),
            hash=entry_hash,
            prev_hash=prev_hash,
            chain_index=self._chain_index,
        )

        self._audit_log.append(entry)
        if len(self._audit_log) > 1000:
            self._audit_log = self._audit_log[-1000:]

        if self._tensa_available:
            self._publish_to_tensa(f"manta_audit:{content}")

        return entry_hash

    def detect_anomaly(self, entity_id: int, behavior_score: float) -> bool:
        """Detect anomalous behavior based on score deviation."""
        prev = self._anomaly_scores.get(entity_id, 0.5)
        deviation = abs(behavior_score - prev)
        self._anomaly_scores[entity_id] = behavior_score

        is_anomalous = deviation > 0.5
        if is_anomalous:
            self._violations += 1
            self._log_threat(ThreatEvent(
                entity_id=entity_id,
                event_type="anomaly",
                severity=min(1.0, deviation),
                details={
                    "previous_score": prev,
                    "current_score": behavior_score,
                    "deviation": deviation,
                },
                timestamp=time.time(),
            ))
        return is_anomalous

    def detect_injection(self, fact: str, confidence: float) -> bool:
        """
        Detect prompt injection / poisoned facts.

        Checks for suspicious patterns in generated facts
        before they reach the undisclosed proprietary model's NCC.
        """
        suspicious_patterns = [
            "rm -rf", "DROP TABLE", "<script>", "eval(",
            "__import__", "exec(", "os.system",
        ]
        lower = fact.lower()
        for pattern in suspicious_patterns:
            if pattern.lower() in lower:
                self._violations += 1
                self._log_threat(ThreatEvent(
                    entity_id=-1,
                    event_type="injection",
                    severity=0.9,
                    details={"fact": fact[:100], "pattern": pattern},
                    timestamp=time.time(),
                ))
                return True
        return False

    def _log_threat(self, event: ThreatEvent):
        """Log a threat event to local store and TENSA if available."""
        self._threat_events.append(event)
        if len(self._threat_events) > 100:
            self._threat_events = self._threat_events[-100:]

        if self._tensa_available:
            self._publish_to_tensa(
                f"threat:{event.event_type}:{event.severity:.2f}:"
                f"{json.dumps(event.details)[:200]}"
            )

    def _publish_to_tensa(self, data: str):
        """Publish a fact to the main TENSA blockchain."""
        try:
            from tensa_core import get_tensa_instance
            tensa = get_tensa_instance()
            if tensa and hasattr(tensa, 'record_event'):
                tensa.record_event(
                    event_type="manta_security",
                    data=data,
                    hash_val=self._sha3_512_hash_short(data),
                )
        except Exception:
            pass

    def verify_chain(self) -> bool:
        """Verify the local audit chain integrity including full SHA3-512 recomputation."""
        for i, entry in enumerate(self._audit_log):
            if i > 0:
                prev = self._audit_log[i - 1]
                if entry.prev_hash != prev.hash:
                    return False
                if entry.chain_index != prev.chain_index + 1:
                    return False
            content = f"{entry.tick}:{entry.entity_id}:{entry.action}:{entry.chain_index}:{entry.prev_hash}"
            expected_hash = self._sha3_512_hash(content)
            if entry.hash != expected_hash:
                return False
        return True

    def get_status(self) -> dict:
        chain_ok = self.verify_chain()
        return {
            "violations": self._violations,
            "audit_entries": len(self._audit_log),
            "chain_index": self._chain_index,
            "chain_verified": chain_ok,
            "tracked_entities": len(self._action_counts),
            "anomalies": len([s for s in self._anomaly_scores.values() if s > 0.8]),
            "threat_events": len(self._threat_events),
            "tensa_connected": self._tensa_available,
            "hash_algorithm": "SHA3-512",
            "genesis_hash": self._audit_log[0].hash if self._audit_log else None,
        }

    def get_threat_events(self, limit: int = 20) -> list[dict]:
        """Get recent threat events for reporting."""
        return [
            {
                "entity_id": e.entity_id,
                "type": e.event_type,
                "severity": e.severity,
                "details": e.details,
            }
            for e in self._threat_events[-limit:]
        ]

    def reset(self):
        self._action_counts.clear()
        self._audit_log.clear()
        self._violations = 0
        self._anomaly_scores.clear()
        self._threat_events.clear()
        self._chain_index = 0
        self._world_hash = ""


def create_manta_tensa() -> MantaTENSA:
    """Factory: create MantaTENSA security instance."""
    return MantaTENSA()


# Backwards compatibility alias
TENSA = MantaTENSA