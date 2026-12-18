"""
MANTA RAY — Error Handling & Recovery System.

Circuit breakers, fallback chains, and graceful degradation for all subsystems.
Not just try/except — structured error recovery with state tracking.
"""

import time
import traceback
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional, Any


class CircuitState(Enum):
    CLOSED = "closed"        # Normal operation
    OPEN = "open"            # Failing, bypass active
    HALF_OPEN = "half_open"  # Testing recovery


@dataclass
class ErrorRecord:
    """Record of an error occurrence."""
    timestamp: float = 0.0
    error_type: str = ""
    message: str = ""
    traceback: str = ""
    subsystem: str = ""
    severity: str = "warning"  # warning, error, critical


class CircuitBreaker:
    """
    Circuit breaker pattern: after N consecutive failures, open the circuit
    and use fallback. After timeout, try half-open (one test call).
    """

    def __init__(self, failure_threshold: int = 3, recovery_timeout: float = 30.0):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.state = CircuitState.CLOSED
        self.failure_count = 0
        self.success_count = 0
        self.last_failure_time = 0.0
        self.last_error: Optional[ErrorRecord] = None
        self.total_failures = 0
        self.total_successes = 0

    def call(self, fn: Callable, *args, fallback: Callable = None, **kwargs) -> Any:
        """Execute function with circuit breaker protection."""
        if self.state == CircuitState.OPEN:
            if time.time() - self.last_failure_time < self.recovery_timeout:
                # Still in timeout — use fallback
                if fallback:
                    return fallback(*args, **kwargs)
                return None
            else:
                # Timeout elapsed — try half-open
                self.state = CircuitState.HALF_OPEN

        try:
            result = fn(*args, **kwargs)
            self._on_success()
            return result
        except Exception as e:
            self._on_failure(e, fn.__module__)
            if fallback:
                return fallback(*args, **kwargs)
            raise

    def _on_success(self):
        if self.state == CircuitState.HALF_OPEN:
            self.success_count += 1
            if self.success_count >= 2:
                # Recovery confirmed
                self.state = CircuitState.CLOSED
                self.failure_count = 0
                self.success_count = 0
        else:
            self.failure_count = 0
            self.total_successes += 1

    def _on_failure(self, error: Exception, module: str):
        self.failure_count += 1
        self.total_failures += 1
        self.last_failure_time = time.time()
        self.last_error = ErrorRecord(
            timestamp=time.time(),
            error_type=type(error).__name__,
            message=str(error),
            traceback=traceback.format_exc(),
            subsystem=module,
            severity="critical" if self.failure_count >= self.failure_threshold else "error",
        )

        if self.failure_count >= self.failure_threshold:
            self.state = CircuitState.OPEN
            self.success_count = 0


class ErrorHandler:
    """
    Centralized error handling with:
    - Circuit breakers per subsystem
    - Fallback chains
    - Error aggregation and reporting
    - Auto-recovery monitoring
    """

    def __init__(self):
        self._breakers: dict[str, CircuitBreaker] = {}
        self._error_log: list[ErrorRecord] = []
        self._max_log_size = 1000

    def register_subsystem(self, name: str, failure_threshold: int = 3,
                           recovery_timeout: float = 30.0):
        """Register a subsystem with its own circuit breaker."""
        self._breakers[name] = CircuitBreaker(failure_threshold, recovery_timeout)

    def execute(self, subsystem: str, fn: Callable, *args,
                fallback: Callable = None, **kwargs) -> Any:
        """Execute a function through the subsystem's circuit breaker."""
        if subsystem not in self._breakers:
            self.register_subsystem(subsystem)

        breaker = self._breakers[subsystem]
        try:
            return breaker.call(fn, *args, fallback=fallback, **kwargs)
        except Exception as e:
            record = ErrorRecord(
                timestamp=time.time(),
                error_type=type(e).__name__,
                message=str(e),
                traceback=traceback.format_exc(),
                subsystem=subsystem,
                severity="critical",
            )
            self._error_log.append(record)
            if len(self._error_log) > self._max_log_size:
                self._error_log = self._error_log[-self._max_log_size:]
            raise

    def get_subsystem_status(self, name: str) -> dict:
        """Get circuit breaker status for a subsystem."""
        breaker = self._breakers.get(name)
        if not breaker:
            return {"status": "not_registered"}

        return {
            "state": breaker.state.value,
            "failure_count": breaker.failure_count,
            "total_failures": breaker.total_failures,
            "total_successes": breaker.total_successes,
            "last_error": breaker.last_error.message if breaker.last_error else None,
        }

    def get_recent_errors(self, count: int = 10) -> list:
        """Get most recent errors."""
        return [
            {
                "time": e.timestamp,
                "type": e.error_type,
                "message": e.message,
                "subsystem": e.subsystem,
                "severity": e.severity,
            }
            for e in self._error_log[-count:]
        ]

    def get_health_summary(self) -> dict:
        """Get overall error handling health."""
        statuses = {name: self.get_subsystem_status(name) for name in self._breakers}
        open_circuits = sum(1 for s in statuses.values() if s.get("state") == "open")
        recent_errors = len([e for e in self._error_log if time.time() - e.timestamp < 60])

        return {
            "subsystems": len(self._breakers),
            "open_circuits": open_circuits,
            "recent_errors_1m": recent_errors,
            "total_errors": len(self._error_log),
            "statuses": statuses,
        }

    def reset_subsystem(self, name: str):
        """Reset a subsystem's circuit breaker (manual recovery)."""
        if name in self._breakers:
            breaker = self._breakers[name]
            breaker.state = CircuitState.CLOSED
            breaker.failure_count = 0
            breaker.success_count = 0
