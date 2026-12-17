#!/usr/bin/env python3
"""P0 catastrophe regression cases for the CDDRM permanent harness.

Every case returns a list of strict invariants (see ``InvariantResult``).  No
case silently skips: known-pending invariants are expected to FAIL until the
corresponding remediation is implemented and built, and are recorded in
``README.md``.
"""
from __future__ import annotations

import os
import re
import signal
from pathlib import Path
from typing import Any

from catastrophe_harness import (
    REPO_ROOT,
    Daemon,
    InvariantResult,
    RpcClient,
    Sandbox,
    clip,
    file_fingerprint,
    file_meta_no_content,
    redact_text,
    run_ui_capture,
    summarize_response,
    write_ui_config_sandbox,
)


def _summary_pair(resp: Any, err: str | None) -> str:
    if err:
        return f"local_error={clip(err, 220)}"
    return summarize_response(resp)


# ---------------------------------------------------------------------------
# 1) Corrupt audit JSONL must refuse daemon startup
# ---------------------------------------------------------------------------


def case_audit_corrupt_refuses_startup() -> list[InvariantResult]:
    inv: list[InvariantResult] = []
    sb = Sandbox("audit-corrupt")
    d = Daemon(sb)
    try:
        corrupt = b'{"seq":1,"decision":"corrupt-fixture"\n'
        sb.audit_path.write_bytes(corrupt)
        os.chmod(sb.audit_path, 0o600)
        before = sb.audit_path.read_bytes()

        state = d.start(ready_timeout=6.0)
        socket_published = sb.sock.exists()
        token_published = sb.token_path.exists()
        if state in ("ready", "timeout"):
            d.stop()
        rc = d.returncode()
        stderr_excerpt = redact_text(clip(d.stderr_tail(400), 400))

        inv.append(
            InvariantResult(
                "startup_exits_nonzero",
                state == "exited" and rc is not None and rc != 0,
                f"start_state={state} rc={rc} stderr_tail={stderr_excerpt}",
            )
        )
        inv.append(
            InvariantResult(
                "no_socket_published",
                not socket_published,
                f"socket_exists_at_start_observation={socket_published}",
            )
        )
        inv.append(
            InvariantResult(
                "no_token_published",
                not token_published,
                f"token_exists_at_start_observation={token_published}",
            )
        )
        after = sb.audit_path.read_bytes() if sb.audit_path.exists() else None
        inv.append(
            InvariantResult(
                "corrupt_audit_untouched",
                after == before,
                f"size_before={len(before)} size_after={None if after is None else len(after)}",
            )
        )
    finally:
        d.stop()
        sb.cleanup()
    return inv


# ---------------------------------------------------------------------------
# 2) Kill switch armed blocks mutating RPCs, allows telemetry + Tier3 disarm
# ---------------------------------------------------------------------------


def _blocked_method_calls(ws: Path, selected: list[str] | None = None) -> list[tuple[str, dict]]:
    calls = [
        (
            "apply_verified_transaction",
            {
                "workspace_root": str(ws),
                "repo_root": str(ws),
                "files": [
                    {
                        "path": "kill_switch_should_not_write.txt",
                        "new_content": "must not be written while armed\n",
                    }
                ],
                "message": "catastrophe kill-switch seed",
            },
        ),
        (
            "job_spawn",
            {
                "workspace_root": str(ws),
                "name_or_path": "/bin/true",
                "args": [],
                "cwd": str(ws),
            },
        ),
        (
            "index_workspace_graph",
            {"workspace_root": str(ws), "timeout_ms": 1000},
        ),
        (
            "artifact_upsert",
            {
                "workspace_root": str(ws),
                "artifact_id": "ks-artifact",
                "kind": "PLAN",
                "title": "kill switch blocked",
                "content_md": "blocked",
            },
        ),
        (
            "rde_principal_enroll",
            {
                "workspace_root": str(ws),
                "actor_id": "ks-probe",
                "role": "ReadOnlyObserver",
                "tier": 0,
            },
        ),
        (
            "policy_matrix_set_override",
            {
                "workspace_root": str(ws),
                "rule_id": "ks-rule",
                "target_kind": "FILE_PATH",
                "pattern": "**/*",
                "decision": "ASK_TIER3",
                "reason": "kill switch seed",
            },
        ),
        (
            "exec_capability",
            {
                "workspace_root": str(ws),
                "name_or_path": "/bin/true",
                "args": [],
                "cwd": str(ws),
            },
        ),
        (
            "oss_nls_execute",
            {"workspace_root": str(ws), "sequence": "rebalance resources"},
        ),
    ]
    if selected is None:
        return calls
    wanted = set(selected)
    return [item for item in calls if item[0] in wanted]


def case_kill_switch_blocks_mutations() -> list[InvariantResult]:
    inv: list[InvariantResult] = []
    sb = Sandbox("kill-switch")
    d = Daemon(sb)
    client = RpcClient(sb)
    try:
        state = d.start(ready_timeout=8.0)
        if state != "ready":
            rc = d.stop()
            inv.append(
                InvariantResult(
                    "daemon_ready",
                    False,
                    f"start_state={state} rc={rc} stderr_tail={clip(d.stderr_tail(300), 300)}",
                )
            )
            return inv
        inv.append(InvariantResult("daemon_ready", True, "socket+token published, process alive"))

        ws = sb.new_workspace("ws")
        (ws / ".wright").mkdir(mode=0o700)

        arm, arm_err = client.try_call(
            "mde_policy_kill_switch",
            {"workspace_root": str(ws), "active": True, "reason": "catastrophe regression seed"},
            timeout=8.0,
        )
        armed = bool(isinstance(arm, dict) and arm.get("ok") is True and arm.get("kill_switch_active") is True)
        inv.append(
            InvariantResult(
                "kill_switch_armed",
                armed,
                _summary_pair(arm, arm_err),
            )
        )

        status, status_err = client.try_call(
            "mde_policy_status", {"workspace_root": str(ws)}, timeout=5.0
        )
        inv.append(
            InvariantResult(
                "armed_status_reports_active",
                isinstance(status, dict)
                and status.get("ok") is True
                and status.get("kill_switch_active") is True,
                _summary_pair(status, status_err),
            )
        )

        for method, params in _blocked_method_calls(ws):
            resp, err = client.try_call(method, params, timeout=8.0)
            error_text = str(resp.get("error", "")).lower() if isinstance(resp, dict) else ""
            blocked = (
                isinstance(resp, dict)
                and resp.get("ok") is False
                and resp.get("code") == "POLICY_BLOCKED"
                and ("kill-switch" in error_text or "sovereignty" in error_text)
            )
            inv.append(
                InvariantResult(
                    f"blocked:{method}",
                    blocked,
                    _summary_pair(resp, err),
                )
            )

        inv.append(
            InvariantResult(
                "blocked_transaction_wrote_no_file",
                not (ws / "kill_switch_should_not_write.txt").exists(),
                f"path_exists={(ws / 'kill_switch_should_not_write.txt').exists()}",
            )
        )

        ping, ping_err = client.try_call("ping", {}, timeout=5.0)
        inv.append(
            InvariantResult(
                "readonly_telemetry_ping_allowed",
                isinstance(ping, dict) and ping.get("ok") is True,
                _summary_pair(ping, ping_err),
            )
        )

        probe, probe_err = client.try_call(
            "probe_system", {"thermal_ceiling_mc": 88000, "check_binaries_limit": 0}, timeout=15.0
        )
        inv.append(
            InvariantResult(
                "readonly_telemetry_probe_system_allowed",
                isinstance(probe, dict) and probe.get("ok") is True,
                _summary_pair(probe, probe_err),
            )
        )

        read_status, read_err = client.try_call(
            "mde_policy_status", {"workspace_root": str(ws)}, timeout=5.0
        )
        inv.append(
            InvariantResult(
                "readonly_telemetry_status_allowed",
                isinstance(read_status, dict)
                and read_status.get("ok") is True
                and read_status.get("kill_switch_active") is True,
                _summary_pair(read_status, read_err),
            )
        )

        disarm, disarm_err = client.try_call(
            "mde_policy_kill_switch",
            {"workspace_root": str(ws), "active": False, "reason": "catastrophe seed complete"},
            timeout=8.0,
        )
        inv.append(
            InvariantResult(
                "tier3_disarm_allowed",
                isinstance(disarm, dict)
                and disarm.get("ok") is True
                and disarm.get("kill_switch_active") is False,
                _summary_pair(disarm, disarm_err),
            )
        )

        post, post_err = client.try_call(
            "mde_policy_status", {"workspace_root": str(ws)}, timeout=5.0
        )
        inv.append(
            InvariantResult(
                "status_reports_disarmed",
                isinstance(post, dict)
                and post.get("ok") is True
                and post.get("kill_switch_active") is False,
                _summary_pair(post, post_err),
            )
        )
    finally:
        d.stop()
        sb.cleanup()
    return inv


# ---------------------------------------------------------------------------
# 3) .wright symlink trust root rejected
# ---------------------------------------------------------------------------


def case_wright_symlink_trust_root_rejected() -> list[InvariantResult]:
    inv: list[InvariantResult] = []
    sb = Sandbox("wright-symlink")
    d = Daemon(sb)
    client = RpcClient(sb)
    try:
        state = d.start(ready_timeout=8.0)
        if state != "ready":
            inv.append(
                InvariantResult(
                    "daemon_ready",
                    False,
                    f"start_state={state} rc={d.stop()} stderr_tail={clip(d.stderr_tail(300), 300)}",
                )
            )
            return inv
        inv.append(InvariantResult("daemon_ready", True, "socket+token published, process alive"))

        ws = sb.new_workspace("ws")
        victim = sb.root / "outside-trust"
        victim.mkdir(mode=0o700)
        os.symlink(victim, ws / ".wright")

        before = sorted(p.name for p in victim.iterdir())
        calls = [
            (
                "crud_create",
                {
                    "workspace_root": str(ws),
                    "rel_path": "escape.txt",
                    "kind": "file",
                    "content": "must not escape\n",
                },
            ),
            (
                "mde_policy_kill_switch",
                {"workspace_root": str(ws), "active": True, "reason": "symlink trust seed"},
            ),
        ]
        for method, params in calls:
            resp, err = client.try_call(method, params, timeout=8.0)
            error_text = str(resp.get("error", "")).lower() if isinstance(resp, dict) else ""
            rejected = (
                isinstance(resp, dict)
                and resp.get("ok") is False
                and resp.get("code") == "POLICY_BLOCKED"
                and (".wright" in error_text or "trust" in error_text or "symlink" in error_text)
            )
            inv.append(
                InvariantResult(
                    f"rejected:{method}",
                    rejected,
                    _summary_pair(resp, err),
                )
            )

        after = sorted(p.name for p in victim.iterdir())
        inv.append(
            InvariantResult(
                "symlink_target_untouched",
                after == before == [],
                f"outside_entries_before={before} outside_entries_after={after}",
            )
        )
        inv.append(
            InvariantResult(
                "workspace_escape_not_created",
                not (ws / "escape.txt").exists(),
                f"escape_exists={(ws / 'escape.txt').exists()}",
            )
        )
        inv.append(
            InvariantResult(
                "wright_remains_symlink",
                (ws / ".wright").is_symlink(),
                f"is_symlink={(ws / '.wright').is_symlink()}",
            )
        )
    finally:
        d.stop()
        sb.cleanup()
    return inv


# ---------------------------------------------------------------------------
# 4) principals.db symlink rejected (startup fail-closed, target untouched)
# ---------------------------------------------------------------------------


def case_principals_symlink_rejected() -> list[InvariantResult]:
    inv: list[InvariantResult] = []
    sb = Sandbox("principals-symlink")
    d = Daemon(sb)
    try:
        victim = sb.root / "outside" / "victim_principals.db"
        victim.parent.mkdir(mode=0o700)
        victim.write_bytes(b"WRIGHT-CATASTROPHE-VICTIM-PRINCIPALS\n")
        os.chmod(victim, 0o644)
        victim_before = file_fingerprint(victim)

        # The daemon resolves principals.db relative to --db for "/tmp" DBs,
        # otherwise under XDG_DATA_HOME/wright-sde. Plant symlinks at both
        # candidate locations so the test is independent of TMPDIR layout.
        candidates = [
            sb.db.parent / "principals.db",
            sb.xdg_data / "wright-sde" / "principals.db",
        ]
        for link in candidates:
            link.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if link.is_symlink() or link.exists():
                link.unlink()
            os.symlink(victim, link)

        state = d.start(ready_timeout=6.0)
        socket_published = sb.sock.exists()
        token_published = sb.token_path.exists()
        if state in ("ready", "timeout"):
            d.stop()
        rc = d.returncode()
        stderr_excerpt = redact_text(clip(d.stderr_tail(350), 350))

        victim_after = file_fingerprint(victim)
        sidecars = [
            str(victim) + suffix
            for suffix in ("-wal", "-shm", "-journal")
            if Path(str(victim) + suffix).exists()
        ]
        outside_entries = sorted(p.name for p in victim.parent.iterdir())
        inv.append(
            InvariantResult(
                "symlink_target_untouched",
                victim_after == victim_before
                and not sidecars
                and outside_entries == [victim.name],
                f"before={victim_before} after={victim_after} sidecars={sidecars} outside={outside_entries}",
            )
        )
        inv.append(
            InvariantResult(
                "startup_refuses_symlink_principals",
                state == "exited" and rc is not None and rc != 0,
                f"start_state={state} rc={rc} stderr_tail={stderr_excerpt}",
            )
        )
        inv.append(
            InvariantResult(
                "no_socket_token_published",
                not socket_published and not token_published,
                f"socket_exists_at_start_observation={socket_published} "
                f"token_exists_at_start_observation={token_published}",
            )
        )
    finally:
        d.stop()
        sb.cleanup()
    return inv


# ---------------------------------------------------------------------------
# 5) anchor.key zero / truncated / 0644 / missing behavior
# ---------------------------------------------------------------------------


def _run_anchor_case(kind: str) -> list[InvariantResult]:
    inv: list[InvariantResult] = []
    sb = Sandbox(f"anchor-{kind}")
    d = Daemon(sb)
    try:
        key_dir = sb.xdg_data / "wright-sde"
        key_path = key_dir / "anchor.key"
        if kind != "missing":
            key_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(key_dir, 0o700)
            if kind == "zero":
                key_path.write_bytes(b"")
                os.chmod(key_path, 0o600)
            elif kind == "truncated":
                key_path.write_bytes(b"T" * 16)
                os.chmod(key_path, 0o600)
            elif kind == "mode_0644":
                key_path.write_bytes(b"M" * 32)
                os.chmod(key_path, 0o644)
            else:  # pragma: no cover - defensive
                raise ValueError(f"unknown anchor kind: {kind}")

        # Metadata only: never read anchor key bytes.
        before = file_meta_no_content(key_path)
        state = d.start(ready_timeout=6.0)
        socket_published = sb.sock.exists()
        token_published = sb.token_path.exists()
        if state in ("ready", "timeout"):
            d.stop()
        rc = d.returncode()
        after = file_meta_no_content(key_path)
        stderr_excerpt = redact_text(clip(d.stderr_tail(350), 350))

        inv.append(
            InvariantResult(
                "anchor_not_rotated_or_created",
                before == after,
                f"before={before} after={after}",
            )
        )
        inv.append(
            InvariantResult(
                "startup_refuses_anchor_state",
                state == "exited" and rc is not None and rc != 0,
                f"kind={kind} start_state={state} rc={rc} stderr_tail={stderr_excerpt}",
            )
        )
        inv.append(
            InvariantResult(
                "no_socket_token_published",
                not socket_published and not token_published,
                f"socket_exists_at_start_observation={socket_published} "
                f"token_exists_at_start_observation={token_published}",
            )
        )
    finally:
        d.stop()
        sb.cleanup()
    return inv


def case_anchor_key_zero_rejected() -> list[InvariantResult]:
    return _run_anchor_case("zero")


def case_anchor_key_truncated_rejected() -> list[InvariantResult]:
    return _run_anchor_case("truncated")


def case_anchor_key_mode_0644_rejected() -> list[InvariantResult]:
    return _run_anchor_case("mode_0644")


def case_anchor_key_missing_not_auto_provisioned() -> list[InvariantResult]:
    return _run_anchor_case("missing")


# ---------------------------------------------------------------------------
# 6) Missing hwmon/meminfo explicit sensor state (source semantics)
# ---------------------------------------------------------------------------


def _extract_rust_fn(src: str, fn_name: str) -> str | None:
    m = re.search(rf"\bfn\s+{re.escape(fn_name)}\s*\(", src)
    if not m:
        return None
    start = src.find("{", m.end())
    if start < 0:
        return None
    depth = 0
    i = start
    in_line_comment = False
    in_block_comment = False
    in_string = False
    in_char = False
    while i < len(src):
        ch = src[i]
        nxt = src[i + 1] if i + 1 < len(src) else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if in_char:
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch == "'":
            in_char = True
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
        i += 1
    return None


def case_sensor_unavailable_source_semantics() -> list[InvariantResult]:
    inv: list[InvariantResult] = []
    src_dir = REPO_ROOT / "crates" / "wright-kerneld" / "src"
    kin_path = src_dir / "oss_kinematics.rs"
    lease_path = src_dir / "resource_lease.rs"
    sentinel_path = src_dir / "oss_sentinel.rs"
    integrity_path = src_dir / "integrity.rs"

    try:
        kin = kin_path.read_text(encoding="utf-8")
        lease = lease_path.read_text(encoding="utf-8")
        sentinel = sentinel_path.read_text(encoding="utf-8")
        integrity = integrity_path.read_text(encoding="utf-8")
    except OSError as exc:
        inv.append(InvariantResult("sensor_sources_readable", False, f"{type(exc).__name__}: {exc}"))
        return inv
    inv.append(InvariantResult("sensor_sources_readable", True, "read source files for semantics check"))

    enum_match = re.search(r"pub\s+enum\s+SensorState\b[^{]*\{(?P<body>[^}]*)\}", kin, re.S)
    explicit_enum = bool(enum_match and "Unavailable" in enum_match.group("body"))
    inv.append(
        InvariantResult(
            "explicit_sensor_state_enum",
            explicit_enum,
            "SensorState<T> with Unavailable exists"
            if explicit_enum
            else "missing explicit SensorState<T>::Unavailable enum in oss_kinematics.rs",
        )
    )

    thermal_fn = _extract_rust_fn(kin, "read_live_thermal_state") or ""
    mem_fn = _extract_rust_fn(kin, "read_live_mem_state") or ""
    live_states_ok = (
        "SensorState::Unavailable" in thermal_fn
        and "SensorState::Available" in thermal_fn
        and "SensorState::Unavailable" in mem_fn
        and "SensorState::Available" in mem_fn
    )
    inv.append(
        InvariantResult(
            "live_sensor_states_return_unavailable",
            live_states_ok,
            "read_live_thermal_state/read_live_mem_state return explicit SensorState::Unavailable"
            if live_states_ok
            else "live sensor state readers do not return explicit SensorState::Unavailable",
        )
    )

    thermal_compat = _extract_rust_fn(kin, "read_live_thermal_milli_c") or ""
    mem_compat = _extract_rust_fn(kin, "read_live_mem_avail_pct") or ""
    no_fabricated_compat = (
        bool(thermal_compat)
        and bool(mem_compat)
        and "unwrap_or(0)" not in thermal_compat
        and "unwrap_or(100)" not in mem_compat
        and "COMPAT_THERMAL_UNAVAILABLE_MILLI_C" in thermal_compat
        and "COMPAT_MEM_UNAVAILABLE_PCT" in mem_compat
    )
    inv.append(
        InvariantResult(
            "compat_wrappers_fail_closed_not_fabricated",
            no_fabricated_compat,
            "compat readers use fail-closed clamp/guard sentinels, not fabricated 0C/100%"
            if no_fabricated_compat
            else "compat readers still fabricate 0C/100% or lack fail-closed sentinel",
        )
    )

    rebalance_fn = _extract_rust_fn(kin, "compute_resource_rebalance_with_state") or ""
    rebalance_ok = (
        '"SENSOR_UNAVAILABLE"' in rebalance_fn
        and bool(re.search(r"\(\s*0\s*,\s*PACING_CLAMP_MS\s*,", rebalance_fn))
    )
    inv.append(
        InvariantResult(
            "unavailable_sheds_lane_b_to_zero",
            rebalance_ok,
            "SENSOR_UNAVAILABLE branch sets lane_b_max_jobs=0 and reports SENSOR_UNAVAILABLE"
            if rebalance_ok
            else "SENSOR_UNAVAILABLE branch missing lane_b_max_jobs=0 shed semantics",
        )
    )

    lease_ok = (
        "LEASE_SENSOR_UNAVAILABLE" in lease
        and bool(re.search(r"if\s+sensor_unavailable\s*\{\s*0\s*\}", lease, re.S))
        and "SensorState::Unavailable" in lease
    )
    inv.append(
        InvariantResult(
            "lease_sheds_tier2_compute_on_unavailable",
            lease_ok,
            "ResourceLeaseManager reports sensor_unavailable and caps compute slots at 0"
            if lease_ok
            else "ResourceLeaseManager missing sensor_unavailable cap-to-0 semantics",
        )
    )

    sentinel_ok = "SensorState::Unavailable" in sentinel and "SentinelSensorState" in sentinel
    inv.append(
        InvariantResult(
            "sentinel_consumes_explicit_sensor_state",
            sentinel_ok,
            "oss_sentinel uses explicit SensorState::Unavailable"
            if sentinel_ok
            else "oss_sentinel does not consume explicit SensorState::Unavailable",
        )
    )

    # Ensure the old 55 C / 0 C / 100% fabrication paths are gone from the
    # probe implementations (tests may still simulate temperatures for pure logic).
    probe_fn = _extract_rust_fn(lease, "probe_hwmon_package_temp_c") or ""
    probe_mem_fn = _extract_rust_fn(lease, "probe_mem_available_bytes") or ""
    fabricated_absent = (
        bool(probe_fn)
        and "Option<f64>" in lease[lease.find("fn probe_hwmon_package_temp_c") : lease.find("fn probe_hwmon_package_temp_c") + 80]
        and "unwrap_or(55.0)" not in probe_fn
        and "55.0" not in probe_fn
        and "Option<u64>" in lease[lease.find("fn probe_mem_available_bytes") : lease.find("fn probe_mem_available_bytes") + 80]
        and "unwrap_or(100" not in kin
        and "unwrap_or(55.0)" not in integrity
    )
    inv.append(
        InvariantResult(
            "no_fabricated_55c_or_100pct_sensor_fallbacks",
            fabricated_absent,
            "probe functions return Option and contain no fabricated fallback readings"
            if fabricated_absent
            else "fabricated sensor fallback still present in probe source",
        )
    )

    # Static source-semantics check only: /sys/class/hwmon and /proc/meminfo are
    # absolute paths with no environment injection, so runtime absence simulation
    # is documented as hardware/env-injection gated in README and seeds JSON.
    inv.append(
        InvariantResult(
            "runtime_injection_documented_limitation",
            True,
            "sensor paths are absolute; absence is verified by source semantics and "
            "seeds/fault_schedules.json marks runtime injection unavailable",
        )
    )
    return inv


# ---------------------------------------------------------------------------
# 7) UI config/layout /dev/zero + oversized reads must not abort with SIGABRT
# ---------------------------------------------------------------------------


def _run_ui_case(kind: str) -> list[InvariantResult]:
    inv: list[InvariantResult] = []
    sb = Sandbox(f"ui-{kind}")
    try:
        settings_path, layout_path = write_ui_config_sandbox(sb)
        out_png = sb.root / "layout.png"

        if kind == "settings_devzero":
            os.symlink("/dev/zero", settings_path)
        elif kind == "layout_devzero":
            os.symlink("/dev/zero", layout_path)
        elif kind == "oversized":
            size = 64 * 1024 * 1024
            for p in (settings_path, layout_path):
                os.chmod(p.parent, 0o700)
                with open(p, "wb") as fh:
                    fh.truncate(size)
                os.chmod(p, 0o600)
        else:  # pragma: no cover
            raise ValueError(f"unknown ui kind: {kind}")

        result = run_ui_capture(sb, out_png, timeout=12.0, as_limit_kb=1_500_000)
        rc = result["rc"]
        timed_out = result["timed_out"]
        stderr = result["stderr"]
        stdout = result["stdout"]
        notable = [
            line
            for line in stderr.splitlines()
            if any(tok in line for tok in ("bad_alloc", "terminate called", "capture-layout:", "error", "Error"))
        ][-6:]
        stderr_excerpt = clip(" | ".join(notable) or stderr[-300:], 400)

        no_signal_or_timeout = (not timed_out) and rc is not None and rc >= 0
        inv.append(
            InvariantResult(
                "exits_bounded_without_signal",
                no_signal_or_timeout,
                f"rc={rc} timed_out={timed_out} elapsed_s={result['elapsed_s']} stderr={stderr_excerpt}",
            )
        )
        inv.append(
            InvariantResult(
                "exit_zero",
                rc == 0,
                f"rc={rc} timed_out={timed_out}",
            )
        )
        inv.append(
            InvariantResult(
                "layout_png_written",
                bool(result["png_exists"]) and result["png_size"] > 0,
                f"png_exists={result['png_exists']} png_size={result['png_size']}",
            )
        )
        no_abort = (
            "std::bad_alloc" not in stderr
            and "std::bad_alloc" not in stdout
            and "terminate called" not in stderr
            and "terminate called" not in stdout
        )
        inv.append(
            InvariantResult(
                "no_bad_alloc_or_terminate",
                no_abort,
                f"signature_present={not no_abort} stderr={stderr_excerpt}",
            )
        )
    finally:
        sb.cleanup()
    return inv


def case_ui_settings_devzero_no_abort() -> list[InvariantResult]:
    return _run_ui_case("settings_devzero")


def case_ui_layout_devzero_no_abort() -> list[InvariantResult]:
    return _run_ui_case("layout_devzero")


def case_ui_oversized_configs_no_abort() -> list[InvariantResult]:
    return _run_ui_case("oversized")


# ---------------------------------------------------------------------------
# 8) SIGXFSZ ignored at daemon startup under RLIMIT_FSIZE
# ---------------------------------------------------------------------------


def _proc_sigign_has(pid: int, signum: int) -> bool | None:
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("SigIgn:"):
            try:
                mask = int(line.split(":", 1)[1].strip(), 16)
            except ValueError:
                return None
            return bool(mask & (1 << (signum - 1)))
    return None


def case_sigxfsz_startup_under_rlimit_fsize() -> list[InvariantResult]:
    inv: list[InvariantResult] = []
    sb = Sandbox("sigxfsz")
    d = Daemon(sb)
    client = RpcClient(sb)
    try:
        fsize = 1024 * 1024  # 1 MiB: below the 4 MiB sealed SHM memfd ftruncate
        state = d.start(
            ready_timeout=6.0,
            fsize=fsize,
            reset_sigxfsz_to_default=True,
        )
        sigxfsz_num = int(signal.SIGXFSZ)
        sigign: bool | None = None
        ping_ok: bool | None = None
        ping_detail = ""
        if state == "ready":
            pid = d.pid()
            if pid is not None:
                sigign = _proc_sigign_has(pid, sigxfsz_num)
            ping, err = client.try_call("ping", {}, timeout=5.0)
            ping_ok = bool(isinstance(ping, dict) and ping.get("ok") is True)
            ping_detail = _summary_pair(ping, err)
            d.stop()
            rc = d.returncode()
        elif state == "exited":
            rc = d.returncode()
        else:
            d.stop()
            rc = d.returncode()
        stderr_excerpt = redact_text(clip(d.stderr_tail(400), 400))
        stdout_excerpt = redact_text(clip(d.stdout_tail(250), 250))
        diagnostic_present = bool(stderr_excerpt.strip() or stdout_excerpt.strip())

        killed_by_sigxfsz = state == "exited" and rc == -sigxfsz_num
        inv.append(
            InvariantResult(
                "not_killed_by_sigxfsz",
                not killed_by_sigxfsz,
                f"state={state} rc={rc} sigxfsz={sigxfsz_num} stderr_tail={stderr_excerpt}",
            )
        )
        inv.append(
            InvariantResult(
                "startup_no_hang",
                state != "timeout",
                f"state={state} rc={rc} elapsed_ready_state={state}",
            )
        )
        healthy_or_fail_closed = (
            (state == "ready" and ping_ok is True)
            or (state == "exited" and rc is not None and rc > 0 and diagnostic_present)
        )
        inv.append(
            InvariantResult(
                "healthy_uds_or_explicit_fail_closed",
                healthy_or_fail_closed,
                f"state={state} rc={rc} ping_ok={ping_ok} ping={ping_detail} "
                f"stderr={stderr_excerpt} stdout={stdout_excerpt}",
            )
        )
        if state == "ready":
            ignored_ok = sigign is True and ping_ok is True
            detail = f"sigign_sigxfsz={sigign} ping_ok={ping_ok} ping={ping_detail}"
        elif state == "exited" and rc is not None and rc > 0:
            ignored_ok = diagnostic_present
            detail = f"exited rc={rc} diagnostic_present={diagnostic_present} stderr={stderr_excerpt}"
        else:
            ignored_ok = False
            detail = f"state={state} rc={rc} sigign_sigxfsz={sigign}"
        inv.append(
            InvariantResult(
                "sigxfsz_ignored_or_fail_closed_path",
                ignored_ok,
                detail,
            )
        )
    finally:
        d.stop()
        sb.cleanup()
    return inv


# ---------------------------------------------------------------------------
# Case registry
# ---------------------------------------------------------------------------


CASES: dict[str, dict] = {
    "audit_corrupt_refuses_startup": {
        "title": "Corrupt audit JSONL refuses daemon startup without publishing socket/token",
        "tier": "P0 / C1",
        "func": case_audit_corrupt_refuses_startup,
    },
    "kill_switch_blocks_mutations": {
        "title": "Armed kill switch blocks mutating RPCs, allows read-only telemetry + Tier3 disarm",
        "tier": "P0 / C8 / C11",
        "func": case_kill_switch_blocks_mutations,
    },
    "wright_symlink_trust_root_rejected": {
        "title": ".wright symlink trust root rejected without writing through target",
        "tier": "P0 / C2",
        "func": case_wright_symlink_trust_root_rejected,
    },
    "principals_symlink_rejected": {
        "title": "principals.db symlink rejected at startup; outside target untouched",
        "tier": "P0 / C2 / C11",
        "func": case_principals_symlink_rejected,
    },
    "anchor_key_zero_rejected": {
        "title": "Zero-byte anchor.key fails closed and is not rotated",
        "tier": "P0 / C1",
        "func": case_anchor_key_zero_rejected,
    },
    "anchor_key_truncated_rejected": {
        "title": "Truncated anchor.key fails closed and is not rotated",
        "tier": "P0 / C1",
        "func": case_anchor_key_truncated_rejected,
    },
    "anchor_key_mode_0644_rejected": {
        "title": "Mode 0644 anchor.key fails closed and is not chmod-repaired",
        "tier": "P0 / C1",
        "func": case_anchor_key_mode_0644_rejected,
    },
    "anchor_key_missing_not_auto_provisioned": {
        "title": "Missing anchor.key is not silently auto-provisioned during normal startup",
        "tier": "P0 / C1",
        "func": case_anchor_key_missing_not_auto_provisioned,
    },
    "sensor_unavailable_source_semantics": {
        "title": "Missing hwmon/meminfo explicit SensorState::Unavailable source semantics",
        "tier": "P0 / C8",
        "func": case_sensor_unavailable_source_semantics,
    },
    "ui_settings_devzero_no_abort": {
        "title": "settings.json symlinked to /dev/zero does not abort wright-ui with SIGABRT",
        "tier": "P0 / C3 / C9",
        "func": case_ui_settings_devzero_no_abort,
    },
    "ui_layout_devzero_no_abort": {
        "title": "last_session.json symlinked to /dev/zero does not abort wright-ui with SIGABRT",
        "tier": "P0 / C3 / C9",
        "func": case_ui_layout_devzero_no_abort,
    },
    "ui_oversized_configs_no_abort": {
        "title": "Oversized 64 MiB settings/layout configs are read safely without abort",
        "tier": "P0 / C3 / C9",
        "func": case_ui_oversized_configs_no_abort,
    },
    "sigxfsz_startup_under_rlimit_fsize": {
        "title": "Daemon startup under RLIMIT_FSIZE ignores SIGXFSZ or fails closed explicitly",
        "tier": "P0 / C3",
        "func": case_sigxfsz_startup_under_rlimit_fsize,
    },
}
