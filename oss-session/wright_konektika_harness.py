#!/usr/bin/env python3
"""Personal Wright MDE <-> Konektika SEI & Reference Lakehouse Harness.

Connects M's personal Wright MDE workspace (`/home/kira0/wright-sde`) to the
full local Konektika SEI runtime stack and the read-only 48-view Global
Reference Lakehouse (`/mnt/kira1/saasdex-research-data/governance/lakehouse.duckdb`).

Security & Sovereignty Invariants (wright-sde/AGENTS.md + PolyARCH RULES.md):
- **Airgap-safe default:** Zero sockets are opened unless `--enable-loopback`
  is passed or `WRIGHT_PERSONAL_KONEKTIKA=1` is explicitly set in the env.
- **Loopback-only (`127.0.0.1`):** Non-loopback hosts, NIM proxy (`:8030`), and
  TENSA decoy honeypot ports (`2222`, `3307`, `5433`, `6380`) are permanently
  rejected with `POLICY_BLOCKED` before any socket is created.
- **Konektika SEI native synthesis only:** Replies attributed to external LLMs
  (`nim`, `ollama`, `openai`, `anthropic`, `gpt`, `cloud`) fail the epistemic
  honesty check.
- **Zero live DB writes:** Never opens `/home/kira0/.qwen/konektika.db` for
  writing, never mutates developmental/ethical state, never touches secrets,
  and always attaches the reference DuckDB lakehouse strictly `read_only=True`.
- **Deterministic receipts:** `--json` emits canonical sorted RFC-8259 JSON
  with `allow_nan=False` and a deterministic `receipt_sha256` digest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Optional

SCHEMA_VERSION = "wright-personal-konektika-harness-v1"

LOOPBACK_HOST = "127.0.0.1"
BLOCKED_PORTS: frozenset[int] = frozenset({2222, 3307, 5433, 6380, 8030})
EXTERNAL_MODEL_MARKERS: tuple[str, ...] = (
    "nim",
    "ollama",
    "openai",
    "anthropic",
    "gpt-",
    "cloud",
)
MAX_BODY_BYTES = 262_144
DEFAULT_TIMEOUT_S = 5.0
MAX_TIMEOUT_S = 30.0

DEFAULT_PORTS: dict[str, int] = {
    "cognitive": 8767,
    "governance": 8766,
    "api": 8700,
    "kre": 9111,
    "complex_systems": 8771,
    "unified_dynamics": 8772,
    "bound": 8792,
}

ALLOWED_COMPLEX_ENDPOINTS: frozenset[str] = frozenset(
    {
        "lyapunov",
        "scale-invariance",
        "hausdorff",
        "transfer-entropy",
        "ks-entropy",
        "fisher-geometry",
        "persistent-homology",
        "percolation",
        "rg-flow",
        "reservoir-computing",
        "statistics",
        "trend-detection",
        "anomaly-detection",
        "autocorrelation",
        "spectral-analysis",
        "compare",
        "normalize",
        "smooth",
    }
)

DEFAULT_LAKE_ROOT = Path(
    os.environ.get("KONEKTIKA_REFERENCE_LAKE_DIR", "/mnt/kira1/saasdex-research-data")
)
_VIEW_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
RESTRICTED_OSS_VIEWS: frozenset[str] = frozenset(
    {
        "fx_fred_all_series",
        "std_iso4217_decimals",
        "std_iso4217_historic",
        "std_iso3166_to_iso4217",
    }
)


def validate_loopback_endpoint(host: str, port: int) -> None:
    """Fail-closed guard: allow strictly 127.0.0.1 and refuse NIM/honeypot ports."""
    if host != LOOPBACK_HOST:
        raise ValueError(f"POLICY_BLOCKED: non-loopback host refused ({host!r})")
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError(f"POLICY_BLOCKED: invalid port ({port!r})")
    if port in BLOCKED_PORTS:
        raise ValueError(f"POLICY_BLOCKED: forbidden port refused ({port})")


def validate_timeout(timeout_s: float) -> float:
    t = float(timeout_s)
    if not math.isfinite(t) or t <= 0.0 or t > MAX_TIMEOUT_S:
        raise ValueError(f"Timeout must be in (0, {MAX_TIMEOUT_S}] seconds, got {timeout_s!r}")
    return t


def loopback_enabled(cli_flag: bool) -> bool:
    if cli_flag:
        return True
    return os.environ.get("WRIGHT_PERSONAL_KONEKTIKA", "").strip() in ("1", "true", "yes")


def strict_json_loads(raw_text: str) -> Any:
    """RFC-8259 strict JSON decode (rejects NaN / Infinity)."""
    def _reject_const(c: str) -> None:
        raise ValueError(f"Non-RFC8259 JSON constant: {c}")

    return json.loads(raw_text, parse_constant=_reject_const)


def _strip_latency(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_latency(v)
            for k, v in obj.items()
            if k not in ("latency_ms", "elapsed_ms", "timestamp", "timestamp_utc", "uptime_seconds")
        }
    if isinstance(obj, list):
        return [_strip_latency(v) for v in obj]
    return obj


def compute_receipt_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        _strip_latency(payload), sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _http_json(
    method: str,
    host: str,
    port: int,
    path: str,
    *,
    body: Optional[dict[str, Any]] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    validate_loopback_endpoint(host, port)
    timeout = validate_timeout(timeout_s)
    if not path.startswith("/"):
        raise ValueError(f"POLICY_BLOCKED: path must start with '/': {path!r}")
    url = f"http://{host}:{port}{path}"
    data = json.dumps(body, allow_nan=False).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            parsed = strict_json_loads(raw)
            return {"ok": True, "http": resp.status, "latency_ms": ms, "body": parsed, "rfc8259_strict": True}
    except urllib.error.HTTPError as exc:
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        raw = exc.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
        try:
            parsed = strict_json_loads(raw)
        except Exception:
            parsed = {"raw": raw[:300]}
        return {"ok": False, "http": exc.code, "latency_ms": ms, "error": f"HTTP {exc.code}", "body": parsed}
    except Exception as exc:
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {"ok": False, "http": 0, "latency_ms": ms, "error": str(exc)}


def check_epistemic_honesty(response_body: Any) -> tuple[bool, list[str]]:
    """Verify native Konektika SEI response contains no external LLM backend attribution."""
    serialized = json.dumps(response_body, ensure_ascii=False).lower()
    hits = [m for m in EXTERNAL_MODEL_MARKERS if m in serialized]
    return (len(hits) == 0), hits


def _resolve_lake_db(lake_root: Path) -> Path:
    full_db = lake_root / "governance" / "lakehouse_full.duckdb"
    if full_db.is_file():
        return full_db
    return lake_root / "governance" / "lakehouse.duckdb"


def lakehouse_status(lake_root: Path = DEFAULT_LAKE_ROOT, *, oss_safe_only: bool = False) -> dict[str, Any]:
    db_path = _resolve_lake_db(lake_root)
    cat_path = lake_root / "governance" / "CATALOG.json"
    if not db_path.is_file():
        return {"available": False, "db_path": str(db_path), "views": 0}
    try:
        import duckdb

        con = duckdb.connect(str(db_path), read_only=True)
        try:
            rows = con.execute("SELECT view_name, row_count FROM _cdio_views ORDER BY view_name").fetchall()
        finally:
            con.close()
        if oss_safe_only:
            rows = [r for r in rows if str(r[0]) not in RESTRICTED_OSS_VIEWS]
        totals = {}
        if cat_path.is_file():
            totals = json.loads(cat_path.read_text(encoding="utf-8")).get("totals", {})
        return {
            "available": True,
            "read_only": True,
            "db_path": str(db_path),
            "oss_safe_only": oss_safe_only,
            "views": len(rows),
            "queryable_rows": sum(int(r[1]) for r in rows),
            "catalog_files": totals.get("files"),
            "catalog_anomalies": totals.get("anomalies"),
        }
    except Exception as exc:
        return {"available": False, "db_path": str(db_path), "error": str(exc)}


def lakehouse_preview(
    view_name: str,
    *,
    limit: int = 10,
    lake_root: Path = DEFAULT_LAKE_ROOT,
    oss_safe_only: bool = False,
) -> dict[str, Any]:
    if not _VIEW_NAME_RE.match(str(view_name or "")):
        raise ValueError(f"POLICY_BLOCKED: invalid view name {view_name!r}")
    if oss_safe_only and view_name in RESTRICTED_OSS_VIEWS:
        raise PermissionError(f"POLICY_BLOCKED: view {view_name!r} restricted in oss_safe_only mode")
    db_path = _resolve_lake_db(lake_root)
    if not db_path.is_file():
        return {"available": False, "view_name": view_name, "rows": []}
    import duckdb

    cap = max(1, min(int(limit), 500))
    con = duckdb.connect(str(db_path), read_only=True)
    try:
        known = {str(r[0]) for r in con.execute("SELECT view_name FROM _cdio_views").fetchall()}
        if view_name not in known:
            raise ValueError(f"Unknown lakehouse view: {view_name!r}")
        cur = con.execute(f'SELECT * FROM "{view_name}" LIMIT ?', [cap])
        cols = [str(d[0]) for d in cur.description or []]
        rows = [{cols[i]: ("" if r[i] is None else str(r[i])) for i in range(len(cols))} for r in cur.fetchall()]
        return {"available": True, "read_only": True, "view_name": view_name, "columns": cols, "rows": rows}
    finally:
        con.close()


def cmd_status(
    *,
    enable_loopback: bool,
    ports: dict[str, int],
    lake_root: Path,
    oss_safe_only: bool,
    timeout_s: float,
) -> dict[str, Any]:
    lake = lakehouse_status(lake_root, oss_safe_only=oss_safe_only)
    if not enable_loopback:
        for p in ports.values():
            validate_loopback_endpoint(LOOPBACK_HOST, p)
        result = {
            "schema": SCHEMA_VERSION,
            "posture": "airgap",
            "sockets_opened": 0,
            "services": {k: {"port": v, "status": "SKIPPED_AIRGAP"} for k, v in ports.items()},
            "reference_lakehouse": lake,
        }
        result["receipt_sha256"] = compute_receipt_sha256(result)
        return result

    probes = {
        "cognitive": ("/api/health", ports["cognitive"]),
        "governance": ("/health", ports["governance"]),
        "api": ("/health", ports["api"]),
        "kre": ("/health", ports["kre"]),
        "complex_systems": ("/health", ports["complex_systems"]),
        "unified_dynamics": ("/health", ports["unified_dynamics"]),
        "bound": ("/api/bound/health", ports["bound"]),
    }
    services = {}
    online = 0
    for name, (path, port) in probes.items():
        res = _http_json("GET", LOOPBACK_HOST, port, path, timeout_s=timeout_s)
        if res["ok"]:
            online += 1
        services[name] = {
            "port": port,
            "ok": res["ok"],
            "http": res["http"],
            "latency_ms": res["latency_ms"],
            "error": res.get("error"),
        }
    result = {
        "schema": SCHEMA_VERSION,
        "posture": "personal_loopback",
        "online_services": online,
        "total_services": len(probes),
        "services": services,
        "reference_lakehouse": lake,
    }
    result["receipt_sha256"] = compute_receipt_sha256(result)
    return result


def cmd_primitive(
    *,
    target: str,
    endpoint: str,
    payload: dict[str, Any],
    enable_loopback: bool,
    ports: dict[str, int],
    timeout_s: float,
) -> dict[str, Any]:
    if target == "complex_systems":
        if endpoint not in ALLOWED_COMPLEX_ENDPOINTS:
            raise ValueError(f"POLICY_BLOCKED: unknown Complex Systems endpoint {endpoint!r}")
        port = ports["complex_systems"]
        path = f"/api/v1/{endpoint}"
    elif target == "unified_dynamics":
        if endpoint != "analyze":
            raise ValueError(f"POLICY_BLOCKED: unknown Unified Dynamics endpoint {endpoint!r}")
        port = ports["unified_dynamics"]
        path = "/api/v1/analyze"
    else:
        raise ValueError(f"POLICY_BLOCKED: unknown target {target!r}")

    validate_loopback_endpoint(LOOPBACK_HOST, port)
    if not enable_loopback:
        result = {
            "schema": SCHEMA_VERSION,
            "posture": "airgap",
            "target": target,
            "endpoint": endpoint,
            "status": "SKIPPED_AIRGAP",
        }
        result["receipt_sha256"] = compute_receipt_sha256(result)
        return result

    res = _http_json("POST", LOOPBACK_HOST, port, path, body=payload, timeout_s=timeout_s)
    result = {
        "schema": SCHEMA_VERSION,
        "posture": "personal_loopback",
        "target": target,
        "endpoint": endpoint,
        "port": port,
        **res,
    }
    result["receipt_sha256"] = compute_receipt_sha256(result)
    return result


def cmd_exercise(
    *,
    enable_loopback: bool,
    ports: dict[str, int],
    lake_root: Path,
    timeout_s: float,
) -> dict[str, Any]:
    """Exercise Konektika Complex Systems + Unified Dynamics using real lakehouse series."""
    if not enable_loopback:
        result = {
            "schema": SCHEMA_VERSION,
            "posture": "airgap",
            "status": "SKIPPED_AIRGAP",
            "exercises": [],
        }
        result["receipt_sha256"] = compute_receipt_sha256(result)
        return result

    db_path = _resolve_lake_db(lake_root)
    if not db_path.is_file():
        raise FileNotFoundError(f"Reference lakehouse missing: {db_path}")

    import duckdb

    con = duckdb.connect(str(db_path), read_only=True)
    try:
        gold = [
            float(r[0])
            for r in con.execute(
                "SELECT CAST(price AS DOUBLE) FROM macro_wb_pink_sheet_monthly "
                "WHERE commodity = 'Gold' ORDER BY period_month"
            ).fetchall()
            if r[0] is not None
        ]
        brent = [
            float(r[0])
            for r in con.execute(
                "SELECT CAST(price AS DOUBLE) FROM macro_wb_pink_sheet_monthly "
                "WHERE commodity = 'Crude oil, Brent' ORDER BY period_month"
            ).fetchall()
            if r[0] is not None
        ]
    finally:
        con.close()

    exercises = [
        ("complex_systems", "scale-invariance", {"data": gold[-300:]}),
        ("complex_systems", "spectral-analysis", {"data": gold[-240:]}),
        ("complex_systems", "reservoir-computing", {"training_data": gold[-260:-60], "test_data": gold[-60:], "n_reservoir": 80, "spectral_radius": 0.95}),
        ("complex_systems", "transfer-entropy", {"series": {"GOLD": gold[-300:], "BRENT": brent[-300:]}, "embedding_dim": 2}),
        ("unified_dynamics", "analyze", {"data": brent[-200:]}),
    ]
    outcomes = []
    passed = 0
    for target, ep, body in exercises:
        res = cmd_primitive(
            target=target, endpoint=ep, payload=body,
            enable_loopback=True, ports=ports, timeout_s=timeout_s,
        )
        ok = bool(res.get("ok")) and bool(res.get("rfc8259_strict", False))
        if ok:
            passed += 1
        outcomes.append({
            "target": target,
            "endpoint": ep,
            "ok": ok,
            "http": res.get("http"),
            "latency_ms": res.get("latency_ms"),
            "error": res.get("error"),
            "summary": str(res.get("body", {}).get("data"))[:160] if isinstance(res.get("body"), dict) else "",
        })

    result = {
        "schema": SCHEMA_VERSION,
        "posture": "personal_loopback",
        "passed": passed,
        "total": len(outcomes),
        "exercises": outcomes,
    }
    result["receipt_sha256"] = compute_receipt_sha256(result)
    return result


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Personal Wright MDE <-> Konektika SEI & Lakehouse Harness")
    p.add_argument("--enable-loopback", action="store_true", help="Allow strictly 127.0.0.1 probes (else airgap)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="Bounded HTTP timeout seconds")
    p.add_argument("--lake-root", type=Path, default=DEFAULT_LAKE_ROOT, help="Read-only reference lakehouse root")
    p.add_argument("--oss-safe-only", action="store_true", help="Exclude third-party restricted lakehouse views")
    p.add_argument("--complex-port", type=int, default=DEFAULT_PORTS["complex_systems"])
    p.add_argument("--dynamics-port", type=int, default=DEFAULT_PORTS["unified_dynamics"])
    p.add_argument("--json", action="store_true", help="Emit canonical sorted RFC-8259 JSON")

    # Shared flags accepted after the subcommand as well (SUPPRESS avoids clobbering top-level values).
    sub_common = argparse.ArgumentParser(add_help=False)
    sub_common.add_argument("--enable-loopback", action="store_true", default=argparse.SUPPRESS)
    sub_common.add_argument("--timeout", type=float, default=argparse.SUPPRESS)
    sub_common.add_argument("--lake-root", type=Path, default=argparse.SUPPRESS)
    sub_common.add_argument("--oss-safe-only", action="store_true", default=argparse.SUPPRESS)
    sub_common.add_argument("--complex-port", type=int, default=argparse.SUPPRESS)
    sub_common.add_argument("--dynamics-port", type=int, default=argparse.SUPPRESS)
    sub_common.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("status", parents=[sub_common], help="Inspect full Konektika SEI loopback stack + read-only lakehouse")

    lp = sub.add_parser("lake", parents=[sub_common], help="Preview an allow-listed read-only reference lakehouse view")
    lp.add_argument("view_name", help="View name in _cdio_views")
    lp.add_argument("--limit", type=int, default=10)

    pr = sub.add_parser("primitive", parents=[sub_common], help="Invoke a Konektika Complex Systems or Unified Dynamics primitive")
    pr.add_argument("--target", choices=["complex_systems", "unified_dynamics"], default="complex_systems")
    pr.add_argument("endpoint", help="Allow-listed endpoint name (e.g. lyapunov, transfer-entropy, analyze)")
    pr.add_argument("--payload-json", required=True, help="JSON object payload")

    sub.add_parser("exercise", parents=[sub_common], help="Run live Wright MDE x Konektika SEI x Global Lakehouse exercise suite")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    en_loop = loopback_enabled(args.enable_loopback)
    ports = dict(DEFAULT_PORTS)
    ports["complex_systems"] = args.complex_port
    ports["unified_dynamics"] = args.dynamics_port

    try:
        if args.command == "status":
            out = cmd_status(
                enable_loopback=en_loop, ports=ports,
                lake_root=args.lake_root, oss_safe_only=args.oss_safe_only,
                timeout_s=args.timeout,
            )
            exit_code = 0
        elif args.command == "lake":
            out = lakehouse_preview(
                args.view_name, limit=args.limit,
                lake_root=args.lake_root, oss_safe_only=args.oss_safe_only,
            )
            out["schema"] = SCHEMA_VERSION
            out["receipt_sha256"] = compute_receipt_sha256(out)
            exit_code = 0 if out.get("available") else 1
        elif args.command == "primitive":
            payload = strict_json_loads(args.payload_json)
            if not isinstance(payload, dict):
                raise ValueError("Payload must be a JSON object")
            out = cmd_primitive(
                target=args.target, endpoint=args.endpoint, payload=payload,
                enable_loopback=en_loop, ports=ports, timeout_s=args.timeout,
            )
            exit_code = 0 if (not en_loop or out.get("ok")) else 1
        elif args.command == "exercise":
            out = cmd_exercise(
                enable_loopback=en_loop, ports=ports,
                lake_root=args.lake_root, timeout_s=args.timeout,
            )
            exit_code = 0 if (not en_loop or out["passed"] == out["total"]) else 1
        else:
            return 2
    except (ValueError, PermissionError, FileNotFoundError) as exc:
        print(json.dumps({"schema": SCHEMA_VERSION, "ok": False, "error": str(exc)}, sort_keys=True))
        return 2

    print(json.dumps(out, sort_keys=True, indent=2, allow_nan=False))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
