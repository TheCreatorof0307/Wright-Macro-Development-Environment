#!/usr/bin/env python3
"""Wright MDE Super-Agent MCP bridge (stdio).

Exposes the Wright kernel RPC surface to any MCP-capable agent in the local
environment. Allowlisted RPCs (workspace, CRUD, semantic graph, VCS, Git,
terminal/jobs, debugger, CI/CD, artifacts, policy, compliance, agents, swarm,
mega-swarm, RDE, creative NLE, CAD 3D, workspace objects, Frontier
assurance) are available as
generated `wright_<method>` MCP tools, plus ergonomic aliases and a generic
`wright_rpc` escape hatch.

Wire security (hardened):
  * The bridge never sends the bootstrap operator token on RPC calls. At
    startup it exchanges the bootstrap token (read in memory from
    `<socket>.token`, regular file, own UID, mode 0600) for a scoped,
    revocable kernel session via `rde_session_open`; the bootstrap token is
    discarded immediately after minting. Alternatively set
    `WRIGHT_MCP_TOKEN_FILE` to a pre-minted 0600 scoped session token file.
  * `WRIGHT_MCP_PROFILE` selects the minimum-privilege profile:
      - `readonly` (default): ReadOnlyObserver, Tier 0 — inspection only.
      - `worker`: VerifierNode, Tier 2 — bounded execution, no CRUD/commits.
      - `elevated`: HumanOperator, Tier 3 — explicit operator opt-in.
    Kernel RBAC remains the final authority; the profile can only request a
    role/tier that the operator's bootstrap authority is allowed to mint.
  * Six credential-vault / identity-mutating / session-minting RPCs are
    excluded from the allowlist so session tokens and vault values can never
    enter model context.
  * Workspace roots are restricted to the startup workspace plus explicit
    `WRIGHT_MCP_WORKSPACE_ALLOWLIST` entries; unbounded roots (`/`, `$HOME`,
    `/proc`, `/sys`, `/dev`, `/run`, `/etc`, `/usr`, `/var`, `/boot`, ...)
    are always refused.
  * Command policy runs before every job/shell/debug spawn: destructive,
    privileged, network-egress, and shell-wrapper executables are refused;
    shell mode requires `WRIGHT_MCP_ALLOW_SHELL=1`.
  * Workspace content results carry `content_trust:
    "untrusted-workspace-data"` and every response is scrubbed for the
    bridge's tokens before emission.

Transport: newline-delimited JSON-RPC 2.0 over stdin/stdout (MCP stdio).
"""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import sys
import time
from pathlib import Path
from typing import Any

try:
    _REPO_ROOT = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(_REPO_ROOT / "oss-session"))
    from wright_oss_bench import (  # type: ignore
        MsgMap,
        TokenError,
        TransportError,
        WireError,
        encode_frame,
        read_session_token,
        recv_frame,
    )
except Exception as exc:  # pragma: no cover - startup failure path
    sys.stderr.write(f"wright-super-agent: wire codec import failed: {exc}\n")
    raise SystemExit(1)

SERVER_NAME = "wright-super-agent"
SERVER_VERSION = "1.0.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

ALLOWED_METHODS = [
    "agent_providers_list",
    "agent_status",
    "apply_pipeline_bundle",
    "apply_verified_transaction",
    "artifact_delete",
    "artifact_get",
    "artifact_list",
    "artifact_review",
    "artifact_upsert",
    "artifact_verify",
    "attach_agent",
    "bus_poll_events",
    "bus_publish_editor_focus",
    "bus_subscribe_wake",
    "bus_unsubscribe",
    "cad_doc_apply",
    "cad_doc_create",
    "cad_doc_export",
    "cad_doc_list",
    "cad_doc_load",
    "cad_doc_measure",
    "cad_doc_save",
    "cad_status",
    "cicd_cancel",
    "cicd_kill",
    "cicd_list_releases",
    "cicd_list_runs",
    "cicd_load_spec",
    "cicd_rollback",
    "cicd_run_start",
    "cicd_run_status",
    "cicd_verify_release",
    "compliance_evidence_pack",
    "compliance_status",
    "creative_audio_process",
    "creative_image_effect",
    "creative_media_derive",
    "creative_media_ingest",
    "creative_media_list",
    "creative_project_apply",
    "creative_project_create",
    "creative_project_list",
    "creative_project_load",
    "creative_project_render",
    "creative_project_save",
    "creative_render_list",
    "creative_render_verify",
    "creative_status",
    "crud_create",
    "crud_delete",
    "crud_list_trash",
    "crud_read",
    "crud_rename",
    "crud_restore",
    "crud_update",
    "debug_command",
    "debug_inspect",
    "debug_launch",
    "debug_remove_breakpoint",
    "debug_set_breakpoint",
    "debug_stop",
    "detach_agent",
    "ecc_scrub",
    "edit_buffer_delta",
    "enforce_types",
    "find_references",
    "flight_checkpoint_save",
    "flight_failover_resume",
    "flight_list_runs",
    "flight_record_event",
    "flight_replay_run",
    "frontier_status",
    "git_blame",
    "git_branches",
    "git_checkout_branch",
    "git_commit_verified",
    "git_diff_hunks",
    "git_discard_file",
    "git_log_graph",
    "git_stage_file",
    "git_stage_hunk",
    "git_status",
    "git_unstage_file",
    "git_unstage_hunk",
    "index_workspace_graph",
    "intel_complete",
    "intel_definition",
    "intel_diagnostics",
    "intel_hover",
    "intel_quick_fixes",
    "job_cancel",
    "job_diagnostics",
    "job_interrupt",
    "job_list",
    "job_read",
    "job_resize",
    "job_spawn",
    "job_subscribe_wake",
    "job_write",
    "list_shell_profiles",
    "lsp_status",
    "maia_compile_verify",
    "maia_deploy_baremetal",
    "maia_ir_blast_radius",
    "maia_ir_list",
    "maia_ir_register_edge",
    "maia_ir_register_node",
    "maia_ir_verify",
    "mde_federation_attest",
    "mde_federation_enroll_org",
    "mde_federation_list",
    "mde_federation_propose",
    "mde_federation_suspend_org",
    "mde_policy_evaluate",
    "mde_policy_list",
    "mde_policy_register_rule",
    "mde_policy_status",
    "mde_twin_list",
    "mde_twin_simulate",
    "mde_twin_upsert_corridor",
    "mde_twin_upsert_node",
    "mega_swarm_cancel",
    "mega_swarm_claim",
    "mega_swarm_complete",
    "mega_swarm_create",
    "mega_swarm_delegate",
    "mega_swarm_list",
    "mega_swarm_status",
    "modality_history",
    "modality_list",
    "modality_status",
    "modality_switch",
    "negotiate_shm",
    "open_buffer",
    "oss_audit_source_path",
    "oss_audit_verify_chain",
    "oss_compute_mesh_plan_job",
    "oss_compute_mesh_snapshot",
    "oss_ecosystem_snapshot",
    "oss_fleet_deploy_qemu",
    "oss_kinematic_adapt_firmware",
    "oss_kinematic_ledger_list",
    "oss_kinematic_rebalance",
    "oss_konektika_feed_workspace",
    "oss_konektika_native_ask",
    "oss_konektika_native_health",
    "oss_konektika_sse_sample",
    "oss_konektika_telemetry_snapshot",
    "oss_live_fabric_snapshot",
    "oss_metrics_openmetrics",
    "oss_nls_compile",
    "oss_nls_execute",
    "oss_nls_live_synthesize",
    "oss_nls_v2_route",
    "oss_operator_model_snapshot",
    "oss_operator_observe",
    "oss_saasdex_snapshot",
    "oss_saasdex_trial_check",
    "oss_sentinel_snapshot",
    "oss_sys_cgroup_probe",
    "oss_sys_telemetry_snapshot",
    "oss_sys_throttle_pid",
    "oss_target_list",
    "oss_target_register",
    "oss_target_remove",
    "oss_telemetry_bridge_snapshot",
    "oss_tensa_immune_snapshot",
    "oss_workflow_builtins",
    "oss_workflow_synthesize",
    "oss_workspace_evolve",
    "oss_workspace_revert_evolution",
    "ping",
    "pipeline_apply_all",
    "pipeline_bundle",
    "pipeline_discard_bundle",
    "pipeline_kill",
    "pipeline_pause",
    "pipeline_start",
    "pipeline_status",
    "pipeline_step",
    "policy_matrix_posture",
    "policy_matrix_remove_override",
    "policy_matrix_resolve",
    "policy_matrix_set_override",
    "pq_posture_status",
    "pq_sign_audit_checkpoint",
    "pq_verify_receipt",
    "probe_airgap",
    "probe_job",
    "probe_system",
    "query_nhop_proximity",
    "query_proximity",
    "quorum_abort_committing",
    "quorum_attest",
    "quorum_commit",
    "quorum_get",
    "quorum_list",
    "quorum_propose",
    "rde_audit_log",
    "rde_list_sessions",
    "rde_optimizer_plan",
    "rde_principal_list",
    "rde_resource_leases",
    "rde_ring1_status",
    "rde_session_close",
    "rde_session_revoke",
    "rde_shm_slots",
    "reindex_cancel",
    "ring1_neuro_symbolic_analyze",
    "ring1_probe_seccomp",
    "rs_km_idle_check",
    "rs_km_recover",
    "rs_km_stripe",
    "run_synthesis_plugin",
    "scheduled_task_due",
    "scheduled_task_list",
    "scheduled_task_record_run",
    "scheduled_task_set_enabled",
    "scheduled_task_upsert",
    "search_capabilities",
    "set_workspace_root",
    "shell_spawn",
    "submit_agent_proposal",
    "super_system_list",
    "super_system_seal_handoff",
    "super_system_verify_handoff",
    "surface_bind_resource",
    "surface_close",
    "surface_commit",
    "surface_kill",
    "surface_list",
    "surface_open",
    "swarm_pipeline_cancel",
    "swarm_pipeline_list",
    "swarm_pipeline_run",
    "swarm_pipeline_status",
    "sync_ingest_delta",
    "sync_list_deltas",
    "sync_mesh_tls_exchange",
    "sync_queue_delta",
    "sync_register_peer",
    "sync_set_state",
    "sync_status",
    "synthesize_ffi_shim",
    "synthesize_transform",
    "tools_inventory_search",
    "validate_premise",
    "validate_premise_ast",
    "vcs_commit",
    "vcs_diff",
    "vcs_git_export",
    "vcs_git_import",
    "vcs_init",
    "vcs_log",
    "vcs_merge",
    "vcs_overlay_discard",
    "vcs_overlay_list",
    "vcs_overlay_merge_nway",
    "vcs_overlay_open",
    "vcs_overlay_put",
    "vcs_reanchor",
    "vcs_restore",
    "vcs_snapshot",
    "verify_and_attest",
    "watch_path",
    "watch_workspace",
    "workspace_customizations_discover",
    "workspace_object_archive",
    "workspace_object_backlinks",
    "workspace_object_comment_add",
    "workspace_object_comment_list",
    "workspace_object_create",
    "workspace_object_get",
    "workspace_object_link",
    "workspace_object_list",
    "workspace_object_update",
    "workspace_objects_export",
    "workspace_objects_import",
    "workspace_objects_search",
    "workspace_objects_status",
    "workspace_provision",
    "workspace_replace_quarantine",
    "workspace_search"
]
ALLOWED_SET = set(ALLOWED_METHODS)
TOOL_METHODS = {f"wright_{m}": m for m in ALLOWED_METHODS}


def default_socket_path() -> Path:
    env = os.environ.get("WRIGHT_SOCKET", "").strip()
    if env:
        return Path(env)
    rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if rt:
        return Path(rt) / "wright-sde.sock"
    return Path(f"/run/user/{os.geteuid()}/wright-sde.sock")


def default_workspace() -> str:
    env = os.environ.get("WRIGHT_WORKSPACE_ROOT", os.environ.get("WRIGHT_MCP_WORKSPACE", "")).strip()
    raw = env or os.getcwd()
    try:
        return os.path.realpath(raw)
    except OSError:
        return raw


INITIAL_WORKSPACE = default_workspace()
ACTIVE_WORKSPACE = INITIAL_WORKSPACE
HOME_DESCENDANTS_ALLOWED = False

_PROFILES: dict[str, tuple[str, int]] = {
    "readonly": ("ReadOnlyObserver", 0),
    "worker": ("VerifierNode", 2),
    "elevated": ("HumanOperator", 3),
}
PROFILE = (os.environ.get("WRIGHT_MCP_PROFILE", "readonly").strip().lower() or "readonly")
PROFILE_ERROR: str | None = None
if PROFILE not in _PROFILES:
    PROFILE_ERROR = (
        f"unknown WRIGHT_MCP_PROFILE={PROFILE!r}; expected one of "
        + ", ".join(sorted(_PROFILES))
    )
PROFILE_ROLE, PROFILE_TIER = _PROFILES.get(PROFILE, ("ReadOnlyObserver", 0))
SHELL_ALLOWED = os.environ.get("WRIGHT_MCP_ALLOW_SHELL", "").strip() == "1"

_SESSION_TOKEN: str | None = None
_TOKEN_SOURCE = "uninitialized"
_SESSION_ID: str | None = None
_SESSION_INFO: dict[str, Any] = {}
_SESSION_ERROR: str | None = None
_KNOWN_TOKENS: set[str] = set()

_UNBOUNDED_ROOTS = {
    "/", "/home", "/tmp", "/var", "/etc", "/usr", "/boot", "/root",
    "/opt", "/mnt", "/media", "/srv", "/bin", "/sbin", "/lib", "/lib64",
}
_VIRTUAL_PREFIXES = ("/proc", "/sys", "/dev", "/run")
_HOME_SENSITIVE_SUBDIRS = (
    ".ssh", ".gnupg", ".aws", ".kube", ".config", ".docker", ".netrc",
    ".gemini", ".qwen", ".hermes", ".mozilla", ".thunderbird",
    ".password-store", ".git-credentials", ".local",
    ".local/share/keyrings", ".local/share/wright-sde",
)


def _home_real() -> str | None:
    home = os.environ.get("HOME", "").strip()
    if not home:
        return None
    try:
        return os.path.realpath(home)
    except OSError:
        return home


def _is_unbounded_root(path: str) -> bool:
    real = os.path.realpath(path)
    if real in _UNBOUNDED_ROOTS:
        return True
    for prefix in _VIRTUAL_PREFIXES:
        if real == prefix or real.startswith(prefix + "/"):
            return True
    home = _home_real()
    if home and real == home:
        return True
    return False


def _is_sensitive_workspace(path: str) -> bool:
    real = os.path.realpath(path)
    home = _home_real()
    if home:
        for sub in _HOME_SENSITIVE_SUBDIRS:
            sensitive = os.path.join(home, sub)
            if real == sensitive or real.startswith(sensitive + "/"):
                return True
    for part in Path(real).parts:
        if part in (".ssh", ".gnupg"):
            return True
    return False


def _build_allowed_roots() -> list[str]:
    roots: list[str] = []

    def _add(raw: str) -> None:
        try:
            real = os.path.realpath(os.path.expanduser(raw))
        except OSError:
            return
        if not os.path.isdir(real) or _is_unbounded_root(real) or _is_sensitive_workspace(real):
            return
        if real not in roots:
            roots.append(real)

    global HOME_DESCENDANTS_ALLOWED
    if not _is_unbounded_root(INITIAL_WORKSPACE):
        _add(INITIAL_WORKSPACE)
    env_roots = os.environ.get("WRIGHT_MCP_WORKSPACE_ALLOWLIST", "").strip()
    if env_roots:
        for raw in env_roots.split(os.pathsep):
            if raw.strip():
                _add(raw.strip())
    elif not roots:
        # Session cwd is an unbounded root (e.g. $HOME): allow bounded
        # descendants of $HOME (never $HOME itself, never sensitive
        # dot-directories) as a convenience fallback. Operators can tighten
        # this with WRIGHT_MCP_WORKSPACE_ALLOWLIST.
        home = _home_real()
        if home:
            try:
                start_real = os.path.realpath(INITIAL_WORKSPACE)
                home_real = os.path.realpath(home)
            except OSError:
                start_real = INITIAL_WORKSPACE
                home_real = home
            if start_real == home_real:
                HOME_DESCENDANTS_ALLOWED = True
    return roots


ALLOWED_WORKSPACE_ROOTS = _build_allowed_roots()
if _is_unbounded_root(ACTIVE_WORKSPACE):
    # Never default to an unbounded active root. A bounded workspace must be
    # selected explicitly with wright_set_workspace (or WRIGHT_WORKSPACE_ROOT).
    ACTIVE_WORKSPACE = ""


def _workspace_allowed(ws: str) -> bool:
    try:
        real = os.path.realpath(ws)
    except OSError:
        return False
    if _is_unbounded_root(real) or _is_sensitive_workspace(real):
        return False
    p = Path(real)
    for root in ALLOWED_WORKSPACE_ROOTS:
        rp = Path(root)
        if p == rp or rp in p.parents:
            return True
    if HOME_DESCENDANTS_ALLOWED:
        home = _home_real()
        if home:
            hp = Path(home)
            if hp in p.parents:
                return True
    return False


def _check_workspace_root(raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(
            "POLICY_BLOCKED: no workspace selected; call wright_set_workspace with an allowlisted directory"
        )
    expanded = os.path.expanduser(raw.strip())
    try:
        real = os.path.realpath(expanded)
    except OSError as exc:
        raise ValueError(f"POLICY_BLOCKED: workspace root unavailable: {raw}") from exc
    if not os.path.isdir(real):
        raise ValueError(f"POLICY_BLOCKED: workspace root is not a directory: {raw}")
    if _is_unbounded_root(real):
        raise ValueError(f"POLICY_BLOCKED: unbounded workspace root refused: {raw}")
    if _is_sensitive_workspace(real):
        raise ValueError(f"POLICY_BLOCKED: sensitive workspace root refused: {raw}")
    if not _workspace_allowed(real):
        raise ValueError(
            f"POLICY_BLOCKED: workspace root not in allowlist: {raw} "
            "(set WRIGHT_MCP_WORKSPACE_ALLOWLIST or launch inside the workspace)"
        )
    return real


def _read_token_file(path: Path) -> str:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise TokenError(f"cannot open token file {path}: {exc.strerror or exc}") from None
    try:
        info = os.fstat(fd)
        import stat as _stat
        if not _stat.S_ISREG(info.st_mode):
            raise TokenError(f"token path is not a regular file: {path}")
        if info.st_uid != os.geteuid():
            raise TokenError(f"token file owner mismatch: {path}")
        if info.st_mode & 0o077:
            raise TokenError(f"token file permissions too open (expected 0600): {path}")
        raw = os.read(fd, 1024)
    finally:
        os.close(fd)
    try:
        token = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise TokenError(f"token file is not valid UTF-8: {path}") from None
    if not token:
        raise TokenError(f"token file is empty: {path}")
    return token


def _wire_call(method: str, params: dict[str, Any], token: str, timeout: float = 120.0) -> dict[str, Any]:
    request = MsgMap([
        ("method", method),
        ("params", _to_msg(params)),
        ("session_token", token),
    ])
    sock_path = default_socket_path()
    try:
        framed = encode_frame(request)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(timeout)
        try:
            client.connect(str(sock_path))
            client.sendall(framed)
            response = recv_frame(client)
        finally:
            client.close()
        return _to_json(response)
    except (WireError, TransportError, OSError) as exc:
        return {"ok": False, "error": f"kernel transport error: {exc}"}


def _ensure_session() -> str | None:
    """Resolve a scoped session token; never returns the bootstrap token."""
    global _SESSION_TOKEN, _TOKEN_SOURCE, _SESSION_ID, _SESSION_INFO, _SESSION_ERROR
    if _SESSION_TOKEN is not None:
        return _SESSION_TOKEN
    if PROFILE_ERROR:
        _SESSION_ERROR = PROFILE_ERROR
        return None
    try:
        token_env_file = os.environ.get("WRIGHT_MCP_TOKEN_FILE", "").strip()
        if token_env_file:
            tok = _read_token_file(Path(token_env_file))
            _KNOWN_TOKENS.add(tok)
            _SESSION_TOKEN = tok
            _TOKEN_SOURCE = "scoped-token-file"
            _SESSION_INFO = {"profile": PROFILE, "role": PROFILE_ROLE, "requested_tier": PROFILE_TIER}
            return _SESSION_TOKEN
        bootstrap = read_session_token(default_socket_path())
        _KNOWN_TOKENS.add(bootstrap)
        resp = _wire_call(
            "rde_session_open",
            {
                "actor_id": f"wright-mcp-{PROFILE}",
                "role": PROFILE_ROLE,
                "requested_tier": PROFILE_TIER,
                "label": "wright-super-agent-mcp",
                "request_shm": False,
            },
            bootstrap,
            timeout=30.0,
        )
        if not resp.get("ok") or not isinstance(resp.get("session_token"), str):
            err = resp.get("error") if isinstance(resp.get("error"), str) else str(resp)
            _SESSION_ERROR = f"scoped session mint failed: {err}"
            return None
        tok = resp["session_token"]
        _KNOWN_TOKENS.add(tok)
        _SESSION_TOKEN = tok
        _TOKEN_SOURCE = "minted-session"
        _SESSION_ID = resp.get("session_id") if isinstance(resp.get("session_id"), str) else None
        _SESSION_INFO = {
            "profile": PROFILE,
            "role": resp.get("role", PROFILE_ROLE),
            "tier": resp.get("tier", PROFILE_TIER),
            "actor_id": resp.get("actor_id", f"wright-mcp-{PROFILE}"),
        }
        # Never assign the bootstrap token to a module global that outlives
        # minting; it is retained only in the redaction set.
        bootstrap = ""
        return _SESSION_TOKEN
    except (TokenError, OSError, ValueError) as exc:
        _SESSION_ERROR = f"kernel session token unavailable: {exc}"
        return None


def _redact_secrets(text: str) -> str:
    for tok in _KNOWN_TOKENS:
        if tok and len(tok) >= 8:
            text = text.replace(tok, "[REDACTED]")
    return text


# --- Agent command policy ---------------------------------------------------

_BLOCKED_EXEC_BASENAMES = {
    "rm", "rmdir", "shred", "unlink", "sudo", "su", "doas", "pkexec",
    "mount", "umount", "fdisk", "sfdisk", "parted", "wipefs", "dd",
    "chmod", "chown", "chgrp", "setfacl", "kill", "killall", "pkill",
    "systemctl", "service", "reboot", "shutdown", "poweroff", "halt", "init",
    "crontab", "at", "ssh", "scp", "sftp", "nc", "ncat", "netcat", "socat",
    "telnet", "curl", "wget", "iptables", "nft", "ifconfig", "insmod",
    "modprobe", "rmmod", "setcap", "chroot", "nsenter", "unshare",
    "sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh", "busybox",
    "env", "xargs", "nohup", "setsid", "timeout", "nice", "ionice",
    "stdbuf", "watch",
}
_BLOCKED_SHELL_PATTERNS = [
    (re.compile(r"(^|[;&|]\s*)rm\s+(-[^\s]*[rf][^\s]*\s*)+", re.I), "recursive/forced delete"),
    (re.compile(r"\b(mkfs(\.[a-z0-9]+)?|wipefs|fdisk|sfdisk|parted)\b", re.I), "filesystem/partition tool"),
    (re.compile(r"\bdd\b[^\n]*\bof=/dev/", re.I), "raw device write"),
    (re.compile(r"\b(sudo|su|doas|pkexec)\b", re.I), "privilege escalation"),
    (re.compile(r"\b(curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|ftp)\b", re.I), "network egress tool"),
    (re.compile(r"\b(systemctl|service|reboot|shutdown|poweroff|halt|crontab)\b", re.I), "system mutation tool"),
    (re.compile(r"\bgit\s+push\b[^\n]*(--force|-f)\b", re.I), "force push"),
    (re.compile(r">\s*(/etc|/usr|/boot|/bin|/sbin|/lib|/proc|/sys|/dev)/", re.I), "write outside workspace"),
    (re.compile(r":\(\)\s*\{"), "fork bomb"),
]


def _check_shell_policy(command: str) -> None:
    if not SHELL_ALLOWED:
        raise ValueError(
            "POLICY_BLOCKED: shell execution disabled for MCP agents by default "
            "(set WRIGHT_MCP_ALLOW_SHELL=1 to opt in)"
        )
    if "\x00" in command:
        raise ValueError("POLICY_BLOCKED: shell command contains NUL byte")
    for pat, label in _BLOCKED_SHELL_PATTERNS:
        if pat.search(command):
            raise ValueError(f"POLICY_BLOCKED: shell command refused by command policy ({label})")


def _check_exec_policy(name_or_path: str, args: list[str], shell_mode: bool = False) -> None:
    if not isinstance(name_or_path, str) or not name_or_path.strip():
        raise ValueError("POLICY_BLOCKED: missing executable command")
    if "\x00" in name_or_path or any("\x00" in a for a in args):
        raise ValueError("POLICY_BLOCKED: command contains NUL byte")
    base = os.path.basename(name_or_path.strip())
    if shell_mode:
        _check_shell_policy(" ".join([name_or_path, *args]))
        return
    if base in ("sh", "bash", "dash", "zsh") and args[:1] == ["-c"]:
        # Only `wright_run_command(shell=true)` opts into a shell; direct
        # spawning of an interpreter must not bypass the shell gate.
        raise ValueError(
            "POLICY_BLOCKED: direct shell interpreter execution refused; "
            "use wright_run_command with shell=true and WRIGHT_MCP_ALLOW_SHELL=1"
        )
    if base in _BLOCKED_EXEC_BASENAMES or base.startswith("mkfs."):
        raise ValueError(
            f"POLICY_BLOCKED: executable '{base}' refused by agent command policy"
        )
    if base == "git":
        args_lower = [a.lower() for a in args]
        if "push" in args_lower and any(a in ("--force", "-f", "--force-with-lease") for a in args_lower):
            raise ValueError("POLICY_BLOCKED: force push refused by agent command policy")


def _enforce_command_policy(method: str, params: dict[str, Any]) -> None:
    if method == "shell_spawn":
        if not SHELL_ALLOWED:
            raise ValueError(
                "POLICY_BLOCKED: shell_spawn disabled for MCP agents by default "
                "(set WRIGHT_MCP_ALLOW_SHELL=1 to opt in)"
            )
        profile = params.get("shell_profile")
        if isinstance(profile, str) and profile.strip() not in ("", "default", "bash", "sh"):
            raise ValueError("POLICY_BLOCKED: non-default shell profile refused")
        return
    if method in ("job_spawn", "debug_launch"):
        name = params.get("name_or_path") or params.get("program") or params.get("command")
        raw_args = params.get("args")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("POLICY_BLOCKED: command is required")
        if raw_args is not None and not isinstance(raw_args, list):
            raise ValueError("POLICY_BLOCKED: command args must be a list")
        args = [str(a) for a in (raw_args or [])]
        shell_mode = bool(params.get("shell_mode") or params.get("use_shell") or params.get("shell"))
        base = os.path.basename(name.strip())
        if base == "sh" or base == "bash" or base == "/bin/sh":
            if args[:1] == ["-c"] and isinstance(args[1] if len(args) > 1 else None, str):
                # job_spawn("/bin/sh", ["-c", cmd]) is only allowed when it is
                # the explicit shell opt-in path.
                _check_shell_policy(args[1])
                return
        _check_exec_policy(name, args, shell_mode=shell_mode)
        return


def rpc_call(method: str, params: dict[str, Any] | None = None, timeout: float | None = None) -> dict[str, Any]:
    if method not in ALLOWED_SET:
        _record_denial(method, "RPC method not allowlisted")
        return {"ok": False, "error": f"RPC method not allowlisted: {method}"}
    if PROFILE == "readonly" and method not in _READONLY_RPC_METHODS:
        _record_denial(method, "method requires a write-capable MCP profile")
        return {
            "ok": False,
            "error": (
                f"POLICY_BLOCKED: method '{method}' is not available in the readonly MCP profile "
                "(opt up with WRIGHT_MCP_PROFILE=worker or elevated)"
            ),
        }
    p = dict(params or {})
    # Validate any explicit workspace root argument against the allowlist and
    # reject unbounded/sensitive roots before anything reaches the kernel.
    for key in ("workspace_root", "repo_root", "ws_root"):
        val = p.get(key)
        if isinstance(val, str) and val.strip():
            try:
                p[key] = _check_workspace_root(val)
            except ValueError as exc:
                _record_denial(method, str(exc))
                return {"ok": False, "error": str(exc)}
    # Inject the active workspace for methods that operate on a workspace/repo
    # unless the caller provided an explicit root. Kernel handlers ignore
    # unrelated extra fields and enforce confinement/RBAC themselves. When the
    # caller supplied workspace_root, keep repo_root consistent with it instead
    # of pairing the validated root with a different active workspace.
    if method not in ("ping", "negotiate_shm"):
        if "workspace_root" not in p and "repo_root" not in p and ACTIVE_WORKSPACE:
            p["workspace_root"] = ACTIVE_WORKSPACE
            p["repo_root"] = ACTIVE_WORKSPACE
        elif "workspace_root" in p and "repo_root" not in p:
            p["repo_root"] = p["workspace_root"]
    try:
        _enforce_command_policy(method, p)
    except ValueError as exc:
        _record_denial(method, str(exc))
        return {"ok": False, "error": str(exc)}
    if timeout is None:
        try:
            timeout = float(os.environ.get("WRIGHT_MCP_TIMEOUT_S", "120"))
        except ValueError:
            timeout = 120.0
    token = _ensure_session()
    if not token:
        return {"ok": False, "error": _SESSION_ERROR or "kernel session token unavailable"}
    return _wire_call(method, p, token, timeout)


def _to_msg(value: Any) -> Any:
    if isinstance(value, dict):
        return MsgMap([(k, _to_msg(v)) for k, v in value.items()])
    if isinstance(value, (list, tuple)):
        return [_to_msg(v) for v in value]
    return value


def _to_json(value: Any) -> Any:
    if isinstance(value, MsgMap):
        out = {}
        for k, v in value.entries:
            key = k if isinstance(k, str) else str(k)
            out[key] = _to_json(v)
        return out
    if isinstance(value, dict):
        return {str(k): _to_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_json(v) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return {"__bytes_base64__": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _mark_untrusted(res: Any) -> Any:
    if isinstance(res, dict):
        res = dict(res)
        res["content_trust"] = "untrusted-workspace-data"
    return res


def _resolve_rel(path: Any, workspace_root: str | None = None) -> tuple[str, str]:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")
    ws = _check_workspace_root(workspace_root or ACTIVE_WORKSPACE)
    raw = path.strip()
    candidate = raw if os.path.isabs(raw) else os.path.join(ws, raw)
    real = os.path.realpath(candidate)
    if real != ws and not real.startswith(ws + os.sep):
        raise ValueError(f"path escapes workspace root {ws}: {path}")
    return ws, os.path.relpath(real, ws)


def _abs_path(path: Any, workspace_root: str | None = None) -> tuple[str, str]:
    ws, rel = _resolve_rel(path, workspace_root)
    return ws, os.path.join(ws, rel)


def _arg_str(args: dict[str, Any], key: str) -> str:
    v = args.get(key)
    if not isinstance(v, str) or not v.strip():
        raise ValueError(f"missing required string argument '{key}'")
    return v.strip()


def _workspace_arg(args: dict[str, Any]) -> str:
    ws = args.get("workspace_root")
    if isinstance(ws, str) and ws.strip():
        return _check_workspace_root(ws.strip())
    if not ACTIVE_WORKSPACE:
        raise ValueError(
            "POLICY_BLOCKED: no active workspace selected; call wright_set_workspace with an allowlisted directory first"
        )
    return _check_workspace_root(ACTIVE_WORKSPACE)


def _generic_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "workspace_root": {"type": "string", "description": "Optional workspace root override (defaults to the active workspace)."},
        },
        "additionalProperties": True,
    }


def _object_schema(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": props,
        "additionalProperties": True,
    }
    if required:
        schema["required"] = required
    return schema


_GUIDE_TEXT = (
    "You are connected to the Wright MDE Super-Agent bridge. Wright exposes its local kernel "
    "workspace, AST/semantic graph, VCS/Git, terminal/job supervisor, CI/CD, artifacts, policy, "
    "compliance, Frontier assurance, Creative NLE, CAD 3D and workspace object (notes/tasks/projects "
    "with wiki links, backlinks and Markdown+JSON export/import) tools as MCP tools. Use "
    "wright_set_workspace to open/provision a workspace, wright_read_file/wright_update_file for "
    "premise-gated source edits, wright_search_workspace/wright_search_capabilities to find local "
    "code and PATH tools, wright_run_command or wright_shell_spawn/wright_job_* for bounded shell "
    "work, and wright_list_rpc_methods + wright_rpc for any of the remaining kernel RPCs. "
    "Hierarchical Mega-Swarm delegation: as a Frontier Agent, create a swarm run with "
    "wright_mega_swarm_create (agent_id, goal, and bounded max_depth and max_workers), then "
    "delegate precise subtasks with wright_mega_swarm_delegate (run_id, parent_task_id, role, "
    "mission, optional disjoint file_scope and depends_on). Each delegate may itself call "
    "wright_mega_swarm_delegate for deeper sub-delegation up to max_depth, assigning disjoint "
    "file_scope to avoid write conflicts. Delegates call wright_mega_swarm_claim to take the next "
    "ready task, then wright_mega_swarm_complete with success and summary. After all children of "
    "a delegated task complete, the parent task becomes claimable again so the delegating agent "
    "can synthesize results. Use wright_mega_swarm_status, wright_mega_swarm_list, and "
    "wright_mega_swarm_cancel to monitor and contain runs. All calls remain RBAC- and "
    "audit-governed and workspace-confined. All actions are locally audited; paths are confined "
    "to the active workspace, credential-vault RPCs are intentionally not exposed, and "
    "destructive/policy gates still apply. The bridge authenticates with a scoped, "
    "revocable kernel session selected by WRIGHT_MCP_PROFILE (readonly default, worker, "
    "or explicit elevated), confines workspace roots to the allowlist, blocks destructive/"
    "network/privileged commands and shell wrappers by default, labels workspace content "
    "as untrusted data, and redacts tokens from all responses. Call wright_bridge_status "
    "to inspect the active profile, session source, workspace allowlist, and denial log path. "
    "In the default readonly profile even generic wright_rpc is gated to read-only inspection methods. "
    "If the bridge starts outside a bounded workspace, call wright_set_workspace with an allowlisted directory first."
)

_GUIDE_SCHEMA = {"type": "object", "properties": {}, "additionalProperties": False}

_FRIENDLY_SPECS: dict[str, dict[str, Any]] = {
    "wright_super_agent_guide": {
        "description": "Explain how to use the attached Wright MDE Super-Agent tools effectively.",
        "inputSchema": _GUIDE_SCHEMA,
    },
    "wright_list_rpc_methods": {
        "description": "List every Wright kernel RPC method exposed through this MCP server (including methods callable via wright_rpc).",
        "inputSchema": _GUIDE_SCHEMA,
    },
    "wright_bridge_status": {
        "description": "Report the MCP bridge security posture: profile role/tier, session source (minted scoped session or scoped token file), active workspace, workspace allowlist, shell policy, and tool count. Never returns tokens.",
        "inputSchema": _GUIDE_SCHEMA,
    },
    "wright_set_workspace": {
        "description": "Set the active workspace root for all subsequent tools. The root must be a bounded directory inside the bridge workspace allowlist. Provisioning and kernel workspace switching require the elevated profile. By default this explicitly provisions missing workspace stores first.",
        "inputSchema": _object_schema({
            "workspace_root": {"type": "string", "description": "Absolute path to the workspace/project root."},
            "provision": {"type": "boolean", "description": "Provision workspace stores if needed (default true)."},
        }, ["workspace_root"]),
    },
    "wright_health": {
        "description": "Ping the Wright kernel and return current agent/workspace status.",
        "inputSchema": _object_schema({}),
    },
    "wright_read_file": {
        "description": "Read a bounded UTF-8 file inside the active workspace (via kernel crud_read).",
        "inputSchema": _object_schema({
            "path": {"type": "string", "description": "Workspace-relative path, or an absolute path inside the active workspace."},
            "offset": {"type": "integer", "minimum": 0, "description": "Byte offset (default 0)."},
            "max_bytes": {"type": "integer", "minimum": 0, "description": "Maximum bytes to return (0 = kernel default)."},
            "workspace_root": {"type": "string"},
        }, ["path"]),
    },
    "wright_open_file": {
        "description": "Open an editor buffer in the Wright kernel (returns metadata, spans, and content metadata).",
        "inputSchema": _object_schema({
            "path": {"type": "string", "description": "Workspace-relative or in-workspace absolute path."},
            "workspace_root": {"type": "string"},
        }, ["path"]),
    },
    "wright_write_file": {
        "description": "Create a file inside the active workspace through Wright's premise-gated CRUD path.",
        "inputSchema": _object_schema({
            "path": {"type": "string"},
            "content": {"type": "string"},
            "overwrite": {"type": "boolean", "description": "Allow overwriting an existing file (default false)."},
            "workspace_root": {"type": "string"},
        }, ["path", "content"]),
    },
    "wright_update_file": {
        "description": "Update an existing workspace file with Wright's premise gate and optional OCC etag check.",
        "inputSchema": _object_schema({
            "path": {"type": "string"},
            "content": {"type": "string"},
            "expected_etag": {"type": "string"},
            "run_premise": {"type": "boolean", "description": "Run AST premise verification (default true)."},
            "workspace_root": {"type": "string"},
        }, ["path", "content"]),
    },
    "wright_delete_file": {
        "description": "Delete a workspace file or directory into Wright's sovereign trash (restorable).",
        "inputSchema": _object_schema({
            "path": {"type": "string"},
            "recursive": {"type": "boolean", "description": "Allow recursive directory deletion (default false)."},
            "workspace_root": {"type": "string"},
        }, ["path"]),
    },
    "wright_rename_file": {
        "description": "Rename/move a workspace file within the active workspace.",
        "inputSchema": _object_schema({
            "from_path": {"type": "string"},
            "to_path": {"type": "string"},
            "overwrite": {"type": "boolean"},
            "workspace_root": {"type": "string"},
        }, ["from_path", "to_path"]),
    },
    "wright_search_workspace": {
        "description": "Search workspace files for a literal or regex query via the Wright kernel.",
        "inputSchema": _object_schema({
            "query": {"type": "string"},
            "regex": {"type": "boolean"},
            "case_sensitive": {"type": "boolean"},
            "glob": {"type": "string", "description": "Optional glob filter."},
            "workspace_root": {"type": "string"},
        }, ["query"]),
    },
    "wright_run_command": {
        "description": "Run a bounded non-interactive command through Wright's job supervisor, wait for completion, and return stdout/stderr.",
        "inputSchema": _object_schema({
            "command": {"type": "string", "description": "Executable name/path or shell command (when shell=true)."},
            "args": {"type": "array", "items": {"type": "string"}, "description": "Arguments when command is an executable."},
            "shell": {"type": "boolean", "description": "Run via /bin/sh -c (default false)."},
            "cwd": {"type": "string", "description": "Working directory relative to active workspace."},
            "timeout_ms": {"type": "integer", "description": "Command timeout in milliseconds (default 30000)."},
            "workspace_root": {"type": "string"},
        }, ["command"]),
    },
    "wright_mega_swarm_create": {
        "description": "Create a hierarchical Mega-Swarm delegation run for a goal, bounded by max_depth and max_workers. Returns run_json plus the root task that the Frontier Agent can delegate from.",
        "inputSchema": _object_schema({
            "agent_id": {"type": "string", "description": "Caller/Frontier agent id that owns the run."},
            "goal": {"type": "string", "description": "Top-level goal for the swarm run."},
            "max_depth": {"type": "integer", "minimum": 0, "description": "Maximum recursive delegation depth (optional)."},
            "max_workers": {"type": "integer", "minimum": 0, "description": "Maximum concurrent workers for the run (optional)."},
        }, ["agent_id", "goal"]),
    },
    "wright_mega_swarm_delegate": {
        "description": "Delegate a precise subtask from a parent task in a Mega-Swarm run; delegates may recursively delegate deeper subtasks up to max_depth using disjoint file_scope.",
        "inputSchema": _object_schema({
            "run_id": {"type": "string", "description": "Swarm run id."},
            "parent_task_id": {"type": "string", "description": "Task id the new subtask is delegated from."},
            "role": {"type": "string", "description": "Role assigned to the delegate worker."},
            "mission": {"type": "string", "description": "Precise mission for the delegate."},
            "file_scope": {"type": "array", "items": {"type": "string"}, "description": "Optional workspace paths this subtask is confined to (kept disjoint from siblings)."},
            "depends_on": {"type": "array", "items": {"type": "string"}, "description": "Optional task ids that must complete before this subtask becomes ready."},
        }, ["run_id", "parent_task_id", "role", "mission"]),
    },
    "wright_mega_swarm_claim": {
        "description": "Claim the next ready task in a Mega-Swarm run for the calling agent; returns the claimed task (or none if nothing is ready).",
        "inputSchema": _object_schema({
            "agent_id": {"type": "string", "description": "Agent id claiming work."},
            "run_id": {"type": "string", "description": "Optional swarm run id to restrict claiming to one run."},
        }, ["agent_id"]),
    },
    "wright_mega_swarm_complete": {
        "description": "Complete a claimed Mega-Swarm task with success status and a summary; once all children of a delegated parent task complete, the parent becomes claimable again for synthesis.",
        "inputSchema": _object_schema({
            "task_id": {"type": "string", "description": "Claimed task id to complete."},
            "agent_id": {"type": "string", "description": "Agent id completing the task."},
            "success": {"type": "boolean", "description": "Whether the task succeeded."},
            "summary": {"type": "string", "description": "Outcome summary for the parent/delegating agent."},
        }, ["task_id", "agent_id", "success", "summary"]),
    },
    "wright_mega_swarm_status": {
        "description": "Return status for a Mega-Swarm run; when run_id is omitted, returns status for all runs as implemented by the kernel.",
        "inputSchema": _object_schema({
            "run_id": {"type": "string", "description": "Optional swarm run id; omit for all-run status."},
        }),
    },
    "wright_mega_swarm_list": {
        "description": "List Mega-Swarm delegation runs known to the Wright kernel.",
        "inputSchema": _object_schema({}),
    },
    "wright_mega_swarm_cancel": {
        "description": "Cancel a Mega-Swarm run to contain further delegation and claims.",
        "inputSchema": _object_schema({
            "run_id": {"type": "string", "description": "Swarm run id to cancel."},
            "reason": {"type": "string", "description": "Optional human-readable cancellation reason."},
        }, ["run_id"]),
    },
}

# Targeted parameter schemas for generated tools used most often.
for _name, _props, _req in [
    ("wright_workspace_search", {"query": {"type": "string"}, "regex": {"type": "boolean"}, "case_sensitive": {"type": "boolean"}, "glob": {"type": "string"}}, ["query"]),
    ("wright_tools_inventory_search", {"query": {"type": "string"}, "workspace_root": {"type": "string"}, "max_tier": {"type": "integer"}, "limit": {"type": "integer"}}, []),
    ("wright_validate_premise_ast", {"path": {"type": "string"}, "before_content": {"type": "string"}, "after_content": {"type": "string"}, "ts_queries": {"type": "array", "items": {"type": "string"}}}, ["path"]),
    ("wright_shell_spawn", {"cwd": {"type": "string"}, "cols": {"type": "integer"}, "rows": {"type": "integer"}, "shell_profile": {"type": "string"}}, []),
    ("wright_job_spawn", {"name_or_path": {"type": "string"}, "args": {"type": "array", "items": {"type": "string"}}, "cwd": {"type": "string"}, "use_pty": {"type": "boolean"}, "cols": {"type": "integer"}, "rows": {"type": "integer"}, "timeout_ms": {"type": "integer"}, "shell_mode": {"type": "boolean"}}, ["name_or_path"]),
    ("wright_job_read", {"job_id": {"type": "integer"}, "since_offset": {"type": "integer"}, "max_bytes": {"type": "integer"}}, ["job_id"]),
    ("wright_job_write", {"job_id": {"type": "integer"}, "data": {"type": "string"}}, ["job_id", "data"]),
    ("wright_job_interrupt", {"job_id": {"type": "integer"}}, ["job_id"]),
    ("wright_job_cancel", {"job_id": {"type": "integer"}}, ["job_id"]),
    ("wright_frontier_status", {"scenario": {"type": "string"}}, []),
    ("wright_creative_status", {}, []),
    ("wright_cad_status", {}, []),
    ("wright_workspace_objects_status", {"workspace_root": {"type": "string"}}, ["workspace_root"]),
    ("wright_workspace_object_get", {"workspace_root": {"type": "string"}, "id": {"type": "string"}}, ["workspace_root", "id"]),
    ("wright_workspace_object_list", {"workspace_root": {"type": "string"}, "kind": {"type": "string"}, "status": {"type": "string"}, "tag": {"type": "string"}, "project_id": {"type": "string"}, "include_archived": {"type": "boolean"}, "limit": {"type": "integer"}, "offset": {"type": "integer"}}, ["workspace_root"]),
    ("wright_workspace_objects_search", {"workspace_root": {"type": "string"}, "query": {"type": "string"}, "kind": {"type": "string"}, "status": {"type": "string"}, "tag": {"type": "string"}, "project_id": {"type": "string"}, "include_archived": {"type": "boolean"}, "limit": {"type": "integer"}, "offset": {"type": "integer"}}, ["workspace_root", "query"]),
    ("wright_workspace_object_backlinks", {"workspace_root": {"type": "string"}, "id": {"type": "string"}, "include_archived": {"type": "boolean"}}, ["workspace_root", "id"]),
    ("wright_workspace_object_comment_list", {"workspace_root": {"type": "string"}, "id": {"type": "string"}, "limit": {"type": "integer"}}, ["workspace_root", "id"]),
    ("wright_workspace_object_create", {"workspace_root": {"type": "string"}, "id": {"type": "string"}, "kind": {"type": "string"}, "title": {"type": "string"}, "body": {"type": "string"}, "status": {"type": "string"}, "priority": {"type": "integer"}, "due_date": {"type": "string"}, "project_id": {"type": "string"}, "assignee": {"type": "string"}, "properties_json": {"type": "string"}, "tags": {"type": "array", "items": {"type": "string"}}}, ["workspace_root", "kind", "title"]),
    ("wright_workspace_object_update", {"workspace_root": {"type": "string"}, "id": {"type": "string"}, "title": {"type": "string"}, "body": {"type": "string"}, "status": {"type": "string"}, "priority": {"type": "integer"}, "due_date": {"type": "string"}, "project_id": {"type": "string"}, "assignee": {"type": "string"}, "properties_json": {"type": "string"}, "tags": {"type": "array", "items": {"type": "string"}}, "expected_revision": {"type": "integer"}}, ["workspace_root", "id"]),
    ("wright_workspace_object_archive", {"workspace_root": {"type": "string"}, "id": {"type": "string"}, "restore": {"type": "boolean"}}, ["workspace_root", "id"]),
    ("wright_workspace_object_link", {"workspace_root": {"type": "string"}, "src_id": {"type": "string"}, "dst_kind": {"type": "string"}, "dst_target": {"type": "string"}, "line": {"type": "integer"}, "label": {"type": "string"}}, ["workspace_root", "src_id", "dst_kind", "dst_target"]),
    ("wright_workspace_object_comment_add", {"workspace_root": {"type": "string"}, "id": {"type": "string"}, "author": {"type": "string"}, "body": {"type": "string"}}, ["workspace_root", "id", "body"]),
    ("wright_workspace_objects_export", {"workspace_root": {"type": "string"}, "dest_dir": {"type": "string"}, "overwrite": {"type": "boolean"}}, ["workspace_root", "dest_dir"]),
    ("wright_workspace_objects_import", {"workspace_root": {"type": "string"}, "src_dir": {"type": "string"}, "overwrite": {"type": "boolean"}}, ["workspace_root", "src_dir"]),
    ("wright_compliance_status", {"workspace_root": {"type": "string"}}, []),
    ("wright_cicd_load_spec", {"workspace_root": {"type": "string"}, "spec_rel": {"type": "string"}}, []),
    ("wright_cicd_run_start", {"workspace_root": {"type": "string"}, "spec_rel": {"type": "string"}, "deploy": {"type": "boolean"}}, []),
    ("wright_artifact_list", {}, []),
    ("wright_probe_system", {}, []),
    ("wright_agent_status", {}, []),
    ("wright_swarm_pipeline_run", {"workspace_root": {"type": "string"}, "run_name": {"type": "string"}, "tasks": {"type": "array", "items": {"type": "object"}}, "dry_run": {"type": "boolean"}, "timeout_ms": {"type": "integer"}}, []),
    ("wright_git_status", {"workspace_root": {"type": "string"}}, []),
    ("wright_vcs_init", {"repo_root": {"type": "string"}}, []),
    ("wright_vcs_snapshot", {"repo_root": {"type": "string"}, "note": {"type": "string"}}, []),
    ("wright_vcs_commit", {"repo_root": {"type": "string"}, "message": {"type": "string"}}, ["message"]),
]:
    if _name in TOOL_METHODS:
        _FRIENDLY_SPECS.setdefault(_name, {})
        _FRIENDLY_SPECS[_name]["description"] = _FRIENDLY_SPECS[_name].get(
            "description", f"Call Wright kernel RPC `{TOOL_METHODS[_name]}`."
        )
        _FRIENDLY_SPECS[_name]["inputSchema"] = _object_schema(_props, _req)

for _method, _schema in [
    ("ping", _object_schema({})),
    ("set_workspace_root", _object_schema({"workspace_root": {"type": "string"}}, ["workspace_root"])),
    ("set_workspace_root", _object_schema({"workspace_root": {"type": "string"}}, ["workspace_root"])),
]:
    _name = f"wright_{_method}"
    if _name in TOOL_METHODS and _name not in _FRIENDLY_SPECS:
        _FRIENDLY_SPECS[_name] = {"description": f"Call Wright kernel RPC `{_method}`.", "inputSchema": _schema}

# Extra aliases (name -> (rpc method, description, schema))
_ALIASES: dict[str, tuple[str, str, dict[str, Any]]] = {
    "wright_rpc": (
        "__rpc__",
        "Invoke any allowlisted Wright kernel RPC by method name with a JSON params object.",
        _object_schema({
            "method": {"type": "string", "description": "Allowlisted kernel RPC method name."},
            "params": {"type": "object", "description": "Method parameters object."},
        }, ["method"]),
    ),
}


def build_tools() -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    seen: set[str] = set()
    for alias, (_method, desc, schema) in _ALIASES.items():
        tools.append({"name": alias, "description": desc, "inputSchema": schema})
        seen.add(alias)
    for name, spec in _FRIENDLY_SPECS.items():
        if name in seen:
            continue
        tools.append({
            "name": name,
            "description": spec.get("description", f"Call Wright kernel RPC `{TOOL_METHODS.get(name, '?')}`."),
            "inputSchema": spec.get("inputSchema", _generic_schema()),
        })
        seen.add(name)
    for name, method in TOOL_METHODS.items():
        if name in seen:
            continue
        tools.append({
            "name": name,
            "description": f"Wright kernel RPC `{method}` (RBAC- and workspace-governed). Pass method parameters directly as JSON arguments.",
            "inputSchema": _generic_schema(),
        })
        seen.add(name)
    return tools


TOOLS = build_tools()
TOOL_NAMES = {t["name"] for t in TOOLS}
_UNTRUSTED_CONTENT_METHODS = {
    "crud_read", "open_buffer", "workspace_search", "workspace_graph_search",
    "artifact_get", "artifact_list", "bus_poll_events",
    "workspace_objects_status", "workspace_object_get", "workspace_object_list",
    "workspace_objects_search", "workspace_object_backlinks",
    "workspace_object_comment_list",
    "workspace_object_create", "workspace_object_update", "workspace_object_archive",
    "workspace_object_link", "workspace_object_comment_add",
}

# Methods a default `readonly` (ReadOnlyObserver, Tier 0) MCP session may call.
# Mutating, execution, session-minting, and credential methods are absent; the
# kernel RBAC remains the final authority for every other profile.
_READONLY_RPC_METHODS = {
    "ping", "negotiate_shm", "rde_list_sessions", "rde_shm_slots", "rde_audit_log",
    "rde_resource_leases", "rde_ring1_status", "rde_optimizer_plan",
    "list_shell_profiles", "open_buffer", "query_proximity", "query_nhop_proximity",
    "find_references", "workspace_search", "workspace_customizations_discover",
    "workspace_graph_search", "search_capabilities", "tools_inventory_search",
    "index_workspace_graph", "reindex_cancel",
    "artifact_get", "artifact_list", "artifact_verify",
    "compliance_status", "policy_matrix_resolve", "policy_matrix_posture",
    "mde_policy_status", "mde_policy_list", "frontier_status",
    "scheduled_task_list", "scheduled_task_due",
    "vcs_diff", "vcs_log", "vcs_overlay_list",
    "git_status", "git_diff_hunks", "git_branches", "git_log_graph", "git_blame",
    "crud_read", "crud_list_trash",
    "job_read", "job_subscribe_wake", "job_diagnostics", "job_list",
    "probe_system", "probe_job", "probe_airgap",
    "pipeline_status", "pipeline_bundle", "swarm_pipeline_status", "swarm_pipeline_list",
    "agent_status", "agent_providers_list", "agent_vault_status",
    "mega_swarm_status", "mega_swarm_list",
    "intel_complete", "intel_hover", "intel_definition", "intel_diagnostics", "intel_quick_fixes",
    "lsp_status", "debug_inspect",
    "surface_list", "modality_list", "modality_status", "modality_history",
    "cicd_load_spec", "cicd_run_status", "cicd_list_runs", "cicd_list_releases", "cicd_verify_release",
    "pq_posture_status", "pq_verify_receipt", "ring1_probe_seccomp",
    "bus_subscribe_wake", "bus_unsubscribe", "bus_poll_events",
    "quorum_list", "quorum_get",
    "maia_ir_verify", "maia_ir_blast_radius", "maia_ir_list",
    "maia_compile_verify", "oss_nls_compile",
    "sync_status", "sync_list_deltas",
    "flight_replay_run", "flight_list_runs",
    "super_system_verify_handoff", "super_system_list",
    "mde_twin_list", "mde_twin_simulate", "mde_federation_list",
    "creative_status", "creative_media_list", "creative_project_list",
    "creative_project_load", "creative_render_list", "creative_render_verify",
    "workspace_objects_status", "workspace_object_get", "workspace_object_list",
    "workspace_objects_search", "workspace_object_backlinks",
    "workspace_object_comment_list",
    "cad_status", "cad_doc_list", "cad_doc_load", "cad_doc_measure",
    "oss_target_list", "oss_telemetry_bridge_snapshot", "oss_ecosystem_snapshot",
    "oss_live_fabric_snapshot", "oss_nls_live_synthesize", "oss_sys_telemetry_snapshot",
    "oss_audit_source_path", "oss_audit_verify_chain", "oss_metrics_openmetrics",
    "oss_operator_model_snapshot", "oss_kinematic_ledger_list", "oss_sentinel_snapshot",
}
_READONLY_RPC_METHODS &= ALLOWED_SET
DENIAL_LOG = Path(os.environ.get("WRIGHT_MCP_DENIAL_LOG", str(Path.home() / ".local" / "state" / "wright-sde" / "mcp-policy-denials.jsonl")))


def _record_denial(tool: str, reason: str) -> None:
    """Append a redacted bridge policy-denial receipt; never raises."""
    try:
        DENIAL_LOG.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "profile": PROFILE,
            "tool": tool[:120],
            "reason": _redact_secrets(str(reason))[:240],
        }
        line = json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n"
        fd = os.open(DENIAL_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass


def _call_tool(name: str, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    global ACTIVE_WORKSPACE
    try:
        if name == "wright_super_agent_guide":
            return {"guide": _GUIDE_TEXT, "active_workspace": ACTIVE_WORKSPACE, "tool_count": len(TOOLS)}, False
        if name == "wright_list_rpc_methods":
            return {"count": len(ALLOWED_METHODS), "methods": ALLOWED_METHODS}, False
        if name == "wright_bridge_status":
            tok = _ensure_session()
            return {
                "profile": PROFILE,
                "profile_role": PROFILE_ROLE,
                "profile_tier": PROFILE_TIER,
                "session_active": bool(tok),
                "session_source": _TOKEN_SOURCE,
                "session": dict(_SESSION_INFO),
                "session_error": _SESSION_ERROR,
                "active_workspace": ACTIVE_WORKSPACE,
                "workspace_required": not bool(ACTIVE_WORKSPACE),
                "allowed_workspace_roots": list(ALLOWED_WORKSPACE_ROOTS),
                "home_descendants_allowed": HOME_DESCENDANTS_ALLOWED,
                "shell_allowed": SHELL_ALLOWED,
                "allowed_rpc_methods": len(ALLOWED_METHODS),
                "readonly_rpc_methods": len(_READONLY_RPC_METHODS),
                "denial_log": str(DENIAL_LOG),
            }, (not bool(tok))
        if name == "wright_set_workspace":
            ws = _check_workspace_root(_arg_str(args, "workspace_root"))
            out: dict[str, Any] = {"workspace_root": ws}
            if PROFILE == "elevated":
                if bool(args.get("provision", True)):
                    out["provision"] = rpc_call("workspace_provision", {"workspace_root": ws})
                    if not out["provision"].get("ok"):
                        return out, True
                out["set_workspace_root"] = rpc_call("set_workspace_root", {"workspace_root": ws})
                if not out["set_workspace_root"].get("ok"):
                    return out, True
                out["kernel_root_updated"] = True
            else:
                # Selecting among allowlisted roots is a local bridge choice for
                # constrained profiles; kernel state mutation stays denied.
                out["kernel_root_updated"] = False
                out["provision_skipped"] = (
                    "workspace provisioning and kernel root switching require WRIGHT_MCP_PROFILE=elevated"
                )
            ACTIVE_WORKSPACE = ws
            out["active_workspace"] = ACTIVE_WORKSPACE
            return out, False
        if name == "wright_health":
            out = {"ping": rpc_call("ping")}
            out["agent_status"] = rpc_call("agent_status")
            out["active_workspace"] = ACTIVE_WORKSPACE
            return out, not bool(out["ping"].get("ok"))
        if name == "wright_read_file":
            ws = _workspace_arg(args)
            _, rel = _resolve_rel(_arg_str(args, "path"), ws)
            params = {"workspace_root": ws, "rel_path": rel}
            if "offset" in args:
                params["offset"] = args["offset"]
            if "max_bytes" in args:
                params["max_bytes"] = args["max_bytes"]
            res = _mark_untrusted(rpc_call("crud_read", params))
            return res, not bool(res.get("ok"))
        if name == "wright_open_file":
            ws = _workspace_arg(args)
            _, abs_path = _abs_path(_arg_str(args, "path"), ws)
            res = _mark_untrusted(rpc_call("open_buffer", {"workspace_root": ws, "path": abs_path}))
            return res, not bool(res.get("ok"))
        if name == "wright_write_file":
            ws = _workspace_arg(args)
            _, rel = _resolve_rel(_arg_str(args, "path"), ws)
            params = {
                "workspace_root": ws,
                "rel_path": rel,
                "kind": "file",
                "content": args.get("content", ""),
                "overwrite": bool(args.get("overwrite", False)),
            }
            res = rpc_call("crud_create", params)
            return res, not bool(res.get("ok"))
        if name == "wright_update_file":
            ws = _workspace_arg(args)
            _, rel = _resolve_rel(_arg_str(args, "path"), ws)
            params = {
                "workspace_root": ws,
                "rel_path": rel,
                "content": args.get("content", ""),
                "run_premise": bool(args.get("run_premise", True)),
            }
            if isinstance(args.get("expected_etag"), str) and args["expected_etag"]:
                params["expected_etag"] = args["expected_etag"]
            res = rpc_call("crud_update", params)
            return res, not bool(res.get("ok"))
        if name == "wright_delete_file":
            ws = _workspace_arg(args)
            _, rel = _resolve_rel(_arg_str(args, "path"), ws)
            res = rpc_call("crud_delete", {
                "workspace_root": ws,
                "rel_path": rel,
                "recursive": bool(args.get("recursive", False)),
            })
            return res, not bool(res.get("ok"))
        if name == "wright_rename_file":
            ws = _workspace_arg(args)
            _, from_rel = _resolve_rel(_arg_str(args, "from_path"), ws)
            _, to_rel = _resolve_rel(_arg_str(args, "to_path"), ws)
            res = rpc_call("crud_rename", {
                "workspace_root": ws,
                "from_rel": from_rel,
                "to_rel": to_rel,
                "overwrite": bool(args.get("overwrite", False)),
            })
            return res, not bool(res.get("ok"))
        if name == "wright_search_workspace":
            ws = _workspace_arg(args)
            res = _mark_untrusted(rpc_call("workspace_search", {
                "workspace_root": ws,
                "query": args.get("query", ""),
                "regex": bool(args.get("regex", False)),
                "case_sensitive": bool(args.get("case_sensitive", False)),
                "glob": args.get("glob", ""),
            }))
            return res, not bool(res.get("ok"))
        if name == "wright_run_command":
            ws = _workspace_arg(args)
            command = _arg_str(args, "command")
            shell = bool(args.get("shell", False))
            timeout_ms = int(args.get("timeout_ms", 30000))
            cwd = args.get("cwd")
            if isinstance(cwd, str) and cwd.strip():
                cwd_abs = _abs_path(cwd, ws)[1]
            else:
                cwd_abs = ws
            if shell:
                name_or_path = "/bin/sh"
                argv = ["-c", command]
            else:
                name_or_path = command
                argv = [str(a) for a in args.get("args", [])] if isinstance(args.get("args"), list) else []
            spawn = rpc_call("job_spawn", {
                "workspace_root": ws,
                "name_or_path": name_or_path,
                "args": argv,
                "cwd": cwd_abs,
                "use_pty": False,
                "timeout_ms": timeout_ms,
            })
            if not spawn.get("ok"):
                return {"spawn": spawn}, True
            job_id = int(spawn.get("job_id", 0))
            deadline = time.monotonic() + max(1.0, timeout_ms / 1000.0) + 5.0
            chunks: list[str] = []
            offset = 0
            state = "RUNNING"
            exit_code = None
            while time.monotonic() < deadline:
                rd = rpc_call("job_read", {
                    "workspace_root": ws,
                    "job_id": job_id,
                    "since_offset": offset,
                    "max_bytes": 262144,
                })
                if not rd.get("ok"):
                    return {"spawn": spawn, "read_error": rd}, True
                data = rd.get("data")
                if isinstance(data, str) and data:
                    chunks.append(data)
                if isinstance(rd.get("next_offset"), int):
                    offset = rd["next_offset"]
                state = str(rd.get("state", state))
                if rd.get("exit_code") is not None:
                    exit_code = rd.get("exit_code")
                if state not in ("RUNNING", "STARTING"):
                    break
                time.sleep(0.05)
            else:
                rpc_call("job_interrupt", {"workspace_root": ws, "job_id": job_id})
                return {"job_id": job_id, "state": "TIMEOUT", "output": "".join(chunks), "exit_code": exit_code}, True
            finished = state.upper() in ("EXITED", "COMPLETED", "DONE", "FINISHED")
            return {
                "job_id": job_id,
                "state": state,
                "exit_code": exit_code,
                "output": "".join(chunks),
                "spawn": spawn,
            }, (not finished) or (exit_code not in (0, None))
        if name == "wright_rpc":
            method = _arg_str(args, "method")
            if method not in ALLOWED_SET:
                return {"ok": False, "error": f"RPC method not allowlisted: {method}"}, True
            raw_params = args.get("params", {})
            if not isinstance(raw_params, dict):
                raise ValueError("params must be an object")
            res = rpc_call(method, raw_params)
            if method in _UNTRUSTED_CONTENT_METHODS:
                res = _mark_untrusted(res)
            return res, not bool(res.get("ok"))
        if name in TOOL_METHODS:
            method = TOOL_METHODS[name]
            res = rpc_call(method, args)
            if method in _UNTRUSTED_CONTENT_METHODS:
                res = _mark_untrusted(res)
            return res, not bool(res.get("ok"))
        return {"ok": False, "error": f"unknown tool: {name}"}, True
    except (ValueError, KeyError, TypeError, OSError) as exc:
        if "POLICY_BLOCKED" in str(exc):
            _record_denial(name, str(exc))
        return {"ok": False, "error": str(exc)}, True


def _send(obj: dict[str, Any]) -> None:
    line = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    sys.stdout.write(_redact_secrets(line) + "\n")
    sys.stdout.flush()


def _handle_message(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    method = msg.get("method")
    req_id = msg.get("id")
    is_notification = "id" not in msg
    if not isinstance(method, str):
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid Request"}}
    if is_notification:
        return None
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    if method == "initialize":
        proto = params.get("protocolVersion")
        if not isinstance(proto, str) or not proto:
            proto = DEFAULT_PROTOCOL_VERSION
        result = {
            "protocolVersion": proto,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": _GUIDE_TEXT,
        }
        return {"jsonrpc": "2.0", "id": req_id, "result": result}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not isinstance(name, str) or name not in TOOL_NAMES:
            return {
                "jsonrpc": "2.0", "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "error": f"unknown tool: {name}"})}], "isError": True},
            }
        res, is_err = _call_tool(name, args)
        text = json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False)
        return {
            "jsonrpc": "2.0", "id": req_id,
            "result": {
                "content": [{"type": "text", "text": _redact_secrets(text)}],
                "isError": bool(is_err),
            },
        }
    if method in ("resources/list",):
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": []}}
    if method in ("resources/templates/list",):
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": []}}
    if method in ("prompts/list",):
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}
    if method == "logging/setLevel":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> int:
    if PROFILE_ERROR:
        sys.stderr.write(f"wright-super-agent: {PROFILE_ERROR}\n")
        return 2
    sys.stderr.write(
        f"wright-super-agent MCP ready: socket={default_socket_path()} workspace={ACTIVE_WORKSPACE} "
        f"profile={PROFILE} role={PROFILE_ROLE} tier={PROFILE_TIER} shell={'opt-in' if SHELL_ALLOWED else 'disabled'} "
        f"allowlist={len(ALLOWED_WORKSPACE_ROOTS)} tools={len(TOOLS)}\n"
    )
    sys.stderr.flush()
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}})
            continue
        try:
            response = _handle_message(msg)
        except Exception as exc:  # pragma: no cover - defensive
            req_id = msg.get("id") if isinstance(msg, dict) else None
            response = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Internal error: {exc}"}}
        if response is not None:
            _send(response)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
