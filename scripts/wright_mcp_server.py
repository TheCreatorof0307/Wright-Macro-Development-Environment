#!/usr/bin/env python3
"""Wright MDE Super-Agent MCP bridge (stdio).

Exposes the Wright kernel RPC surface to any MCP-capable agent in the local
environment.  Every allowlisted RPC (271 methods: workspace, CRUD, semantic
graph, VCS, Git, terminal/jobs, debugger, CI/CD, artifacts, policy,
compliance, agents, swarm, mega-swarm, RDE, creative NLE, CAD 3D, Frontier
assurance) is available as a generated `wright_<method>` MCP tool, plus
ergonomic aliases and a generic `wright_rpc` escape hatch.

Wire security: reads the local kernel bootstrap token from `<socket>.token`
in memory only (regular file, current UID, mode 0600). The token is never
logged, printed, or returned in any MCP response. Credential-vault and
identity-mutating RPCs are deliberately excluded from the allowlist.

Transport: newline-delimited JSON-RPC 2.0 over stdin/stdout (MCP stdio).
"""

from __future__ import annotations

import base64
import json
import os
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
    "rde_session_open",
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


ACTIVE_WORKSPACE = default_workspace()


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


def rpc_call(method: str, params: dict[str, Any] | None = None, timeout: float | None = None) -> dict[str, Any]:
    if method not in ALLOWED_SET:
        return {"ok": False, "error": f"RPC method not allowlisted: {method}"}
    p = dict(params or {})
    # Inject the active workspace for methods that operate on a workspace/repo
    # unless the caller provided an explicit root. Kernel handlers ignore
    # unrelated extra fields and enforce confinement/RBAC themselves.
    if method not in ("ping", "negotiate_shm"):
        if "workspace_root" not in p and "repo_root" not in p:
            p["workspace_root"] = ACTIVE_WORKSPACE
            p["repo_root"] = ACTIVE_WORKSPACE
    if timeout is None:
        try:
            timeout = float(os.environ.get("WRIGHT_MCP_TIMEOUT_S", "120"))
        except ValueError:
            timeout = 120.0
    sock_path = default_socket_path()
    try:
        token = read_session_token(sock_path)
    except (TokenError, OSError) as exc:
        return {"ok": False, "error": f"kernel token unavailable: {exc}"}
    request = MsgMap([
        ("method", method),
        ("params", _to_msg(p)),
        ("session_token", token),
    ])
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


def _resolve_rel(path: Any, workspace_root: str | None = None) -> tuple[str, str]:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")
    ws = os.path.realpath(workspace_root or ACTIVE_WORKSPACE)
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
        return os.path.realpath(ws.strip())
    return ACTIVE_WORKSPACE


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
    "compliance, Frontier assurance, Creative NLE and CAD 3D tools as MCP tools. Use "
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
    "destructive/policy gates still apply."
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
    "wright_set_workspace": {
        "description": "Set the active workspace root for all subsequent tools. By default this explicitly provisions missing workspace stores first.",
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


def _call_tool(name: str, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    global ACTIVE_WORKSPACE
    try:
        if name == "wright_super_agent_guide":
            return {"guide": _GUIDE_TEXT, "active_workspace": ACTIVE_WORKSPACE, "tool_count": len(TOOLS)}, False
        if name == "wright_list_rpc_methods":
            return {"count": len(ALLOWED_METHODS), "methods": ALLOWED_METHODS}, False
        if name == "wright_set_workspace":
            ws = os.path.realpath(_arg_str(args, "workspace_root"))
            if not os.path.isdir(ws):
                raise ValueError(f"workspace root is not a directory: {ws}")
            out: dict[str, Any] = {"workspace_root": ws}
            if bool(args.get("provision", True)):
                out["provision"] = rpc_call("workspace_provision", {"workspace_root": ws})
                if not out["provision"].get("ok"):
                    return out, True
            out["set_workspace_root"] = rpc_call("set_workspace_root", {"workspace_root": ws})
            if out["set_workspace_root"].get("ok"):
                ACTIVE_WORKSPACE = ws
                out["active_workspace"] = ACTIVE_WORKSPACE
                return out, False
            return out, True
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
            res = rpc_call("crud_read", params)
            return res, not bool(res.get("ok"))
        if name == "wright_open_file":
            ws = _workspace_arg(args)
            _, abs_path = _abs_path(_arg_str(args, "path"), ws)
            res = rpc_call("open_buffer", {"workspace_root": ws, "path": abs_path})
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
            res = rpc_call("workspace_search", {
                "workspace_root": ws,
                "query": args.get("query", ""),
                "regex": bool(args.get("regex", False)),
                "case_sensitive": bool(args.get("case_sensitive", False)),
                "glob": args.get("glob", ""),
            })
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
            return res, not bool(res.get("ok"))
        if name in TOOL_METHODS:
            method = TOOL_METHODS[name]
            res = rpc_call(method, args)
            return res, not bool(res.get("ok"))
        return {"ok": False, "error": f"unknown tool: {name}"}, True
    except (ValueError, KeyError, TypeError, OSError) as exc:
        return {"ok": False, "error": str(exc)}, True


def _send(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n")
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
        return {
            "jsonrpc": "2.0", "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False)}],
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
    sys.stderr.write(
        f"wright-super-agent MCP ready: socket={default_socket_path()} workspace={ACTIVE_WORKSPACE} tools={len(TOOLS)}\n"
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
