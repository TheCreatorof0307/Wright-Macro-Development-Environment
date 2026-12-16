use crate::{as_str, default_socket_path, map_get, read_framed_stream};
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use wright_kerneld::wire::{MsgValue, decode_frame, encode_frame};

const CLI_SUBCOMMANDS: &[&str] = &[
    "ping",
    "vcs",
    "graph",
    "premise",
    "enroll-principal",
    "revoke-principal",
];

pub(crate) fn is_cli_invocation(args: &[String]) -> bool {
    let mut skip_next = false;
    for a in args.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(a.as_str(), "--socket" | "--db" | "--shm") {
            skip_next = true;
            continue;
        }
        if matches!(a.as_str(), "--index-only" | "--reindex" | "--once") {
            continue;
        }
        if a == "--help" || a == "-h" || a == "help" {
            return true;
        }
        return CLI_SUBCOMMANDS.contains(&a.as_str());
    }
    false
}

pub(crate) fn run_cli(args: &[String]) -> i32 {
    let parsed = match parse_global_flags(&args[1..]) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("error: {msg}");
            print_usage();
            return 1;
        }
    };

    if parsed.positionals.is_empty()
        || matches!(parsed.positionals[0].as_str(), "--help" | "-h" | "help")
    {
        print_usage();
        return 0;
    }

    if parsed.positionals[0] == "enroll-principal" {
        return run_enroll_principal(&parsed.positionals[1..], parsed.json);
    }
    if parsed.positionals[0] == "revoke-principal" {
        return run_revoke_principal(&parsed.positionals[1..], &parsed.socket, parsed.json);
    }
    if parsed.positionals[0] == "vcs"
        && parsed.positionals.get(1).map(String::as_str) == Some("reanchor-local")
    {
        return run_vcs_reanchor_local(&parsed.positionals[2..], parsed.json);
    }

    let req = match build_request(&parsed.positionals) {
        Ok(r) => r,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 1;
        }
    };

    let resp = match call_uds(&parsed.socket, &req) {
        Ok(r) => r,
        Err(msg) => {
            if parsed.json {
                println!(
                    "{{\"ok\":false,\"error\":{}}}",
                    json_escape(&msg)
                );
            } else {
                eprintln!("error: {msg}");
            }
            return 1;
        }
    };

    if parsed.json {
        println!("{}", msg_to_json(&resp));
    } else {
        print_human(&resp);
    }

    classify_exit_code(&resp)
}

struct ParsedGlobals {
    socket: PathBuf,
    json: bool,
    positionals: Vec<String>,
}

fn parse_global_flags(raw: &[String]) -> Result<ParsedGlobals, String> {
    let mut socket = default_socket_path();
    let mut json = false;
    let mut positionals = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i].as_str() {
            "--socket" => {
                i += 1;
                let Some(val) = raw.get(i) else {
                    return Err("--socket requires a path".into());
                };
                socket = PathBuf::from(val);
            }
            "--json" => json = true,
            _ => positionals.push(raw[i].clone()),
        }
        i += 1;
    }
    Ok(ParsedGlobals {
        socket,
        json,
        positionals,
    })
}

fn resolve_dir_arg(raw: Option<&str>) -> String {
    let p = raw
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let abs = if p.is_absolute() {
        p
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    fs::canonicalize(&abs)
        .unwrap_or(abs)
        .to_string_lossy()
        .into_owned()
}

fn build_request(pos: &[String]) -> Result<MsgValue, String> {
    match pos[0].as_str() {
        "ping" => Ok(MsgValue::Map(vec![(
            MsgValue::Str("method".into()),
            MsgValue::Str("ping".into()),
        )])),
        "vcs" => build_vcs_request(&pos[1..]),
        "graph" => build_graph_request(&pos[1..]),
        "premise" => build_premise_request(&pos[1..]),
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn take_opt<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, String> {
    for i in 0..args.len() {
        if args[i] == flag {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("{flag} requires a value"))?;
            return Ok(Some(val.as_str()));
        }
    }
    Ok(None)
}

fn positional_after_flags(args: &[String], valued_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            out.extend(args[i + 1..].iter().cloned());
            break;
        }
        if valued_flags.contains(&a) {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            out.push(args[i].clone());
        }
        i += 1;
    }
    out
}

fn build_vcs_request(args: &[String]) -> Result<MsgValue, String> {
    let Some(sub) = args.first() else {
        return Err("usage: wright-kerneld vcs <init|snapshot|diff|commit|log|restore|merge|git-export|git-import|attest>".into());
    };
    let rest = &args[1..];
    let repo_root = resolve_dir_arg(take_opt(rest, "--repo")?);
    match sub.as_str() {
        "init" => Ok(MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_init".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
        ])),
        "reanchor" => Ok(MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_reanchor".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
        ])),
        "snapshot" => {
            let pos = positional_after_flags(rest, &["--repo", "--note", "--message", "-m"]);
            let note = take_opt(rest, "--note")?
                .or(take_opt(rest, "--message")?)
                .or(take_opt(rest, "-m")?)
                .or_else(|| pos.first().map(String::as_str))
                .unwrap_or("cli snapshot");
            Ok(MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("vcs_snapshot".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
                (MsgValue::Str("note".into()), MsgValue::Str(note.into())),
            ]))
        }
        "diff" => {
            let pos = positional_after_flags(rest, &["--repo", "--from", "--to"]);
            let from_op = take_opt(rest, "--from")?.or_else(|| pos.first().map(String::as_str));
            let to_op = take_opt(rest, "--to")?.or_else(|| pos.get(1).map(String::as_str));
            let mut entries = vec![
                (MsgValue::Str("method".into()), MsgValue::Str("vcs_diff".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
            ];
            if let Some(f) = from_op {
                entries.push((MsgValue::Str("from_op".into()), MsgValue::Str(f.into())));
            }
            if let Some(t) = to_op {
                entries.push((MsgValue::Str("to_op".into()), MsgValue::Str(t.into())));
            }
            Ok(MsgValue::Map(entries))
        }
        "commit" => {
            let pos = positional_after_flags(rest, &["--repo", "--message", "-m", "--note"]);
            let message = take_opt(rest, "--message")?
                .or(take_opt(rest, "-m")?)
                .or(take_opt(rest, "--note")?)
                .or_else(|| pos.first().map(String::as_str))
                .unwrap_or("cli commit");
            Ok(MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("vcs_commit".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
                (MsgValue::Str("message".into()), MsgValue::Str(message.into())),
            ]))
        }
        "log" => {
            let limit: u64 = take_opt(rest, "--limit")?
                .or(take_opt(rest, "-n")?)
                .unwrap_or("50")
                .parse()
                .map_err(|_| "invalid --limit integer".to_string())?;
            Ok(MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("vcs_log".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
                (MsgValue::Str("limit".into()), MsgValue::Uint(limit)),
            ]))
        }
        "restore" => {
            let pos = positional_after_flags(rest, &["--repo", "--target"]);
            let target = take_opt(rest, "--target")?
                .or_else(|| pos.first().map(String::as_str))
                .ok_or_else(|| "vcs restore requires --target <op_hash>".to_string())?;
            Ok(MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("vcs_restore".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
                (MsgValue::Str("target_op".into()), MsgValue::Str(target.into())),
            ]))
        }
        "merge" => {
            let base = take_opt(rest, "--base")?
                .ok_or_else(|| "vcs merge requires --base <op>".to_string())?;
            let ours = take_opt(rest, "--ours")?
                .ok_or_else(|| "vcs merge requires --ours <op>".to_string())?;
            let theirs = take_opt(rest, "--theirs")?
                .ok_or_else(|| "vcs merge requires --theirs <op>".to_string())?;
            let msg = take_opt(rest, "--message")?
                .or(take_opt(rest, "-m")?)
                .unwrap_or("cli merge");
            Ok(MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("vcs_merge".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
                (MsgValue::Str("base_op".into()), MsgValue::Str(base.into())),
                (MsgValue::Str("ours_op".into()), MsgValue::Str(ours.into())),
                (MsgValue::Str("theirs_op".into()), MsgValue::Str(theirs.into())),
                (MsgValue::Str("message".into()), MsgValue::Str(msg.into())),
            ]))
        }
        "git-export" => {
            let pos = positional_after_flags(rest, &["--repo", "--git-dir", "--branch"]);
            let git_dir = take_opt(rest, "--git-dir")?
                .or_else(|| pos.first().map(String::as_str))
                .ok_or_else(|| "vcs git-export requires --git-dir <dir>".to_string())?;
            let branch = take_opt(rest, "--branch")?.unwrap_or("main");
            Ok(MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("vcs_git_export".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
                (MsgValue::Str("git_dir".into()), MsgValue::Str(resolve_dir_arg(Some(git_dir)))),
                (MsgValue::Str("branch".into()), MsgValue::Str(branch.into())),
            ]))
        }
        "git-import" => {
            let pos = positional_after_flags(rest, &["--repo", "--git-dir", "--branch"]);
            let git_dir = take_opt(rest, "--git-dir")?
                .or_else(|| pos.first().map(String::as_str))
                .ok_or_else(|| "vcs git-import requires --git-dir <dir>".to_string())?;
            let branch = take_opt(rest, "--branch")?.unwrap_or("main");
            Ok(MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("vcs_git_import".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
                (MsgValue::Str("git_dir".into()), MsgValue::Str(resolve_dir_arg(Some(git_dir)))),
                (MsgValue::Str("branch".into()), MsgValue::Str(branch.into())),
            ]))
        }
        "attest" => {
            let mut check_args = Vec::new();
            let mut tool_opt = take_opt(rest, "--tool")?.map(str::to_string);
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--arg" => {
                        i += 1;
                        let val = rest.get(i).ok_or_else(|| "--arg requires a value".to_string())?;
                        check_args.push(MsgValue::Str(val.clone()));
                    }
                    "--" => {
                        for extra in &rest[i + 1..] {
                            if tool_opt.is_none() {
                                tool_opt = Some(extra.clone());
                            } else {
                                check_args.push(MsgValue::Str(extra.clone()));
                            }
                        }
                        break;
                    }
                    "--repo" | "--tool" | "--message" | "-m" => {
                        i += 1;
                    }
                    _ => {}
                }
                i += 1;
            }
            let tool = tool_opt.ok_or_else(|| "vcs attest requires --tool <bin>".to_string())?;
            let msg = take_opt(rest, "--message")?
                .or(take_opt(rest, "-m")?)
                .unwrap_or("attested commit");
            Ok(MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("verify_and_attest".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo_root)),
                (MsgValue::Str("check_tool".into()), MsgValue::Str(tool)),
                (MsgValue::Str("check_args".into()), MsgValue::Array(check_args)),
                (MsgValue::Str("message".into()), MsgValue::Str(msg.into())),
            ]))
        }
        other => Err(format!("unknown vcs subcommand '{other}'")),
    }
}

fn build_graph_request(args: &[String]) -> Result<MsgValue, String> {
    let Some(sub) = args.first() else {
        return Err("usage: wright-kerneld graph <index|nhop|refs>".into());
    };
    let rest = &args[1..];
    let ws = resolve_dir_arg(take_opt(rest, "--workspace")?.or(take_opt(rest, "--repo")?));
    match sub.as_str() {
        "index" => Ok(MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("index_workspace_graph".into())),
            (MsgValue::Str("workspace_root".into()), MsgValue::Str(ws)),
        ])),
        "nhop" => {
            let path = take_opt(rest, "--path")?
                .ok_or_else(|| "graph nhop requires --path <file>".to_string())?;
            let offset: u64 = take_opt(rest, "--offset")?
                .unwrap_or("0")
                .parse()
                .map_err(|_| "invalid --offset integer".to_string())?;
            let hops: u64 = take_opt(rest, "--hops")?
                .unwrap_or("2")
                .parse()
                .map_err(|_| "invalid --hops integer".to_string())?;
            Ok(MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("query_nhop_proximity".into())),
                (MsgValue::Str("workspace_root".into()), MsgValue::Str(ws)),
                (MsgValue::Str("path".into()), MsgValue::Str(path.into())),
                (MsgValue::Str("byte_offset".into()), MsgValue::Uint(offset)),
                (MsgValue::Str("max_hops".into()), MsgValue::Uint(hops)),
            ]))
        }
        "refs" => {
            let pos = positional_after_flags(rest, &["--workspace", "--repo", "--symbol"]);
            let sym = take_opt(rest, "--symbol")?
                .or_else(|| pos.first().map(String::as_str))
                .ok_or_else(|| "graph refs requires <symbol> or --symbol <name>".to_string())?;
            Ok(MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("find_references".into())),
                (MsgValue::Str("workspace_root".into()), MsgValue::Str(ws)),
                (MsgValue::Str("symbol_name".into()), MsgValue::Str(sym.into())),
            ]))
        }
        other => Err(format!("unknown graph subcommand '{other}'")),
    }
}

fn build_premise_request(args: &[String]) -> Result<MsgValue, String> {
    let Some(sub) = args.first() else {
        return Err("usage: wright-kerneld premise check --path <file> --before <file> --after <file>".into());
    };
    if sub != "check" {
        return Err(format!("unknown premise subcommand '{sub}'"));
    }
    let rest = &args[1..];
    let target_path = take_opt(rest, "--path")?
        .ok_or_else(|| "premise check requires --path <file>".to_string())?;
    let before_file = take_opt(rest, "--before")?
        .ok_or_else(|| "premise check requires --before <file>".to_string())?;
    let after_file = take_opt(rest, "--after")?
        .ok_or_else(|| "premise check requires --after <file>".to_string())?;

    let before_content = fs::read_to_string(Path::new(before_file))
        .map_err(|e| format!("failed to read --before '{before_file}': {e}"))?;
    let after_content = fs::read_to_string(Path::new(after_file))
        .map_err(|e| format!("failed to read --after '{after_file}': {e}"))?;

    let mut ts_queries = Vec::new();
    let mut i = 0usize;
    while i < rest.len() {
        if rest[i] == "--query" {
            i += 1;
            let q = rest.get(i).ok_or_else(|| "--query requires an S-expr".to_string())?;
            ts_queries.push(MsgValue::Str(q.clone()));
        }
        i += 1;
    }

    Ok(MsgValue::Map(vec![
        (MsgValue::Str("method".into()), MsgValue::Str("validate_premise_ast".into())),
        (MsgValue::Str("path".into()), MsgValue::Str(target_path.into())),
        (MsgValue::Str("before_content".into()), MsgValue::Str(before_content)),
        (MsgValue::Str("after_content".into()), MsgValue::Str(after_content)),
        (MsgValue::Str("ts_queries".into()), MsgValue::Array(ts_queries)),
    ]))
}

fn default_principals_db_path() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("wright-sde/principals.db");
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".local/share/wright-sde/principals.db");
    }
    // SAFETY: `geteuid()` is always safe.
    let uid = unsafe { libc::geteuid() };
    env::temp_dir().join(format!("wright-sde-state-{uid}/principals.db"))
}

fn run_enroll_principal(args: &[String], json: bool) -> i32 {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let actor = match take_opt(args, "--actor") {
        Ok(Some(v)) => v.to_string(),
        _ => {
            eprintln!("usage: wright-kerneld enroll-principal --actor <id> --role <HumanOperator|VerifierNode|NmiWorker|ReadOnlyObserver> --tier <0..3> [--principals-db <path>] [--secret-out <0600-path>]");
            return 1;
        }
    };
    let role = match take_opt(args, "--role") {
        Ok(Some(v)) => v.to_string(),
        _ => {
            eprintln!("error: --role is required");
            return 1;
        }
    };
    let tier: u8 = match take_opt(args, "--tier") {
        Ok(Some(v)) => match v.parse::<u8>() {
            Ok(t) => t,
            Err(_) => {
                eprintln!("error: --tier must be 0..=3");
                return 1;
            }
        },
        _ => {
            eprintln!("error: --tier is required");
            return 1;
        }
    };
    let db_path = match take_opt(args, "--principals-db") {
        Ok(Some(p)) => PathBuf::from(p),
        Ok(None) => default_principals_db_path(),
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let secret_out = match take_opt(args, "--secret-out") {
        Ok(v) => v.map(PathBuf::from),
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let rbac = wright_kerneld::rbac::RbacBroker::new();
    if let Err(e) = rbac.attach_principals_db(&db_path) {
        eprintln!("error: failed opening principals db {}: {e:?}", db_path.display());
        return 1;
    }
    match rbac.enroll_principal(&actor, &role, tier) {
        Ok((info, secret)) => {
            if let Some(ref out_path) = secret_out {
                let write_res = fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(out_path)
                    .and_then(|mut f| {
                        f.write_all(format!("{secret}\n").as_bytes())?;
                        f.sync_all()
                    });
                if let Err(e) = write_res {
                    eprintln!("error: failed writing 0600 secret to {}: {e}", out_path.display());
                    return 1;
                }
                let _ = fs::set_permissions(out_path, fs::Permissions::from_mode(0o600));
                if json {
                    println!(
                        "{{\"ok\":true,\"principal_id\":{},\"actor_id\":{},\"role\":{},\"tier\":{},\"key_fingerprint\":{},\"secret_out\":{},\"principals_db\":{}}}",
                        json_escape(&info.principal_id),
                        json_escape(&info.actor_id),
                        json_escape(info.role.as_str()),
                        info.tier.level(),
                        json_escape(&info.key_fingerprint),
                        json_escape(&out_path.to_string_lossy()),
                        json_escape(&db_path.to_string_lossy()),
                    );
                } else {
                    println!("principal_id: {}", info.principal_id);
                    println!("actor_id: {}", info.actor_id);
                    println!("role: {} (tier {})", info.role.as_str(), info.tier.level());
                    println!("key_fingerprint: {}", info.key_fingerprint);
                    println!("secret_written_0600: {}", out_path.display());
                }
                return 0;
            }
            if json {
                println!(
                    "{{\"ok\":true,\"principal_id\":{},\"actor_id\":{},\"role\":{},\"tier\":{},\"key_fingerprint\":{},\"principal_secret\":{},\"principals_db\":{}}}",
                    json_escape(&info.principal_id),
                    json_escape(&info.actor_id),
                    json_escape(info.role.as_str()),
                    info.tier.level(),
                    json_escape(&info.key_fingerprint),
                    json_escape(&secret),
                    json_escape(&db_path.to_string_lossy()),
                );
            } else {
                println!("principal_id: {}", info.principal_id);
                println!("actor_id: {}", info.actor_id);
                println!("role: {} (tier {})", info.role.as_str(), info.tier.level());
                println!("key_fingerprint: {}", info.key_fingerprint);
                println!("principal_secret: {secret}");
            }
            0
        }
        Err(e) => {
            eprintln!("error: enroll_principal failed: {e:?}");
            1
        }
    }
}

fn run_revoke_principal(args: &[String], socket: &Path, json: bool) -> i32 {
    let pid = match take_opt(args, "--principal-id") {
        Ok(Some(v)) => v.to_string(),
        _ => {
            eprintln!("usage: wright-kerneld revoke-principal --principal-id <prn_...> [--reason <text>] [--offline] [--principals-db <path>]");
            return 1;
        }
    };
    let reason = take_opt(args, "--reason")
        .ok()
        .flatten()
        .unwrap_or("operator CLI revocation");
    let explicit_db = match take_opt(args, "--principals-db") {
        Ok(v) => v.map(PathBuf::from),
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let offline = args.iter().any(|a| a == "--offline") || explicit_db.is_some();

    if !offline {
        // Default mode: revoke via live daemon RPC so active sessions & SHM slots are terminated immediately.
        let req = MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("rde_principal_revoke".into())),
            (
                MsgValue::Str("params".into()),
                MsgValue::Map(vec![
                    (MsgValue::Str("principal_id".into()), MsgValue::Str(pid.clone())),
                    (MsgValue::Str("reason".into()), MsgValue::Str(reason.to_string())),
                ]),
            ),
        ]);
        return match call_uds(socket, &req) {
            Ok(resp) => {
                let ok = matches!(val_get(&resp, "ok"), Some(MsgValue::Bool(true)));
                if !ok {
                    let err_msg = as_str(val_get(&resp, "error")).unwrap_or("rde_principal_revoke rejected");
                    if json {
                        println!("{{\"ok\":false,\"mode\":\"live_rpc\",\"error\":{}}}", json_escape(err_msg));
                    } else {
                        eprintln!("error: live RPC revoke failed: {err_msg}");
                    }
                    return 1;
                }
                let revoked = match val_get(&resp, "revoked_sessions") {
                    Some(MsgValue::Uint(n)) => *n,
                    Some(MsgValue::Int(n)) if *n >= 0 => *n as u64,
                    _ => 0,
                };
                if json {
                    println!(
                        "{{\"ok\":true,\"mode\":\"live_rpc\",\"principal_id\":{},\"revoked_sessions\":{revoked}}}",
                        json_escape(&pid)
                    );
                } else {
                    println!(
                        "revoked principal {pid} via live daemon RPC (live sessions terminated: {revoked})"
                    );
                }
                0
            }
            Err(_msg) => {
                if json {
                    println!(
                        "{{\"ok\":false,\"mode\":\"live_rpc\",\"error\":{}}}",
                        json_escape("live daemon RPC unreachable; pass --offline for DB-only revocation when daemon is stopped")
                    );
                } else {
                    eprintln!(
                        "error: live daemon RPC unreachable; pass --offline if daemon is stopped and you intend DB-only revocation"
                    );
                }
                1
            }
        };
    }

    let db_path = explicit_db.unwrap_or_else(default_principals_db_path);
    let rbac = wright_kerneld::rbac::RbacBroker::new();
    if let Err(e) = rbac.attach_principals_db(&db_path) {
        eprintln!("error: failed opening principals db {}: {e:?}", db_path.display());
        return 1;
    }
    match rbac.revoke_principal(&pid, reason) {
        Ok(_) => {
            if json {
                println!(
                    "{{\"ok\":true,\"mode\":\"offline_db_only\",\"principal_id\":{},\"principals_db\":{},\"live_sessions_terminated\":null}}",
                    json_escape(&pid),
                    json_escape(&db_path.to_string_lossy())
                );
            } else {
                println!(
                    "revoked principal {pid} offline in {} (DB only: live daemon sessions are NOT terminated until RPC revoke or daemon restart)",
                    db_path.display()
                );
            }
            0
        }
        Err(e) => {
            eprintln!("error: revoke_principal failed: {e:?}");
            1
        }
    }
}

fn run_vcs_reanchor_local(args: &[String], json: bool) -> i32 {
    let repo_root = resolve_dir_arg(take_opt(args, "--repo").ok().flatten());
    let force_break_glass = args.iter().any(|a| a == "--force-break-glass");
    let mut vcs = wright_kerneld::vcs::VcsEngine::new();
    let res = if force_break_glass {
        eprintln!(
            "WARNING: --force-break-glass active — bypassing existing external VCS HEAD anchor verification for {repo_root}"
        );
        vcs.reanchor_repo_force_break_glass(Path::new(&repo_root))
    } else {
        vcs.reanchor_repo(Path::new(&repo_root))
    };
    match res {
        Ok(op) => {
            if json {
                println!(
                    "{{\"ok\":true,\"repo_root\":{},\"force_break_glass\":{force_break_glass},\"seq\":{},\"op_hash\":{},\"tree_hash\":{}}}",
                    json_escape(&repo_root),
                    op.seq,
                    json_escape(&op.op_hash),
                    json_escape(&op.tree_hash),
                );
            } else {
                println!(
                    "reanchored {repo_root} (break_glass={force_break_glass}): seq={} op={} tree={}",
                    op.seq, op.op_hash, op.tree_hash
                );
            }
            0
        }
        Err(e) => {
            eprintln!("error: reanchor-local failed: {e}");
            1
        }
    }
}

fn read_bootstrap_operator_token(sock_path: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    if let Ok(env_tok) = env::var("WRIGHT_SESSION_TOKEN") {
        let trimmed = env_tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let mut tok_os = sock_path.as_os_str().to_os_string();
    tok_os.push(".token");
    let tok_path = PathBuf::from(tok_os);
    // Atomic O_NOFOLLOW open + fstat on the open descriptor eliminates lstat-to-open TOCTOU.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tok_path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    // SAFETY: `geteuid()` is always safe.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid || (meta.permissions().mode() & 0o077) != 0 {
        return None;
    }
    let mut raw = String::new();
    file.take(256).read_to_string(&mut raw).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(crate) fn call_uds(sock_path: &Path, req: &MsgValue) -> Result<MsgValue, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("failed to connect to {}: {e}", sock_path.display()))?;
    let authed_req = match req {
        MsgValue::Map(entries) if map_get(entries, "session_token").is_none() => {
            if let Some(tok) = read_bootstrap_operator_token(sock_path) {
                let mut cloned = entries.clone();
                cloned.push((MsgValue::Str("session_token".into()), MsgValue::Str(tok)));
                MsgValue::Map(cloned)
            } else {
                req.clone()
            }
        }
        _ => req.clone(),
    };
    let framed = encode_frame(&authed_req).map_err(|e| format!("encode error: {e}"))?;
    stream
        .write_all(&framed)
        .map_err(|e| format!("socket write error: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("socket flush error: {e}"))?;
    let resp_bytes = read_framed_stream(&mut stream)
        .map_err(|e| format!("socket read error: {e}"))?
        .ok_or_else(|| "daemon closed socket before responding".to_string())?;
    decode_frame(&resp_bytes).map_err(|e| format!("decode error: {e}"))
}

fn val_get<'a>(val: &'a MsgValue, key: &str) -> Option<&'a MsgValue> {
    match val {
        MsgValue::Map(entries) => map_get(entries, key),
        _ => None,
    }
}

fn classify_exit_code(resp: &MsgValue) -> i32 {
    if let Some(status) = as_str(val_get(resp, "status")) {
        match status {
            "PREMISE_REJECTED"
            | "AST_PREMISE_REJECTED"
            | "POLICY_BLOCKED"
            | "CONFLICT"
            | "TOCTOU_WORKSPACE_MUTATED"
            | "EXEC_PROOF_FAILED"
            | "PATH_REJECTED" => return 2,
            "CLEAN" | "APPLIED" | "ATTESTED" => return 0,
            _ => {}
        }
    }
    let ok = matches!(val_get(resp, "ok"), Some(MsgValue::Bool(true)));
    if ok {
        return 0;
    }
    if let Some(MsgValue::Array(v)) = val_get(resp, "violations")
        && !v.is_empty()
    {
        return 2;
    }
    1
}

fn print_human(resp: &MsgValue) {
    let ok = matches!(val_get(resp, "ok"), Some(MsgValue::Bool(true)));
    if let Some(status) = as_str(val_get(resp, "status")) {
        println!("status={status} ok={ok}");
    } else {
        println!("ok={ok}");
    }
    if let Some(ver) = as_str(val_get(resp, "version")) {
        println!("version={ver}");
    }
    if let Some(op_hash) = as_str(val_get(resp, "op_hash")) {
        println!("op_hash={op_hash}");
    }
    if let Some(err) = as_str(val_get(resp, "error")) {
        eprintln!("error: {err}");
    }
    if let Some(MsgValue::Array(vs)) = val_get(resp, "violations") {
        for v in vs {
            let kind = as_str(val_get(v, "kind")).unwrap_or("violation");
            let detail = as_str(val_get(v, "detail")).unwrap_or("");
            eprintln!("  [{kind}] {detail}");
        }
    }
}

pub(crate) fn msg_to_json(val: &MsgValue) -> String {
    match val {
        MsgValue::Nil => "null".to_string(),
        MsgValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        MsgValue::Int(i) => i.to_string(),
        MsgValue::Uint(u) => u.to_string(),
        MsgValue::Str(s) => json_escape(s),
        MsgValue::Bin(b) => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut hex = String::with_capacity(b.len() * 2 + 2);
            hex.push('"');
            for &byte in b {
                hex.push(HEX[(byte >> 4) as usize] as char);
                hex.push(HEX[(byte & 0x0f) as usize] as char);
            }
            hex.push('"');
            hex
        }
        MsgValue::Array(arr) => {
            let mut out = String::from("[");
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&msg_to_json(item));
            }
            out.push(']');
            out
        }
        MsgValue::Map(entries) => {
            let mut out = String::from("{");
            let mut first = true;
            for (k, v) in entries {
                let key_str = match k {
                    MsgValue::Str(s) => s.clone(),
                    MsgValue::Int(i) => i.to_string(),
                    MsgValue::Uint(u) => u.to_string(),
                    _ => continue,
                };
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str(&json_escape(&key_str));
                out.push(':');
                out.push_str(&msg_to_json(v));
            }
            out.push('}');
            out
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn print_usage() {
    println!(
        "Wright Kernel CLI v{}\n\
         Usage:\n\
           wright-kerneld [--socket <path>] [--db <path>] [--shm <name>] [--once] [--index-only|--reindex]\n\
           wright-kerneld ping [--socket <path>] [--json]\n\
           wright-kerneld vcs <init|snapshot|diff|commit|log|restore|merge|git-export|git-import|attest|reanchor|reanchor-local> [args...] [--repo <dir>] [--force-break-glass] [--socket <path>] [--json]\n\
           wright-kerneld enroll-principal --actor-id <id> --role <role> --tier <0..3> [--secret-out <path>] [--principals-db <path>] [--json]\n\
           wright-kerneld revoke-principal --principal-id <prn_...> [--reason <text>] [--offline] [--principals-db <path>] [--socket <path>] [--json]\n\
           wright-kerneld graph <index|nhop|refs> [args...] [--workspace <dir>] [--socket <path>] [--json]\n\
           wright-kerneld premise check --path <file> --before <file> --after <file> [--query <sexpr>] [--socket <path>] [--json]",
        env!("CARGO_PKG_VERSION")
    );
}
