use crate::{as_str, default_socket_path, map_get, read_framed_stream};
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use wright_kerneld::wire::{MsgValue, decode_frame, encode_frame};

const CLI_SUBCOMMANDS: &[&str] = &["ping", "vcs", "graph", "premise"];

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

fn call_uds(sock_path: &Path, req: &MsgValue) -> Result<MsgValue, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("failed to connect to {}: {e}", sock_path.display()))?;
    let framed = encode_frame(req).map_err(|e| format!("encode error: {e}"))?;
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
        "Wright Kernel CLI v0.9.0-alpha\n\
         Usage:\n\
           wright-kerneld [--socket <path>] [--db <path>] [--shm <name>] [--once] [--index-only|--reindex]\n\
           wright-kerneld ping [--socket <path>] [--json]\n\
           wright-kerneld vcs <init|snapshot|diff|commit|log|restore|merge|git-export|git-import|attest> [args...] [--repo <dir>] [--socket <path>] [--json]\n\
           wright-kerneld graph <index|nhop|refs> [args...] [--workspace <dir>] [--socket <path>] [--json]\n\
           wright-kerneld premise check --path <file> --before <file> --after <file> [--query <sexpr>] [--socket <path>] [--json]"
    );
}
