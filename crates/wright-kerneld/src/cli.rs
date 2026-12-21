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
    "effort",
    "workload",
    "extension",
    "enroll-principal",
    "revoke-principal",
    "compliance",
    "pq-sign",
    "pq-verify",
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
        if matches!(a.as_str(), "--index-only" | "--reindex" | "--once" | "--json") {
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
    if parsed.positionals[0] == "pq-sign" {
        return run_pq_sign(&parsed.positionals[1..], parsed.json);
    }
    if parsed.positionals[0] == "pq-verify" {
        return run_pq_verify(&parsed.positionals[1..], parsed.json);
    }
    if parsed.positionals[0] == "revoke-principal" {
        return run_revoke_principal(&parsed.positionals[1..], &parsed.socket, parsed.json);
    }
    if parsed.positionals[0] == "vcs"
        && parsed.positionals.get(1).map(String::as_str) == Some("reanchor-local")
    {
        return run_vcs_reanchor_local(&parsed.positionals[2..], parsed.json);
    }
    if parsed.positionals[0] == "compliance" {
        return run_compliance(&parsed.positionals[1..], &parsed.socket, parsed.json);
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

const MAX_SOCKET_PATH_LEN: usize = 4096;

fn validate_socket_arg(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("--socket path must not be empty".into());
    }
    if raw.starts_with('-') {
        return Err("--socket requires a path value, not a flag-like value".into());
    }
    if raw.contains('\0') {
        return Err("--socket path must not contain NUL".into());
    }
    if raw.len() > MAX_SOCKET_PATH_LEN {
        return Err("--socket path exceeds maximum bounded length".into());
    }
    if !Path::new(raw).is_absolute() {
        return Err("--socket path must be absolute".into());
    }
    Ok(())
}

struct ParsedGlobals {
    socket: PathBuf,
    json: bool,
    positionals: Vec<String>,
}

fn parse_global_flags(raw: &[String]) -> Result<ParsedGlobals, String> {
    let mut socket = default_socket_path();
    let mut socket_explicit = false;
    let mut json = false;
    let mut positionals = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i].as_str() {
            "--socket" => {
                if socket_explicit {
                    return Err("--socket specified more than once".into());
                }
                i += 1;
                let Some(val) = raw.get(i) else {
                    return Err("--socket requires a path".into());
                };
                validate_socket_arg(val)?;
                socket_explicit = true;
                socket = PathBuf::from(val);
            }
            "--json" => {
                if json {
                    return Err("--json specified more than once".into());
                }
                json = true;
            }
            _ => positionals.push(raw[i].clone()),
        }
        i += 1;
    }
    let socket_str = socket
        .to_str()
        .ok_or_else(|| "--socket path must be valid UTF-8".to_string())?;
    validate_socket_arg(socket_str)?;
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
        "effort" => build_effort_request(&pos[1..]),
        "workload" => build_workload_request(&pos[1..]),
        "extension" => build_extension_request(&pos[1..]),
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn build_effort_request(args: &[String]) -> Result<MsgValue, String> {
    match args.first().map(String::as_str) {
        None | Some("status") => Ok(MsgValue::Map(vec![(
            MsgValue::Str("method".into()),
            MsgValue::Str("effort_status".into()),
        )])),
        Some("set") => {
            let profile = args.get(1).ok_or_else(|| {
                "usage: wright-kerneld effort set <micro|meso|macro|hyper|frontier|extreme|titan>"
                    .to_string()
            })?;
            Ok(MsgValue::Map(vec![
                (
                    MsgValue::Str("method".into()),
                    MsgValue::Str("effort_set_profile".into()),
                ),
                (
                    MsgValue::Str("profile".into()),
                    MsgValue::Str(profile.clone()),
                ),
            ]))
        }
        Some(other) => Err(format!(
            "unknown effort subcommand '{other}'; usage: wright-kerneld effort <status|set <profile>>"
        )),
    }
}

fn build_workload_request(args: &[String]) -> Result<MsgValue, String> {
    let Some(sub) = args.first() else {
        return Err(
            "usage: wright-kerneld workload <status|ledger|allocate|release>".to_string(),
        );
    };
    let rest = &args[1..];
    match sub.as_str() {
        "status" => Ok(MsgValue::Map(vec![(
            MsgValue::Str("method".into()),
            MsgValue::Str("workload_status".into()),
        )])),
        "ledger" => {
            let limit: u64 = take_opt(rest, "--limit")?
                .unwrap_or("32")
                .parse()
                .map_err(|_| "invalid --limit integer".to_string())?;
            Ok(MsgValue::Map(vec![
                (
                    MsgValue::Str("method".into()),
                    MsgValue::Str("workload_ledger".into()),
                ),
                (MsgValue::Str("limit".into()), MsgValue::Uint(limit)),
            ]))
        }
        "allocate" => {
            let owner = take_opt(rest, "--owner")?.unwrap_or("cli");
            let class = take_opt(rest, "--class")?.unwrap_or("generic");
            let bytes: u64 = take_opt(rest, "--bytes")?
                .ok_or_else(|| "workload allocate requires --bytes <n>".to_string())?
                .parse()
                .map_err(|_| "invalid --bytes integer".to_string())?;
            let priority: u64 = take_opt(rest, "--priority")?
                .unwrap_or("100")
                .parse()
                .map_err(|_| "invalid --priority integer".to_string())?;
            let timeout_ms: u64 = take_opt(rest, "--timeout-ms")?
                .unwrap_or("5000")
                .parse()
                .map_err(|_| "invalid --timeout-ms integer".to_string())?;
            Ok(MsgValue::Map(vec![
                (
                    MsgValue::Str("method".into()),
                    MsgValue::Str("workload_allocate".into()),
                ),
                (MsgValue::Str("owner".into()), MsgValue::Str(owner.into())),
                (MsgValue::Str("class".into()), MsgValue::Str(class.into())),
                (MsgValue::Str("bytes".into()), MsgValue::Uint(bytes)),
                (MsgValue::Str("priority".into()), MsgValue::Uint(priority)),
                (
                    MsgValue::Str("timeout_ms".into()),
                    MsgValue::Uint(timeout_ms),
                ),
            ]))
        }
        "release" => {
            let lease = take_opt(rest, "--lease")?
                .ok_or_else(|| "workload release requires --lease <lease_id>".to_string())?;
            Ok(MsgValue::Map(vec![
                (
                    MsgValue::Str("method".into()),
                    MsgValue::Str("workload_release".into()),
                ),
                (MsgValue::Str("lease_id".into()), MsgValue::Str(lease.into())),
            ]))
        }
        other => Err(format!(
            "unknown workload subcommand '{other}'; usage: wright-kerneld workload <status|ledger|allocate|release>"
        )),
    }
}

fn build_extension_request(args: &[String]) -> Result<MsgValue, String> {
    let Some(sub) = args.first() else {
        return Err("usage: wright-kerneld extension <list|run> [args...]".to_string());
    };
    let rest = &args[1..];
    match sub.as_str() {
        "list" => {
            let ws = resolve_dir_arg(take_opt(rest, "--workspace")?);
            Ok(MsgValue::Map(vec![
                (
                    MsgValue::Str("method".into()),
                    MsgValue::Str("extension_list".into()),
                ),
                (MsgValue::Str("workspace_root".into()), MsgValue::Str(ws)),
            ]))
        }
        "run" => {
            let pos = positional_after_flags(rest, &["--workspace", "--arg", "--timeout-ms"]);
            let ext_id = pos
                .first()
                .ok_or_else(|| "usage: wright-kerneld extension run <extension_id> [--arg <value>]... [--workspace <dir>] [--timeout-ms <ms>]".to_string())?;
            let ws = resolve_dir_arg(take_opt(rest, "--workspace")?);
            let mut argv = Vec::new();
            let mut i = 0usize;
            while i < rest.len() {
                if rest[i] == "--arg" {
                    if let Some(v) = rest.get(i + 1) {
                        argv.push(MsgValue::Str(v.clone()));
                        i += 2;
                        continue;
                    }
                    return Err("--arg requires a value".to_string());
                }
                i += 1;
            }
            let mut entries = vec![
                (
                    MsgValue::Str("method".into()),
                    MsgValue::Str("extension_run".into()),
                ),
                (MsgValue::Str("workspace_root".into()), MsgValue::Str(ws)),
                (
                    MsgValue::Str("extension_id".into()),
                    MsgValue::Str(ext_id.clone()),
                ),
            ];
            if !argv.is_empty() {
                entries.push((MsgValue::Str("args".into()), MsgValue::Array(argv)));
            }
            if let Some(t) = take_opt(rest, "--timeout-ms")? {
                let v: u64 = t
                    .parse()
                    .map_err(|_| "invalid --timeout-ms integer".to_string())?;
                entries.push((MsgValue::Str("timeout_ms".into()), MsgValue::Uint(v)));
            }
            Ok(MsgValue::Map(entries))
        }
        other => Err(format!(
            "unknown extension subcommand '{other}'; usage: wright-kerneld extension <list|run>"
        )),
    }
}

// ---------------------------------------------------------------------------
// Offline ML-DSA-65 artifact signing / verification (pq.rs receipts)
// ---------------------------------------------------------------------------

const MAX_PQ_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PQ_PEM_BYTES: u64 = 64 * 1024;

fn read_pq_file_bounded(path: &Path, limit: u64, label: &str) -> Result<Vec<u8>, String> {
    let md = fs::symlink_metadata(path)
        .map_err(|e| format!("{label} '{}' unavailable: {e}", path.display()))?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(format!("{label} '{}' must be a regular file", path.display()));
    }
    if md.len() == 0 || md.len() > limit {
        return Err(format!(
            "{label} '{}' has invalid size {} (allowed 1..={limit})",
            path.display(),
            md.len()
        ));
    }
    fs::read(path).map_err(|e| format!("read {label} '{}': {e}", path.display()))
}

fn valid_pq_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 128
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

fn pq_sign_path(
    input: &Path,
    domain: &str,
    key_dir: Option<&Path>,
) -> Result<wright_kerneld::pq_trust::PqSignedEnvelope, String> {
    if !valid_pq_domain(domain) {
        return Err("invalid --domain (expected 1..=128 ascii alnum/._:-)".into());
    }
    let data = read_pq_file_bounded(input, MAX_PQ_ARTIFACT_BYTES, "input artifact")?;
    let root_hex = wright_kerneld::vcs::blake3_hex(&data);
    let authority = match key_dir {
        Some(dir) => wright_kerneld::pq_trust::PqTrustAuthority::load_or_create(dir)
            .map_err(|e| format!("load PQ key dir '{}': {e}", dir.display()))?,
        None => {
            let dir = wright_kerneld::pq_trust::default_pq_state_dir();
            wright_kerneld::pq_trust::PqTrustAuthority::load_or_create(&dir)
                .map_err(|e| format!("load PQ node authority '{}': {e}", dir.display()))?
        }
    };
    authority
        .sign_domain_root(domain, &root_hex)
        .map_err(|e| format!("ML-DSA-65 signing failed: {e}"))
}

fn pq_verify_path(
    input: &Path,
    domain: &str,
    expected_root: Option<&str>,
    signature_hex: &str,
    public_pem: &str,
    expected_fingerprint: Option<&str>,
) -> Result<(String, String), String> {
    if !valid_pq_domain(domain) {
        return Err("invalid --domain (expected 1..=128 ascii alnum/._:-)".into());
    }
    if signature_hex.len() != 3309 * 2
        || !signature_hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err("-signature must be 6618 hex chars (3309-byte ML-DSA-65 signature)".into());
    }
    let data = read_pq_file_bounded(input, MAX_PQ_ARTIFACT_BYTES, "input artifact")?;
    let actual_root = wright_kerneld::vcs::blake3_hex(&data);
    if let Some(expected) = expected_root {
        if !expected.eq_ignore_ascii_case(&actual_root) {
            return Err(format!(
                "root mismatch for {}: computed {actual_root}, supplied {expected}",
                input.display()
            ));
        }
    }
    let fingerprint = wright_kerneld::vcs::blake3_hex(public_pem.as_bytes());
    if let Some(expected_fp) = expected_fingerprint {
        if !expected_fp.eq_ignore_ascii_case(&fingerprint) {
            return Err(format!(
                "public key fingerprint mismatch: computed {fingerprint}, supplied {expected_fp}"
            ));
        }
    }
    wright_kerneld::pq_trust::PqTrustAuthority::verify_receipt(
        public_pem,
        wright_kerneld::pq::RECEIPT_ALG,
        domain,
        &actual_root,
        signature_hex,
    )
    .map_err(|e| format!("ML-DSA-65 verification failed: {e}"))?;
    Ok((actual_root, fingerprint))
}

fn envelope_json(env: &wright_kerneld::pq_trust::PqSignedEnvelope) -> String {
    format!(
        "{{\"alg\":{},\"domain\":{},\"root\":{},\"signature_hex\":{},\"public_fingerprint\":{},\"public_pem\":{}}}",
        json_escape(&env.alg),
        json_escape(&env.domain),
        json_escape(&env.root),
        json_escape(&env.signature_hex),
        json_escape(&env.public_fingerprint),
        json_escape(&env.public_pem),
    )
}

fn run_pq_sign(args: &[String], _json: bool) -> i32 {
    let input = match take_opt(args, "--input") {
        Ok(Some(v)) => v,
        Ok(None) => {
            eprintln!("pq-sign: error: requires --input <file>");
            return 1;
        }
        Err(e) => {
            eprintln!("pq-sign: error: {e}");
            return 1;
        }
    };
    let domain = match take_opt(args, "--domain") {
        Ok(Some(v)) => v.to_string(),
        _ => {
            eprintln!("pq-sign: error: requires --domain <domain>");
            return 1;
        }
    };
    let key_dir = match take_opt(args, "--key-dir") {
        Ok(v) => v.map(|s| PathBuf::from(s)),
        Err(e) => {
            eprintln!("pq-sign: error: {e}");
            return 1;
        }
    };
    let envelope_out = match take_opt(args, "--envelope-out") {
        Ok(v) => v.map(|s| PathBuf::from(s)),
        Err(e) => {
            eprintln!("pq-sign: error: {e}");
            return 1;
        }
    };
    match pq_sign_path(Path::new(input), &domain, key_dir.as_deref()) {
        Ok(env) => {
            let payload = envelope_json(&env);
            if let Some(out) = envelope_out {
                if let Err(e) = fs::write(&out, payload.as_bytes()) {
                    eprintln!("pq-sign: error: write {}: {e}", out.display());
                    return 1;
                }
            }
            println!("{payload}");
            0
        }
        Err(e) => {
            eprintln!("pq-sign: error: {e}");
            1
        }
    }
}

fn run_pq_verify(args: &[String], _json: bool) -> i32 {
    let input = match take_opt(args, "--input") {
        Ok(Some(v)) => v,
        Ok(None) => {
            eprintln!("pq-verify: error: requires --input <file>");
            return 1;
        }
        Err(e) => {
            eprintln!("pq-verify: error: {e}");
            return 1;
        }
    };
    let domain = match take_opt(args, "--domain") {
        Ok(Some(v)) => v.to_string(),
        _ => {
            eprintln!("pq-verify: error: requires --domain <domain>");
            return 1;
        }
    };
    let signature = match take_opt(args, "--signature") {
        Ok(Some(v)) => v.to_string(),
        Ok(None) => {
            eprintln!("pq-verify: error: requires --signature <hex>");
            return 1;
        }
        Err(e) => {
            eprintln!("pq-verify: error: {e}");
            return 1;
        }
    };
    let public_pem_path = match take_opt(args, "--public-pem") {
        Ok(Some(v)) => PathBuf::from(v),
        Ok(None) => {
            eprintln!("pq-verify: error: requires --public-pem <file>");
            return 1;
        }
        Err(e) => {
            eprintln!("pq-verify: error: {e}");
            return 1;
        }
    };
    let expected_root = match take_opt(args, "--root") {
        Ok(v) => v.map(str::to_string),
        Err(e) => {
            eprintln!("pq-verify: error: {e}");
            return 1;
        }
    };
    let expected_fp = match take_opt(args, "--public-fingerprint") {
        Ok(v) => v.map(str::to_string),
        Err(e) => {
            eprintln!("pq-verify: error: {e}");
            return 1;
        }
    };
    let pem_bytes = match read_pq_file_bounded(&public_pem_path, MAX_PQ_PEM_BYTES, "public PEM") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("pq-verify: error: {e}");
            return 1;
        }
    };
    let public_pem = match String::from_utf8(pem_bytes) {
        Ok(v) => v,
        Err(_) => {
            eprintln!("pq-verify: error: public PEM is not valid UTF-8");
            return 1;
        }
    };
    match pq_verify_path(
        Path::new(input),
        &domain,
        expected_root.as_deref(),
        &signature,
        &public_pem,
        expected_fp.as_deref(),
    ) {
        Ok((root, fp)) => {
            println!(
                "{{\"ok\":true,\"verified\":true,\"alg\":\"ML-DSA-65\",\"domain\":{},\"root\":{},\"public_fingerprint\":{}}}",
                json_escape(&domain),
                json_escape(&root),
                json_escape(&fp),
            );
            0
        }
        Err(e) => {
            eprintln!("pq-verify: error: {e}");
            1
        }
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ComplianceSubcommand {
    Status,
    EvidencePack,
}

struct ComplianceInvocation {
    subcommand: ComplianceSubcommand,
    workspace_root: String,
}

fn parse_compliance_args(args: &[String]) -> Result<ComplianceInvocation, String> {
    let Some(first) = args.first() else {
        return Err(
            "usage: wright-kerneld compliance <status|evidence-pack> --workspace <dir>".into(),
        );
    };
    let subcommand = match first.as_str() {
        "status" => ComplianceSubcommand::Status,
        "evidence-pack" => ComplianceSubcommand::EvidencePack,
        other => {
            return Err(format!(
                "unknown compliance subcommand '{other}' (expected 'status' or 'evidence-pack')"
            ));
        }
    };
    let mut workspace: Option<String> = None;
    let mut confirm = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" => {
                if workspace.is_some() {
                    return Err("--workspace specified more than once".into());
                }
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--workspace requires a directory".to_string())?;
                if val.starts_with("--") {
                    return Err("--workspace requires a directory".into());
                }
                workspace = Some(val.clone());
            }
            "--confirm" => {
                if confirm {
                    return Err("--confirm specified more than once".into());
                }
                if subcommand != ComplianceSubcommand::EvidencePack {
                    return Err("--confirm is only valid for 'compliance evidence-pack'".into());
                }
                confirm = true;
            }
            "status" | "evidence-pack" => {
                return Err(format!("unexpected duplicate subcommand '{}'", args[i]));
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }
    let workspace =
        workspace.ok_or_else(|| "--workspace <dir> is required".to_string())?;
    if subcommand == ComplianceSubcommand::EvidencePack && !confirm {
        return Err(
            "compliance evidence-pack requires explicit --confirm (it persists an evidence artifact)"
                .into(),
        );
    }
    Ok(ComplianceInvocation {
        subcommand,
        workspace_root: resolve_dir_arg(Some(&workspace)),
    })
}

fn build_compliance_request(inv: &ComplianceInvocation) -> MsgValue {
    let method = match inv.subcommand {
        ComplianceSubcommand::Status => "compliance_status",
        ComplianceSubcommand::EvidencePack => "compliance_evidence_pack",
    };
    MsgValue::Map(vec![
        (MsgValue::Str("method".into()), MsgValue::Str(method.into())),
        (
            MsgValue::Str("workspace_root".into()),
            MsgValue::Str(inv.workspace_root.clone()),
        ),
    ])
}

fn val_str<'a>(val: &'a MsgValue, key: &str) -> Option<&'a str> {
    as_str(val_get(val, key))
}

fn val_u64(val: &MsgValue, key: &str) -> Option<u64> {
    match val_get(val, key) {
        Some(MsgValue::Uint(n)) => Some(*n),
        Some(MsgValue::Int(n)) if *n >= 0 => Some(*n as u64),
        _ => None,
    }
}

fn val_bool(val: &MsgValue, key: &str) -> Option<bool> {
    match val_get(val, key) {
        Some(MsgValue::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn control_state(control: &MsgValue) -> &str {
    val_str(control, "state").unwrap_or("UNKNOWN")
}

fn scalar_display(val: &MsgValue) -> String {
    match val {
        MsgValue::Str(s) => s.clone(),
        other => msg_to_json(other),
    }
}

fn count_not_configured(resp: &MsgValue) -> usize {
    match val_get(resp, "controls") {
        Some(MsgValue::Array(controls)) => controls
            .iter()
            .filter(|c| control_state(c) != "PASS" && control_state(c) != "FAIL")
            .count(),
        _ => 1,
    }
}

/// Exit codes for `compliance status`: 0 only when every reported control is
/// PASS; 2 when any FAIL is present; 3 when anything is unverified
/// (NOT_CONFIGURED, an unknown state, or no controls at all); 1 for transport,
/// malformed, or RPC errors.
fn classify_compliance_status_exit(resp: &MsgValue) -> i32 {
    let ok = matches!(val_get(resp, "ok"), Some(MsgValue::Bool(true)));
    if !ok {
        return 1;
    }
    let mut has_fail = false;
    let mut has_unverified = false;
    if let Some(top_status) = val_str(resp, "status") {
        if top_status.contains("FAIL") {
            has_fail = true;
        } else if top_status.contains("NOT_CONFIGURED") {
            has_unverified = true;
        } else if !matches!(top_status, "OK" | "PASS" | "CLEAN") {
            // Unknown top-level states (e.g. DEGRADED) are never treated as PASS.
            has_unverified = true;
        }
    }
    let mut controls_seen = 0usize;
    match val_get(resp, "controls") {
        Some(MsgValue::Array(controls)) => {
            controls_seen = controls.len();
            for control in controls {
                match control_state(control) {
                    "PASS" => {}
                    "FAIL" => has_fail = true,
                    _ => has_unverified = true,
                }
            }
        }
        _ => has_unverified = true,
    }
    if has_fail {
        2
    } else if has_unverified || controls_seen == 0 {
        3
    } else {
        0
    }
}

fn not_configured_disclosure(count: usize) -> String {
    format!(
        "NOT_CONFIGURED: {count} control(s) have no configuration and were not evaluated; this is not a PASS."
    )
}

fn print_compliance_status_human(resp: &MsgValue) {
    let ok = matches!(val_get(resp, "ok"), Some(MsgValue::Bool(true)));
    match val_str(resp, "status") {
        Some(status) => println!("ok={ok} status={status}"),
        None => println!("ok={ok}"),
    }
    if let Some(ms) = val_u64(resp, "generated_epoch_ms") {
        println!("generated_epoch_ms={ms}");
    }
    match val_get(resp, "controls") {
        Some(MsgValue::Array(controls)) => {
            println!("controls ({}):", controls.len());
            for control in controls {
                let id = val_str(control, "id").unwrap_or("?");
                let framework = val_str(control, "framework").unwrap_or("?");
                let title = val_str(control, "title").unwrap_or("");
                let state = control_state(control);
                println!("  [{state}] {id} ({framework}) {title}");
                if let Some(evidence) = val_get(control, "evidence") {
                    println!("      evidence: {}", scalar_display(evidence));
                }
            }
        }
        _ => println!("controls: (none reported)"),
    }
    if let Some(audit) = val_get(resp, "audit") {
        let mut parts: Vec<String> = Vec::new();
        for key in ["head", "anchor"] {
            if let Some(v) = val_str(audit, key) {
                parts.push(format!("{key}={v}"));
            }
        }
        for key in ["records", "retained", "cap"] {
            if let Some(v) = val_u64(audit, key) {
                parts.push(format!("{key}={v}"));
            }
        }
        for key in ["verified", "persisted"] {
            if let Some(v) = val_bool(audit, key) {
                parts.push(format!("{key}={v}"));
            }
        }
        if !parts.is_empty() {
            println!("audit: {}", parts.join(" "));
        }
    }
    let not_configured = count_not_configured(resp);
    if not_configured > 0 {
        println!("{}", not_configured_disclosure(not_configured));
    }
    if let Some(err) = val_str(resp, "error") {
        eprintln!("error: {err}");
    }
}

fn compliance_pack_json(resp: &MsgValue) -> String {
    let ok = matches!(val_get(resp, "ok"), Some(MsgValue::Bool(true)));
    if !ok {
        let err = val_str(resp, "error").unwrap_or("compliance evidence pack failed");
        return format!("{{\"ok\":false,\"error\":{}}}", json_escape(err));
    }
    let mut entries = vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true))];
    for key in ["artifact_id", "revision", "head"] {
        if let Some(v) = val_get(resp, key) {
            entries.push((MsgValue::Str(key.into()), v.clone()));
        }
    }
    msg_to_json(&MsgValue::Map(entries))
}

fn print_compliance_pack_human(resp: &MsgValue) {
    let ok = matches!(val_get(resp, "ok"), Some(MsgValue::Bool(true)));
    if !ok {
        let err = val_str(resp, "error").unwrap_or("compliance evidence pack failed");
        eprintln!("error: {err}");
        return;
    }
    for key in ["artifact_id", "revision", "head"] {
        if let Some(v) = val_get(resp, key) {
            println!("{key}: {}", scalar_display(v));
        }
    }
}

fn run_compliance(args: &[String], socket: &Path, json: bool) -> i32 {
    let inv = match parse_compliance_args(args) {
        Ok(inv) => inv,
        Err(msg) => {
            eprintln!("error: {msg}");
            eprintln!("usage: wright-kerneld compliance status --workspace <dir> [--socket <path>] [--json]");
            eprintln!("       wright-kerneld compliance evidence-pack --workspace <dir> --confirm [--socket <path>] [--json]");
            return 1;
        }
    };
    let req = build_compliance_request(&inv);
    let resp = match call_uds(socket, &req) {
        Ok(resp) => resp,
        Err(msg) => {
            if json {
                println!("{{\"ok\":false,\"error\":{}}}", json_escape(&msg));
            } else {
                eprintln!("error: {msg}");
            }
            return 1;
        }
    };
    match inv.subcommand {
        ComplianceSubcommand::Status => {
            if json {
                println!("{}", msg_to_json(&resp));
                let not_configured = count_not_configured(&resp);
                if not_configured > 0 {
                    eprintln!("{}", not_configured_disclosure(not_configured));
                }
            } else {
                print_compliance_status_human(&resp);
            }
            classify_compliance_status_exit(&resp)
        }
        ComplianceSubcommand::EvidencePack => {
            let ok = matches!(val_get(&resp, "ok"), Some(MsgValue::Bool(true)));
            if json {
                println!("{}", compliance_pack_json(&resp));
            } else {
                print_compliance_pack_human(&resp);
            }
            if ok { 0 } else { 1 }
        }
    }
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
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let actor = match take_opt(args, "--actor") {
        Ok(Some(v)) if !v.is_empty() => v.to_string(),
        _ => {
            eprintln!("usage: wright-kerneld enroll-principal --actor <id> --role <HumanOperator|VerifierNode|NmiWorker|ReadOnlyObserver> --tier <0..3> [--principals-db <path>] [--secret-out <0600-path> | --ack-print-secret]");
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
            Ok(t) if t <= 3 => t,
            _ => {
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
    let ack_print_secret = args.iter().any(|a| a == "--ack-print-secret");
    if secret_out.is_none() && !ack_print_secret {
        eprintln!(
            "error: refusing to print principal_secret to stdout; pass --secret-out <0600-path> or explicit --ack-print-secret"
        );
        return 1;
    }
    if secret_out.is_some() && ack_print_secret {
        eprintln!("error: --secret-out and --ack-print-secret are mutually exclusive");
        return 1;
    }
    // Pre-open the secret output file before enrollment so a bad destination cannot
    // strand an enrolled principal with an unretrievable one-time secret.
    let mut secret_file: Option<fs::File> = None;
    if let Some(ref out_path) = secret_out {
        let f = match fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(out_path)
        {
            Ok(f) => f,
            Err(e) => {
                eprintln!(
                    "error: failed creating 0600 secret file {}: {e}",
                    out_path.display()
                );
                return 1;
            }
        };
        let meta = match f.metadata() {
            Ok(m) => m,
            Err(e) => {
                drop(f);
                let _ = fs::remove_file(out_path);
                eprintln!("error: cannot verify secret file {}: {e}", out_path.display());
                return 1;
            }
        };
        // SAFETY: geteuid takes no arguments and has no failure mode.
        let euid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != euid || meta.nlink() != 1 {
            drop(f);
            let _ = fs::remove_file(out_path);
            eprintln!(
                "error: secret output {} failed regular-file/owner/nlink verification",
                out_path.display()
            );
            return 1;
        }
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(f);
            let _ = fs::remove_file(out_path);
            eprintln!(
                "error: cannot set secret file {} mode 0600: {e}",
                out_path.display()
            );
            return 1;
        }
        let after = match f.metadata() {
            Ok(m) => m,
            Err(e) => {
                drop(f);
                let _ = fs::remove_file(out_path);
                eprintln!("error: cannot re-verify secret file {}: {e}", out_path.display());
                return 1;
            }
        };
        if after.mode() & 0o7777 != 0o600 {
            drop(f);
            let _ = fs::remove_file(out_path);
            eprintln!(
                "error: secret output {} mode is not 0600 after chmod",
                out_path.display()
            );
            return 1;
        }
        secret_file = Some(f);
    }
    let rbac = wright_kerneld::rbac::RbacBroker::new();
    if let Err(e) = rbac.attach_principals_db_for_provisioning(&db_path) {
        drop(secret_file.take());
        if let Some(ref out_path) = secret_out {
            let _ = fs::remove_file(out_path);
        }
        eprintln!("error: failed opening provisioning principals db {}: {e:?}", db_path.display());
        return 1;
    }
    match rbac.enroll_principal(&actor, &role, tier) {
        Ok((info, secret)) => {
            if let Some(ref out_path) = secret_out {
                let write_res = match secret_file.as_mut() {
                    Some(f) => f
                        .write_all(format!("{secret}\n").as_bytes())
                        .and_then(|_| f.sync_all()),
                    None => Err(std::io::Error::other("secret output file was not opened")),
                };
                if let Err(e) = write_res {
                    eprintln!("error: failed writing 0600 secret to {}: {e}", out_path.display());
                    return 1;
                }
                drop(secret_file.take());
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
            // Only reachable with explicit --ack-print-secret.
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
            drop(secret_file.take());
            if let Some(ref out_path) = secret_out {
                let _ = fs::remove_file(out_path);
            }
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

fn read_token_file_nofollow(tok_path: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // O_NONBLOCK prevents blocking on a FIFO planted at the token path before fstat.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(tok_path)
        .ok()?;
    let meta = file.metadata().ok()?;
    // SAFETY: `geteuid()` is always safe.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != euid {
        return None;
    }
    if meta.mode() & 0o7777 != 0o600 {
        return None;
    }
    if meta.len() == 0 || meta.len() > 256 {
        return None;
    }
    let mut raw = String::new();
    let mut limited = file.take(257);
    limited.read_to_string(&mut raw).ok()?;
    if raw.len() as u64 != meta.len() {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn read_bootstrap_operator_token(sock_path: &Path) -> Option<String> {
    if let Ok(env_tok) = env::var("WRIGHT_SESSION_TOKEN") {
        let trimmed = env_tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let mut tok_os = sock_path.as_os_str().to_os_string();
    tok_os.push(".token");
    let tok_path = PathBuf::from(tok_os);
    read_token_file_nofollow(&tok_path)
}

pub(crate) fn call_uds(sock_path: &Path, req: &MsgValue) -> Result<MsgValue, String> {
    let socket_str = sock_path
        .to_str()
        .ok_or_else(|| "socket path must be valid UTF-8".to_string())?;
    validate_socket_arg(socket_str).map_err(|e| format!("invalid socket path: {e}"))?;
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
    if let Some(profile) = as_str(val_get(resp, "profile")) {
        let label = as_str(val_get(resp, "label")).unwrap_or(profile);
        println!("effort_profile={profile} ({label})");
    }
    if let Some(description) = as_str(val_get(resp, "description")) {
        println!("description={description}");
    }
    if let Some(mode) = as_str(val_get(resp, "replication_mode")) {
        let healthy = match val_get(resp, "healthy_replicas") {
            Some(MsgValue::Uint(v)) => *v,
            _ => 0,
        };
        let count = match val_get(resp, "replica_count") {
            Some(MsgValue::Uint(v)) => *v,
            _ => 0,
        };
        let quorum_ok = matches!(val_get(resp, "quorum_available"), Some(MsgValue::Bool(true)));
        println!(
            "workload_ledger={mode} replicas={healthy}/{count} quorum_available={quorum_ok}"
        );
        if let Some(MsgValue::Uint(seq)) = val_get(resp, "ledger_seq") {
            let entries = match val_get(resp, "ledger_entries") {
                Some(MsgValue::Uint(v)) => *v,
                _ => 0,
            };
            let head = as_str(val_get(resp, "ledger_head_hash")).unwrap_or("");
            println!("ledger_seq={seq} ledger_entries={entries} ledger_head_hash={head}");
        }
        if let (Some(MsgValue::Uint(active)), Some(MsgValue::Uint(budget))) =
            (val_get(resp, "active_bytes"), val_get(resp, "budget_bytes"))
        {
            let leases = match val_get(resp, "active_leases") {
                Some(MsgValue::Uint(v)) => *v,
                _ => 0,
            };
            let waiting = match val_get(resp, "waiting_requests") {
                Some(MsgValue::Uint(v)) => *v,
                _ => 0,
            };
            println!(
                "workload active_leases={leases} active_bytes={active} budget_bytes={budget} waiting_requests={waiting}"
            );
        }
    }
    if let Some(lease_id) = as_str(val_get(resp, "lease_id")) {
        let seq = match val_get(resp, "ledger_seq") {
            Some(MsgValue::Uint(v)) => v.to_string(),
            _ => "-".to_string(),
        };
        let action = as_str(val_get(resp, "action")).unwrap_or("grant");
        println!("lease_id={lease_id} action={action} ledger_seq={seq}");
    }
    if let Some(MsgValue::Array(extensions)) = val_get(resp, "extensions") {
        for ext in extensions {
            let id = as_str(val_get(ext, "id")).unwrap_or("");
            let status = as_str(val_get(ext, "status")).unwrap_or("");
            let name = as_str(val_get(ext, "name")).unwrap_or("");
            let version = as_str(val_get(ext, "version")).unwrap_or("");
            let fp = as_str(val_get(ext, "fingerprint")).unwrap_or("");
            println!("extension {id} status={status} name={name} version={version} fingerprint={fp}");
        }
    }
    if let Some(stdout) = as_str(val_get(resp, "stdout")) {
        print!("{stdout}");
    }
    if let Some(stderr) = as_str(val_get(resp, "stderr")) {
        eprint!("{stderr}");
    }
    if let Some(code) = as_str(val_get(resp, "code")) {
        eprintln!("code: {code}");
    }
    if let Some(MsgValue::Array(records)) = val_get(resp, "records") {
        for rec in records {
            let seq = match val_get(rec, "seq") {
                Some(MsgValue::Uint(v)) => v.to_string(),
                _ => "?".to_string(),
            };
            let action = as_str(val_get(rec, "action")).unwrap_or("");
            let lease_id = as_str(val_get(rec, "lease_id")).unwrap_or("");
            let owner = as_str(val_get(rec, "owner")).unwrap_or("");
            let class = as_str(val_get(rec, "class")).unwrap_or("");
            let bytes = match val_get(rec, "bytes") {
                Some(MsgValue::Uint(v)) => *v,
                _ => 0,
            };
            println!("{seq} {action} {lease_id} owner={owner} class={class} bytes={bytes}");
        }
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
           wright-kerneld enroll-principal --actor <id> --role <role> --tier <0..3> [--secret-out <0600-path> | --ack-print-secret] [--principals-db <path>] [--json]\n\
           wright-kerneld revoke-principal --principal-id <prn_...> [--reason <text>] [--offline] [--principals-db <path>] [--socket <path>] [--json]\n\
           wright-kerneld graph <index|nhop|refs> [args...] [--workspace <dir>] [--socket <path>] [--json]\n\
           wright-kerneld effort <status|set <micro|meso|macro|hyper|frontier|extreme|titan>> [--socket <path>] [--json]\n\
           wright-kerneld workload <status|ledger|allocate|release> [--limit <n>] [--owner <o>] [--class <c>] [--bytes <n>] [--priority <p>] [--timeout-ms <ms>] [--lease <id>] [--socket <path>] [--json]\n\
           wright-kerneld extension <list|run <extension_id> [--arg <value>]...> [--workspace <dir>] [--timeout-ms <ms>] [--socket <path>] [--json]\n\
           wright-kerneld premise check --path <file> --before <file> --after <file> [--query <sexpr>] [--socket <path>] [--json]\n\
           wright-kerneld compliance status --workspace <dir> [--socket <path>] [--json]\n\
           wright-kerneld compliance evidence-pack --workspace <dir> --confirm [--socket <path>] [--json]\n\
           wright-kerneld pq-sign --input <file> --domain <domain> [--key-dir <dir>] [--envelope-out <json>] [--json]\n\
           wright-kerneld pq-verify --input <file> --domain <domain> --root <blake3-hex> --signature <hex> --public-pem <file> [--public-fingerprint <hex>] [--json]",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: Vec<(&str, MsgValue)>) -> MsgValue {
        MsgValue::Map(
            entries
                .into_iter()
                .map(|(k, v)| (MsgValue::Str(k.into()), v))
                .collect(),
        )
    }

    fn control(state: &str) -> MsgValue {
        map(vec![
            ("id", MsgValue::Str("C-1".into())),
            ("framework", MsgValue::Str("SOC2".into())),
            ("title", MsgValue::Str("Access control".into())),
            ("state", MsgValue::Str(state.into())),
            ("evidence", MsgValue::Str("control matrix row 12".into())),
        ])
    }

    fn status_resp(controls: Vec<MsgValue>) -> MsgValue {
        map(vec![
            ("ok", MsgValue::Bool(true)),
            ("status", MsgValue::Str("OK".into())),
            ("controls", MsgValue::Array(controls)),
            (
                "audit",
                map(vec![
                    ("head", MsgValue::Str("head-9".into())),
                    ("anchor", MsgValue::Str("anchor-2".into())),
                    ("records", MsgValue::Uint(120)),
                    ("retained", MsgValue::Uint(120)),
                    ("cap", MsgValue::Uint(4096)),
                    ("verified", MsgValue::Bool(true)),
                    ("persisted", MsgValue::Bool(true)),
                ]),
            ),
            ("generated_epoch_ms", MsgValue::Uint(1_700_000_000_000)),
        ])
    }

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| s.to_string()).collect()
    }

    struct XdgStateGuard {
        prev_data: Option<std::ffi::OsString>,
        prev_state: Option<std::ffi::OsString>,
    }

    impl XdgStateGuard {
        fn new(data_home: &Path, state_home: &Path) -> Self {
            let prev_data = std::env::var_os("XDG_DATA_HOME");
            let prev_state = std::env::var_os("XDG_STATE_HOME");
            // SAFETY: test-only process-local env override pointing at isolated temp dirs.
            unsafe {
                std::env::set_var("XDG_DATA_HOME", data_home);
                std::env::set_var("XDG_STATE_HOME", state_home);
            }
            Self {
                prev_data,
                prev_state,
            }
        }
    }

    impl Drop for XdgStateGuard {
        fn drop(&mut self) {
            // SAFETY: restores prior process-local env values.
            unsafe {
                match &self.prev_data {
                    Some(v) => std::env::set_var("XDG_DATA_HOME", v),
                    None => std::env::remove_var("XDG_DATA_HOME"),
                }
                match &self.prev_state {
                    Some(v) => std::env::set_var("XDG_STATE_HOME", v),
                    None => std::env::remove_var("XDG_STATE_HOME"),
                }
            }
        }
    }

    #[test]
    fn parse_global_flags_rejects_duplicate_socket_and_json() {
        assert!(parse_global_flags(&args(&["--socket", "/a.sock", "--socket", "/b.sock", "ping"])).is_err());
        assert!(parse_global_flags(&args(&["--json", "--json", "ping"])).is_err());
        assert!(parse_global_flags(&args(&["--socket", "/a.sock", "--json", "ping"])).is_ok());
    }

    #[test]
    fn compliance_parse_rejects_missing_unknown_and_duplicate_flags() {
        // Missing subcommand / missing workspace.
        assert!(parse_compliance_args(&[]).is_err());
        assert!(parse_compliance_args(&args(&["status"])).is_err());
        assert!(parse_compliance_args(&args(&["status", "--workspace"])).is_err());
        // Unknown subcommand / unknown flag / duplicate flags / duplicate subcommand.
        assert!(parse_compliance_args(&args(&["bogus", "--workspace", "/tmp"])).is_err());
        assert!(parse_compliance_args(&args(&["status", "--workspace", "/tmp", "--bogus"])).is_err());
        assert!(parse_compliance_args(&args(&["status", "--workspace", "/tmp", "--workspace", "/var"])).is_err());
        assert!(parse_compliance_args(&args(&["status", "status", "--workspace", "/tmp"])).is_err());
        // --confirm is evidence-pack only, required, and not repeatable.
        assert!(parse_compliance_args(&args(&["status", "--workspace", "/tmp", "--confirm"])).is_err());
        assert!(parse_compliance_args(&args(&["evidence-pack", "--workspace", "/tmp"])).is_err());
        assert!(parse_compliance_args(&args(&["evidence-pack", "--workspace", "/tmp", "--confirm", "--confirm"])).is_err());
    }

    #[test]
    fn compliance_parse_accepts_documented_invocations() {
        let status = parse_compliance_args(&args(&["status", "--workspace", "/tmp"])).unwrap();
        assert_eq!(status.subcommand, ComplianceSubcommand::Status);
        assert_eq!(status.workspace_root, "/tmp");

        let pack = parse_compliance_args(&args(&["evidence-pack", "--workspace", "/tmp", "--confirm"])).unwrap();
        assert_eq!(pack.subcommand, ComplianceSubcommand::EvidencePack);
        assert_eq!(pack.workspace_root, "/tmp");
    }

    #[test]
    fn compliance_requests_use_uds_rpc_names_and_canonical_workspace_root() {
        let status = parse_compliance_args(&args(&["status", "--workspace", "/tmp"])).unwrap();
        let req = build_compliance_request(&status);
        assert_eq!(val_str(&req, "method"), Some("compliance_status"));
        assert_eq!(val_str(&req, "workspace_root"), Some("/tmp"));

        let pack = parse_compliance_args(&args(&["evidence-pack", "--workspace", "/tmp", "--confirm"])).unwrap();
        let req = build_compliance_request(&pack);
        assert_eq!(val_str(&req, "method"), Some("compliance_evidence_pack"));
        assert_eq!(val_str(&req, "workspace_root"), Some("/tmp"));
    }

    #[test]
    fn compliance_exit_codes_distinguish_fail_and_not_configured() {
        assert_eq!(classify_compliance_status_exit(&status_resp(vec![control("PASS")])), 0);
        assert_eq!(
            classify_compliance_status_exit(&status_resp(vec![control("PASS"), control("FAIL")])),
            2
        );
        assert_eq!(
            classify_compliance_status_exit(&status_resp(vec![control("PASS"), control("NOT_CONFIGURED")])),
            3
        );
        // FAIL dominates NOT_CONFIGURED.
        assert_eq!(
            classify_compliance_status_exit(&status_resp(vec![control("NOT_CONFIGURED"), control("FAIL")])),
            2
        );
        // Unknown states are never treated as PASS.
        assert_eq!(classify_compliance_status_exit(&status_resp(vec![control("PASS"), control("WEIRD")])), 3);
        // No controls reported is not a PASS.
        assert_eq!(classify_compliance_status_exit(&status_resp(vec![])), 3);
        // Transport/RPC errors are non-zero even if the payload claims ok.
        assert_eq!(
            classify_compliance_status_exit(&map(vec![
                ("ok", MsgValue::Bool(false)),
                ("error", MsgValue::Str("boom".into())),
            ])),
            1
        );
        // NOT_CONFIGURED is never a PASS even when every known check passes.
        assert_ne!(
            classify_compliance_status_exit(&status_resp(vec![control("PASS"), control("NOT_CONFIGURED")])),
            0
        );
    }

    #[test]
    fn pack_json_exposes_artifact_fields_only_on_ok() {
        let ok = map(vec![
            ("ok", MsgValue::Bool(true)),
            ("artifact_id", MsgValue::Str("art-1".into())),
            ("revision", MsgValue::Uint(4)),
            ("head", MsgValue::Str("abcd".into())),
            ("status", MsgValue::Str("EXTRA-FIELD".into())),
        ]);
        let json = compliance_pack_json(&ok);
        assert!(json.contains("\"artifact_id\":\"art-1\""));
        assert!(json.contains("\"revision\":4"));
        assert!(json.contains("\"head\":\"abcd\""));
        assert!(!json.contains("EXTRA-FIELD"));

        let failed = map(vec![
            ("ok", MsgValue::Bool(false)),
            ("artifact_id", MsgValue::Str("art-leak".into())),
            ("revision", MsgValue::Uint(9)),
            ("head", MsgValue::Str("ffff".into())),
            ("error", MsgValue::Str("denied".into())),
        ]);
        let json = compliance_pack_json(&failed);
        assert!(json.contains("\"ok\":false"));
        assert!(!json.contains("art-leak"));
        assert!(!json.contains("\"revision\""));
        assert!(!json.contains("\"head\""));
    }

    #[test]
    fn parse_global_flags_rejects_empty_relative_flaglike_and_oversized_socket() {
        assert!(parse_global_flags(&args(&["--socket", "", "ping"])).is_err());
        assert!(parse_global_flags(&args(&["--socket", "relative.sock", "ping"])).is_err());
        assert!(parse_global_flags(&args(&["--socket", "--json", "ping"])).is_err());
        let long = format!("/{}", "a".repeat(MAX_SOCKET_PATH_LEN));
        assert!(parse_global_flags(&args(&["--socket", long.as_str(), "ping"])).is_err());
        assert!(parse_global_flags(&args(&["--socket", "/tmp/wright.sock", "ping"])).is_ok());
    }

    #[test]
    fn compliance_unknown_top_status_is_unverified_not_pass() {
        let degraded = map(vec![
            ("ok", MsgValue::Bool(true)),
            ("status", MsgValue::Str("DEGRADED".into())),
            ("controls", MsgValue::Array(vec![control("PASS")])),
        ]);
        assert_eq!(classify_compliance_status_exit(&degraded), 3);
        let no_status = map(vec![
            ("ok", MsgValue::Bool(true)),
            ("controls", MsgValue::Array(vec![control("PASS")])),
        ]);
        assert_eq!(classify_compliance_status_exit(&no_status), 0);
    }

    #[test]
    fn bootstrap_token_read_rejects_fifo_bad_mode_and_hardlink() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "wright-cli-tok-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let good = base.join("sock.token");
        fs::write(&good, "deadbeef\n").unwrap();
        fs::set_permissions(&good, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_token_file_nofollow(&good).as_deref(), Some("deadbeef"));

        fs::set_permissions(&good, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_token_file_nofollow(&good).is_none());
        fs::set_permissions(&good, fs::Permissions::from_mode(0o600)).unwrap();

        let hard = base.join("hard.token");
        fs::hard_link(&good, &hard).unwrap();
        assert!(read_token_file_nofollow(&good).is_none());
        fs::remove_file(&hard).unwrap();

        let fifo = base.join("fifo.token");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: valid C path inside this test's private temp directory.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let start = std::time::Instant::now();
        assert!(read_token_file_nofollow(&fifo).is_none());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "FIFO token open must not block (O_NONBLOCK)"
        );
        let _ = fs::remove_file(&fifo);
        let _ = fs::remove_file(&good);
        let _ = fs::remove_dir(&base);
    }

    #[test]
    fn enroll_principal_requires_secret_out_or_ack_and_provisions_with_secret_out() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "wright-cli-enroll-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let data_home = base.join("xdg-data");
        let state_home = base.join("xdg-state");
        let _xdg = XdgStateGuard::new(&data_home, &state_home);
        wright_kerneld::vcs::provision_machine_anchor_key()
            .expect("isolated test machine anchor key");
        let db = base.join("principals.db");
        let db_s = db.to_string_lossy().into_owned();

        let rc = run_enroll_principal(
            &args(&[
                "--actor",
                "alice",
                "--role",
                "NmiWorker",
                "--tier",
                "1",
                "--principals-db",
                db_s.as_str(),
            ]),
            true,
        );
        assert_eq!(rc, 1, "printing secret without explicit ack must be refused");
        assert!(!db.exists(), "refused enrollment must not create principals.db");

        let secret_path = base.join("secret.txt");
        let secret_s = secret_path.to_string_lossy().into_owned();
        let rc = run_enroll_principal(
            &args(&[
                "--actor",
                "bob",
                "--role",
                "NmiWorker",
                "--tier",
                "1",
                "--principals-db",
                db_s.as_str(),
                "--secret-out",
                secret_s.as_str(),
            ]),
            true,
        );
        assert_eq!(rc, 0);
        assert!(db.exists());
        let smeta = fs::metadata(&secret_path).unwrap();
        assert_eq!(smeta.permissions().mode() & 0o777, 0o600);
        let secret = fs::read_to_string(&secret_path).unwrap();
        assert!(!secret.trim().is_empty());

        let fresh = wright_kerneld::rbac::RbacBroker::new();
        fresh.attach_principals_db(&db).unwrap();
        assert!(fresh.authenticate_principal(secret.trim(), "bob").is_ok());
        drop(fresh);
        for suffix in ["", ".anchor", "-wal", "-shm"] {
            let p = base.join(format!("principals.db{suffix}"));
            let _ = fs::remove_file(p);
        }
        let _ = fs::remove_file(&secret_path);
        let _ = fs::remove_dir(&base);
    }

    #[test]
    fn pq_sign_verify_paths_roundtrip_and_tamper_rejected() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "wright-pq-cli-test-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&base).expect("create pq cli test dir");
        let input = base.join("artifact.bin");
        fs::write(&input, b"wright-sde release artifact payload").expect("write artifact");
        let key_dir = base.join("pq-keys");
        let domain = "wright-sde-release-tarball-v1";
        let env = pq_sign_path(&input, domain, Some(&key_dir)).expect("ML-DSA-65 sign");
        assert_eq!(env.alg, "ML-DSA-65");
        assert_eq!(env.domain, domain);
        assert_eq!(env.signature_hex.len(), 3309 * 2);
        assert_eq!(env.public_fingerprint.len(), 64);
        let root = wright_kerneld::vcs::blake3_hex(
            &fs::read(&input).expect("read artifact"),
        );
        assert_eq!(env.root, root);
        let pem_path = base.join("node.pub.pem");
        fs::write(&pem_path, env.public_pem.as_bytes()).expect("write pub pem");
        let pem = fs::read_to_string(&pem_path).expect("read pub pem");
        let (verified_root, verified_fp) = pq_verify_path(
            &input,
            domain,
            Some(&root),
            &env.signature_hex,
            &pem,
            Some(&env.public_fingerprint),
        )
        .expect("ML-DSA-65 verify");
        assert_eq!(verified_root, root);
        assert_eq!(verified_fp, env.public_fingerprint);

        assert!(
            pq_verify_path(
                &input,
                "wrong-domain-v1",
                Some(&root),
                &env.signature_hex,
                &pem,
                Some(&env.public_fingerprint),
            )
            .is_err(),
            "domain separation must reject"
        );
        let tampered = base.join("tampered.bin");
        fs::write(&tampered, b"wright-sde release artifact payloaX").expect("write tampered");
        assert!(
            pq_verify_path(
                &tampered,
                domain,
                Some(&root),
                &env.signature_hex,
                &pem,
                Some(&env.public_fingerprint),
            )
            .is_err(),
            "modified artifact must reject"
        );
        let mut sig_bytes = env.signature_hex.clone().into_bytes();
        sig_bytes[0] = if sig_bytes[0] == b'0' { b'1' } else { b'0' };
        let bad_sig = String::from_utf8(sig_bytes).expect("ascii hex");
        assert!(
            pq_verify_path(
                &input,
                domain,
                Some(&root),
                &bad_sig,
                &pem,
                Some(&env.public_fingerprint),
            )
            .is_err(),
            "tampered signature must reject"
        );
        assert!(
            pq_verify_path(
                &input,
                domain,
                Some(&root),
                &env.signature_hex,
                &pem,
                Some(&"0".repeat(64)),
            )
            .is_err(),
            "wrong public fingerprint must reject"
        );
        assert!(
            pq_sign_path(&input, "bad domain", Some(&key_dir)).is_err(),
            "invalid domain must reject"
        );
        for name in ["artifact.bin", "tampered.bin", "node.pub.pem"] {
            let _ = fs::remove_file(base.join(name));
        }
        for name in ["pq_mldsa65_node.key.pem", "pq_mldsa65_node.pub.pem"] {
            let _ = fs::remove_file(key_dir.join(name));
        }
        let _ = fs::remove_dir(&key_dir);
        let _ = fs::remove_dir(&base);
    }

    #[test]
    fn workload_cli_requests_build_and_reject_bad_usage() {
        let st = build_workload_request(&args(&["status"])).expect("status");
        assert_eq!(as_str(val_get(&st, "method")), Some("workload_status"));
        let lg = build_workload_request(&args(&["ledger", "--limit", "12"])).expect("ledger");
        assert_eq!(as_str(val_get(&lg, "method")), Some("workload_ledger"));
        assert!(matches!(val_get(&lg, "limit"), Some(MsgValue::Uint(12))));
        let alloc = build_workload_request(&args(&[
            "allocate",
            "--owner",
            "ui",
            "--class",
            "panel",
            "--bytes",
            "4096",
            "--priority",
            "3",
            "--timeout-ms",
            "250",
        ]))
        .expect("allocate");
        assert_eq!(
            as_str(val_get(&alloc, "method")),
            Some("workload_allocate")
        );
        assert!(matches!(val_get(&alloc, "bytes"), Some(MsgValue::Uint(4096))));
        let rel = build_workload_request(&args(&["release", "--lease", "wl-1"])).expect("release");
        assert_eq!(
            as_str(val_get(&rel, "method")),
            Some("workload_release")
        );
        assert!(build_workload_request(&args(&["allocate"])).is_err());
        assert!(build_workload_request(&args(&["release"])).is_err());
        assert!(build_workload_request(&args(&["bogus"])).is_err());
    }
}
