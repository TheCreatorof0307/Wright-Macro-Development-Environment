//! Sovereign OpenMetrics 1.0 Telemetry Formatter (OSS v5.0).
//!
//! Pure, deterministic rendering of the Wright sovereignty posture into the
//! OpenMetrics 1.0 text format so operators and local dashboards can scrape
//! machine-readable metrics without any external telemetry, cloud analytics or
//! network I/O. The exporter:
//!
//! - **Totally pure:** no network I/O, no clocks, no environment reads; the same
//!   [`SovereignMetricsInput`] always renders the same bytes.
//! - **Integer exact:** every value is an integer; the only fractional metric is
//!   the peak temperature, rendered exactly from milli-degrees Celsius with
//!   integer arithmetic only (zero floating point).
//! - **Tamper evident:** [`OpenMetricsExport::export_blake3`] is the BLAKE3
//!   digest of the rendered body, so any field flip changes the export hash.
//! - **Strictly validated:** [`validate_openmetrics_text`] re-parses the body and
//!   enforces the `# EOF` terminator, metric-name grammar, numeric sample values
//!   and family `# TYPE` declarations.

#![forbid(unsafe_code)]

use crate::vcs::blake3_hex;
use std::fmt;

/// Suffix that OpenMetrics requires on every counter sample name.
const COUNTER_SUFFIX: &str = "_total";

/// Document terminator required by OpenMetrics 1.0.
const EOF_TERMINATOR: &str = "# EOF\n";

/// Metric types accepted by the structural validator.
const SUPPORTED_TYPES: [&str; 7] = [
    "counter",
    "gauge",
    "histogram",
    "summary",
    "info",
    "stateset",
    "unknown",
];

/// One deterministic snapshot of the Wright sovereignty posture.
///
/// Every field is a plain integer or flag so the snapshot can be assembled by
/// the supervisor without allocation, and rendered by
/// [`format_openmetrics_text`] without any external dependency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SovereignMetricsInput {
    pub host_mem_total_mib: u64,
    pub host_mem_avail_mib: u64,
    pub host_avg_cpu_mhz: u64,
    pub host_peak_temp_millic: i32,
    pub konektika_stage_num: u32,
    pub konektika_operations: u64,
    pub konektika_memories: u64,
    pub konektika_connections: u64,
    pub konektika_progress_bps: u32,
    pub konektika_gateway_online: bool,
    pub konektika_governance_online: bool,
    pub tensa_shm_available: bool,
    pub tensa_monitors_active: u32,
    pub tensa_peak_severity: u32,
    pub countersign_entries: u64,
    pub decoy_high_critical: u64,
    pub nii_high_critical: u64,
    pub wheatml_ready: bool,
    pub manta_ray_ready: bool,
    pub saasdex_online: bool,
    pub audit_chain_valid: bool,
    pub airgap_offline: bool,
}

/// Rendered OpenMetrics document plus its deterministic digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenMetricsExport {
    /// Complete OpenMetrics 1.0 document, terminated by `# EOF\n`.
    pub body: String,
    /// Number of sample lines emitted (descriptors and `# EOF` excluded).
    pub metric_lines: usize,
    /// BLAKE3 hex digest of the complete `body`, including the `# EOF` line.
    pub export_blake3: String,
}

/// Render the sovereignty posture as a strict OpenMetrics 1.0 document.
///
/// The output is a pure function of `input`: descriptors appear in a fixed
/// order, every value is formatted as an exact integer (the temperature is an
/// exact three-decimal Celsius value derived with integer arithmetic), and the
/// document always ends with `# EOF\n`. The returned digest is
/// `blake3_hex(body.as_bytes())` over the complete document.
pub fn format_openmetrics_text(input: &SovereignMetricsInput) -> OpenMetricsExport {
    let mut body = String::with_capacity(4096);
    let mut metric_lines = 0usize;

    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_host_memory_total_mib",
        "Total host memory in mebibytes.",
        input.host_mem_total_mib,
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_host_memory_available_mib",
        "Available host memory in mebibytes.",
        input.host_mem_avail_mib,
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_host_cpu_average_mhz",
        "Average host CPU clock in megahertz.",
        input.host_avg_cpu_mhz,
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_host_peak_temperature_celsius",
        "Peak host temperature in degrees Celsius.",
        format_millicelsius(input.host_peak_temp_millic),
    );

    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_konektika_developmental_stage",
        "Konektika SEI developmental stage number.",
        input.konektika_stage_num,
    );
    push_counter(
        &mut body,
        &mut metric_lines,
        "wright_konektika_operations",
        "Cumulative Konektika SEI operations.",
        input.konektika_operations,
    );
    push_counter(
        &mut body,
        &mut metric_lines,
        "wright_konektika_memories",
        "Cumulative Konektika SEI memories.",
        input.konektika_memories,
    );
    push_counter(
        &mut body,
        &mut metric_lines,
        "wright_konektika_connections",
        "Cumulative Konektika SEI connections.",
        input.konektika_connections,
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_konektika_progress_bps",
        "Konektika SEI progress toward the next stage in basis points.",
        input.konektika_progress_bps,
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_konektika_gateway_online",
        "Konektika Go gateway online (1) or offline (0).",
        u8::from(input.konektika_gateway_online),
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_konektika_governance_online",
        "Konektika governance proxy online (1) or offline (0).",
        u8::from(input.konektika_governance_online),
    );

    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_tensa_shm_available",
        "TENSA shared-memory telemetry available (1) or unavailable (0).",
        u8::from(input.tensa_shm_available),
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_tensa_monitors_active",
        "Active TENSA monitors.",
        input.tensa_monitors_active,
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_tensa_peak_severity",
        "Peak TENSA severity level.",
        input.tensa_peak_severity,
    );

    push_counter(
        &mut body,
        &mut metric_lines,
        "wright_countersign_entries",
        "Cumulative countersign ledger entries.",
        input.countersign_entries,
    );
    push_counter(
        &mut body,
        &mut metric_lines,
        "wright_decoy_high_critical",
        "Cumulative high or critical decoy-layer findings.",
        input.decoy_high_critical,
    );
    push_counter(
        &mut body,
        &mut metric_lines,
        "wright_nii_high_critical",
        "Cumulative high or critical NII findings.",
        input.nii_high_critical,
    );

    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_wheatml_ready",
        "WheatML subsystem ready (1) or not ready (0).",
        u8::from(input.wheatml_ready),
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_manta_ray_ready",
        "Manta-Ray world model ready (1) or not ready (0).",
        u8::from(input.manta_ray_ready),
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_saasdex_online",
        "SaaS.Dex service online (1) or offline (0).",
        u8::from(input.saasdex_online),
    );

    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_audit_chain_valid",
        "Ring 0 audit hash chain valid (1) or broken (0).",
        u8::from(input.audit_chain_valid),
    );
    push_gauge(
        &mut body,
        &mut metric_lines,
        "wright_airgap_offline",
        "Air-gap enforced with no external telemetry (1) or external path active (0).",
        u8::from(input.airgap_offline),
    );

    push_info(
        &mut body,
        &mut metric_lines,
        if input.airgap_offline {
            "airgap"
        } else {
            "networked"
        },
    );

    body.push_str(EOF_TERMINATOR);

    OpenMetricsExport {
        export_blake3: blake3_hex(body.as_bytes()),
        body,
        metric_lines,
    }
}

/// Validate the structure of an OpenMetrics 1.0 text document.
///
/// The validator is pure and allocation-bounded. It enforces:
///
/// - a non-empty document terminated by exactly one final `# EOF\n` line;
/// - no carriage returns, blank lines or unsupported `#` descriptors;
/// - `# HELP` and `# TYPE` descriptors with valid metric names and known types;
/// - sample lines with a valid metric name, structurally valid label sets
///   (only the OpenMetrics escapes `\\`, `\"` and `\n`), a numeric value
///   (including `+Inf`, `-Inf` and `NaN`) and an optional integer timestamp;
/// - a preceding `# TYPE` header for every sample's metric family. Counters
///   may declare the family without the `_total` suffix, as OpenMetrics
///   requires, or declare the exact sample name.
///
/// Returns the number of sample lines on success, or a human-readable error
/// identifying the offending line on failure.
pub fn validate_openmetrics_text(body: &str) -> Result<usize, String> {
    if body.is_empty() {
        return Err("empty OpenMetrics document".to_string());
    }
    if body.contains('\r') {
        return Err("carriage returns are not valid in OpenMetrics text".to_string());
    }
    let Some(content) = body.strip_suffix(EOF_TERMINATOR) else {
        return Err("missing '# EOF\\n' terminator".to_string());
    };
    if content.is_empty() {
        return Ok(0);
    }
    let Some(content) = content.strip_suffix('\n') else {
        return Err("'# EOF' must start on its own line".to_string());
    };

    let mut declared: Vec<(String, String)> = Vec::new();
    let mut samples = 0usize;
    for (index, line) in content.split('\n').enumerate() {
        let line_no = index + 1;
        if line.is_empty() {
            return Err(format!(
                "line {line_no}: blank lines are not valid OpenMetrics"
            ));
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            validate_type_descriptor(rest, line_no, &mut declared)?;
            continue;
        }
        if let Some(rest) = line.strip_prefix("# HELP ") {
            validate_help_descriptor(rest, line_no)?;
            continue;
        }
        if line.starts_with('#') {
            return Err(format!("line {line_no}: unsupported descriptor"));
        }
        validate_sample_line(line, line_no)?;
        let (name, _) = split_metric_name(line);
        if !family_has_type(&declared, name) {
            return Err(format!(
                "line {line_no}: sample '{name}' has no matching # TYPE header"
            ));
        }
        samples += 1;
    }
    Ok(samples)
}

/// Append one gauge family (`# HELP`, `# TYPE`, sample) to `out`.
fn push_gauge<D: fmt::Display>(
    out: &mut String,
    metric_lines: &mut usize,
    name: &str,
    help: &str,
    value: D,
) {
    push_metric(out, metric_lines, name, name, "gauge", help, value);
}

/// Append one counter family; the sample name always carries `_total`.
fn push_counter(out: &mut String, metric_lines: &mut usize, family: &str, help: &str, value: u64) {
    let sample = format!("{family}{COUNTER_SUFFIX}");
    push_metric(out, metric_lines, family, &sample, "counter", help, value);
}

/// Append the local-only exporter identity as an OpenMetrics `info` metric.
fn push_info(out: &mut String, metric_lines: &mut usize, sovereignty: &str) {
    out.push_str(
        "# HELP wright_build_info Wright OSS v5.0 local-only OpenMetrics exporter identity.\n",
    );
    out.push_str("# TYPE wright_build_info info\n");
    out.push_str("wright_build_info{component=\"wright-kerneld\",format=\"openmetrics_1_0\",telemetry=\"local-only\",sovereignty=\"");
    out.push_str(&escape_label_value(sovereignty));
    out.push_str("\"} 1\n");
    *metric_lines += 1;
}

/// Append a descriptor pair and one sample line to `out`.
fn push_metric<D: fmt::Display>(
    out: &mut String,
    metric_lines: &mut usize,
    family: &str,
    sample: &str,
    kind: &str,
    help: &str,
    value: D,
) {
    out.push_str("# HELP ");
    out.push_str(family);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(family);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
    out.push_str(sample);
    out.push(' ');
    out.push_str(&value.to_string());
    out.push('\n');
    *metric_lines += 1;
}

/// Format milli-degrees Celsius as an exact decimal Celsius string.
///
/// Only integer arithmetic is used: `-500` renders as `-0.500`, `84250` as
/// `84.250` and `0` as `0.000`.
fn format_millicelsius(millic: i32) -> String {
    let magnitude = millic.unsigned_abs();
    let whole = magnitude / 1000;
    let fraction = magnitude % 1000;
    let sign = if millic < 0 { "-" } else { "" };
    format!("{sign}{whole}.{fraction:03}")
}

/// Escape a label value per the OpenMetrics text format.
///
/// Backslash, double quote and newline are the only characters that require
/// escaping inside a quoted label value.
fn escape_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Whether `name` matches `[a-zA-Z_:][a-zA-Z0-9_:]*`.
fn is_valid_metric_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' || first == ':' => {}
        _ => return false,
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == ':')
}

/// Whether `name` matches `[a-zA-Z_][a-zA-Z0-9_]*`.
fn is_valid_label_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// Whether `kind` is a metric type defined by OpenMetrics 1.0.
fn is_supported_type(kind: &str) -> bool {
    SUPPORTED_TYPES.contains(&kind)
}

/// Whether `token` is a valid OpenMetrics sample value.
fn is_valid_number_token(token: &str) -> bool {
    match token {
        "+Inf" | "-Inf" | "NaN" => true,
        _ => match token.parse::<f64>() {
            Ok(value) => value.is_finite(),
            Err(_) => false,
        },
    }
}

/// Split a sample line into its metric name and the remaining text.
fn split_metric_name(line: &str) -> (&str, &str) {
    for (index, ch) in line.char_indices() {
        if !(ch.is_ascii_alphanumeric() || ch == '_' || ch == ':') {
            return (&line[..index], &line[index..]);
        }
    }
    (line, "")
}

/// Whether a sample name is covered by a declared `# TYPE` header.
///
/// Exact sample-name declarations are accepted, as is the strict OpenMetrics
/// counter convention where `foo_total` belongs to a `counter` family `foo`.
fn family_has_type(declared: &[(String, String)], sample: &str) -> bool {
    if declared.iter().any(|(name, _)| name == sample) {
        return true;
    }
    match sample.strip_suffix(COUNTER_SUFFIX) {
        Some(base) => declared
            .iter()
            .any(|(name, kind)| name == base && kind == "counter"),
        None => false,
    }
}

/// Parse and validate one `# TYPE` descriptor.
fn validate_type_descriptor(
    rest: &str,
    line_no: usize,
    declared: &mut Vec<(String, String)>,
) -> Result<(), String> {
    let mut fields = rest.split(' ');
    let Some(name) = fields.next() else {
        return Err(format!("line {line_no}: # TYPE missing metric name"));
    };
    let Some(kind) = fields.next() else {
        return Err(format!(
            "line {line_no}: # TYPE '{name}' missing metric type"
        ));
    };
    if fields.next().is_some() {
        return Err(format!(
            "line {line_no}: # TYPE '{name}' has trailing fields"
        ));
    }
    if !is_valid_metric_name(name) {
        return Err(format!(
            "line {line_no}: # TYPE has invalid metric name '{name}'"
        ));
    }
    if !is_supported_type(kind) {
        return Err(format!(
            "line {line_no}: # TYPE '{name}' has unsupported type '{kind}'"
        ));
    }
    if declared.iter().any(|(existing, _)| existing == name) {
        return Err(format!("line {line_no}: duplicate # TYPE for '{name}'"));
    }
    declared.push((name.to_string(), kind.to_string()));
    Ok(())
}

/// Parse and validate one `# HELP` descriptor.
fn validate_help_descriptor(rest: &str, line_no: usize) -> Result<(), String> {
    let Some((name, text)) = rest.split_once(' ') else {
        return Err(format!("line {line_no}: # HELP missing help text"));
    };
    if !is_valid_metric_name(name) {
        return Err(format!(
            "line {line_no}: # HELP has invalid metric name '{name}'"
        ));
    }
    validate_help_text(text, line_no)
}

/// Validate the escape sequences of a `# HELP` text body.
fn validate_help_text(text: &str, line_no: usize) -> Result<(), String> {
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') | Some('n') => {}
                Some(other) => {
                    return Err(format!(
                        "line {line_no}: invalid escape '\\{other}' in # HELP text"
                    ));
                }
                None => {
                    return Err(format!("line {line_no}: dangling escape in # HELP text"));
                }
            }
        }
    }
    Ok(())
}

/// Parse and validate one sample line (name, labels, value, timestamp).
fn validate_sample_line(line: &str, line_no: usize) -> Result<(), String> {
    let (name, rest) = split_metric_name(line);
    if !is_valid_metric_name(name) {
        return Err(format!("line {line_no}: invalid metric name '{name}'"));
    }
    let tail = skip_label_set(rest, line_no)?;
    let Some(tail) = tail.strip_prefix(' ') else {
        return Err(format!(
            "line {line_no}: metric '{name}' must be followed by a single space and a value"
        ));
    };
    let mut fields = tail.split(' ');
    let value = match fields.next() {
        Some(value) => value,
        None => return Err(format!("line {line_no}: metric '{name}' missing value")),
    };
    if !is_valid_number_token(value) {
        return Err(format!(
            "line {line_no}: metric '{name}' has non-numeric value '{value}'"
        ));
    }
    if let Some(timestamp) = fields.next() {
        if timestamp.parse::<i64>().is_err() {
            return Err(format!(
                "line {line_no}: metric '{name}' has invalid timestamp '{timestamp}'"
            ));
        }
        if fields.next().is_some() {
            return Err(format!(
                "line {line_no}: metric '{name}' has trailing fields"
            ));
        }
    }
    Ok(())
}

/// Consume an optional label set and return the remaining text.
fn skip_label_set<'a>(rest: &'a str, line_no: usize) -> Result<&'a str, String> {
    if !rest.starts_with('{') {
        return Ok(rest);
    }
    let mut in_quotes = false;
    let mut escaped = false;
    let mut close = None;
    for (index, ch) in rest.char_indices() {
        if index == 0 {
            continue;
        }
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '}' {
            close = Some(index);
            break;
        }
    }
    let Some(close_index) = close else {
        return Err(format!("line {line_no}: unterminated label set"));
    };
    validate_label_set(&rest[1..close_index], line_no)?;
    Ok(&rest[close_index + 1..])
}

/// Validate the comma-separated `name="value"` content of a label set.
fn validate_label_set(labels: &str, line_no: usize) -> Result<(), String> {
    if labels.is_empty() {
        return Ok(());
    }
    let mut rest = labels;
    loop {
        let name_end = match rest.find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')) {
            Some(index) => index,
            None => rest.len(),
        };
        let name = &rest[..name_end];
        if !is_valid_label_name(name) {
            return Err(format!("line {line_no}: invalid label name '{name}'"));
        }
        rest = &rest[name_end..];
        let Some(after_eq) = rest.strip_prefix('=') else {
            return Err(format!("line {line_no}: label '{name}' missing '='"));
        };
        let Some(after_quote) = after_eq.strip_prefix('"') else {
            return Err(format!(
                "line {line_no}: label '{name}' value must be quoted"
            ));
        };
        let mut escaped = false;
        let mut value_end = None;
        for (index, ch) in after_quote.char_indices() {
            if escaped {
                match ch {
                    '\\' | '"' | 'n' => escaped = false,
                    _ => {
                        return Err(format!(
                            "line {line_no}: invalid escape '\\{ch}' in label '{name}'"
                        ));
                    }
                }
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                value_end = Some(index);
                break;
            }
        }
        let Some(end) = value_end else {
            return Err(format!(
                "line {line_no}: unterminated value for label '{name}'"
            ));
        };
        rest = &after_quote[end + 1..];
        if rest.is_empty() {
            return Ok(());
        }
        let Some(after_comma) = rest.strip_prefix(',') else {
            return Err(format!("line {line_no}: labels must be comma separated"));
        };
        rest = after_comma;
        if rest.is_empty() {
            return Err(format!("line {line_no}: trailing comma in label set"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEMP_METRIC: &str = "wright_host_peak_temperature_celsius";

    fn sample_input() -> SovereignMetricsInput {
        SovereignMetricsInput {
            host_mem_total_mib: 23_000,
            host_mem_avail_mib: 15_000,
            host_avg_cpu_mhz: 2_400,
            host_peak_temp_millic: 84_250,
            konektika_stage_num: 7,
            konektika_operations: 1_234_567,
            konektika_memories: 4_321,
            konektika_connections: 42,
            konektika_progress_bps: 9_999,
            konektika_gateway_online: true,
            konektika_governance_online: true,
            tensa_shm_available: true,
            tensa_monitors_active: 41,
            tensa_peak_severity: 3,
            countersign_entries: 777,
            decoy_high_critical: 0,
            nii_high_critical: 2,
            wheatml_ready: true,
            manta_ray_ready: true,
            saasdex_online: true,
            audit_chain_valid: true,
            airgap_offline: true,
        }
    }

    fn validated_count(body: &str) -> usize {
        match validate_openmetrics_text(body) {
            Ok(count) => count,
            Err(error) => {
                assert!(false, "expected valid OpenMetrics, got error: {error}");
                0
            }
        }
    }

    fn assert_rejected(body: &str) {
        assert!(
            validate_openmetrics_text(body).is_err(),
            "validator must reject: {body:?}"
        );
    }

    fn sample_line(export: &OpenMetricsExport, name: &str) -> String {
        for line in export.body.lines() {
            if line.starts_with(name) && line.as_bytes().get(name.len()) == Some(&b' ') {
                return line.to_string();
            }
        }
        assert!(false, "missing sample line for {name}");
        String::new()
    }

    fn temperature_value(millic: i32) -> String {
        let mut input = sample_input();
        input.host_peak_temp_millic = millic;
        let export = format_openmetrics_text(&input);
        let line = sample_line(&export, TEMP_METRIC);
        match line.strip_prefix(&format!("{TEMP_METRIC} ")) {
            Some(value) => value.to_string(),
            None => String::new(),
        }
    }

    #[test]
    fn formats_gauge_family_with_help_type_and_sample() {
        let export = format_openmetrics_text(&sample_input());
        let expected = "# HELP wright_host_memory_total_mib Total host memory in mebibytes.\n# TYPE wright_host_memory_total_mib gauge\nwright_host_memory_total_mib 23000\n";
        assert!(
            export.body.contains(expected),
            "missing gauge family in: {}",
            export.body
        );
    }

    #[test]
    fn formats_counter_family_with_total_sample_suffix() {
        let export = format_openmetrics_text(&sample_input());
        assert!(
            export
                .body
                .contains("# TYPE wright_konektika_operations counter\n"),
            "counter family must be declared without the _total suffix"
        );
        assert!(
            export
                .body
                .contains("wright_konektika_operations_total 1234567\n"),
            "counter sample must carry the _total suffix"
        );
    }

    #[test]
    fn terminates_with_single_eof_line() {
        let export = format_openmetrics_text(&sample_input());
        assert!(export.body.ends_with("# EOF\n"));
        assert_eq!(export.body.matches("# EOF").count(), 1);
        assert!(!export.body.contains('\r'));
    }

    #[test]
    fn metric_line_count_matches_validated_sample_count() {
        let export = format_openmetrics_text(&sample_input());
        assert_eq!(export.metric_lines, 23);
        assert_eq!(validated_count(&export.body), export.metric_lines);
    }

    #[test]
    fn metric_lines_counts_only_samples() {
        let export = format_openmetrics_text(&sample_input());
        let samples = export
            .body
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .count();
        assert_eq!(samples, export.metric_lines);
    }

    #[test]
    fn temperature_negative_sub_degree_is_integer_exact() {
        assert_eq!(temperature_value(-500), "-0.500");
    }

    #[test]
    fn temperature_positive_is_integer_exact() {
        assert_eq!(temperature_value(84_250), "84.250");
    }

    #[test]
    fn temperature_zero_is_integer_exact() {
        assert_eq!(temperature_value(0), "0.000");
    }

    #[test]
    fn temperature_negative_whole_degrees_is_integer_exact() {
        assert_eq!(temperature_value(-84_250), "-84.250");
    }

    #[test]
    fn temperature_negative_one_millidegree_keeps_sign() {
        assert_eq!(temperature_value(-1), "-0.001");
    }

    #[test]
    fn boolean_flags_encode_as_one_and_zero() {
        let mut input = sample_input();
        input.airgap_offline = false;
        input.saasdex_online = true;
        input.audit_chain_valid = false;
        input.konektika_gateway_online = false;
        let export = format_openmetrics_text(&input);
        assert_eq!(
            sample_line(&export, "wright_airgap_offline"),
            "wright_airgap_offline 0"
        );
        assert_eq!(
            sample_line(&export, "wright_saasdex_online"),
            "wright_saasdex_online 1"
        );
        assert_eq!(
            sample_line(&export, "wright_audit_chain_valid"),
            "wright_audit_chain_valid 0"
        );
        assert_eq!(
            sample_line(&export, "wright_konektika_gateway_online"),
            "wright_konektika_gateway_online 0"
        );
    }

    #[test]
    fn export_is_deterministic() {
        let input = sample_input();
        let first = format_openmetrics_text(&input);
        let second = format_openmetrics_text(&input);
        assert_eq!(first.body, second.body);
        assert_eq!(first.export_blake3, second.export_blake3);
        assert_eq!(first.metric_lines, second.metric_lines);
    }

    #[test]
    fn export_hash_is_64_lowercase_hex_chars() {
        let export = format_openmetrics_text(&sample_input());
        assert_eq!(export.export_blake3.len(), 64);
        for ch in export.export_blake3.chars() {
            assert!(ch.is_ascii_hexdigit(), "non-hex character {ch:?}");
            assert!(!ch.is_ascii_uppercase(), "uppercase hex character {ch:?}");
        }
        assert_eq!(
            export.export_blake3,
            crate::vcs::blake3_hex(export.body.as_bytes())
        );
    }

    #[test]
    fn export_hash_changes_on_every_boolean_flip() {
        let base = sample_input();
        let baseline = format_openmetrics_text(&base);
        let flips: [fn(&mut SovereignMetricsInput); 8] = [
            |input| input.konektika_gateway_online = !input.konektika_gateway_online,
            |input| input.konektika_governance_online = !input.konektika_governance_online,
            |input| input.tensa_shm_available = !input.tensa_shm_available,
            |input| input.wheatml_ready = !input.wheatml_ready,
            |input| input.manta_ray_ready = !input.manta_ray_ready,
            |input| input.saasdex_online = !input.saasdex_online,
            |input| input.audit_chain_valid = !input.audit_chain_valid,
            |input| input.airgap_offline = !input.airgap_offline,
        ];
        for flip in flips {
            let mut flipped = base.clone();
            flip(&mut flipped);
            let export = format_openmetrics_text(&flipped);
            assert_ne!(
                export.export_blake3, baseline.export_blake3,
                "hash must change when a flag flips"
            );
        }
    }

    #[test]
    fn export_hash_changes_on_numeric_flip() {
        let base = sample_input();
        let baseline = format_openmetrics_text(&base);
        let mut flipped = base.clone();
        flipped.konektika_operations += 1;
        assert_ne!(
            format_openmetrics_text(&flipped).export_blake3,
            baseline.export_blake3
        );
    }

    #[test]
    fn validator_accepts_formatted_output() {
        let export = format_openmetrics_text(&sample_input());
        assert_eq!(validated_count(&export.body), export.metric_lines);
    }

    #[test]
    fn validator_rejects_empty_document() {
        assert_rejected("");
    }

    #[test]
    fn validator_rejects_missing_eof() {
        assert_rejected("# TYPE wright_probe gauge\nwright_probe 1\n");
    }

    #[test]
    fn validator_rejects_invalid_metric_name() {
        assert_rejected("# TYPE 1wright gauge\n1wright 1\n# EOF\n");
    }

    #[test]
    fn validator_rejects_non_numeric_value() {
        assert_rejected("# TYPE wright_probe gauge\nwright_probe not-a-number\n# EOF\n");
    }

    #[test]
    fn validator_rejects_missing_type_header() {
        assert_rejected("wright_probe 1\n# EOF\n");
    }

    #[test]
    fn validator_rejects_counter_sample_without_counter_type() {
        assert_rejected("# TYPE wright_probe gauge\nwright_probe_total 1\n# EOF\n");
    }

    #[test]
    fn validator_accepts_counter_family_mapping() {
        let body = "# TYPE wright_probe counter\nwright_probe_total 1\n# EOF\n";
        assert_eq!(validated_count(body), 1);
    }

    #[test]
    fn validator_rejects_blank_line() {
        assert_rejected("# TYPE wright_probe gauge\n\nwright_probe 1\n# EOF\n");
    }

    #[test]
    fn validator_rejects_unknown_type() {
        assert_rejected("# TYPE wright_probe thermostat\nwright_probe 1\n# EOF\n");
    }

    #[test]
    fn label_values_escape_backslash_quote_and_newline() {
        assert_eq!(escape_label_value("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn validator_accepts_escaped_label_values() {
        let body = "# TYPE wright_probe gauge\nwright_probe{path=\"a\\\\b\\\"c\\nd\"} 1\n# EOF\n";
        assert_eq!(validated_count(body), 1);
    }

    #[test]
    fn validator_rejects_invalid_label_escape() {
        assert_rejected("# TYPE wright_probe gauge\nwright_probe{path=\"a\\qb\"} 1\n# EOF\n");
    }

    #[test]
    fn every_sample_is_integer_except_temperature() {
        let export = format_openmetrics_text(&sample_input());
        for line in export.body.lines() {
            if line.starts_with('#') {
                continue;
            }
            let name = match line.split(' ').next() {
                Some(name) => name,
                None => continue,
            };
            let value = match line.rsplit(' ').next() {
                Some(value) => value,
                None => continue,
            };
            if name.starts_with(TEMP_METRIC) {
                assert!(value.contains('.'), "temperature must be an exact decimal");
            } else {
                assert!(!value.contains('.'), "unexpected float in {line:?}");
            }
        }
    }
}
