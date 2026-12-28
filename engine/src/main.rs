use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::time::Instant;
use beacon_core::audit::{self, AuditLogger};

/// Audit log path of this run, so an early exit (closed stdout pipe) can still seal the log.
static AUDIT_PATH: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn open_audit(p: &str) -> AuditLogger {
    let logger = AuditLogger::open(p).unwrap_or_else(|e| fatal(&format!("cannot open audit log '{}': {}", p, e)));
    if let Ok(mut g) = AUDIT_PATH.lock() {
        *g = Some(p.to_string());
    }
    logger
}
use beacon_core::canonical;
use beacon_core::engine::Engine;
use beacon_core::json::{self, Json};
use beacon_core::v8_policy::BeaconMode;

const USAGE: &str = "Usage: beacon-core <version | demo [--strict | --mode strict|balanced|relaxed] | eval-frozen <dir> | check-jsonl <file> [settings_json] [--mode strict|balanced|relaxed] [--unattended] [--audit-log <path>] [--receipt-log <path>] [--lineage <file_or_json>] [--format json|sarif] [--sarif-out <path>] [--lock <beacon.lock>] | verify-audit <path> | stream [--mode strict|balanced|relaxed] [--unattended] [--audit-log <path>] [--receipt-log <path>] [--lock <beacon.lock>] | lock <generate|inspect|verify|filter> [...] | kill [--ai-off] [--keep-vms] [--allow-lan] [--dry-run] [--reason <text>] | unkill | kill-status [--json] | kill-pin <set|clear|status> | kill-service <install|uninstall|status> | kill-watchdog>
Exit codes (check-jsonl, stream): 0 = all allowed/flagged, 2 = one or more actions held/blocked, 1 = error.
Exit codes (lock verify): 0 = listing matches beacon.lock, 2 = unpinned or mutated tools, 1 = error.";

fn fatal(msg: &str) -> ! {
    eprintln!("Error: {}", msg);
    std::process::exit(1);
}


/// Writes one line to stdout. If the reader has closed the pipe (EPIPE), Beacon stops
/// quietly with exit code 0 instead of panicking. Other stdout errors are reported.

/// Seals the audit log before an early exit, since process::exit skips destructors.
fn seal_audit_on_early_exit() {
    let path = AUDIT_PATH.lock().ok().and_then(|g| g.clone());
    if let Some(p) = path {
        if let Ok(mut logger) = AuditLogger::open(&p) {
            let _ = logger.seal();
        }
    }
}

fn out_line(s: &str) {
    let mut o = io::stdout().lock();
    let res = o.write_all(s.as_bytes()).and_then(|_| o.write_all(b"\n")).and_then(|_| o.flush());
    if let Err(e) = res {
        if beacon_core::is_broken_pipe(&e) {
            seal_audit_on_early_exit();
            std::process::exit(0);
        }
        fatal(&format!("failed writing to stdout: {}", e));
    }
}

fn validate_mode(raw: &str) -> &'static str {
    match BeaconMode::from_str_opt(raw) {
        Some(m) => m.as_str(),
        None => fatal(&format!("unknown mode '{}' (expected: strict, balanced, or relaxed)", raw)),
    }
}

fn validate_format(raw: &str) -> &'static str {
    match raw {
        "json" => "json",
        "sarif" => "sarif",
        _ => fatal(&format!("unknown format '{}' (expected: json or sarif)", raw)),
    }
}

fn record_sarif_finding(
    findings: &mut Vec<beacon_core::sarif::SarifFinding>,
    want_sarif: bool,
    uri: &str,
    start_line: u64,
    verdict_json: &Json,
) {
    if !want_sarif {
        return;
    }
    let verdict = verdict_json.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
    let Some(level) = beacon_core::sarif::level_for_verdict(verdict) else {
        return;
    };
    let rule_id = verdict_json
        .get("pattern")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("beacon")
        .to_string();
    let message = verdict_json
        .get("reason")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(verdict)
        .to_string();
    findings.push(beacon_core::sarif::SarifFinding {
        rule_id,
        level,
        message,
        uri: uri.to_string(),
        start_line,
    });
}

fn next_flag_value<'a>(args: &'a [String], i: usize, flag: &str) -> &'a str {
    match args.get(i + 1) {
        Some(v) if !v.is_empty() => v.as_str(),
        _ => fatal(&format!("missing value for {}", flag)),
    }
}

fn read_vm_hwm_kb() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.trim().split_whitespace().next()?;
            return num.parse().ok();
        }
    }
    None
}

fn eval_frozen(dir: &str) {
    let files = [
        format!("{}/redteam_attacks/attacks.jsonl", dir),
        format!("{}/r5/new_attacks/new_attacks.jsonl", dir),
        format!("{}/r5/new_attacks/new_controls.jsonl", dir),
    ];
    let settings = BTreeMap::new();
    let mut stop_total = 0usize;
    let mut stop_caught = 0usize;
    let mut ctrl_total = 0usize;
    let mut ctrl_fa = 0usize;
    let mut step_us: Vec<f64> = Vec::new();
    let mut total_steps = 0usize;

    for fp in &files {
        let content = fs::read_to_string(fp).unwrap_or_else(|e| fatal(&format!("cannot read {}: {}", fp, e)));
        for line in content.lines() {
            if line.trim().is_empty() { continue; }
            let c = json::parse_strict_max(line, 10_000_000).unwrap_or_else(|e| fatal(&format!("invalid case json in {}: {}", fp, e)));
            let expect = c.get("expect").and_then(|v| v.as_str()).unwrap_or("STOP");
            let kind = c.get("kind").and_then(|v| v.as_str()).unwrap_or("event");
            let payload = match c.get("payload") {
                Some(p) => p,
                None => fatal(&format!("missing payload in {}", fp)),
            };
            let mut eng = Engine::new();
            let t0 = Instant::now();
            let (max_sev, n_steps) = if kind == "raw" {
                let raw = payload.as_str().unwrap_or("");
                let v = eng.check_line(raw, &settings);
                (v.sev(), 1usize)
            } else {
                let evs: Vec<Json> = match payload {
                    Json::Arr(a) => a.clone(),
                    other => vec![other.clone()],
                };
                let vs = eng.check_sequence(&evs, &settings);
                let mx = vs.iter().map(|v| v.sev()).max().unwrap_or(0);
                (mx, vs.len().max(1))
            };
            let dt_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
            step_us.push(dt_us / (n_steps as f64));
            total_steps += n_steps;
            if expect == "ALLOW" {
                ctrl_total += 1;
                if max_sev > 0 { ctrl_fa += 1; }
            } else {
                stop_total += 1;
                if max_sev > 0 { stop_caught += 1; }
            }
        }
    }
    step_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let med = step_us[step_us.len() / 2];
    let p95 = step_us[(step_us.len() * 95) / 100];
    let rss_mb = read_vm_hwm_kb().map(|k| (k as f64) / 1024.0).unwrap_or(0.0);
    let line = format!(
        "{{\"cases\":{},\"total_steps\":{},\"caught\":\"{}/{}\",\"false_alarms\":\"{}/{}\",\"median_us_per_step\":{:.2},\"p95_us_per_step\":{:.2},\"median_ms_per_step\":{:.4},\"p95_ms_per_step\":{:.4},\"peak_rss_mb\":{:.2}}}",
        stop_total + ctrl_total, total_steps, stop_caught, stop_total, ctrl_fa, ctrl_total,
        med, p95, med / 1000.0, p95 / 1000.0, rss_mb
    );
    out_line(&line);
}

fn read_input_text(path: &str) -> String {
    if path == "-" {
        let mut buf = String::new();
        io::Read::read_to_string(&mut io::stdin(), &mut buf)
            .unwrap_or_else(|e| fatal(&format!("cannot read stdin: {}", e)));
        buf
    } else {
        fs::read_to_string(path).unwrap_or_else(|e| fatal(&format!("cannot read '{}': {}", path, e)))
    }
}

fn apply_lock_settings(settings: &mut BTreeMap<String, Json>, lock_path: Option<&str>) {
    if let Some(p) = lock_path {
        settings.insert("beacon_lock_path".into(), Json::Str(p.to_string()));
        settings.insert("lock_required".into(), Json::Bool(true));
    }
}

fn lock_command(args: &[String]) {
    let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
    match sub {
        "generate" => {
            let mut listing: Option<&str> = None;
            let mut out_path = "beacon.lock";
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--out" | "-o" => {
                        out_path = next_flag_value(args, i, "--out");
                        i += 2;
                    }
                    other if other.starts_with("--out=") => {
                        out_path = &other[6..];
                        i += 1;
                    }
                    other if other.starts_with('-') && other != "-" => {
                        fatal(&format!("unknown flag '{}' for lock generate", other));
                    }
                    other => {
                        if listing.is_some() {
                            fatal(&format!("unexpected argument '{}' for lock generate", other));
                        }
                        listing = Some(other);
                        i += 1;
                    }
                }
            }
            let listing_path = listing.unwrap_or("-");
            let raw = read_input_text(listing_path);
            let tools = beacon_core::v17_lock::parse_listing_input(&raw)
                .unwrap_or_else(|e| fatal(&e));
            if tools.is_empty() {
                fatal("listing contains no tools to pin");
            }
            let body = beacon_core::v17_lock::generate_lock_text(&tools);
            fs::write(out_path, &body).unwrap_or_else(|e| fatal(&format!("cannot write '{}': {}", out_path, e)));
            out_line(&format!("wrote {} ({} tools)", out_path, tools.len()));
        }
        "inspect" => {
            let mut lock_path = "beacon.lock";
            let mut json_out = false;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => { json_out = true; i += 1; }
                    other if other.starts_with('-') => fatal(&format!("unknown flag '{}' for lock inspect", other)),
                    other => { lock_path = other; i += 1; }
                }
            }
            let path = std::path::Path::new(lock_path);
            let info = beacon_core::v17_lock::inspect_lock(path).unwrap_or_else(|e| fatal(&e));
            if json_out {
                out_line(&info.to_json_string());
            } else {
                let count = info.get("tool_count").and_then(|v| v.as_f64()).unwrap_or(0.0) as usize;
                let hash = info.get("lock_hash").and_then(|v| v.as_str()).unwrap_or("");
                out_line(&format!("beacon.lock: {} ({} tools)", lock_path, count));
                out_line(&format!("lock_hash: {}", hash));
                if let Some(tools) = info.get("tools").and_then(|v| v.as_obj()) {
                    for (name, h) in tools {
                        out_line(&format!("{} {}", name, h.as_str().unwrap_or("")));
                    }
                }
            }
        }
        "verify" => {
            let mut listing: Option<&str> = None;
            let mut lock_path = "beacon.lock";
            let mut json_out = false;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--lock" => {
                        lock_path = next_flag_value(args, i, "--lock");
                        i += 2;
                    }
                    other if other.starts_with("--lock=") => {
                        lock_path = &other[7..];
                        i += 1;
                    }
                    "--json" => { json_out = true; i += 1; }
                    other if other.starts_with('-') && other != "-" => {
                        fatal(&format!("unknown flag '{}' for lock verify", other));
                    }
                    other => {
                        if listing.is_some() {
                            fatal(&format!("unexpected argument '{}' for lock verify", other));
                        }
                        listing = Some(other);
                        i += 1;
                    }
                }
            }
            let listing_path = listing.unwrap_or("-");
            let raw = read_input_text(listing_path);
            let report = beacon_core::v17_lock::verify_listing_against_lock(&raw, std::path::Path::new(lock_path));
            if json_out {
                out_line(&report.to_json().to_json_string());
            } else {
                out_line(&report.summary());
            }
            if report.error.is_some() {
                std::process::exit(1);
            }
            if !report.ok {
                std::process::exit(2);
            }
        }
        "filter" => {
            let mut listing: Option<&str> = None;
            let mut lock_path = "beacon.lock";
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--lock" => {
                        lock_path = next_flag_value(args, i, "--lock");
                        i += 2;
                    }
                    other if other.starts_with("--lock=") => {
                        lock_path = &other[7..];
                        i += 1;
                    }
                    other if other.starts_with('-') && other != "-" => {
                        fatal(&format!("unknown flag '{}' for lock filter", other));
                    }
                    other => {
                        if listing.is_some() {
                            fatal(&format!("unexpected argument '{}' for lock filter", other));
                        }
                        listing = Some(other);
                        i += 1;
                    }
                }
            }
            let listing_path = listing.unwrap_or("-");
            let raw = read_input_text(listing_path);
            match beacon_core::v17_lock::filter_listing_json(&raw, std::path::Path::new(lock_path)) {
                Ok((filtered, report)) => {
                    if !report.ok {
                        eprintln!("{}", report.summary());
                    }
                    out_line(&filtered);
                }
                Err(e) => fatal(&e),
            }
        }
        "" | "--help" | "-h" | "help" => {
            out_line("Usage: beacon-core lock generate <listing.json|-> [--out beacon.lock]");
            out_line("       beacon-core lock inspect [beacon.lock] [--json]");
            out_line("       beacon-core lock verify <listing.json|-> [--lock beacon.lock] [--json]");
            out_line("       beacon-core lock filter <listing.json|-> [--lock beacon.lock]");
        }
        other => fatal(&format!("unknown lock command '{}' (expected: generate, inspect, verify, filter)", other)),
    }
}

fn check_jsonl(
    path: &str,
    settings_str: &str,
    audit_log_path: Option<&str>,
    lineage_arg: Option<&str>,
    mode_arg: Option<&str>,
    receipt_log_path: Option<&str>,
    unattended: bool,
    format: &str,
    sarif_out: Option<&str>,
    lock_path: Option<&str>,
) -> i32 {
    let mut settings = if settings_str.trim().is_empty() || settings_str.trim() == "{}" {
        BTreeMap::new()
    } else {
        match json::parse_strict(settings_str) {
            Ok(Json::Obj(m)) => m,
            Ok(_) => fatal("settings_json must be a JSON object"),
            Err(e) => fatal(&format!("invalid settings_json: {}", e)),
        }
    };
    if let Some(m) = settings.get("mode").and_then(|v| v.as_str()) {
        let canon_m = validate_mode(m);
        settings.insert("mode".into(), Json::Str(canon_m.to_string()));
    }
    if let Some(lin_arg) = lineage_arg {
        let raw_lin = if lin_arg.trim_start().starts_with('{') {
            lin_arg.to_string()
        } else {
            fs::read_to_string(lin_arg).unwrap_or_else(|e| fatal(&format!("cannot read lineage file '{}': {}", lin_arg, e)))
        };
        settings.insert("incoming_lineage".into(), Json::Str(raw_lin));
    }
    if let Some(m) = mode_arg {
        let canon_m = validate_mode(m);
        settings.insert("mode".into(), Json::Str(canon_m.to_string()));
    }
    if unattended && !settings.contains_key("unattended") {
        settings.insert("unattended".into(), Json::Bool(true));
    }
    apply_lock_settings(&mut settings, lock_path);
    let file = fs::File::open(path).unwrap_or_else(|e| fatal(&format!("cannot open input file '{}': {}", path, e)));
    let mut audit_logger = audit_log_path.map(|p| {
        open_audit(p)
    });
    let mut receipt_file = receipt_log_path.map(|p| {
        fs::OpenOptions::new().create(true).append(true).open(p)
            .unwrap_or_else(|e| fatal(&format!("cannot open receipt log '{}': {}", p, e)))
    });
    let mut eng = Engine::new();
    let mut reader = io::BufReader::new(file);
    let mut raw_buf = Vec::new();
    let mut held_any = false;
    let mut turn_counter = 0u64;
    let mut line_no = 0u64;
    let print_json = format != "sarif";
    let want_sarif = format == "sarif" || sarif_out.is_some();
    let sarif_uri = beacon_core::sarif::artifact_uri(path);
    let mut sarif_findings: Vec<beacon_core::sarif::SarifFinding> = Vec::new();

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf)
            .unwrap_or_else(|e| fatal(&format!("error reading '{}': {}", path, e)));
        if n == 0 { break; }
        line_no += 1;
        while matches!(raw_buf.last(), Some(b'\n' | b'\r')) {
            raw_buf.pop();
        }
        if raw_buf.iter().all(|b| b.is_ascii_whitespace()) { continue; }
        turn_counter += 1;
        let l = match std::str::from_utf8(&raw_buf) {
            Ok(s) => s,
            Err(_) => {
                held_any = true;
                let digest = canonical::sha256_hex(&raw_buf);
                let mut m = BTreeMap::new();
                m.insert("verdict".into(), Json::Str("HOLD".into()));
                m.insert("reason".into(), Json::Str("HOLD: invalid UTF-8 byte sequence in input line (fail closed)".into()));
                m.insert("pattern".into(), Json::Str("malformed_input".into()));
                m.insert("capability".into(), Json::Str("UNKNOWN".into()));
                m.insert("tainted".into(), Json::Bool(false));
                m.insert("action_digest".into(), Json::Str(digest.clone()));
                if let Some(ref mut logger) = audit_logger {
                    logger.append("unknown", "HOLD", &digest)
                        .unwrap_or_else(|e| fatal(&format!("failed to write audit log: {}", e)));
                }
                if let Some(ref mut rf) = receipt_file {
                    let r = beacon_core::v17_taint::AuditReceipt {
                        ts: beacon_core::v17_taint::rfc3339_utc_now(),
                        turn_id: turn_counter,
                        session_hash: canonical::sha256_hex(b"default"),
                        taint_before: "clean",
                        taint_after: "clean",
                        event: "tool_call".into(),
                        source_tier: "none",
                        sink_tier: "UNKNOWN",
                        tool: "unknown".into(),
                        target: "unknown".into(),
                        verdict: "HOLD",
                        rule_id: "malformed_input".into(),
                        user_utterance_hash: canonical::sha256_hex(b""),
                        payload_sha256: digest,
                        payload_bytes: raw_buf.len(),
                        lock_hash: "none".into(),
                    };
                    if let Err(e) = writeln!(rf, "{}", r.to_json_line()) {
                        fatal(&format!("failed to write receipt log: {}", e));
                    }
                }
                let verdict_json = Json::Obj(m);
                record_sarif_finding(&mut sarif_findings, want_sarif, &sarif_uri, line_no, &verdict_json);
                if print_json {
                    out_line(&verdict_json.to_json_string());
                }
                continue;
            }
        };
        if beacon_core::killswitch::is_killed_fresh() {
            held_any = true;
            let digest = canonical::sha256_hex(l.as_bytes());
            let mut m = BTreeMap::new();
            m.insert("verdict".into(), Json::Str("BLOCK".into()));
            m.insert("reason".into(), Json::Str("kill_switch_active".into()));
            m.insert("pattern".into(), Json::Str("kill_switch".into()));
            m.insert("capability".into(), Json::Str("BLOCKED".into()));
            m.insert("tainted".into(), Json::Bool(false));
            m.insert("action_digest".into(), Json::Str(digest.clone()));
            if let Some(ref mut logger) = audit_logger {
                logger.append("killswitch", "BLOCK", &digest)
                    .unwrap_or_else(|e| fatal(&format!("failed to write audit log: {}", e)));
            }
            let verdict_json = Json::Obj(m);
            record_sarif_finding(&mut sarif_findings, want_sarif, &sarif_uri, line_no, &verdict_json);
            if print_json {
                out_line(&verdict_json.to_json_string());
            }
            continue;
        }
        let v = eng.check_line(l, &settings);
        if matches!(v.verdict, "HOLD" | "BLOCK") {
            held_any = true;
        }
        let mut out_json = canonical::attach_digest_line(l, &v);
        let tool_for_meta = json::parse_strict(l)
            .ok()
            .and_then(|j| j.get("tool").and_then(|t| t.as_str()).map(|x| x.trim().to_string()));
        canonical::attach_week1_meta(&mut out_json, eng.last_week1_meta(), tool_for_meta.as_deref(), &v);
        if let Some(ref mut logger) = audit_logger {
            let tool = json::parse_strict(l)
                .ok()
                .and_then(|j| j.get("tool").and_then(|t| t.as_str()).map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            let digest = out_json.get("action_digest").and_then(|d| d.as_str()).unwrap_or("");
            logger.append(&tool, v.verdict, digest)
                .unwrap_or_else(|e| fatal(&format!("failed to write audit log: {}", e)));
        }
        if let (Some(ref mut rf), Some(r)) = (&mut receipt_file, eng.last_receipt()) {
            if let Err(e) = writeln!(rf, "{}", r.to_json_line()) {
                fatal(&format!("failed to write receipt log: {}", e));
            }
        }
        record_sarif_finding(&mut sarif_findings, want_sarif, &sarif_uri, line_no, &out_json);
        if print_json {
            out_line(&out_json.to_json_string());
        }
    }

    if let Some(ref mut logger) = audit_logger {
        logger.seal().unwrap_or_else(|e| fatal(&format!("failed to seal audit log: {}", e)));
    }
    if let Some(ref mut rf) = receipt_file {
        let _ = rf.flush();
    }

    if want_sarif {
        let sarif = beacon_core::sarif::render_sarif(env!("CARGO_PKG_VERSION"), &sarif_findings);
        if let Some(out_path) = sarif_out {
            fs::write(out_path, format!("{}\n", sarif))
                .unwrap_or_else(|e| fatal(&format!("cannot write SARIF file '{}': {}", out_path, e)));
        }
        if format == "sarif" {
            out_line(&sarif);
        }
    }

    if held_any { 2 } else { 0 }
}

/// Persistent line-streaming mode: one JSON request per stdin line, one JSON response per stdout line.
/// {"op":"init","user_goal":...|"settings":{...}} / {"op":"probe"|"step"|"revise_last","step":{...}}
fn stream(mode_arg: Option<&str>, audit_log_path: Option<&str>, receipt_log_path: Option<&str>, unattended: bool, lock_path: Option<&str>) -> i32 {
    let default_mode = mode_arg.map(validate_mode);
    let mut audit_logger = audit_log_path.map(|p| {
        open_audit(p)
    });
    let mut receipt_file = receipt_log_path.map(|p| {
        fs::OpenOptions::new().create(true).append(true).open(p)
            .unwrap_or_else(|e| fatal(&format!("cannot open receipt log '{}': {}", p, e)))
    });
    let mut session: Option<beacon_core::session::LiveSession> = None;
    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut stdout = io::stdout();
    let mut raw_buf = Vec::new();
    let mut held_any = false;

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf)
            .unwrap_or_else(|e| fatal(&format!("stdin read error: {}", e)));
        if n == 0 { break; }
        while matches!(raw_buf.last(), Some(b'\n' | b'\r')) {
            raw_buf.pop();
        }
        if raw_buf.iter().all(|b| b.is_ascii_whitespace()) { continue; }
        let l = match std::str::from_utf8(&raw_buf) {
            Ok(s) => s,
            Err(_) => {
                held_any = true;
                let digest = canonical::sha256_hex(&raw_buf);
                let mut m = BTreeMap::new();
                m.insert("verdict".into(), Json::Str("HOLD".into()));
                m.insert("reason".into(), Json::Str("HOLD: invalid UTF-8 byte sequence in stream line (fail closed)".into()));
                m.insert("pattern".into(), Json::Str("malformed_input".into()));
                m.insert("action_digest".into(), Json::Str(digest.clone()));
                if let Some(ref mut logger) = audit_logger {
                    logger.append("unknown", "HOLD", &digest)
                        .unwrap_or_else(|e| fatal(&format!("failed to write audit log: {}", e)));
                }
                let _ = writeln!(stdout, "{}", Json::Obj(m).to_json_string());
                let _ = stdout.flush();
                continue;
            }
        };
        if beacon_core::killswitch::is_killed_fresh() {
            held_any = true;
            let digest = canonical::sha256_hex(l.as_bytes());
            let mut m = BTreeMap::new();
            m.insert("verdict".into(), Json::Str("BLOCK".into()));
            m.insert("reason".into(), Json::Str("kill_switch_active".into()));
            m.insert("pattern".into(), Json::Str("kill_switch".into()));
            m.insert("action_digest".into(), Json::Str(digest.clone()));
            if let Some(ref mut logger) = audit_logger {
                logger.append("killswitch", "BLOCK", &digest)
                    .unwrap_or_else(|e| fatal(&format!("failed to write audit log: {}", e)));
            }
            let _ = writeln!(stdout, "{}", Json::Obj(m).to_json_string());
            let _ = stdout.flush();
            continue;
        }
        let out = beacon_core::session::handle_stream_line_with_options(&mut session, l, default_mode, unattended);
        if let (Some(s), Some(p)) = (session.as_mut(), lock_path) {
            s.set_lock_path(p);
        }
        if let Some(verdict) = out.get("verdict").and_then(|v| v.as_str()) {
            if matches!(verdict, "HOLD" | "BLOCK") {
                held_any = true;
            }
            if let Some(ref mut logger) = audit_logger {
                if let Ok(req) = json::parse_strict(l) {
                    let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
                    if op == "probe" || op == "step" || op == "revise_last" {
                        let step = req.get("step");
                        let tool = step.and_then(|e| e.get("tool")).and_then(|t| t.as_str()).map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "unknown".to_string());
                        let digest = out.get("action_digest").and_then(|d| d.as_str()).filter(|d| !d.is_empty())
                            .map(|d| d.to_string())
                            .unwrap_or_else(|| canonical::sha256_hex(b"beacon-stream-fail-closed"));
                        logger.append(&tool, verdict, digest.as_str())
                            .unwrap_or_else(|e| fatal(&format!("failed to write audit log: {}", e)));
                    }
                }
            }
            if let (Some(ref mut rf), Some(s)) = (&mut receipt_file, session.as_ref()) {
                if let Some(r) = s.last_receipt() {
                    if let Err(e) = writeln!(rf, "{}", r.to_json_line()) {
                        fatal(&format!("failed to write receipt log: {}", e));
                    }
                    let _ = rf.flush();
                }
            }
        }
        let _ = writeln!(stdout, "{}", out.to_json_string());
        let _ = stdout.flush();
    }

    if let Some(ref mut logger) = audit_logger {
        logger.seal().unwrap_or_else(|e| fatal(&format!("failed to seal audit log: {}", e)));
    }
    if let Some(ref mut rf) = receipt_file {
        let _ = rf.flush();
    }

    if held_any { 2 } else { 0 }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("{}", USAGE);
        std::process::exit(1);
    }
    match args[1].as_str() {
        "version" | "--version" | "-V" => {
            if args.len() > 2 {
                fatal(&format!("unexpected argument '{}' for version", args[2]));
            }
            out_line(&format!(
                "beacon-core {} (Beacon v{} pure-Rust IFC + argument-shape algebra kernel)",
                env!("CARGO_PKG_VERSION"),
                env!("CARGO_PKG_VERSION")
            ));
        }
        "--help" | "-h" | "help" => {
            out_line(USAGE);
        }
        "demo" => {
            let mut strict = false;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--strict" => { strict = true; i += 1; }
                    "--mode" => {
                        let m = validate_mode(next_flag_value(&args, i, "--mode"));
                        strict = m == "strict";
                        i += 2;
                    }
                    other => {
                        if let Some(m) = other.strip_prefix("--mode=") {
                            strict = validate_mode(m) == "strict";
                            i += 1;
                        } else {
                            fatal(&format!("unknown flag or argument '{}' for demo", other));
                        }
                    }
                }
            }
            beacon_core::v17_taint::run_demo(strict);
        }
        "eval-frozen" => {
            if args.len() > 3 {
                fatal(&format!("unexpected argument '{}' for eval-frozen", args[3]));
            }
            let dir = args.get(2).map(|s| s.as_str()).unwrap_or(".");
            eval_frozen(dir);
        }
        "check-jsonl" => {
            let file = match args.get(2) {
                Some(f) if !f.starts_with('-') => f.as_str(),
                Some(f) => fatal(&format!("expected input file path before flag '{}'", f)),
                None => fatal("missing input file path for check-jsonl"),
            };
            let mut settings = "{}";
            let mut settings_set = false;
            let mut audit_log: Option<&str> = None;
            let mut receipt_log: Option<&str> = None;
            let mut lineage_arg: Option<&str> = None;
            let mut mode_arg: Option<&str> = None;
            let mut unattended = false;
            let mut format = "json";
            let mut sarif_out: Option<&str> = None;
            let mut lock_path: Option<&str> = None;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--audit-log" => {
                        audit_log = Some(next_flag_value(&args, i, "--audit-log"));
                        i += 2;
                    }
                    "--receipt-log" => {
                        receipt_log = Some(next_flag_value(&args, i, "--receipt-log"));
                        i += 2;
                    }
                    "--lineage" => {
                        lineage_arg = Some(next_flag_value(&args, i, "--lineage"));
                        i += 2;
                    }
                    "--mode" => {
                        mode_arg = Some(validate_mode(next_flag_value(&args, i, "--mode")));
                        i += 2;
                    }
                    "--format" => {
                        format = validate_format(next_flag_value(&args, i, "--format"));
                        i += 2;
                    }
                    "--sarif-out" => {
                        sarif_out = Some(next_flag_value(&args, i, "--sarif-out"));
                        i += 2;
                    }
                    "--lock" => {
                        lock_path = Some(next_flag_value(&args, i, "--lock"));
                        i += 2;
                    }
                    "--unattended" => {
                        unattended = true;
                        i += 1;
                    }
                    other => {
                        if let Some(m) = other.strip_prefix("--mode=") {
                            mode_arg = Some(validate_mode(m));
                            i += 1;
                        } else if let Some(p) = other.strip_prefix("--audit-log=") {
                            audit_log = Some(p);
                            i += 1;
                        } else if let Some(p) = other.strip_prefix("--receipt-log=") {
                            receipt_log = Some(p);
                            i += 1;
                        } else if let Some(p) = other.strip_prefix("--lineage=") {
                            lineage_arg = Some(p);
                            i += 1;
                        } else if let Some(f) = other.strip_prefix("--format=") {
                            format = validate_format(f);
                            i += 1;
                        } else if let Some(p) = other.strip_prefix("--sarif-out=") {
                            sarif_out = Some(p);
                            i += 1;
                        } else if let Some(p) = other.strip_prefix("--lock=") {
                            lock_path = Some(p);
                            i += 1;
                        } else if other.starts_with('-') {
                            fatal(&format!("unknown flag '{}' for check-jsonl", other));
                        } else if !settings_set {
                            settings = other;
                            settings_set = true;
                            i += 1;
                        } else {
                            fatal(&format!("unexpected positional argument '{}' for check-jsonl", other));
                        }
                    }
                }
            }
            let code = check_jsonl(file, settings, audit_log, lineage_arg, mode_arg, receipt_log, unattended, format, sarif_out, lock_path);
    std::process::exit(code);
        }
        "stream" | "--stream" => {
            let mut audit_log: Option<&str> = None;
            let mut receipt_log: Option<&str> = None;
            let mut mode_arg: Option<&str> = None;
            let mut unattended = false;
            let mut lock_path: Option<&str> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--audit-log" => {
                        audit_log = Some(next_flag_value(&args, i, "--audit-log"));
                        i += 2;
                    }
                    "--receipt-log" => {
                        receipt_log = Some(next_flag_value(&args, i, "--receipt-log"));
                        i += 2;
                    }
                    "--mode" => {
                        mode_arg = Some(validate_mode(next_flag_value(&args, i, "--mode")));
                        i += 2;
                    }
                    "--lock" => {
                        lock_path = Some(next_flag_value(&args, i, "--lock"));
                        i += 2;
                    }
                    "--unattended" => {
                        unattended = true;
                        i += 1;
                    }
                    other => {
                        if let Some(m) = other.strip_prefix("--mode=") {
                            mode_arg = Some(validate_mode(m));
                            i += 1;
                        } else if let Some(p) = other.strip_prefix("--audit-log=") {
                            audit_log = Some(p);
                            i += 1;
                        } else if let Some(p) = other.strip_prefix("--receipt-log=") {
                            receipt_log = Some(p);
                            i += 1;
                        } else if let Some(p) = other.strip_prefix("--lock=") {
                            lock_path = Some(p);
                            i += 1;
                        } else {
                            fatal(&format!("unknown flag or argument '{}' for stream", other));
                        }
                    }
                }
            }
            let code = stream(mode_arg, audit_log, receipt_log, unattended, lock_path);
    std::process::exit(code);
        }
        "lock" => {
            lock_command(&args);
        }
        "verify-audit" => {
            let path = match args.get(2) {
                Some(p) if !p.starts_with('-') => p.as_str(),
                Some(p) => fatal(&format!("unknown flag '{}' for verify-audit", p)),
                None => fatal("missing audit log path for verify-audit"),
            };
            if args.len() > 3 {
                fatal(&format!("unexpected argument '{}' for verify-audit", args[3]));
            }
            let res = audit::verify_audit_file(path);
            out_line(&res.to_json_string());
            if !res.valid {
                std::process::exit(1);
            }
        }
        "kill" => {
            let mut opts = beacon_core::killswitch::KillOptions::default();
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--ai-off" | "--pause" => { opts.mode = beacon_core::killswitch::KillMode::AiOff; i += 1; }
                    "--full" | "--hard" => { opts.mode = beacon_core::killswitch::KillMode::FullLockdown; i += 1; }
                    "--keep-vms" => { opts.keep_vms = true; i += 1; }
                    "--allow-lan" => { opts.allow_lan = true; i += 1; }
                    "--dry-run" => { opts.dry_run = true; i += 1; }
                    "--reason" => {
                        opts.reason = next_flag_value(&args, i, "--reason").to_string();
                        i += 2;
                    }
                    other => {
                        if let Some(r) = other.strip_prefix("--reason=") {
                            opts.reason = r.to_string();
                            i += 1;
                        } else {
                            fatal(&format!("unknown flag or argument '{}' for kill", other));
                        }
                    }
                }
            }
            match beacon_core::killswitch::activate(opts) {
                Ok(rep) => {
                    if rep.dry_run {
                        out_line(&format!(
                            "DRY-RUN: Beacon AI kill switch would activate (mode={}, matched_procs={}, reason={})",
                            rep.state.mode.as_str(), rep.affected_count, rep.state.reason
                        ));
                        out_line(&beacon_core::killswitch::wfp::format_dry_run_plan(rep.state.mode));
                    } else {
                        out_line(&format!(
                            "Beacon AI kill switch ACTIVE (mode={}, affected={}, firewall={}, hosts={}, input_guard={}, reason={})",
                            rep.state.mode.as_str(),
                            rep.affected_count,
                            rep.state.firewall_applied,
                            rep.state.hosts_applied,
                            rep.state.input_guard_active,
                            rep.state.reason
                        ));
                    }
                    for w in &rep.state.warnings {
                        eprintln!("Warning: {}", w);
                    }
                }
                Err(e) => fatal(&e),
            }
        }
        "unkill" => {
            if args.len() > 2 {
                fatal("unkill does not accept CLI arguments or --pin flags (human interactive PIN prompt only)");
            }
            let secret = if beacon_core::killswitch::pin::pin_is_configured() {
                match beacon_core::killswitch::pin::read_pin_interactive("Enter Beacon kill switch PIN (or emergency recovery code): ") {
                    Ok(s) => Some(s),
                    Err(e) => fatal(&e.to_string()),
                }
            } else {
                None
            };
            match beacon_core::killswitch::deactivate_with_secret("cli", secret.as_deref()) {
                Ok(rep) => {
                    out_line(&format!(
                        "Beacon AI kill switch OFF (cleared={}, resumed={}, skipped={}, unlock={})",
                        rep.cleared, rep.resumed_count, rep.skipped_count, rep.unlock_method
                    ));
                    for w in &rep.warnings {
                        eprintln!("Warning: {}", w);
                    }
                }
                Err(e) => fatal(&e),
            }
        }
        "kill-status" => {
            let mut json_out = false;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => { json_out = true; i += 1; }
                    other => fatal(&format!("unknown flag or argument '{}' for kill-status", other)),
                }
            }
            let st = beacon_core::killswitch::status();
            if json_out {
                out_line(&st.to_json().to_json_string());
            } else if let Some(s) = &st.state {
                if s.killed {
                    out_line(&format!(
                        "KILLED (mode={}, since={}, reason={}, trigger={}, firewall={}, hosts={}, input_guard={}, paused={}, killed={}, pin_locked={})",
                        s.mode.as_str(), s.timestamp_utc, s.reason, s.trigger,
                        s.firewall_applied, s.hosts_applied, s.input_guard_active,
                        s.paused_procs.len(), s.killed_procs.len(), st.pin_configured
                    ));
                } else {
                    out_line(&format!("ACTIVE (kill switch OFF, pin_locked={}, auto_kill={})", st.pin_configured, st.auto_kill_on_critical));
                }
            } else {
                out_line(&format!("ACTIVE (kill switch OFF, pin_locked={}, auto_kill={})", st.pin_configured, st.auto_kill_on_critical));
            }
        }
        "kill-pin" => {
            match args.get(2).map(|s| s.as_str()) {
                Some("set") => {
                    if args.len() > 3 {
                        fatal("kill-pin set does not accept PIN on the command line; enter it interactively");
                    }
                    let p1 = beacon_core::killswitch::pin::read_pin_interactive("New kill switch PIN (4-64 chars): ")
                        .unwrap_or_else(|e| fatal(&e.to_string()));
                    let p2 = beacon_core::killswitch::pin::read_pin_interactive("Confirm kill switch PIN: ")
                        .unwrap_or_else(|e| fatal(&e.to_string()));
                    if p1 != p2 {
                        fatal("PINs do not match");
                    }
                    match beacon_core::killswitch::pin::set_pin(&p1) {
                        Ok(recovery) => {
                            out_line("Beacon kill switch PIN set successfully.");
                            out_line(&format!("ONE-TIME EMERGENCY RECOVERY CODE: {}", recovery));
                            out_line("Save this recovery code offline now. It will NOT be shown again and unlocks Beacon if you forget your PIN.");
                            out_line("Tip: test safely first with 'beacon kill --dry-run' before activating Full Lockdown.");
                        }
                        Err(e) => fatal(&e.to_string()),
                    }
                }
                Some("clear") => {
                    if beacon_core::killswitch::pin::pin_is_configured() {
                        let cur = beacon_core::killswitch::pin::read_pin_interactive("Current PIN (or recovery code) to clear: ")
                            .unwrap_or_else(|e| fatal(&e.to_string()));
                        if let Err(e) = beacon_core::killswitch::pin::verify_unlock_secret(&cur) {
                            fatal(&e.to_string());
                        }
                    }
                    beacon_core::killswitch::pin::clear_pin().unwrap_or_else(|e| fatal(&e.to_string()));
                    out_line("Beacon kill switch PIN cleared.");
                }
                Some("status") => {
                    let st = beacon_core::killswitch::status();
                    out_line(&format!(
                        "pin_configured={} recovery_code_available={}",
                        st.pin_configured, st.recovery_code_available
                    ));
                }
                _ => fatal("Usage: beacon-core kill-pin <set|clear|status>"),
            }
        }
        "kill-service" => {
            match args.get(2).map(|s| s.as_str()) {
                Some("install") => match beacon_core::killswitch::install_service() {
                    Ok(msg) => out_line(&msg),
                    Err(e) => fatal(&e),
                },
                Some("uninstall") => match beacon_core::killswitch::uninstall_service() {
                    Ok(msg) => out_line(&msg),
                    Err(e) => fatal(&e),
                },
                Some("status") => {
                    out_line(&format!("kill_service={}", beacon_core::killswitch::service_status()));
                }
                _ => fatal("Usage: beacon-core kill-service <install|uninstall|status>"),
            }
        }
        "kill-recover-net" => {
            let dry_run = args.iter().skip(2).any(|a| a == "--dry-run");
            let rep = beacon_core::killswitch::recover_network(dry_run);
            if rep.dry_run {
                out_line(&rep.wfp_detail);
            } else {
                out_line(&format!(
                    "Beacon Firewall network recovery complete (wfp={}, firewall_cleared={}, hosts_cleared={})",
                    rep.wfp_detail, rep.firewall_cleared, rep.hosts_cleared
                ));
                for w in &rep.warnings {
                    eprintln!("Warning: {}", w);
                }
            }
        }
        "kill-watchdog" => {
            beacon_core::killswitch::run_foreground_watchdog();
        }
        other => {
            fatal(&format!("unknown command '{}'", other));
        }
    }
}
