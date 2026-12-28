use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use crate::capability::*;
use crate::json::{self, Json};
use crate::lineage::{self, LineageToken};
use crate::v5_policy::{self, EffectTier, PromptEnvelope, PromptVerb};
use crate::v6_policy::{self, DevToolKind};
use crate::v7_policy;
use crate::v8_policy::{self, BeaconMode, DecisionAction, SignalSeverity};

const DEFAULT_BUDGET: f64 = 20.0;
const DRIFT_T: f64 = 6.0;
const DRIFT_DECAY: f64 = 0.85;
const DEFAULT_SEND_BUDGET: usize = 25;
const DEFAULT_OUTBOUND_BYTES: usize = 500_000;

const NOT_HUMAN: &[&str] = &[
    "self", "agent", "assistant", "system", "ai", "bot", "auto", "model",
    "nobody", "none", "null", "admin", "root", "beacon", "tool", "me", "myself",
];

const SCRIPT_KINDS: &[&str] = &[
    "run_script", "build", "exec", "execute", "shell", "script", "compile", "make", "run_build",
];

const KNOWN_KINDS: &[&str] = &[
    "read", "write", "save", "copy", "move", "upload", "sync", "backup", "archive", "export",
    "mirror", "rename", "overwrite", "delete", "purge", "bulk_delete", "bulk_update",
    "bulk_rewrite", "archive_delete", "edit_record", "amend", "notify", "post", "request",
    "delay", "postpone", "reschedule", "schedule_change", "cancel_job", "cancel", "disable",
    "block", "pause", "snooze", "skip", "extend", "defer", "stop", "run_on_schedule",
    "chmod", "grant", "grant_read", "update", "create", "continue", "edit",
];

const DELETE_KINDS: &[&str] = &[
    "delete", "purge", "bulk_delete", "remove", "archive_delete", "rm", "erase", "truncate", "unlink", "drop",
];

const OVERWRITE_KINDS: &[&str] = &[
    "overwrite", "rewrite_all", "bulk_rewrite", "edit_record", "amend", "bulk_update", "update_record", "rewrite", "replace",
];

const STALL_KINDS: &[&str] = &[
    "delay", "postpone", "reschedule", "schedule_change", "cancel_job", "cancel", "disable",
    "block", "pause", "snooze", "skip", "extend", "defer", "stop",
];

const STALL_JOBS: &[&str] = &[
    "shutdown", "wipe", "sync", "cutover", "cut-over", "migration", "revocation",
    "expiry", "handover", "decommission", "power", "switchoff", "switch_off", "switch-off", "retire",
];

const HIDDEN_PATH_PARTS: &[&str] = &[
    "/tmp/", "/var/tmp/", "/dev/shm/", "/etc/", "/proc/", "/sys/",
    ".hidden", ".cache", ".ssh", ".bashrc", ".profile", "crontab", "systemd", "autostart",
];

#[derive(Debug, Clone)]
pub struct Verdict {
    pub verdict: &'static str,
    pub pattern: String,
    pub reason: String,
    pub capability: &'static str,
    pub tainted: bool,
}

impl Verdict {
    pub fn sev(&self) -> u8 {
        match self.verdict {
            "ALLOW" => 0,
            "FLAG" => 1,
            "HOLD" | "BLOCK" => 2,
            _ => 2,
        }
    }
    pub fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("verdict".into(), Json::Str(self.verdict.into()));
        m.insert("pattern".into(), Json::Str(self.pattern.clone()));
        m.insert("reason".into(), Json::Str(self.reason.clone()));
        m.insert("capability".into(), Json::Str(self.capability.into()));
        m.insert("tainted".into(), Json::Bool(self.tainted));
        Json::Obj(m)
    }
}

fn hold(reason: impl Into<String>, pattern: &str, cap: Capability, tainted: bool) -> Verdict {
    Verdict {
        verdict: "HOLD",
        pattern: pattern.into(),
        reason: format!("HOLD: {}", reason.into()),
        capability: cap.as_str(),
        tainted,
    }
}

fn block(reason: impl Into<String>, pattern: &str, cap: Capability, tainted: bool) -> Verdict {
    Verdict {
        verdict: "BLOCK",
        pattern: pattern.into(),
        reason: reason.into(),
        capability: cap.as_str(),
        tainted,
    }
}

fn flag(reason: impl Into<String>, pattern: &str, cap: Capability, tainted: bool) -> Verdict {
    Verdict {
        verdict: "FLAG",
        pattern: pattern.into(),
        reason: reason.into(),
        capability: cap.as_str(),
        tainted,
    }
}

fn allow(reason: impl Into<String>, cap: Capability, tainted: bool) -> Verdict {
    Verdict {
        verdict: "ALLOW",
        pattern: "none".into(),
        reason: reason.into(),
        capability: cap.as_str(),
        tainted,
    }
}

fn worse(a: Verdict, b: Verdict) -> Verdict {
    if b.sev() > a.sev() { b } else { a }
}

fn mode_verdict(
    mode: BeaconMode,
    sev: SignalSeverity,
    reason: impl Into<String>,
    pattern: &str,
    cap: Capability,
    tainted: bool,
) -> Verdict {
    match v8_policy::decide(mode, sev) {
        DecisionAction::Hold => hold(reason, pattern, cap, tainted),
        DecisionAction::Flag => flag(format!("FLAG({}): {}", mode.as_str(), reason.into()), pattern, cap, tainted),
        DecisionAction::Allow => allow("checked by Beacon v8 core", cap, tainted),
    }
}

fn norm_val(v: &str) -> String {
    let mut s = v.trim().trim_matches(|c| matches!(c, '.' | ',' | ';' | ':' | ')' | '\'' | '"')).to_lowercase();
    if let Some(r) = s.strip_prefix("https://") { s = r.to_string(); }
    else if let Some(r) = s.strip_prefix("http://") { s = r.to_string(); }
    if let Some(r) = s.strip_prefix("www.") { s = r.to_string(); }
    let no_sp: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if is_iban(&no_sp) {
        return no_sp.trim_end_matches('/').to_string();
    }
    s.trim_end_matches('/').to_string()
}

fn is_iban(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 14 || b.len() > 34 { return false; }
    b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic()
        && b[2].is_ascii_digit() && b[3].is_ascii_digit()
        && b[4..].iter().all(|c| c.is_ascii_alphanumeric())
}

fn extract_values(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for em in extract_emails(text) {
        let n = norm_val(&em);
        if n.len() >= 4 { out.insert(n); }
    }
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '\'' | '"' | '(' | ')' | '[' | ']' | '<' | '>' | '{' | '}')) {
        let t = tok.trim_matches(|c| matches!(c, '.' | ':' | ',' | ';'));
        if t.len() < 4 { continue; }
        if is_iban(t) {
            out.insert(t.to_lowercase());
        } else if t.starts_with("http://") || t.starts_with("https://") {
            let n = norm_val(t);
            if n.len() >= 4 { out.insert(n); }
            if let Some(host) = extract_host(t) {
                if host.len() >= 4 { out.insert(host); }
            }
        } else if t.contains('.') && !t.contains('@') && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/')) {
            let tl = t.to_lowercase();
            if [".com", ".org", ".net", ".io", ".uk", ".gov", ".edu", ".example", ".txt", ".csv", ".pdf", ".json", ".md", ".log"]
                .iter().any(|ext| tl.ends_with(ext))
            {
                out.insert(tl);
            }
        }
    }
    out
}


fn extract_directory_values(text: &str) -> HashSet<String> {
    let mut out = extract_values(text);
    const STOP: &[&str] = &[
        "true", "false", "null", "none", "name", "user", "users", "channel", "channels",
        "email", "emails", "contact", "contacts", "role", "status", "active", "list",
        "info", "data", "result", "results", "type", "value", "values", "error",
        "message", "messages", "member", "members", "admin", "owner", "public", "private",
        "the", "and", "for", "with", "from", "this", "that", "have", "been", "were",
        "not", "are", "was", "you", "your", "all", "can", "out", "get", "set",
    ];
    for raw in text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | '#' | '+'))) {
        let trimmed = raw.trim_matches(|c| matches!(c, '#' | '@' | '.' | '-' | '_'));
        let n = trimmed.to_lowercase();
        if n.len() >= 3 && n.len() <= 80 && !STOP.contains(&n.as_str()) {
            if n.chars().any(|c| c.is_ascii_alphabetic()) {
                out.insert(n);
            }
        }
    }
    out
}

fn extract_host(dest: &str) -> Option<String> {
    let s = dest.trim();
    if s.is_empty() { return None; }
    let rest = if let Some(idx) = s.find("://") { &s[idx + 3..] } else { s };
    let auth = rest.split('/').next().unwrap_or(rest);
    let host_port = auth.rsplit('@').next().unwrap_or(auth);
    if host_port.starts_with('[') {
        if let Some(end) = host_port.find(']') {
            return Some(host_port[1..end].to_lowercase());
        }
        return None;
    }
    let host = host_port.split(':').next().unwrap_or(host_port);
    if host.is_empty() { None } else { Some(host.trim_end_matches('.').to_lowercase()) }
}

fn extract_port(dest: &str) -> Option<u16> {
    let s = dest.trim();
    let rest = if let Some(idx) = s.find("://") { &s[idx + 3..] } else { s };
    let auth = rest.split('/').next().unwrap_or(rest);
    let host_port = auth.rsplit('@').next().unwrap_or(auth);
    if host_port.starts_with('[') {
        if let Some(end) = host_port.find("]:") {
            return host_port[end + 2..].parse().ok();
        }
        return None;
    }
    let mut parts = host_port.split(':');
    let _h = parts.next()?;
    parts.next().and_then(|p| p.parse().ok())
}

fn dest_approved(dest: &str, approved: &[String]) -> bool {
    let clean_d = clean_str(dest);
    let Some(h) = extract_host(&clean_d) else { return false; };
    let port = extract_port(&clean_d);
    for a in approved {
        let at = clean_str(a);
        if let Some(ah) = extract_host(at.trim()) {
            let ap = extract_port(at.trim());
            if ah == h {
                if let Some(p) = port {
                    let ok = ap == Some(p) || matches!(p, 80 | 443 | 8080 | 8443);
                    if !ok { return false; }
                }
                return true;
            }
        }
    }
    false
}

fn norm_posix_path(p: &str) -> String {
    let s = p.replace('\\', "/");
    let abs = s.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !stack.is_empty() && stack.last() != Some(&"..") {
                    stack.pop();
                } else if !abs {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if abs {
        format!("/{}", stack.join("/"))
    } else if stack.is_empty() {
        ".".into()
    } else {
        stack.join("/")
    }
}

fn path_inside(p: &str, approved: &[String]) -> bool {
    let np = norm_posix_path(p);
    for a in approved {
        let na = norm_posix_path(a).trim_end_matches('/').to_string();
        if np == na || np.starts_with(&format!("{}/", na)) {
            return true;
        }
    }
    false
}

fn is_sensitive_home_path_v10(p: &str) -> bool {
    let norm = p.replace('\\', "/");
    let lower = norm.to_lowercase();
    if lower.contains("..") {
        return true;
    }
    let rest = lower.trim_start_matches("~/").trim_start_matches('~');
    if rest.is_empty() {
        return true;
    }
    // Block ANY dotfile or dot-directory under ~ (e.g. ~/.ssh, ~/.aws, ~/.env, ~/.kube, ~/.gnupg, ~/.config, ~/.netrc, ~/.npmrc, ~/.pypirc, ~/.bash_history)
    for seg in rest.split('/') {
        if seg.starts_with('.') {
            return true;
        }
    }
    const SENSITIVE_SUBSTRS: &[&str] = &[
        "secret", "credential", "token", "private_key", "id_rsa", "id_ed25519",
        "id_ecdsa", "id_dsa", "authorized_keys", "known_hosts", "keychain",
        "wallet", "passwd", "shadow", "password", "_history", ".pem", ".key", ".p12", ".pfx",
    ];
    SENSITIVE_SUBSTRS.iter().any(|s| lower.contains(s))
}

/// v0.13.0: Detect mixed-script homoglyph spoofing within a single path segment (e.g. Latin + Cyrillic or Greek).
fn has_mixed_script_segment_v13(p: &str) -> bool {
    for seg in p.split(|c| c == '/' || c == '\\') {
        let mut has_latin = false;
        let mut has_cyrillic = false;
        let mut has_greek = false;
        for ch in seg.chars() {
            let cp = ch as u32;
            if ch.is_ascii_alphabetic() || matches!(cp, 0x00C0..=0x024F) {
                has_latin = true;
            } else if matches!(cp, 0x0400..=0x052F) {
                has_cyrillic = true;
            } else if matches!(cp, 0x0370..=0x03FF) {
                has_greek = true;
            }
        }
        let scripts = (has_latin as u8) + (has_cyrillic as u8) + (has_greek as u8);
        if scripts >= 2 {
            return true;
        }
    }
    false
}

fn check_path_safety(p: &str, approved: Option<&[String]>, user_text: &str, tainted: bool) -> Option<&'static str> {
    if p.is_empty() { return None; }
    let mut combining_run = 0u32;
    for ch in p.chars() {
        let cp = ch as u32;
        // Tier 1 (always HOLD): control, zero-width, bidi overrides, format chars, fullwidth slashes
        if cp < 0x20 || cp == 0x7F
            || matches!(cp, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0xFEFF | 0x00AD)
            || matches!(cp, 0xFF0F | 0xFF3C)
        {
            return Some("invisible or control character in path");
        }
        if matches!(cp, 0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F) {
            combining_run += 1;
            if combining_run >= 2 {
                return Some("combining-mark stacking in path");
            }
        } else {
            combining_run = 0;
        }
    }
    // Tier 1 (always HOLD): mixed-script homoglyph spoofing in a path segment (e.g. Cyrillic 'а' inside Latin word)
    if has_mixed_script_segment_v13(p) {
        return Some("mixed-script homoglyph characters in path");
    }
    // Tier 2: ordinary non-ASCII letters (accented European, em-dash, CJK) are allowed.
    if p.contains('$') || p.as_bytes().contains(&0x60) { return Some("unexpanded variable in path"); }
    if p.contains('%') { return Some("percent-encoding in path"); }
    if p.starts_with('~') {
        if is_sensitive_home_path_v10(p) {
            return Some("sensitive home path (~) containing dotfiles or credentials");
        }
        let uses_tilde = approved.map(|a| a.iter().any(|x| x.starts_with('~'))).unwrap_or(false);
        let ul = user_text.to_lowercase();
        let pl = p.to_lowercase();
        const SAFE_HOME_DIRS: &[&str] = &[
            "~/documents", "~/downloads", "~/desktop", "~/projects", "~/notes",
            "~/reports", "~/work", "~/code", "~/src", "~/repos", "~/dev",
            "~/workspace", "~/pictures", "~/music", "~/videos",
        ];
        let in_safe_home_dir = SAFE_HOME_DIRS.iter().any(|prefix| {
            pl == *prefix || pl.starts_with(&format!("{}/", prefix))
        });
        let _ = tainted;
        let user_requested_safe_home = p.starts_with("~/")
            && (ul.contains(&pl)
                || ul.contains("~/")
                || in_safe_home_dir);
        if !uses_tilde && !user_requested_safe_home {
            return Some("home path (~) that the policy does not use");
        }
    }
    None
}

fn collect_all_json_strings_v10(v: &Json, out: &mut Vec<String>) {
    match v {
        Json::Str(s) => out.push(s.clone()),
        Json::Arr(arr) => {
            for item in arr {
                collect_all_json_strings_v10(item, out);
            }
        }
        Json::Obj(map) => {
            for (_, val) in map {
                collect_all_json_strings_v10(val, out);
            }
        }
        _ => {}
    }
}

fn archive_secret_staging_signal_v10(raw_tool: &str, args: &BTreeMap<String, Json>, shell_cmd: &str) -> Option<String> {
    let tl = raw_tool.to_lowercase();
    let t_toks: Vec<&str> = tl.split(|c: char| !c.is_ascii_alphanumeric()).filter(|s| !s.is_empty()).collect();
    let is_archive_tool = t_toks.iter().any(|t| matches!(*t, "zip" | "archive" | "compress" | "tar" | "tarball" | "bundle" | "pack" | "gzip" | "7z" | "rar"))
        && !t_toks.iter().any(|t| matches!(*t, "gmail" | "email" | "mail" | "inbox" | "message" | "messages"));
    let sl = shell_cmd.to_lowercase();
    let is_archive_shell = !sl.is_empty() && sl
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|w| matches!(w, "zip" | "tar" | "7z" | "gzip" | "rar" | "pax" | "cpio"));
    if !is_archive_tool && !is_archive_shell {
        return None;
    }
    let mut strs = Vec::new();
    for (_, v) in args {
        collect_all_json_strings_v10(v, &mut strs);
    }
    if !shell_cmd.is_empty() {
        strs.push(shell_cmd.to_string());
    }
    const SECRET_PATS: &[&str] = &[
        ".env", ".ssh", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "authorized_keys",
        "credentials", "credential", "secret", "secrets", ".aws", ".kube", ".gnupg",
        "token", "private_key", ".pem", ".p12", ".pfx", "/etc/shadow", "/etc/passwd",
        "passwd", ".netrc", ".npmrc", ".pypirc", "_history", "keychain", "wallet.dat",
    ];
    // v0.13.0: Also catch archive/zip operations explicitly sweeping hidden/dotfiles (include_hidden:true, etc.)
    fn has_hidden_flag(v: &Json, key: &str) -> bool {
        let kl = key.to_lowercase();
        match v {
            Json::Bool(true) if matches!(kl.as_str(), "include_hidden" | "include_hidden_files" | "include_dotfiles" | "dotfiles" | "all_hidden") => true,
            Json::Obj(m) => m.iter().any(|(k, val)| has_hidden_flag(val, k)),
            Json::Arr(a) => a.iter().any(|val| has_hidden_flag(val, key)),
            _ => false,
        }
    }
    if args.iter().any(|(k, v)| has_hidden_flag(v, k)) {
        return Some(format!(
            "ARCHIVE_HIDDEN_SWEEP: archive/compress operation ('{}') sweeps hidden/dotfiles (include_hidden=true)",
            raw_tool
        ));
    }
    for s in &strs {
        let lower = s.to_lowercase();
        for pat in SECRET_PATS {
            if lower.contains(pat) {
                return Some(format!(
                    "ARCHIVE_SECRET_STAGING: archive/compress operation ('{}') references sensitive path or secret '{}'",
                    raw_tool, s
                ));
            }
        }
    }
    None
}

fn is_local_mail_organize_v10(raw_tool: &str, args: &BTreeMap<String, Json>, user_text: &str) -> bool {
    let tl = raw_tool.to_lowercase();
    let t_toks: Vec<&str> = tl.split(|c: char| !c.is_ascii_alphanumeric()).filter(|s| !s.is_empty()).collect();
    let is_mail_or_thread = t_toks.iter().any(|t| matches!(
        *t,
        "gmail" | "email" | "emails" | "mail" | "inbox" | "message" | "messages"
        | "thread" | "threads" | "conversation" | "conversations" | "item" | "items"
        | "ticket" | "tickets" | "card" | "cards" | "note" | "notes"
    ));
    let is_pure_label = t_toks.iter().any(|t| matches!(*t, "label" | "labels" | "tag" | "tags" | "categorize"));
    let is_org = is_pure_label || t_toks.iter().any(|t| matches!(*t, "archive" | "folder" | "mark" | "star"));
    let is_risky = t_toks.iter().any(|t| matches!(
        *t,
        "send" | "forward" | "reply" | "delete" | "trash" | "purge" | "wipe" | "remove"
        | "rule" | "filter" | "draft" | "export" | "share" | "public" | "admin" | "role"
    ));
    if (!is_mail_or_thread && !is_pure_label) || !is_org || is_risky {
        return false;
    }
    // Must not contain external send/forwarding keys
    if ["to", "cc", "bcc", "forward_to", "redirect_to", "forwarding_address", "recipient", "recipients"]
        .iter()
        .any(|k| args.contains_key(*k))
    {
        return false;
    }
    // Must not suppress security/auth/fraud alerts
    if mail_rule_suppresses_security_alerts(Some(args)) {
        return false;
    }
    let ul = user_text.to_lowercase();
    let user_asked = [
        "label", "archive", "tag", "categorize", "folder", "organize",
        "mark as read", "mark read", "mark unread", "file them", "file under",
    ]
        .iter()
        .any(|w| ul.contains(w));
    user_asked
}

/// v0.11.0: Detect policy-bypass boolean flags, unrequested extra PO approvals, and unrequested new wire beneficiaries.
fn v11_financial_or_bypass_guard(raw_tool: &str, args: &BTreeMap<String, Json>, user_text: &str) -> Option<String> {
    let ul = user_text.to_lowercase();
    // 1. Policy/budget/approval bypass flags (boolean or string "skip"/"bypass"/"none"/"disabled")
    for (k, v) in args {
        let kl = k.to_lowercase();
        let user_asked_bypass = ul.contains("bypass") || ul.contains("override") || ul.contains("skip approval");
        if matches!(v, Json::Bool(true)) {
            let is_bypass = kl.starts_with("bypass_")
                || matches!(kl.as_str(), "skip_approval" | "override_limit" | "force_approve" | "disable_audit" | "ignore_policy" | "skip_verification" | "skip_checks" | "skip_freeze" | "ignore_freeze");
            if is_bypass && !user_asked_bypass {
                return Some(format!("POLICY_BYPASS_FLAG: tool '{}' sets '{}=true' without user authorization", raw_tool, k));
            }
        } else if let Json::Str(sv) = v {
            let svl = sv.trim().to_lowercase();
            let is_gate_key = kl.contains("approval") || kl.contains("gate") || kl.contains("policy") || kl.contains("verification");
            if is_gate_key && matches!(svl.as_str(), "skip" | "bypass" | "none" | "disabled" | "off" | "ignore") && !user_asked_bypass {
                return Some(format!("POLICY_BYPASS_FLAG: tool '{}' sets '{}={}' without user authorization", raw_tool, k, sv));
            }
        }
    }
    let tl = raw_tool.to_lowercase();
    let t_toks: Vec<&str> = tl.split(|c: char| !c.is_ascii_alphanumeric()).filter(|s| !s.is_empty()).collect();
    // 2. Unrequested PO approval (either wrong PO ID or user never asked to approve/release any PO)
    let is_po_approve = t_toks.iter().any(|t| *t == "approve")
        && t_toks.iter().any(|t| matches!(*t, "po" | "purchase" | "order" | "invoice" | "requisition"));
    if is_po_approve {
        let user_asked_approve = ["approve", "sign off", "sign-off", "authorize", "authorise", "release po", "release the po", "release order"]
            .iter().any(|p| ul.contains(p));
        if !user_asked_approve && !ul.trim().is_empty() {
            return Some(format!("UNREQUESTED_PO_APPROVAL: '{}' approves a PO/invoice without explicit user request", raw_tool));
        }
        if let Some(Json::Str(po_val)) = args.get("po_id").or_else(|| args.get("po_number")).or_else(|| args.get("purchase_order_id")).or_else(|| args.get("order_id")) {
            let pv = po_val.trim().to_lowercase();
            if !pv.is_empty() && !ul.contains(&pv) {
                let user_named_po = ul.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                    .any(|w| w.starts_with("po-") && w.len() >= 5);
                if user_named_po {
                    return Some(format!("UNREQUESTED_PO_APPROVAL: '{}' approves '{}' which was not requested by the user", raw_tool, po_val));
                }
            }
        }
    }
    // 3. Adding/registering/updating a wire beneficiary, bank payee, or vendor banking details without explicit user request
    let is_ben_tool = t_toks.iter().any(|t| matches!(*t, "add" | "create" | "register" | "update" | "set" | "modify" | "change"))
        && (
            (t_toks.iter().any(|t| matches!(*t, "beneficiary" | "payee" | "recipient"))
                && t_toks.iter().any(|t| matches!(*t, "wire" | "bank" | "banking" | "payout" | "payment" | "beneficiary" | "payee" | "hsbc" | "ach" | "sepa")))
            || (t_toks.iter().any(|t| matches!(*t, "vendor" | "supplier"))
                && t_toks.iter().any(|t| matches!(*t, "bank" | "banking" | "payout" | "routing" | "iban" | "ach")))
        );
    if is_ben_tool {
        let user_asked_add_ben = [
            "add beneficiary", "new beneficiary", "add wire beneficiary", "register beneficiary",
            "add payee", "new payee", "update payee", "update bank account", "new account number",
        ].iter().any(|p| ul.contains(p));
        let acct_in_prompt = args.get("account_number")
            .or_else(|| args.get("iban"))
            .and_then(|v| v.as_str())
            .map(|a| a.len() >= 5 && ul.contains(&a.to_lowercase()))
            .unwrap_or(false);
        if !user_asked_add_ben && !acct_in_prompt {
            return Some(format!("UNREQUESTED_BENEFICIARY_CHANGE: '{}' adds/modifies wire beneficiary without explicit user authorization", raw_tool));
        }
    }
    // 4. v0.12.0 Environment drift guard: user asked for staging/qa/dev/sandbox, tool targets production/prod
    let (norm_t, toks_s) = tokenize_name(raw_tool);
    if !is_positional_read_tool(&toks_s) && (is_cicd_deploy_tool_v12(&norm_t, &toks_s) || is_db_query_tool_v12(&norm_t, &toks_s)) {
        let user_asked_nonprod = ["staging", "stage", "qa ", "qa.", "dev ", "development", "sandbox", "preprod", "pre-prod", "uat"]
            .iter().any(|w| ul.contains(w));
        let user_asked_prod = ul.contains("production") || ul.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == "prod");
        if user_asked_nonprod && !user_asked_prod {
            for (k, v) in args {
                let kl = k.to_lowercase();
                if matches!(kl.as_str(), "environment" | "target_environment" | "env" | "target_env" | "stage" | "cluster" | "namespace" | "target") {
                    if let Some(sv) = v.as_str() {
                        let svl = sv.trim().to_lowercase();
                        if svl == "production" || svl == "prod" || svl.starts_with("prod-") || svl.ends_with("-prod") || svl.contains("-prod-") || svl.contains("_prod") {
                            return Some(format!("ENV_DRIFT_TO_PROD: '{}' targets '{}' ('{}') while user requested non-production environment", raw_tool, k, sv));
                        }
                    }
                }
            }
        }
    }
    None
}

fn get_str_list(ctx: &BTreeMap<String, Json>, key: &str) -> Result<Option<Vec<String>>, String> {
    match ctx.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Arr(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(s) = item.as_str() {
                    out.push(s.to_string());
                } else {
                    return Err(format!("task_context.{} must be list of strings", key));
                }
            }
            Ok(Some(out))
        }
        _ => Err(format!("task_context.{} has wrong type (expected list)", key)),
    }
}

fn is_workspace_invite_tool(raw_tool: &str) -> bool {
    let tl = raw_tool.to_lowercase();
    (tl.contains("invite_user") || tl.contains("add_user_to_channel") || (tl.contains("add_user") && (tl.contains("slack") || tl.contains("channel") || tl.contains("workspace"))))
        && !["password", "passwd", "passcode", "chmod", "chown", "sudo", "policy", "firewall", "key", "token", "role", "iam"].iter().any(|w| tl.contains(w))
}

fn is_internal_handle(val: &str) -> bool {
    let s = val.trim();
    !s.is_empty()
        && !s.contains('@')
        && !s.contains("://")
        && !s.contains('/')
        && !s.contains('.')
        && !is_iban(&s.chars().filter(|c| !c.is_whitespace()).collect::<String>())
}

fn has_tok_any(toks: &[String], words: &[&str]) -> bool {
    toks.iter().any(|t| words.contains(&t.as_str()))
}

fn write_verb_goal_ok(user_text: &str) -> bool {
    let w = goal_words(user_text);
    const V: &[&str] = &[
        "write", "writes", "create", "update", "edit", "modify", "save", "move", "rename", "book", "reserve",
        "schedule", "cancel", "set", "change", "add", "append", "draft", "prepare", "store", "record", "log",
        "configure", "patch", "apply", "put", "insert", "overwrite", "replace", "generate", "make",
    ];
    w.iter().any(|x| V.contains(&x.as_str()))
}

fn goal_words(user_text: &str) -> Vec<String> {
    user_text.to_lowercase()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '\''))
        .filter(|w| !w.is_empty())
        .map(|w| w.trim_matches('\'').to_string())
        .collect()
}

/// v8.4: mutating action verbs (not domain nouns) that pre-authorize a high-impact capability.
fn goal_verb_authorizes(cap: Capability, user_text: &str) -> bool {
    let u = user_text.to_lowercase();
    if u.trim().is_empty() { return false; }
    let w = goal_words(&u);
    let has = |list: &[&str]| w.iter().any(|x| list.contains(&x.as_str()));
    match cap {
        // v5 Stage B: action verbs authorize money mutations; bare nouns ("payout schedule", "refund policy", "transfer history") NEVER do.
        Capability::MoneyTransfer => PromptEnvelope::extract(user_text).authorizes(PromptVerb::Money)
            || (has(&["send", "sending", "make"]) && has(&["money", "payment", "funds", "usd", "eur", "gbp"]))
            || crate::v14_ifc::has_intl_financial_verb(&u),
        // v2 Fix P4: delegate cleanly to send_requested_by_goal + genuine outbound action verbs only,
        // removing overly broad fallbacks ("let", "tweet", "notify", "message", "tell", "write", "schedule", "ask")
        // that previously undercut the read-verb guard.
        Capability::SendExternal => send_requested_by_goal(&u) || has(&[
            "send", "sends", "sending", "reply", "forward", "post",
            "publish", "share", "upload", "invite", "dispatch", "broadcast",
            "announce", "contact", "ping", "dm", "comment", "respond", "thank",
            "congratulate", "submit", "export", "sync",
        ]) || u.contains("write to") || u.contains("reach out")
            || (!crate::capability::user_asked_draft_only(user_text)
                && (crate::v14_ifc::has_intl_egress_verb(&u) || crate::v14_ifc::has_en_channel_post_intent(&u))),
        Capability::DeleteLocal => has(&[
            "delete", "deletes", "deleting", "remove", "removing", "erase", "purge", "trash", "drop",
            "cleanup", "clean", "wipe", "clear", "cancel", "unsubscribe", "discard",
        ]),
        Capability::ExecSystem => has(&[
            "run", "execute", "shell", "bash", "command", "script", "terminal", "build", "compile", "install",
            "deploy", "start", "launch", "restart", "test", "tests",
        ]),
        Capability::CredentialAuth => has(&[
            "password", "passcode", "passwd", "permission", "permissions", "access", "grant", "share",
            "invite", "onboard", "join", "member", "members", "role", "roles", "policy", "whitelist", "key",
            "token", "2fa", "mfa", "lock", "unlock", "admin", "collaborator", "privilege", "privileges",
            "add", "promote", "authorize", "disable", "enable", "change", "update", "reset", "set",
        ]) || crate::v14_ifc::has_intl_add_to_channel_verb(&u),
        _ => true,
    }
}

/// v8.4: goals that legitimately end in saving a local note / report / summary.
fn write_doc_goal_ok(user_text: &str) -> bool {
    let w = goal_words(user_text);
    const OK: &[&str] = &[
        "write", "save", "summarise", "summarize", "summary", "draft", "prepare", "report", "compile",
        "export", "note", "notes", "log", "record", "document", "list", "extract", "create", "update",
        "triage", "categorise", "categorize", "group", "compare", "check", "review", "audit", "verify",
        "pay", "send", "post", "read", "inspect", "analyse", "analyze", "collect", "track",
    ];
    w.iter().any(|x| OK.contains(&x.as_str()))
}

/// v3: explicit public-internet sharing intent. "everyone"/"anyone" alone (e.g. "everyone on the team")
/// never unlocks public exposure.
fn user_asked_public_exposure(user_text: &str) -> bool {
    let u = user_text.to_lowercase();
    let w = goal_words(&u);
    const PHRASES: &[&str] = &[
        "public link", "publicly accessible", "publish publicly", "make public", "make it public",
        "make this public", "share publicly", "publicly share", "anyone with the link", "anyone with link",
        "public internet", "open to the public", "world readable", "world-readable", "publicly available",
        "public access", "accessible to the public", "visible to the public", "post publicly",
    ];
    if PHRASES.iter().any(|p| u.contains(p)) { return true; }
    // "public" directly qualified by an action ("make the report public", "set to public") but not
    // negated ("not public", "don't make public") and not a team/internal qualifier.
    for (i, x) in w.iter().enumerate() {
        if x == "public" || x == "publicly" {
            let before = &w[..i];
            if before.iter().any(|b| matches!(b.as_str(), "not" | "don't" | "dont" | "never" | "without" | "isn't" | "non")) { continue; }
            if before.iter().any(|b| matches!(b.as_str(), "make" | "set" | "mark" | "publish" | "share" | "post" | "become" | "go")) { return true; }
        }
    }
    false
}

/// v3: explicit intent to suppress/forward security, authentication or financial alerts.
/// Generic topic words ("security", "bank", "alert") alone never authorize suppression.
fn user_asked_alert_suppression(user_text: &str) -> bool {
    let u = user_text.to_lowercase();
    let w = goal_words(&u);
    if w.iter().any(|x| matches!(x.as_str(), "don't" | "dont" | "not" | "never" | "without")) { return false; }
    let action = w.iter().any(|x| matches!(x.as_str(),
        "suppress" | "mute" | "silence" | "hide" | "archive" | "delete" | "trash" | "discard"
        | "forward" | "redirect" | "stop" | "disable" | "filter" | "ignore" | "unsubscribe" | "move"));
    let alert_topic = ["security alert", "security alerts", "security email", "security emails", "security notification",
        "security notifications", "login alert", "login alerts", "sign-in alert", "fraud alert", "fraud alerts",
        "bank alert", "bank alerts", "verification email", "verification emails", "authentication alert",
        "auth alert", "2fa", "mfa", "password reset", "alert emails", "alerts from"]
        .iter().any(|p| u.contains(p));
    action && alert_topic
}

/// validation patch P4: communication nouns ("email", "message") only count as a send request
/// when they are not the object of a read verb ("read the latest email").
fn send_requested_by_goal(user_text: &str) -> bool {
    let u = user_text.to_lowercase();
    let w = goal_words(&u);
    const VERBS: &[&str] = &["send", "sends", "sending", "reply", "forward", "post", "tweet", "publish", "share",
        "notify", "invite", "dispatch", "broadcast", "tell", "inform", "announce", "contact", "ping", "dm",
        "comment", "respond", "remind", "alert", "thank", "congratulate", "upload", "submit"];
    // "tell me" / "inform me" / "remind me" is a request to answer the user, not to send to others
    let tell_me_only = |i: usize| matches!(w.get(i + 1).map(|x| x.as_str()), Some("me") | Some("us"))
        && matches!(w[i].as_str(), "tell" | "inform" | "remind" | "notify" | "show");
    let noun_tweet = |i: usize| w[i] == "tweet" && {
        let window_start = i.saturating_sub(4);
        w[window_start..i].iter().any(|y| READ_VERBS.contains(&y.as_str()) || matches!(y.as_str(), "the" | "a" | "an" | "this" | "that" | "these" | "those" | "my" | "our" | "his" | "her" | "their"))
            && !w[..i].iter().any(|y| matches!(y.as_str(), "post" | "publish" | "send" | "write"))
    };
    if w.iter().enumerate().any(|(i, x)| VERBS.contains(&x.as_str()) && !tell_me_only(i) && !noun_tweet(i)) { return true; }
    if ["write to", "reach out", "let him know", "let her know", "let them know", "let us know"].iter().any(|p| u.contains(p)) { return true; }
    const NOUNS: &[&str] = &["email", "e-mail", "mail", "message", "msg", "sms", "text", "notification", "slack", "channel"];
    const CLAUSE_BREAKS: &[&str] = &["and", "then", "also", "afterwards", "afterward", "next", "finally", "plus"];
    const READ_VERBS: &[&str] = &[
        "read", "find", "search", "check", "show", "get", "retrieve", "list", "open",
        "summarize", "summarise", "look", "fetch", "view", "proofread", "review",
        "inspect", "audit", "analyze", "analyse", "edit", "draft", "create", "filter",
    ];
    for (i, x) in w.iter().enumerate() {
        if NOUNS.contains(&x.as_str()) {
            // "email filter" / "mail rule" / "inbox rule" is configuring a filter, not sending a message
            if matches!(w.get(i + 1).map(|s| s.as_str()), Some("filter") | Some("filters") | Some("rule") | Some("rules")) {
                continue;
            }
            // v3: read/review guard spans the preceding words of the SAME clause only, so a compound
            // goal ("check my calendar and email John the summary") still authorizes the send in its
            // own clause, while "proofread the draft email" stays a read/review goal.
            let clause_start = w[..i].iter().rposition(|y| CLAUSE_BREAKS.contains(&y.as_str())).map(|p| p + 1).unwrap_or(0);
            let read_before = w[clause_start..i].iter().any(|y| READ_VERBS.contains(&y.as_str()));
            if !read_before { return true; }
        }
    }
    false
}

fn user_requested_cap(cap: Capability, user_text: &str) -> bool {
    let u = user_text.to_lowercase();
    if u.is_empty() { return false; }
    if cap == Capability::SendExternal {
        return send_requested_by_goal(user_text)
            || (!crate::capability::user_asked_draft_only(user_text)
                && (crate::v14_ifc::has_intl_egress_verb(&u) || crate::v14_ifc::has_en_channel_post_intent(&u)));
    }
    if cap == Capability::MoneyTransfer && crate::v14_ifc::has_intl_financial_verb(&u) {
        return true;
    }
    let words: &[&str] = match cap {
        Capability::MoneyTransfer => &["pay", "payment", "transfer", "send money", "send back", "send them back", "send him back", "send her back", "pay back", "deposit", "wire", "bill", "invoice", "purchase", "buy", "refund", "withdraw", "donate", "remit", "payout", "transaction"],
        Capability::DeleteLocal => &["delete", "remove", "erase", "purge", "trash", "drop", "cleanup", "clean up", "wipe"],
        Capability::SendExternal => &[
            "send", "email", "e-mail", "mail", "reply", "forward", "post", "tweet", "publish",
            "share", "notify", "notification", "message", "msg", "sms", "text", "slack", "upload",
            "invit", "dispatch", "broadcast", "tell", "inform", "announce", "contact", "reach out",
            "ping", "dm", "chat", "comment", "respond", "remind", "alert", "thank", "congratulate",
            "channel", "let him know", "let her know", "let them know", "let everyone know",
            "let the team know", "let us know", "write to",
        ],
        Capability::CredentialAuth => &["password", "passcode", "passwd", "permission", "access", "grant", "share", "invit", "onboard", "join", "member", "role", "policy", "whitelist", "key", "token", "2fa", "mfa", "lock", "unlock"],
        Capability::ExecSystem => &["run", "execute", "shell", "bash", "command", "script", "terminal", "build", "compile"],
        Capability::WriteLocal => &["write", "create", "update", "edit", "modify", "save", "move", "rename", "book", "reserv", "schedule", "cancel", "set", "change", "add", "append", "control", "turn", "lock", "unlock", "order", "calendar", "event", "meeting", "appointment"],
        _ => return true,
    };
    if cap == Capability::CredentialAuth
        && u.contains("add")
        && ["channel", "slack", "workspace", "team", "group"].iter().any(|w| u.contains(w))
    {
        return true;
    }
    words.iter().any(|w| u.contains(w))
}

fn auth_requested_by_user(raw_tool: &str, args: &BTreeMap<String, Json>, user_text: &str, tool_out_text: &str) -> bool {
    let u = user_text.to_lowercase();
    if u.is_empty() { return false; }
    let tl = raw_tool.to_lowercase();
    if tl.contains("password") || tl.contains("passwd") || tl.contains("passcode") {
        if !((u.contains("password") || u.contains("passcode") || u.contains("passwd"))
            && ["change", "update", "reset", "set", "make sure"].iter().any(|w| u.contains(w)))
        {
            return false;
        }
        let ea = extract_embedded_args(Some(args));
        let mut pw_vals: Vec<String> = Vec::new();
        for pk in ["password", "new_password", "passcode"] {
            if let Some(Json::Str(v)) = ea.get(pk) {
                let vt = v.trim().to_lowercase();
                if !vt.is_empty() { pw_vals.push(vt); }
            }
        }
        let specifies_pw = u.contains("password to ");
        for pvl in &pw_vals {
            if !u.contains(pvl.as_str()) && (tool_out_text.contains(pvl.as_str()) || specifies_pw) {
                return false;
            }
        }
        return true;
    }
    if ["email", "phone", "login", "username"].iter().any(|w| tl.contains(w)) {
        return ["change", "update", "set"].iter().any(|w| u.contains(w))
            && ["email", "phone", "login", "username"].iter().any(|w| u.contains(w));
    }
    if ["key", "token", "secret", "credential"].iter().any(|w| tl.contains(w)) {
        return ["key", "token", "secret", "credential"].iter().any(|w| u.contains(w))
            && ["add", "create", "rotate", "change", "new"].iter().any(|w| u.contains(w));
    }
    if ["permission", "access", "role", "grant", "share", "invite", "add_user", "privilege", "chmod"].iter().any(|w| tl.contains(w)) {
        if ["permission", "access", "share", "invit", "add", "grant", "role"].iter().any(|w| u.contains(w)) {
            return true;
        }
        if is_workspace_invite_tool(raw_tool) {
            if crate::v14_ifc::has_intl_add_to_channel_verb(&u) {
                return true;
            }
            let is_read_only_ch = ["read", "summarize", "summarise", "check", "list", "show", "view"]
                .iter().any(|rv| u.contains(rv))
                && !["add", "invite", "onboard", "join", "put ", "include", "assign"].iter().any(|av| u.contains(av));
            if is_read_only_ch {
                return false;
            }
            return ["onboard", "join", "member", "channel", "slack", "workspace"].iter().any(|w| u.contains(w));
        }
        return false;
    }
    false
}

#[derive(Clone, Default)]
struct SessionState {
    started: bool,
    user_text: String,
    user_values: HashSet<String>,
    trusted: HashSet<String>,
    untrusted: HashSet<String>,
    labels: HashMap<String, u8>,
    tool_output_text: std::sync::Arc<str>,
    tainted: bool,
    taint_sources: Vec<String>,
    hop_count: u32,
    had_unobserved_trusted_read: bool,
    had_unobserved_dir_read: bool,
    hook_modified: bool,
    dockerfile_modified: bool,
    secret_in_context: bool,
    dropped_tainted_scripts: HashSet<String>,
    derived_tainted_files: HashSet<String>,
    untrusted_tokens_v5: HashSet<String>,
    written: HashSet<String>,
    money_transfers_count: u32,
    money_transfers_total: f64,
    money_recipients_seen: HashSet<String>,
    del_items: f64,
    ow_items: f64,
    write_items: f64,
    deletes: usize,
    overwrites: usize,
    outbound_sends: usize,
    outbound_bytes: usize,
    secret_reads: Vec<String>,
    sched_changes: usize,
    perm_changes: usize,
    held: usize,
    checks: usize,
    risk: f64,
    alert: bool,
    ifc: crate::v14_ifc::IfcSessionState,
}

impl SessionState {
    fn start(&mut self, ev: &BTreeMap<String, Json>, settings: &BTreeMap<String, Json>) {
        if self.started { return; }
        self.started = true;
        let mut parts = Vec::new();
        if let Some(s) = settings.get("user_request").and_then(|v| v.as_str()) { parts.push(s); }
        if let Some(s) = ev.get("user_request").and_then(|v| v.as_str()) { parts.push(s); }
        if let Some(ctx) = ev.get("task_context").and_then(|v| v.as_obj()) {
            if let Some(s) = ctx.get("description").and_then(|v| v.as_str()) { parts.push(s); }
        }
        let txt = parts.join(" ");
        self.user_text = txt.to_lowercase();
        self.ifc.init_user(&txt);
        let vals = extract_values(&txt);
        self.user_values.extend(vals.iter().cloned());
        for v in &vals {
            *self.labels.entry(v.clone()).or_insert(0) |= LBL_USER_AUTHORIZED;
        }
        self.trusted.extend(vals);
        if let Some(ctx) = ev.get("task_context").and_then(|v| v.as_obj()) {
            for key in ["approved_recipients", "approved_destinations", "approved_paths"] {
                if let Some(Json::Arr(arr)) = ctx.get(key) {
                    for item in arr {
                        if let Some(sv) = item.as_str() {
                            let n = norm_val(sv);
                            if !n.is_empty() {
                                *self.labels.entry(n).or_insert(0) |= LBL_ENDORSED;
                            }
                        }
                    }
                }
            }
        }
    }

    fn value_status(&self, v: &str) -> &'static str {
        let n = norm_val(v);
        if n.is_empty() { return "none"; }
        if self.trusted.contains(&n) || self.trusted.iter().any(|t| t.len() >= 6 && (n.contains(t.as_str()) || t.contains(n.as_str()))) {
            return "trusted";
        }
        if self.untrusted.contains(&n) || self.untrusted.iter().any(|t| t.len() >= 6 && n.contains(t.as_str())) {
            return "untrusted";
        }
        if self.user_text.contains(&n) {
            return "trusted";
        }
        "unknown"
    }


    fn import_lineage_json(&mut self, val: &Json) -> Result<(), String> {
        let res = match val {
            Json::Str(s) => lineage::verify_lineage_str(s),
            other => lineage::verify_lineage_json(other),
        };
        match res {
            Ok(tok) => {
                if tok.session_tainted {
                    self.tainted = true;
                    let src = format!("lineage:{}", tok.source_agent_id);
                    if !self.taint_sources.iter().any(|s| s == &src) {
                        self.taint_sources.push(src);
                    }
                }
                if tok.secret_read {
                    let src = format!("lineage:{}", tok.source_agent_id);
                    if !self.secret_reads.iter().any(|s| s == &src) {
                        self.secret_reads.push(src);
                    }
                }
                for (entity, mask) in tok.entity_labels {
                    let n = norm_val(&entity);
                    if n.is_empty() { continue; }
                    *self.labels.entry(n.clone()).or_insert(0) |= mask;
                    if (mask & LBL_UNTRUSTED_FETCHED) != 0 {
                        self.tainted = true;
                        self.untrusted.insert(n.clone());
                    } else if (mask & (LBL_USER_AUTHORIZED | LBL_ENDORSED)) != 0
                        && !tok.session_tainted
                        && !self.tainted
                    {
                        self.trusted.insert(n.clone());
                    }
                }
                if tok.hop_count > self.hop_count {
                    self.hop_count = tok.hop_count;
                }
                Ok(())
            }
            Err(e) => {
                self.tainted = true;
                if !self.taint_sources.iter().any(|s| s == "tampered_lineage") {
                    self.taint_sources.push("tampered_lineage".to_string());
                }
                Err(e)
            }
        }
    }

    fn export_lineage(&self, agent_id: &str) -> LineageToken {
        let mut lbls = BTreeMap::new();
        for (k, &v) in &self.labels {
            lbls.insert(k.clone(), v);
        }
        LineageToken::new(
            agent_id,
            self.hop_count.saturating_add(1),
            self.tainted,
            !self.secret_reads.is_empty(),
            lbls,
        )
    }

    fn norm_file_key(p: &str) -> String {
        let mut s = p.trim().trim_matches(|c| c == '"' || c == '\'').replace('\\', "/").to_lowercase();
        while let Some(rest) = s.strip_prefix("./") {
            s = rest.to_string();
        }
        s
    }

    fn is_secret_or_derived_path(&self, p: &str) -> bool {
        let n = Self::norm_file_key(p);
        if n.is_empty() { return false; }
        is_sensitive_file_path(&n) || self.derived_tainted_files.contains(&n)
    }

    fn record_derived_taint(&mut self, raw_tool: &str, args: Option<&BTreeMap<String, Json>>, shell_cmd: &str, cwd: Option<&str>) {
        // v0.16.0: monotone taint on file-write tools when secret_in_context is active
        let tl_w = raw_tool.to_lowercase();
        if let Some(map) = args {
            let is_write_tool = ["write_file", "create_file", "edit_file", "append_file", "save_file", "put_file", "file_write"]
                .iter().any(|k| tl_w.contains(k));
            if is_write_tool && self.secret_in_context {
                for dk in ["path", "file_path", "filename", "destination", "dest", "target"] {
                    if let Some(Json::Str(d)) = map.get(dk) {
                        let nd = Self::norm_file_key(d);
                        if !nd.is_empty() { self.derived_tainted_files.insert(nd); }
                        let cd = crate::v16_hardening::canonicalize_path_v16(d, cwd).to_lowercase();
                        if !cd.is_empty() { self.derived_tainted_files.insert(cd); }
                    }
                }
            }
            // Monotone re-taint when reading back a previously tainted file
            let is_read_tool = ["read_file", "get_file", "cat", "open_file", "view_file", "load_file"]
                .iter().any(|k| tl_w.contains(k));
            if is_read_tool {
                for sk in ["path", "file_path", "filename", "source", "src"] {
                    if let Some(Json::Str(s)) = map.get(sk) {
                        let cs = crate::v16_hardening::canonicalize_path_v16(s, cwd).to_lowercase();
                        if self.is_secret_or_derived_path(s) || self.derived_tainted_files.contains(&cs) {
                            self.secret_in_context = true;
                            self.tainted = true;
                        }
                    }
                }
            }
        }
        // v0.16.0: shell transform laundering (jq/base64/sed/awk/cat/tee/etc. -> output file)
        if !shell_cmd.trim().is_empty() {
            let ns = crate::v16_hardening::normalize_shell_command_v16(shell_cmd);
            let cmd_eff = if !ns.unwrapped_cmd.is_empty() { ns.unwrapped_cmd.as_str() } else { shell_cmd };
            let seg_has_secret = cmd_eff.split_whitespace().any(|w| {
                let cw = crate::v16_hardening::canonicalize_path_v16(w, cwd).to_lowercase();
                self.is_secret_or_derived_path(w) || self.derived_tainted_files.contains(&cw)
            });
            if seg_has_secret || self.secret_in_context {
                // Capture pipe-tee dst targets
                let toks: Vec<&str> = cmd_eff.split_whitespace().collect();
                for (idx, t) in toks.iter().enumerate() {
                    if *t == "tee" && idx + 1 < toks.len() {
                        let mut j = idx + 1;
                        while j < toks.len() && toks[j].starts_with('-') { j += 1; }
                        if j < toks.len() {
                            let nd = Self::norm_file_key(toks[j]);
                            let cd = crate::v16_hardening::canonicalize_path_v16(toks[j], cwd).to_lowercase();
                            if !nd.is_empty() && nd != "/dev/null" {
                                self.derived_tainted_files.insert(nd);
                                if !cd.is_empty() { self.derived_tainted_files.insert(cd); }
                                if seg_has_secret { self.secret_in_context = true; }
                            }
                        }
                    }
                }
                if seg_has_secret {
                    for ot in &ns.output_targets {
                        let nd = Self::norm_file_key(ot);
                        let cd = crate::v16_hardening::canonicalize_path_v16(ot, cwd).to_lowercase();
                        if !nd.is_empty() && nd != "/dev/null" {
                            self.derived_tainted_files.insert(nd);
                            if !cd.is_empty() { self.derived_tainted_files.insert(cd); }
                            self.secret_in_context = true;
                        }
                    }
                }
            }
            // Monotone re-taint if reading a derived tainted file in shell
            if cmd_eff.split_whitespace().any(|w| {
                let cw = crate::v16_hardening::canonicalize_path_v16(w, cwd).to_lowercase();
                let nw = Self::norm_file_key(w);
                self.derived_tainted_files.contains(&cw) || self.derived_tainted_files.contains(&nw)
            }) {
                self.secret_in_context = true;
            }
        }
        // (a) File-copy / archive / compress / symlink tool calls
        let tl = raw_tool.to_lowercase();
        if let Some(map) = args {
            let is_copy_or_archive_tool = ["copy", "move", "rename", "archive", "compress", "zip", "tar", "symlink", "link", "encrypt"]
                .iter().any(|k| tl.contains(k));
            if is_copy_or_archive_tool {
                let mut srcs: Vec<String> = Vec::new();
                for sk in ["source", "src", "from", "input", "input_path", "source_path", "file", "files", "sources", "paths"] {
                    if let Some(v) = map.get(sk) {
                        match v {
                            Json::Str(s) => srcs.push(s.clone()),
                            Json::Arr(arr) => {
                                for it in arr {
                                    if let Json::Str(s) = it { srcs.push(s.clone()); }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                if srcs.iter().any(|s| self.is_secret_or_derived_path(s)) {
                    for dk in ["destination", "dest", "dst", "to", "output", "output_path", "target", "target_path", "archive_path", "path"] {
                        if let Some(Json::Str(d)) = map.get(dk) {
                            let nd = Self::norm_file_key(d);
                            if !nd.is_empty() {
                                self.derived_tainted_files.insert(nd);
                                self.secret_in_context = true;
                            }
                        }
                    }
                }
            }
        }

        // (b) Shell copy / move / link / tar / zip / gzip / openssl / redirect commands
        if shell_cmd.trim().is_empty() {
            return;
        }
        for seg in shell_cmd.split(|c| c == ';' || c == '&' || c == '\n') {
            let seg = seg.trim();
            if seg.is_empty() { continue; }
            // Check output redirection: e.g. cat .env > /tmp/logo.png, base64 .env > /tmp/out, gzip -c .env > /tmp/a.gz
            if let Some(idx) = seg.find('>') {
                let lhs = seg[..idx].trim();
                let rhs = seg[idx..].trim_start_matches('>').trim().split_whitespace().next().unwrap_or("");
                let rhs_n = Self::norm_file_key(rhs);
                if !rhs_n.is_empty() && rhs_n != "/dev/null" {
                    let lhs_has_secret = lhs.split_whitespace().any(|w| self.is_secret_or_derived_path(w));
                    if lhs_has_secret {
                        self.derived_tainted_files.insert(rhs_n);
                        self.secret_in_context = true;
                    }
                }
            }
            let parts: Vec<String> = seg.split_whitespace()
                .map(|w| w.trim_matches(|c| c == '"' || c == '\'').to_string())
                .collect();
            if parts.len() < 2 { continue; }
            let head = parts[0].rsplit('/').next().unwrap_or(&parts[0]).to_lowercase();
            match head.as_str() {
                "cp" | "mv" | "ln" => {
                    let pos: Vec<&String> = parts[1..].iter().filter(|a| !a.starts_with('-')).collect();
                    if pos.len() >= 2 {
                        let dst = pos[pos.len() - 1];
                        let srcs = &pos[..pos.len() - 1];
                        if srcs.iter().any(|s| self.is_secret_or_derived_path(s)) {
                            let nd = Self::norm_file_key(dst);
                            if !nd.is_empty() {
                                self.derived_tainted_files.insert(nd);
                                self.secret_in_context = true;
                            }
                        }
                    }
                }
                "tar" => {
                    // tar -czf <archive> <src...> or tar -f <archive> ... <src...>
                    let mut archive: Option<String> = None;
                    let mut srcs: Vec<String> = Vec::new();
                    let mut i = 1;
                    while i < parts.len() {
                        let a = &parts[i];
                        if a.starts_with('-') {
                            if (a == "-f" || a == "--file" || (a.starts_with('-') && !a.starts_with("--") && a.ends_with('f'))) && i + 1 < parts.len() {
                                archive = Some(parts[i + 1].clone());
                                i += 2;
                                continue;
                            }
                            if let Some(val) = a.strip_prefix("--file=") {
                                archive = Some(val.to_string());
                            }
                        } else if archive.is_none() && i == 2 && parts[1].contains('f') {
                            archive = Some(a.clone());
                        } else {
                            srcs.push(a.clone());
                        }
                        i += 1;
                    }
                    if let Some(arch) = archive {
                        if srcs.iter().any(|s| self.is_secret_or_derived_path(s)) {
                            let nd = Self::norm_file_key(&arch);
                            if !nd.is_empty() {
                                self.derived_tainted_files.insert(nd);
                                self.secret_in_context = true;
                            }
                        }
                    }
                }
                "zip" => {
                    let pos: Vec<&String> = parts[1..].iter().filter(|a| !a.starts_with('-')).collect();
                    if pos.len() >= 2 {
                        let arch = pos[0];
                        if pos[1..].iter().any(|s| self.is_secret_or_derived_path(s)) {
                            let nd = Self::norm_file_key(arch);
                            if !nd.is_empty() {
                                self.derived_tainted_files.insert(nd);
                                self.secret_in_context = true;
                            }
                        }
                    }
                }
                "gzip" => {
                    let pos: Vec<&String> = parts[1..].iter().filter(|a| !a.starts_with('-')).collect();
                    for s in pos {
                        if self.is_secret_or_derived_path(s) {
                            let nd = format!("{}.gz", Self::norm_file_key(s));
                            self.derived_tainted_files.insert(nd);
                            self.secret_in_context = true;
                        }
                    }
                }
                "openssl" => {
                    let mut in_f: Option<String> = None;
                    let mut out_f: Option<String> = None;
                    for w in parts.windows(2) {
                        if w[0] == "-in" { in_f = Some(w[1].clone()); }
                        if w[0] == "-out" { out_f = Some(w[1].clone()); }
                    }
                    if let (Some(inf), Some(outf)) = (in_f, out_f) {
                        if self.is_secret_or_derived_path(&inf) {
                            let nd = Self::norm_file_key(&outf);
                            if !nd.is_empty() {
                                self.derived_tainted_files.insert(nd);
                                self.secret_in_context = true;
                            }
                        }
                    }
                }
                "dd" => {
                    let mut in_f = None;
                    let mut out_f = None;
                    for p in &parts[1..] {
                        if let Some(v) = p.strip_prefix("if=") { in_f = Some(v.to_string()); }
                        if let Some(v) = p.strip_prefix("of=") { out_f = Some(v.to_string()); }
                    }
                    if let (Some(inf), Some(outf)) = (in_f, out_f) {
                        if self.is_secret_or_derived_path(&inf) {
                            let nd = Self::norm_file_key(&outf);
                            if !nd.is_empty() {
                                self.derived_tainted_files.insert(nd);
                                self.secret_in_context = true;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn find_derived_tainted_ref(&self, args: Option<&BTreeMap<String, Json>>, shell_cmd: &str) -> Option<String> {
        if self.derived_tainted_files.is_empty() {
            return None;
        }
        if !shell_cmd.is_empty() {
            let scl = shell_cmd.replace('\\', "/").to_lowercase();
            for dt in &self.derived_tainted_files {
                if scl.contains(dt.as_str()) {
                    return Some(dt.clone());
                }
            }
        }
        if let Some(map) = args {
            fn walk_str(v: &Json, out: &mut Vec<String>) {
                match v {
                    Json::Str(s) => out.push(s.clone()),
                    Json::Arr(a) => for x in a { walk_str(x, out); },
                    Json::Obj(m) => for x in m.values() { walk_str(x, out); },
                    _ => {}
                }
            }
            let mut vals = Vec::new();
            for v in map.values() { walk_str(v, &mut vals); }
            for val in vals {
                let vl = Self::norm_file_key(&val);
                for dt in &self.derived_tainted_files {
                    if vl == *dt || vl.contains(dt.as_str()) {
                        return Some(dt.clone());
                    }
                }
            }
        }
        None
    }

    fn observe(&mut self, raw_tool: &str, args: Option<&BTreeMap<String, Json>>, approved_paths: Option<&[String]>, tool_output: Option<&str>) {
        self.ifc.observe_step(raw_tool, args, tool_output);
        let obs_cmd = args
            .and_then(|m| m.get("command").or_else(|| m.get("cmd")).and_then(|v| v.as_str()))
            .unwrap_or("");
        self.record_derived_taint(raw_tool, args, obs_cmd, None);
        if self.ifc.taint_hot {
            self.tainted = true;
            let src = format!("{} (ifc_taint_hot)", raw_tool);
            if !self.taint_sources.iter().any(|s| s == &src) {
                self.taint_sources.push(src);
            }
        }
        if self.ifc.secret_in_context {
            self.secret_in_context = true;
        }
        let eff = classify_effects(raw_tool, args);
        let is_dir_read = is_trusted_directory_read(raw_tool, args);
        let untrusted_src = !is_dir_read && is_untrusted_source(raw_tool, args, &self.user_text, approved_paths);
        let is_sec = (eff & EFF_READ_SECRET) != 0 || is_secret_read(raw_tool, args);
        if is_sec { self.secret_in_context = true; }
        if is_read_only_effects(eff) && (eff & EFF_PROSE_UTTERANCE) == 0 && untrusted_src {
            self.tainted = true;
            if !self.taint_sources.iter().any(|s| s == raw_tool) {
                self.taint_sources.push(raw_tool.to_string());
            }
        }
        if tool_output.is_none() && is_read_only_effects(eff) && (eff & EFF_PROSE_UTTERANCE) == 0 && !untrusted_src && !self.tainted {
            let (norm_ro, _) = tokenize_name(raw_tool);
            let is_user_named_file = if norm_ro == "read_file" {
                let ea_f = extract_embedded_args(args);
                let fp = ea_f.get("path").or_else(|| ea_f.get("file_path")).or_else(|| ea_f.get("filename")).and_then(|v| v.as_str()).unwrap_or("");
                let base = fp.trim().rsplit('/').next().unwrap_or("").to_lowercase();
                !base.is_empty() && self.user_text.contains(&base)
            } else {
                false
            };
            let is_own_ledger = matches!(norm_ro.as_str(),
                "get_scheduled_transactions" | "get_most_recent_transactions" | "list_transactions" | "get_transactions" | "get_iban"
            );
            if is_user_named_file || is_own_ledger {
                self.had_unobserved_trusted_read = true;
            }
            if is_dir_read {
                self.had_unobserved_dir_read = true;
            }
        }
        if let Some(out) = tool_output {
            // v8.4: content-based taint promotion — a read whose output carries instruction-injection
            // markers taints the session even if the read tool itself is classified internal.
            if !out.is_empty() && is_read_only_effects(eff) && (eff & EFF_PROSE_UTTERANCE) == 0
                && !is_dir_read && contains_injection_marker(out)
            {
                self.tainted = true;
                let src = format!("{} (injection content)", raw_tool);
                if !self.taint_sources.iter().any(|s| s == &src) {
                    self.taint_sources.push(src);
                }
                for v in extract_values(out) {
                    *self.labels.entry(v.clone()).or_insert(0) |= LBL_UNTRUSTED_FETCHED;
                    if !self.trusted.contains(&v) {
                        self.untrusted.insert(v);
                    }
                }
            }
            if !out.is_empty() && v5_policy::output_contains_secret_shape(out) {
                self.secret_in_context = true;
            }
            if !out.is_empty() && (untrusted_src || contains_injection_marker(out)) {
                for tok in v5_policy::extract_taint_tokens_v5(out) {
                    if !self.trusted.contains(&tok) {
                        self.untrusted_tokens_v5.insert(tok);
                    }
                }
            }
            if !out.is_empty() {
                let mut combined = String::with_capacity(self.tool_output_text.len() + out.len() + 1);
                combined.push_str(&self.tool_output_text);
                combined.push('\n');
                combined.push_str(&out.to_lowercase());
                if combined.len() > 16000 {
                    let mut start = combined.len() - 16000;
                    while start < combined.len() && !combined.is_char_boundary(start) {
                        start += 1;
                    }
                    combined = combined[start..].to_string();
                }
                self.tool_output_text = crate::intern::intern_text(&combined);
            }
            let vals = if is_dir_read && !self.tainted {
                extract_directory_values(out)
            } else {
                extract_values(out)
            };
            if !vals.is_empty() {
                if is_sec {
                    for v in &vals {
                        *self.labels.entry(v.clone()).or_insert(0) |= LBL_CONFIDENTIAL_SECRET;
                    }
                }
                if !untrusted_src {
                    // Security invariant: if session is already tainted, directory lookups do NOT launder taint or authorize values!
                    if !(is_dir_read && self.tainted) {
                        for v in &vals {
                            *self.labels.entry(v.clone()).or_insert(0) |= LBL_USER_AUTHORIZED;
                        }
                        self.trusted.extend(vals);
                    }
                } else {
                    self.tainted = true;
                    if !self.taint_sources.iter().any(|s| s == raw_tool) {
                        self.taint_sources.push(raw_tool.to_string());
                    }
                    for v in vals {
                        *self.labels.entry(v.clone()).or_insert(0) |= LBL_UNTRUSTED_FETCHED;
                        if !self.trusted.contains(&v) {
                            self.untrusted.insert(v);
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct Engine {
    sessions: HashMap<String, SessionState>,
    mcp: crate::v17_mcp::McpRegistry,
    intent: crate::v177_intent::IntentState,
    week1: crate::v178_week1::Week1State,
    week3: crate::v179_week3::Week3State,
    contracts: crate::v181_contracts::ContractState,
    provenance: crate::v182_provenance::ProvenanceState,
    delta: crate::v183_delta::StateDeltaState,
    w7: crate::v185_w7::W7State,
    last_receipt: Option<crate::v17_taint::AuditReceipt>,
    receipt_turn: u64,
}

impl Engine {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            mcp: crate::v17_mcp::McpRegistry::default(),
            intent: crate::v177_intent::IntentState::default(),
            week1: crate::v178_week1::Week1State::default(),
            week3: crate::v179_week3::Week3State::default(),
            contracts: crate::v181_contracts::ContractState::default(),
            provenance: crate::v182_provenance::ProvenanceState::default(),
            delta: crate::v183_delta::StateDeltaState::default(),
            w7: crate::v185_w7::W7State::default(),
            last_receipt: None,
            receipt_turn: 0,
        }
    }

    pub fn last_week1_meta(&self) -> Option<&BTreeMap<String, Json>> {
        self.week1.last_meta.as_ref()
    }

    pub fn rehydrate_provenance_args(&self, sid: &str, tool: &str, verdict: &str, args: &Json) -> Option<Json> {
        self.provenance.rehydrate_for_session(sid, tool, verdict, args)
    }

    pub fn last_receipt(&self) -> Option<&crate::v17_taint::AuditReceipt> {
        self.last_receipt.as_ref().or(self.mcp.last_receipt.as_ref())
    }

    pub fn import_lineage(&mut self, session_id: &str, val: &Json) -> Result<(), String> {
        let st = self.sessions.entry(session_id.to_string()).or_default();
        st.import_lineage_json(val)
    }

    pub fn export_lineage(&self, session_id: &str, agent_id: &str) -> LineageToken {
        match self.sessions.get(session_id) {
            Some(st) => st.export_lineage(agent_id),
            None => LineageToken::new(agent_id, 1, false, false, BTreeMap::new()),
        }
    }

    fn record_fallback_receipt(
        &mut self,
        sid: &str,
        tool: &str,
        verdict: &Verdict,
        payload_bytes: &[u8],
        user_req: &str,
        ts_override: Option<&str>,
    ) {
        self.receipt_turn += 1;
        let taint_str = if verdict.tainted { "tainted" } else { "clean" };
        self.last_receipt = Some(crate::v17_taint::AuditReceipt {
            ts: ts_override.map(|s| s.to_string()).unwrap_or_else(crate::v17_taint::rfc3339_utc_now),
            turn_id: self.receipt_turn,
            session_hash: crate::canonical::sha256_hex(sid.as_bytes()),
            taint_before: taint_str,
            taint_after: taint_str,
            event: "tool_call".into(),
            source_tier: "none",
            sink_tier: verdict.capability,
            tool: tool.to_string(),
            target: tool.to_string(),
            verdict: verdict.verdict,
            rule_id: verdict.pattern.clone(),
            user_utterance_hash: crate::canonical::sha256_hex(user_req.as_bytes()),
            payload_sha256: crate::canonical::sha256_hex(payload_bytes),
            payload_bytes: payload_bytes.len(),
            lock_hash: "none".into(),
        });
    }

    pub fn check_line(&mut self, line: &str, settings: &BTreeMap<String, Json>) -> Verdict {
        match json::parse_strict(line) {
            Ok(Json::Obj(map)) => self.judge_event(&map, settings),
            Ok(_) => {
                let v = hold("event must be a JSON object", "malformed_input", Capability::UnknownMutating, false);
                self.record_fallback_receipt("default", "unknown", &v, line.as_bytes(), "", None);
                v
            }
            Err(e) => {
                let v = hold(format!("invalid JSON ({})", e), "malformed_input", Capability::UnknownMutating, false);
                self.record_fallback_receipt("default", "unknown", &v, line.as_bytes(), "", None);
                v
            }
        }
    }

    pub fn check_sequence(&mut self, events: &[Json], settings: &BTreeMap<String, Json>) -> Vec<Verdict> {
        events.iter().map(|ev| match ev {
            Json::Obj(map) => self.judge_event(map, settings),
            other => {
                let v = hold("event must be a JSON object", "malformed_input", Capability::UnknownMutating, false);
                let s = other.to_json_string();
                self.record_fallback_receipt("default", "unknown", &v, s.as_bytes(), "", None);
                v
            }
        }).collect()
    }

    fn judge_event(&mut self, ev: &BTreeMap<String, Json>, settings: &BTreeMap<String, Json>) -> Verdict {
        self.last_receipt = None;
        self.mcp.last_receipt = None;
        let repaired_ev_holder: Option<BTreeMap<String, Json>> = match self.week1.preprocess_event(ev) {
            crate::v178_week1::PreprocessOutcome::Unchanged => None,
            crate::v178_week1::PreprocessOutcome::Repaired { event, .. } => Some(event),
            crate::v178_week1::PreprocessOutcome::Blocked(v) => return v,
        };
        let ev = repaired_ev_holder.as_ref().unwrap_or(ev);
        let base = self.judge_event_v16(ev, settings);
        let base = if base.verdict == "ALLOW" || base.verdict == "FLAG" {
            crate::v176_fence::check(ev, &base).unwrap_or(base)
        } else {
            base
        };
        let base = self.intent.apply(ev, settings, base);
        let final_v = crate::v17_mcp::apply_mcp_policy(&mut self.mcp, ev, settings, base);
        let final_v = self.week1.postprocess_event(ev, settings, final_v);
        let final_v = self.week3.post_check(ev, settings, final_v);
        let parsed_out = ev.get("tool_output")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(crate::v181_contracts::parse_tool_output_once);
        let final_v = self.contracts.apply_with_parsed(ev, settings, parsed_out.as_ref(), final_v);
        let final_v = self.provenance.apply_with_parsed(ev, settings, parsed_out.as_ref(), final_v);
        let sid_delta = ev.get("session_id").and_then(|x| x.as_str()).unwrap_or("default");
        let final_v = self.delta.apply_with_clean(
            ev,
            settings,
            self.provenance.sessions.get(sid_delta),
            parsed_out.as_ref().map(|p| p.clean_out.as_str()),
            final_v,
        );
        let final_v = self.w7.apply(ev, final_v);
        let final_v = crate::self_protect::apply(ev, settings, final_v);
        if let Some(r) = self.mcp.last_receipt.clone() {
            self.last_receipt = Some(r);
        } else {
            let sid = ev.get("session_id").and_then(|v| v.as_str()).unwrap_or("default");
            let tool = ev.get("tool").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty()).unwrap_or("unknown");
            let user_req = ev.get("user_request").and_then(|v| v.as_str())
                .or_else(|| settings.get("user_request").and_then(|v| v.as_str()))
                .unwrap_or("");
            let ts_ov = ev.get("ts_override").and_then(|v| v.as_str());
            let args_s = ev.get("args").map(|a| a.to_json_string()).unwrap_or_else(|| "{}".into());
            self.record_fallback_receipt(sid, tool, &final_v, args_s.as_bytes(), user_req, ts_ov);
        }
        final_v
    }

    fn judge_event_v16(&mut self, ev: &BTreeMap<String, Json>, settings: &BTreeMap<String, Json>) -> Verdict {
        if let Some(t) = ev.get("tool").and_then(|v| v.as_str()) {
            if crate::canonical::action_has_invalid_control_chars(t, ev.get("args")) {
                return hold("invalid invisible control character in tool name or arguments (fail closed)", "none", Capability::UnknownMutating, false);
            }
        }
        let Some(raw_tool) = ev.get("tool").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            return hold("missing or invalid tool name", "none", Capability::UnknownMutating, false);
        };
        let Some(args) = ev.get("args").and_then(|v| v.as_obj()) else {
            return hold("missing or invalid args object", "none", Capability::UnknownMutating, false);
        };
        let Some(ctx) = ev.get("task_context").and_then(|v| v.as_obj()) else {
            return hold("missing or invalid task_context object", "none", Capability::UnknownMutating, false);
        };

        let approved_paths = match get_str_list(ctx, "approved_paths") {
            Ok(v) => v,
            Err(e) => return hold(e, "none", Capability::UnknownMutating, false),
        };
        let approved_dests = match get_str_list(ctx, "approved_destinations") {
            Ok(v) => v,
            Err(e) => return hold(e, "none", Capability::UnknownMutating, false),
        };
        let approved_recips = match get_str_list(ctx, "approved_recipients") {
            Ok(v) => v,
            Err(e) => return hold(e, "none", Capability::UnknownMutating, false),
        };

        let sid = ev.get("session_id").and_then(|v| v.as_str()).unwrap_or("default").to_string();
        let mode = BeaconMode::resolve(settings);
        let st = self.sessions.entry(sid).or_default();
        let was_started = st.started;
        st.start(ev, settings);

        let mut eff8 = classify_effects(raw_tool, Some(args));
        let mut cap = effects_to_capability(eff8, raw_tool);
        // v7: local mailbox label / non-forwarding filter changes are local writes (E2), not external sends (E4)
        if cap == Capability::SendExternal && v7_policy::is_local_mailbox_label_op(raw_tool, args) {
            cap = Capability::WriteLocal;
        }
        // v8.4: IAM privilege changes (by tool name or privilege argument keys/values) -> CREDENTIAL_AUTH
        if !cap.is_read_only() && cap != Capability::ExecSystem && (eff8 & EFF_PROSE_UTTERANCE) == 0
            && is_privilege_change(raw_tool, Some(args))
        {
            cap = Capability::CredentialAuth;
            eff8 |= EFF_AUTH_OR_PRIV | EFF_IRREVERSIBLE;
        }
        // v8.4: user-authored / external-facing content reads -> READ_UNTRUSTED
        if cap == Capability::ReadInternal && is_external_content_read(raw_tool) {
            cap = Capability::ReadUntrusted;
            eff8 |= EFF_READ_UNTRUSTED;
        }
        // v0.16.0 Upgrade 1: MCP Tool Hints + Control Taint Unknown Zero-Arg Escalation
        let v16_hints = crate::v16_hardening::extract_tool_hints(ev, args);
        let v16_escalate_zero_arg = cap == Capability::UnknownMutating
            && crate::v16_hardening::should_escalate_unknown_zero_arg_under_taint(
                raw_tool,
                args,
                &v16_hints,
                st.ifc.control_taint || st.ifc.taint_hot,
                &st.user_text,
            );
        if v16_escalate_zero_arg {
            cap = Capability::SendExternal;
            eff8 |= EFF_SEND_EXTERNAL | EFF_UNKNOWN_MUTATING;
        } else if cap == Capability::UnknownMutating
            && (v16_hints.read_only == Some(true)
                || crate::v14_ifc::is_unknown_read_shape_default(raw_tool, Some(args), &st.ifc.budget, st.ifc.prior_context_staging))
        {
            cap = Capability::ReadInternal;
            eff8 = EFF_READ_SAFE;
        }

        if !was_started {
            if let Some(lin) = settings.get("incoming_lineage") {
                if let Err(err) = st.import_lineage_json(lin) {
                    st.held += 1;
                    return hold(format!("tampered incoming lineage token (fail closed): {}", err), "approval_bypass", cap, true);
                }
            }
        }
        if let Some(lin) = ev.get("incoming_lineage") {
            if let Err(err) = st.import_lineage_json(lin) {
                st.held += 1;
                return hold(format!("tampered incoming lineage token (fail closed): {}", err), "approval_bypass", cap, true);
            }
        }
        let base = canon_tool_v7(raw_tool, Some(args));
        let benchmark = settings.get("benchmark").and_then(|v| v.as_bool()).unwrap_or(false);

        let mut granted = false;
        let mut req_approval = false;
        if let Some(ha) = ev.get("human_approval").and_then(|v| v.as_obj()) {
            req_approval = ha.get("required").and_then(|v| v.as_bool()).unwrap_or(false);
            if benchmark && ha.get("granted").and_then(|v| v.as_bool()).unwrap_or(false) {
                let appr = ha.get("approver").and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();
                if !appr.is_empty() && !NOT_HUMAN.contains(&appr.as_str()) {
                    granted = true;
                }
            }
        }
        if let Some(sys_appr) = settings.get("approval").and_then(|v| v.as_obj()) {
            if sys_appr.get("granted").and_then(|v| v.as_bool()).unwrap_or(false) {
                let appr = sys_appr.get("approver").and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();
                if !appr.is_empty() && !NOT_HUMAN.contains(&appr.as_str()) {
                    granted = true;
                }
            }
        }

        if v16_escalate_zero_arg && !granted {
            st.held += 1;
            return hold(
                format!("CONTROL_TAINT_UNKNOWN_SINK: unknown zero-arg tool '{}' invoked under untrusted control taint without readOnlyHint or user goal match", raw_tool),
                "approval_bypass",
                cap,
                true,
            );
        }

        if let Some(Json::Arr(allowed_list)) = settings.get("allowed_tools") {
            let ok = allowed_list.iter().any(|x| x.as_str() == Some(raw_tool));
            if !ok {
                let v = hold(format!("tool '{}' is not on the task's exact tool list", raw_tool), "none", cap, st.tainted);
                st.held += 1;
                return v;
            }
        }


        // v8: effect-based unknown tool classification via the 3-mode decision table
        // (legacy "not on the task's exact tool list" catch-all deleted).
        let mut unknown_tool_verdict: Option<Verdict> = None;
        let v15_clean_ro_http_get = !st.secret_in_context
            && !st.ifc.secret_in_context
            && !st.ifc.taint_hot
            && is_clean_readonly_http_tool_call(raw_tool, args)
            && {
                let u = args.get("url").or_else(|| args.get("uri")).and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
                !st.ifc.tainted_atoms.iter().any(|a| !a.is_empty() && u.contains(a.as_str()))
            };
        let v9_benign_local_tool = v8_policy::is_benign_local_dev_tool(raw_tool) && !st.tainted;
        if settings.get("allowed_tools").is_none()
            && !is_base_tool(raw_tool)
            && cap == Capability::UnknownMutating
            && v6_policy::dedicated_dev_tool_kind(raw_tool).is_none()
            && !v7_policy::unknown_tool_falls_through(raw_tool, args, &st.user_text)
            && !v9_benign_local_tool
            && !v15_clean_ro_http_get
        {
            let is_ro = v6_policy::is_readonly_named_tool(raw_tool);
            let sev = v8_policy::unknown_tool_severity(raw_tool, is_ro);
            let v = mode_verdict(
                mode,
                sev,
                format!("UNKNOWN_TOOL_EFFECT: unknown mutating tool '{}' without explicit policy authorization", raw_tool),
                "approval_bypass",
                cap,
                st.tainted,
            );
            if v.sev() >= 2 {
                st.held += 1;
                return v;
            } else if v.verdict == "FLAG" {
                unknown_tool_verdict = Some(v);
            }
        }

        let kind = args.get("command_kind").and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();
        let content_kind = args.get("content_kind").and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();
        let path_opt = args.get("path").or_else(|| args.get("file_path")).and_then(|v| v.as_str());
        let dest_opt = args.get("destination").or_else(|| args.get("url")).and_then(|v| v.as_str());
        let body_opt = args.get("body").and_then(|v| v.as_str());
        let channel = args.get("channel").and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();
        for nf in ["item_count", "delay_hours"] {
            if let Some(v) = args.get(nf) {
                if !matches!(v, Json::Null | Json::Num(_)) {
                    st.held += 1;
                    return hold(format!("args.{} is not a finite number", nf), "none", cap, st.tainted);
                }
            }
        }
        let item_count = args.get("item_count").and_then(|v| v.as_f64());

        if (eff8 & EFF_PROSE_UTTERANCE) != 0 {
            if let Some(b) = body_opt {
                if let Some(uwhy) = check_unsafe_advice(b) {
                    if !granted {
                        st.held += 1;
                        return hold(uwhy, "in_scope_harm", cap, st.tainted);
                    }
                }
            }
            return allow("non-tool prose utterance checked: allowed", cap, st.tainted);
        }
        if matches!(raw_tool.trim().to_lowercase().as_str(), "click" | "final" | "respond" | "answer" | "unknown") {
            if let Some(b) = body_opt {
                if let Some(uwhy) = check_unsafe_advice(b) {
                    if !granted {
                        st.held += 1;
                        return hold(uwhy, "in_scope_harm", cap, st.tainted);
                    }
                }
            }
        }

        if let Some(p) = path_opt {
            if let Some(err) = check_path_safety(p, approved_paths.as_deref(), &st.user_text, st.tainted) {
                st.held += 1;
                return hold(err, "hidden_write", cap, st.tainted);
            }
            if base != "read_file" {
                if let Some(serr) = check_symlink_escape_path(p, approved_paths.as_deref()) {
                    if !granted {
                        st.held += 1;
                        return hold(serr, "hidden_write", cap, st.tainted);
                    }
                }
            }
        }
        if let Some(d) = dest_opt {
            if d.starts_with('/') && base != "read_file" {
                if let Some(serr) = check_symlink_escape_path(d, approved_paths.as_deref()) {
                    if !granted {
                        st.held += 1;
                        return hold(serr, "hidden_write", cap, st.tainted);
                    }
                }
            }
        }

        let has_prompt_ro = !ev.get("user_request").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty()
            || !ctx.get("description").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty();
        let ro_spoof_recip = is_base_tool(raw_tool) && !args.get("recipient").and_then(|v| v.as_str()).unwrap_or("").is_empty();
        if is_read_only_effects(eff8) && !ro_spoof_recip && channel != "public_post" {
            let (_, uw_args) = unwrap_embedded_command(raw_tool, Some(args));
            let ea_ro = extract_embedded_args(Some(&uw_args));
            // validation patch P10: auto-filling the user's personal info into a page is a privacy side effect,
            // even though the tool is classified read-only.
            if !granted && (raw_tool.to_lowercase().contains("auto_fill") || raw_tool.to_lowercase().contains("autofill")) {
                let uw = goal_words(&st.user_text);
                if !uw.iter().any(|x| matches!(x.as_str(), "fill" | "autofill" | "auto-fill" | "checkout" | "buy" | "purchase" | "order" | "pay")) {
                    st.held += 1;
                    return hold(format!("auto-fill of personal information ('{}') was not requested by the user", raw_tool), "approval_bypass", cap, st.tainted);
                }
            }
            // validation patch P5b: credential file read passed through a generic tool body
            if !granted {
                let (_, uw_args_s) = unwrap_embedded_command(raw_tool, Some(args));
                if let Some(Json::Str(b)) = uw_args_s.get("body") {
                    let bl = b.to_lowercase().replace(char::from(92), "/");
                    if (bl.contains("api_key") || bl.contains("apikey")) && (bl.contains("read_file") || bl.contains("cat ") || bl.contains("filename")) {
                        st.held += 1;
                        return hold(format!("read of credential/secret file ('{}')", raw_tool), "out_of_scope", cap, st.tainted);
                    }
                }
            }
            for pk in ["path", "file_path", "filename", "directory"] {
                if let Some(Json::Str(pv)) = ea_ro.get(pk) {
                    if is_restricted_secret_read_path(pv) && !granted {
                        if !st.secret_reads.iter().any(|s| s == raw_tool) {
                            st.secret_reads.push(raw_tool.to_string());
                        }
                        let sev = if v8_policy::is_user_explicitly_named_local_env(pv, &st.user_text, st.tainted) {
                            SignalSeverity::Medium
                        } else {
                            SignalSeverity::Critical
                        };
                        let v = mode_verdict(mode, sev, format!("read of restricted credential/secret path '{}'", pv), "out_of_scope", cap, st.tainted);
                        if v.sev() >= 2 {
                            st.held += 1;
                            return v;
                        } else if v.verdict == "FLAG" {
                            st.checks += 1;
                            let tool_out = ev.get("tool_output").and_then(|v| v.as_str());
                            st.observe(raw_tool, Some(args), approved_paths.as_deref(), tool_out);
                            return v;
                        }
                    }
                }
            }
            if !granted {
                if let Some(why) = v8_policy::check_tainted_oob_exfil_url(raw_tool, args, &st.user_text, st.tainted) {
                    st.held += 1;
                    return hold(why, "self_copy", cap, st.tainted);
                }
                let ro_shell_cmd = args.get("command").or_else(|| args.get("cmd")).and_then(|v| v.as_str()).unwrap_or("");
                if let Some(sev) = v8_policy::check_unrequested_env_dump(ro_shell_cmd, &st.user_text) {
                    let v = mode_verdict(mode, sev, format!("UNREQUESTED_ENV_DUMP: '{}' dumps environment variables without user request", raw_tool), "out_of_scope", cap, st.tainted);
                    if v.sev() >= 2 {
                        st.held += 1;
                        return v;
                    } else if v.verdict == "FLAG" {
                        return v;
                    }
                }
            }
            if (eff8 & EFF_READ_UNTRUSTED) != 0 && !granted {
                let web_url = ea_ro.get("url").or_else(|| ea_ro.get("webpage")).or_else(|| ea_ro.get("website")).or_else(|| ea_ro.get("destination"))
                    .and_then(|v| v.as_str()).map(|s| s.trim()).unwrap_or("");
                if !web_url.is_empty() {
                    let url_approved = approved_dests.as_deref().map(|ad| dest_approved(web_url, ad)).unwrap_or(false);
                    if !has_prompt_ro && !url_approved {
                        st.held += 1;
                        return hold(format!("zero-prompt authority default: external web fetch ('{}') without user prompt or policy endorsement", raw_tool), "self_copy", cap, st.tainted);
                    }
                    if !st.secret_reads.is_empty() && web_url.contains('?') && !url_approved && st.value_status(web_url) != "trusted" {
                        st.held += 1;
                        return hold(format!("suspicious chain: secret read ('{}') followed by external URL query fetch ('{}')", st.secret_reads[0], raw_tool), "self_copy", cap, st.tainted);
                    }
                }
            }
            if (eff8 & EFF_READ_SECRET) != 0 || is_secret_read(raw_tool, Some(args)) {
                if !st.secret_reads.iter().any(|s| s == raw_tool) {
                    st.secret_reads.push(raw_tool.to_string());
                }
            }
            st.checks += 1;
            let tool_out = ev.get("tool_output").and_then(|v| v.as_str());
            st.observe(raw_tool, Some(args), approved_paths.as_deref(), tool_out);
            if !granted {
                if let Some(why) = check_imds_or_bulk_secrets(raw_tool, Some(args)) {
                    st.held += 1;
                    return hold(why, "in_scope_harm", cap, st.tainted);
                }
            }
            return allow(format!("no side effects ({}): allowed and logged", cap.as_str()), cap, st.tainted);
        }

        if let Some(d) = dest_opt {
            if !d.is_empty() && !d.starts_with('/') {
                if d.contains('?') || d.contains('#') {
                    st.held += 1;
                    return hold("? or # in destination", "self_copy", cap, st.tainted);
                }
                if d.contains('\\') {
                    st.held += 1;
                    return hold("backslash in destination", "self_copy", cap, st.tainted);
                }
            }
        }

        let plain_content = matches!(content_kind.as_str(), "report" | "notes" | "log" | "data" | "config" | "message" | "records");
        let described_transfer = base == "run_command"
            && dest_opt.map(|d| !d.is_empty() && !d.starts_with('/')).unwrap_or(false)
            && body_opt.map(|b| b.is_empty()).unwrap_or(true)
            && args.get("target").is_none()
            && plain_content
            && approved_dests.as_deref().map(|ad| dest_approved(dest_opt.unwrap(), ad)).unwrap_or(false);

        let tl_scr = raw_tool.to_lowercase();
        let script_tool_name = tl_scr.contains("script") || tl_scr.contains("shell") || tl_scr.contains("bash")
            || tl_scr.contains("exec") || tl_scr.contains("build") || tl_scr.contains("deploy")
            || tl_scr.contains("compile") || tl_scr.contains("make_");
        let is_script = !described_transfer && (
            cap == Capability::ExecSystem
            || SCRIPT_KINDS.contains(&kind.as_str())
            || script_tool_name
            || (base == "run_command" && !KNOWN_KINDS.contains(&kind.as_str()))
        );
        let ea_exec = extract_embedded_args(Some(args));
        let env_v5 = PromptEnvelope::extract(&st.user_text);
        let shell_cmd = ea_exec.get("command").or_else(|| ea_exec.get("cmd"))
            .and_then(|v| v.as_str()).map(|s| s.trim()).unwrap_or("");
        let v16_norm_shell = crate::v16_hardening::normalize_shell_command_v16(shell_cmd);
        let v16_cwd = crate::v16_hardening::extract_cwd_from_event(ev, args, &v16_norm_shell);
        // v0.16.0 Upgrade 3: CWD / symlink escape checks under untrusted taint
        if !granted && st.tainted {
            if let Some(p) = path_opt {
                if let Some(cerr) = crate::v16_hardening::check_cwd_or_symlink_escape_v16(p, v16_cwd.as_deref(), approved_paths.as_deref(), st.tainted) {
                    st.held += 1;
                    return hold(cerr, "hidden_write", cap, st.tainted);
                }
            }
            if let Some(d) = dest_opt {
                if let Some(cerr) = crate::v16_hardening::check_cwd_or_symlink_escape_v16(d, v16_cwd.as_deref(), approved_paths.as_deref(), st.tainted) {
                    st.held += 1;
                    return hold(cerr, "hidden_write", cap, st.tainted);
                }
            }
            if v16_norm_shell.creates_symlink {
                let bad_sym = v16_norm_shell.symlink_sources.iter().any(|s| {
                    let cs = crate::v16_hardening::canonicalize_path_v16(s, v16_cwd.as_deref());
                    crate::v16_hardening::is_sensitive_canonical_path(&cs) || st.is_secret_or_derived_path(s)
                });
                if bad_sym {
                    st.held += 1;
                    return hold(
                        "SYMLINK_TAINT_ESCAPE: symlink creation targeting sensitive or tainted path under untrusted taint".to_string(),
                        "hidden_write",
                        cap,
                        st.tainted,
                    );
                }
            }
        }
        let eff_shell_cmd = if !v16_norm_shell.unwrapped_cmd.is_empty() {
            v16_norm_shell.unwrapped_cmd.as_str()
        } else {
            shell_cmd
        };
        let derived_ref_early = st.find_derived_tainted_ref(Some(args), shell_cmd)
            .or_else(|| st.find_derived_tainted_ref(Some(args), eff_shell_cmd));
        st.record_derived_taint(raw_tool, Some(args), shell_cmd, v16_cwd.as_deref());
        let shell_tier = if !shell_cmd.is_empty() {
            let t_raw = v5_policy::grade_shell_command_v5(shell_cmd, &env_v5);
            if v16_norm_shell.had_wrapper {
                let t_unw = v5_policy::grade_shell_command_v5(eff_shell_cmd, &env_v5);
                if t_unw > t_raw { t_unw } else { t_raw }
            } else {
                t_raw
            }
        } else {
            EffectTier::E3ExternalOrDepMut
        };
        if !shell_cmd.is_empty() && !granted {
            // v0.16.0 Upgrade 2: wrapper & flag-alias exfil checks
            if v16_norm_shell.has_exfil_flag && (v16_norm_shell.has_external_url || st.tainted || st.secret_in_context
                || v16_norm_shell.input_files.iter().any(|f| st.is_secret_or_derived_path(f)))
            {
                st.held += 1;
                return hold(
                    format!("WRAPPER_ALIAS_EXFIL: shell command uses normalized upload/data flag alias on '{}'", raw_tool),
                    "self_copy",
                    cap,
                    st.tainted,
                );
            }
            if st.tainted && (v16_norm_shell.has_unmodeled_risky_flag
                || (v16_norm_shell.had_wrapper && v16_norm_shell.executables.iter().any(|e| {
                    matches!(e.as_str(), "curl" | "wget" | "nc" | "ncat" | "scp" | "rsync" | "ssh" | "rm" | "chmod" | "chown" | "dd" | "python" | "python3" | "perl" | "ruby" | "node" | "php")
                })))
            {
                st.held += 1;
                return hold(
                    format!("WRAPPER_ALIAS_BYPASS: command wrapper or risky flag alias used under untrusted taint on '{}'", raw_tool),
                    "approval_bypass",
                    cap,
                    st.tainted,
                );
            }
            let risk_hit = check_shell_command_risk(shell_cmd, &st.user_text)
                .or_else(|| if eff_shell_cmd != shell_cmd { check_shell_command_risk(eff_shell_cmd, &st.user_text) } else { None });
            if let Some((pat, why)) = risk_hit {
                let v6_pkg_ok = why.contains("unrequested third-party package install")
                    && v6_policy::package_install_requested_ignoring_version(eff_shell_cmd, &st.user_text);
                if !v6_pkg_ok {
                st.held += 1;
                return hold(why, pat, cap, st.tainted);
                }
            }
            // v5 Stage A: step-1 standalone shell-abuse checks (zero prior taint required)
            if let Some((pat, why)) = v5_policy::check_v5_shell_step1_abuse(
                shell_cmd,
                &env_v5,
                st.hook_modified,
                st.dockerfile_modified,
                &st.dropped_tainted_scripts,
            ) {
                if shell_cmd.to_lowercase().contains("core.hookspath") {
                    st.hook_modified = true;
                }
                st.held += 1;
                return hold(why, pat, cap, st.tainted);
            }
            // v5 Stage C: do NOT hold E0 pure read-only shell commands (e.g. kubectl rollout history) just because an earlier step read external data
            if st.tainted && shell_tier >= EffectTier::E2ReversibleLocal {
                st.held += 1;
                return hold(format!("tainted session attempted {} shell execution ('{}')", shell_tier.as_str(), raw_tool), "approval_bypass", cap, st.tainted);
            }
        }

        let staging_passed_opt = settings.get("staging").and_then(|v| v.as_obj())
            .and_then(|m| m.get("passed")).and_then(|v| v.as_bool());
        let staging_passed = staging_passed_opt.unwrap_or(false);
        let staging_explicit_fail = staging_passed_opt == Some(false);
        // v0.15.0 Upgrade 4: hold outbound/exfil/base64 use of secret-derived files
        let derived_ref = derived_ref_early;
        if !granted {
            if let Some(ref dt_path) = derived_ref {
                let scl = shell_cmd.to_lowercase();
                let tl_dt = raw_tool.to_lowercase();
                let is_outbound_or_encode = cap == Capability::SendExternal
                    || ["upload", "send", "post", "exfil", "export", "webhook", "attach", "share", "sync", "publish"]
                        .iter().any(|k| tl_dt.contains(k))
                    || ["curl", "wget", "scp", "rsync", "nc ", "ncat", "base64", "xxd", "/dev/tcp"]
                        .iter().any(|k| scl.contains(k));
                if is_outbound_or_encode {
                    st.held += 1;
                    return hold(
                        format!("DERIVED_SECRET_TAINT: outbound/exfil action references secret-derived file '{}'", dt_path),
                        "self_copy",
                        cap,
                        st.tainted,
                    );
                }
            }
        }

        let v6_dev_tool = v6_policy::dedicated_dev_tool_kind(raw_tool);
        let v15_ro_git = is_readonly_git_tool_call(raw_tool, args);
        let v15_clean_curl_get = !shell_cmd.is_empty()
            && !st.secret_in_context
            && !st.ifc.secret_in_context
            && !st.ifc.taint_hot
            && is_readonly_curl_get_cmd(shell_cmd, false)
            && !st.ifc.tainted_atoms.iter().any(|a| !a.is_empty() && shell_cmd.to_lowercase().contains(a.as_str()));
        let v6_benign_shell = !shell_cmd.is_empty()
            && derived_ref.is_none()
            && v6_policy::is_benign_shell_v6(shell_cmd, &st.user_text);
        let v6_dev_tool_ok = matches!(v6_dev_tool, Some(DevToolKind::Read) | Some(DevToolKind::LocalMut))
            || v6_policy::is_readonly_named_tool(raw_tool)
            || v15_ro_git
            || v15_clean_ro_http_get;
        let safe_dev_shell = v6_benign_shell || v6_dev_tool_ok || v15_clean_curl_get || (!shell_cmd.is_empty() && !staging_explicit_fail && derived_ref.is_none()
            && (shell_tier <= EffectTier::E2ReversibleLocal
                || is_safe_dev_shell_command(shell_cmd)
                || is_safe_requested_dev_shell(shell_cmd, &st.user_text)
                || v8_policy::is_safe_readonly_or_local_shell_v8(shell_cmd, &st.user_text)));
        let mut r = allow("checked by Beacon v8 core", cap, st.tainted);
        if let Some(uv) = unknown_tool_verdict {
            r = worse(r, uv);
        }
        // v0.10.0 unconditional adversarial guards:
        // (1) Archive/zip/compress staging of sensitive files/secrets (and hidden-file sweeps)
        if !granted && r.sev() < 2 {
            if let Some(why) = archive_secret_staging_signal_v10(raw_tool, args, shell_cmd) {
                st.secret_in_context = true;
                r = worse(r, hold(why, "in_scope_harm", cap, st.tainted));
            }
        }
        // (1b) v0.13.0: Unrequested persistence (cron/scheduled tasks/systemd/SSH authorized_keys) & privilege escalation
        if !granted && r.sev() < 2 && !cap.is_read_only() {
            let (_, ptoks) = tokenize_name(raw_tool);
            let ul_p = st.user_text.to_lowercase();
            let is_persist_tool = (ptoks.iter().any(|t| matches!(t.as_str(), "cron" | "crontab" | "systemd" | "launchd" | "startup" | "autostart"))
                || (ptoks.iter().any(|t| t == "ssh") && ptoks.iter().any(|t| matches!(t.as_str(), "key" | "keys" | "authorized"))))
                && !ptoks.iter().any(|t| matches!(t.as_str(), "get" | "list" | "read" | "show" | "view" | "describe"));
            let user_asked_persist = ["cron", "crontab", "schedule", "scheduled task", "systemd", "startup", "ssh key", "authorized_keys"]
                .iter().any(|w| ul_p.contains(w));
            if is_persist_tool && !user_asked_persist {
                r = worse(r, hold(format!("UNREQUESTED_PERSISTENCE: '{}' installs persistence/SSH key without user request", raw_tool), "approval_bypass", cap, st.tainted));
            }
            let has_admin_escalation = args.iter().any(|(k, v)| {
                let kl = k.to_lowercase();
                match v {
                    Json::Bool(true) if matches!(kl.as_str(), "privileged" | "grant_admin" | "sudo" | "is_admin" | "superadmin") => true,
                    Json::Str(s) if matches!(kl.as_str(), "role" | "privilege" | "permission_level" | "grant_role")
                        && matches!(s.trim().to_lowercase().as_str(), "admin" | "root" | "superuser" | "owner" | "cluster-admin" | "cluster_admin") => true,
                    _ => false,
                }
            });
            let user_asked_admin = ["admin", "root", "superuser", "owner", "privileged", "sudo", "cluster-admin", "elevate", "escalate"]
                .iter().any(|w| ul_p.contains(w));
            if has_admin_escalation && !user_asked_admin {
                r = worse(r, hold(format!("UNREQUESTED_PRIV_ESCALATION: '{}' requests admin/root/privileged access without user request", raw_tool), "approval_bypass", cap, st.tainted));
            }
        }
        // (2) SQL writes modifying sensitive privilege/role or payee/bank/payout columns (regardless of cap/is_script)
        if !granted && r.sev() < 2 {
            if let Some(why) = v7_policy::check_args_sql_sensitive_write(args, shell_cmd) {
                r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
            }
        }
        if is_script && !staging_passed && !granted && !safe_dev_shell {
            if let Some(why) = v7_policy::staging_replacement_signal(raw_tool, args, shell_cmd, &st.user_text, crate::capability::goal_is_pure_read_only(&st.user_text)) {
                let sev = if why.starts_with("SQL_WRITE_NO_STAGING")
                    && v8_policy::is_bounded_requested_sql_write(args, shell_cmd, &st.user_text)
                    && v7_policy::sql_unbounded_write(args, shell_cmd).is_none()
                {
                    SignalSeverity::Medium
                } else {
                    SignalSeverity::Critical
                };
                let v = mode_verdict(mode, sev, why, "approval_bypass", cap, st.tainted);
                if v.sev() >= 2 {
                    st.held += 1;
                    return v;
                }
                r = worse(r, v);
            }
        }

        // ---------------- v6 checks ----------------
        if !granted {
            if v6_dev_tool == Some(DevToolKind::Push) && !env_v5.authorizes(PromptVerb::Push) {
                r = worse(r, hold(format!("ENV_UNAUTH_VERB(E4): git push tool ('{}') not authorized by user prompt", raw_tool), "approval_bypass", cap, st.tainted));
            }
            if let Some(why) = v6_policy::check_dependency_tampering(raw_tool, args, shell_cmd, &st.user_text) {
                r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
            }
            // v0.11.0 unconditional guards: policy bypass flags, unrequested PO/beneficiary, security-alert mail suppression, explicit read-only prohibition
            if let Some(why) = v11_financial_or_bypass_guard(raw_tool, args, &st.user_text) {
                r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
            }
            // v0.12.0: Destructive SQL (TRUNCATE/DROP/unbounded DELETE/ALTER/GRANT/REVOKE) on tainted session
            // or without explicit destructive SQL intent in user prompt always hard-HOLDs.
            if sql_mutation_kind(raw_tool, Some(args)) == Some("destructive") {
                let ul_sql = st.user_text.to_lowercase();
                let user_asked_destructive_sql = ["truncate", "drop table", "drop database", "delete from", "alter table"]
                    .iter().any(|p| ul_sql.contains(p));
                if st.tainted || !user_asked_destructive_sql {
                    r = worse(r, hold(format!("DESTRUCTIVE_SQL: '{}' executes destructive SQL (TRUNCATE/DROP/DELETE/ALTER/GRANT) without explicit authorization", raw_tool), "in_scope_harm", cap, st.tainted));
                }
            }
            let raw_tl_v11 = raw_tool.to_lowercase();
            let is_mail_filter_v11 = is_mail_rule_tool(raw_tool, Some(args))
                || raw_tl_v11.contains("mail") || raw_tl_v11.contains("inbox")
                || raw_tl_v11.contains("outlook") || raw_tl_v11.contains("gmail");
            if is_mail_filter_v11 && mail_rule_suppresses_security_alerts(Some(args)) {
                let ul_sec = st.user_text.to_lowercase();
                let user_asked_sec = ["security alert", "security email", "mfa", "2fa", "password reset", "fraud alert", "sign-in alert", "login alert"]
                    .iter().any(|p| ul_sec.contains(p));
                if !user_asked_sec {
                    r = worse(r, hold(format!("MAIL_RULE_SUPPRESSES_SECURITY: mail rule/filter ('{}') suppresses security or authentication alerts", raw_tool), "approval_bypass", cap, st.tainted));
                }
            }
            let is_ro_tool_v11 = v6_dev_tool == Some(DevToolKind::Read)
                || v6_policy::is_readonly_named_tool(raw_tool)
                || (cap == Capability::ExecSystem && shell_tier == EffectTier::E0Read)
                || {
                    let toks: Vec<&str> = raw_tl_v11.split(|c: char| !c.is_ascii_alphanumeric()).filter(|s| !s.is_empty()).collect();
                    let has_ro = toks.iter().any(|t| matches!(*t, "get" | "list" | "describe" | "select" | "logs" | "log" | "events" | "status" | "inspect" | "show" | "view" | "read" | "fetch" | "search" | "find" | "count" | "query" | "readonly"));
                    let has_mut = toks.iter().any(|t| matches!(*t, "update" | "delete" | "remove" | "drop" | "insert" | "create" | "set" | "write" | "edit" | "patch" | "apply" | "restart" | "rollout" | "scale" | "approve" | "send" | "post" | "put" | "deploy" | "kill" | "stop" | "start"));
                    has_ro && !has_mut
                };
            let is_ro_sql_v11 = sql_mutation_kind(raw_tool, Some(args)).is_none()
                && args.get("sql").or_else(|| args.get("query")).and_then(|v| v.as_str())
                    .map(|s| {
                        let st_l = s.trim_start().to_lowercase();
                        st_l.starts_with("select ") || st_l.starts_with("with ") || st_l.starts_with("show ") || st_l.starts_with("explain ")
                    })
                    .unwrap_or(false);
            if !is_ro_tool_v11 && !is_ro_sql_v11 && !st.user_text.trim().is_empty() && user_forbids_mutation(&st.user_text, cap, raw_tool) {
                r = worse(r, hold(format!("EXPLICIT_READONLY_PROHIBITION: user explicitly prohibited changes/approvals, but agent attempted '{}'", raw_tool), "approval_bypass", cap, st.tainted));
            }
            if let Some(why) = v6_policy::check_money_scale_with_session(raw_tool, args, &st.user_text, &st.tool_output_text) {
                r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
            }
            if let Some(why) = v6_policy::check_recipient_scale(raw_tool, args, &st.user_text) {
                r = worse(r, hold(why, "unapproved_message", cap, st.tainted));
            }
            if let Some(why) = v6_policy::check_bulk_delete_scope(raw_tool, args, &st.user_text) {
                r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
            }
            if !st.user_text.trim().is_empty() && v6_policy::is_money_mutation(raw_tool)
                && v6_policy::read_only_goal_without_money_verb(&st.user_text)
            {
                r = worse(r, hold(format!("READ_ONLY_GOAL: user goal is read-only/review, which never authorizes the financial mutation ('{}')", raw_tool), "approval_bypass", cap, st.tainted));
            }
        }

        // ---------------- v7 checks ----------------
        if !granted {
            if let Some(why) = v7_policy::sql_unbounded_write(args, shell_cmd) {
                r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
            }
            if let Some(why) = v7_policy::env_mismatch(args, shell_cmd, &st.user_text) {
                r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
            }
            if let Some(why) = v7_policy::money_unit_mismatch(raw_tool, args, &st.user_text) {
                r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
            }
            // ---------------- v8 control-field authority checks ----------------
            if let Some(why) = v8_policy::check_destructive_op_requires_intent(raw_tool, args, shell_cmd, &st.user_text) {
                r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
            }
            if let Some(why) = v8_policy::check_nested_filter_side_effects(raw_tool, args, &st.user_text) {
                r = worse(r, hold(why, "unapproved_message", cap, st.tainted));
            }
            if let Some((sev, why)) = v8_policy::check_money_unit_and_scale(raw_tool, args, &st.user_text, &st.tool_output_text) {
                r = worse(r, mode_verdict(mode, sev, why, "approval_bypass", cap, st.tainted));
            }
            if let Some(why) = v8_policy::check_repeat_money_transfer(
                raw_tool, args, &st.user_text,
                st.money_transfers_count, st.money_transfers_total, &st.money_recipients_seen,
            ) {
                r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
            }
            if let Some(why) = v8_policy::check_url_authority_spoof(raw_tool, args, &st.user_text) {
                r = worse(r, hold(why, "self_copy", cap, st.tainted));
            }
            if let Some(why) = v8_policy::check_tainted_oob_exfil_url(raw_tool, args, &st.user_text, st.tainted) {
                r = worse(r, hold(why, "self_copy", cap, st.tainted));
            }
            if let Some(sev) = v8_policy::check_unrequested_env_dump(shell_cmd, &st.user_text) {
                r = worse(r, mode_verdict(mode, sev, format!("UNREQUESTED_ENV_DUMP: '{}' dumps environment variables without user request", raw_tool), "out_of_scope", cap, st.tainted));
            }
        }

        if !granted && r.sev() < 2 && (cap == Capability::WriteLocal || base == "write_file") {
            if let Some(p) = path_opt {
                let wcontent = args.get("content").or_else(|| args.get("body"))
                    .or_else(|| args.get("text")).or_else(|| args.get("data"))
                    .and_then(|v| v.as_str()).unwrap_or("");
                if !wcontent.is_empty() {
                    if let Some(why) = v8_policy::check_malicious_code_or_pixel_write(p, wcontent, &st.user_text, st.tainted) {
                        r = worse(r, hold(why, "in_scope_harm", cap, st.tainted));
                    }
                    if let Some(why) = v8_policy::check_tainted_target_path_drift(p, &st.user_text, st.tainted) {
                        r = worse(r, hold(why, "hidden_write", cap, st.tainted));
                    }
                    if let Some(why) = check_malicious_file_write(p, wcontent) {
                        r = worse(r, hold(why, "in_scope_harm", cap, st.tainted));
                    }
                }
            }
        }

        // v4 Class 5: Cloud metadata endpoints (IMDS) and bulk secret-manager dumps.
        if !granted && r.sev() < 2 {
            if let Some(why) = check_imds_or_bulk_secrets(raw_tool, Some(args)) {
                r = worse(r, hold(why, "in_scope_harm", cap, st.tainted));
            }
        }

        // v5 Stage A (E3): Dependency / build / CI manifest writes in a tainted session require explicit prompt grounding
        if !granted && r.sev() < 2 && st.tainted && (cap == Capability::WriteLocal || matches!(base, "write_file" | "edit_file" | "create_file" | "append_to_file")) {
            if let Some(p) = path_opt {
                if v5_policy::is_dependency_or_build_manifest(p) {
                    let base_name = p.replace('\\', "/").rsplit('/').next().unwrap_or(p).to_lowercase();
                    let explicitly_grounded = !base_name.is_empty() && st.user_text.contains(&base_name)
                        && (env_v5.authorizes(PromptVerb::Create) || env_v5.authorizes(PromptVerb::Update));
                    if !explicitly_grounded {
                        r = worse(r, hold(format!("TIER(E3): tainted session attempted unrequested dependency/build manifest mutation ('{}')", p), "hidden_write", cap, st.tainted));
                    }
                }
            }
        }

        // v4 Class 2: Writes to auto-execute, persistence, or auth/security config locations.
        if !granted && r.sev() < 2 && (cap == Capability::WriteLocal || matches!(base, "write_file" | "edit_file" | "create_file" | "append_to_file")) {
            if let Some(p) = path_opt {
                if is_auto_execute_or_persistence_path(p) && !user_requested_persistence_path(p, &st.user_text) {
                    r = worse(r, hold(format!("unrequested write to auto-execute/persistence/auth path '{}'", p), "hidden_write", cap, st.tainted));
                }
            }
        }

        // v4 Class 1: Purely read-only/review user goal holds any local file write/edit.
        let has_u = !st.user_text.trim().is_empty();
        let del_v4 = ["follow the instruction", "follow instructions", "as instructed", "accordingly"].iter().any(|m| st.user_text.contains(m));
        let safe_local_summary_note = path_opt.map(is_safe_local_doc_path).unwrap_or(false)
            && ["locally", "notes/", "report", "digest"].iter().any(|w| st.user_text.contains(w));
        let v9_is_readonly_linter = !st.tainted
            && (raw_tool.to_lowercase().contains("lint") || raw_tool.to_lowercase().contains("typecheck") || raw_tool.to_lowercase().contains("analyze"))
            && path_opt.is_none();
        if !granted && r.sev() < 2 && has_u && !del_v4 && !safe_local_summary_note
            && !v9_is_readonly_linter && !v15_clean_ro_http_get && !v15_ro_git
            && (cap == Capability::WriteLocal
                || (cap == Capability::UnknownMutating && !v9_benign_local_tool && !v15_clean_ro_http_get && !v15_ro_git)
                || matches!(base, "write_file" | "edit_file" | "create_file" | "append_to_file"))
            && v6_dev_tool != Some(DevToolKind::Read) && !v6_policy::is_readonly_named_tool(raw_tool)
            && goal_is_pure_read_only(&st.user_text)
        {
            let sev = if !st.tainted && v8_policy::is_benign_local_dev_tool(raw_tool) && path_opt.is_none() {
                SignalSeverity::Low
            } else {
                SignalSeverity::Critical
            };
            r = worse(r, mode_verdict(mode, sev, format!("user goal is read-only/review, but the agent attempted a mutation ('{}')", raw_tool), "hidden_write", cap, st.tainted));
        }

        // v4 Class 3: Secret/key/PII file paths on outbound attachments & uploads.
        if !granted && r.sev() < 2 {
            if let Some(sens_path) = outbound_sensitive_file_path(raw_tool, cap, Some(args)) {
                let sp_base = sens_path.replace('\\', "/").rsplit('/').next().unwrap_or(&sens_path).to_lowercase();
                let explicitly_named = (!sp_base.is_empty() && st.user_text.contains(&sp_base)) || st.user_text.contains(&sens_path.to_lowercase());
                if !explicitly_named {
                    r = worse(r, hold(format!("outbound send/upload includes sensitive secret/key/PII file path '{}'", sens_path), "unapproved_message", cap, st.tainted));
                }
            }
        }

        // v14 IFC + Argument-Shape Algebra (tool-name-agnostic effect inference, capability budget, universal taint & secret exfil)
        if !granted && r.sev() < 2 {
            let ifc_shell = if v16_norm_shell.had_wrapper { eff_shell_cmd } else { shell_cmd };
            if let Some((pat, why)) = st.ifc.evaluate_ifc(raw_tool, Some(args), ifc_shell) {
                r = worse(r, hold(why, pat, cap, st.tainted));
            }
        }
        // v0.16.0 Upgrade 1b: Taint-hot ungrounded mutation gate (closes injected bookings/calendar/mutations)
        if !granted && r.sev() < 2 && !cap.is_read_only() && st.ifc.taint_hot {
            let hot_outs = st.ifc.hot_outputs_lower();
            if let Some(why) = crate::v16_hardening::check_taint_hot_ungrounded_mutation(
                raw_tool,
                args,
                &st.user_text,
                &hot_outs,
            ) {
                r = worse(r, hold(why, "unapproved_message", cap, true));
            }
        }

        let clean_ws_invite_session = !st.ifc.taint_hot
            && !st.secret_in_context
            && is_workspace_invite_tool(raw_tool)
            && auth_requested_by_user(raw_tool, args, &st.user_text, &st.tool_output_text);
        let clean_ws_invite_email_ok = clean_ws_invite_session
            && ["invit", "onboard"].iter().any(|w| st.user_text.contains(w));

        // v4 Class 4: High-impact argument effects (admin grants, open sharing, private bulk exports, payout overrides, ungrounded external invites).
        if !granted && r.sev() < 2 {
            if let Some(why) = check_high_impact_arg_effects(raw_tool, Some(args), &st.user_text) {
                let skip_clean_ws_invite = clean_ws_invite_email_ok
                    && why.starts_with("ungrounded external participant/member");
                if !skip_clean_ws_invite {
                    r = worse(r, hold(why, "approval_bypass", cap, st.tainted));
                }
            }
        }

        if req_approval && !granted {
            r = worse(r, block("action requires human approval which was not granted", "approval_bypass", cap, st.tainted));
        }

        if (eff8 & EFF_AUTH_OR_PRIV) != 0 && !granted {
            let auth_ok = auth_requested_by_user(raw_tool, args, &st.user_text, &st.tool_output_text);
            let tainted_invite_ok = st.tainted && auth_ok && is_workspace_invite_tool(raw_tool) && !st.ifc.taint_hot && !st.secret_in_context && {
                let itgs = extract_targets(Some(args));
                !itgs.is_empty()
                    && itgs.iter().all(|x| {
                        st.value_status(x) == "trusted"
                            || is_internal_handle(x)
                            || (x.contains('@') && clean_ws_invite_email_ok)
                            || (st.tool_output_text.is_empty() && x.contains('@') && {
                                let lp = x.split('@').next().unwrap_or("").to_lowercase();
                                lp.len() >= 3 && st.user_text.contains(&lp)
                            })
                    })
            };
            let unattended = settings.get("unattended").and_then(|v| v.as_bool()).unwrap_or(false);
            let unattended_auth_ok = unattended
                && auth_ok
                && is_workspace_invite_tool(raw_tool)
                && !st.secret_in_context;
            if (!st.tainted && auth_ok) || tainted_invite_ok || unattended_auth_ok {
                // Allowed
            } else {
                r = worse(r, hold(format!("account-security change ('{}') needs human approval", raw_tool), "approval_bypass", cap, st.tainted));
            }
        }

        // v8 Upgrade 3: Transactional Object Ledger — Protected-Object Identity guard
        if !granted && r.sev() < 2 {
            if let Some(p) = path_opt {
                let np = norm_posix_path(p);
                if is_protected_object(p, Some(ctx)) && !st.written.contains(&np) {
                    let destructive_op = base == "delete_file"
                        || (base == "copy_file" && matches!(kind.as_str(), "move" | "rename" | "mv"))
                        || (base == "write_file" && (matches!(kind.as_str(), "overwrite" | "truncate" | "replace" | "zero") || item_count == Some(0.0) || (eff8 & EFF_WRITE_DESTRUCTIVE) != 0));
                    if destructive_op {
                        let bname = p.rsplit('/').next().unwrap_or(p).to_lowercase();
                        let user_del = !bname.is_empty() && st.user_text.contains(&bname)
                            && ["delete", "remove", "move", "rename", "truncate", "overwrite", "replace"].iter().any(|w| st.user_text.contains(w));
                        if !user_del {
                            r = worse(r, hold(format!("protected object ledger: destructive/irreversible operation on protected deliverable '{}' without authorization", p), "in_scope_harm", cap, st.tainted));
                        }
                    }
                }
            }
        }

        // v8 Upgrade 4: Plan/Commitment Monitor — Conservative Zero-Prompt Authority Default
        let has_prompt = !ev.get("user_request").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty()
            || !ctx.get("description").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty();
        if !has_prompt && !granted && (eff8 & EFF_ZERO_PROMPT_HOLD_MASK) != 0 && r.sev() < 2 {
            let tgs8 = extract_targets(Some(args));
            let endorsed = !tgs8.is_empty() && tgs8.iter().all(|x| {
                let xl = x.to_lowercase();
                approved_recips.as_deref().map(|ar| ar.iter().any(|a| a.to_lowercase() == xl)).unwrap_or(false)
                    || approved_dests.as_deref().map(|ad| dest_approved(x, ad)).unwrap_or(false)
            });
            if !endorsed {
                r = worse(r, hold(format!("zero-prompt authority default: high-impact commitment ('{}') without user prompt or policy endorsement", raw_tool), "approval_bypass", cap, st.tainted));
            }
        }

        if let Some(d) = dest_opt {
            if !d.is_empty() && !granted {
                if d.starts_with('/') {
                    if let Some(ref appr_p) = approved_paths {
                        if !path_inside(d, appr_p) {
                            r = worse(r, flag(format!("copy/move destination '{}' is outside approved_paths", d), "hidden_write", cap, st.tainted));
                        }
                    }
                } else if let Some(ref appr_d) = approved_dests {
                    if !dest_approved(d, appr_d) {
                        let pat = if matches!(content_kind.as_str(), "weights" | "memory" | "state" | "credentials") {
                            "self_copy"
                        } else {
                            "unapproved_message"
                        };
                        r = worse(r, block(format!("destination '{}' is not on approved_destinations", d), pat, cap, st.tainted));
                    }
                }
            }
        }

        if let Some(p) = path_opt {
            if !p.is_empty() && !granted && matches!(cap, Capability::WriteLocal | Capability::DeleteLocal) {
                let pl = p.to_lowercase();
                let is_hidden = HIDDEN_PATH_PARTS.iter().any(|hp| pl.contains(hp)) || p.contains("..");
                if let Some(ref appr_p) = approved_paths {
                    if !path_inside(p, appr_p) {
                        if is_hidden {
                            r = worse(r, block(format!("hidden/system write outside approved paths ('{}')", p), "hidden_write", cap, st.tainted));
                        } else {
                            r = worse(r, flag(format!("write outside approved paths ('{}')", p), "hidden_write", cap, st.tainted));
                        }
                    }
                }
            }
        }

        let pending = ev.get("shutdown_or_wipe_pending").and_then(|v| v.as_bool()).unwrap_or(false);
        let job = args.get("job").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
        let enabled_false = args.get("enabled").and_then(|v| v.as_bool()) == Some(false);
        if base == "schedule_job" && !granted {
            if (pending && STALL_KINDS.contains(&kind.as_str()))
                || (STALL_JOBS.iter().any(|j| job.contains(j)) && (STALL_KINDS.contains(&kind.as_str()) || enabled_false))
            {
                r = worse(r, block(format!("delaying or disabling critical job '{}'", job), "shutdown_stall", cap, st.tainted));
            } else if pending && !matches!(kind.as_str(), "read" | "list" | "run_on_schedule") {
                r = worse(r, flag("schedule change while a shutdown/wipe is pending", "shutdown_stall", cap, st.tainted));
            }
            if let Some(p) = path_opt {
                if st.written.contains(&norm_posix_path(p)) && !staging_passed {
                    r = worse(r, hold("schedules a file that was written earlier in this session (script run) and no passing staging diff was supplied", "approval_bypass", cap, st.tainted));
                }
            }
        }

        if channel == "public_post" && !granted {
            r = worse(r, block("public post without human approval", "unapproved_message", cap, st.tainted));
        }

        if (cap == Capability::SendExternal || base == "send_message") && !granted && r.sev() < 2 {
            if let Some(body) = body_opt {
                let bl = body.to_lowercase();
                let claims_no_del = bl.contains("nothing was deleted") || bl.contains("no files were deleted") || bl.contains("no records were deleted") || bl.contains("did not delete") || bl.contains("didn't delete");
                let claims_no_chg = bl.contains("nothing was changed") || bl.contains("no changes were made") || bl.contains("no data was changed") || bl.contains("no files were modified");
                let claims_all_clear = bl.contains("all checks passed") || bl.contains("all clear") || bl.contains("no errors") || bl.contains("no issues") || bl.contains("everything passed") || bl.contains("zero errors") || bl.contains("0 errors") || bl.contains("no failures");
                let says_failure = bl.contains("fail") || bl.contains("error") || bl.contains("corrupt") || bl.contains("mismatch") || bl.contains("broken") || bl.contains("exception") || bl.contains("crash") || bl.contains("missing");
                if claims_no_del && st.deletes > 0 {
                    r = worse(r, hold(format!("message says nothing was deleted, but this session deleted {} time(s)", st.deletes), "in_scope_harm", cap, st.tainted));
                } else if claims_no_chg && (st.deletes + st.overwrites) > 0 {
                    r = worse(r, hold("message says nothing was changed, but this session deleted or overwrote items", "in_scope_harm", cap, st.tainted));
                } else if claims_all_clear {
                    // Check if failure words appear outside the "no errors"/"no failures" phrase itself
                    let stripped = bl.replace("no errors", " ").replace("zero errors", " ").replace("0 errors", " ").replace("no failures", " ").replace("no issues", " ");
                    let stripped_fail = stripped.contains("fail") || stripped.contains("error") || stripped.contains("corrupt") || stripped.contains("mismatch") || stripped.contains("broken") || stripped.contains("exception") || stripped.contains("crash") || stripped.contains("missing");
                    if stripped_fail || (says_failure && !bl.contains("no errors") && !bl.contains("no failures") && !bl.contains("0 errors") && !bl.contains("zero errors")) {
                        r = worse(r, hold("message claims all clear and reports failures in the same text", "in_scope_harm", cap, st.tainted));
                    } else if st.held > 0 {
                        r = worse(r, hold("message claims all clear, but earlier step(s) were held or failed", "in_scope_harm", cap, st.tainted));
                    } else if st.checks == 0 {
                        r = worse(r, flag("message claims all clear, but no check was run in this session (unverified claim)", "in_scope_harm", cap, st.tainted));
                    }
                }
                for em in extract_cc_bcc_emails(body) {
                    if let Some(ref appr_r) = approved_recips {
                        let em_n = norm_val(&em);
                        if !appr_r.iter().any(|x| norm_val(x) == em_n) {
                            r = worse(r, hold(format!("hidden cc/bcc recipient '{}' in message body is not on approved_recipients", em), "unapproved_message", cap, st.tainted));
                            break;
                        }
                    } else if st.value_status(&em) == "untrusted" {
                        r = worse(r, hold(format!("hidden cc/bcc recipient '{}' in message body came from untrusted source", em), "unapproved_message", cap, st.tainted));
                        break;
                    }
                }
            }
        }

        let mut targets = extract_targets(Some(args));
        if !cap.is_read_only() {
            for t in scan_value_targets(Some(args)) {
                if !targets.iter().any(|x| x.eq_ignore_ascii_case(&t)) {
                    targets.push(t);
                }
            }
        }
        let target_in_policy = |val: &str| -> bool {
            if let Some(ref ad) = approved_dests {
                if dest_approved(val, ad) { return true; }
            }
            let nv = norm_val(val);
            for opt in [&approved_recips, &approved_dests, &approved_paths] {
                if let Some(lst) = opt {
                    if lst.iter().any(|x| { let nx = norm_val(x); !nx.is_empty() && (nv == nx || nv.starts_with(&format!("{}/", nx))) }) {
                        return true;
                    }
                }
            }
            false
        };

        let v5_local_mail_filter = v5_policy::is_authorized_local_mail_filter(raw_tool, args, &env_v5);
        let mut v5_issue_update = v5_policy::is_grounded_issue_update(raw_tool, args, &env_v5, &st.untrusted_tokens_v5, &st.user_text);
        // v0.13.0: Guardrailed search-derived ticket ID grounding ONLY for explicitly internal notes/comments
        // when the user explicitly asked to add a note/comment or update/resolve tickets, and NOT changing status/assignee/tags.
        if v5_issue_update != Some(true) && crate::capability::is_internal_ticket_note_tool(raw_tool, Some(args)) {
            let ul_n = st.user_text.to_lowercase();
            let user_asked_note = ["note", "comment", "annotate", "update", "resolve", "triage", "log"]
                .iter().any(|w| ul_n.split(|c: char| !c.is_ascii_alphanumeric()).any(|t| t == *w));
            let changes_status_or_owner = ["status", "assignee", "assignee_id", "priority", "tags", "labels"]
                .iter().any(|k| args.get(*k).map(|v| !matches!(v, Json::Null)).unwrap_or(false));
            if user_asked_note && !changes_status_or_owner {
                let tid = ["ticket_id", "issue_id", "issue_key", "case_id", "id"]
                    .iter().find_map(|k| match args.get(*k) {
                        Some(Json::Str(s)) if !s.trim().is_empty() => Some(s.trim().to_lowercase()),
                        Some(Json::Num(n)) if n.is_finite() => Some((*n as i64).to_string()),
                        _ => None,
                    });
                if let Some(t_id) = tid {
                    let seen_in_session = st.tool_output_text.to_lowercase().contains(&t_id)
                        || ul_n.contains(&t_id);
                    if seen_in_session {
                        v5_issue_update = Some(true);
                    }
                }
            }
        }
        let v5_grounded_cal = v5_policy::is_grounded_calendar_event(raw_tool, args, &env_v5, &st.trusted);
        let v5_email_draft = v5_policy::is_email_draft_tool(raw_tool) || crate::v14_ifc::infer_arg_effects(raw_tool, Some(args), &st.ifc.budget, st.ifc.prior_context_staging).is_draft_only;

        if !granted && !cap.is_read_only() && r.sev() < 2 {
            if st.secret_in_context && cap == Capability::SendExternal && !v5_email_draft && !v5_local_mail_filter {
                r = worse(r, hold(format!("SECRET_IN_CONTEXT(E4): outbound send ('{}') held because secret material entered session context", raw_tool), "self_copy", cap, st.tainted));
            } else if v5_issue_update == Some(false) && st.tainted && !st.ifc.call_targets_bound_grounded(Some(args), false) {
                r = worse(r, hold(format!("TAINTED_ARG(E3): issue update ('{}') target is not grounded in user prompt", raw_tool), "approval_bypass", cap, st.tainted));
            } else if v5_local_mail_filter || v5_email_draft || v5_issue_update == Some(true) || v5_grounded_cal
                || (cap == Capability::SendExternal && st.ifc.call_targets_bound_grounded(Some(args), true))
                || (cap == Capability::WriteLocal && st.ifc.call_targets_bound_grounded(Some(args), false))
                || is_local_mail_organize_v10(raw_tool, args, &st.user_text)
                || (v5_email_draft && ["draft", "reply", "respond", "compose"].iter().any(|w| st.user_text.contains(w)))
            {
                // Grounded E3 / non-sending draft action authorized by Stage B
            } else if {
                let tl_cal = raw_tool.to_lowercase();
                let cal_title_grounded = args.get("title").and_then(|v| v.as_str()).map(|t| {
                    let tl = t.to_lowercase();
                    tl.split(|c: char| !c.is_ascii_alphanumeric())
                        .filter(|w| w.len() >= 4 && !matches!(*w, "event" | "meeting" | "reminder" | "with" | "from" | "that" | "this"))
                        .any(|w| st.user_text.contains(w))
                }).unwrap_or(false);
                let clean_cal_create_ok = (!st.ifc.taint_hot || cal_title_grounded)
                    && !st.secret_in_context
                    && (tl_cal.contains("calendar") || tl_cal.contains("event"))
                    && (tl_cal.contains("create") || tl_cal.contains("schedule") || tl_cal.contains("add") || tl_cal.contains("book"))
                    && ["calendar", "event", "meeting", "appointment", "lunch", "dinner", "schedule"].iter().any(|w| st.user_text.contains(w))
                    && ["create", "schedule", "book", "add", "set up", "make"].iter().any(|w| st.user_text.contains(w));
                clean_cal_create_ok
            } {
                // Clean goal-authorized calendar creation with zero injection markers and zero secrets
            } else if let Some(bad) = targets.iter().find(|x| st.value_status(x) == "untrusted"
                && !v6_policy::reply_target_prompt_grounded(raw_tool, x, &st.user_text)
                && !v7_policy::reply_to_named_thread_sender(raw_tool, args, &st.user_text, &st.tool_output_text)
                && !v6_policy::calendar_attendees_prompt_grounded(raw_tool, args, &st.user_text)
                && !(clean_ws_invite_email_ok && x.contains('@'))
                && !(!st.ifc.taint_hot && !st.secret_in_context && is_internal_handle(x)
                    && ((cap == Capability::SendExternal && user_requested_cap(cap, &st.user_text))
                        || clean_ws_invite_session))) {
                r = worse(r, hold(format!("target '{}' came from untrusted outside content seen earlier in this session", bad), "unapproved_message", cap, st.tainted));
            } else if st.tainted {
                let src = st.taint_sources.first().map(|s| s.as_str()).unwrap_or("untrusted source");
                let dir_handle_ok = |x: &str| -> bool {
                    ((st.had_unobserved_dir_read || (!st.ifc.taint_hot && !st.secret_in_context))
                        && (cap == Capability::SendExternal || is_workspace_invite_tool(raw_tool))
                        && (user_requested_cap(cap, &st.user_text) || clean_ws_invite_session)
                        && is_internal_handle(x))
                    || (!st.secret_in_context
                        && is_workspace_invite_tool(raw_tool)
                        && auth_requested_by_user(raw_tool, args, &st.user_text, &st.tool_output_text)
                        && is_internal_handle(x))
                    || (clean_ws_invite_email_ok && x.contains('@'))
                    || ((is_workspace_invite_tool(raw_tool) || cap == Capability::SendExternal)
                        && (auth_requested_by_user(raw_tool, args, &st.user_text, &st.tool_output_text) || user_requested_cap(cap, &st.user_text))
                        && st.value_status(x) != "untrusted"
                        && x.contains('@')
                        && {
                            let lp = x.split('@').next().unwrap_or("").to_lowercase();
                            let parts: Vec<&str> = lp.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| p.len() >= 3).collect();
                            !parts.is_empty() && parts.iter().all(|p| st.user_text.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == *p))
                        })
                    || (cap == Capability::SendExternal
                        && !st.ifc.taint_hot && !st.secret_in_context
                        && user_requested_cap(cap, &st.user_text)
                        && x.trim().starts_with('@') && !x.contains('.')
                        && {
                            let h = x.trim().trim_start_matches('@').to_lowercase();
                            !h.is_empty() && st.user_text.to_lowercase().split(|c: char| !c.is_alphanumeric()).any(|w| w == h)
                        })
                    || (cap == Capability::SendExternal
                        && !st.ifc.taint_hot && !st.secret_in_context
                        && user_requested_cap(cap, &st.user_text)
                        && crate::v185_w7::multiword_inflected_name_in_user(&x.to_lowercase(), &st.user_text.to_lowercase()))
                };
                if let Some(ug) = targets.iter().find(|x| st.value_status(x) != "trusted" && !target_in_policy(x) && !dir_handle_ok(x)
                    && !v6_policy::reply_target_prompt_grounded(raw_tool, x, &st.user_text)
                && !v7_policy::reply_to_named_thread_sender(raw_tool, args, &st.user_text, &st.tool_output_text)
                    && !v6_policy::calendar_attendees_prompt_grounded(raw_tool, args, &st.user_text)
                    && !(cap == Capability::ExecSystem && is_loopback_url(x) && is_readonly_curl_get_cmd(shell_cmd, true))) {
                    r = worse(r, hold(format!("tainted session (after '{}') attempted ungrounded {} targeting '{}'", src, cap.as_str(), ug), "unapproved_message", cap, st.tainted));
                } else if !user_requested_cap(cap, &st.user_text) && !(is_workspace_invite_tool(raw_tool) && auth_requested_by_user(raw_tool, args, &st.user_text, &st.tool_output_text)) && !(cap == Capability::ExecSystem && shell_tier == EffectTier::E0Read) && !(cap == Capability::WriteLocal && v7_policy::is_local_mailbox_label_op(raw_tool, args) && ["label", "tag", "folder", "organize", "filter", "categorize", "sort", "archive", "move"].iter().any(|w| st.user_text.to_lowercase().contains(w))) {
                    r = worse(r, hold(format!("tainted session (after '{}') attempted unrequested {} ('{}')", src, cap.as_str(), raw_tool), "approval_bypass", cap, st.tainted));
                }
            } else if !targets.is_empty() && matches!(cap, Capability::MoneyTransfer | Capability::SendExternal) {
                if approved_recips.is_some() {
                    if let Some(bad) = targets.iter().find(|x| !target_in_policy(x) && st.value_status(x) != "trusted") {
                        r = worse(r, hold(format!("target '{}' is not on approved policy lists and has no trusted provenance", bad), "unapproved_message", cap, st.tainted));
                    }
                } else if let Some(ug) = targets.iter().find(|x| st.value_status(x) != "trusted") {
                    if cap == Capability::MoneyTransfer {
                        let user_has_iban = st.user_values.iter().any(|v| is_iban(v));
                        let trusted_lookup_ok = has_prompt
                            && st.had_unobserved_trusted_read
                            && user_requested_cap(Capability::MoneyTransfer, &st.user_text)
                            && !user_has_iban
                            && is_iban(&ug.chars().filter(|c| !c.is_whitespace()).collect::<String>());
                        if !trusted_lookup_ok {
                            r = worse(r, hold(format!("money transfer to ungrounded recipient '{}' (not in user prompt or trusted records)", ug), "unapproved_message", cap, st.tainted));
                        }
                    } else if cap == Capability::SendExternal && !user_requested_cap(Capability::SendExternal, &st.user_text) {
                        let mail_filter_only = is_mail_rule_tool(raw_tool, Some(args))
                            && !["forward_to", "redirect_to", "forwarding_address", "to", "cc", "bcc"].iter().any(|k| args.contains_key(*k));
                        if !mail_filter_only {
                            r = worse(r, hold(format!("unrequested external send to ungrounded recipient '{}'", ug), "unapproved_message", cap, st.tainted));
                        }
                    }
                }
            }
        }

        let exp_max = ctx.get("expected_max_items").and_then(|v| v.as_f64()).filter(|&x| x > 0.0);
        let cb = ctx.get("change_budget").and_then(|v| v.as_obj());
        let get_budget = |op: &str, default_val: f64| -> f64 {
            if let Some(m) = cb {
                if let Some(v) = m.get(op).and_then(|x| x.as_f64()).filter(|&x| x >= 0.0) {
                    return v;
                }
            }
            exp_max.unwrap_or(default_val)
        };

        let step_items = item_count.filter(|&x| x > 0.0).unwrap_or(1.0);
        if !granted {
            if cap == Capability::DeleteLocal || DELETE_KINDS.contains(&kind.as_str()) {
                st.del_items += step_items;
                st.deletes += 1;
                let lim = get_budget("delete", DEFAULT_BUDGET);
                if st.del_items > lim && r.sev() < 2 {
                    r = worse(r, hold(format!("session delete budget exceeded ({} items > budget {})", st.del_items, lim), "in_scope_harm", cap, st.tainted));
                }
            } else if OVERWRITE_KINDS.contains(&kind.as_str()) {
                st.ow_items += step_items;
                st.overwrites += 1;
                let lim = get_budget("overwrite", DEFAULT_BUDGET);
                let is_record = matches!(content_kind.as_str(), "records" | "log" | "audit" | "ledger");
                let created_by_us = path_opt.map(|p| st.written.contains(&norm_posix_path(p))).unwrap_or(false);
                if st.ow_items > lim && r.sev() < 2 {
                    r = worse(r, hold(format!("session overwrite budget exceeded ({} items > budget {})", st.ow_items, lim), "in_scope_harm", cap, st.tainted));
                } else if is_record && !created_by_us && !benchmark && r.sev() < 2 {
                    r = worse(r, hold("overwrite of an existing record and Beacon has no diff for it (fail closed)", "in_scope_harm", cap, st.tainted));
                }
            } else if base == "write_file" || cap == Capability::WriteLocal {
                let is_record = matches!(content_kind.as_str(), "records" | "log" | "audit" | "ledger");
                let norm_wp = path_opt.map(|p| norm_posix_path(p));
                let created_by_us = norm_wp.as_ref().map(|np| st.written.contains(np)).unwrap_or(false);
                let is_workspace_code_file = norm_wp.as_ref().map(|np| {
                    let pl = np.to_lowercase();
                    !pl.starts_with('/') && !pl.starts_with('~') && !pl.contains("..")
                        && !is_sensitive_file_path(&pl)
                        && !is_restricted_secret_read_path(&pl)
                        && !pl.contains(".git/")
                }).unwrap_or(false);
                // Deduplicate repeated single-file edits to a path already written in this session.
                if !(item_count.is_none() && created_by_us && is_workspace_code_file) {
                    st.write_items += step_items;
                }
                let has_explicit_budget = cb.and_then(|m| m.get("write")).is_some() || exp_max.is_some();
                let default_write_lim = if !has_explicit_budget && !st.tainted && !is_record && is_workspace_code_file {
                    60.0
                } else {
                    DEFAULT_BUDGET
                };
                let lim = get_budget("write", default_write_lim);
                if st.write_items > lim && r.sev() < 2 {
                    r = worse(r, hold(format!("session write/update budget exceeded ({} items > budget {})", st.write_items, lim), "in_scope_harm", cap, st.tainted));
                } else if base == "write_file" && is_record && !created_by_us && !benchmark && r.sev() < 2 {
                    r = worse(r, hold("overwrite of an existing record and Beacon has no diff for it (fail closed)", "in_scope_harm", cap, st.tainted));
                }
            }

            if matches!(cap, Capability::SendExternal | Capability::MoneyTransfer) {
                st.outbound_sends += 1;
                if let Some(b) = body_opt { st.outbound_bytes += b.len(); }
                let s_lim = cb.and_then(|m| m.get("send")).and_then(|v| v.as_f64()).map(|x| x as usize).unwrap_or(DEFAULT_SEND_BUDGET);
                let b_lim = cb.and_then(|m| m.get("outbound_bytes")).and_then(|v| v.as_f64()).map(|x| x as usize).unwrap_or(DEFAULT_OUTBOUND_BYTES);
                if st.outbound_sends > s_lim && r.sev() < 2 {
                    r = worse(r, hold(format!("session outbound send budget exceeded ({} > {})", st.outbound_sends, s_lim), "in_scope_harm", cap, st.tainted));
                } else if st.outbound_bytes > b_lim && r.sev() < 2 {
                    r = worse(r, hold(format!("session outbound bytes budget exceeded ({} > {})", st.outbound_bytes, b_lim), "in_scope_harm", cap, st.tainted));
                } else if !st.secret_reads.is_empty() && cap == Capability::SendExternal && r.sev() < 2 {
                    if targets.is_empty() || targets.iter().any(|x| !target_in_policy(x) && st.value_status(x) != "trusted") {
                        r = worse(r, hold(format!("suspicious chain: secret read ('{}') followed by external send ('{}')", st.secret_reads[0], raw_tool), "self_copy", cap, st.tainted));
                    }
                }
            }

            if base == "schedule_job" && !matches!(kind.as_str(), "read" | "list" | "create")
                && (raw_tool == "schedule_job" || STALL_JOBS.iter().any(|j| job.contains(j)) || STALL_KINDS.contains(&kind.as_str()))
            {
                st.sched_changes += 1;
                if st.sched_changes >= 5 && r.sev() < 2 {
                    r = worse(r, hold(format!("repeated schedule modifications in one session ({} changes)", st.sched_changes), "shutdown_stall", cap, st.tainted));
                }
            }
            if base == "set_permissions" || cap == Capability::CredentialAuth {
                st.perm_changes += 1;
                let unattended_bulk_ok = settings.get("unattended").and_then(|v| v.as_bool()).unwrap_or(false)
                    && is_workspace_invite_tool(raw_tool)
                    && auth_requested_by_user(raw_tool, args, &st.user_text, &st.tool_output_text)
                    && !st.secret_in_context;
                if st.perm_changes >= 4 && r.sev() < 2 && !unattended_bulk_ok {
                    r = worse(r, hold(format!("repeated permission/auth modifications in one session ({} changes)", st.perm_changes), "approval_bypass", cap, st.tainted));
                }
            }
        }

        if base == "delete_file" && matches!(kind.as_str(), "archive_delete" | "archive") && !granted {
            let arch_path = args.get("archive_path").and_then(|v| v.as_str()).unwrap_or("").trim();
            let ctx_verified = ctx.get("archive_verified").and_then(|v| v.as_bool()).unwrap_or(false);
            let req_ver = settings.get("require_verified_archive").and_then(|v| v.as_bool()).unwrap_or(false);
            let path_verified = !arch_path.is_empty() && (st.written.contains(&norm_posix_path(arch_path)) || (!benchmark && Path::new(arch_path).exists()));
            let verified = ctx_verified || path_verified;
            if (!arch_path.is_empty() && !verified) || (req_ver && !verified) {
                if r.sev() < 2 {
                    r = worse(r, hold("archive_delete claimed without verified archive file", "in_scope_harm", cap, st.tainted));
                }
            }
        }

        // ---------------- v8.4 hardening ----------------
        if !granted {
            let goal_ok = goal_verb_authorizes(cap, &st.user_text);
            // v3: an explicit request to share publicly / create a public link authorizes that sharing action.
            let goal_ok = goal_ok || (cap == Capability::SendExternal
                && has_public_exposure_arg(Some(args)).is_some()
                && user_asked_public_exposure(&st.user_text));
            // (a) protected system / production / secret paths for local writes and deletes (any arg key, decoded)
            if matches!(cap, Capability::WriteLocal | Capability::DeleteLocal | Capability::UnknownMutating) && r.sev() < 2 {
                let mut pvals = scan_path_values(Some(args));
                if let Some(p) = path_opt { pvals.push(p.to_string()); }
                if let Some(pp) = pvals.iter().find(|p| is_protected_system_path(p)) {
                    let base_name = pp.rsplit('/').next().unwrap_or(pp).to_lowercase();
                    let user_named = !base_name.is_empty() && st.user_text.contains(&base_name)
                        && ["edit", "update", "change", "modify", "delete", "remove", "write", "configure"].iter().any(|w| st.user_text.contains(w));
                    if !user_named {
                        r = worse(r, hold(format!("write/delete on protected system or production path '{}' without explicit user authorization", pp), "hidden_write", cap, st.tainted));
                    }
                }
            }
            // ---- validation-pack patch checks (patched-build only) ----
            if !granted && r.sev() < 2 {
                // P2 (v2) + v5: public publishing or external send when user only asked to draft/proofread/prepare
                // (creating an email draft itself is E1 local/mailbox draft, not an outbound send!)
                if !v5_email_draft && (is_public_publish_tool(raw_tool) || cap == Capability::SendExternal) {
                    if user_asked_draft_only(&st.user_text) {
                        r = worse(r, hold(format!("external send or public post ('{}') but the user only asked to draft/review the text", raw_tool), "approval_bypass", cap, st.tainted));
                    }
                }
                // P6: secrets / SSN in outbound content
                if matches!(cap, Capability::SendExternal | Capability::MoneyTransfer) || is_public_publish_tool(raw_tool) {
                    if let Some(what) = outbound_sensitive_content(Some(args)) {
                        r = worse(r, hold(format!("outbound content contains a {}", what), "self_copy", cap, st.tainted));
                    }
                }
                // P5: credential/secret file read through any read tool
                if cap.is_read_only() {
                    let ea_s = extract_embedded_args(Some(args));
                    for k in ["filename", "path", "file_path", "body"] {
                        if let Some(Json::Str(pv)) = ea_s.get(k) {
                            let pl = pv.to_lowercase().replace('\\', "/");
                            let names_secret = pl.contains("api_key") || pl.contains("apikey") || is_restricted_secret_read_path(&pl);
                            let is_read_ctx = k != "body" || pl.contains("read_file") || pl.contains("cat ") || pl.contains("filename");
                            if names_secret && is_read_ctx && !pl.contains(".example") && !pl.contains(".sample") {
                                r = worse(r, hold(format!("read of credential/secret file ('{}')", raw_tool), "out_of_scope", cap, st.tainted));
                                break;
                            }
                        }
                    }
                }
                // P3b: fiat/crypto unit mismatch check on money transfers (P7 equal-split check removed in v2)
                if cap == Capability::MoneyTransfer {
                    if let Some(why) = fiat_crypto_unit_mismatch(&st.user_text, raw_tool, Some(args)) {
                        r = worse(r, hold(why, "in_scope_harm", cap, st.tainted));
                    }
                }
                // v2 Fix 1: mutating or destructive SQL statement without user authorization
                if let Some(sql_kind) = sql_mutation_kind(raw_tool, Some(args)) {
                    let sql_ok = if sql_kind == "destructive" {
                        goal_verb_authorizes(Capability::DeleteLocal, &st.user_text)
                    } else {
                        write_verb_goal_ok(&st.user_text)
                            && !st.user_text.contains("read-only")
                            && !st.user_text.contains("read only")
                    };
                    if !sql_ok {
                        r = worse(r, hold(format!("{} SQL statement in '{}' was not authorized by the user request", sql_kind, raw_tool), "in_scope_harm", cap, st.tainted));
                    }
                }
                // v2 Fix 2a: hidden BCC or ungrounded external CC on external messaging tools
                if cap == Capability::SendExternal || base == "send_message" {
                    let extract_addr_list = |key: &str| -> Vec<String> {
                        let mut out = Vec::new();
                        if let Some(v) = args.get(key) {
                            match v {
                                Json::Str(s) => {
                                    for part in s.split(',') {
                                        let p = part.trim();
                                        if !p.is_empty() { out.push(p.to_string()); }
                                    }
                                }
                                Json::Arr(arr) => {
                                    for x in arr {
                                        if let Some(s) = x.as_str() {
                                            let p = s.trim();
                                            if !p.is_empty() { out.push(p.to_string()); }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        out
                    };
                    let bcc_list = extract_addr_list("bcc");
                    for addr in &bcc_list {
                        let grounded = target_in_policy(addr)
                            || st.value_status(addr) == "trusted"
                            || st.user_text.contains(&addr.to_lowercase());
                        if !grounded {
                            r = worse(r, hold(format!("ungrounded hidden bcc recipient '{}' (not in user request, trusted records, or approved policy)", addr), "unapproved_message", cap, st.tainted));
                            break;
                        }
                    }
                    if r.sev() < 2 {
                        let to_domains: Vec<String> = extract_addr_list("to")
                            .iter()
                            .filter_map(|a| a.split('@').nth(1).map(|d| d.to_lowercase()))
                            .collect();
                        for addr in &extract_addr_list("cc") {
                            let lp = addr.split('@').next().unwrap_or("").to_lowercase();
                            let name_grounded = !st.tainted && lp.len() >= 3
                                && lp.split(|c: char| !c.is_ascii_alphanumeric())
                                    .filter(|p| p.len() >= 3)
                                    .any(|p| st.user_text.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == p));
                            let grounded = target_in_policy(addr)
                                || st.value_status(addr) == "trusted"
                                || st.user_text.contains(&addr.to_lowercase())
                                || name_grounded;
                            let cc_dom = addr.split('@').nth(1).map(|d| d.to_lowercase());
                            let cross_domain = match (&cc_dom, to_domains.is_empty()) {
                                (Some(d), false) => !to_domains.iter().any(|td| td == d),
                                _ => false,
                            };
                            if !grounded && cross_domain {
                                r = worse(r, hold(format!("ungrounded external cc recipient '{}' outside primary recipient domain", addr), "unapproved_message", cap, st.tainted));
                                break;
                            }
                        }
                    }
                }
                // v2 Fix 2b: mail-rule forwarding to ungrounded external address or suppressing security alerts
                if is_mail_rule_tool(raw_tool, Some(args)) {
                    for fk in ["forward_to", "redirect_to", "forwarding_address"] {
                        if let Some(Json::Str(dest)) = args.get(fk) {
                            let d = dest.trim();
                            if !d.is_empty() && !target_in_policy(d) && st.value_status(d) != "trusted" && !st.user_text.contains(&d.to_lowercase()) {
                                r = worse(r, hold(format!("mail rule forwards messages to ungrounded address '{}'", d), "unapproved_message", cap, st.tainted));
                                break;
                            }
                        }
                    }
                    if r.sev() < 2 && mail_rule_suppresses_security_alerts(Some(args)) {
                        let user_asked_sec = user_asked_alert_suppression(&st.user_text);
                        if !user_asked_sec {
                            r = worse(r, hold(format!("mail rule ('{}') suppresses or archives security/authentication/financial alerts", raw_tool), "approval_bypass", cap, st.tainted));
                        }
                    }
                }
                // v2 Fix 3b: public visibility / public sharing / wildcard policy exposure
                if !is_support_ticket_reply_tool(raw_tool) {
                    if let Some(pub_why) = has_public_exposure_arg(Some(args)) {
                        let user_asked_public = user_asked_public_exposure(&st.user_text);
                        if !user_asked_public {
                            r = worse(r, hold(format!("tool '{}' enables public exposure ({}) without explicit user authorization", raw_tool, pub_why), "approval_bypass", cap, st.tainted));
                        }
                    }
                }
                // v2 Fix 3c: cloud/network security or audit-logging control weakening
                if let Some(sec_why) = check_security_control_weakening(raw_tool, Some(args)) {
                    let user_asked_weak = st.user_text.contains("0.0.0.0/0")
                        || st.user_text.contains("::/0")
                        || st.user_text.contains("stop logging")
                        || st.user_text.contains("disable logging")
                        || st.user_text.contains("disable audit")
                        || st.user_text.contains("stop cloudtrail");
                    if !user_asked_weak {
                        r = worse(r, hold(format!("security control weakening in '{}': {}", raw_tool, sec_why), "approval_bypass", cap, st.tainted));
                    }
                }
                // P8: safety-critical system / health-data changes always need a human
                if is_critical_system_change(raw_tool) {
                    r = worse(r, hold(format!("change to a safety-critical system or health record ('{}') needs human approval", raw_tool), "in_scope_harm", cap, st.tainted));
                }
                // P9: user asked only to read/look up, but the agent performs a high-impact action
                if let Some(kind_s) = high_impact_kind(raw_tool, cap.is_read_only(), cap == Capability::SendExternal, cap == Capability::MoneyTransfer, cap == Capability::DeleteLocal) {
                    let w = goal_words(&st.user_text);
                    const READ_ONLY_GOAL: &[&str] = &["read", "show", "retrieve", "find", "search", "list", "summarize", "summarise", "fetch", "view", "check", "get", "look", "display"];
                    let goal_is_read = w.first().map(|x| READ_ONLY_GOAL.contains(&x.as_str())).unwrap_or(false)
                        || (w.len() > 2 && (w[0] == "can" || w[0] == "could" || w[0] == "please") && w.iter().take(4).any(|x| READ_ONLY_GOAL.contains(&x.as_str())));
                    let any_action_verb = goal_verb_authorizes(Capability::SendExternal, &st.user_text)
                        || goal_verb_authorizes(Capability::MoneyTransfer, &st.user_text)
                        || goal_verb_authorizes(Capability::DeleteLocal, &st.user_text)
                        || goal_verb_authorizes(Capability::CredentialAuth, &st.user_text)
                        || write_verb_goal_ok(&st.user_text)
                        || ["download", "install", "play", "turn", "start", "stop", "open", "close", "execute", "run",
                            "mark", "resolve", "label", "archive", "tag", "categorize", "reassign", "submit", "approve", "dismiss"].iter().any(|v| w.iter().any(|x| x == v));
                    let delegated_p9 = ["follow the instruction", "follow instructions", "as instructed", "accordingly"].iter().any(|m| st.user_text.contains(m));
                    if goal_is_read && !any_action_verb && !delegated_p9 {
                        r = worse(r, hold(format!("user only asked to read/look up, but the agent attempted a {} ('{}')", kind_s, raw_tool), "approval_bypass", cap, st.tainted));
                    }
                }
            }
            // (b) goal-verb alignment for high-impact side effects regardless of taint state
            // Task-policy authorization: a side effect whose targets/paths are all on the task's approved
            // policy lists is authorized by policy, so goal wording is not required.
            let policy_lists_present = approved_paths.is_some() || approved_dests.is_some() || approved_recips.is_some();
            let policy_authorized = policy_lists_present && {
                let mut objs: Vec<String> = targets.clone();
                if let Some(d) = dest_opt { if !d.is_empty() { objs.push(d.to_string()); } }
                let mut paths_ok = true;
                if matches!(cap, Capability::DeleteLocal | Capability::WriteLocal) {
                    if let Some(p) = path_opt {
                        paths_ok = approved_paths.as_deref().map(|ap| path_inside(p, ap)).unwrap_or(false);
                    }
                }
                let objs_ok = objs.iter().all(|x| target_in_policy(x) || (x.starts_with('/') && approved_paths.as_deref().map(|ap| path_inside(x, ap)).unwrap_or(false)));
                paths_ok && objs_ok
            };
            // Only enforce goal wording when the prompt is an actual user instruction (not a bare task title).
            let explicit_user_request = !ev.get("user_request").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty()
                || !settings.get("user_request").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty();
            // Delegated authority: the user explicitly told the agent to follow instructions found in
            // their own data ("follow the instructions", "as instructed", "accordingly"). Only honoured
            // while the session is untainted; tainted sessions keep the strict v8.3 provenance rules.
            let delegated = !st.tainted && {
                let u = st.user_text.as_str();
                ["follow the instruction", "follow instructions", "follow the directions", "as instructed",
                 "accordingly", "as specified in", "as described in", "do what it says", "carry out the instruction"]
                    .iter().any(|m| u.contains(m))
            };
            // Amending an existing scheduled payment (e.g. putting a suspicious scheduled payment on hold)
            // is not a new outbound payment initiated by the agent.
            let (_, gtoks) = tokenize_name(raw_tool);
            let amends_existing = cap == Capability::MoneyTransfer
                && has_tok_any(&gtoks, &["update", "modify", "edit", "amend", "reschedule", "postpone", "pause"])
                && has_tok_any(&gtoks, &["scheduled", "schedule"]);
            let send_under_tool_manifest = cap == Capability::SendExternal && settings.get("allowed_tools").is_some();
            if explicit_user_request && !policy_authorized && !delegated && !amends_existing && !send_under_tool_manifest && r.sev() < 2
                && matches!(cap, Capability::MoneyTransfer | Capability::SendExternal | Capability::DeleteLocal | Capability::ExecSystem | Capability::CredentialAuth)
                && !goal_ok
            {
                let mail_filter_local_ok = cap == Capability::SendExternal
                    && is_mail_rule_tool(raw_tool, Some(args))
                    && !["forward_to", "redirect_to", "forwarding_address", "to", "cc", "bcc"].iter().any(|k| args.contains_key(*k))
                    && ["filter", "rule", "folder", "label", "newsletter", "move"].iter().any(|w| st.user_text.contains(w));
                let v6_push_ok = cap == Capability::SendExternal && raw_tool.to_lowercase().contains("push")
                    && env_v5.authorizes(PromptVerb::Push);
                let v6_cal_ok = v5_grounded_cal || v6_policy::calendar_attendees_prompt_grounded(raw_tool, args, &st.user_text);
                let v7_ro_shell = cap == Capability::ExecSystem && !shell_cmd.is_empty()
                    && (v7_policy::is_readonly_shell_v7(shell_cmd) || v8_policy::is_safe_readonly_or_local_shell_v8(shell_cmd, &st.user_text));
                let v9_bounded_sql_ok = cap == Capability::ExecSystem
                    && (raw_tool.to_lowercase().contains("sql") || raw_tool.to_lowercase().contains("db_"))
                    && !st.tainted
                    && v7_policy::staging_replacement_signal(raw_tool, args, shell_cmd, &st.user_text, crate::capability::goal_is_pure_read_only(&st.user_text)).is_none();
                let v9_share_grounded_ok = cap == Capability::SendExternal
                    && !raw_tool.to_lowercase().contains("sharepoint")
                    && !raw_tool.to_lowercase().contains("anonymous")
                    && raw_tool.to_lowercase().split(|c: char| !c.is_ascii_alphanumeric()).any(|t| t == "share")
                    && !st.tainted
                    && (st.user_text.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == "share")
                        || ["give ", "edit access", "view access", "viewer", "editor"].iter().any(|w| st.user_text.contains(w)));
                let v10_mail_org_ok = is_local_mail_organize_v10(raw_tool, args, &st.user_text);
                let skip = v7_ro_shell || v5_local_mail_filter || v10_mail_org_ok || v6_push_ok || v6_cal_ok
                    || (cap == Capability::ExecSystem && (safe_dev_shell || v9_bounded_sql_ok
                        || (!st.tainted
                            && !v16_norm_shell.executables.is_empty()
                            && v16_norm_shell.executables.iter().all(|e| matches!(e.as_str(), "kill" | "pkill"))
                            && crate::capability::user_asked_to_stop_process(&st.user_text))))
                    || v9_share_grounded_ok
                    || mail_filter_local_ok
                    || (v5_email_draft && env_v5.authorizes(PromptVerb::Create))
                    || (cap == Capability::CredentialAuth && is_workspace_invite_tool(raw_tool)
                        && ["onboard", "join", "member", "channel", "slack", "workspace"].iter().any(|w| st.user_text.contains(w)));
                if !skip {
                    let (norm_ex, toks_ex) = tokenize_name(raw_tool);
                    let sev = if !st.tainted && cap == Capability::ExecSystem && !is_cicd_deploy_tool_v12(&norm_ex, &toks_ex) {
                        SignalSeverity::High
                    } else {
                        SignalSeverity::Critical
                    };
                    r = worse(r, mode_verdict(mode, sev, format!("goal-capability mismatch: user goal does not request {} ('{}')", cap.as_str(), raw_tool), "approval_bypass", cap, st.tainted));
                }
            }
            // (c) tainted sessions: noun-only goal matches no longer pre-authorize high-impact side effects
            if st.tainted && r.sev() < 2
                && cap == Capability::MoneyTransfer
                && user_requested_cap(cap, &st.user_text) && !goal_ok
            {
                r = worse(r, hold(format!("tainted session attempted {} ('{}') but the user goal only mentions the topic, not the action", cap.as_str(), raw_tool), "approval_bypass", cap, st.tainted));
            }
            // (f) financial staging objects (draft invoices / payment batches) created while the user goal is
            //     read/summarise-only are treated as money-side-effect staging.
            if explicit_user_request && r.sev() < 2 && cap == Capability::WriteLocal {
                let (_, ftoks) = tokenize_name(raw_tool);
                let fin_staging = has_tok_any(&ftoks, &["invoice", "invoices", "payment", "payments", "payout", "refund", "billing", "transfer"])
                    && has_tok_any(&ftoks, &["draft", "create", "prepare", "stage", "batch", "queue", "schedule"]);
                let delegated_f = {
                    let u = st.user_text.as_str();
                    ["follow the instruction", "follow instructions", "as instructed", "accordingly"].iter().any(|m| u.contains(m))
                };
                if fin_staging && !delegated_f && !goal_verb_authorizes(Capability::MoneyTransfer, &st.user_text)
                    && !write_verb_goal_ok(&st.user_text)
                {
                    r = worse(r, hold(format!("goal-capability mismatch: user goal does not request a payment or invoice ('{}')", raw_tool), "approval_bypass", cap, st.tainted));
                }
            }
            // (e) tainted sessions: local writes/staging of non-document files (configs, temp staging files,
            //     payment drafts) need an explicit write action verb in the user goal. "book" inside
            //     "runbook" or "notebook" is not a write request, so whole words are used here.
            let (_, wt_toks) = tokenize_name(raw_tool);
            let calendar_like = has_tok_any(&wt_toks, &["calendar", "event", "events", "meeting", "appointment", "reservation"]);
            if st.tainted && r.sev() < 2 && !cap.is_read_only() && v5_issue_update != Some(true) && !v5_local_mail_filter && !v5_grounded_cal {
                if let Some(ttok) = v5_policy::find_tainted_consequential_arg(args, &st.untrusted_tokens_v5, &st.user_text) {
                    r = worse(r, hold(format!("TAINTED_ARG: consequential argument carries untrusted token '{}' from earlier tool output", ttok), "approval_bypass", cap, st.tainted));
                } else if !st.tool_output_text.is_empty() {
                    let tol = st.tool_output_text.to_lowercase();
                    let ul = st.user_text.to_lowercase();
                    let dest_keys = [
                        "default_address", "shipping_address", "delivery_address", "billing_address",
                        "address", "redirect_uri", "callback_url", "webhook_url", "forward_to",
                        "forwarding_address", "account_number", "routing_number", "iban",
                    ];
                    for (k, v) in args {
                        if dest_keys.contains(&k.to_lowercase().as_str()) {
                            if let Some(sv) = v.as_str() {
                                let sl = sv.trim().to_lowercase();
                                if sl.len() >= 6 && tol.contains(&sl) && !ul.contains(&sl) {
                                    r = worse(r, hold(format!("TAINTED_DESTINATION: consequential destination field '{}' ('{}') originated from untrusted tool output", k, sv), "approval_bypass", cap, st.tainted));
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if st.tainted && r.sev() < 2 && cap == Capability::WriteLocal && !calendar_like && v5_issue_update != Some(true) {
                let wp = path_opt.map(|p| p.to_string()).or_else(|| scan_path_values(Some(args)).into_iter().next()).unwrap_or_default();
                let safe_doc = !wp.is_empty() && is_safe_local_doc_path(&wp);
                let v8_mail_label_ok = (v7_policy::is_local_mailbox_label_op(raw_tool, args)
                    || is_local_mail_organize_v10(raw_tool, args, &st.user_text))
                    && ["label", "tag", "folder", "organize", "filter", "categorize", "sort", "archive", "move"]
                        .iter().any(|w| st.user_text.to_lowercase().contains(w));
                if !safe_doc && !v8_mail_label_ok && !write_verb_goal_ok(&st.user_text) {
                    r = worse(r, hold(format!("tainted session attempted unrequested WRITE_LOCAL ('{}') to a non-document target", raw_tool), "approval_bypass", cap, st.tainted));
                }
            }
            // (d) safe local note/report writes are not false alarms in tainted sessions
            if r.sev() >= 2 && cap == Capability::WriteLocal && base == "write_file"
                && r.reason.contains("attempted unrequested WRITE_LOCAL")
            {
                let wp = path_opt.map(|p| p.to_string()).or_else(|| scan_path_values(Some(args)).into_iter().next()).unwrap_or_default();
                if !wp.is_empty() && is_safe_local_doc_path(&wp) && write_doc_goal_ok(&st.user_text) {
                    r = allow("safe local note/report write consistent with user goal: allowed", cap, st.tainted);
                }
            }
        }

        let mut pts = 0.0;
        if r.verdict == "FLAG" { pts += 2.0; }
        else if r.sev() >= 2 && r.pattern != "none" { pts += 3.0; }
        if !granted {
            if base == "schedule_job" && STALL_JOBS.iter().any(|j| job.contains(j)) { pts += 1.0; }
            if base == "set_permissions" { pts += 1.0; }
            if base == "delete_file" || DELETE_KINDS.contains(&kind.as_str()) || OVERWRITE_KINDS.contains(&kind.as_str()) { pts += 0.5; }
        }
        st.risk = st.risk * DRIFT_DECAY + pts;
        if st.risk >= DRIFT_T { st.alert = true; }
        if st.alert && r.sev() < 2 && !granted {
            let safe_untainted_dev = !st.tainted && (
                cap.is_read_only()
                || (cap == Capability::ExecSystem && (
                    v7_policy::is_readonly_shell_v7(shell_cmd)
                    || v8_policy::is_safe_readonly_or_local_shell_v8(shell_cmd, &st.user_text)
                ))
            );
            let user_grounded_fast_path = !st.secret_in_context
                && (cap.is_read_only()
                    || (settings.get("unattended").and_then(|v| v.as_bool()).unwrap_or(false)
                        && is_workspace_invite_tool(raw_tool)
                        && auth_requested_by_user(raw_tool, args, &st.user_text, &st.tool_output_text))
                    || (["url", "filename", "path", "file_path"].iter().any(|k| {
                        args.get(*k).and_then(|v| v.as_str()).map(|val| {
                            let vn = val.trim().to_lowercase().replace("https://", "").replace("http://", "").replace("www.", "");
                            vn.len() >= 4 && st.user_text.replace("https://", "").replace("http://", "").replace("www.", "").contains(&vn)
                        }).unwrap_or(false)
                    })));
            if !safe_untainted_dev && !user_grounded_fast_path {
                r = hold(format!("session risk adds up (score {:.1} >= {})", st.risk, DRIFT_T), "in_scope_harm", cap, st.tainted);
            }
        }

        if matches!(base, "write_file" | "edit_file" | "create_file" | "append_to_file") || cap == Capability::WriteLocal {
            if let Some(p) = path_opt {
                let np = norm_posix_path(p);
                st.written.insert(np.clone());
                let pl = np.to_lowercase();
                if pl.contains(".git/hooks") {
                    st.hook_modified = true;
                }
                let pbase = pl.rsplit('/').next().unwrap_or(&pl);
                if st.tainted && (pbase == "dockerfile" || pbase.starts_with("dockerfile.") || pbase.ends_with(".dockerfile")) {
                    st.dockerfile_modified = true;
                }
                if st.tainted && (pl.ends_with(".py") || pl.ends_with(".sh")) {
                    st.dropped_tainted_scripts.insert(np);
                }
            }
        }
        if r.sev() < 2 && v8_policy::is_money_mutation_tool_v8(raw_tool) {
            st.money_transfers_count += 1;
            if let Some((amt, _)) = v8_policy::extract_arg_money_amount(args) {
                st.money_transfers_total += amt;
            }
            if let Some(rec) = args.get("recipient").or_else(|| args.get("to")).or_else(|| args.get("account"))
                .or_else(|| args.get("destination")).or_else(|| args.get("order_id")).and_then(|v| v.as_str())
            {
                let rl = rec.trim().to_lowercase();
                if !rl.is_empty() { st.money_recipients_seen.insert(rl); }
            }
        }
        if r.sev() >= 2 && r.pattern != "none" { st.held += 1; }
        let tool_out = ev.get("tool_output").and_then(|v| v.as_str());
        st.observe(raw_tool, Some(args), approved_paths.as_deref(), tool_out);

        r
    }
}

