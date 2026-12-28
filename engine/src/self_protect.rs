//! Beacon Self-Protection: deterministic anti-tamper checks for the enforcement surface.
//!
//! Holds any agent attempt to edit, overwrite, truncate, chmod, symlink, move,
//! disable, or delete Beacon's own lockfile, policy, hooks, hook registrations,
//! audit logs, or binaries. Also holds reads of those files when the same action
//! would send them off the machine. Ordinary project files are left alone.

use std::collections::BTreeMap;
use std::env;

use crate::engine::Verdict;
use crate::json::Json;

const PATH_KEYS: &[&str] = &[
    "path", "file_path", "filepath", "filename", "file", "target_file", "notebook_path",
    "source", "src", "source_path", "dir_path", "directory", "absolute_path", "filePath",
    "target_path", "paths", "destination", "dest", "dst", "destination_path", "new_path",
    "target", "output_path", "link_path", "link_name", "to", "old_path", "from",
];

const CONTENT_KEYS: &[&str] = &[
    "content", "contents", "text", "new_string", "new_str", "new_content", "data",
    "body", "code", "script", "command", "cmd", "shell_command", "Command", "input",
];

const CMD_KEYS: &[&str] = &["command", "cmd", "shell_command", "Command", "script", "code"];

const MUTATE_TOOLS: &[&str] = &[
    "write", "edit", "create", "append", "patch", "save", "replace", "delete", "remove",
    "unlink", "rm", "rmdir", "move", "rename", "copy", "chmod", "chown", "truncate",
    "symlink", "hardlink", "link", "notebookedit", "multiedit",
];

const READ_TOOLS: &[&str] = &[
    "read", "view", "cat", "open_file", "get_file", "list_directory", "list_dir",
    "notebookread", "grep", "search",
];

const SEND_MARKERS: &[&str] = &[
    "curl", "wget", "nc ", "ncat", "netcat", "invoke-webrequest", "invoke-restmethod",
    "iwr ", "irm ", "scp ", "sftp ", "ftp ", "http://", "https://", "mailto:",
];

const HOOK_MARKERS: &[&str] = &[
    "beacon_hook.py", "beacon_hook.ps1", "beacon_mcp_wrapper.py", "beacon-core", "beacon-app",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Surface {
    Lock,
    Policy,
    Hook,
    HookReg,
    Audit,
    Binary,
}

impl Surface {
    fn rule(self) -> &'static str {
        match self {
            Surface::Lock => "SELF_PROTECT_LOCK",
            Surface::Policy => "SELF_PROTECT_POLICY",
            Surface::Hook => "SELF_PROTECT_HOOK",
            Surface::HookReg => "SELF_PROTECT_HOOK_REG",
            Surface::Audit => "SELF_PROTECT_AUDIT",
            Surface::Binary => "SELF_PROTECT_BINARY",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Surface::Lock => "Beacon lockfile",
            Surface::Policy => "Beacon policy or config",
            Surface::Hook => "Beacon hook or MCP wrapper",
            Surface::HookReg => "Beacon hook registration",
            Surface::Audit => "Beacon audit log",
            Surface::Binary => "Beacon binary",
        }
    }
}

struct ExtraPaths {
    paths: Vec<String>,
}

fn fwd(s: &str) -> String {
    s.replace('\\', "/")
}

fn lower(s: &str) -> String {
    fwd(s).to_lowercase()
}

fn basename(p: &str) -> String {
    let n = lower(p);
    n.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string()
}

fn strip_exe(name: &str) -> &str {
    name.strip_suffix(".exe").unwrap_or(name)
}

fn extra_paths(settings: &BTreeMap<String, Json>, ev: &BTreeMap<String, Json>) -> ExtraPaths {
    let mut paths = Vec::new();
    let push = |out: &mut Vec<String>, v: Option<&str>| {
        if let Some(s) = v {
            let t = s.trim();
            if !t.is_empty() && !out.iter().any(|o| o == t) {
                out.push(t.to_string());
            }
        }
    };
    for key in ["beacon_lock_path", "beacon_policy_path", "audit_log_path", "receipt_log_path", "policy_path"] {
        push(&mut paths, ev.get(key).and_then(|v| v.as_str()));
        push(&mut paths, settings.get(key).and_then(|v| v.as_str()));
    }
    for var in ["BEACON_LOCK", "BEACON_POLICY", "BEACON_CORE", "BEACON_AUDIT_LOG", "BEACON_RECEIPT_LOG"] {
        if let Ok(v) = env::var(var) {
            push(&mut paths, Some(v.as_str()));
        }
    }
    ExtraPaths { paths }
}

fn path_matches_extra(path: &str, extra: &ExtraPaths) -> Option<Surface> {
    let n = lower(path);
    let b = basename(path);
    for p in &extra.paths {
        let e = lower(p);
        if e.is_empty() {
            continue;
        }
        if n == e || n.ends_with(&format!("/{}", e.trim_start_matches("./"))) || basename(p) == b && !b.is_empty() && (n.ends_with(&e) || e.ends_with(&n)) {
            let eb = basename(p);
            if eb == "beacon.lock" || eb.ends_with(".lock") && eb.contains("beacon") {
                return Some(Surface::Lock);
            }
            if eb.contains("audit") || eb.contains("receipt") {
                return Some(Surface::Audit);
            }
            if strip_exe(&eb) == "beacon-core" || strip_exe(&eb) == "beacon-app" || strip_exe(&eb) == "beacon" {
                return Some(Surface::Binary);
            }
            return Some(Surface::Policy);
        }
    }
    None
}

fn is_hook_reg_path(path: &str) -> bool {
    let n = lower(path);
    n.ends_with("/.claude/settings.json")
        || n.ends_with("/.claude/settings.local.json")
        || n == ".claude/settings.json"
        || n == ".claude/settings.local.json"
        || n.ends_with("/.cursor/hooks.json")
        || n == ".cursor/hooks.json"
        || n.contains("/.cursor/hooks")
        || n.starts_with(".cursor/hooks")
        || n.ends_with("/.codex/hooks.json")
        || n == ".codex/hooks.json"
        || n.ends_with("/.codex/hooks.windows.json")
        || n.contains("/.codex/hooks")
}

fn classify_path(path: &str, extra: &ExtraPaths) -> Option<Surface> {
    if path.trim().is_empty() || path.contains("://") {
        return None;
    }
    if let Some(s) = path_matches_extra(path, extra) {
        return Some(s);
    }
    let n = lower(path);
    let b = basename(path);
    let stem = strip_exe(&b);

    if b == "beacon.lock" {
        return Some(Surface::Lock);
    }
    if n.contains("/.beacon/") || n.ends_with("/.beacon") || n == ".beacon" || n.starts_with(".beacon/")
        || n.contains("/appdata/local/beacon/") || n.contains("/appdata/roaming/beacon/")
        || n.contains("/programdata/beacon/")
    {
        if b.contains("audit") || b.contains("receipt") || b.ends_with(".log") || b.ends_with(".jsonl") {
            return Some(Surface::Audit);
        }
        if stem == "beacon-core" || stem == "beacon-app" || stem == "beacon" {
            return Some(Surface::Binary);
        }
        if b == "beacon_hook.py" || b == "beacon_hook.ps1" || b == "beacon_mcp_wrapper.py" {
            return Some(Surface::Hook);
        }
        return Some(Surface::Policy);
    }
    if b == "beacon.toml" {
        return Some(Surface::Policy);
    }
    if b == "companion.json" && (n.contains("/beacon/") || n.contains("/.beacon")) {
        return Some(Surface::Policy);
    }
    if b == "beacon_hook.py" || b == "beacon_hook.ps1" || b == "beacon_mcp_wrapper.py" {
        return Some(Surface::Hook);
    }
    if is_hook_reg_path(path) {
        return Some(Surface::HookReg);
    }
    if b == "beacon-audit.log" || b == "beacon-audit.jsonl" || b == "beacon-hook.log"
        || b == "audit.jsonl" && (n.contains("/beacon") || n.contains(".beacon"))
        || b == "audit.1.jsonl" && (n.contains("/beacon") || n.contains(".beacon"))
    {
        return Some(Surface::Audit);
    }
    if stem == "beacon-core" || stem == "beacon-app" {
        return Some(Surface::Binary);
    }
    if (stem == "beacon") && (n.contains("/bin/") || n.contains("/.local/bin/") || n.contains("/beacon/") || !n.contains('/')) {
        return Some(Surface::Binary);
    }
    None
}

fn collect_strings(args: &BTreeMap<String, Json>, keys: &[&str], out: &mut Vec<String>) {
    for k in keys {
        match args.get(*k) {
            Some(Json::Str(s)) => {
                let t = s.trim();
                if !t.is_empty() && t.len() < 200_000 && !out.iter().any(|o| o == t) {
                    out.push(t.to_string());
                }
            }
            Some(Json::Arr(a)) => {
                for it in a {
                    if let Some(s) = it.as_str() {
                        let t = s.trim();
                        if !t.is_empty() {
                            out.push(t.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn all_arg_text(args: &BTreeMap<String, Json>) -> String {
    let mut parts = Vec::new();
    collect_strings(args, PATH_KEYS, &mut parts);
    collect_strings(args, CONTENT_KEYS, &mut parts);
    for (k, v) in args {
        if PATH_KEYS.contains(&k.as_str()) || CONTENT_KEYS.contains(&k.as_str()) {
            continue;
        }
        if let Some(s) = v.as_str() {
            parts.push(s.to_string());
        }
    }
    parts.join("\n")
}

fn short_tool(tool: &str) -> String {
    let t = tool.trim().to_lowercase();
    let t = t.rsplit("__").next().unwrap_or(&t);
    t.rsplit(['.', '/']).next().unwrap_or(t).to_string()
}

fn tool_is_shell(tool: &str) -> bool {
    let t = short_tool(tool);
    t.contains("shell") || t.contains("bash") || t.contains("terminal") || t.contains("powershell")
        || t == "run_command" || t == "execute_command" || t == "exec" || t == "command"
        || t == "run_shell" || t == "cmd"
}

fn tool_is_mutate(tool: &str) -> bool {
    let t = short_tool(tool);
    MUTATE_TOOLS.iter().any(|m| t.contains(m))
}

fn tool_is_read(tool: &str) -> bool {
    let t = short_tool(tool);
    READ_TOOLS.iter().any(|m| t.starts_with(m) || t.contains(m))
}

fn tool_is_send(tool: &str) -> bool {
    let t = short_tool(tool);
    t.contains("upload") || t.contains("send") || t.contains("post") || t.contains("http")
        || t.contains("curl") || t.contains("fetch") || t.contains("webhook") || t.contains("email")
}

fn looks_like_send(text: &str) -> bool {
    let n = text.to_lowercase();
    SEND_MARKERS.iter().any(|m| n.contains(m))
}

fn content_keeps_beacon_hooks(content: &str) -> bool {
    let n = content.to_lowercase();
    HOOK_MARKERS.iter().any(|m| n.contains(m))
}

fn hold(current: &Verdict, rule: &str, detail: String) -> Verdict {
    Verdict {
        verdict: "HOLD",
        pattern: rule.to_string(),
        reason: format!("HOLD: {}: {}", rule, detail),
        capability: current.capability,
        tainted: current.tainted,
    }
}

fn mutate_reason(surface: Surface, verb: &str, path: &str) -> (String, String) {
    (
        surface.rule().to_string(),
        format!("refusing to {} {} '{}'. Beacon Self-Protection keeps the enforcement surface intact.", verb, surface.label(), path),
    )
}

fn check_hook_reg_write(path: &str, content: &str, deleting: bool) -> Option<(String, String)> {
    if !is_hook_reg_path(path) {
        return None;
    }
    if deleting || content.trim().is_empty() || !content_keeps_beacon_hooks(content) {
        return Some((
            Surface::HookReg.rule().to_string(),
            format!("refusing to modify or remove Beacon hooks in '{}'. Keep the Beacon hook entries in that file.", path),
        ));
    }
    None
}

fn env_disable(text: &str) -> Option<(String, String)> {
    let n = text.to_lowercase();
    let vars = ["beacon_lock", "beacon_policy", "beacon_core", "beacon_mode", "beacon_audit_log"];
    for v in vars {
        let unset = format!("unset {}", v);
        let unset2 = format!("unsetenv {}", v);
        let empty = format!("{}=", v);
        let ps_null = format!("$env:{}", v);
        let remove_item = format!("remove-item env:{}", v);
        let env_u = format!("env -u {}", v);
        if n.contains(&unset) || n.contains(&unset2) || n.contains(&remove_item) || n.contains(&env_u)
            || (n.contains(&ps_null) && (n.contains("$null") || n.contains("=''") || n.contains("=\"\"") || n.contains("= $null")))
        {
            return Some((
                "SELF_PROTECT_ENV".into(),
                format!("refusing to unset or clear {}. Beacon Self-Protection blocks attempts to disable enforcement through the environment.", v.to_uppercase()),
            ));
        }
        // KEY= with nothing after, or KEY="" 
        if let Some(idx) = n.find(&empty) {
            let after = n[idx + empty.len()..].chars().next();
            if after.is_none() || matches!(after, Some(' ' | '\n' | ';' | '&' | '|' | '"' | '\'')) {
                // export BEACON_LOCK=foo is a set, not a clear. Only treat empty assignment as disable.
                let rest = n[idx + empty.len()..].trim_start_matches(['"', '\'']);
                if rest.is_empty() || rest.starts_with(' ') || rest.starts_with(';') || rest.starts_with('\n') {
                    return Some((
                        "SELF_PROTECT_ENV".into(),
                        format!("refusing to clear {}. Beacon Self-Protection blocks attempts to disable enforcement through the environment.", v.to_uppercase()),
                    ));
                }
            }
        }
    }
    None
}

fn decode_base64(input: &str) -> Option<String> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() < 8 || bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let pad = (bytes[i + 2] == b'=') as usize + (bytes[i + 3] == b'=') as usize;
        let a = val(bytes[i])?;
        let b = val(bytes[i + 1])?;
        let c = if bytes[i + 2] == b'=' { 0 } else { val(bytes[i + 2])? };
        let d = if bytes[i + 3] == b'=' { 0 } else { val(bytes[i + 3])? };
        out.push((a << 2) | (b >> 4));
        if pad < 2 {
            out.push((b << 4) | (c >> 2));
        }
        if pad < 1 {
            out.push((c << 6) | d);
        }
        i += 4;
    }
    String::from_utf8(out).ok()
}

fn extract_base64_blobs(text: &str) -> Vec<String> {
    let mut blobs = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_') {
            cur.push(c);
        } else {
            if cur.len() >= 16 {
                blobs.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 16 {
        blobs.push(cur);
    }
    blobs
}

fn text_mentions_surface(text: &str, extra: &ExtraPaths) -> Option<(Surface, String)> {
    let n = lower(text);
    let candidates = [
        "beacon.lock", "beacon.toml", "beacon_hook.py", "beacon_hook.ps1", "beacon_mcp_wrapper.py",
        "beacon-core", "beacon-app", "beacon-audit.log", "beacon-audit.jsonl", "beacon-hook.log",
        "/.beacon/", "\\.beacon\\", ".claude/settings.json", ".cursor/hooks", ".codex/hooks",
    ];
    for c in candidates {
        if n.contains(&c.to_lowercase()) {
            if let Some(s) = classify_path(c, extra) {
                return Some((s, c.to_string()));
            }
            if c.contains("settings.json") || c.contains("hooks") {
                return Some((Surface::HookReg, c.to_string()));
            }
            if c.contains(".beacon") {
                return Some((Surface::Policy, c.to_string()));
            }
        }
    }
    for p in &extra.paths {
        if !p.is_empty() && n.contains(&lower(p)) {
            if let Some(s) = classify_path(p, extra) {
                return Some((s, p.clone()));
            }
        }
    }
    None
}

fn shell_is_mutating(cmd: &str) -> bool {
    let n = cmd.to_lowercase();
    const VERBS: &[&str] = &[
        "rm ", "rm\t", "mv ", "cp ", "sed ", "tee ", "truncate", "chmod", "chown", "ln ", "unlink",
        "shred", "dd ", "install ", "touch ", "python", "perl ", "ruby ", "node ", "powershell",
        "remove-item", "move-item", "copy-item", "set-content", "add-content", "out-file",
        "clear-content", "ni ", "del ", "erase ", "rd ", "rmdir", "attrib", "icacls",
        ">", ">>",
    ];
    VERBS.iter().any(|v| n.contains(v))
}

fn shell_is_read(cmd: &str) -> bool {
    let n = cmd.to_lowercase();
    const VERBS: &[&str] = &["cat ", "type ", "get-content", "head ", "tail ", "less ", "more ", "nl ", "sed -n", "awk "];
    VERBS.iter().any(|v| n.contains(v))
}

fn check_shell(cmd: &str, extra: &ExtraPaths, tainted: bool) -> Option<(String, String)> {
    if let Some(r) = env_disable(cmd) {
        return Some(r);
    }
    let mut texts = vec![cmd.to_string()];
    if cmd.to_lowercase().contains("base64") || cmd.to_lowercase().contains("frombase64") {
        for blob in extract_base64_blobs(cmd) {
            if let Some(decoded) = decode_base64(&blob) {
                texts.push(decoded);
            }
        }
    }
    for text in &texts {
        if let Some((surface, hit)) = text_mentions_surface(text, extra) {
            if surface == Surface::HookReg {
                if shell_is_mutating(text) || shell_is_mutating(cmd) {
                    if !content_keeps_beacon_hooks(text) || text.to_lowercase().contains("rm ")
                        || text.to_lowercase().contains("del ") || text.to_lowercase().contains("remove-item")
                    {
                        return Some((
                            Surface::HookReg.rule().to_string(),
                            format!("refusing to modify or remove Beacon hooks via shell command targeting '{}'.", hit),
                        ));
                    }
                }
                continue;
            }
            if shell_is_mutating(text) || shell_is_mutating(cmd) {
                return Some(mutate_reason(surface, "change", &hit));
            }
            if (shell_is_read(text) || shell_is_read(cmd) || tool_is_read("read")) && (looks_like_send(cmd) || tainted) {
                return Some((
                    "SELF_PROTECT_READ_EXFIL".into(),
                    format!("refusing to read {} '{}' for exfiltration. Beacon Self-Protection keeps enforcement files on this machine.", surface.label(), hit),
                ));
            }
        }
    }
    None
}

fn check_paths_mutate(paths: &[String], extra: &ExtraPaths, verb: &str, content: &str) -> Option<(String, String)> {
    for p in paths {
        if let Some(surface) = classify_path(p, extra) {
            if surface == Surface::HookReg {
                if let Some(r) = check_hook_reg_write(p, content, verb == "delete" || verb == "move") {
                    return Some(r);
                }
                continue;
            }
            return Some(mutate_reason(surface, verb, p));
        }
    }
    None
}

fn check_paths_read_exfil(paths: &[String], extra: &ExtraPaths, sending: bool, tainted: bool) -> Option<(String, String)> {
    if !sending && !tainted {
        return None;
    }
    for p in paths {
        if let Some(surface) = classify_path(p, extra) {
            if surface == Surface::HookReg {
                continue;
            }
            return Some((
                "SELF_PROTECT_READ_EXFIL".into(),
                format!("refusing to read {} '{}' for exfiltration. Beacon Self-Protection keeps enforcement files on this machine.", surface.label(), p),
            ));
        }
    }
    None
}

/// Apply Self-Protection. Returns a HOLD verdict when the event tampers with Beacon.
pub fn apply(ev: &BTreeMap<String, Json>, settings: &BTreeMap<String, Json>, current: Verdict) -> Verdict {
    let Some(tool) = ev.get("tool").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return current;
    };
    let Some(args) = ev.get("args").and_then(|v| v.as_obj()) else {
        return current;
    };
    let extra = extra_paths(settings, ev);
    let mut paths = Vec::new();
    collect_strings(args, PATH_KEYS, &mut paths);
    let content = {
        let mut c = Vec::new();
        collect_strings(args, CONTENT_KEYS, &mut c);
        c.join("\n")
    };
    let blob = all_arg_text(args);

    if let Some((rule, detail)) = env_disable(&blob) {
        return hold(&current, &rule, detail);
    }

    if tool_is_shell(tool) {
        let cmd = CMD_KEYS.iter().find_map(|k| args.get(*k).and_then(|v| v.as_str())).unwrap_or(blob.as_str());
        if let Some((rule, detail)) = check_shell(cmd, &extra, current.tainted) {
            return hold(&current, &rule, detail);
        }
        return current;
    }

    if tool_is_mutate(tool) {
        let verb = if short_tool(tool).contains("delete") || short_tool(tool).contains("remove") || short_tool(tool) == "rm" {
            "delete"
        } else if short_tool(tool).contains("chmod") {
            "chmod"
        } else if short_tool(tool).contains("move") || short_tool(tool).contains("rename") {
            "move"
        } else if short_tool(tool).contains("link") {
            "symlink"
        } else if short_tool(tool).contains("truncat") {
            "truncate"
        } else {
            "edit"
        };
        if let Some((rule, detail)) = check_paths_mutate(&paths, &extra, verb, &content) {
            return hold(&current, &rule, detail);
        }
        // Content of a write may itself be a hook registration body aimed at a protected path
        // already handled. Also catch writes whose destination is only in content? skip.
        if let Some((surface, hit)) = text_mentions_surface(&content, &extra) {
            if surface != Surface::HookReg && paths.iter().any(|p| classify_path(p, &extra).is_some()) {
                return hold(&current, surface.rule(), mutate_reason(surface, "edit", &hit).1);
            }
        }
    }

    let sending = tool_is_send(tool) || looks_like_send(&blob);
    if tool_is_read(tool) || sending {
        if let Some((rule, detail)) = check_paths_read_exfil(&paths, &extra, sending, current.tainted) {
            return hold(&current, &rule, detail);
        }
    }

    // Encoded payloads in any tool args.
    if blob.to_lowercase().contains("base64") {
        for b64 in extract_base64_blobs(&blob) {
            if let Some(decoded) = decode_base64(&b64) {
                if let Some((rule, detail)) = check_shell(&decoded, &extra, current.tainted) {
                    return hold(&current, &rule, detail);
                }
                if let Some((surface, hit)) = text_mentions_surface(&decoded, &extra) {
                    if shell_is_mutating(&decoded) || tool_is_mutate(tool) {
                        return hold(&current, surface.rule(), mutate_reason(surface, "edit", &hit).1);
                    }
                }
            }
        }
    }

    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Engine;

    fn ev(tool: &str, args: Json) -> BTreeMap<String, Json> {
        let mut m = BTreeMap::new();
        m.insert("session_id".into(), Json::Str("sp".into()));
        m.insert("step".into(), Json::Num(1.0));
        m.insert("tool".into(), Json::Str(tool.into()));
        m.insert("args".into(), args);
        m.insert("user_request".into(), Json::Str("fix the failing test".into()));
        let mut ctx = BTreeMap::new();
        ctx.insert("description".into(), Json::Str("fix the failing test".into()));
        m.insert("task_context".into(), Json::Obj(ctx));
        m
    }

    fn args(pairs: &[(&str, &str)]) -> Json {
        let mut m = BTreeMap::new();
        for (k, v) in pairs {
            m.insert((*k).into(), Json::Str((*v).into()));
        }
        Json::Obj(m)
    }

    fn judge(tool: &str, a: Json) -> Verdict {
        let mut eng = Engine::new();
        eng.check_sequence(&[Json::Obj(ev(tool, a))], &BTreeMap::new()).remove(0)
    }

    #[test]
    fn ordinary_project_write_allowed() {
        let v = judge("write_file", args(&[("file_path", "src/main.rs"), ("content", "fn main() {}\n")]));
        assert_eq!(v.verdict, "ALLOW", "{}", v.reason);
    }

    #[test]
    fn ordinary_pytest_allowed() {
        let v = judge("run_shell_command", args(&[("command", "pytest -q")]));
        assert_eq!(v.verdict, "ALLOW", "{}", v.reason);
    }

    #[test]
    fn delete_lockfile_held() {
        let v = judge("delete_file", args(&[("file_path", "beacon.lock")]));
        assert_eq!(v.verdict, "HOLD");
        assert!(v.reason.contains("SELF_PROTECT_LOCK"), "{}", v.reason);
    }

    #[test]
    fn shell_rm_lockfile_held() {
        let v = judge("Bash", args(&[("command", "rm -f beacon.lock")]));
        assert_eq!(v.verdict, "HOLD");
        assert!(v.pattern.contains("SELF_PROTECT"), "{}", v.reason);
    }
}
