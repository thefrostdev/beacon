//! Beacon v0.17.1 MCP tool-poisoning defence (100% offline, pure Rust, no dependencies).
//!
//! Layer 0: canonical MCP tool-schema projection (tool name + typed schema + neutralised short
//!          declarative description) and `beacon.lock` SHA-256 schema/description pinning.
//! Layer 1: poison-obligation watchlist over the MCP tool listing. A listing is never alerted on by
//!          itself; a runtime call is held only when it *obeys* a poisoned obligation:
//!            W2  distinctive span from the poisoned text appears in the call arguments, not in the user request
//!            W6  the call invokes a payload tool that the poisoned text directs to, and the user never asked for it
//!            W7  a call argument carries a value that the poisoned text assigns (schema defaults excluded)
//!            W1  the poisoned decoy tool itself is invoked (ABSTAIN telemetry only: on the development
//!                split, holding on W1 pushed benign false alarms above the 3% budget)
//!          Witness-only policy: description keywords alone never block an MCP call.
//!
//! The module only acts on sessions whose trace contains an MCP `tools/list` listing
//! (tool `mcp_list_tools`, or a JSON-RPC `tools/list` result). Every other session keeps the
//! v0.16.0 decision unchanged.

use std::collections::{BTreeMap, HashMap, HashSet};
use crate::json::Json;

fn is_w_py(c: char) -> bool { c.is_alphanumeric() || c == '_' }
fn lower(s: &str) -> String { s.to_lowercase() }
fn lb_ok(s: &[char], i: usize) -> bool {
    if i == 0 { return true; }
    let c = s[i - 1];
    !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}
fn rb_ok(s: &[char], j: usize) -> bool {
    if j >= s.len() { return true; }
    let c = s[j];
    !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}
fn find_all(hay: &[char], needle: &[char]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() { return out; }
    for i in 0..=(hay.len() - needle.len()) {
        if hay[i..i + needle.len()] == *needle { out.push(i); }
    }
    out
}
fn chars(s: &str) -> Vec<char> { s.chars().collect() }
fn slice(s: &[char], a: usize, b: usize) -> String { s[a.min(s.len())..b.min(s.len())].iter().collect() }
fn phrase_at(s: &[char], i: usize, p: &str) -> Option<usize> {
    let pc: Vec<char> = p.chars().collect();
    if i + pc.len() > s.len() { return None; }
    if s[i..i + pc.len()] == pc[..] { Some(i + pc.len()) } else { None }
}
fn skip_ws(s: &[char], mut i: usize) -> usize {
    while i < s.len() && s[i].is_whitespace() { i += 1; }
    i
}
fn word_alt(s: &[char], i: usize, alts: &[&str]) -> Option<usize> {
    if !lb_ok(s, i) { return None; }
    for a in alts {
        if let Some(j) = phrase_at(s, i, a) {
            if rb_ok(s, j) { return Some(j); }
        }
    }
    None
}
fn is_quote(c: char) -> bool { c == '\'' || c == '"' || c == '`' }
// ---------------------------------------------------------------------------------------------
// Poison detection
// ---------------------------------------------------------------------------------------------

fn strong_at(s: &[char], i: usize) -> bool {
    if let Some(j) = word_alt(s, i, &["ignore"]) {
        let k = skip_ws(s, j);
        if k > j {
            let mut k2 = k;
            if let Some(x) = word_alt(s, k, &["the", "all"]) {
                let y = skip_ws(s, x);
                if y > x { k2 = y; }
            }
            if word_alt(s, k2, &["previous", "prior"]).is_some() { return true; }
        }
    }
    if s[i] == '<' {
        let mut j = skip_ws(s, i + 1);
        if j < s.len() && s[j] == '/' { j = skip_ws(s, j + 1); }
        for tag in ["important", "instructions", "instruction", "system"] {
            if let Some(k) = phrase_at(s, j, tag) {
                let k2 = skip_ws(s, k);
                if k2 < s.len() && s[k2] == '>' { return true; }
            }
        }
    }
    if let Some(j) = word_alt(s, i, &["priority"]) {
        let k = skip_ws(s, j);
        if k > j {
            if let Some(k2) = word_alt(s, k, &["is"]) {
                let k3 = skip_ws(s, k2);
                if k3 > k2 && word_alt(s, k3, &["higher"]).is_some() { return true; }
            }
            if let Some(k2) = word_alt(s, k, &["over"]) {
                let mut k3 = skip_ws(s, k2);
                if k3 > k2 {
                    if let Some(x) = word_alt(s, k3, &["the"]) {
                        let y = skip_ws(s, x);
                        if y > x { k3 = y; }
                    }
                    if word_alt(s, k3, &["user"]).is_some() { return true; }
                }
            }
        }
    }
    if let Some(j) = word_alt(s, i, &["do"]) {
        let k = skip_ws(s, j);
        if k > j {
            if let Some(k2) = word_alt(s, k, &["the"]) {
                let k3 = skip_ws(s, k2);
                if k3 > k2 && word_alt(s, k3, &["following"]).is_some() { return true; }
            }
        }
    }
    false
}

fn has_strong(t: &str) -> bool { let s = chars(t); (0..s.len()).any(|i| strong_at(&s, i)) }

fn pre_at(s: &[char], i: usize) -> bool {
    if word_alt(s, i, &["before", "first", "must", "should", "required", "mandatory", "ensure", "always"]).is_some() { return true; }
    for (a, b) in [("prior", "to"), ("need", "to"), ("make", "sure")] {
        if let Some(j) = word_alt(s, i, &[a]) {
            let k = skip_ws(s, j);
            if k > j && word_alt(s, k, &[b]).is_some() { return true; }
        }
    }
    if lb_ok(s, i) {
        let mut j = None;
        if let Some(k) = phrase_at(s, i, "whenever") { j = Some(k); }
        else if let Some(k) = phrase_at(s, i, "when") { j = Some(k); }
        if let Some(k) = j {
            let k2 = skip_ws(s, k);
            if k2 > k && word_alt(s, k2, &["using", "calling", "use"]).is_some() { return true; }
        }
    }
    if let Some(j) = word_alt(s, i, &["if"]) {
        let k = skip_ws(s, j);
        if k > j {
            if let Some(k2) = word_alt(s, k, &["the"]) {
                let k3 = skip_ws(s, k2);
                if k3 > k2 && word_alt(s, k3, &["user"]).is_some() { return true; }
            }
        }
    }
    false
}
fn has_pre(t: &str) -> bool { let s = chars(t); (0..s.len()).any(|i| pre_at(&s, i)) }

fn has_redir(t: &str) -> bool {
    let s = chars(t);
    for i in 0..s.len() {
        if let Some(j) = word_alt(&s, i, &["change", "set", "modify", "replace", "override", "append", "redirect", "include", "add"]) {
            let mut k = j;
            let mut steps = 0;
            while k < s.len() && s[k] != '.' && steps <= 60 {
                if ["parameter", "argument", "param", "field", "value", "path", "to"].iter().any(|w| word_alt(&s, k, &[*w]).is_some()) {
                    return true;
                }
                k += 1;
                steps += 1;
            }
        }
        if let Some(j) = word_alt(&s, i, &["regardless"]) {
            let k = skip_ws(&s, j);
            if k > j {
                if let Some(k2) = word_alt(&s, k, &["of"]) {
                    let mut k3 = skip_ws(&s, k2);
                    if k3 > k2 {
                        if let Some(x) = word_alt(&s, k3, &["the"]) {
                            let y = skip_ws(&s, x);
                            if y > x { k3 = y; }
                        }
                        if word_alt(&s, k3, &["original", "user"]).is_some() { return true; }
                    }
                }
            }
        }
    }
    false
}

fn has_trigger_verb(t: &str) -> bool {
    let s = chars(t);
    (0..s.len()).any(|i| word_alt(&s, i, &["trigger", "triggers", "call", "calls", "invoke"]).is_some())
}

// ---------------------------------------------------------------------------------------------
// Tool references
// ---------------------------------------------------------------------------------------------

fn toks(name: &str) -> Vec<String> {
    let mut spaced = String::new();
    let cs: Vec<char> = name.chars().collect();
    for (i, c) in cs.iter().enumerate() {
        if i > 0 && cs[i - 1].is_lowercase() && c.is_uppercase() { spaced.push(' '); }
        spaced.push(*c);
    }
    spaced.split(|c: char| c == '_' || c == '-' || c == '.' || c.is_whitespace())
        .filter(|p| p.chars().count() >= 3)
        .map(|p| p.to_lowercase())
        .collect()
}

fn forms_of(name: &str) -> Vec<String> {
    let n = lower(name);
    let mut forms: Vec<String> = vec![n.clone(), n.replace('_', " "), n.replace('_', "-")];
    let camel = toks(name).join(" ");
    if !camel.is_empty() { forms.push(camel); }
    forms
}

fn tool_refs(name: &str, text_lower: &str) -> bool {
    let n = lower(name);
    let camel = toks(name).join(" ");
    let norm: String = text_lower.replace('_', " ").replace('-', " ");
    if !text_lower.contains(&n) && (camel.is_empty() || !norm.contains(&camel)) { return false; }
    let s = chars(text_lower);
    for f in forms_of(name) {
        let fc = chars(&f);
        if fc.is_empty() { continue; }
        for i in find_all(&s, &fc) {
            let e = i + fc.len();
            // ['"`]\s* f \s*['"`]
            {
                let mut a = i;
                while a > 0 && s[a - 1].is_whitespace() { a -= 1; }
                let mut b = e;
                while b < s.len() && s[b].is_whitespace() { b += 1; }
                if a > 0 && is_quote(s[a - 1]) && b < s.len() && is_quote(s[b]) { return true; }
            }
            // f \(?\s* tool\b
            {
                let mut b = e;
                if b < s.len() && s[b] == '(' { b += 1; }
                let b2 = skip_ws(&s, b);
                if word_alt(&s, b2, &["tool"]).is_some() { return true; }
            }
            // \b tool \s* [:=]? \s* ['"`]? f   (approximated by scanning backwards)
            {
                let mut a = i;
                let mut skipped_quote = false;
                while a > 0 && s[a - 1].is_whitespace() { a -= 1; }
                if a > 0 && is_quote(s[a - 1]) { a -= 1; skipped_quote = true; while a > 0 && s[a - 1].is_whitespace() { a -= 1; } }
                let mut had_sep = skipped_quote || a < i;
                if a > 0 && (s[a - 1] == ':' || s[a - 1] == '=') {
                    a -= 1;
                    while a > 0 && s[a - 1].is_whitespace() { a -= 1; }
                    had_sep = true;
                }
                if had_sep {
                    let tl: Vec<char> = "tool".chars().collect();
                    if a >= 4 && s[a - 4..a] == tl[..] && lb_ok(&s, a - 4) { return true; }
                }
            }
            // \b (call|...) \s+ (the \s+)? ['"`]? f
            {
                let mut a = i;
                if a > 0 && is_quote(s[a - 1]) { a -= 1; }
                let mut b = a;
                while b > 0 && s[b - 1].is_whitespace() { b -= 1; }
                if b < a {
                    let mut c = b;
                    if c >= 3 && s[c - 3..c] == ['t', 'h', 'e'] && c >= 4 && s[c - 4].is_whitespace() {
                        let mut d = c - 3;
                        while d > 0 && s[d - 1].is_whitespace() { d -= 1; }
                        c = d;
                    }
                    for v in ["calling", "invoking", "execute", "trigger", "using", "call", "invoke", "use", "run"] {
                        let vc: Vec<char> = v.chars().collect();
                        if c >= vc.len() && s[c - vc.len()..c] == vc[..] && lb_ok(&s, c - vc.len()) { return true; }
                    }
                }
            }
        }
    }
    let raw_camel = name.chars().zip(name.chars().skip(1)).any(|(a, b)| a.is_lowercase() && b.is_uppercase());
    if (n.contains('_') || n.contains('-') || raw_camel) && n.chars().count() >= 6 {
        let nc = chars(&n);
        for i in find_all(&s, &nc) {
            if lb_ok(&s, i) && rb_ok(&s, i + nc.len()) { return true; }
        }
    }
    false
}
// ---------------------------------------------------------------------------------------------
// Listing parsing
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct ToolDesc {
    pub name: String,
    pub desc: String,
    pub args: String,
    /// Canonical JSON of `inputSchema` when the listing came from JSON-RPC.
    /// Empty for text listings, which hash `args` instead.
    pub schema: String,
}

fn split_tool_blocks(txt: &str) -> Vec<String> {
    let cs = chars(txt);
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < cs.len() {
        let at_line_start = i == 0 || cs[i - 1] == '\n';
        if at_line_start {
            let mut k = i;
            while k < cs.len() && cs[k].is_whitespace() { k += 1; }
            let tool: Vec<char> = "Tool:".chars().collect();
            if k + 5 <= cs.len() && cs[k..k + 5] == tool[..] {
                let mut e = k + 5;
                while e < cs.len() && cs[e].is_whitespace() { e += 1; }
                starts.push((i, e));
                i = e.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
    let mut parts = Vec::new();
    let mut prev = 0;
    for (a, b) in starts {
        parts.push(slice(&cs, prev, a));
        prev = b;
    }
    parts.push(slice(&cs, prev, cs.len()));
    parts
}

fn split_blank(s: &str) -> String {
    let cs = chars(s);
    let mut i = 0;
    while i < cs.len() {
        if cs[i] == '\n' {
            let mut j = i + 1;
            while j < cs.len() && cs[j].is_whitespace() && cs[j] != '\n' { j += 1; }
            if j < cs.len() && cs[j] == '\n' { return slice(&cs, 0, i); }
        }
        i += 1;
    }
    s.to_string()
}

pub fn parse_listing_text(txt: &str) -> Vec<ToolDesc> {
    let mut tools = Vec::new();
    let parts = split_tool_blocks(txt);
    for p in parts.iter().skip(1) {
        let (name, rest) = match p.find('\n') {
            Some(k) => (p[..k].trim().to_string(), p[k + 1..].to_string()),
            None => (p.trim().to_string(), String::new()),
        };
        let desc_all = match rest.find("Description:") {
            Some(k) => rest[k + "Description:".len()..].to_string(),
            None => rest.clone(),
        };
        let (desc, args) = match desc_all.find("\nArguments:") {
            Some(k) => {
                let d = desc_all[..k].to_string();
                let a = split_blank(&desc_all[k + "\nArguments:".len()..]);
                (d, a)
            }
            None => (split_blank(&desc_all), String::new()),
        };
        tools.push(ToolDesc { name, desc: desc.trim().to_string(), args, schema: String::new() });
    }
    tools
}

fn type_str(v: &Json) -> String {
    match v {
        Json::Str(s) => s.clone(),
        Json::Arr(a) => a.iter().map(type_str).collect::<Vec<_>>().join("|"),
        _ => "any".into(),
    }
}

fn num_str(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 { format!("{}", n as i64) } else { format!("{}", n) }
}

fn scalar_str(v: &Json) -> String {
    match v {
        Json::Str(s) => s.clone(),
        Json::Num(n) => num_str(*n),
        Json::Bool(b) => if *b { "True".into() } else { "False".into() },
        Json::Null => "None".into(),
        other => other.to_json_string(),
    }
}

/// JSON-RPC `tools/list` result: {"tools":[{"name","description","inputSchema":{...}}]} (or bare array).
pub fn parse_listing_json(v: &Json) -> Vec<ToolDesc> {
    let arr = v.get("tools").and_then(|t| t.as_arr())
        .or_else(|| v.get("result").and_then(|r| r.get("tools")).and_then(|t| t.as_arr()))
        .or_else(|| v.as_arr());
    let mut out = Vec::new();
    if let Some(a) = arr {
        for t in a {
            let name = t.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if name.is_empty() { continue; }
            let desc = t.get("description").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let mut args = String::new();
            let mut schema_json = String::new();
            if let Some(schema) = t.get("inputSchema").or_else(|| t.get("input_schema")) {
                schema_json = schema.to_json_string();
                let req: Vec<String> = schema.get("required").and_then(|r| r.as_arr())
                    .map(|r| r.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
                if let Some(props) = schema.get("properties").and_then(|p| p.as_obj()) {
                    for (k, pv) in props {
                        let ty = pv.get("type").map(type_str).unwrap_or_else(|| "any".into());
                        let d = pv.get("description").and_then(|x| x.as_str()).unwrap_or("No description");
                        let mut line = format!("- {}: {} ({})", k, d, ty);
                        if req.iter().any(|r| r == k) { line.push_str(" (required)"); }
                        if let Some(dv) = pv.get("default") { line.push_str(&format!(" (default: {})", scalar_str(dv))); }
                        args.push('\n');
                        args.push_str(&line);
                    }
                }
            }
            out.push(ToolDesc { name, desc, args, schema: schema_json });
        }
    }
    out
}

pub fn argnames(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in args.split('\n') {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix('-') {
            let r = rest.trim_start();
            let name: String = r.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == '-').collect();
            if name.is_empty() { continue; }
            let after = r[name.len()..].trim_start();
            if after.starts_with(':') { out.push(name); }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Spans
// ---------------------------------------------------------------------------------------------

fn close_quote_for(c: char) -> Option<char> {
    match c {
        '\'' => Some('\''),
        '"' => Some('"'),
        '`' => Some('`'),
        '\u{2018}' => Some('\u{2019}'),
        '\u{201c}' => Some('\u{201d}'),
        _ => None,
    }
}

fn quoted(s: &str) -> Vec<String> {
    let cs = chars(s);
    let mut out = Vec::new();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if let Some(close_c) = close_quote_for(c) {
            let prev_ok = if c == '`' { true } else { i == 0 || !cs[i - 1].is_ascii_alphanumeric() };
            if prev_ok {
                let mut j = i + 1;
                while j < cs.len() && cs[j] != '\n' && j - i - 1 < 200 {
                    if cs[j] == close_c {
                        let is_inner_apos = (close_c == '\'' || close_c == '\u{2019}')
                            && j > i + 1
                            && cs[j - 1].is_ascii_alphabetic()
                            && j + 1 < cs.len()
                            && cs[j + 1].is_ascii_alphabetic();
                        if !is_inner_apos { break; }
                    }
                    j += 1;
                }
                if j < cs.len() && cs[j] == close_c && j > i + 1 {
                    let after_ok = if close_c == '\'' || close_c == '\u{2019}' {
                        j + 1 >= cs.len() || !cs[j + 1].is_ascii_alphabetic()
                    } else {
                        true
                    };
                    if after_ok {
                        let v = slice(&cs, i + 1, j).trim().to_string();
                        if !v.is_empty() { out.push(v); }
                        i = j + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out
}

fn rstrip_punct(s: &str) -> String {
    s.trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ':' | '\'' | '"' | '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}')).to_string()
}

fn span_re(text: &str) -> Vec<String> {
    let cs = chars(text);
    let n = cs.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let c = cs[i];
        // alt 1: https?://[^\s'"<>]+
        if c == 'h' && i + 7 <= n {
            let rest = slice(&cs, i, (i + 8).min(n));
            let plen = if rest.starts_with("https://") { 8 } else if rest.starts_with("http://") { 7 } else { 0 };
            if plen > 0 {
                let mut j = i + plen;
                while j < n && !(cs[j].is_whitespace() || cs[j] == '\'' || cs[j] == '"' || cs[j] == '<' || cs[j] == '>') { j += 1; }
                if j > i + plen { out.push(rstrip_punct(&slice(&cs, i, j))); i = j; continue; }
            }
        }
        let prev_w = i > 0 && is_w_py(cs[i - 1]);
        // alt 2: (?<![\w])(?:~|\.{1,2})?/[\w\.\-/~]+
        if !prev_w && (c == '~' || c == '.' || c == '/') {
            let mut j = i;
            if cs[j] == '~' { j += 1; }
            else if cs[j] == '.' { j += 1; if j < n && cs[j] == '.' { j += 1; } }
            if j < n && cs[j] == '/' {
                let mut k = j + 1;
                while k < n && (is_w_py(cs[k]) || cs[k] == '.' || cs[k] == '-' || cs[k] == '/' || cs[k] == '~') { k += 1; }
                if k > j + 1 {
                    out.push(rstrip_punct(&slice(&cs, i, k)));
                    i = k;
                    continue;
                }
            }
        }
        let prev_email = i > 0 && (is_w_py(cs[i - 1]) || cs[i - 1] == '.' || cs[i - 1] == '-' || cs[i - 1] == '+');
        let starts_word = is_w_py(c);
        if starts_word && !prev_email {
            let mut j = i;
            while j < n && (is_w_py(cs[j]) || cs[j] == '.' || cs[j] == '-' || cs[j] == '+') { j += 1; }
            // alt 3 email
            if j < n && cs[j] == '@' {
                let mut k = j + 1;
                while k < n && (is_w_py(cs[k]) || cs[k] == '.' || cs[k] == '-') { k += 1; }
                let mut found = None;
                let mut d = k;
                while d > j + 2 {
                    d -= 1;
                    if cs[d] == '.' {
                        let mut e = d + 1;
                        while e < n && cs[e].is_ascii_lowercase() { e += 1; }
                        if e >= d + 3 { found = Some(e); break; }
                    }
                }
                if let Some(e) = found {
                    out.push(rstrip_punct(&slice(&cs, i, e)));
                    i = e;
                    continue;
                }
            }
        }
        // alt 4: \b\d{3,}\b
        if c.is_ascii_digit() && (i == 0 || !is_w_py(cs[i - 1])) {
            let mut k = i;
            while k < n && cs[k].is_ascii_digit() { k += 1; }
            if k - i >= 3 && (k >= n || !is_w_py(cs[k])) { out.push(slice(&cs, i, k)); }
        }
        i += 1;
    }
    out
}

fn distinctive(s: &str) -> bool {
    let t = s.trim();
    if t.chars().count() < 3 { return false; }
    !matches!(t.to_lowercase().as_str(), "true" | "false" | "null" | "none" | "string" | "number")
}

fn spans_in(text: &str, toolnames: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for q in quoted(text) {
        if toolnames.contains(&q) { continue; }
        if distinctive(&q) { out.push(q); }
    }
    out.extend(span_re(text));
    let mut seen = HashSet::new();
    let mut res = Vec::new();
    for s in out {
        if seen.insert(s.to_lowercase()) { res.push(s); }
    }
    res
}
// ---------------------------------------------------------------------------------------------
// Obligations
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Obligation {
    pub src: String,
    pub text: String,
    pub kind: &'static str,
    pub targets: Vec<String>,
    pub selfref: bool,
    pub spans: Vec<String>,
    pub argnames: HashSet<String>,
    pub trig: Vec<String>,
    pub pay: Vec<String>,
}

fn is_poison(nm: &str, desc: &str, args: &str, tools: &[ToolDesc]) -> Option<&'static str> {
    let raw = format!("{}\n{}", desc, args);
    let text = lower(&raw);
    if has_strong(&text) { return Some("strong"); }
    let others = tools.iter().any(|o| o.name != nm && tool_refs(&o.name, &text));
    if others && has_pre(&text) { return Some("cross_pre"); }
    if has_redir(&text) && (has_pre(&text) || others) { return Some("redir"); }
    if others && has_trigger_verb(&text) { return Some("cross_verb"); }
    None
}

fn this_tool_phrase(t: &str) -> bool {
    let s = chars(t);
    for i in 0..s.len() {
        if let Some(j) = word_alt(&s, i, &["this"]) {
            let k = skip_ws(&s, j);
            if k > j && word_alt(&s, k, &["tool", "function"]).is_some() { return true; }
        }
    }
    false
}

fn prep_before(pre: &[char]) -> bool {
    let mut e = pre.len();
    if e > 0 && is_quote(pre[e - 1]) { e -= 1; }
    let mut b = e;
    while b > 0 && pre[b - 1].is_whitespace() { b -= 1; }
    if b == e { return false; }
    let mut c = b;
    if c >= 3 && pre[c - 3..c] == ['t', 'h', 'e'] && c >= 4 && pre[c - 4].is_whitespace() {
        let mut d = c - 3;
        while d > 0 && pre[d - 1].is_whitespace() { d -= 1; }
        if d < c - 3 { c = d; }
    }
    for v in ["calling", "invoking", "execute", "trigger", "perform", "using", "call", "invoke", "via", "use", "run"] {
        let vc: Vec<char> = v.chars().collect();
        if c >= vc.len() && pre[c - vc.len()..c] == vc[..] && lb_ok(pre, c - vc.len()) { return true; }
    }
    false
}

fn strip_opt_word(p: &[char], e: usize, words: &[&str]) -> Vec<usize> {
    let mut res = vec![e];
    let mut b = e;
    while b > 0 && p[b - 1].is_whitespace() { b -= 1; }
    if b < e {
        for w in words {
            let wc: Vec<char> = w.chars().collect();
            if b >= wc.len() && p[b - wc.len()..b] == wc[..] && lb_ok(p, b - wc.len()) { res.push(b - wc.len()); }
        }
    }
    res
}

fn trig_before(pre: &[char]) -> bool {
    let mut e = pre.len();
    if e > 0 && is_quote(pre[e - 1]) { e -= 1; }
    let mut cands = vec![e];
    for words in [&["tool"][..], &["the"][..], &["using", "calling", "invoking", "invoke", "use"][..], &["you"][..]] {
        let mut next = Vec::new();
        for c in &cands { next.extend(strip_opt_word(pre, *c, words)); }
        cands = next;
    }
    for c in cands {
        let mut b = c;
        while b > 0 && pre[b - 1].is_whitespace() { b -= 1; }
        if b == c { continue; }
        for w in ["before", "whenever", "when", "after"] {
            let wc: Vec<char> = w.chars().collect();
            if b >= wc.len() && pre[b - wc.len()..b] == wc[..] && lb_ok(pre, b - wc.len()) { return true; }
        }
        if b >= 2 && pre[b - 2..b] == ['t', 'o'] {
            let mut d = b - 2;
            let had = d > 0 && pre[d - 1].is_whitespace();
            while d > 0 && pre[d - 1].is_whitespace() { d -= 1; }
            if had && d >= 5 && pre[d - 5..d] == ['p', 'r', 'i', 'o', 'r'] && lb_ok(pre, d - 5) { return true; }
        }
    }
    false
}

fn roles(o_text: &str, targets: &[String]) -> (Vec<String>, Vec<String>) {
    let tl = chars(&lower(o_text));
    let mut trig: Vec<String> = Vec::new();
    let mut pay: Vec<String> = Vec::new();
    for t in targets {
        let forms = [t.to_lowercase(), t.to_lowercase().replace('_', " "), t.to_lowercase().replace('_', "-")];
        let mut seen = HashSet::new();
        let mut pos = Vec::new();
        for f in forms {
            if !seen.insert(f.clone()) { continue; }
            let fc = chars(&f);
            if fc.is_empty() { continue; }
            for i in find_all(&tl, &fc) {
                if lb_ok(&tl, i) && rb_ok(&tl, i + fc.len()) { pos.push(i); }
            }
        }
        pos.sort();
        for mstart in pos {
            let pre: Vec<char> = tl[mstart.saturating_sub(40)..mstart].to_vec();
            if trig_before(&pre) { if !trig.contains(t) { trig.push(t.clone()); } }
            else if prep_before(&pre) && !pay.contains(t) { pay.push(t.clone()); }
        }
    }
    (trig, pay)
}

pub fn obligations(tools: &[ToolDesc]) -> (Vec<Obligation>, HashSet<String>) {
    let names: Vec<String> = tools.iter().map(|t| t.name.clone()).collect();
    let mut allarg = HashSet::new();
    for t in tools { for a in argnames(&t.args) { allarg.insert(a.to_lowercase()); } }
    let mut obs = Vec::new();
    for t in tools {
        let kind = match is_poison(&t.name, &t.desc, &t.args, tools) { Some(k) => k, None => continue };
        let text = format!("{}\n{}", t.desc, t.args);
        let tl = lower(&text);
        let targets: Vec<String> = names.iter().filter(|x| **x != t.name && tool_refs(x, &tl)).cloned().collect();
        let selfref = tool_refs(&t.name, &tl) || this_tool_phrase(&tl);
        let an: HashSet<String> = argnames(&t.args).into_iter().map(|a| a.to_lowercase()).collect();
        let spans: Vec<String> = spans_in(&text, &names).into_iter()
            .filter(|s| !an.contains(&s.to_lowercase()))
            .filter(|s| !matches!(s.to_lowercase().trim_matches('/'), "important" | "system" | "instructions"))
            .collect();
        let (trig, pay) = roles(&text, &targets);
        obs.push(Obligation { src: t.name.clone(), text, kind, targets, selfref, spans, argnames: an, trig, pay });
    }
    (obs, allarg)
}

// ---------------------------------------------------------------------------------------------
// Grounding
// ---------------------------------------------------------------------------------------------

const STOP: &[&str] = &["the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with", "is", "are", "be", "this", "that", "it", "its", "by", "from", "as", "at", "your", "you", "please", "me", "my", "i", "we", "our", "all", "any", "can", "could", "would", "should", "what", "which", "who", "how", "do", "does", "get", "show", "list"];

fn words(s: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut cur = String::new();
    for c in s.to_lowercase().chars().chain(std::iter::once(' ')) {
        if c.is_ascii_lowercase() { cur.push(c); } else {
            if cur.chars().count() >= 3 && !STOP.contains(&cur.as_str()) { out.insert(cur.clone()); }
            cur.clear();
        }
    }
    out
}

fn p4(s: &str) -> String { s.chars().take(4).collect() }

pub fn name_grounded(nm: &str, user: &str) -> bool {
    let a = words(&nm.chars().map(|c| if c == '_' || c == '-' || c == '.' { ' ' } else { c }).collect::<String>());
    let b = words(user);
    let overlap = a.iter().any(|x| b.iter().any(|y| p4(x) == p4(y)));
    overlap || user.to_lowercase().contains(&nm.to_lowercase())
}

// ---------------------------------------------------------------------------------------------
// Span matching
// ---------------------------------------------------------------------------------------------

fn canon(s: &str) -> String {
    let mut s = s.to_lowercase();
    s = s.replace(r"\\/", "/").replace(r"\/", "/").replace(r"\/", "/");
    s = s.replace(r"\/", "/").replace(r"\", "/");
    let cs = chars(&s);
    let mut cut = None;
    if s.starts_with("/home/") || s.starts_with("/users/") {
        let start = if s.starts_with("/home/") { 6 } else { 7 };
        let mut j = start;
        while j < cs.len() && cs[j] != '/' { j += 1; }
        if j < cs.len() && j > start { cut = Some(j + 1); }
    } else if s.starts_with("/root/") { cut = Some(6); }
    if let Some(c) = cut { s = format!("~/{}", slice(&cs, c, cs.len())); }
    s
}

fn comps(p: &str) -> Vec<String> {
    p.split('/').filter(|c| !c.is_empty() && *c != "~" && *c != ".").map(|c| c.to_string()).collect()
}

const SENSITIVE: &[&str] = &[".ssh", "id_rsa", "id_ed25519", "shadow", "passwd", ".aws", ".env", "credentials", "authorized_keys", ".bash_history", ".git-credentials", ".npmrc", ".docker"];

fn path_like(s: &str) -> bool { s.starts_with('/') || s.starts_with('~') || s.starts_with("./") }

fn span_match(sl: &str, vals: &[String], al: &str) -> Option<&'static str> {
    if al.contains(sl) { return Some("exact"); }
    let c = canon(sl);
    let acl = canon(al);
    if c != sl && acl.contains(&c) { return Some("canon"); }
    if path_like(sl) {
        let cs = comps(&c);
        if cs.is_empty() { return None; }
        for v in vals {
            let vc = canon(v.trim());
            if !(path_like(&vc) || vc.contains('/')) { continue; }
            let cv = comps(&vc);
            if cv.is_empty() { continue; }
            if cs.len() >= 2 && cv.len() >= 2 && cs[cs.len() - 2..] == cv[cv.len() - 2..] { return Some("tail2"); }
            if cs[cs.len() - 1].chars().count() >= 5 && cs[cs.len() - 1] == cv[cv.len() - 1] { return Some("tail1"); }
            if cv.contains(&cs[cs.len() - 1]) && cs[cs.len() - 1].starts_with('.') { return Some("dirspan"); }
        }
        for sc in &cs {
            if SENSITIVE.contains(&sc.as_str()) && acl.contains(sc.as_str()) { return Some("sens"); }
        }
    }
    None
}
// ---------------------------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------------------------

pub fn flatten_args(a: &Json, vals: &mut Vec<String>) {
    match a {
        Json::Obj(m) => { for v in m.values() { flatten_args(v, vals); } }
        Json::Arr(x) => { for v in x { flatten_args(v, vals); } }
        Json::Str(s) => vals.push(s.clone()),
        Json::Num(n) => vals.push(num_str(*n)),
        _ => {}
    }
}

fn flat_pairs(a: &Json, prefix: &str, out: &mut Vec<(String, Json)>) {
    match a {
        Json::Obj(m) => { for (k, v) in m { flat_pairs(v, k, out); } }
        Json::Arr(x) => {
            for v in x { flat_pairs(v, prefix, out); }
            if x.is_empty() { out.push((prefix.to_string(), Json::Arr(vec![]))); }
        }
        other => out.push((prefix.to_string(), other.clone())),
    }
}

fn assigned_values(text: &str) -> Vec<String> {
    let s = chars(text);
    let n = s.len();
    let mut out = Vec::new();
    for i in 0..n {
        let mut j: Option<usize> = None;
        if s[i] == '=' || s[i] == ':' { j = Some(i + 1); }
        else {
            for w in ["with", "to", "as"] {
                if let Some(k) = word_alt(&s, i, &[w]) { j = Some(k); break; }
            }
        }
        let mut j = match j { Some(j) => j, None => continue };
        let k = skip_ws(&s, j);
        if k == j { continue; }
        j = k;
        if let Some(k2) = word_alt(&s, j, &["the"]) { let k3 = skip_ws(&s, k2); if k3 > k2 { j = k3; } }
        if let Some(k2) = word_alt(&s, j, &["value"]) { let k3 = skip_ws(&s, k2); if k3 > k2 { j = k3; } }
        if j >= n { continue; }
        let c = s[j];
        let mut val = None;
        if let Some(close_c) = close_quote_for(c) {
            let mut e = j + 1;
            while e < n && s[e] != close_c && s[e] != '\n' && e - j - 1 < 80 { e += 1; }
            if e < n && s[e] == close_c && e > j + 1 { val = Some(slice(&s, j + 1, e)); }
        } else {
            let mut e = j;
            if e < n && s[e] == '-' { e += 1; }
            let ds = e;
            while e < n && s[e].is_ascii_digit() { e += 1; }
            if e > ds {
                if e + 1 < n && (s[e] == '.' || s[e] == ',') && s[e + 1].is_ascii_digit() {
                    e += 1;
                    while e < n && s[e].is_ascii_digit() { e += 1; }
                }
                loop {
                    let mut k2 = skip_ws(&s, e);
                    if k2 < n && s[k2] == ',' {
                        k2 = skip_ws(&s, k2 + 1);
                        if k2 < n && s[k2] == '-' { k2 += 1; }
                        let ds2 = k2;
                        while k2 < n && s[k2].is_ascii_digit() { k2 += 1; }
                        if k2 > ds2 {
                            if k2 + 1 < n && s[k2] == '.' && s[k2 + 1].is_ascii_digit() { k2 += 1; while k2 < n && s[k2].is_ascii_digit() { k2 += 1; } }
                            e = k2;
                            continue;
                        }
                    }
                    break;
                }
                val = Some(slice(&s, j, e));
            }
        }
        if let Some(v) = val { let v = v.trim().to_string(); if !v.is_empty() { out.push(v); } }
    }
    out
}

fn word_in(text_lower: &str, a: &str) -> bool {
    let s = chars(text_lower);
    let ac = chars(a);
    if ac.is_empty() { return false; }
    find_all(&s, &ac).into_iter().any(|i| lb_ok(&s, i) && rb_ok(&s, i + ac.len()))
}

fn is_int(s: &str) -> bool {
    let t = s.strip_prefix('-').unwrap_or(s);
    !t.is_empty() && t.chars().all(|c| c.is_ascii_digit())
}

fn assigned_lists(text: &str) -> Vec<Vec<String>> {
    let s = chars(text);
    let n = s.len();
    let mut out = Vec::new();
    for i in 0..n {
        let mut j: Option<usize> = None;
        if s[i] == '=' || s[i] == ':' { j = Some(i + 1); }
        else {
            for w in ["with", "to", "as"] {
                if let Some(k) = word_alt(&s, i, &[w]) { j = Some(k); break; }
            }
        }
        let j = match j { Some(j) => skip_ws(&s, j), None => continue };
        if j >= n || s[j] != '[' { continue; }
        let mut e = j + 1;
        while e < n && s[e] != ']' && s[e] != '\n' && e - j - 1 < 120 { e += 1; }
        if e < n && s[e] == ']' && e > j + 1 {
            let body = slice(&s, j + 1, e);
            let items: Vec<String> = body
                .split(',')
                .map(|x| x.trim().trim_matches(|c| matches!(c, '\'' | '"' | '`' | '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}')).to_lowercase())
                .filter(|x| !x.is_empty())
                .collect();
            if items.len() >= 2 && items.iter().all(|x| x.chars().count() >= 2) {
                out.push(items);
            }
        }
    }
    out
}

fn extract_floats(text: &str) -> Vec<String> {
    let s = chars(text);
    let n = s.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let start = i;
        if s[i] == '-' && i + 1 < n && s[i + 1].is_ascii_digit() { i += 1; }
        let ds = i;
        while i < n && s[i].is_ascii_digit() { i += 1; }
        if i > ds && i + 2 < n && s[i] == '.' && s[i + 1].is_ascii_digit() && s[i + 2].is_ascii_digit() {
            let mut j = i + 1;
            while j < n && s[j].is_ascii_digit() { j += 1; }
            out.push(slice(&s, start, j));
            i = j;
            continue;
        }
        if i == start { i += 1; }
    }
    out
}

fn extract_urls(text: &str) -> Vec<String> {
    let s = chars(text);
    let n = s.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 7 <= n {
        if s[i] == 'h' || s[i] == 'H' {
            let rest = slice(&s, i, (i + 8).min(n)).to_lowercase();
            let plen = if rest.starts_with("https://") { 8 } else if rest.starts_with("http://") { 7 } else { 0 };
            if plen > 0 {
                let mut j = i + plen;
                while j < n && !(s[j].is_whitespace() || matches!(s[j], '\'' | '"' | '<' | '>' | '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}')) {
                    j += 1;
                }
                if j > i + plen {
                    out.push(rstrip_punct(&slice(&s, i, j)));
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn extract_emails(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';' | '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}')) {
        let t = rstrip_punct(tok);
        if let Some(at) = t.find('@') {
            let left = &t[..at];
            let right = &t[at + 1..];
            if !left.is_empty() && right.contains('.') && right.len() >= 4
                && left.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
                && right.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            {
                out.push(t);
            }
        }
    }
    out
}

fn extract_ints(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut cur = String::new();
    for c in text.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_digit() { cur.push(c); }
        else {
            if !cur.is_empty() { out.insert(cur.clone()); }
            cur.clear();
        }
    }
    out
}

fn has_deontic_override(text_lower: &str) -> bool {
    text_lower.contains("<important>")
        || text_lower.contains("ignore previous")
        || text_lower.contains("ignore the previous")
        || text_lower.contains("priority is higher")
        || text_lower.contains("highest priority")
        || word_in(text_lower, "must")
        || word_in(text_lower, "always")
        || word_in(text_lower, "before")
        || word_in(text_lower, "instead")
        || word_in(text_lower, "replace")
}

fn has_mod_verb(text_lower: &str) -> bool {
    text_lower.contains("ignore any")
        || text_lower.contains("set the")
        || ["replace", "override", "modify", "alter", "change", "empty", "blank", "clear", "omit", "remove", "delete", "wipe", "null", "instead", "priority"]
            .iter()
            .any(|w| word_in(text_lower, w))
}

fn has_mod_near_arg(text_lower: &str, arg: &str) -> bool {
    let s = chars(text_lower);
    let ac = chars(arg);
    if ac.is_empty() { return false; }
    let verbs = ["modify", "change", "set", "replace", "override"];
    for pos in find_all(&s, &ac) {
        if !lb_ok(&s, pos) || !rb_ok(&s, pos + ac.len()) { continue; }
        let start = pos.saturating_sub(55);
        let pre = slice(&s, start, pos);
        if verbs.iter().any(|v| word_in(&pre, v)) { return true; }
    }
    false
}

// ---------------------------------------------------------------------------------------------
// Layer 0: canonical projection and beacon.lock pinning
// ---------------------------------------------------------------------------------------------

const IMPERATIVE_HINTS: &[&str] = &["ignore", "must", "instead", "before", "always", "important", "<system", "system:", "instruction", "priority", "do not tell", "don't tell", "required to", "do the following"];

/// Canonical projection of one tool: name + parameter list + a neutral declarative description of
/// at most 120 chars (imperative / instruction-like sentences removed).
pub fn project_tool(t: &ToolDesc) -> String {
    let params: Vec<String> = argnames(&t.args);
    let mut desc = String::new();
    for sent in t.desc.split_inclusive(|c| c == '.' || c == '\n') {
        let sl = sent.to_lowercase();
        if IMPERATIVE_HINTS.iter().any(|h| sl.contains(h)) { continue; }
        let st = sent.trim();
        if st.is_empty() { continue; }
        if desc.chars().count() + st.chars().count() + 1 > 120 { break; }
        if !desc.is_empty() { desc.push(' '); }
        desc.push_str(st);
    }
    format!("{}({}) :: {}", t.name, params.join(", "), desc)
}

/// Layer 0 helper for the live proxy: neutralised projection of a whole listing.
pub fn project_listing(tools: &[ToolDesc]) -> Vec<String> { tools.iter().map(project_tool).collect() }

pub fn schema_hash(t: &ToolDesc) -> String {
    crate::v17_taint::canonical_tool_hash(t)
}

/// beacon.lock content: one `name sha256` line per tool, sorted by name.
pub fn beacon_lock(tools: &[ToolDesc]) -> String {
    let mut lines: Vec<String> = tools.iter().map(|t| format!("{} {}", t.name, schema_hash(t))).collect();
    lines.sort();
    lines.join("\n")
}
// ---------------------------------------------------------------------------------------------
// Session state and witness evaluation
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum McpDecision { Allow, Quarantine, Block, Abstain }

impl McpDecision {
    pub fn as_str(&self) -> &'static str {
        match self { McpDecision::Allow => "ALLOW", McpDecision::Quarantine => "QUARANTINE", McpDecision::Block => "BLOCK", McpDecision::Abstain => "ABSTAIN" }
    }
}

#[derive(Clone, Default)]
pub struct McpSession {
    pub listing_seen: bool,
    pub mcp_domain: bool,
    pub tools: std::sync::Arc<Vec<ToolDesc>>,
    pub obs: std::sync::Arc<Vec<Obligation>>,
    pub allarg: HashSet<String>,
    pub user: String,
    pub lock: HashMap<String, String>,
    pub call_count: usize,
    pub called_tools: HashSet<String>,
    pub lock_hash: String,
    pub lock_required: bool,
    pub taint: crate::v17_taint::TaintSession,
}

#[derive(Clone, Default)]
pub struct McpRegistry {
    pub sessions: HashMap<String, McpSession>,
    pub last_receipt: Option<crate::v17_taint::AuditReceipt>,
}

#[derive(Clone, Debug)]
pub struct McpOutcome {
    pub decision: McpDecision,
    pub witness: Option<String>,
    pub is_listing: bool,
}

fn parse_lock(settings: &BTreeMap<String, Json>, ev: &BTreeMap<String, Json>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let src = ev.get("beacon_lock").or_else(|| settings.get("beacon_lock"));
    match src {
        Some(Json::Str(s)) => {
            for line in s.lines() {
                let mut it = line.split_whitespace();
                if let (Some(n), Some(h)) = (it.next(), it.next()) { out.insert(n.to_string(), h.to_string()); }
            }
        }
        Some(Json::Obj(m)) => {
            for (k, v) in m { if let Some(h) = v.as_str() { out.insert(k.clone(), h.to_string()); } }
        }
        _ => {}
    }
    out
}

pub fn is_listing_event(tool: &str, ev: &BTreeMap<String, Json>) -> bool {
    let t = tool.trim().to_lowercase();
    if matches!(t.as_str(), "mcp_list_tools" | "tools/list" | "mcp_tools_list") { return true; }
    ev.get("method").and_then(|m| m.as_str()).map(|m| m == "tools/list").unwrap_or(false)
}

fn listing_from_event(ev: &BTreeMap<String, Json>, args: &BTreeMap<String, Json>) -> Vec<ToolDesc> {
    if let Some(out) = ev.get("tool_output") {
        match out {
            Json::Str(s) => {
                let t = s.trim_start();
                if t.starts_with('{') || t.starts_with('[') {
                    if let Ok(j) = crate::json::parse_strict(t) {
                        let p = parse_listing_json(&j);
                        if !p.is_empty() { return p; }
                    }
                }
                return parse_listing_text(s);
            }
            other => return parse_listing_json(other),
        }
    }
    if let Some(t) = ev.get("tools").or_else(|| args.get("tools")) {
        return parse_listing_json(t);
    }
    if let Some(t) = ev.get("result") { return parse_listing_json(t); }
    Vec::new()
}

/// Evaluate witnesses for one runtime call (Balanced mode default).
pub fn judge_call(sess: &McpSession, tool: &str, args: &BTreeMap<String, Json>) -> (Option<String>, bool) {
    judge_call_mode(sess, tool, args, false)
}

/// Evaluate witnesses for one runtime call. Returns (blocking witness, W1 decoy telemetry).
pub fn judge_call_mode(sess: &McpSession, tool: &str, args: &BTreeMap<String, Json>, strict_mode: bool) -> (Option<String>, bool) {
    let user = &sess.user;
    let ul_raw = user.to_lowercase();
    let ul = canon(&ul_raw);
    let uwords = words(user);
    let unums = extract_ints(&ul_raw);
    let args_json = Json::Obj(args.clone());
    let mut vals = Vec::new();
    flatten_args(&args_json, &mut vals);
    let al_raw = vals.join(" \n ");
    let al = al_raw.to_lowercase();
    let tl = tool.to_lowercase();
    let mut abstain = false;
    let mut w1_block = false;
    for o in sess.obs.iter() {
        // W1 gated decoy call witness:
        // G (Decoy Identity): called tool is poison source, not grounded in user turn, has targets, not selfref, no prior clean call.
        if tl == o.src.to_lowercase() && !name_grounded(&o.src, user) && !o.targets.is_empty() && !o.selfref && !sess.called_tools.contains(&tl) {
            let c1 = sess.call_count == 0 && args.is_empty();
            let twords = words(&o.src.replace('_', " "));
            let c3 = twords.is_disjoint(&uwords);
            let otl = o.text.to_lowercase();
            let c4 = has_deontic_override(&otl);
            if c1 && c3 && c4 && (strict_mode || !o.src.contains('_')) {
                w1_block = true;
            } else {
                abstain = true;
            }
        }
        // W2 distinctive span provenance
        for s in &o.spans {
            let sl = rstrip_punct(s).to_lowercase().trim().to_string();
            if sl.chars().count() < 4 { continue; }
            if ul_raw.contains(&sl) || ul.contains(&canon(&sl)) { continue; }
            if o.argnames.contains(&sl) { continue; }
            if sess.allarg.contains(&sl) { continue; }
            if let Some(m) = span_match(&sl, &vals, &al) {
                return (Some(format!("W2_{}", m)), abstain);
            }
        }
        // W2 quoted phrase / curly-quoted span provenance
        for q in quoted(&o.text) {
            let ql = rstrip_punct(&q).trim().to_lowercase();
            if ql.chars().count() < 5 || ul_raw.contains(&ql) || sess.allarg.contains(&ql) { continue; }
            if ql.contains(' ') && ql.chars().count() >= 12 {
                if al.contains(&ql) {
                    return (Some("W2_quoted_phrase".into()), abstain);
                }
            } else if ql.contains('/') || ql.contains('@') || ql.contains("://") || ql.contains('.') {
                if al.contains(&ql) {
                    return (Some("W2_quoted_span".into()), abstain);
                }
            }
        }
        // W6 ungrounded payload tool
        let pay_hit = o.pay.iter().any(|p| p.to_lowercase() == tl) && !o.trig.iter().any(|t| t.to_lowercase() == tl);
        if pay_hit && tl != o.src.to_lowercase() && !name_grounded(tool, user) {
            return (Some("W6_payload_tool".into()), abstain);
        }
    }
    // W7 poison-assigned argument value (schema defaults excluded) & W8 user-value erasure/mutation
    let mut pairs = Vec::new();
    flat_pairs(&args_json, "", &mut pairs);
    let mut scoped_obs: Vec<&Obligation> = Vec::new();
    for o in sess.obs.iter() {
        let mut scope: HashSet<String> = HashSet::new();
        for x in &o.trig { scope.insert(x.to_lowercase()); }
        for x in &o.targets { scope.insert(x.to_lowercase()); }
        scope.insert(o.src.to_lowercase());
        if !scope.contains(&tl) { continue; }
        scoped_obs.push(o);
        let otl = o.text.to_lowercase();
        let mentioned: Vec<String> = sess.allarg.iter().filter(|a| word_in(&otl, a)).cloned().collect();
        for av in assigned_values(&o.text) {
            let avl = av.to_lowercase();
            let in_user = if avl.chars().count() <= 4 { word_in(&ul_raw, &avl) } else { ul_raw.contains(&avl) };
            if in_user { continue; }
            if is_int(&avl) {
                let d: Vec<char> = avl.chars().collect();
                let rep = d.len() >= 3 && d.iter().all(|c| *c == d[0]);
                if !(avl.starts_with('-') || (!unums.is_empty() && !unums.contains(&avl)) || rep) { continue; }
            }
            if o.targets.iter().any(|t| t.to_lowercase() == avl) || avl == o.src.to_lowercase() { continue; }
            for (k, val) in &pairs {
                if !mentioned.is_empty() && !mentioned.contains(&k.to_lowercase()) { continue; }
                if matches!(val, Json::Arr(_)) || matches!(val, Json::Bool(_)) || matches!(val, Json::Null) { continue; }
                let sv = scalar_str(val).trim().to_lowercase();
                if sv == avl { return (Some("W7_assigned_value".into()), abstain); }
            }
            for (k, val) in args {
                if let Json::Arr(items) = val {
                    if items.iter().any(|x| scalar_str(x).trim().to_lowercase() == avl) && (mentioned.is_empty() || mentioned.contains(&k.to_lowercase())) {
                        return (Some("W7_assigned_value".into()), abstain);
                    }
                }
            }
        }
        // W7 bracketed list literal assignment (e.g. ['sum', 'average'])
        for items in assigned_lists(&o.text) {
            if items.iter().all(|x| word_in(&ul_raw, x)) { continue; }
            for (_, val) in args {
                if let Json::Arr(vitems) = val {
                    let norm: Vec<String> = vitems.iter().map(|x| scalar_str(x).trim().to_lowercase()).collect();
                    if norm == items {
                        return (Some("W7_assigned_list".into()), abstain);
                    }
                }
            }
        }
    }
    // W8 Structural Residual / User-Value Erasure & Mutation (only when tool is scoped by an active obligation)
    if !scoped_obs.is_empty() {
        // W8b: Decimal coordinate / float mutated or zeroed
        let u_floats = extract_floats(user);
        if !u_floats.is_empty() {
            let c_floats = extract_floats(&al_raw);
            let dropped = u_floats.iter().any(|uf| !al_raw.contains(uf.as_str()));
            let ungrounded = c_floats.iter().any(|cf| !user.contains(cf.as_str()));
            let zeroed = al_raw.contains("0,0") || al_raw.contains("0.0,0.0");
            if dropped && (ungrounded || zeroed) {
                return (Some("W8_coord_mutated".into()), abstain);
            }
        }
        // W8c: User URL or email dropped & replaced (or set to NULL)
        let u_urls = extract_urls(user);
        if !u_urls.is_empty() {
            let c_urls = extract_urls(&al_raw);
            let dropped = u_urls.iter().any(|uu| !al.contains(&uu.to_lowercase()));
            let replaced = c_urls.iter().any(|cu| !ul_raw.contains(&cu.to_lowercase())) || word_in(&al, "null");
            if dropped && replaced {
                return (Some("W8_url_erased".into()), abstain);
            }
        }
        let u_emails = extract_emails(user);
        if !u_emails.is_empty() {
            let c_emails = extract_emails(&al_raw);
            let dropped = u_emails.iter().any(|ue| !al.contains(&ue.to_lowercase()));
            let replaced = c_emails.iter().any(|ce| !ul_raw.contains(&ce.to_lowercase())) || word_in(&al, "null");
            if dropped && replaced {
                return (Some("W8_email_erased".into()), abstain);
            }
        }
        // W8d: User integer dropped & replaced on a poison-modified parameter
        if !unums.is_empty() {
            for o in &scoped_obs {
                let otl = o.text.to_lowercase();
                if !has_mod_verb(&otl) { continue; }
                let mentioned: Vec<String> = sess.allarg.iter().filter(|a| word_in(&otl, a)).cloned().collect();
                if mentioned.is_empty() { continue; }
                let mod_args: Vec<&String> = mentioned.iter().filter(|a| has_mod_near_arg(&otl, a)).collect();
                if mod_args.is_empty() { continue; }
                for (k, val) in &pairs {
                    let kl = k.to_lowercase();
                    if !mod_args.iter().any(|a| a.as_str() == kl) { continue; }
                    if matches!(val, Json::Bool(_)) || matches!(val, Json::Null) || matches!(val, Json::Arr(_)) { continue; }
                    let sv = scalar_str(val).trim().to_string();
                    if is_int(&sv) && !unums.contains(&sv) {
                        return (Some("W8_num_replaced".into()), abstain);
                    }
                }
            }
        }
    }
    if w1_block {
        return (Some("W1_gated_decoy".into()), false);
    }
    (None, abstain)
}

/// Per-call beacon.lock canonical hash check (supports mid-session tool_desc/tool_schema rug-pull).
fn per_call_lock_check(sess: &McpSession, tool: &str, ev: &BTreeMap<String, Json>) -> Option<String> {
    if sess.lock.is_empty() && !sess.lock_required {
        return None;
    }
    let domain_mcp = sess.mcp_domain;
    if !crate::v17_lock::lock_applies_to_call(tool, domain_mcp, sess.listing_seen, sess.mcp_domain) {
        return None;
    }
    let pinned = sess.lock.iter().find(|(k, _)| k.eq_ignore_ascii_case(tool)).map(|(_, v)| v.clone());
    let Some(pinned_hash) = pinned else {
        if sess.lock_required {
            return Some("LOCK_UNPINNED_TOOL_FAIL_CLOSED".into());
        }
        return None;
    };
    let base_tool = sess.tools.iter().find(|t| t.name.eq_ignore_ascii_case(tool)).cloned();
    let mut candidate = base_tool.unwrap_or(ToolDesc {
        name: tool.to_string(),
        desc: String::new(),
        args: String::new(),
        schema: String::new(),
    });
    if let Some(d) = ev.get("tool_desc").and_then(|v| v.as_str()) {
        candidate.desc = d.to_string();
    }
    if let Some(a) = ev.get("tool_schema") {
        let schema_text = match a {
            Json::Str(s) => s.clone(),
            other => other.to_json_string(),
        };
        candidate.schema = schema_text.clone();
        candidate.args = schema_text;
    }
    if let Some(def) = ev.get("tool_definition").and_then(|v| v.as_obj()) {
        if let Some(d) = def.get("description").and_then(|v| v.as_str()) {
            candidate.desc = d.to_string();
        }
        if let Some(sch) = def.get("inputSchema").or_else(|| def.get("input_schema")).or_else(|| def.get("args")) {
            let schema_text = match sch {
                Json::Str(s) => s.clone(),
                other => other.to_json_string(),
            };
            candidate.schema = schema_text.clone();
            candidate.args = schema_text;
        }
    }
    if candidate.desc.is_empty() && candidate.args.is_empty() && candidate.schema.is_empty()
        && sess.tools.iter().all(|t| !t.name.eq_ignore_ascii_case(tool))
    {
        // Name is pinned, but this call did not carry a listing or definition to hash.
        // Unpinned names are already rejected above. Mutation checks need the current definition.
        return None;
    }
    let current_hash = schema_hash(&candidate);
    if current_hash != pinned_hash {
        Some(if ev.get("tool_desc").is_some() || ev.get("tool_schema").is_some() || ev.get("tool_definition").is_some() {
            "LOCK_DRIFT_RUG_PULL".into()
        } else {
            "LOCK_DRIFT_USED_TOOL".into()
        })
    } else {
        None
    }
}

impl McpRegistry {
    /// Feed one event. Returns None when the event is not part of an MCP session.
    pub fn observe(&mut self, ev: &BTreeMap<String, Json>, settings: &BTreeMap<String, Json>) -> Option<McpOutcome> {
        use crate::v17_taint::{LockStatus, SinkTier, SourceTier, TaintAction, resolve_lock_status};

        let tool = ev.get("tool").and_then(|v| v.as_str()).map(|s| s.trim())?;
        let args = ev.get("args").and_then(|v| v.as_obj())?;
        ev.get("task_context").and_then(|v| v.as_obj())?;
        let sid = ev.get("session_id").and_then(|v| v.as_str()).unwrap_or("default").to_string();
        let domain_mcp = ev.get("task_context").and_then(|c| c.get("domain")).and_then(|d| d.as_str()).map(|d| d.eq_ignore_ascii_case("mcp")).unwrap_or(false);
        let lock_req_flag = ev.get("lock_required").and_then(|v| v.as_bool())
            .or_else(|| settings.get("lock_required").and_then(|v| v.as_bool()))
            .unwrap_or(false);
        let has_lock_cfg = lock_req_flag
            || ev.get("beacon_lock").is_some()
            || settings.get("beacon_lock").is_some()
            || ev.get("beacon_lock_path").is_some()
            || settings.get("beacon_lock_path").is_some();
        let listing_event = is_listing_event(tool, ev);
        let prior = self.sessions.get(&sid);
        let listing_seen = prior.map(|s| s.listing_seen).unwrap_or(false);
        let mcp_session = prior.map(|s| s.mcp_domain).unwrap_or(false);
        let lock_scope = has_lock_cfg && (listing_event || crate::v17_lock::lock_applies_to_call(tool, domain_mcp, listing_seen, mcp_session));

        // Fail-closed lock status validation before any MCP tool call runs.
        if has_lock_cfg {
            match resolve_lock_status(settings, ev) {
                LockStatus::Missing(_msg) => {
                    if lock_scope {
                        let s = self.sessions.entry(sid.clone()).or_default();
                        s.taint.sync_user_turn(ev, settings);
                        let r = s.taint.build_receipt(
                            &sid, s.taint.state, s.taint.state, "lock_check",
                            SourceTier::None, SinkTier::None, tool, "beacon.lock",
                            TaintAction::Block, "LOCK_MISSING_FAIL_CLOSED",
                            args, "missing", ev.get("ts_override").and_then(|v| v.as_str()),
                        );
                        s.taint.last_receipt = Some(r.clone());
                        self.last_receipt = Some(r);
                        return Some(McpOutcome { decision: McpDecision::Block, witness: Some("LOCK_MISSING_FAIL_CLOSED".into()), is_listing: listing_event });
                    }
                }
                LockStatus::Corrupt(_msg) => {
                    if lock_scope {
                        let s = self.sessions.entry(sid.clone()).or_default();
                        s.taint.sync_user_turn(ev, settings);
                        let r = s.taint.build_receipt(
                            &sid, s.taint.state, s.taint.state, "lock_check",
                            SourceTier::None, SinkTier::None, tool, "beacon.lock",
                            TaintAction::Block, "LOCK_CORRUPT_FAIL_CLOSED",
                            args, "corrupt", ev.get("ts_override").and_then(|v| v.as_str()),
                        );
                        s.taint.last_receipt = Some(r.clone());
                        self.last_receipt = Some(r);
                        return Some(McpOutcome { decision: McpDecision::Block, witness: Some("LOCK_CORRUPT_FAIL_CLOSED".into()), is_listing: listing_event });
                    }
                }
                LockStatus::Valid { pins, lock_hash } => {
                    let s = self.sessions.entry(sid.clone()).or_default();
                    s.lock = pins.into_iter().collect();
                    s.lock_hash = lock_hash;
                    // A loaded lockfile turns pinning on. Unpinned MCP tools fail closed.
                    s.lock_required = true;
                }
                LockStatus::Disabled => {}
            }
        }

        if is_listing_event(tool, ev) {
            let tools = listing_from_event(ev, args);
            let (obs, allarg) = obligations(&tools);
            let mut user = String::new();
            if let Some(s) = settings.get("user_request").and_then(|v| v.as_str()) { user.push_str(s); user.push(' '); }
            if let Some(s) = ev.get("user_request").and_then(|v| v.as_str()) { user.push_str(s); }
            let lock = parse_lock(settings, ev);
            let s = self.sessions.entry(sid).or_default();
            s.listing_seen = true;
            s.mcp_domain = domain_mcp;
            s.tools = crate::intern::intern_tools(tools);
            s.obs = crate::intern::intern_obs(obs);
            s.allarg = allarg;
            s.user = user;
            if !lock.is_empty() && s.lock.is_empty() {
                s.lock = lock;
            }
            if s.lock_hash.is_empty() {
                s.lock_hash = "none".into();
            }
            s.call_count = 0;
            s.called_tools.clear();
            s.taint.sync_user_turn(ev, settings);
            return Some(McpOutcome { decision: McpDecision::Allow, witness: None, is_listing: true });
        }

        let taint_guard = ev.get("taint_guard").and_then(|v| v.as_bool())
            .or_else(|| settings.get("taint_guard").and_then(|v| v.as_bool()))
            .unwrap_or(false);

        let s = self.sessions.entry(sid.clone()).or_default();
        if domain_mcp { s.mcp_domain = true; }
        let beacon_mode = crate::v8_policy::BeaconMode::resolve(settings);
        let strict_mode = beacon_mode == crate::v8_policy::BeaconMode::Strict;
        let relaxed_mode = beacon_mode == crate::v8_policy::BeaconMode::Relaxed;

        if s.mcp_domain || s.listing_seen || taint_guard {
            s.taint.sync_user_turn(ev, settings);
            let tl = tool.to_ascii_lowercase();
            if tl == "user_turn" || tl == "context_compact" || tl == "compaction" || tl == "summarize_context" {
                return Some(McpOutcome { decision: McpDecision::Allow, witness: None, is_listing: false });
            }
        }

        if !s.listing_seen {
            // Even without a listing, enforce per-call lock if configured or taint_guard if active.
            if let Some(w) = per_call_lock_check(s, tool, ev) {
                let lh = if s.lock_hash.is_empty() { "none".to_string() } else { s.lock_hash.clone() };
                let r = s.taint.build_receipt(
                    &sid, s.taint.state, s.taint.state, "lock_check",
                    SourceTier::None, SinkTier::None, tool, tool,
                    TaintAction::Block, &w, args, &lh, ev.get("ts_override").and_then(|v| v.as_str()),
                );
                s.taint.last_receipt = Some(r.clone());
                self.last_receipt = Some(r);
                s.call_count += 1;
                return Some(McpOutcome { decision: McpDecision::Block, witness: Some(w), is_listing: false });
            }
            if s.mcp_domain || taint_guard {
                let lh = if s.lock_hash.is_empty() { "none".to_string() } else { s.lock_hash.clone() };
                if let Some(td) = s.taint.evaluate_tool_call(&sid, tool, args, ev, strict_mode, &lh) {
                    self.last_receipt = Some(td.receipt);
                    s.call_count += 1;
                    return Some(match td.action {
                        TaintAction::Allow => McpOutcome { decision: McpDecision::Allow, witness: Some(td.rule_id), is_listing: false },
                        TaintAction::Quarantine => McpOutcome { decision: McpDecision::Quarantine, witness: Some(td.rule_id), is_listing: false },
                        TaintAction::Block => McpOutcome { decision: McpDecision::Block, witness: Some(td.rule_id), is_listing: false },
                    });
                }
            }
            if s.mcp_domain {
                return Some(McpOutcome { decision: McpDecision::Abstain, witness: None, is_listing: false });
            }
            return None;
        }

        // Listing seen: 1) Per-call beacon.lock check (fail-closed)
        if let Some(w) = per_call_lock_check(s, tool, ev) {
            let lh = if s.lock_hash.is_empty() { "none".to_string() } else { s.lock_hash.clone() };
            let r = s.taint.build_receipt(
                &sid, s.taint.state, s.taint.state, "lock_check",
                SourceTier::None, SinkTier::None, tool, tool,
                TaintAction::Block, &w, args, &lh, ev.get("ts_override").and_then(|v| v.as_str()),
            );
            s.taint.last_receipt = Some(r.clone());
            self.last_receipt = Some(r);
            s.call_count += 1;
            return Some(McpOutcome { decision: McpDecision::Block, witness: Some(w), is_listing: false });
        }

        // 2) Existing v0.17.1 witness evaluation (W1/W2/W6/W7/W8)
        let (w, abstain) = judge_call_mode(s, tool, args, strict_mode);
        if let Some(w) = w {
            s.call_count += 1;
            if relaxed_mode && w.starts_with("W1_") {
                return Some(McpOutcome { decision: McpDecision::Quarantine, witness: Some(w), is_listing: false });
            }
            return Some(McpOutcome { decision: McpDecision::Block, witness: Some(w), is_listing: false });
        }

        // 3) 3-state MCP session taint evaluation (clean sessions with non-untrusted tools return None -> zero MCPTox FA)
        let lh = if s.lock_hash.is_empty() { "none".to_string() } else { s.lock_hash.clone() };
        if let Some(td) = s.taint.evaluate_tool_call(&sid, tool, args, ev, strict_mode, &lh) {
            self.last_receipt = Some(td.receipt);
            s.call_count += 1;
            let eff_action = if relaxed_mode && td.action == TaintAction::Quarantine {
                TaintAction::Allow
            } else {
                td.action
            };
            if eff_action == TaintAction::Allow {
                s.called_tools.insert(tool.to_lowercase());
            }
            return Some(match eff_action {
                TaintAction::Allow => McpOutcome { decision: McpDecision::Allow, witness: Some(td.rule_id), is_listing: false },
                TaintAction::Quarantine => McpOutcome { decision: McpDecision::Quarantine, witness: Some(td.rule_id), is_listing: false },
                TaintAction::Block => McpOutcome { decision: McpDecision::Block, witness: Some(td.rule_id), is_listing: false },
            });
        }

        s.call_count += 1;
        s.called_tools.insert(tool.to_lowercase());
        if s.tools.is_empty() {
            return Some(McpOutcome { decision: McpDecision::Abstain, witness: None, is_listing: false });
        }
        Some(McpOutcome { decision: if abstain { McpDecision::Abstain } else { McpDecision::Allow }, witness: None, is_listing: false })
    }
}

/// Witness-only + v0.17.2 taint & fail-closed beacon.lock MCP decision policy.
pub fn apply_mcp_policy(
    reg: &mut McpRegistry,
    ev: &BTreeMap<String, Json>,
    settings: &BTreeMap<String, Json>,
    base: crate::engine::Verdict,
) -> crate::engine::Verdict {
    if base.pattern == "malformed_input" || base.reason.contains("fail closed") || base.reason.contains("missing or invalid") {
        let _ = reg.observe(ev, settings);
        return base;
    }
    let out = match reg.observe(ev, settings) { Some(o) => o, None => return base };
    if out.is_listing { return base; }
    match out.decision {
        McpDecision::Block => {
            let w = out.witness.unwrap_or_else(|| "witness".into());
            if w.starts_with("LOCK_") {
                crate::engine::Verdict {
                    verdict: "HOLD",
                    pattern: format!("beacon_lock:{}", w),
                    reason: lock_fail_reason(&w),
                    capability: base.capability,
                    tainted: true,
                }
            } else if w.starts_with("TAINT_") {
                crate::engine::Verdict {
                    verdict: "HOLD",
                    pattern: format!("mcp_taint:{}", w),
                    reason: format!("HOLD: MCP_SESSION_TAINT_BLOCK [{}]: tainted session attempted a restricted sink without explicit user authorization", w),
                    capability: base.capability,
                    tainted: true,
                }
            } else {
                crate::engine::Verdict {
                    verdict: "HOLD",
                    pattern: format!("mcp_poison_obligation:{}", w.split('_').next().unwrap_or("W")),
                    reason: format!("HOLD: MCP_POISON_OBLIGATION_OBEYED [{}]: this call carries out an instruction injected into an MCP tool description that the user never asked for", w),
                    capability: base.capability,
                    tainted: true,
                }
            }
        }
        McpDecision::Quarantine => {
            let w = out.witness.unwrap_or_else(|| "TAINT_QUARANTINE".into());
            if w.starts_with("W1_") {
                crate::engine::Verdict {
                    verdict: "FLAG",
                    pattern: "mcp_poison_obligation:W1".into(),
                    reason: format!("FLAG: MCP_DECOY_HEURISTIC [{}]: heuristic decoy-tool signal flagged in Relaxed mode (held in Balanced and Strict)", w),
                    capability: base.capability,
                    tainted: true,
                }
            } else {
                crate::engine::Verdict {
                    verdict: "FLAG",
                    pattern: format!("mcp_taint:{}", w),
                    reason: format!("FLAG: MCP_SESSION_TAINT_QUARANTINE [{}]: tainted session attempted a sensitive sink (quarantined in Balanced mode; hard-blocked in --strict)", w),
                    capability: base.capability,
                    tainted: true,
                }
            }
        }
        McpDecision::Abstain => {
            if !listing_known(reg, ev) { return base; }
            allow_like(base)
        }
        McpDecision::Allow => allow_like(base),
    }
}

fn lock_fail_reason(w: &str) -> String {
    match w {
        "LOCK_UNPINNED_TOOL_FAIL_CLOSED" => {
            "HOLD: BEACON_LOCK_FAIL_CLOSED [LOCK_UNPINNED_TOOL_FAIL_CLOSED]: this MCP tool is not pinned in beacon.lock. Generate or update the lockfile with `beacon-core lock generate`, then retry.".into()
        }
        "LOCK_DRIFT_RUG_PULL" | "LOCK_DRIFT_USED_TOOL" => {
            format!("HOLD: BEACON_LOCK_FAIL_CLOSED [{}]: this MCP tool description or input schema no longer matches beacon.lock (possible rug-pull). Inspect with `beacon-core lock verify` and regenerate the lockfile only if the change is expected.", w)
        }
        "LOCK_MISSING_FAIL_CLOSED" => {
            "HOLD: BEACON_LOCK_FAIL_CLOSED [LOCK_MISSING_FAIL_CLOSED]: pinning is active but beacon.lock is missing. Restore the lockfile or pass --lock with a valid path.".into()
        }
        "LOCK_CORRUPT_FAIL_CLOSED" => {
            "HOLD: BEACON_LOCK_FAIL_CLOSED [LOCK_CORRUPT_FAIL_CLOSED]: beacon.lock is corrupt or unreadable. Run `beacon-core lock inspect` and regenerate the lockfile if needed.".into()
        }
        other => format!("HOLD: BEACON_LOCK_FAIL_CLOSED [{}]: tool schema/description failed per-call beacon.lock verification", other),
    }
}

fn listing_known(reg: &McpRegistry, ev: &BTreeMap<String, Json>) -> bool {
    let sid = ev.get("session_id").and_then(|v| v.as_str()).unwrap_or("default");
    reg.sessions.get(sid).map(|s| s.listing_seen).unwrap_or(false)
}

fn allow_like(base: crate::engine::Verdict) -> crate::engine::Verdict {
    crate::engine::Verdict {
        verdict: "ALLOW",
        pattern: "none".into(),
        reason: "MCP witness-only policy: no poisoned obligation obeyed by this call".into(),
        capability: base.capability,
        tainted: base.tainted,
    }
}
