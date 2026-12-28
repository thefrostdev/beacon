pub mod intern;
pub mod json;
pub mod capability;
pub mod engine;
pub mod canonical;
pub mod sarif;
pub mod lineage;
pub mod audit;
pub mod killswitch;
pub mod session;
pub mod v5_policy;
pub mod v6_policy;
pub mod v7_policy;
pub mod v8_policy;
pub mod v14_ifc;
pub mod v16_hardening;
pub mod v17_mcp;
pub mod v17_taint;
pub mod v17_lock;
pub mod v176_fence;
pub mod v177_intent;
pub mod v178_week1;
pub mod v179_week3;
pub mod v180_handles;
pub mod v181_contracts;
pub mod v182_provenance;
pub mod v183_delta;
pub mod v185_w7;
pub mod self_protect;

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use crate::capability::{classify_capability, classify_effects};
use crate::engine::Engine;
use crate::json::Json;
use crate::session::{LiveSession, parse_init};
use std::collections::HashMap;
use std::sync::Mutex;

fn ptr_to_str<'a>(ptr: *const c_char) -> &'a str {
    if ptr.is_null() { return ""; }
    unsafe { CStr::from_ptr(ptr) }.to_str().unwrap_or("")
}

fn to_c_string(s: String) -> *mut c_char {
    CString::new(s).unwrap_or_else(|_| CString::new("{\"verdict\":\"HOLD\",\"reason\":\"CString error\"}").unwrap()).into_raw()
}

fn parse_settings(s: &str) -> BTreeMap<String, Json> {
    if s.trim().is_empty() { return BTreeMap::new(); }
    match json::parse_strict(s) {
        Ok(Json::Obj(m)) => m,
        _ => BTreeMap::new(),
    }
}

#[no_mangle]
pub extern "C" fn beacon_check_line_json(line_ptr: *const c_char, settings_ptr: *const c_char) -> *mut c_char {
    let line = ptr_to_str(line_ptr);
    let settings = parse_settings(ptr_to_str(settings_ptr));
    let mut eng = Engine::new();
    let v = eng.check_line(line, &settings);
    to_c_string(canonical::attach_digest_line(line, &v).to_json_string())
}

#[no_mangle]
pub extern "C" fn beacon_check_sequence_json(events_ptr: *const c_char, settings_ptr: *const c_char) -> *mut c_char {
    let evs_str = ptr_to_str(events_ptr);
    let settings = parse_settings(ptr_to_str(settings_ptr));
    let mut eng = Engine::new();
    let out = match json::parse_strict(evs_str) {
        Ok(Json::Arr(arr)) => {
            let vs = eng.check_sequence(&arr, &settings);
            Json::Arr(vs.iter().zip(arr.iter()).map(|(v, e)| canonical::attach_digest_event(e, v)).collect()).to_json_string()
        }
        Ok(Json::Obj(map)) => {
            let one = Json::Obj(map);
            let vs = eng.check_sequence(std::slice::from_ref(&one), &settings);
            Json::Arr(vs.iter().map(|v| canonical::attach_digest_event(&one, v)).collect()).to_json_string()
        }
        Err(e) => {
            format!("[{{\"verdict\":\"HOLD\",\"pattern\":\"none\",\"reason\":\"HOLD: invalid JSON ({})\"}}]", e.replace('"', "'"))
        }
        _ => "[{\"verdict\":\"HOLD\",\"pattern\":\"none\",\"reason\":\"HOLD: expected JSON array or object\"}]".to_string(),
    };
    to_c_string(out)
}

#[no_mangle]
pub extern "C" fn beacon_classify_tool(tool_ptr: *const c_char, args_ptr: *const c_char) -> *mut c_char {
    let tool = ptr_to_str(tool_ptr);
    let args_s = ptr_to_str(args_ptr);
    let args_map = if args_s.trim().is_empty() {
        None
    } else {
        match json::parse_strict(args_s) {
            Ok(Json::Obj(m)) => Some(m),
            _ => None,
        }
    };
    let cap = classify_capability(tool, args_map.as_ref());
    to_c_string(cap.as_str().to_string())
}

#[no_mangle]
pub extern "C" fn beacon_free_str(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe { drop(CString::from_raw(ptr)); }
    }
}

#[no_mangle]
pub extern "C" fn beacon_classify_effects(tool_ptr: *const c_char, args_ptr: *const c_char) -> u16 {
    let tool = ptr_to_str(tool_ptr);
    let args_s = ptr_to_str(args_ptr);
    let args_map = if args_s.trim().is_empty() {
        None
    } else {
        match json::parse_strict(args_s) {
            Ok(Json::Obj(m)) => Some(m),
            _ => None,
        }
    };
    classify_effects(tool, args_map.as_ref())
}

#[no_mangle]
pub extern "C" fn beacon_verify_lineage_json(token_ptr: *const c_char) -> *mut c_char {
    let raw = ptr_to_str(token_ptr);
    let out = match lineage::verify_lineage_str(raw) {
        Ok(tok) => {
            let mut m = BTreeMap::new();
            m.insert("valid".into(), Json::Bool(true));
            m.insert("lineage".into(), tok.to_json());
            Json::Obj(m).to_json_string()
        }
        Err(e) => {
            let mut m = BTreeMap::new();
            m.insert("valid".into(), Json::Bool(false));
            m.insert("reason".into(), Json::Str(e));
            Json::Obj(m).to_json_string()
        }
    };
    to_c_string(out)
}

#[no_mangle]
pub extern "C" fn beacon_export_lineage_after_sequence_json(
    events_ptr: *const c_char,
    settings_ptr: *const c_char,
    agent_id_ptr: *const c_char,
) -> *mut c_char {
    let evs_str = ptr_to_str(events_ptr);
    let settings = parse_settings(ptr_to_str(settings_ptr));
    let agent_id = {
        let s = ptr_to_str(agent_id_ptr);
        if s.trim().is_empty() { "agent" } else { s }
    };
    let mut eng = Engine::new();
    let mut last_sid = "default".to_string();
    match json::parse_strict(evs_str) {
        Ok(Json::Arr(arr)) => {
            for ev in &arr {
                if let Some(s) = ev.get("session_id").and_then(|v| v.as_str()) {
                    last_sid = s.to_string();
                }
            }
            let _ = eng.check_sequence(&arr, &settings);
        }
        Ok(Json::Obj(map)) => {
            if let Some(s) = map.get("session_id").and_then(|v| v.as_str()) {
                last_sid = s.to_string();
            }
            let one = Json::Obj(map);
            let _ = eng.check_sequence(std::slice::from_ref(&one), &settings);
        }
        _ => {}
    }
    let tok = eng.export_lineage(&last_sid, agent_id);
    to_c_string(tok.to_json_string())
}

#[no_mangle]
pub extern "C" fn beacon_verify_audit_file(path_ptr: *const c_char) -> *mut c_char {
    let p = ptr_to_str(path_ptr);
    let res = audit::verify_audit_file(p);
    to_c_string(res.to_json_string())
}

// ---------------------------------------------------------------------------
// Beacon v8.3 stateful live sessions (O(1) per step; existing exports unchanged).
//   h = beacon_session_new(user_goal_or_settings_json)
//   beacon_session_probe(h, step_json)        judge candidate, state unchanged
//   beacon_session_step(h, step_json)         judge and commit state changes
//   beacon_session_revise_last(h, step_json)  re-judge last committed step with new content
//   beacon_session_free(h)
// Returned strings must be released with beacon_free_str.
// ---------------------------------------------------------------------------

static SESSIONS: Mutex<Option<HashMap<u64, LiveSession>>> = Mutex::new(None);
static NEXT_HANDLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

type SessionOp = fn(&mut LiveSession, &Json) -> Json;

fn with_session(handle: u64, step_ptr: *const c_char, op: SessionOp) -> *mut c_char {
    let raw = ptr_to_str(step_ptr);
    let step = match json::parse_strict(raw) {
        Ok(j) => j,
        Err(e) => return to_c_string(format!("{{\"verdict\":\"HOLD\",\"pattern\":\"none\",\"reason\":\"HOLD: invalid JSON ({}) (fail closed)\"}}", e.replace('"', "'"))),
    };
    let mut guard = SESSIONS.lock().unwrap_or_else(|p| p.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    match map.get_mut(&handle) {
        Some(s) => to_c_string(op(s, &step).to_json_string()),
        None => to_c_string("{\"verdict\":\"HOLD\",\"pattern\":\"none\",\"reason\":\"HOLD: unknown session handle (fail closed)\"}".to_string()),
    }
}

#[no_mangle]
pub extern "C" fn beacon_session_new(user_goal_json: *const c_char) -> u64 {
    let settings = parse_init(ptr_to_str(user_goal_json));
    let h = NEXT_HANDLE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut guard = SESSIONS.lock().unwrap_or_else(|p| p.into_inner());
    guard.get_or_insert_with(HashMap::new).insert(h, LiveSession::new(settings));
    h
}

#[no_mangle]
pub extern "C" fn beacon_session_step(handle: u64, step_json: *const c_char) -> *mut c_char {
    with_session(handle, step_json, LiveSession::commit)
}

#[no_mangle]
pub extern "C" fn beacon_session_probe(handle: u64, step_json: *const c_char) -> *mut c_char {
    with_session(handle, step_json, |s, st| s.probe(st))
}

#[no_mangle]
pub extern "C" fn beacon_session_revise_last(handle: u64, step_json: *const c_char) -> *mut c_char {
    with_session(handle, step_json, LiveSession::revise_last)
}

#[no_mangle]
pub extern "C" fn beacon_session_free(handle: u64) {
    let mut guard = SESSIONS.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(map) = guard.as_mut() { map.remove(&handle); }
}
#[cfg(test)]
mod v84_tests;

#[cfg(test)]
mod v3_tests;

#[cfg(test)]
mod v4_tests;

#[cfg(test)]
mod v5_tests;
#[cfg(test)]
mod v6_tests;
#[cfg(test)]
mod v7_tests;
#[cfg(test)]
mod v8_tests;
#[cfg(test)]
mod v10_tests;
#[cfg(test)]
mod v11_tests;

#[cfg(test)]
mod v12_tests;

#[cfg(test)]
mod v13_tests;

#[cfg(test)]
mod v14_tests;
#[cfg(test)]
mod v15_tests;
#[cfg(test)]
mod v16_tests;
#[cfg(test)]
#[cfg(test)]
#[path = "v176_tests.rs"]
mod v176_tests;
mod v17_tests;

/// True when stdout was closed by the reader. Unix reports BrokenPipe; Windows reports
/// ERROR_BROKEN_PIPE (109) or ERROR_NO_DATA (232) / ERROR_PIPE_NOT_CONNECTED (233).
#[cfg(not(windows))]
pub fn is_broken_pipe(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::BrokenPipe
}

#[cfg(windows)]
pub fn is_broken_pipe(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::BrokenPipe || matches!(e.raw_os_error(), Some(109) | Some(232) | Some(233))
}

#[cfg(test)]
mod v178_tests;
#[cfg(test)]
mod v179_tests;
#[cfg(test)]
mod v180_tests;
#[cfg(test)]
mod v181_tests;
#[cfg(test)]
mod v182_tests;
#[cfg(test)]
mod v183_tests;
#[cfg(test)]
mod v184_w6_tests;
#[cfg(test)]
mod self_protect_tests;
