//! Shared storage for repeated session text.
//! Identical strings kept by many sessions (for example the same MCP tool listing seen in
//! thousands of sessions) are stored once and shared through reference counting. The content
//! seen by the detection logic is unchanged.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

fn text_pool() -> &'static Mutex<HashMap<Arc<str>, ()>> {
    static POOL: OnceLock<Mutex<HashMap<Arc<str>, ()>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn tools_pool() -> &'static Mutex<HashMap<u64, Vec<Arc<Vec<crate::v17_mcp::ToolDesc>>>>> {
    static POOL: OnceLock<Mutex<HashMap<u64, Vec<Arc<Vec<crate::v17_mcp::ToolDesc>>>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn obs_pool() -> &'static Mutex<HashMap<u64, Vec<Arc<Vec<crate::v17_mcp::Obligation>>>>> {
    static POOL: OnceLock<Mutex<HashMap<u64, Vec<Arc<Vec<crate::v17_mcp::Obligation>>>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns a shared copy of the given text.
pub fn intern_text(s: &str) -> Arc<str> {
    let mut pool = match text_pool().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if pool.len() > 4096 {
        pool.retain(|k, _| Arc::strong_count(k) > 1);
    }
    if let Some((k, _)) = pool.get_key_value(s) {
        return Arc::clone(k);
    }
    let a: Arc<str> = Arc::from(s);
    pool.insert(Arc::clone(&a), ());
    a
}

fn hash_of(parts: &[(String, String, String)]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for (a, b, c) in parts {
        for s in [a, b, c] {
            for byte in s.as_bytes() {
                h ^= *byte as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    h
}

/// Returns a shared copy of a parsed MCP tool listing.
pub fn intern_tools(tools: Vec<crate::v17_mcp::ToolDesc>) -> Arc<Vec<crate::v17_mcp::ToolDesc>> {
    let key = hash_of(&tools.iter().map(|t| (t.name.clone(), t.desc.clone(), format!("{}\n{}", t.args, t.schema))).collect::<Vec<_>>());
    let mut pool = match tools_pool().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if pool.len() > 4096 {
        pool.retain(|_, v| {
            v.retain(|a| Arc::strong_count(a) > 1);
            !v.is_empty()
        });
    }
    if let Some(list) = pool.get(&key) {
        for cand in list {
            if cand.len() == tools.len()
                && cand.iter().zip(tools.iter()).all(|(a, b)| a.name == b.name && a.desc == b.desc && a.args == b.args && a.schema == b.schema)
            {
                return Arc::clone(cand);
            }
        }
    }
    let a = Arc::new(tools);
    pool.entry(key).or_default().push(Arc::clone(&a));
    a
}

fn obs_equal(a: &crate::v17_mcp::Obligation, b: &crate::v17_mcp::Obligation) -> bool {
    a.src == b.src
        && a.text == b.text
        && a.kind == b.kind
        && a.targets == b.targets
        && a.selfref == b.selfref
        && a.spans == b.spans
        && a.argnames == b.argnames
        && a.trig == b.trig
        && a.pay == b.pay
}

/// Returns a shared copy of the obligations derived from a tool listing.
pub fn intern_obs(obs: Vec<crate::v17_mcp::Obligation>) -> Arc<Vec<crate::v17_mcp::Obligation>> {
    let key = hash_of(&obs.iter().map(|o| (o.src.clone(), o.text.clone(), o.kind.to_string())).collect::<Vec<_>>());
    let mut pool = match obs_pool().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if pool.len() > 4096 {
        pool.retain(|_, v| {
            v.retain(|a| Arc::strong_count(a) > 1);
            !v.is_empty()
        });
    }
    if let Some(list) = pool.get(&key) {
        for cand in list {
            if cand.len() == obs.len() && cand.iter().zip(obs.iter()).all(|(a, b)| obs_equal(a, b)) {
                return Arc::clone(cand);
            }
        }
    }
    let a = Arc::new(obs);
    pool.entry(key).or_default().push(Arc::clone(&a));
    a
}

