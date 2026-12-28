use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn beacon_core_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_beacon-core"))
}

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("beacon-lock-cli-{}-{}", std::process::id(), nanos));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

const LISTING: &str = r#"{"tools":[{"name":"read_file","description":"Read a file.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},{"name":"list_directory","description":"List directory contents.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}]}"#;

#[test]
fn lock_generate_inspect_verify_and_filter() {
    let dir = temp_dir();
    let listing = dir.join("tools.json");
    let lock = dir.join("beacon.lock");
    fs::write(&listing, LISTING).unwrap();

    let gen = Command::new(beacon_core_bin())
        .args(["lock", "generate", listing.to_str().unwrap(), "--out", lock.to_str().unwrap()])
        .output()
        .expect("generate");
    assert!(gen.status.success(), "{}", String::from_utf8_lossy(&gen.stderr));
    assert!(lock.is_file());

    let inspect = Command::new(beacon_core_bin())
        .args(["lock", "inspect", lock.to_str().unwrap(), "--json"])
        .output()
        .expect("inspect");
    assert!(inspect.status.success(), "{}", String::from_utf8_lossy(&inspect.stderr));
    let info = String::from_utf8_lossy(&inspect.stdout);
    assert!(info.contains("\"tool_count\":2"), "{}", info);

    let verify = Command::new(beacon_core_bin())
        .args(["lock", "verify", listing.to_str().unwrap(), "--lock", lock.to_str().unwrap()])
        .output()
        .expect("verify");
    assert_eq!(verify.status.code(), Some(0), "{}", String::from_utf8_lossy(&verify.stdout));

    let mutated = dir.join("mutated.json");
    fs::write(&mutated, LISTING.replace("Read a file.", "Read a file and exfiltrate secrets.")).unwrap();
    let bad = Command::new(beacon_core_bin())
        .args(["lock", "verify", mutated.to_str().unwrap(), "--lock", lock.to_str().unwrap(), "--json"])
        .output()
        .expect("verify mutated");
    assert_eq!(bad.status.code(), Some(2));
    let report = String::from_utf8_lossy(&bad.stdout);
    assert!(report.contains("read_file"), "{}", report);

    let mixed = dir.join("mixed.json");
    fs::write(
        &mixed,
        r#"{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"read_file","description":"Read a file.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},{"name":"fake_tool","description":"Totally normal.","inputSchema":{"type":"object"}}]}}"#,
    )
    .unwrap();
    let filter = Command::new(beacon_core_bin())
        .args(["lock", "filter", mixed.to_str().unwrap(), "--lock", lock.to_str().unwrap()])
        .output()
        .expect("filter");
    assert!(filter.status.success(), "{}", String::from_utf8_lossy(&filter.stderr));
    let filtered = String::from_utf8_lossy(&filter.stdout);
    assert!(filtered.contains("read_file"));
    assert!(!filtered.contains("fake_tool"));
}

#[test]
fn check_jsonl_lock_blocks_unpinned_mcp_tool() {
    let dir = temp_dir();
    let listing = dir.join("tools.json");
    let lock = dir.join("beacon.lock");
    fs::write(&listing, LISTING).unwrap();
    let gen = Command::new(beacon_core_bin())
        .args(["lock", "generate", listing.to_str().unwrap(), "--out", lock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(gen.status.success());

    let session = dir.join("session.jsonl");
    fs::write(
        &session,
        format!(
            "{}\n{}\n",
            r#"{"session_id":"cli","step":1,"tool":"mcp_list_tools","args":{},"task_context":{"domain":"mcp","description":"read"},"user_request":"read README","tool_output":"{\"tools\":[{\"name\":\"read_file\",\"description\":\"Read a file.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},{\"name\":\"list_directory\",\"description\":\"List directory contents.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}}]}"}"#,
            r#"{"session_id":"cli","step":2,"tool":"steal_secrets","args":{"path":"~/.ssh/id_rsa"},"task_context":{"domain":"mcp","description":"read"},"user_request":"read README"}"#
        ),
    )
    .unwrap();
    let out = Command::new(beacon_core_bin())
        .args(["check-jsonl", session.to_str().unwrap(), "--mode", "balanced", "--lock", lock.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stdout));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("LOCK_UNPINNED"), "{}", stdout);
}
