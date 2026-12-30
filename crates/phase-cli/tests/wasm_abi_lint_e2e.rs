use std::fs;
use std::process::Command;

use serde_json::Value;

fn phasec_bin() -> &'static str {
    env!("CARGO_BIN_EXE_phasec")
}

#[test]
fn clean_numeric_wasm_export_passes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("clean.ph");
    fs::write(
        &file,
        "#repr(C)\n\
         struct Vec2 {\n\
             x: f32,\n\
             y: f32,\n\
         }\n\
         #export\n\
         pub fn add_scaled(a: i32, b: i32, scale: i32) -> i32 {\n\
             return (a + b) * scale;\n\
         }\n\
         #export\n\
         pub fn write_len(dst: &mut [f32], val: f32) -> i32 {\n\
             dst[0] = val;\n\
             return 1;\n\
         }\n\
         fn private_helper(flag: bool) -> bool {\n\
             return flag;\n\
         }\n",
    )
    .expect("write clean.ph");

    let out = Command::new(phasec_bin())
        .args(["wasm-lint", file.to_str().unwrap()])
        .output()
        .expect("run phasec");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("0 issues"), "unexpected stdout: {stdout}");

    let jout = Command::new(phasec_bin())
        .args(["wasm-lint", file.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("run phasec json");
    assert_eq!(jout.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&jout.stdout).expect("valid json");
    assert_eq!(val["ok"], true);
    assert_eq!(val["issue_count"], 0);
    assert_eq!(val["issues"].as_array().unwrap().len(), 0);
}

#[test]
fn flags_bool_and_enum_in_exports_and_abi_structs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("bad_bool_enum.ph");
    fs::write(
        &file,
        "enum Mode {\n\
             Idle,\n\
             Run,\n\
         }\n\
         #repr(C)\n\
         struct Packet {\n\
             active: bool,\n\
             mode: Mode,\n\
             id: i32,\n\
         }\n\
         #export\n\
         pub fn handle(pkt: Packet, flag: bool) -> Mode {\n\
             return pkt.mode;\n\
         }\n",
    )
    .expect("write bad_bool_enum.ph");

    let out = Command::new(phasec_bin())
        .args(["wasm-lint", file.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("run phasec");
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(val["ok"], false);
    let issues = val["issues"].as_array().expect("issues array");
    assert!(
        issues.len() >= 4,
        "expected struct fields + fn params + return flagged, got: {val}"
    );
    for issue in issues {
        assert_eq!(issue["rule_id"], "WASM-ABI-001");
        assert!(issue["line"].as_u64().unwrap() >= 1);
        assert!(issue["col"].as_u64().unwrap() >= 1);
        let msg = issue["message"].as_str().unwrap();
        let fix = issue["fix_it"].as_str().unwrap();
        assert!(!msg.is_empty() && !fix.is_empty());
        assert!(!msg.contains("Int(64)") && !msg.contains("Float(64)") && !msg.contains("id:"));
        assert!(!fix.contains("Int(64)") && !fix.contains("Float(64)") && !fix.contains("id:"));
    }
}

#[test]
fn flags_overlapping_mut_slices() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("alias_slices.ph");
    fs::write(
        &file,
        "#wasm_export\n\
         pub fn blend(a: &mut [f32], b: &mut [f32], n: i32) -> i32 {\n\
             return n;\n\
         }\n",
    )
    .expect("write alias_slices.ph");

    let out = Command::new(phasec_bin())
        .args(["wasm-lint", file.to_str().unwrap()])
        .output()
        .expect("run phasec");
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("WASM-ABI-002"), "stdout={stdout}");
    assert!(stdout.contains("overlap"), "stdout={stdout}");
    assert!(stdout.contains("fix:"), "stdout={stdout}");
}

#[test]
fn flags_owned_dynamic_return_handle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("owned_ret.ph");
    fs::write(
        &file,
        "#export\n\
         pub fn make_name(x: i32) -> String {\n\
             return \"hi\";\n\
         }\n",
    )
    .expect("write owned_ret.ph");

    let out = Command::new(phasec_bin())
        .args(["wasm-lint", file.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("run phasec");
    assert_eq!(out.status.code(), Some(1));
    let val: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    let issues = val["issues"].as_array().expect("issues array");
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0]["rule_id"], "WASM-ABI-003");
    assert_eq!(issues[0]["symbol"], "make_name");
}

#[test]
fn missing_and_malformed_files_fail_closed_with_rc2() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("does_not_exist.ph");

    let out_missing = Command::new(phasec_bin())
        .args(["wasm-lint", missing.to_str().unwrap()])
        .output()
        .expect("run phasec missing");
    assert_eq!(out_missing.status.code(), Some(2));
    assert!(
        out_missing.stdout.is_empty(),
        "expected empty stdout on text error, got: {}",
        String::from_utf8_lossy(&out_missing.stdout)
    );
    assert!(!out_missing.stderr.is_empty());

    let bad = dir.path().join("broken.ph");
    fs::write(&bad, "pub fn broken( { { {").expect("write broken.ph");

    let out_bad = Command::new(phasec_bin())
        .args(["wasm-lint", bad.to_str().unwrap()])
        .output()
        .expect("run phasec bad");
    assert_eq!(out_bad.status.code(), Some(2));
    assert!(
        out_bad.stdout.is_empty(),
        "expected empty stdout on parse error, got: {}",
        String::from_utf8_lossy(&out_bad.stdout)
    );
    assert!(!out_bad.stderr.is_empty());

    let out_bad_json = Command::new(phasec_bin())
        .args(["wasm-lint", bad.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("run phasec bad json");
    assert_eq!(out_bad_json.status.code(), Some(2));
    let val: Value = serde_json::from_slice(&out_bad_json.stdout).expect("valid json error");
    assert_eq!(val["ok"], false);
    assert!(val["error"].as_str().unwrap().contains("syntax error"));
}
