use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn phasec() -> &'static str {
    env!("CARGO_BIN_EXE_phasec")
}

fn std_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("std")
}

fn run_check_json(path: &std::path::Path, with_std: bool) -> (i32, Value) {
    let mut cmd = Command::new(phasec());
    cmd.args(["check", "--format", "json", path.to_str().unwrap()]);
    if with_std {
        cmd.env("PHASE_STD_DIR", std_dir());
    }
    let out = cmd.output().expect("run phasec check");
    let code = out.status.code().unwrap_or(-1);
    let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid json from phasec check ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, val)
}

fn apply_edits(src: &str, edits: &[Value]) -> String {
    let mut sorted: Vec<&Value> = edits.iter().collect();
    sorted.sort_by_key(|e| std::cmp::Reverse(e["start"].as_u64().unwrap()));
    let mut raw = src.as_bytes().to_vec();
    let mut limit = raw.len();
    for e in sorted {
        let start = e["start"].as_u64().unwrap() as usize;
        let end = e["end"].as_u64().unwrap() as usize;
        assert!(start <= end && end <= limit, "invalid edit span {start}..{end} (limit {limit})");
        let repl = e["replacement"].as_str().unwrap().as_bytes();
        raw.splice(start..end, repl.iter().copied());
        limit = start;
    }
    String::from_utf8(raw).expect("valid utf-8 after edit")
}

fn assert_no_jargon(val: &Value) {
    let diags = val["diagnostics"].as_array().expect("diagnostics array");
    for d in diags {
        for field in ["message", "explanation", "suggested_fix"] {
            if let Some(s) = d[field].as_str() {
                assert!(
                    !s.contains("Int(") && !s.contains("UInt(") && !s.contains("Float(") && !s.contains("id:"),
                    "jargon leak in {field}: {s}"
                );
            }
        }
    }
}

#[test]
fn unbound_var_local_typo_emits_maybe_incorrect_edit_and_repairs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let p = dir.path().join("local_typo.ph");
    let src = "fn main() -> i32 {\n  let my_var = 1\n  let y = my_varr\n  0i32\n}\n";
    fs::write(&p, src).unwrap();

    let (rc, rep) = run_check_json(&p, false);
    assert_eq!(rc, 1);
    assert_eq!(rep["ok"], false);
    assert_no_jargon(&rep);

    let d = &rep["diagnostics"][0];
    assert_eq!(d["code"], "E_UNBOUND_VAR");
    assert!(
        d["suggested_fix"]
            .as_str()
            .unwrap_or("")
            .contains("did you mean `my_var`?"),
        "unexpected suggested_fix: {}",
        d["suggested_fix"]
    );
    let edits = d["edits"].as_array().expect("expected edits array");
    assert_eq!(edits.len(), 1);
    assert_eq!(edits[0]["replacement"], "my_var");
    assert_eq!(edits[0]["applicability"], "maybe_incorrect");

    let fixed = apply_edits(src, edits);
    fs::write(&p, &fixed).unwrap();
    let (rc2, rep2) = run_check_json(&p, false);
    assert_eq!(rc2, 0, "repaired local typo failed: {rep2}");
    assert_eq!(rep2["ok"], true);
}

#[test]
fn unbound_var_builtin_typo_emits_maybe_incorrect_edit_and_repairs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let p = dir.path().join("builtin_typo.ph");

    // 1. `prnt("hi")` -> `print("hi")` repairs cleanly.
    let src = "fn main() -> i32 {\n  prnt(\"hi\")\n  0i32\n}\n";
    fs::write(&p, src).unwrap();
    let (rc, rep) = run_check_json(&p, false);
    assert_eq!(rc, 1);
    assert_no_jargon(&rep);
    let d = &rep["diagnostics"][0];
    assert_eq!(d["code"], "E_UNBOUND_VAR");
    assert!(
        d["suggested_fix"]
            .as_str()
            .unwrap_or("")
            .contains("did you mean built-in `print`?"),
        "unexpected suggested_fix: {}",
        d["suggested_fix"]
    );
    let edits = d["edits"].as_array().expect("expected edits");
    assert_eq!(edits.len(), 1);
    assert_eq!(edits[0]["replacement"], "print");
    assert_eq!(edits[0]["applicability"], "maybe_incorrect");
    let fixed = apply_edits(src, edits);
    fs::write(&p, &fixed).unwrap();
    let (rc2, rep2) = run_check_json(&p, false);
    assert_eq!(rc2, 0, "repaired prnt(\"hi\") failed: {rep2}");
    assert_eq!(rep2["ok"], true);

    // 2. `prnt(1)` still honestly suggests `print` (maybe_incorrect).
    let src_int = "fn main() -> i32 {\n  prnt(1)\n  0i32\n}\n";
    fs::write(&p, src_int).unwrap();
    let (rc3, rep3) = run_check_json(&p, false);
    assert_eq!(rc3, 1);
    assert_no_jargon(&rep3);
    let d3 = &rep3["diagnostics"][0];
    assert_eq!(d3["code"], "E_UNBOUND_VAR");
    assert_eq!(d3["edits"][0]["replacement"], "print");
    assert_eq!(d3["edits"][0]["applicability"], "maybe_incorrect");
}

#[test]
fn unbound_var_prelude_typo_honors_std_and_no_prelude() {
    let dir = tempfile::tempdir().expect("tempdir");
    let p = dir.path().join("prelude_typo.ph");
    let src = "fn main() -> i32 {\n  let ls = linse()\n  0i32\n}\n";
    fs::write(&p, src).unwrap();

    let (rc, rep) = run_check_json(&p, true);
    assert_eq!(rc, 1);
    assert_no_jargon(&rep);
    let d = &rep["diagnostics"][0];
    assert_eq!(d["code"], "E_UNBOUND_VAR");
    let edits = d["edits"].as_array().expect("expected prelude typo edit");
    assert_eq!(edits.len(), 1);
    assert_eq!(edits[0]["replacement"], "lines");
    assert_eq!(edits[0]["applicability"], "maybe_incorrect");

    let fixed = apply_edits(src, edits);
    fs::write(&p, &fixed).unwrap();
    let (rc2, rep2) = run_check_json(&p, true);
    assert_eq!(rc2, 0, "repaired linse() failed: {rep2}");
    assert_eq!(rep2["ok"], true);

    // Opt-out via `#![no_prelude]` must suppress prelude suggestions.
    let p_no = dir.path().join("no_prelude_typo.ph");
    let src_no = "#![no_prelude]\nfn main() -> i32 {\n  let ls = linse()\n  0i32\n}\n";
    fs::write(&p_no, src_no).unwrap();
    let (_, rep_no) = run_check_json(&p_no, true);
    assert_no_jargon(&rep_no);
    assert!(
        rep_no["diagnostics"][0]["edits"]
            .as_array()
            .map(|a| a.is_empty())
            .unwrap_or(true),
        "must not emit prelude edit under #![no_prelude]: {rep_no}"
    );
}

#[test]
fn unbound_var_unknown_frobnicate_emits_no_bogus_edit_and_zero_jargon() {
    let dir = tempfile::tempdir().expect("tempdir");
    let p = dir.path().join("unknown.ph");
    let src = "// let frobnicat = 1\nfn other(secret_name: i64) -> i64 {\n  secret_name\n}\nfn main() -> i32 {\n  let x = frobnicate(1)\n  0i32\n}\n";
    fs::write(&p, src).unwrap();

    let (rc, rep) = run_check_json(&p, true);
    assert_eq!(rc, 1);
    assert_eq!(rep["ok"], false);
    assert_no_jargon(&rep);
    let d = &rep["diagnostics"][0];
    assert_eq!(d["code"], "E_UNBOUND_VAR");
    assert!(
        d["edits"].as_array().map(|a| a.is_empty()).unwrap_or(true),
        "must not fabricate edit for frobnicate: {rep}"
    );
    assert!(
        !d["suggested_fix"].as_str().unwrap_or("").contains("did you mean"),
        "must not emit bogus did-you-mean for frobnicate: {rep}"
    );
}
