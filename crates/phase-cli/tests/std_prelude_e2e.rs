use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn phasec_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_phasec"))
}

fn run_build_and_exec(src: &str, stdin_data: &str, dir: &Path, name: &str) -> (i32, String, String) {
    let ph = dir.join(format!("{name}.ph"));
    let bin = dir.join(name);
    fs::write(&ph, src).expect("write .ph");

    let build = Command::new(phasec_bin())
        .args(["build", ph.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .output()
        .expect("run phasec build");
    assert!(
        build.status.success(),
        "phasec build failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let mut child = Command::new(&bin)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn built binary");
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(stdin_data.as_bytes())
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn test_auto_prelude_zero_imports() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = r#"
let ls = lines()
for i in 0..ls.n {
  let raw = get(&ls, i)
  let t = trim(&raw)
  if t.len > 0 {
    let r = rev(&t)
    println("{t.as_flat()} -> {r.as_flat()}")
  }
}
"#;
    let (rc, stdout, stderr) = run_build_and_exec(src, "  abc \r\n\n  xyz\n", tmp.path(), "prelude_ok");
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(stdout, "abc -> cba\nxyz -> zyx\n");
}

#[test]
fn test_no_prelude_opt_out() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ph = tmp.path().join("no_prelude.ph");
    fs::write(&ph, "#![no_prelude]\nlet ls = lines()\nprintln(\"{ls.n}\")\n").expect("write");
    let out = Command::new(phasec_bin())
        .args(["check", ph.to_str().unwrap()])
        .output()
        .expect("phasec check");
    assert!(
        !out.status.success(),
        "expected #![no_prelude] to reject unbound `lines()`"
    );
}

#[test]
fn test_user_fn_and_local_var_shadow_prelude_cleanly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = r#"
fn trim(x: i64) -> i64 {
  x + 10
}
let lines = 7
let v = trim(lines)
println("v={v}")
"#;
    let (rc, stdout, stderr) = run_build_and_exec(src, "", tmp.path(), "shadow_ok");
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(stdout, "v=17\n");
}

#[test]
fn test_explicit_std_use_no_duplicate_collision() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = r#"
use std::text::trim_bytes;
let ls = lines()
for i in 0..ls.n {
  let raw = get(&ls, i)
  let t = trim_bytes(raw.as_flat())
  println("{t.as_flat()}")
}
"#;
    let (rc, stdout, stderr) = run_build_and_exec(src, "  hi  \n", tmp.path(), "explicit_use_ok");
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(stdout, "hi\n");
}

#[test]
fn test_missing_std_dir_returns_clean_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ph = tmp.path().join("missing_std.ph");
    fs::write(&ph, "use std::text::trim_bytes;\nprintln(\"hi\")\n").expect("write");
    let out = Command::new(phasec_bin())
        .env("PHASE_STD_DIR", "/nonexistent/phase/std/dir/w373")
        .args(["check", ph.to_str().unwrap()])
        .output()
        .expect("phasec check");
    assert!(!out.status.success(), "missing PHASE_STD_DIR must fail");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("PHASE_STD_DIR") && combined.contains("prelude.ph"),
        "expected clean PHASE_STD_DIR error, got:\n{combined}"
    );
}

#[test]
fn test_scaffold_phasec_test_with_prelude_no_prelude_and_shadowing() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Auto-prelude + explicit `use std::...` works inside `phasec test`.
    let prelude_test = tmp.path().join("prelude_test.ph");
    fs::write(
        &prelude_test,
        r#"
use std::text::trim_bytes;
#test
pub fn test_std_helpers() {
  let mut b = buf()
  sb_push_str(&mut b, "  ok  ")
  let raw = sb_bytes(&b)
  let t = trim_bytes(raw.as_flat())
  assert(t.len == 2)
  let h = to_base(255, 16)
  assert(h.len == 2)
}
"#,
    )
    .expect("write prelude_test");
    let out = Command::new(phasec_bin())
        .args(["test", prelude_test.to_str().unwrap()])
        .output()
        .expect("phasec test");
    assert!(
        out.status.success(),
        "phasec test with std prelude failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Shadowing prelude inside `phasec test` works without collision.
    let shadow_test = tmp.path().join("shadow_test.ph");
    fs::write(
        &shadow_test,
        r#"
fn trim(x: i64) -> i64 { x + 5 }
#test
pub fn test_shadow_trim() {
  let lines = 12
  assert(trim(lines) == 17)
}
"#,
    )
    .expect("write shadow_test");
    let out_sh = Command::new(phasec_bin())
        .args(["test", shadow_test.to_str().unwrap()])
        .output()
        .expect("phasec test shadow");
    assert!(
        out_sh.status.success(),
        "phasec test with prelude shadowing failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_sh.stdout),
        String::from_utf8_lossy(&out_sh.stderr)
    );

    // 3. `#![no_prelude]` opt-out is preserved inside `phasec test`.
    let no_prelude_test = tmp.path().join("no_prelude_test.ph");
    fs::write(
        &no_prelude_test,
        "#![no_prelude]\n#test\npub fn test_fail_no_prelude() {\n  let h = to_base(255, 16)\n  assert(h.len == 2)\n}\n",
    )
    .expect("write no_prelude_test");
    let out_np = Command::new(phasec_bin())
        .args(["test", no_prelude_test.to_str().unwrap()])
        .output()
        .expect("phasec test no_prelude");
    assert!(
        !out_np.status.success(),
        "expected phasec test with #![no_prelude] to reject unbound to_base"
    );
}

#[test]
fn test_watch_once_with_std_prelude_single_file_and_dir() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("proj");
    fs::create_dir_all(&dir).expect("mkdir");
    let ok_file = dir.join("app.ph");
    fs::write(
        &ok_file,
        r#"
let h = to_base(255, 16)
println("hex={h.as_flat()}")
"#,
    )
    .expect("write app.ph");

    // Single-file check, verify, run
    for mode in ["check", "verify", "run"] {
        let out = Command::new(phasec_bin())
            .args([
                "watch",
                ok_file.to_str().unwrap(),
                "--mode",
                mode,
                "--once",
                "--format",
                "json",
            ])
            .output()
            .expect("phasec watch single");
        assert!(
            out.status.success(),
            "phasec watch --mode {mode} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Directory watch check & verify
    for mode in ["check", "verify"] {
        let out = Command::new(phasec_bin())
            .args([
                "watch",
                dir.to_str().unwrap(),
                "--mode",
                mode,
                "--once",
                "--format",
                "json",
            ])
            .output()
            .expect("phasec watch dir");
        assert!(
            out.status.success(),
            "phasec watch dir --mode {mode} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // `#![no_prelude]` opt-out fails cleanly in watch mode.
    let np_file = tmp.path().join("no_prelude_watch.ph");
    fs::write(&np_file, "#![no_prelude]\nlet h = to_base(255, 16)\nprintln(\"{h.as_flat()}\")\n")
        .expect("write np_file");
    let out_np = Command::new(phasec_bin())
        .args([
            "watch",
            np_file.to_str().unwrap(),
            "--mode",
            "check",
            "--once",
            "--format",
            "json",
        ])
        .output()
        .expect("phasec watch no_prelude");
    assert!(
        !out_np.status.success(),
        "expected watch with #![no_prelude] to reject unbound to_base"
    );
}

#[test]
fn test_agent_spec_default_compact_and_full_flag() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let gbnf_path = tmp.path().join("compact.gbnf");

    let compact_out = Command::new(phasec_bin())
        .args([
            "agent-spec",
            "--format",
            "json",
            "--gbnf",
            gbnf_path.to_str().unwrap(),
        ])
        .output()
        .expect("phasec agent-spec compact");
    assert!(
        compact_out.status.success(),
        "compact agent-spec failed: {}",
        String::from_utf8_lossy(&compact_out.stderr)
    );
    assert!(gbnf_path.is_file(), "expected --gbnf output in compact mode");

    let full_out = Command::new(phasec_bin())
        .args(["agent-spec", "--format", "json", "--full"])
        .output()
        .expect("phasec agent-spec --full");
    assert!(
        full_out.status.success(),
        "full agent-spec failed: {}",
        String::from_utf8_lossy(&full_out.stderr)
    );

    let compact_str = String::from_utf8(compact_out.stdout).expect("utf8 compact");
    let full_str = String::from_utf8(full_out.stdout).expect("utf8 full");
    assert!(compact_str.is_ascii(), "compact spec must be pure ASCII");
    assert!(
        compact_str.len() > 500 && compact_str.len() < 3200,
        "compact spec should be ~2.6 KB, got {} B",
        compact_str.len()
    );
    assert!(
        compact_str.len() * 5 < full_str.len(),
        "expected >80% byte reduction vs --full (compact={} B, full={} B)",
        compact_str.len(),
        full_str.len()
    );

    let cval: serde_json::Value = serde_json::from_str(&compact_str).expect("compact json");
    assert_eq!(cval["language"], "Phase");
    assert_eq!(cval["profile"], "turn1-token-minimal");
    assert!(cval["gbnf_rules"].as_u64().unwrap_or(0) > 0);
    assert_eq!(cval["gbnf_lr_cycles"], 0);
    assert_eq!(cval["gbnf_undefined_refs"], 0);
    assert_eq!(cval["bison_conflicts"], serde_json::json!([0, 0]));

    let fval: serde_json::Value = serde_json::from_str(&full_str).expect("full json");
    assert_eq!(fval["language"], "Phase");
    assert_eq!(fval["spec_version"], "2.7");
    assert!(fval["builtin_signatures"].as_array().unwrap().len() > 20);
}
