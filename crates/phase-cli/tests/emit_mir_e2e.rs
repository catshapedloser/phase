use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn phasec() -> &'static str {
    env!("CARGO_BIN_EXE_phasec")
}

#[test]
fn emit_mir_stdout_opt_out_and_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_path = dir.path().join("dot.ph");
    let opt_out_path = dir.path().join("nested").join("dot.opt.mir");
    let bad_out_path = dir.path().join("bad.mir");
    let src = r#"
fn dot(a: &[i64], b: &[i64]) -> i64 {
    let mut sum: i64 = 0
    let n = if a.len < b.len { a.len } else { b.len }
    for i in 0..n {
        sum += a[i] * b[i]
    }
    sum
}
"#;
    fs::write(&src_path, src).expect("write dot.ph");

    // 1. Raw stdout (no --opt).
    let raw_out = Command::new(phasec())
        .args(["emit-mir", src_path.to_str().unwrap()])
        .output()
        .expect("run phasec emit-mir");
    assert!(
        raw_out.status.success(),
        "emit-mir failed: {}",
        String::from_utf8_lossy(&raw_out.stderr)
    );
    let raw_text = String::from_utf8(raw_out.stdout).expect("utf8");
    assert!(raw_text.is_ascii());
    assert!(raw_text.contains("fn dot("));
    assert!(raw_text.contains("slot_alloc"));
    assert!(raw_text.contains("index_get"));
    assert!(raw_text.contains("checked"));

    // 2. Optimized --opt -o (creates missing parent dir).
    let opt_out = Command::new(phasec())
        .args([
            "emit-mir",
            "--opt",
            "-o",
            opt_out_path.to_str().unwrap(),
            src_path.to_str().unwrap(),
        ])
        .output()
        .expect("run phasec emit-mir --opt -o");
    assert!(
        opt_out.status.success(),
        "emit-mir --opt failed: {}",
        String::from_utf8_lossy(&opt_out.stderr)
    );
    assert!(opt_out.stdout.is_empty());
    let opt_text = fs::read_to_string(&opt_out_path).expect("read opt mir");
    assert!(opt_text.contains("fn dot("));
    assert!(!opt_text.contains("slot_alloc"));
    assert!(opt_text.contains("unchecked"));

    // 3. Stdin `-` input.
    let mut child = Command::new(phasec())
        .args(["emit-mir", "--opt", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn emit-mir stdin");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(src.as_bytes())
        .expect("write stdin");
    let stdin_out = child.wait_with_output().expect("wait stdin emit-mir");
    assert!(
        stdin_out.status.success(),
        "emit-mir - failed: {}",
        String::from_utf8_lossy(&stdin_out.stderr)
    );
    assert_eq!(String::from_utf8(stdin_out.stdout).expect("utf8"), opt_text);

    // 4. Fail-closed on invalid source (must not create output file).
    let bad_path = dir.path().join("bad.ph");
    fs::write(&bad_path, "fn broken( -> { @@@").expect("write bad.ph");
    let bad_out = Command::new(phasec())
        .args([
            "emit-mir",
            "-o",
            bad_out_path.to_str().unwrap(),
            bad_path.to_str().unwrap(),
        ])
        .output()
        .expect("run emit-mir bad");
    assert!(!bad_out.status.success());
    assert!(bad_out.stdout.is_empty());
    assert!(!bad_out_path.exists());
}

#[test]
fn emit_mir_opt_word_count_and_agent_spec_unchanged() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let wc_path = root.join("apps/first_30/01_word_count.ph");
    let out = Command::new(phasec())
        .args(["emit-mir", "--opt", wc_path.to_str().unwrap()])
        .output()
        .expect("run emit-mir on 01_word_count.ph");
    assert!(
        out.status.success(),
        "emit-mir --opt 01_word_count.ph failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = String::from_utf8(out.stdout).expect("utf8");
    assert!(txt.is_ascii());
    assert!(txt.contains("fn main("));

    let spec = Command::new(phasec())
        .args(["agent-spec"])
        .output()
        .expect("run agent-spec");
    assert!(spec.status.success());
    assert_eq!(
        spec.stdout.len(),
        3064,
        "agent-spec must remain exactly 3064 B"
    );
}
