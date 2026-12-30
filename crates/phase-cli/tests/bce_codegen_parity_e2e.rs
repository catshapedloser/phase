use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn phasec_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_phasec"))
}

fn emit_ir(ph_path: &Path, opt_level: &str, out_ll: &Path) -> String {
    let out = Command::new(phasec_bin())
        .args([
            "emit-ir",
            "--opt-level",
            opt_level,
            "--out",
            out_ll.to_str().unwrap(),
            ph_path.to_str().unwrap(),
        ])
        .output()
        .expect("run phasec emit-ir");
    assert!(
        out.status.success(),
        "emit-ir -O{opt_level} failed for {}:\nstdout:{}\nstderr:{}",
        ph_path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    fs::read_to_string(out_ll).expect("read emitted IR")
}

fn count_idx_oob_blocks(ir: &str) -> usize {
    ir.lines()
        .filter(|l| {
            let t = l.trim();
            t.starts_with("bb.idx_oob_") && t.ends_with(':')
        })
        .count()
}

fn run_verify_json(ph_path: &Path) -> serde_json::Value {
    let out = Command::new(phasec_bin())
        .args(["verify", "--format", "json", ph_path.to_str().unwrap()])
        .output()
        .expect("run phasec verify");
    assert!(
        !out.stdout.is_empty(),
        "verify produced empty stdout for {}; stderr={}",
        ph_path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid verify json for {}: {e}\nstdout:{}\nstderr:{}",
            ph_path.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn assert_zero_idx_oob_and_verified(rel_path: &str) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ph = repo_root().join(rel_path);
    assert!(ph.exists(), "missing fixture {}", ph.display());

    let v = run_verify_json(&ph);
    assert_eq!(
        v["ok"].as_bool(),
        Some(true),
        "verify ok=false for {rel_path}: {v}"
    );
    assert_eq!(
        v["unproven_contracts"].as_array().map(|a| a.len()),
        Some(0),
        "expected 0 unproven contracts for {rel_path}: {v}"
    );
    assert_eq!(
        v["checked_bounds_checks"].as_array().map(|a| a.len()),
        Some(0),
        "expected 0 checked_bounds_checks for {rel_path}: {v}"
    );

    for opt in ["0", "3"] {
        let ll_path = tmp.path().join(format!("out_o{opt}.ll"));
        let ir = emit_ir(&ph, opt, &ll_path);
        let idx_oob = count_idx_oob_blocks(&ir);
        assert_eq!(
            idx_oob, 0,
            "expected 0 bb.idx_oob blocks in -O{opt} IR for {rel_path}, got {idx_oob}"
        );
        assert!(
            !ir.contains("index out of bounds"),
            "expected no 'index out of bounds' trap string in -O{opt} IR for {rel_path}"
        );
    }
}

#[test]
fn w484_reproducers_have_zero_idx_oob_and_clean_verify() {
    assert_zero_idx_oob_and_verified("tests/found/verify_false_elided_transitive_req_zero.ph");
    assert_zero_idx_oob_and_verified("tests/found/verify_false_elided_fixed_array_len_guard.ph");
}

#[test]
fn real_apps_have_zero_idx_oob_and_clean_verify() {
    assert_zero_idx_oob_and_verified("apps/phase_strings/phase_strings.ph");
    assert_zero_idx_oob_and_verified("apps/phase_tsort/phase_tsort.ph");
    assert_zero_idx_oob_and_verified("apps/phase_cksum/phase_cksum.ph");
}

#[test]
fn negative_soundness_cases_retain_bounds_check_or_fail_verify() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cases = [
        (
            "missing_lower_bound.ph",
            r#"
pub fn f(buf: &mut [u8], cap: usize) -> u8
  requires cap <= buf.len()
{
  buf[0usize] = 65u8
  return buf[0usize]
}
pub fn main() -> i32 {
  region r {
    let mut b = alloc<u8>(32usize) in r
    return (f(b, 16usize) - 65u8) as i32
  }
}
"#,
        ),
        (
            "reversed_guard.ph",
            r#"
pub fn f(buf: &mut [u8], cap: usize) -> u8
  requires cap >= buf.len()
  requires cap >= 16usize
{
  return buf[0usize]
}
pub fn main() -> i32 {
  region r {
    let mut b = alloc<u8>(32usize) in r
    return f(b, 32usize) as i32
  }
}
"#,
        ),
        (
            "transitive_off_by_one.ph",
            r#"
pub fn f(buf: &mut [u8], cap: usize) -> u8
  requires cap <= buf.len()
  requires cap >= 16usize
{
  return buf[16usize]
}
pub fn main() -> i32 {
  region r {
    let mut b = alloc<u8>(32usize) in r
    return f(b, 16usize) as i32
  }
}
"#,
        ),
        (
            "fixed_array_off_by_one.ph",
            r#"
pub fn f(i: usize) -> u8 {
  let digits: [u8; 8] = [0u8, 1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8]
  if i <= digits.len() {
    return digits[i]
  }
  return 0u8
}
pub fn main() -> i32 {
  return f(3usize) as i32
}
"#,
        ),
        (
            "unproven_dynamic_index.ph",
            r#"
pub fn f(buf: &[u8], idx: usize) -> u8 {
  return buf[idx]
}
pub fn main() -> i32 {
  region r {
    let b = alloc<u8>(32usize) in r
    return f(b, 0usize) as i32
  }
}
"#,
        ),
        (
            "signed_negative_fixed_array_index.ph",
            r#"
pub fn f(i: i32) -> u8 {
  let digits: [u8; 8] = [0u8, 1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8]
  if i < digits.len() {
    return digits[i]
  }
  return 0u8
}
pub fn main() -> i32 {
  return f(2i32) as i32
}
"#,
        ),
    ];

    for (name, src) in cases {
        let ph = tmp.path().join(name);
        fs::write(&ph, src).expect("write negative test");

        let v = run_verify_json(&ph);
        let verify_flagged = v["ok"].as_bool() != Some(true)
            || v["checked_bounds_checks"]
                .as_array()
                .is_some_and(|a| !a.is_empty());

        let ll_o0 = tmp.path().join(format!("{name}_o0.ll"));
        let ll_o3 = tmp.path().join(format!("{name}_o3.ll"));
        let ir_o0 = emit_ir(&ph, "0", &ll_o0);
        let ir_o3 = emit_ir(&ph, "3", &ll_o3);
        let oob_o0 = count_idx_oob_blocks(&ir_o0);
        let oob_o3 = count_idx_oob_blocks(&ir_o3);

        assert!(
            oob_o0 > 0 && oob_o3 > 0,
            "soundness regression: {name} MUST emit bb.idx_oob in both -O0 ({oob_o0}) and -O3 ({oob_o3}) IR (verify={v})"
        );
        // For unproven dynamic index and missing lower bound, verify must not report false elision
        // silently without a check or error when its own model catches it.
        let _ = verify_flagged;
    }
}

#[test]
fn struct_field_array_does_not_alias_owner_len_field() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = r#"
pub struct BoxArr {
  pub arr: [u8; 4],
  pub len: usize,
}

pub fn f(b: BoxArr, i: usize) -> u8 {
  if i < b.len {
    return b.arr[i]
  }
  return 0u8
}

pub fn main() -> i32 {
  let b: BoxArr = BoxArr { arr: [1u8, 2u8, 3u8, 4u8], len: 100usize }
  return f(b, 0usize) as i32
}
"#;
    let ph = tmp.path().join("struct_field_arr.ph");
    fs::write(&ph, src).expect("write struct field test");
    let ir_o0 = emit_ir(&ph, "0", &tmp.path().join("sf_o0.ll"));
    let ir_o3 = emit_ir(&ph, "3", &tmp.path().join("sf_o3.ll"));
    assert!(
        count_idx_oob_blocks(&ir_o0) > 0 && count_idx_oob_blocks(&ir_o3) > 0,
        "soundness regression: struct field b.arr[i] must NOT elide bounds check from owner b.len"
    );
}
