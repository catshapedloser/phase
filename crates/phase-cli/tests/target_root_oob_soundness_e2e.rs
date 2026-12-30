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

fn build_exe(ph_path: &Path, opt_level: &str, out_bin: &Path) {
    let out = Command::new(phasec_bin())
        .args([
            "build",
            "--opt-level",
            opt_level,
            ph_path.to_str().unwrap(),
            "-o",
            out_bin.to_str().unwrap(),
        ])
        .output()
        .expect("run phasec build");
    assert!(
        out.status.success(),
        "build -O{opt_level} failed for {}:\nstdout:{}\nstderr:{}",
        ph_path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn fn_ir_slice<'a>(ir: &'a str, fn_name: &str) -> &'a str {
    let marker = format!("@{fn_name}(");
    let mut pos = 0;
    while let Some(rel) = ir[pos..].find("define ") {
        let start = pos + rel;
        let line_end = ir[start..].find('\n').map(|i| start + i).unwrap_or(ir.len());
        let header = &ir[start..line_end];
        if header.contains(&marker) {
            let body_end = ir[line_end..]
                .find("\n}\n")
                .map(|i| line_end + i + 3)
                .or_else(|| ir[line_end..].find("\n}").map(|i| line_end + i + 2))
                .unwrap_or(ir.len());
            return &ir[start..body_end];
        }
        pos = line_end;
    }
    panic!("function @{fn_name} not found in emitted IR");
}

fn count_idx_oob_blocks(fn_ir: &str) -> usize {
    fn_ir
        .lines()
        .filter(|l| {
            let t = l.trim();
            t.starts_with("bb.idx_oob_") && t.ends_with(':')
        })
        .count()
}

#[test]
fn w491_target_root_name_struct_len_oob_traps_and_keeps_checks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ph = repo_root().join("tests/found/w491_target_root_name_struct_len_oob.ph");
    assert!(ph.exists(), "missing fixture {}", ph.display());

    let must_check = [
        "oob_if_struct_len_field",
        "oob_requires_struct_len_const",
        "oob_for_struct_len_field",
        "oob_write_if_struct_len_field",
        "oob_mod_struct_len",
        "dual_slice_control",
    ];

    for opt in ["0", "3"] {
        let ll = tmp.path().join(format!("oob_o{opt}.ll"));
        let ir = emit_ir(&ph, opt, &ll);
        for fname in must_check {
            let body = fn_ir_slice(&ir, fname);
            let n_oob = count_idx_oob_blocks(body);
            assert!(
                n_oob >= 1,
                "expected bb.idx_oob_ in @{fname} at -O{opt}, got {n_oob}:\n{body}"
            );
        }

        let exe = tmp.path().join(format!("oob_o{opt}"));
        build_exe(&ph, opt, &exe);
        let run = Command::new(&exe).output().expect("execute compiled binary");
        assert!(
            !run.status.success(),
            "expected non-zero trap exit at -O{opt}, got status={} stdout={:?} stderr={:?}",
            run.status,
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(
            stderr.contains("index out of bounds"),
            "expected 'index out of bounds' on stderr at -O{opt}, got {stderr:?}"
        );
    }
}

#[test]
fn non_soa_ref_field_alias_keeps_bounds_check_and_traps() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ph = tmp.path().join("ref_field_alias_oob.ph");
    fs::write(
        &ph,
        r#"
struct Holder {
  len: usize,
  buf: &[u8],
}

pub fn ref_field_alias_oob(s: Holder, i: usize) -> u8
  requires i < s.len
{
  let b = &s.buf
  return (*b)[i]
}

pub fn ref_field_alias_req_var(s: Holder, n: usize, i: usize) -> u8
  requires n <= s.len
  requires i < n
{
  let b = &s.buf
  return (*b)[i]
}

pub fn ref_field_alias_let_n(s: Holder, i: usize) -> u8 {
  let n = s.len
  let b = &s.buf
  if i < n {
    return (*b)[i]
  }
  return 0u8
}

pub fn main() -> i32 {
  let data: [u8; 1] = [77u8]
  let h = Holder { len: 100usize, buf: &data[0usize..1usize] }
  let r = ref_field_alias_let_n(h, 15usize)
  print("{r}\n")
  return 0i32
}
"#,
    )
    .unwrap();

    for opt in ["0", "3"] {
        let ll = tmp.path().join(format!("alias_o{opt}.ll"));
        let ir = emit_ir(&ph, opt, &ll);
        for fname in [
            "ref_field_alias_oob",
            "ref_field_alias_req_var",
            "ref_field_alias_let_n",
        ] {
            let body = fn_ir_slice(&ir, fname);
            assert!(
                count_idx_oob_blocks(body) >= 1,
                "expected bb.idx_oob_ in @{fname} at -O{opt}:\n{body}"
            );
        }
        let exe = tmp.path().join(format!("alias_o{opt}"));
        build_exe(&ph, opt, &exe);
        let run = Command::new(&exe).output().expect("run alias exe");
        assert!(!run.status.success(), "expected trap at -O{opt}");
        assert!(
            String::from_utf8_lossy(&run.stderr).contains("index out of bounds"),
            "expected 'index out of bounds' at -O{opt}, got {:?}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
}

#[test]
fn soa_table_column_bce_remains_intact() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ph = tmp.path().join("soa_bce_ok.ph");
    fs::write(
        &ph,
        r#"
soa table Items {
  x: f32,
  @cold tag: u64,
}

pub fn sum_for(t: &Items) -> f32 {
  let mut acc: f32 = 0.0f32
  for i in 0usize..t.len {
    acc = acc + t.x[i]
  }
  return acc
}

pub fn read_if(t: &Items, i: usize) -> f32 {
  if i < t.len {
    return t.x[i]
  }
  return 0.0f32
}

pub fn read_alias_if(t: &Items, i: usize) -> f32 {
  let n = t.len
  let xs = &t.x
  if i < n {
    return xs[i]
  }
  return 0.0f32
}

pub fn main() -> i32 {
  region r {
    let mut t = Items::new(8usize) in r
    for i in 0usize..t.len {
      t.x[i] = 1.0f32
    }
    let s = sum_for(&t)
    let a = read_if(&t, 3usize)
    let b = read_alias_if(&t, 4usize)
    if s > 7.5f32 && a > 0.5f32 && b > 0.5f32 {
      return 0i32
    }
  }
  return 1i32
}
"#,
    )
    .unwrap();

    for opt in ["0", "3"] {
        let ll = tmp.path().join(format!("soa_o{opt}.ll"));
        let ir = emit_ir(&ph, opt, &ll);
        for fname in ["sum_for", "read_if", "read_alias_if"] {
            let body = fn_ir_slice(&ir, fname);
            assert_eq!(
                count_idx_oob_blocks(body),
                0,
                "expected 0 bb.idx_oob_ in valid SOA fn @{fname} at -O{opt}:\n{body}"
            );
        }
        let exe = tmp.path().join(format!("soa_o{opt}"));
        build_exe(&ph, opt, &exe);
        let run = Command::new(&exe).output().expect("run soa exe");
        assert!(
            run.status.success(),
            "soa binary failed at -O{opt}: status={} stderr={}",
            run.status,
            String::from_utf8_lossy(&run.stderr)
        );
    }
}

#[test]
fn w491_tighten_slice_min_len_propagates_symmetrically() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ph = repo_root().join("tests/found/w491_tighten_slice_min_len_asym.ph");
    assert!(ph.exists(), "missing fixture {}", ph.display());

    let positive = [
        "slice_le_then_min",
        "min_then_slice_le",
        "slice_le_then_eq",
        "eq_then_slice_le",
    ];
    let negative = ["neg_slice_le_off_by_one", "neg_slice_ge_wrong_dir"];

    for opt in ["0", "3"] {
        let ll = tmp.path().join(format!("asym_o{opt}.ll"));
        let ir = emit_ir(&ph, opt, &ll);
        for fname in positive {
            let body = fn_ir_slice(&ir, fname);
            assert_eq!(
                count_idx_oob_blocks(body),
                0,
                "expected 0 bb.idx_oob_ in @{fname} at -O{opt}:\n{body}"
            );
        }
        for fname in negative {
            let body = fn_ir_slice(&ir, fname);
            assert!(
                count_idx_oob_blocks(body) >= 1,
                "expected bb.idx_oob_ in negative control @{fname} at -O{opt}:\n{body}"
            );
        }

        let exe = tmp.path().join(format!("asym_o{opt}"));
        build_exe(&ph, opt, &exe);
        let run = Command::new(&exe).output().expect("run asym exe");
        assert!(
            run.status.success(),
            "asym binary failed at -O{opt}: stderr={}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&run.stdout), "160 160 160 160\n");
    }
}
