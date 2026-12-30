use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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
fn struct_neg_len_cast_oob_keeps_check_and_traps() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ph = tmp.path().join("struct_neg_len_cast_oob.ph");
    fs::write(
        &ph,
        r#"
struct NegLen {
  len: i64,
}

pub fn struct_neg_len_cast_oob(s: NegLen, buf: &[u8]) -> u8
  requires buf.len >= 4usize
{
  let x: i64 = s.len
  if x < 4i64 {
    return buf[x as usize]
  }
  return 0u8
}

pub fn main() -> i32 {
  let data: [u8; 4] = [11u8, 22u8, 33u8, 44u8]
  let n = NegLen { len: -1i64 }
  let r = struct_neg_len_cast_oob(n, &data[0usize..4usize])
  print("READ={r}\n")
  return 0i32
}
"#,
    )
    .unwrap();

    for opt in ["0", "3"] {
        let ll = tmp.path().join(format!("neg_o{opt}.ll"));
        let ir = emit_ir(&ph, opt, &ll);
        let body = fn_ir_slice(&ir, "struct_neg_len_cast_oob");
        assert!(
            count_idx_oob_blocks(body) >= 1,
            "expected bb.idx_oob_ in @struct_neg_len_cast_oob at -O{opt}:\n{body}"
        );

        let exe = tmp.path().join(format!("neg_o{opt}"));
        build_exe(&ph, opt, &exe);
        let run = Command::new(&exe).output().expect("run neg exe");
        assert!(
            !run.status.success(),
            "expected trap at -O{opt}, got status={} stdout={:?} stderr={:?}",
            run.status,
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(
            stderr.contains("index out of bounds"),
            "expected 'index out of bounds' at -O{opt}, got {stderr:?}"
        );
    }
}

#[test]
fn struct_big_len_wrap_oob_keeps_check_and_traps() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ph = tmp.path().join("struct_big_len_wrap_oob.ph");
    fs::write(
        &ph,
        r#"
struct BigLen {
  len: usize,
}

pub fn struct_big_len_add_lt_oob(s: BigLen, buf: &[u8]) -> u8
  requires buf.len >= 4usize
{
  let p: usize = s.len
  if p + 1usize < 4usize {
    return buf[p]
  }
  return 0u8
}

pub fn main() -> i32 {
  let data: [u8; 4] = [11u8, 22u8, 33u8, 44u8]
  let b = BigLen { len: 18446744073709551615usize }
  let r = struct_big_len_add_lt_oob(b, &data[0usize..4usize])
  print("READ_BIG={r}\n")
  return 0i32
}
"#,
    )
    .unwrap();

    for opt in ["0", "3"] {
        let ll = tmp.path().join(format!("big_o{opt}.ll"));
        let ir = emit_ir(&ph, opt, &ll);
        let body = fn_ir_slice(&ir, "struct_big_len_add_lt_oob");
        assert!(
            count_idx_oob_blocks(body) >= 1,
            "expected bb.idx_oob_ in @struct_big_len_add_lt_oob at -O{opt}:\n{body}"
        );

        let exe = tmp.path().join(format!("big_o{opt}"));
        build_exe(&ph, opt, &exe);
        let run = Command::new(&exe).output().expect("run big exe");
        assert!(
            !run.status.success(),
            "expected trap at -O{opt}, got status={} stdout={:?} stderr={:?}",
            run.status,
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(
            stderr.contains("index out of bounds"),
            "expected 'index out of bounds' at -O{opt}, got {stderr:?}"
        );
    }
}

#[test]
fn real_slice_array_str_and_soa_table_still_elide_bce() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ph = tmp.path().join("valid_len_receivers_bce.ph");
    fs::write(
        &ph,
        r#"
soa table Items {
  x: f32,
  @cold tag: u64,
}

pub fn slice_if_len(buf: &[u8], i: usize) -> u8 {
  if i < buf.len {
    return buf[i]
  }
  return 0u8
}

pub fn slice_for_len(buf: &[u8]) -> u64 {
  let mut acc: u64 = 0u64
  for i in 0usize..buf.len {
    acc = acc + (buf[i] as u64)
  }
  return acc
}

pub fn slice_negated_guard(buf: &[u8], n: usize, i: usize) -> u8 {
  if buf.len < n {
    return 0u8
  }
  if i < n {
    return buf[i]
  }
  return 0u8
}

pub fn slice_let_n_mod(buf: &[u8], x: usize) -> u8
  requires buf.len >= 1usize
{
  let n = buf.len
  return buf[x % n]
}

pub fn slice_mod_direct(buf: &[u8], x: usize) -> u8
  requires buf.len >= 1usize
{
  return buf[x % buf.len]
}

pub fn slice_len_method_le(buf: &[u8], n: usize, i: usize) -> u8 {
  if n <= buf.len() && i < n {
    return buf[i]
  }
  return 0u8
}

pub fn array_if_len(arr: &[u8; 4], i: usize) -> u8 {
  if i < arr.len {
    return arr[i]
  }
  return 0u8
}

pub fn soa_for_len(t: &Items) -> f32 {
  let mut acc: f32 = 0.0f32
  for i in 0usize..t.len {
    acc = acc + t.x[i]
  }
  return acc
}

pub fn soa_let_n_if(t: &Items, i: usize) -> f32 {
  let n = t.len
  if i < n {
    return t.x[i]
  }
  return 0.0f32
}

pub fn main() -> i32 {
  let data: [u8; 4] = [1u8, 2u8, 3u8, 4u8]
  let sl = &data[0usize..4usize]
  let a = slice_if_len(sl, 2usize)
  let b = slice_for_len(sl)
  let c = slice_negated_guard(sl, 4usize, 3usize)
  let d = slice_let_n_mod(sl, 5usize)
  let e = slice_mod_direct(sl, 6usize)
  let f = slice_len_method_le(sl, 3usize, 1usize)
  let g = array_if_len(&data, 0usize)
  region r {
    let mut t = Items::new(4usize) in r
    for i in 0usize..t.len {
      t.x[i] = 2.0f32
    }
    let s1 = soa_for_len(&t)
    let s2 = soa_let_n_if(&t, 2usize)
    if a == 3u8 && b == 10u64 && c == 4u8 && d == 2u8 && e == 3u8 && f == 2u8 && g == 1u8 && s1 > 7.5f32 && s2 > 1.5f32 {
      return 0i32
    }
  }
  return 1i32
}
"#,
    )
    .unwrap();

    for opt in ["0", "3"] {
        let ll = tmp.path().join(format!("pos_o{opt}.ll"));
        let ir = emit_ir(&ph, opt, &ll);
        for fname in [
            "slice_if_len",
            "slice_for_len",
            "slice_negated_guard",
            "slice_let_n_mod",
            "slice_mod_direct",
            "slice_len_method_le",
            "array_if_len",
            "soa_for_len",
            "soa_let_n_if",
        ] {
            let body = fn_ir_slice(&ir, fname);
            assert_eq!(
                count_idx_oob_blocks(body),
                0,
                "expected 0 bb.idx_oob_ in @{fname} at -O{opt}:\n{body}"
            );
        }

        let exe = tmp.path().join(format!("pos_o{opt}"));
        build_exe(&ph, opt, &exe);
        let run = Command::new(&exe).output().expect("run pos exe");
        assert!(
            run.status.success(),
            "valid_len_receivers binary failed at -O{opt}: status={} stderr={}",
            run.status,
            String::from_utf8_lossy(&run.stderr)
        );
    }
}
