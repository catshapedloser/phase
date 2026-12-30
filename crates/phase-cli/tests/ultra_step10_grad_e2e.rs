use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "phase_step10_grad_{}_{}_{}",
        std::process::id(),
        tag,
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("mkdir temp");
    p
}

fn phasec_bin() -> &'static str {
    env!("CARGO_BIN_EXE_phasec")
}

fn std_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../std")
}

fn build_and_run(src: &str, tag: &str, opt_level: Option<&str>) -> (String, String) {
    let dir = temp_dir(tag);
    let path = dir.join("prog.ph");
    let ll_path = dir.join("prog.ll");
    let bin = dir.join("prog");
    fs::write(&path, src).expect("write prog.ph");

    let mut ll_cmd = Command::new(phasec_bin());
    ll_cmd.env("PHASE_STD_DIR", std_dir());
    ll_cmd.args(["emit-ir", path.to_str().unwrap(), "-o", ll_path.to_str().unwrap()]);
    if let Some(opt) = opt_level {
        ll_cmd.args(["--opt-level", opt]);
    }
    let ll = ll_cmd.output().expect("run phasec emit-ir");
    assert!(
        ll.status.success(),
        "{tag}: emit-ir failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ll.stdout),
        String::from_utf8_lossy(&ll.stderr)
    );
    let ll_text = fs::read_to_string(&ll_path).expect("read prog.ll");

    let mut b_cmd = Command::new(phasec_bin());
    b_cmd.env("PHASE_STD_DIR", std_dir());
    b_cmd.args(["build", path.to_str().unwrap(), "-o", bin.to_str().unwrap()]);
    if let Some(opt) = opt_level {
        b_cmd.args(["--opt-level", opt]);
    }
    let b = b_cmd.output().expect("run phasec build");
    assert!(
        b.status.success(),
        "{tag}: build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    let r = Command::new(&bin).output().expect("run built binary");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        r.status.success(),
        "{tag}: binary failed ({}):\nstdout:\n{}\nstderr:\n{}",
        r.status,
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    (String::from_utf8_lossy(&r.stdout).trim().to_string(), ll_text)
}

#[test]
fn step10_10_slope_prints_2_00_1_00() {
    let src = r#"fn miss(w: &[f64], xs: &[f64], ys: &[f64]) -> f64 {
  let mut sum = 0.0
  for i in 0..4 { let gap = w[0] * xs[i] + w[1] - ys[i]; sum += gap * gap }
  sum
}
let xs = [0.0, 1.0, 2.0, 3.0]
let ys = [1.0, 3.0, 5.0, 7.0]
let mut w = [0.0, 0.0]
region r {
  for _i in 0..500 {
    let (m, slope) = grad(|v: &[f64]| miss(v, &xs, &ys), &w)
    for k in 0..2 { w[k] -= 0.02 * slope[k] }
  }
}
println("{w[0]:.2f} {w[1]:.2f}")
"#;
    let (out, ll) = build_and_run(src, "slope", None);
    assert_eq!(out, "2.00 1.00", "unexpected slope output: {out:?}");
    assert!(ll.contains("@phase_region_enter"), "missing region enter in IR");
    assert!(ll.contains("@phase_region_exit"), "missing region exit in IR");
}

#[test]
fn step10_linear_and_quadratic_twins_exact() {
    let linear_src = r#"fn miss(w: &[f64], xs: &[f64], ys: &[f64]) -> f64 {
  let mut sum = 0.0
  for i in 0..xs.len() {
    let gap = w[0] * xs[i] + w[1] - ys[i]
    sum += gap * gap
  }
  sum
}
let xs = [0.0, 1.0, 2.0, 3.0]
let ys = [-2.0, 1.0, 4.0, 7.0]
let mut w = [0.0, 0.0]
region r {
  for _i in 0..500 {
    let (_m, slope) = grad(|v: &[f64]| miss(v, &xs, &ys), &w)
    for k in 0..2 { w[k] -= 0.02 * slope[k] }
  }
}
println("{w[0]:.2f} {w[1]:.2f}")
"#;
    let (lin_out, _) = build_and_run(linear_src, "twin_linear", None);
    assert_eq!(lin_out, "3.00 -2.00", "unexpected linear twin output: {lin_out:?}");

    let quad_src = r#"fn quad_miss(w: &[f64], xs: &[f64], ys: &[f64]) -> f64 {
  let mut sum = 0.0
  for i in 0..xs.len() {
    let x = xs[i]
    let gap = w[0] * x * x + w[1] * x + w[2] - ys[i]
    sum += gap * gap
  }
  sum
}
let xs = [0.0, 1.0, 2.0, 3.0]
let ys = [0.5, 0.0, 2.5, 8.0]
let mut w = [0.0, 0.0, 0.0]
region r {
  for _i in 0..4000 {
    let (_m, slope) = grad(|v: &[f64]| quad_miss(v, &xs, &ys), &w)
    for k in 0..3 { w[k] -= 0.004 * slope[k] }
  }
}
println("{w[0]:.2f} {w[1]:.2f} {w[2]:.2f}")
"#;
    let (quad_out, _) = build_and_run(quad_src, "twin_quad", None);
    assert_eq!(
        quad_out, "1.50 -2.00 0.50",
        "unexpected quadratic twin output: {quad_out:?}"
    );
}

#[test]
fn step10_slice_1000_params_reverse_mode_ratio_and_accuracy() {
    let src = r#"use std::time::clock_monotonic_ns

fn sq_err(w: &[f64], tgt: &[f64]) -> f64 {
  let mut sum = 0.0
  for i in 0..w.len() {
    let d = w[i] - tgt[i]
    sum += d * d
  }
  sum
}

let mut w = [0.0; 1000]
let mut tgt = [0.0; 1000]
for i in 0..1000 {
  w[i] = (i as f64) * 0.003
  tgt[i] = (i as f64) * 0.001 + 1.0
}
let ws: &[f64] = &w
let ts: &[f64] = &tgt

let mut acc_loss = 0.0
let mut acc_g0 = 0.0
let mut acc_g500 = 0.0
let mut acc_g999 = 0.0
let t0 = clock_monotonic_ns()
for _it in 0..200 {
  acc_loss += sq_err(ws, ts)
}
let t1 = clock_monotonic_ns()
let fwd_ns = t1 - t0

let mut grad_loss = 0.0
let t2 = clock_monotonic_ns()
region r {
  for _it in 0..200 {
    let (l, g) = grad(|v: &[f64]| sq_err(v, ts), ws)
    grad_loss += l
    acc_g0 = g[0]
    acc_g500 = g[500]
    acc_g999 = g[999]
  }
}
let t3 = clock_monotonic_ns()
let rev_ns = t3 - t2

let e0 = 2.0 * (w[0] - tgt[0])
let e500 = 2.0 * (w[500] - tgt[500])
let e999 = 2.0 * (w[999] - tgt[999])
let err0 = (acc_g0 - e0).abs()
let err500 = (acc_g500 - e500).abs()
let err999 = (acc_g999 - e999).abs()
let ratio = (rev_ns as f64) / (fwd_ns as f64)
println("{fwd_ns} {rev_ns} {ratio:.2f} {err0:.9f} {err500:.9f} {err999:.9f} {acc_loss:.2f} {grad_loss:.2f}")
"#;
    let (out, ll) = build_and_run(src, "slice_1000", Some("3"));
    eprintln!("N=1000 reverse-mode benchmark: {out}");
    let parts: Vec<&str> = out.split_whitespace().collect();
    assert_eq!(parts.len(), 8, "unexpected output format: {out:?}");
    let fwd_ns: i64 = parts[0].parse().expect("fwd_ns");
    let rev_ns: i64 = parts[1].parse().expect("rev_ns");
    let ratio: f64 = parts[2].parse().expect("ratio");
    let err0: f64 = parts[3].parse().expect("err0");
    let err500: f64 = parts[4].parse().expect("err500");
    let err999: f64 = parts[5].parse().expect("err999");
    assert!(fwd_ns > 0 && rev_ns > 0, "invalid timings: {out}");
    assert!(
        err0 < 1e-6 && err500 < 1e-6 && err999 < 1e-6,
        "gradient inaccuracy: {out}"
    );
    assert!(
        ratio < 5.0,
        "expected reverse-mode AD < 5x forward cost for N=1000, got {ratio:.2}x ({out})"
    );
    assert!(ll.contains("@phase_region_enter"), "missing region enter in IR");
    assert!(ll.contains("@phase_region_exit"), "missing region exit in IR");
}

#[test]
fn step10_f32_array_and_slice_grad() {
    let src = r#"fn energy(v: &[f32]) -> f64 {
  let mut s = 0.0
  for i in 0..v.len() {
    let x = v[i] as f64
    s += x * x * ((i + 1) as f64)
  }
  s
}
let a: [f32; 3] = [1.0, 2.0, 3.0]
let s: &[f32] = &a
region r {
  let (la, ga) = grad(|v: &[f32]| energy(v), &a)
  let (ls, gs) = grad(|v: &[f32]| energy(v), s)
  println("{la:.2f} {ga[0]:.2f} {ga[1]:.2f} {ga[2]:.2f} {ls:.2f} {gs[0]:.2f} {gs[1]:.2f} {gs[2]:.2f}")
}
"#;
    let (out, _) = build_and_run(src, "f32_arr_slice", None);
    assert_eq!(
        out, "36.00 2.00 8.00 18.00 36.00 2.00 8.00 18.00",
        "unexpected f32 output: {out:?}"
    );
}
