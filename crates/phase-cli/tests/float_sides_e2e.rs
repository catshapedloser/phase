use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "phase_float_sides_{}_{}_{}",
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

fn run_check(src: &str, tag: &str) -> std::process::Output {
    let dir = temp_dir(tag);
    let path = dir.join("prog.ph");
    fs::write(&path, src).expect("write prog.ph");
    let out = Command::new(phasec_bin())
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("run phasec check");
    let _ = fs::remove_dir_all(&dir);
    out
}

fn build_and_run(src: &str, tag: &str) -> (std::process::Output, String) {
    let dir = temp_dir(tag);
    let path = dir.join("prog.ph");
    let bin = dir.join("prog");
    fs::write(&path, src).expect("write prog.ph");
    let ll = Command::new(phasec_bin())
        .args(["emit-ir", path.to_str().unwrap(), "-o", dir.join("prog.ll").to_str().unwrap()])
        .output()
        .expect("run phasec emit-ir");
    assert!(
        ll.status.success(),
        "{tag}: emit-ir failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ll.stdout),
        String::from_utf8_lossy(&ll.stderr)
    );
    let ll_text = fs::read_to_string(dir.join("prog.ll")).expect("read prog.ll");
    let b = Command::new(phasec_bin())
        .args(["build", path.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .output()
        .expect("run phasec build");
    assert!(
        b.status.success(),
        "{tag}: build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    let r = Command::new(&bin).output().expect("run built binary");
    let _ = fs::remove_dir_all(&dir);
    (r, ll_text)
}

#[test]
fn float_sides_07_on_the_chip_checks_and_runs_2_5() {
    let src = r#"#gpu
fn warm(src: &[f32], out: &mut [f32]) {
  for i in 0..src.len() { out[i] = src[i] * 0.5 + 1.0 }
}
let photo: [f32; 4] = [2.0, 4.0, 6.0, 8.0]
let mut done: [f32; 4] = [0.0; 4]
warm(&photo, &mut done)
println("{done[0]} {done[3]}")
"#;
    let chk = run_check(src, "chip_chk");
    assert!(
        chk.status.success(),
        "07_on_the_chip check failed:\n{}",
        String::from_utf8_lossy(&chk.stderr)
    );
    let (run, _) = build_and_run(src, "chip_run");
    assert!(
        run.status.success(),
        "07_on_the_chip run failed:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "2 5");
}

#[test]
fn float_sides_20_pairs_match_explicit_suffix_codegen() {
    // 14 f32 programs with and without explicit f32 suffixes (LLVM IR + stdout must match).
    let f32_pairs: Vec<(&str, &str, &str)> = vec![
        (
            "binop_mul_rhs",
            "fn f(x: f32) -> f32 { x * 0.5 }\nprintln(\"{f(6.0)}\")",
            "fn f(x: f32) -> f32 { x * 0.5f32 }\nprintln(\"{f(6.0f32)}\")",
        ),
        (
            "binop_mul_lhs",
            "fn f(x: f32) -> f32 { 0.5 * x }\nprintln(\"{f(6.0)}\")",
            "fn f(x: f32) -> f32 { 0.5f32 * x }\nprintln(\"{f(6.0f32)}\")",
        ),
        (
            "binop_add_chain",
            "fn f(x: f32) -> f32 { x * 0.5 + 1.0 }\nprintln(\"{f(8.0)}\")",
            "fn f(x: f32) -> f32 { x * 0.5f32 + 1.0f32 }\nprintln(\"{f(8.0f32)}\")",
        ),
        (
            "binop_sub_div",
            "fn f(x: f32) -> f32 { (x - 1.5) / 2.0 }\nprintln(\"{f(5.5)}\")",
            "fn f(x: f32) -> f32 { (x - 1.5f32) / 2.0f32 }\nprintln(\"{f(5.5f32)}\")",
        ),
        (
            "array_lit",
            "let a: [f32; 4] = [2.0, 4.0, 6.0, 8.0]\nprintln(\"{a[1]}\")",
            "let a: [f32; 4] = [2.0f32, 4.0f32, 6.0f32, 8.0f32]\nprintln(\"{a[1]}\")",
        ),
        (
            "array_repeat",
            "let a: [f32; 4] = [0.25; 4]\nprintln(\"{a[3]}\")",
            "let a: [f32; 4] = [0.25f32; 4]\nprintln(\"{a[3]}\")",
        ),
        (
            "array_mixed_elem",
            "let a = [1.0f32, 2.5, 3.0]\nprintln(\"{a[1]}\")",
            "let a = [1.0f32, 2.5f32, 3.0f32]\nprintln(\"{a[1]}\")",
        ),
        (
            "let_rounding_0_1",
            "let x: f32 = 0.1\nprintln(\"{x}\")",
            "let x: f32 = 0.1f32\nprintln(\"{x}\")",
        ),
        (
            "let_neg_lit",
            "let x: f32 = -0.5\nprintln(\"{x}\")",
            "let x: f32 = -0.5f32\nprintln(\"{x}\")",
        ),
        (
            "assign_and_compound",
            "let mut x: f32 = 1.0\nx = 2.5\nx += 0.5\nprintln(\"{x}\")",
            "let mut x: f32 = 1.0f32\nx = 2.5f32\nx += 0.5f32\nprintln(\"{x}\")",
        ),
        (
            "index_assign",
            "let mut a: [f32; 2] = [0.0; 2]\na[0] = 1.5\na[1] = 2.5\nprintln(\"{a[0]} {a[1]}\")",
            "let mut a: [f32; 2] = [0.0f32; 2]\na[0] = 1.5f32\na[1] = 2.5f32\nprintln(\"{a[0]} {a[1]}\")",
        ),
        (
            "return_explicit",
            "fn f() -> f32 { return 3.25 }\nprintln(\"{f()}\")",
            "fn f() -> f32 { return 3.25f32 }\nprintln(\"{f()}\")",
        ),
        (
            "struct_field",
            "struct P { x: f32, y: f32 }\nlet p = P { x: 1.5, y: 2.5 }\nprintln(\"{p.x} {p.y}\")",
            "struct P { x: f32, y: f32 }\nlet p = P { x: 1.5f32, y: 2.5f32 }\nprintln(\"{p.x} {p.y}\")",
        ),
        (
            "cmp_and_if",
            "fn f(x: f32) -> f32 { if x < 0.5 { 0.0 } else { 1.0 } }\nprintln(\"{f(0.25)} {f(0.75)}\")",
            "fn f(x: f32) -> f32 { if x < 0.5f32 { 0.0f32 } else { 1.0f32 } }\nprintln(\"{f(0.25f32)} {f(0.75f32)}\")",
        ),
        (
            "slice_loop_rounding",
            "fn scale(src: &[f32], out: &mut [f32]) { for i in 0..src.len() { out[i] = src[i] * 0.1 + 0.3 } }\nlet a: [f32; 2] = [1.0, 2.0]\nlet mut b: [f32; 2] = [0.0; 2]\nscale(&a, &mut b)\nprintln(\"{b[0]} {b[1]}\")",
            "fn scale(src: &[f32], out: &mut [f32]) { for i in 0..src.len() { out[i] = src[i] * 0.1f32 + 0.3f32 } }\nlet a: [f32; 2] = [1.0f32, 2.0f32]\nlet mut b: [f32; 2] = [0.0f32; 2]\nscale(&a, &mut b)\nprintln(\"{b[0]} {b[1]}\")",
        ),
    ];

    for (name, unsuf, suff) in &f32_pairs {
        let (r1, ll1) = build_and_run(unsuf, &format!("{name}_u"));
        let (r2, ll2) = build_and_run(suff, &format!("{name}_s"));
        assert!(r1.status.success(), "{name} unsuf failed");
        assert!(r2.status.success(), "{name} suff failed");
        assert_eq!(r1.stdout, r2.stdout, "{name}: stdout mismatch");
        let strip_hdr = |s: &str| {
            s.lines()
                .filter(|l| !l.starts_with("; ModuleID =") && !l.contains("phase_float_sides_"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(
            strip_hdr(&ll1),
            strip_hdr(&ll2),
            "{name}: LLVM IR mismatch between unsuffixed and explicit f32"
        );
    }

    // 5 additional f16 / bf16 programs verifying phasec check accepts unsuffixed literals
    // across binops, arrays, params, struct fields, and returns.
    let narrow_checks = [
        ("f16_let", "let x: f16 = 0.5\nlet y = x * 2.0"),
        ("f16_arr", "let a: [f16; 3] = [0.5, 1.0, 1.5]"),
        ("f16_fn", "fn h(x: f16) -> f16 { x + 0.25 }\nlet _ = h(0.5)"),
        ("bf16_let_arr", "let x: bf16 = 0.5\nlet a: [bf16; 2] = [1.0, 2.0]\nlet _ = x + 1.0"),
        ("bf16_struct", "struct W { v: bf16 }\nfn mk() -> W { W { v: 0.5 } }"),
    ];
    for (name, src) in &narrow_checks {
        let chk = run_check(src, name);
        assert!(
            chk.status.success(),
            "{name} check failed:\n{}",
            String::from_utf8_lossy(&chk.stderr)
        );
    }

    // 4 negative cases must still fail closed with E_TYPE_MISMATCH.
    let bad = [
        ("bad_f64_lit_to_f32", "let x: f32 = 1.0f64"),
        ("bad_f64_arr_to_f32", "let a: [f32; 2] = [1.0f64, 2.0]"),
        ("bad_f64_var_to_f32", "let y: f64 = 1.0\nlet x: f32 = y"),
        ("bad_mixed_f64_expr_to_f32", "let x: f32 = 0.5 + 1.0f64"),
    ];
    for (name, src) in &bad {
        let chk = run_check(src, name);
        assert!(!chk.status.success(), "{name} must be rejected");
        let stderr = String::from_utf8_lossy(&chk.stderr);
        assert!(stderr.contains("E_TYPE_MISMATCH"), "{name}: expected E_TYPE_MISMATCH, got:\n{stderr}");
    }
}
