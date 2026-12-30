use std::process::Command;

use phase_codegen::{
    compile_to_executable, emit_llvm_ir_with_options, CompileOptions, Target,
};
use phase_hir::check_program;
use phase_lexer::tokenize;
use phase_parser::parse_program;

fn repo_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn emit_ir(src: &str) -> Result<String, String> {
    let toks = tokenize(0, src).map_err(|e| format!("lex: {e:?}"))?;
    let prog = parse_program(&toks).map_err(|e| format!("parse: {e:?}"))?;
    let hir = check_program(&prog).map_err(|e| format!("hir: {e:?}"))?;
    emit_llvm_ir_with_options(&prog, &hir, Target::host(), "const_array_len.ph", true, 1)
        .map_err(|e| format!("codegen: {e:?}"))
}

fn compile_and_run(ir: &str) -> (i32, String, String) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bin = tmp.path().join("const_array_len_bin");
    let opts = CompileOptions {
        target: Target::host(),
        opt_level: 1,
        sanitize: true,
        emit_obj: false,
        extra_c_sources: vec![],
        runtime_c_path: Some(repo_root().join("runtime/phase_rt.c")),
    };
    compile_to_executable(ir, &opts, &bin).expect("compile_to_executable");

    let output = Command::new(&bin).output().expect("run const_array_len_bin");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    (code, stdout, stderr)
}

#[test]
fn const_array_len_exprs_emit_exact_llvm_ir_and_run() {
    let src = r#"
const MAX_LIGHTS: i64 = 4
const A: i64 = 2
const B: i64 = 3

struct Scene {
  weights: [f32; MAX_LIGHTS],
  counts: [i64; A + B],
}

fn sum_lights(lights: &[f32; MAX_LIGHTS]) -> f32 {
  lights[0] + lights[1] + lights[2] + lights[3]
}

fn sum_counts(counts: [i64; A + B]) -> i64 {
  counts[0] + counts[1] + counts[2] + counts[3] + counts[4]
}

pub fn main() {
  let w: [f32; MAX_LIGHTS] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
  let c: [i64; A + B] = [10, 20, 30, 40, 50]
  let s = Scene(w, c)
  let total_w = sum_lights(&s.weights)
  let total_c = sum_counts(s.counts)
  assert abs(total_w - 10.0f32) < 1e-6f32
  assert total_c == 150
}
"#;
    let ir = emit_ir(src).expect("const array lengths should emit IR");
    assert!(
        ir.contains("[4 x float]"),
        "expected [4 x float] for [f32; MAX_LIGHTS] in IR:\n{ir}"
    );
    assert!(
        ir.contains("[5 x i64]"),
        "expected [5 x i64] for [i64; A + B] in IR:\n{ir}"
    );

    let (code, stdout, stderr) = compile_and_run(&ir);
    assert_eq!(
        code, 0,
        "const_array_len_bin failed: code={code} stdout={stdout} stderr={stderr}"
    );
}

#[test]
fn const_array_len_negative_fails_closed() {
    let src = r#"
const NEG: i64 = -2

struct Bad {
  data: [i64; NEG],
}

pub fn main() {
  let _x: i64 = 0
}
"#;
    let err = emit_ir(src).expect_err("negative const array length must fail closed");
    assert!(
        err.contains("positive whole number") || err.contains("non-negative"),
        "unexpected error for negative array length: {err}"
    );
}

#[test]
fn const_array_len_unknown_fails_closed() {
    let src = r#"
struct Bad {
  data: [i64; NO_SUCH_CONST],
}

pub fn main() {
  let _x: i64 = 0
}
"#;
    let err = emit_ir(src).expect_err("unknown const array length must fail closed");
    assert!(
        err.contains("compile-time integer constant") || err.contains("NO_SUCH_CONST"),
        "unexpected error for unknown array length: {err}"
    );
}

#[test]
fn const_ref_array_len_negative_fails_closed() {
    let src = r#"
const NEG: i64 = -3

fn f(_a: &[f32; NEG]) -> i64 {
  0
}

pub fn main() {
  let _x: i64 = 0
}
"#;
    let err = emit_ir(src).expect_err("negative const &[T; N] length must fail closed");
    assert!(
        err.contains("positive whole number") || err.contains("non-negative"),
        "unexpected error for negative &[T; N] length: {err}"
    );
}
