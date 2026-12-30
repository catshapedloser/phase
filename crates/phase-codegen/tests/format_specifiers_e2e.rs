use std::path::PathBuf;
use std::process::Command;

use phase_codegen::{compile_to_executable, emit_llvm_ir, CompileOptions, Target};
use phase_hir::check_program;
use phase_lexer::tokenize;
use phase_parser::parse_program;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn compile_and_run(src: &str) -> (i32, String, String) {
    let toks = tokenize(0, src).expect("lex");
    let prog = parse_program(&toks).expect("parse");
    let hir = check_program(&prog).expect("hir");
    let ir = emit_llvm_ir(&prog, &hir, Target::host(), "fmt_spec_test.ph")
        .expect("emit_llvm_ir");

    let tmp = tempfile::tempdir().expect("tempdir");
    let bin = tmp.path().join("fmt_bin");
    let opts = CompileOptions {
        target: Target::host(),
        opt_level: 2,
        sanitize: false,
        emit_obj: false,
        extra_c_sources: vec![],
        runtime_c_path: Some(repo_root().join("runtime/phase_rt.c")),
    };
    compile_to_executable(&ir, &opts, &bin).expect("compile_to_executable");

    let output = Command::new(&bin).output().expect("run fmt_bin");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[test]
fn format_specifiers_int_values_and_types_e2e() {
    let src = r#"
pub fn main() {
  let z: i64 = 0
  let ten: i32 = 10
  let byte_ff: u8 = 255
  let u32_val: u32 = 4096
  let u64_val: u64 = 255
  let off: usize = 4096
  let neg1: i64 = -1
  let neg10: i64 = -10
  let neg255: i64 = -255
  let min_i64: i64 = -9223372036854775807 - 1
  let pi: f64 = 3.14159

  println("z: {z:02x} {z:08x} {z:x} {z:X} {z:b} {z:o} {z:04d}")
  println("ten: {ten:02x} {ten:08x} {ten:x} {ten:X} {ten:b} {ten:o} {ten:04d}")
  println("ff: {byte_ff:02x} {byte_ff:08x} {byte_ff:x} {byte_ff:X} {byte_ff:b} {byte_ff:o} {byte_ff:04d}")
  println("4096: {u32_val:02x} {off:08x} {u32_val:x} {u32_val:X} {u32_val:b} {u32_val:o} {u32_val:06d}")
  println("u64: {u64_val:04X} {u64_val:08b} {u64_val:04o}")
  println("neg1: {neg1:02x} {neg1:08x} {neg1:x} {neg1:04d}")
  println("neg10: {neg10:02x} {neg10:04x} {neg10:x} {neg10:X} {neg10:b} {neg10:o} {neg10:04d}")
  println("neg255: {neg255:02x} {neg255:08x} {neg255:x} {neg255:X} {neg255:b} {neg255:o} {neg255:04d}")
  println("min: {min_i64:x}")
  println("flt: {pi:.2} {pi:.4f} {{ok}}")
  print("part1:")
  println("part2")
  eprintln("err:{ten:02x}")
}
"#;
    let (code, stdout, stderr) = compile_and_run(src);
    assert_eq!(code, 0, "stderr: {stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        vec![
            "z: 00 00000000 0 0 0 0 0000",
            "ten: 0a 0000000a a A 1010 12 0010",
            "ff: ff 000000ff ff FF 11111111 377 0255",
            "4096: 1000 00001000 1000 1000 1000000000000 10000 004096",
            "u64: 00FF 11111111 0377",
            "neg1: -1 -0000001 -1 -001",
            "neg10: -a -00a -a -A -1010 -12 -010",
            "neg255: -ff -00000ff -ff -FF -11111111 -377 -255",
            "min: -8000000000000000",
            "flt: 3.14 3.1416 {ok}",
            "part1:part2",
        ]
    );
    assert_eq!(stderr, "err:0a\n");
}

#[test]
fn format_specifiers_fail_closed_on_malformed_spec() {
    for bad in [
        r#"pub fn main() { let x: i64 = 1; println("{x:z}") }"#,
        r#"pub fn main() { let x: i64 = 1; println("{x:0x}") }"#,
        r#"pub fn main() { let x: i64 = 1; println("{x:00x}") }"#,
        r#"pub fn main() { let x: i64 = 1; println("{x:099x}") }"#,
        r#"pub fn main() { println("{") }"#,
        r#"pub fn main() { println("}") }"#,
        r#"pub fn main() { println("{}") }"#,
    ] {
        let toks = tokenize(0, bad).expect("lex");
        let err = parse_program(&toks).expect_err(&format!("expected parse error for: {bad}"));
        assert!(
            err.iter().any(|d| d.code == "E_FORMAT_SPEC"),
            "expected E_FORMAT_SPEC for {bad}, got: {err:?}"
        );
    }
}

#[test]
fn format_specifiers_fail_closed_on_incompatible_types_without_jargon() {
    let cases = [
        (
            r#"pub fn main() { let b: bool = true; println("{b:02x}") }"#,
            "bool",
        ),
        (
            r#"pub fn main() { let s: str = "hi"; println("{s:x}") }"#,
            "str",
        ),
        (
            r#"pub fn main() { let f: f64 = 1.5; println("{f:08x}") }"#,
            "f64",
        ),
        (
            r#"pub fn main() { let n: i64 = 42; println("{n:.2}") }"#,
            "i64",
        ),
    ];
    for (src, expected_ty) in cases {
        let toks = tokenize(0, src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let diags = check_program(&prog).expect_err(&format!("expected HIR error for: {src}"));
        let fmt_diag = diags
            .iter()
            .find(|d| d.code == "E_FORMAT_TYPE")
            .unwrap_or_else(|| panic!("expected E_FORMAT_TYPE for {src}, got: {diags:?}"));
        assert!(
            fmt_diag.message.contains(expected_ty),
            "expected `{expected_ty}` in diagnostic: {}",
            fmt_diag.message
        );
        // Rule 3 zero jargon leaks check
        for jargon in ["Int(", "UInt(", "Float(", "HirType", "id:"] {
            assert!(
                !fmt_diag.message.contains(jargon),
                "compiler jargon `{jargon}` leaked in: {}",
                fmt_diag.message
            );
        }
    }
}
