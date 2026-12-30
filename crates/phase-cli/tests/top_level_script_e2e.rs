use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn phasec_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_phasec"))
}

fn build_and_run(src: &str, dir: &Path, name: &str) -> (i32, String, String) {
    let ph_path = dir.join(format!("{name}.ph"));
    let bin_path = dir.join(name);
    fs::write(&ph_path, src).expect("write .ph");

    let build = Command::new(phasec_bin())
        .args([
            "build",
            ph_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("run phasec build");
    assert!(
        build.status.success(),
        "phasec build failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&bin_path).output().expect("run built binary");
    (
        run.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&run.stdout).into_owned(),
        String::from_utf8_lossy(&run.stderr).into_owned(),
    )
}

fn run_check(src: &str, dir: &Path, name: &str) -> (bool, String) {
    let p = dir.join(name);
    fs::write(&p, src).expect("write .ph");
    let out = Command::new(phasec_bin())
        .args(["check", p.to_str().unwrap()])
        .output()
        .expect("run phasec check");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), combined)
}

#[test]
fn test_top_level_script_one_line_println() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // No trailing newline, no semicolon
    let (rc, stdout, stderr) = build_and_run(r#"println("hi")"#, tmp.path(), "one_line");
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(stdout, "hi\n");
}

#[test]
fn test_top_level_script_multi_stmt_helper_fn_and_for_loop() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = r#"
fn double(x: i64) -> i64 {
    x * 2
}

let mut total = 0
for i in 1..5 {
    total += double(i)
}
println("sum={total}")
"#;
    let (rc, stdout, stderr) = build_and_run(src, tmp.path(), "multi_stmt");
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(stdout, "sum=20\n");
}

#[test]
fn test_top_level_explicit_main_unchanged() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = r#"
fn main() -> i32 {
    println("explicit-ok")
    0i32
}
"#;
    let (rc, stdout, stderr) = build_and_run(src, tmp.path(), "explicit_main");
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(stdout, "explicit-ok\n");
}

#[test]
fn test_top_level_library_module_no_synthetic_main() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = r#"
struct Pair {
    a: i64,
    b: i64,
}

fn sum_pair(p: Pair) -> i64 {
    p.a + p.b
}
"#;
    let (ok, out) = run_check(src, tmp.path(), "lib_mod.ph");
    assert!(ok, "library module should check cleanly: {out}");

    let toks = phase_lexer::tokenize(0, src).expect("lex");
    let prog = phase_parser::parse_program(&toks).expect("parse");
    assert!(
        !prog
            .items
            .iter()
            .any(|it| matches!(&it.body, phase_ast::ItemBody::Fn(f) if f.sig.name == "main")),
        "library module must not get a synthetic fn main"
    );
}

#[test]
fn test_top_level_script_and_explicit_main_conflict_fails_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = r#"
println("top")
fn main() -> i32 {
    println("inside")
    0i32
}
"#;
    let (ok, out) = run_check(src, tmp.path(), "conflict.ph");
    assert!(!ok, "mixing top-level statements and fn main must fail");
    assert!(
        out.contains("E_PARSE_TOP_LEVEL_MAIN"),
        "expected E_PARSE_TOP_LEVEL_MAIN, got:\n{out}"
    );
    assert!(!out.contains("Int("), "jargon leak in error:\n{out}");
    assert!(!out.contains("Float("), "jargon leak in error:\n{out}");
    assert!(!out.contains("id:"), "jargon leak in error:\n{out}");
}

#[test]
fn test_top_level_script_with_hex_format_specifier() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (rc, stdout, stderr) = build_and_run(r#"println("{255:02x}")"#, tmp.path(), "fmt_hex");
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(stdout, "ff\n");
}

#[test]
fn test_top_level_script_return_and_exit_code() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let bare_ret = r#"
let x = 1
if x == 1 {
    println("early")
    return
}
println("unreachable")
"#;
    let (rc, stdout, stderr) = build_and_run(bare_ret, tmp.path(), "bare_ret");
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(stdout, "early\n");

    let code_ret = r#"
let code = 7
if code > 0 {
    return code
}
println("unreachable")
"#;
    let (rc2, stdout2, stderr2) = build_and_run(code_ret, tmp.path(), "code_ret");
    assert_eq!(rc2, 7, "stderr: {stderr2}");
    assert_eq!(stdout2, "");

    let bad_ret = r#"
return "not-an-exit-code"
"#;
    let (ok, out) = run_check(bad_ret, tmp.path(), "bad_ret.ph");
    assert!(!ok, "non-i32 return in top-level script must fail closed:\n{out}");
}
