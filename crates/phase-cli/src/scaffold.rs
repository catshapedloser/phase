use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

use phase_ast::{BaseType, ItemBody};
use phase_codegen::{
    choose_entry_by_file_name, emit_llvm_ir_with_options, CompileOptions, NumberedEntry, Target,
};
use phase_hir::check_program;
use phase_lexer::{tokenize, TokenKind};
use phase_parser::parse_program;
use serde::Serialize;

#[derive(Serialize)]
pub struct TestCaseResult {
    pub file: String,
    pub name: String,
    pub ok: bool,
    pub elapsed_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct TestReport {
    pub schema_version: u32,
    pub ok: bool,
    pub cmd: &'static str,
    pub passed: usize,
    pub failed: usize,
    pub total: usize,
    pub total_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    pub tests: Vec<TestCaseResult>,
}

pub fn cmd_new(project_dir: &Path) -> ExitCode {
    let raw_name = project_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("phase_app");
    let pkg_name: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();

    if project_dir.exists() {
        let is_empty = fs::read_dir(project_dir)
            .map(|mut rd| rd.next().is_none())
            .unwrap_or(false);
        if !is_empty {
            eprintln!(
                "error: destination `{}` already exists and is not empty",
                project_dir.display()
            );
            return ExitCode::from(1);
        }
    }

    let src_dir = project_dir.join("src");
    let tests_dir = project_dir.join("tests");
    if let Err(e) = fs::create_dir_all(&src_dir).and_then(|_| fs::create_dir_all(&tests_dir)) {
        eprintln!("error: failed to create project directories: {e}");
        return ExitCode::from(1);
    }

    let manifest = format!(
        "[package]\nname = \"{pkg_name}\"\nversion = \"0.1.0\"\nedition = \"2026\"\n\n[build]\nopt_level = 2\ntarget = \"native\"\n"
    );
    let main_ph = format!(
        "// {pkg_name}: run it with `phasec run src/main.ph`\nfn total(n: i64) -> i64 {{\n  let mut sum = 0\n  for i in 0..n {{ sum += i }}\n  sum\n}}\n\nfn main() {{\n  println(\"The numbers below 10 add up to {{total(10)}}\")\n}}\n"
    );
    let basic_test = format!(
        "// Run these with `phasec test` from the project folder.\n#test\nfn a_list_grows_and_adds_up() {{\n  let mut xs = []\n  for i in 0..5 {{ xs.push(i * 2) }}\n  assert(xs.len() == 5)\n  assert(xs.sum() == 20)\n}}\n\n#test\nfn text_comes_apart() {{\n  let part = \"tea, milk\".split(\", \")\n  assert(part[1] == \"milk\")\n}}\n"
    );

    if let Err(e) = fs::write(project_dir.join("Phase.toml"), manifest)
        .and_then(|_| fs::write(src_dir.join("main.ph"), main_ph))
        .and_then(|_| fs::write(tests_dir.join("basic.ph"), basic_test))
    {
        eprintln!("error: failed to write scaffold files: {e}");
        return ExitCode::from(1);
    }

    println!("Created Phase project `{pkg_name}` at {}", project_dir.display());
    println!("  {}/Phase.toml", project_dir.display());
    println!("  {}/src/main.ph", project_dir.display());
    println!("  {}/tests/basic.ph", project_dir.display());
    println!("Next: cd {}, then phasec run src/main.ph", project_dir.display());
    ExitCode::SUCCESS
}

fn collect_test_files(root: &Path, out: &mut Vec<PathBuf>) {
    if root.is_file() {
        if root.extension().and_then(|s| s.to_str()) == Some("ph") {
            out.push(root.to_path_buf());
        }
        return;
    }
    if !root.is_dir() {
        return;
    }
    // If project root has `tests/` or `src/`, scan those cleanly (avoiding `target/` or `.phase/`)
    let tests_sub = root.join("tests");
    let src_sub = root.join("src");
    if tests_sub.is_dir() || src_sub.is_dir() {
        if tests_sub.is_dir() {
            walk_ph_dir(&tests_sub, out);
        }
        if src_sub.is_dir() {
            walk_ph_dir(&src_sub, out);
        }
    } else {
        walk_ph_dir(root, out);
    }
}

fn walk_ph_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !name.starts_with('.') && name != "target" {
                walk_ph_dir(&p, out);
            }
        } else if p.extension().and_then(|s| s.to_str()) == Some("ph") {
            out.push(p);
        }
    }
}

#[derive(Clone, Copy)]
enum TestRetKind {
    Unit,
    I32,
    Bool,
    Other,
}

fn build_resolved_test_harness(
    file: &Path,
    base_src: &str,
    tfn: &str,
    rkind: TestRetKind,
) -> Result<String, String> {
    let harness = match rkind {
        TestRetKind::Unit => {
            format!("{base_src}\n\npub fn main() {{\n  {tfn}()\n}}\n")
        }
        TestRetKind::I32 => {
            format!("{base_src}\n\npub fn main() -> i32 {{\n  return {tfn}()\n}}\n")
        }
        TestRetKind::Bool => {
            format!("{base_src}\n\npub fn main() {{\n  assert({tfn}())\n}}\n")
        }
        TestRetKind::Other => {
            format!("{base_src}\n\npub fn main() {{\n  let _test_res = {tfn}()\n}}\n")
        }
    };
    crate::std_loader::resolve_std_source(Some(file), &harness).map_err(|e| format!("std: {e}"))
}

/// What the name of every function that starts one test in a joint program begins with.
const JOINT_START: &str = "__phase_joint_test_";

/// One test, with the number its program is named by.
struct NumberedTest<'a> {
    number: usize,
    name: &'a str,
    ret: TestRetKind,
}

impl NumberedTest<'_> {
    /// The file its program is started as. A joint program finds the number in it.
    fn program(&self, dir: &Path) -> PathBuf {
        dir.join(format!("test_{}_{}{}", self.number, self.name, std::env::consts::EXE_SUFFIX))
    }
}

/// The source of one program that holds all of `tests`, each in a function of its own.
///
/// It adds as many lines as `build_resolved_test_harness` does, with the calls on the same line,
/// so a test that stops names the same line in both. `None` if the file could tell the two apart.
fn joint_test_source(base_src: &str, tests: &[NumberedTest]) -> Option<String> {
    // `main` is the only name that means something else here.
    let clash = tokenize(0, base_src).ok()?.iter().any(|t| {
        matches!(&t.kind, TokenKind::Ident(n) if n == "main") || t.lexeme.contains(JOINT_START)
    });
    if clash {
        return None;
    }
    let mut starts = String::new();
    for t in tests {
        let (start, tfn) = (format!("{JOINT_START}{}", t.number), t.name);
        // Not inlined, so no test has the arrays of the others on its stack.
        starts.push_str(&match t.ret {
            TestRetKind::Unit => format!("#noinline pub fn {start}() {{ {tfn}() }} "),
            TestRetKind::I32 => format!("#noinline pub fn {start}() -> i32 {{ return {tfn}() }} "),
            TestRetKind::Bool => format!("#noinline pub fn {start}() {{ assert({tfn}()) }} "),
            TestRetKind::Other => {
                format!("#noinline pub fn {start}() {{ let _test_res = {tfn}() }} ")
            }
        });
    }
    Some(format!("{base_src}\n\npub fn main() {{}}\n{starts}\n\n"))
}

/// Builds one program with all of `tests` in it, under the name of the first. `None` if that
/// can't be done for any reason: then each test is built alone, and says itself what is wrong.
fn build_joint_program(
    file: &Path,
    base_src: &str,
    tests: &[NumberedTest],
    host: Target,
    sanitize: bool,
    dir: &Path,
) -> Option<PathBuf> {
    let joint = joint_test_source(base_src, tests)?;
    let resolved = crate::std_loader::resolve_std_source(Some(file), &joint).ok()?;
    let ir = emit_test_ir(file, &resolved, host, sanitize).ok()?;
    let entries: Vec<NumberedEntry> = tests
        .iter()
        .map(|t| {
            Some(NumberedEntry {
                number: u32::try_from(t.number).ok()?,
                name: format!("{JOINT_START}{}", t.number),
                returns_i32: matches!(t.ret, TestRetKind::I32),
            })
        })
        .collect::<Option<_>>()?;
    let ir = choose_entry_by_file_name(&ir, &entries)?;
    let bin = tests.first()?.program(dir);
    link_test_program(&ir, host, sanitize, &bin).ok()?;
    Some(bin)
}

/// Reads, checks and turns a resolved test program into LLVM IR.
fn emit_test_ir(
    file: &Path,
    resolved: &str,
    host: Target,
    sanitize: bool,
) -> Result<String, String> {
    let toks = tokenize(0, resolved).map_err(|e| format!("lex: {e}"))?;
    let prog = parse_program(&toks).map_err(|ds| format!("parse: {:?}", ds))?;
    let hir = check_program(&prog).map_err(|ds| {
        ds.iter()
            .map(|d| format!("{}: {}", d.code, d.message))
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    emit_llvm_ir_with_options(&prog, &hir, host, &file.to_string_lossy(), sanitize, 1)
        .map_err(|e| format!("codegen: {e}"))
}

fn link_test_program(ir: &str, host: Target, sanitize: bool, bin: &Path) -> Result<(), String> {
    let opts = CompileOptions {
        target: host,
        opt_level: 1,
        sanitize,
        emit_obj: false,
        runtime_c_path: None,
        extra_c_sources: Vec::new(),
    };
    crate::rt_cache::compile_executable(ir, &opts, bin).map_err(|e| format!("link: {e}"))
}

/// Strips any existing top-level `fn main(...) { ... }` from source text so the generated
/// test harness can inject its own `pub fn main()`.
fn strip_existing_main_fn(src: &str, prog: &phase_ast::Program) -> String {
    let mut main_spans: Vec<(usize, usize)> = Vec::new();
    for item in &prog.items {
        if let ItemBody::Fn(f) = &item.body {
            if f.sig.name == "main" {
                main_spans.push((item.span.start as usize, item.span.end as usize));
            }
        }
    }
    if main_spans.is_empty() {
        return src.to_string();
    }
    main_spans.sort_by_key(|&(s, _)| s);
    let mut out = String::with_capacity(src.len());
    let mut cursor = 0usize;
    for (s, e) in main_spans {
        let s = s.min(src.len());
        let e = e.min(src.len());
        if s > cursor {
            out.push_str(&src[cursor..s]);
        }
        cursor = e.max(cursor);
    }
    if cursor < src.len() {
        out.push_str(&src[cursor..]);
    }
    out
}

#[allow(dead_code)]
pub fn cmd_test(path: Option<&Path>, sanitize: bool) -> ExitCode {
    cmd_test_with_options(path, sanitize, None, false)
}

pub fn cmd_test_with_options(
    path: Option<&Path>,
    sanitize: bool,
    filter: Option<&str>,
    json: bool,
) -> ExitCode {
    let search_root = path
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut files = Vec::new();
    collect_test_files(&search_root, &mut files);
    if files.is_empty() {
        let msg = format!("no `.ph` files found under `{}`", search_root.display());
        if json {
            let rep = TestReport {
                schema_version: 1,
                ok: false,
                cmd: "test",
                passed: 0,
                failed: 1,
                total: 0,
                total_ms: 0.0,
                filter: filter.map(ToString::to_string),
                tests: vec![TestCaseResult {
                    file: search_root.display().to_string(),
                    name: "<discover>".to_string(),
                    ok: false,
                    elapsed_ms: 0.0,
                    error: Some(msg),
                }],
            };
            if let Ok(s) = serde_json::to_string_pretty(&rep) {
                println!("{s}");
            }
        } else {
            eprintln!("error: {msg}");
        }
        return ExitCode::from(1);
    }

    // Tests run on this machine, so they are built for it.
    let host = Target::host();
    let tmp_dir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => {
            let msg = format!("failed to create test scratch dir: {e}");
            if json {
                let rep = TestReport {
                    schema_version: 1,
                    ok: false,
                    cmd: "test",
                    passed: 0,
                    failed: 1,
                    total: 0,
                    total_ms: 0.0,
                    filter: filter.map(ToString::to_string),
                    tests: vec![TestCaseResult {
                        file: search_root.display().to_string(),
                        name: "<scratch>".to_string(),
                        ok: false,
                        elapsed_ms: 0.0,
                        error: Some(msg),
                    }],
                };
                if let Ok(s) = serde_json::to_string_pretty(&rep) {
                    println!("{s}");
                }
            } else {
                eprintln!("error: {msg}");
            }
            return ExitCode::from(1);
        }
    };

    let t_all = Instant::now();
    let mut total_tests = 0usize;
    let mut passed_tests = 0usize;
    let mut failed_tests = 0usize;
    let mut results: Vec<TestCaseResult> = Vec::new();

    for file in &files {
        let src = match fs::read_to_string(file) {
            Ok(s) => s,
            Err(e) => {
                if !json {
                    eprintln!("FAIL {} - read error: {e}", file.display());
                }
                results.push(TestCaseResult {
                    file: file.display().to_string(),
                    name: "<read>".to_string(),
                    ok: false,
                    elapsed_ms: 0.0,
                    error: Some(format!("read error: {e}")),
                });
                failed_tests += 1;
                continue;
            }
        };
        let toks = match tokenize(0, &src) {
            Ok(t) => t,
            Err(e) => {
                if !json {
                    eprintln!("FAIL {} - lex error: {e}", file.display());
                }
                results.push(TestCaseResult {
                    file: file.display().to_string(),
                    name: "<lex>".to_string(),
                    ok: false,
                    elapsed_ms: 0.0,
                    error: Some(format!("lex error: {e}")),
                });
                failed_tests += 1;
                continue;
            }
        };
        let prog = match parse_program(&toks) {
            Ok(p) => p,
            Err(diags) => {
                if !json {
                    eprintln!("FAIL {} - parse error: {:?}", file.display(), diags);
                }
                results.push(TestCaseResult {
                    file: file.display().to_string(),
                    name: "<parse>".to_string(),
                    ok: false,
                    elapsed_ms: 0.0,
                    error: Some(format!("parse error: {:?}", diags)),
                });
                failed_tests += 1;
                continue;
            }
        };

        // Discover all `#test` or `test_*` zero-arg functions and their return kind
        let mut test_fns: Vec<(String, TestRetKind)> = Vec::new();
        for item in &prog.items {
            if let ItemBody::Fn(f) = &item.body {
                let is_test_attr = item.attrs.iter().any(|a| a.name == "test");
                let is_test_name = f.sig.name.starts_with("test_");
                if (is_test_attr || is_test_name) && f.sig.params.is_empty() {
                    let rkind = match &f.sig.ret_type {
                        None => TestRetKind::Unit,
                        Some(te) => match &te.base {
                            BaseType::Unit => TestRetKind::Unit,
                            BaseType::Named { path, .. } if path.as_joined() == "i32" => {
                                TestRetKind::I32
                            }
                            BaseType::Named { path, .. } if path.as_joined() == "bool" => {
                                TestRetKind::Bool
                            }
                            _ => TestRetKind::Other,
                        },
                    };
                    test_fns.push((f.sig.name.clone(), rkind));
                }
            }
        }
        if test_fns.is_empty() {
            continue;
        }

        let base_src = strip_existing_main_fn(&src, &prog);
        let disp = file.display();

        let mut picked: Vec<NumberedTest> = Vec::new();
        for (tfn, rkind) in &test_fns {
            if let Some(pat) = filter {
                let full_id = format!("{disp}::{tfn}");
                if !tfn.contains(pat) && !full_id.contains(pat) {
                    continue;
                }
            }
            total_tests += 1;
            picked.push(NumberedTest { number: total_tests, name: tfn, ret: *rkind });
        }

        // All tests of a file are built once, into one program.
        let joint = if picked.len() > 1 {
            build_joint_program(file, &base_src, &picked, host, sanitize, tmp_dir.path())
        } else {
            None
        };

        // Each test still runs as a process of its own, so one that fails, stops or crashes never
        // touches the others. With a joint program the time is that of the test alone; building
        // shows up in the total.
        for test in &picked {
            let tfn = test.name;
            let t0 = Instant::now();
            let res: Result<(), String> = (|| {
                let bin = test.program(tmp_dir.path());
                let ready = joint.as_ref().is_some_and(|j| {
                    *j == bin || fs::hard_link(j, &bin).is_ok() || fs::copy(j, &bin).is_ok()
                });
                if !ready {
                    let resolved =
                        build_resolved_test_harness(file.as_path(), &base_src, tfn, test.ret)?;
                    let ir = emit_test_ir(file.as_path(), &resolved, host, sanitize)?;
                    link_test_program(&ir, host, sanitize, &bin)?;
                }
                let mut cmd = Command::new(&bin);
                if sanitize {
                    cmd.env("ASAN_OPTIONS", "symbolize=0:detect_leaks=0");
                }
                let out = cmd.output().map_err(|e| format!("exec: {e}"))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    return Err(format!(
                        "exit={:?}{}{}",
                        out.status.code(),
                        if stderr.is_empty() {
                            String::new()
                        } else {
                            format!(" stderr={stderr}")
                        },
                        if stdout.is_empty() {
                            String::new()
                        } else {
                            format!(" stdout={stdout}")
                        }
                    ));
                }
                Ok(())
            })();

            let elapsed_ms = t0.elapsed().as_secs_f64() * 1e3;
            match res {
                Ok(()) => {
                    passed_tests += 1;
                    if !json {
                        println!("  PASS  {disp}::{tfn}  ({elapsed_ms:.1} ms)");
                    }
                    results.push(TestCaseResult {
                        file: disp.to_string(),
                        name: tfn.to_string(),
                        ok: true,
                        elapsed_ms,
                        error: None,
                    });
                }
                Err(e) => {
                    failed_tests += 1;
                    if !json {
                        println!("  FAIL  {disp}::{tfn}  ({elapsed_ms:.1} ms) - {e}");
                    }
                    results.push(TestCaseResult {
                        file: disp.to_string(),
                        name: tfn.to_string(),
                        ok: false,
                        elapsed_ms,
                        error: Some(e),
                    });
                }
            }
        }
    }

    let total_ms = t_all.elapsed().as_secs_f64() * 1e3;
    let ok = failed_tests == 0 && total_tests > 0;
    if json {
        let rep = TestReport {
            schema_version: 1,
            ok,
            cmd: "test",
            passed: passed_tests,
            failed: failed_tests,
            total: total_tests,
            total_ms,
            filter: filter.map(ToString::to_string),
            tests: results,
        };
        if let Ok(s) = serde_json::to_string_pretty(&rep) {
            println!("{s}");
        }
    } else {
        println!(
            "\nphasec test summary: {passed_tests} passed, {failed_tests} failed, {total_tests} total ({total_ms:.1} ms)"
        );
        if total_tests == 0 {
            eprintln!("error: no `#test` or `test_*` functions discovered");
        }
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_report_json_schema_fields() {
        let rep = TestReport {
            schema_version: 1,
            ok: true,
            cmd: "test",
            passed: 1,
            failed: 0,
            total: 1,
            total_ms: 12.5,
            filter: Some("smoke".to_string()),
            tests: vec![TestCaseResult {
                file: "a.ph".to_string(),
                name: "test_smoke".to_string(),
                ok: true,
                elapsed_ms: 12.5,
                error: None,
            }],
        };
        let v: serde_json::Value = serde_json::to_value(&rep).expect("serialize");
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["ok"], true);
        assert_eq!(v["cmd"], "test");
        assert_eq!(v["filter"], "smoke");
        assert_eq!(v["tests"][0]["name"], "test_smoke");
        assert!(v["tests"][0].get("error").is_none());
    }

    #[test]
    fn test_harness_resolves_std_use_and_strips_existing_main() {
        let src = r#"
use std::signal;

#test
pub fn test_sig() -> i32 {
  let g = signal_graph_new()
  if g.n == 0 { 0 } else { 1 }
}

pub fn main() -> i32 {
  99
}
"#;
        let toks = tokenize(0, src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let base_src = strip_existing_main_fn(src, &prog);
        let dummy_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/dummy_sig_test.ph");
        let resolved = build_resolved_test_harness(&dummy_file, &base_src, "test_sig", TestRetKind::I32)
            .expect("resolve std::signal");
        assert!(
            resolved.contains("pub fn signal_graph_new"),
            "expected std::signal definitions to be resolved into test harness"
        );
        assert!(resolved.contains("return test_sig()"));
        assert!(!resolved.contains("99"), "existing main body should be stripped");
    }

    #[test]
    fn test_harness_respects_no_prelude_opt_out() {
        let src_np = r#"#![no_prelude]

#test
pub fn test_np() {
  let h = to_base(255, 16)
  assert(h.len == 2)
}

pub fn main() {}
"#;
        let toks = tokenize(0, src_np).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let base_src = strip_existing_main_fn(src_np, &prog);
        assert!(base_src.trim_start().starts_with("#![no_prelude]"));
        let dummy_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/dummy_np_test.ph");
        let resolved = build_resolved_test_harness(&dummy_file, &base_src, "test_np", TestRetKind::Unit)
            .expect("resolve no_prelude");
        assert!(
            !resolved.contains("pub fn to_base"),
            "#![no_prelude] must not auto-inject prelude definitions"
        );

        let src_np_explicit = r#"#![no_prelude]
use std::core::rt::{is_pow2_usize};

#test
pub fn test_np_explicit() {
  assert(is_pow2_usize(8usize))
}
"#;
        let toks2 = tokenize(0, src_np_explicit).expect("lex");
        let prog2 = parse_program(&toks2).expect("parse");
        let base2 = strip_existing_main_fn(src_np_explicit, &prog2);
        let resolved2 = build_resolved_test_harness(
            &dummy_file,
            &base2,
            "test_np_explicit",
            TestRetKind::Unit,
        )
        .expect("resolve explicit std with no_prelude");
        assert!(
            resolved2.contains("pub fn is_pow2_usize"),
            "explicit use std::... must still resolve under #![no_prelude]"
        );
        assert!(!resolved2.contains("pub fn to_base"));
    }

    #[test]
    fn test_cmd_test_executes_std_use_and_rejects_no_prelude_unbound() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ok_file = tmp.path().join("std_use_ok.ph");
        fs::write(
            &ok_file,
            r#"use std::signal;

#test
pub fn test_signal_smoke() -> i32 {
  let mut g = signal_graph_new()
  let a = signal(&mut g, 7)
  let b = derived_scale(&mut g, a, 3, 1)
  if get(&g, b) == 22 { 0 } else { 1 }
}

pub fn main() -> i32 {
  1
}
"#,
        )
        .expect("write std_use_ok.ph");
        let rc_ok = cmd_test_with_options(Some(&ok_file), false, None, true);
        assert_eq!(rc_ok, ExitCode::SUCCESS, "use std::signal test should pass");

        let np_file = tmp.path().join("no_prelude_fail.ph");
        fs::write(
            &np_file,
            r#"#![no_prelude]

#test
pub fn test_unbound_prelude() {
  let h = to_base(255, 16)
  assert(h.len == 2)
}
"#,
        )
        .expect("write no_prelude_fail.ph");
        let rc_np = cmd_test_with_options(Some(&np_file), false, None, true);
        assert_ne!(
            rc_np,
            ExitCode::SUCCESS,
            "#![no_prelude] test calling unbound prelude helper must fail"
        );
    }
}
