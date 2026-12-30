//! `phasec test` builds a file once, and no test can tell that it shares its program with others.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// The report without its timings.
fn report(dir: &Path, source: &str, args: &[&str], path: Option<String>) -> Vec<String> {
    fs::write(dir.join("t.ph"), source).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_phasec"));
    cmd.arg("test").args(args).arg("t.ph").current_dir(dir);
    if let Some(path) = path {
        cmd.env("PATH", path);
    }
    let out = cmd.output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| match (l.find("  ("), l.find(" ms)")) {
            (Some(a), Some(b)) => format!("{}{}", &l[..a], &l[b + 4..]),
            _ => l.split(" (").next().unwrap().to_string(),
        })
        .collect()
}

const MIXED: &str = r#"struct P { x: i64, y: i64 }
extern "C" { fn exit(c: i32); }
fn test_unit() { assert 1 + 1 == 2 }
#test
fn no() -> bool { false }
fn test_seven() -> i32 { print_str("said"); 7 }
fn test_zero() -> i32 { 0 }
fn test_struct() -> P { P { x: 1, y: 2 } }
fn test_index() { let a = [1, 2, 3]
  print_i64(a[(cli_arg_count() + 4) as usize]) }
fn test_leaves() { unsafe { exit(3i32) } }
fn test_after() -> bool { true }
fn main() { print_str("never") }
"#;

#[test]
fn each_test_reports_its_own_end() {
    let dir = tempfile::tempdir().unwrap();
    let got = report(dir.path(), MIXED, &[], None);
    let trap = |line: u32, why: &str| format!("stderr=phase runtime trap at t.ph:{line}: {why}");
    let starts = [
        "  PASS  t.ph::test_unit".to_string(),
        "  FAIL  t.ph::no - exit=".to_string(),
        "  FAIL  t.ph::test_seven - exit=Some(7) stdout=said".to_string(),
        "  PASS  t.ph::test_zero".to_string(),
        "  PASS  t.ph::test_struct".to_string(),
        "  FAIL  t.ph::test_index - exit=".to_string(),
        "  FAIL  t.ph::test_leaves - exit=Some(3)".to_string(),
        "  PASS  t.ph::test_after".to_string(),
        "phasec test summary: 4 passed, 4 failed, 8 total".to_string(),
    ];
    assert_eq!(got.len(), starts.len(), "{got:#?}");
    for (line, start) in got.iter().zip(&starts) {
        assert!(line.starts_with(start.as_str()), "wanted `{start}` in {got:#?}");
    }
    // The line of the call that a test alone in its program would name.
    assert!(got[1].ends_with(&trap(17, "assertion/invariant failed")), "{}", got[1]);
    assert!(got[5].ends_with(&trap(10, "index out of bounds")), "{}", got[5]);
}

#[test]
fn a_file_is_built_once_however_many_tests_it_has() {
    let dir = tempfile::tempdir().unwrap();
    // Stands in for clang and counts the programs it is asked for.
    let bin = dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let count = dir.path().join("count");
    let old_path = std::env::var("PATH").unwrap();
    let real = std::env::split_paths(&old_path)
        .map(|d| d.join("clang"))
        .find(|p| p.is_file())
        .expect("clang on PATH");
    let script = format!(
        "#!/bin/sh\ncase \" $* \" in *' -### '*) ;; */test_[0-9]*) echo x >> '{}' ;; esac\nexec '{}' \"$@\"\n",
        count.display(),
        real.display()
    );
    fs::write(bin.join("clang"), script).unwrap();
    fs::set_permissions(bin.join("clang"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{old_path}", bin.display());

    let source: String =
        (0..12).map(|i| format!("fn test_n{i}() {{ assert {i} * 2 == {i} + {i} }}\n")).collect();
    let got = report(dir.path(), &source, &[], Some(path));
    assert_eq!(got.last().unwrap(), "phasec test summary: 12 passed, 0 failed, 12 total");
    assert_eq!(fs::read_to_string(&count).unwrap().lines().count(), 1);
}

#[test]
fn a_test_sees_the_name_and_arguments_of_a_program_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"fn test_first() { assert cli_arg_count() == 1 }
fn test_name() -> bool {
  let mut b = [0u8; 1024]
  let n = cli_arg_bytes(0, &mut b) as usize
  // The path ends in `/test_2_test_name`.
  b[n - 17] == 47u8 && b[n - 16] == 116u8 && b[n - 11] == 50u8 && b[n - 1] == 101u8
}
"#;
    let got = report(dir.path(), source, &[], None);
    assert_eq!(got[0], "  PASS  t.ph::test_first");
    assert_eq!(got[1], "  PASS  t.ph::test_name");
}

#[test]
fn one_test_that_cannot_be_linked_leaves_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"extern "C" { fn phase_no_such_symbol(x: i64) -> i64; }
fn test_a() { assert true }
fn test_b() { unsafe { print_i64(phase_no_such_symbol(3)) } }
fn test_c() { assert true }
"#;
    let got = report(dir.path(), source, &[], None).join("\n");
    assert!(got.contains("  PASS  t.ph::test_a"), "{got}");
    assert!(got.contains("  FAIL  t.ph::test_b - link: "), "{got}");
    assert!(got.contains("  PASS  t.ph::test_c"), "{got}");
    assert!(got.contains("2 passed, 1 failed, 3 total"), "{got}");
}

#[test]
fn names_that_mean_something_to_the_runner_still_work() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"fn __phase_joint_test_1() -> i64 { 41 }
fn test_a() { assert __phase_joint_test_1() == 41 }
fn test_12_b() { assert true }
fn test_1() { assert false }
"#;
    let got = report(dir.path(), source, &[], None);
    assert!(got[2].starts_with("  FAIL  t.ph::test_1 - "), "{got:#?}");
    assert_eq!(got[3], "phasec test summary: 2 passed, 1 failed, 3 total");

    let renamed = source.replace("__phase_joint_test_1", "atoi");
    let got = report(dir.path(), &renamed, &[], None);
    assert!(got[2].starts_with("  FAIL  t.ph::test_1 - "), "{got:#?}");
    assert_eq!(got[3], "phasec test summary: 2 passed, 1 failed, 3 total");

    let got = report(dir.path(), &renamed, &["--filter", "test_1"], None);
    assert_eq!(got[0], "  PASS  t.ph::test_12_b");
    assert_eq!(got[2], "phasec test summary: 1 passed, 1 failed, 2 total");
}
