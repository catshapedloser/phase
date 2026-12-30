//! Programs with parallel loops (std/core/par_abi.ph on Linux) and functions of their own whose
//! names the threads behind those loops use as well.

use std::path::{Path, PathBuf};
use std::process::Command;

fn build_and_run(src: &Path, c_files: &[PathBuf]) -> (String, PathBuf, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("prog");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_phasec"));
    cmd.arg("build").arg(src).arg("-o").arg(&bin);
    for c in c_files {
        cmd.arg("--link-c").arg(c);
    }
    let built = cmd.output().unwrap();
    assert!(built.status.success(), "{}: {}", src.display(), String::from_utf8_lossy(&built.stderr));
    let run = Command::new(&bin).env("PHASE_THREADS", "4").output().unwrap();
    let out = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(run.status.success(), "{}: {:?} {out}", src.display(), run.status);
    (out, bin, tmp)
}

fn repo_test(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests").join(name)
}

/// Which of the two sets of threads a program has.
fn has_phase_threads(bin: &Path) -> bool {
    let bytes = std::fs::read(bin).unwrap();
    let name = b"__wrap_phase_par_";
    bytes.windows(name.len()).any(|w| w == name)
}

#[test]
fn own_functions_named_like_the_pools() {
    let (out, bin, _tmp) = build_and_run(&repo_test("std_core_par_abi_names_test.ph"), &[]);
    assert_eq!(out, "NAMES PASSED\n");
    assert_eq!(has_phase_threads(&bin), cfg!(target_os = "linux"));
}

#[test]
fn own_functions_named_like_c_functions_the_pool_needs() {
    let (out, bin, _tmp) = build_and_run(&repo_test("std_core_par_abi_c_names_test.ph"), &[]);
    assert_eq!(out, "C NAMES PASSED\n");
    assert!(!has_phase_threads(&bin));
}

#[cfg(target_os = "linux")]
#[test]
fn loops_in_a_child_after_a_fork() {
    let (out, _bin, _tmp) = build_and_run(&repo_test("std_core_par_abi_fork_test.ph"), &[]);
    assert_eq!(out, "FORKS PASSED\n");
}

#[test]
fn c_files_with_the_same_names() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("prog.ph");
    std::fs::write(
        &src,
        "extern \"C\" { fn mix(a: i64) -> i64; }\n\
         fn main() -> i32 {\n\
         \x20 let s: i64 = par reduce(+, 0) for i in 0usize..100000usize { i as i64 }\n\
         \x20 println(\"{mix(s)}\")\n\
         \x20 0i32\n\
         }\n",
    )
    .unwrap();
    // The names of the pool's own functions, and of the C functions for files.
    let plain = tmp.path().join("plain.c");
    std::fs::write(
        &plain,
        "#include <stdlib.h>\n\
         long mix(long a) { return a + 1; }\n\
         long get(long a) { return a; }\n\
         void lock(void) { abort(); }\n\
         int open(const char *path, int flags, ...) { abort(); }\n\
         long read(int fd, void *to, unsigned long n) { abort(); }\n\
         int close(int fd) { abort(); }\n",
    )
    .unwrap();
    let (out, bin, _tmp) = build_and_run(&src, &[plain]);
    assert_eq!(out, "4999950001\n");
    assert_eq!(has_phase_threads(&bin), cfg!(target_os = "linux"));
    // A C function that only the Phase threads need.
    let taken = tmp.path().join("taken.c");
    std::fs::write(
        &taken,
        "#include <stdlib.h>\n\
         long mix(long a) { return a + 1; }\n\
         int sem_wait(void *s)\n{ abort(); }\n",
    )
    .unwrap();
    let (out, bin, _tmp) = build_and_run(&src, &[taken]);
    assert_eq!(out, "4999950001\n");
    assert!(!has_phase_threads(&bin));
}
