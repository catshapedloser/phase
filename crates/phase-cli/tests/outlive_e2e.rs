//! No program may use text, bytes or a reference after the memory behind it was freed.
//! Every file in `outlive/refused` built and read freed memory before the check existed
//! (issue 256), or stopped later in the build. Every file in `outlive/accepted` is safe.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn programs(kind: &str) -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/outlive").join(kind);
    let mut v: Vec<PathBuf> =
        std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
    v.sort();
    assert!(!v.is_empty(), "programs are missing from {}", dir.display());
    v
}

#[test]
fn views_of_freed_memory_are_refused() {
    let mut wrong = Vec::new();
    for p in programs("refused") {
        let out = Command::new(env!("CARGO_BIN_EXE_phasec")).arg("check").arg(&p).output().unwrap();
        let said = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
        if out.status.success() || !said.contains("E_USE_AFTER_FREE") {
            wrong.push(format!("{}: {said}", p.display()));
        }
    }
    assert!(wrong.is_empty(), "accepted, or refused for another reason:\n{}", wrong.join("\n"));
}

#[test]
fn views_of_live_memory_still_run() {
    let mut wrong = Vec::new();
    for p in programs("accepted") {
        let src = std::fs::read_to_string(&p).unwrap();
        let want = src.lines().next().unwrap().strip_prefix("// prints: ").unwrap().to_string();
        let mut child = Command::new(env!("CARGO_BIN_EXE_phasec"))
            .arg("run")
            .arg(&p)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(b"Hello There\nlong second line\n");
        let out = child.wait_with_output().unwrap();
        let got = String::from_utf8_lossy(&out.stdout).trim_end().replace('\n', "|");
        if !out.status.success() || got != want {
            wrong.push(format!("{}: {got} {}", p.display(), String::from_utf8_lossy(&out.stderr)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `outlive/made/make.ph` writes about 2,300 programs: every way it knows to hold a view,
/// times every way it knows to free what the view looks at, and safe twins of each.
/// Each was built and run under the address sanitizer when it was added.
#[test]
fn made_programs_are_judged_right() {
    let make = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/outlive/made/make.ph");
    let out = Command::new(env!("CARGO_BIN_EXE_phasec")).arg("run").arg(&make).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    let made: Vec<(&str, &str)> =
        text.split("//// ").skip(1).map(|p| p.split_once('\n').unwrap()).collect();
    assert!(made.len() > 2000, "only {} programs were made", made.len());
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let judge = |(name, src): &(&str, &str)| -> (bool, Option<String>) {
        let file = dir.join(format!("{}.ph", name.replace(' ', "_")));
        std::fs::write(&file, src).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_phasec")).arg("check").arg(&file).output();
        let out = out.unwrap();
        let said = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
        let ok = out.status.success();
        let bad = name.starts_with("refused");
        // Another check may refuse a program first. That is never wrong for a bad one.
        let wrong = if bad { ok } else { said.contains("E_USE_AFTER_FREE") };
        (ok || said.contains("E_USE_AFTER_FREE"), wrong.then(|| format!("{name}: {said}")))
    };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let judged: Vec<(bool, Option<String>)> = std::thread::scope(|s| {
        let parts: Vec<_> = made
            .chunks(made.len().div_ceil(threads))
            .map(|c| s.spawn(move || c.iter().map(judge).collect::<Vec<_>>()))
            .collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    });
    let wrong: Vec<&String> = judged.iter().filter_map(|j| j.1.as_ref()).collect();
    assert!(wrong.is_empty(), "{} are judged wrong, such as:\n{}", wrong.len(), wrong[0]);
    let reached = judged.iter().filter(|j| j.0).count();
    assert!(reached > 2000, "only {reached} programs got as far as this check");
}

/// `outlive/open/accepted` is what the check still gets wrong: safe, and refused. The first
/// line says why. When one of them is judged right, this fails, and the file moves up to its
/// own folder. Nothing is known that reads freed memory and is accepted.
#[test]
fn open_list_is_up_to_date() {
    let mut fixed = Vec::new();
    for p in programs("open/accepted") {
        let out = Command::new(env!("CARGO_BIN_EXE_phasec")).arg("check").arg(&p).output();
        if out.unwrap().status.success() {
            fixed.push(p.display().to_string());
        }
    }
    assert!(fixed.is_empty(), "judged right now, so move them:\n{}", fixed.join("\n"));
}
