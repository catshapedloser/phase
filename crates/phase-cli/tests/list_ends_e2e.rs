//! Safe code never reaches outside a list. The compiler leaves a check out when its number ranges say
//! the index fits, so each program in `tests/safety/stops/range_*.ph` once gave it a wrong range.
//! All of them stop at every optimization level: what LLVM does with a missing check differs by level.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

fn phasec(dir: &Path, args: &[&str]) -> String {
    let done = Command::new(env!("CARGO_BIN_EXE_phasec")).args(args).current_dir(dir).output().unwrap();
    let said = format!("{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
    if done.status.success() { String::new() } else { format!("didn't build: {said}") }
}

#[test]
fn wrong_ranges_stop_at_every_level() {
    let list = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/safety/stops");
    let mut todo: Vec<(PathBuf, &str)> = Vec::new();
    for f in fs::read_dir(list).unwrap() {
        let f = f.unwrap().path().canonicalize().unwrap();
        if f.file_name().unwrap().to_string_lossy().starts_with("range_") {
            todo.extend(["0", "1", "2", "3"].map(|level| (f.clone(), level)));
        }
    }
    assert!(todo.len() >= 4 * 61, "only {} found", todo.len());
    let (todo, bad) = (Mutex::new(todo), Mutex::new(Vec::new()));
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(2, |n| n.get()) {
            s.spawn(|| loop {
                let Some((file, level)) = todo.lock().unwrap().pop() else { break };
                let src = fs::read_to_string(&file).unwrap();
                let why = src.lines().next().unwrap().strip_prefix("// stops: ").unwrap();
                let dir = tempfile::tempdir().unwrap();
                let mut said = phasec(dir.path(), &["build", file.to_str().unwrap(), "-o", "p", "--opt-level", level]);
                if said.is_empty() {
                    let out = Command::new(dir.path().join("p")).output().unwrap();
                    said = String::from_utf8_lossy(&out.stderr).into_owned();
                    if !out.status.success() && said.contains(why) {
                        continue;
                    }
                }
                bad.lock().unwrap().push(format!("{} at level {level}: {said}", file.display()));
            });
        }
    });
    let bad = bad.into_inner().unwrap();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The checks above must not come back everywhere: code whose index plainly fits still has none.
#[test]
fn an_index_that_fits_has_no_check() {
    let checks = |body: &str| {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("p.ph"), format!("{body}\nfn main() {{}}\n")).unwrap();
        let said = phasec(dir.path(), &["emit-ir", "p.ph", "--out", "p.ll"]);
        assert!(said.is_empty(), "{said}");
        let ir = fs::read_to_string(dir.path().join("p.ll")).unwrap();
        let f = ir.split("\ndefine ").find(|d| d.lines().next().is_some_and(|l| l.contains("@f("))).unwrap();
        f.matches("@phase_trap(").count()
    };
    let fits = [
        // A loop over a list, and one with a number for its end.
        "#noinline\nfn f(a: &[u8], b: &mut [u8]) requires a.len == b.len {\n    for i in 0..a.len { b[i] = a[i] }\n}",
        "#noinline\nfn f(a: &[u8; 64]) -> u8 {\n    let mut x: u8 = 0\n    for i in 0..64 { x = x ^ a[i] }\n    return x\n}",
        // The new `x` fits because of what was known about the old one.
        "#noinline\nfn f(x: u64, t: &[u64; 16]) -> u64 {\n    let x: u8 = (x & 15) as u8\n    return t[x as usize]\n}",
        // A `&mut` that is over when the call is.
        "#noinline\nfn set(p: &mut u64) { *p = 3 }\n#noinline\nfn f(c: u64, t: &[u64; 16]) -> u64 {\n    let mut x: u64 = 0\n    set(&mut x)\n    if x < 16 { return t[x] }\n    return 0\n}",
        // What was known before a branch, or holds on every way out of it, is still known after it.
        "#noinline\nfn f(k: u64, s: &[u64]) -> u64 {\n    if s.len < 8 { return 0 }\n    let mut z: u64 = 0\n    if k > 3 { z = 1 }\n    return s[k % 8] ^ z\n}",
        "#noinline\nfn f(c: bool, k: u64, s: &[u64]) -> u64 {\n    let mut z: u64 = 0\n    if c { assert(s.len >= 8)\n        z = 1 } else if s.len < 9 { return 1 }\n    return s[k % 8] ^ z\n}",
        // A signed counter against an unsigned length is compared exactly.
        "#noinline\nfn f(i: i64, t: &[u64]) -> u64 {\n    if i >= 0 { if i < t.len { return t[i as usize] } }\n    return 0\n}",
    ];
    for body in fits {
        // `requires` and `assert` have a stop of their own.
        let own = body.matches("requires").count() + body.matches("assert(").count();
        assert_eq!(checks(body), own, "{body}");
    }
}
