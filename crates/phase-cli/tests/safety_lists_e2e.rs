//! What Phase must refuse, stop or get right: the programs in `tests/safety`.
//!
//! The first line of a program says what has to happen:
//! - `refused/`: `// refused: E_CODE`. `phasec check` says no, with that code.
//! - `stops/`: `// stops: words`. It builds, then stops itself with those words.
//! - `prints/`: `// prints: words`. It builds and prints exactly that.
//!
//! `known.txt` names the programs the compiler still gets wrong, and how wrong. This test fails when
//! one does worse than its line there, and also when one does better, so the list only gets shorter.
//! After a fix, `scripts/safety_lists.sh update` writes the shorter list. It never writes a worse one.
//! A line that ends in `linux` or `macos` is about that system only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// How each kind of program can go, from worst to right.
const REFUSED: &[&str] = &["let-in", "fails-late", "other-reason", "right"];
const STOPS: &[&str] = &["runs-on", "refused", "other-stop", "right"];
const PRINTS: &[&str] = &["wrong", "refused", "right"];

/// Codes that name the same rule.
const SAME: &[&[&str]] =
    &[&["E_REGION_ESCAPE", "E_USE_AFTER_FREE"], &["E_BORROW_ALIAS", "E_IMMUT_BORROW", "E_PAR_ALIAS"]];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn ways(kind: &str) -> &'static [&'static str] {
    match kind {
        "refused" => REFUSED,
        "stops" => STOPS,
        _ => PRINTS,
    }
}

fn rank(name: &str, way: &str) -> usize {
    let kind = name.split('/').next().unwrap();
    ways(kind).iter().position(|w| *w == way).unwrap_or_else(|| panic!("{name}: no such word: {way}"))
}

/// Persistent directory for compiled `phase_rt.c` objects across runs.
/// Sound because `crates/phase-cli/src/rt_cache.rs` (`compute_cache_key`) content-hashes
/// all `runtime/` source bytes, compiler binary identity, flags, target, and schema version,
/// and validates sidecar SHA-256 checksums before reusing any cached object.
static CACHE: OnceLock<PathBuf> = OnceLock::new();

fn persistent_rt_cache_dir() -> PathBuf {
    let exe = Path::new(env!("CARGO_BIN_EXE_phasec"));
    // Place next to the build profile dir (`<target>/release/phasec` -> `<target>/safety-lists-rt-cache`)
    // so separate target dirs stay isolated while repeated runs reuse compiled `phase_rt.o`.
    let dir = exe
        .parent()
        .and_then(Path::parent)
        .map_or_else(
            || std::env::temp_dir().join("phase-safety-lists-rt-cache"),
            |target_dir| target_dir.join("safety-lists-rt-cache"),
        );
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Runs a command for at most `secs`. Gives its exit (None: it hung), what it printed, and its errors.
fn run(cmd: &mut Command, dir: &Path, secs: u64) -> (Option<bool>, String, String) {
    let (o, e) = (dir.join("out.txt"), dir.join("err.txt"));
    let mut child = cmd
        .env("TMPDIR", dir)
        .current_dir(root())
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&o).unwrap())
        .stderr(std::fs::File::create(&e).unwrap())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(secs);
    let ok = loop {
        match child.try_wait().unwrap() {
            Some(s) => break Some(s.success()),
            None if Instant::now() > end => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            None => std::thread::sleep(Duration::from_millis(3)),
        }
    };
    let read = |p: &Path| String::from_utf8_lossy(&std::fs::read(p).unwrap()).into_owned();
    (ok, read(&o), read(&e))
}

/// phasec, with room for the deep calls of a build without optimization. It uses this tree's
/// library and runtime, whatever the caller's settings point to.
fn phasec() -> Command {
    let exe = env!("CARGO_BIN_EXE_phasec");
    let mut c = if !cfg!(debug_assertions) || cfg!(windows) {
        Command::new(exe)
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", "ulimit -s 65520; exec \"$0\" \"$@\"", exe]);
        c
    };
    for (name, _) in std::env::vars_os().filter(|(n, _)| n.to_string_lossy().starts_with("PHASE")) {
        c.env_remove(name);
    }
    c.env("PHASE_RT_CACHE_DIR", CACHE.get_or_init(persistent_rt_cache_dir).as_path());
    c
}

/// A compiler that falls over hasn't refused anything.
fn fell_over(said: &str) -> bool {
    said.contains("panicked at") || said.contains("has overflowed its stack")
}

fn same_words(a: &str, b: &str) -> bool {
    a.split_whitespace().eq(b.split_whitespace())
}

/// How one program goes, and what was seen.
fn judge(name: &str) -> (&'static str, String) {
    let file = root().join("tests/safety").join(name);
    let src = std::fs::read_to_string(&file).unwrap();
    let kind = name.split('/').next().unwrap();
    let head = src.lines().next().unwrap_or("");
    let want = head
        .strip_prefix(&format!("// {kind}:"))
        .unwrap_or_else(|| panic!("{name} has to start with `// {kind}: ...`"))
        .trim();
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let exe = dir.join("program");
    if kind == "refused" {
        let (ok, out, err) = run(phasec().arg("check").arg(&file), dir, 60);
        let said = out + &err;
        match ok {
            None => return ("fails-late", "the check hung".into()),
            Some(false) if fell_over(&said) || said.trim().is_empty() => {
                return ("fails-late", format!("the check fell over: {}", first_line(&said)));
            }
            // A no from `check` is worth nothing when `build` doesn't ask.
            Some(false) if run(phasec().arg("build").arg(&file).arg("-o").arg(&exe), dir, 120).0 == Some(true) => {
                return ("let-in", "`check` says no and `build` builds it".into());
            }
            Some(false) => {
                let codes = SAME.iter().find(|s| s.contains(&want)).copied();
                let right = said.contains(&format!("[{want}]"))
                    || codes.is_some_and(|s| s.iter().any(|c| said.contains(&format!("[{c}]"))));
                return (if right { "right" } else { "other-reason" }, first_line(&said));
            }
            Some(true) => {}
        }
    }
    let (ok, out, err) =
        run(phasec().arg("build").arg(&file).arg("-o").arg(&exe), dir, 120);
    if ok != Some(true) || !exe.exists() {
        return (if kind == "refused" { "fails-late" } else { "refused" }, first_line(&(out + &err)));
    }
    if kind == "refused" {
        return ("let-in", "it was built".into());
    }
    if kind == "stops" {
        if let Some(range) = src.lines().nth(1).and_then(|l| l.strip_prefix("// args:")).map(str::trim) {
            if let Some((lo, hi)) = range.split_once("..") {
                if let (Ok(lo), Ok(hi)) = (lo.trim().parse::<i64>(), hi.trim().parse::<i64>()) {
                    for a in lo..=hi {
                        let (ok, out, err) = run(Command::new(&exe).arg(a.to_string()), dir, 20);
                        if ok == Some(false) && err.contains(want) {
                            continue;
                        }
                        if ok == Some(false) {
                            return ("other-stop", format!("arg {a}: {}", first_line(&err)));
                        }
                        return ("runs-on", format!("arg {a} printed {:?}", first_line(&out)));
                    }
                    return ("right", String::new());
                }
            }
        }
    }
    let (ok, out, err) = run(&mut Command::new(&exe), dir, 20);
    match kind {
        "stops" if ok == Some(false) && err.contains(want) => ("right", String::new()),
        "stops" if ok == Some(false) => ("other-stop", first_line(&err)),
        "stops" => ("runs-on", format!("printed {:?}", first_line(&out))),
        _ if ok == Some(true) && same_words(&out, want) => ("right", String::new()),
        _ => {
            let end = if ok == Some(true) { "" } else { ", and didn't end well" };
            ("wrong", format!("printed {:?}{end}", out.chars().take(80).collect::<String>()))
        }
    }
}

fn first_line(s: &str) -> String {
    s.lines().find(|l| !l.trim().is_empty()).unwrap_or("").chars().take(140).collect()
}

#[test]
fn safety_lists_hold() {
    let dir = root().join("tests/safety");
    let known_file = dir.join("known.txt");
    let mut names = Vec::new();
    for kind in ["refused", "stops", "prints"] {
        for f in std::fs::read_dir(dir.join(kind)).unwrap() {
            let f = f.unwrap().file_name().into_string().unwrap();
            if f.ends_with(".ph") {
                names.push(format!("{kind}/{f}"));
            }
        }
    }
    names.sort();
    let (mut known, mut elsewhere) = (BTreeMap::new(), Vec::new());
    let list = std::fs::read_to_string(&known_file).unwrap();
    for l in list.lines() {
        if l.starts_with('#') || l.trim().is_empty() {
            continue;
        }
        let (name, way, only) = match l.split(' ').collect::<Vec<_>>()[..] {
            [name, way] => (name, way, None),
            [name, way, os @ ("linux" | "macos")] => (name, way, Some(os)),
            _ => panic!("known.txt: {l}"),
        };
        if only.is_some_and(|os| os != std::env::consts::OS) {
            elsewhere.push((name.to_string(), l.to_string()));
        } else if known.insert(name.to_string(), (way.to_string(), only)).is_some() {
            panic!("known.txt names {name} twice");
        }
    }

    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(8);
    let went: BTreeMap<&str, (&str, String)> = std::thread::scope(|s| {
        let work: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    while let Some(n) = names.get(next.fetch_add(1, Ordering::Relaxed)) {
                        mine.push((n.as_str(), judge(n)));
                    }
                    mine
                })
            })
            .collect();
        work.into_iter().flat_map(|w| w.join().unwrap()).collect()
    });

    let (mut worse, mut better) = (Vec::new(), Vec::new());
    for (name, (way, saw)) in &went {
        let was = known.get(*name).map_or("right", |w| w.0.as_str());
        let line = format!("  {name}: {was} before, {way} now. {saw}");
        match rank(name, way).cmp(&rank(name, was)) {
            std::cmp::Ordering::Less => worse.push(line),
            std::cmp::Ordering::Greater => better.push(line),
            std::cmp::Ordering::Equal => {}
        }
    }
    let gone: Vec<&String> = known.keys().chain(elsewhere.iter().map(|e| &e.0)).filter(|n| !went.contains_key(n.as_str())).collect();
    assert!(gone.is_empty(), "known.txt names programs that aren't there: {gone:?}");
    for kind in ["refused", "stops", "prints"] {
        let count = |way: &str| {
            went.iter().filter(|(n, w)| n.starts_with(&format!("{kind}/")) && w.0 == way).count()
        };
        let line: Vec<String> = ways(kind).iter().rev().map(|w| format!("{} {w}", count(w))).collect();
        println!("{kind}: {}", line.join(", "));
    }
    if !worse.is_empty() && !better.is_empty() {
        println!("{} programs do better:\n{}", better.len(), better.join("\n"));
    }
    assert!(
        worse.is_empty(),
        "{} programs do worse than before. The compiler has to be fixed, not the list:\n{}",
        worse.len(),
        worse.join("\n")
    );
    if std::env::var("SAFETY_LISTS").is_ok_and(|v| v == "update") {
        let mut text = String::from(
            "# Programs the compiler still gets wrong, and how. See crates/phase-cli/tests/safety_lists_e2e.rs.\n\
             # Written by `scripts/safety_lists.sh update`. A line may leave or get better, never worse.\n",
        );
        let mut lines: Vec<String> = elsewhere.into_iter().map(|e| e.1).collect();
        for (name, (way, _)) in went.iter().filter(|(_, w)| w.0 != "right") {
            let only = known.get(*name).and_then(|w| w.1).map_or(String::new(), |os| format!(" {os}"));
            lines.push(format!("{name} {way}{only}"));
        }
        lines.sort();
        text += &(lines.join("\n") + "\n");
        std::fs::write(&known_file, text).unwrap();
        return;
    }
    assert!(
        better.is_empty(),
        "{} programs do better now. Run `scripts/safety_lists.sh update` and commit the shorter list:\n{}",
        better.len(),
        better.join("\n")
    );
}
