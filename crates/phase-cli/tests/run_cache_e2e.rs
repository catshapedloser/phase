//! Kept build outputs: a second build may only reuse what is still exactly right.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const HELLO: &str = "fn main() { println(\"hello\") }\n";

/// A scratch folder with its own cache, so tests never see each other's entries.
struct Bench {
    dir: tempfile::TempDir,
}

impl Bench {
    fn new() -> Self {
        let bench = Self { dir: tempfile::tempdir().unwrap() };
        fs::create_dir(bench.cache()).unwrap();
        bench
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn cache(&self) -> PathBuf {
        self.path("cache")
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, text).unwrap();
        path
    }

    fn phasec(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_phasec"));
        cmd.args(args)
            .current_dir(self.dir.path())
            .env("PHASE_RT_CACHE_DIR", self.cache())
            .env_remove("PHASE_NO_RT_CACHE")
            .env_remove("PHASE_RT_CACHE_MAX_BYTES");
        cmd
    }

    fn build(&self, args: &[&str]) -> Vec<u8> {
        let mut all = vec!["build", "hello.ph", "-o", "hello"];
        all.extend(args);
        ok(self.phasec(&all).output().unwrap());
        fs::read(self.path("hello")).unwrap()
    }

    fn entries(&self, ext: &str) -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = fs::read_dir(self.cache())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == ext))
            .collect();
        found.sort();
        found
    }

    fn only_entry(&self, ext: &str) -> PathBuf {
        let found = self.entries(ext);
        assert_eq!(found.len(), 1, "expected one .{ext} entry, found {found:?}");
        found[0].clone()
    }
}

fn ok(out: Output) -> String {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn sidecar(entry: &Path) -> PathBuf {
    entry.with_extension("sha256")
}

/// Puts `donor`'s contents under `entry`'s name with a sidecar that checks out. A build that
/// shows the donor's contents afterwards must have come from the cache.
fn plant(entry: &Path, donor: &Path) {
    let line = |path: &Path, name: &str| {
        let text = fs::read_to_string(sidecar(path)).unwrap();
        text.lines().find(|l| l.starts_with(name)).unwrap().to_string()
    };
    let planted = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        line(entry, "schema="),
        line(entry, "key="),
        line(entry, "target="),
        line(donor, "len="),
        line(donor, "sha256="),
    );
    fs::copy(donor, entry).unwrap();
    fs::write(sidecar(entry), planted).unwrap();
}

#[test]
fn runtime_object_is_built_once_and_checked_before_use() {
    let bench = Bench::new();
    bench.write("hello.ph", HELLO);
    let fresh = ok(bench.phasec(&["build", "hello.ph", "-o", "hello"]).env("PHASE_NO_RT_CACHE", "1").output().unwrap());
    assert_eq!(fresh, "");
    let fresh = fs::read(bench.path("hello")).unwrap();
    assert!(bench.entries("o").is_empty(), "the off switch must keep the folder empty");

    assert_eq!(bench.build(&[]), fresh);
    let entry = bench.only_entry("o");
    let good = fs::read(&entry).unwrap();
    assert_eq!(bench.build(&[]), fresh);
    assert_eq!(bench.only_entry("o"), entry);

    // Another level is another object, and planting it shows the entry is really what gets used.
    let other = Bench::new();
    other.write("hello.ph", HELLO);
    other.build(&["--opt-level", "0"]);
    plant(&entry, &other.only_entry("o"));
    assert_ne!(bench.build(&[]), fresh, "the second build did not use the kept object");

    // Damage is noticed and repaired.
    let mut bad = good.clone();
    let middle = bad.len() / 2;
    bad[middle] ^= 1;
    fs::write(&entry, &bad).unwrap();
    assert_eq!(bench.build(&[]), fresh);
    assert_eq!(fs::read(&entry).unwrap(), good);
    fs::write(&entry, &good[..middle]).unwrap();
    assert_eq!(bench.build(&[]), fresh);
}

const ECHO: &str = "fn main() -> i32 {
  for a in args() { println(\"arg {a}\") }
  for line in stdin_lines() { println(\"line {line}\") }
  eprintln(\"to stderr\")
  7
}
";

const LINKED: &str = "extern \"C\" { fn from_c(x: i32) -> i32; }
fn main() {
  let y = unsafe { from_c(1) }
  println(\"{y}\")
}
";

impl Bench {
    fn run(&self, args: &[&str]) -> String {
        let mut all = vec!["run"];
        all.extend(args);
        ok(self.phasec(&all).output().unwrap())
    }

    /// Runs `echo.ph` with words, input and an exit code of its own.
    fn run_echo(&self, off: bool) -> (Option<i32>, Vec<u8>, Vec<u8>) {
        use std::io::Write;
        use std::process::Stdio;
        let mut cmd = self.phasec(&["run", "echo.ph", "--", "a", "b c", "--sanitize"]);
        if off {
            cmd.env("PHASE_NO_RUN_CACHE", "1");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"one\ntwo\n").unwrap();
        let out = child.wait_with_output().unwrap();
        (out.status.code(), out.stdout, out.stderr)
    }
}

#[test]
fn an_unchanged_program_is_not_built_again() {
    let bench = Bench::new();
    bench.write("a.ph", "fn main() { println(\"first\") }\n");
    assert_eq!(bench.run(&["a.ph"]), "first\n");
    let entry = bench.only_entry("bin");

    let other = Bench::new();
    other.write("a.ph", "fn main() { println(\"other\") }\n");
    assert_eq!(other.run(&["a.ph"]), "other\n");
    plant(&entry, &other.only_entry("bin"));
    assert_eq!(bench.run(&["a.ph"]), "other\n", "the second run did not use the kept program");
    let off = bench.phasec(&["run", "a.ph"]).env("PHASE_NO_RUN_CACHE", "1").output().unwrap();
    assert_eq!(ok(off), "first\n");
    // Nor may a planted program run from a folder anybody could write to.
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(bench.cache(), fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(bench.run(&["a.ph"]), "first\n");
}

#[test]
fn watch_in_run_mode_keeps_its_program_too() {
    let watch = |bench: &Bench| {
        ok(bench.phasec(&["watch", "a.ph", "--mode", "run", "--once"]).output().unwrap())
    };
    let bench = Bench::new();
    bench.write("a.ph", "fn main() { println(\"first\") }\n");
    assert!(watch(&bench).starts_with("first\n"));
    let other = Bench::new();
    other.write("a.ph", "fn main() { println(\"other\") }\n");
    watch(&other);
    plant(&bench.only_entry("bin"), &other.only_entry("bin"));
    assert!(watch(&bench).starts_with("other\n"));
}

#[test]
fn a_program_that_needs_the_c_runtime_behaves_the_same_from_the_cache() {
    let bench = Bench::new();
    bench.write("echo.ph", ECHO);
    let fresh = bench.run_echo(true);
    assert_eq!(fresh.0, Some(7));
    assert_eq!(fresh.1, b"arg a\narg b c\narg --sanitize\nline one\nline two\n");
    assert!(bench.entries("bin").is_empty());
    assert_eq!(bench.run_echo(false), fresh);
    let entry = bench.only_entry("bin");
    // Every use refreshes the runtime object's time for eviction; that must not count as a change.
    assert_eq!(bench.run_echo(false), fresh);
    assert_eq!(bench.run_echo(false), fresh);
    assert_eq!(bench.only_entry("bin"), entry);
}

#[test]
fn any_change_builds_again() {
    let bench = Bench::new();
    bench.write("a.ph", "fn main() { println(\"1\") }\n");
    assert_eq!(bench.run(&["a.ph"]), "1\n");
    bench.write("a.ph", "fn main() { println(\"2\") }\n");
    assert_eq!(bench.run(&["a.ph"]), "2\n");
    bench.write("a.ph", "fn main() { println(\"1\") }\n");
    assert_eq!(bench.run(&["a.ph"]), "1\n");
    assert_eq!(bench.entries("bin").len(), 2, "going back to the old text finds the old program");
    bench.run(&["a.ph", "--opt-level", "0"]);
    assert_eq!(bench.entries("bin").len(), 3, "another level is another program");
    bench.phasec(&["run", "a.ph"]).env("LD_RUN_PATH", "/x").output().unwrap();
    assert_eq!(bench.entries("bin").len(), 4, "the linker reads LD_RUN_PATH");
    // Not every machine has the sanitizer libraries, so the answer itself is not looked at.
    bench.phasec(&["run", "a.ph", "--sanitize"]).output().unwrap();
    assert_eq!(bench.entries("bin").len(), 4, "checked builds are never kept");
}

#[test]
fn an_edited_import_builds_again() {
    let bench = Bench::new();
    let std_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../std");
    ok(Command::new("cp").arg("-r").arg(&std_dir).arg(bench.path("std")).output().unwrap());
    bench.write("a.ph", "use std::greet::{word}\nfn main() { println(\"{word()}\") }\n");
    for n in ["1", "2", "1"] {
        bench.write("std/greet.ph", &format!("pub fn word() -> i64 {{ {n} }}\n"));
        assert_eq!(bench.run(&["a.ph"]), format!("{n}\n"));
        assert_eq!(bench.run(&["a.ph"]), format!("{n}\n"));
    }
    // The runtime that is compiled in counts too, though no program names it.
    let rt = bench.path("std/core/rt_abi.ph");
    let before = bench.entries("bin").len();
    let text = fs::read_to_string(&rt).unwrap() + "\npub fn phase_test_extra() -> i64 { 1 }\n";
    fs::write(&rt, text).unwrap();
    let out = bench.phasec(&["run", "a.ph"]).env("PHASE_STD_DIR", bench.path("std")).output();
    assert_eq!(ok(out.unwrap()), "1\n");
    assert_eq!(bench.entries("bin").len(), before + 1);
}

#[test]
fn an_edited_c_file_or_header_builds_again() {
    let bench = Bench::new();
    bench.write("a.ph", LINKED);
    let args = ["a.ph", "--link-c", "l.c"];
    let c = "#include \"n.h\"\nint from_c(int x) { return x + N; }\n";
    bench.write("l.c", c);
    for (header, answer) in [("#define N 4\n", "5\n"), ("#define N 5\n", "6\n"), ("#define N 4\n", "5\n")] {
        bench.write("n.h", header);
        assert_eq!(bench.run(&args), answer);
        assert_eq!(bench.run(&args), answer);
    }
    assert_eq!(bench.entries("bin").len(), 2);
    bench.write("l.c", "int from_c(int x) { return x + 9; }\n");
    assert_eq!(bench.run(&args), "10\n");

    // Assembly can read a file that no include shows, so this program is never kept.
    let kept = bench.entries("bin").len();
    bench.write(
        "l.c",
        "asm(\".pushsection .rodata\\nraw: .incbin \\\"raw.txt\\\"\\n.popsection\");\n\
         extern const char raw[] __attribute__((visibility(\"hidden\")));\n\
         int from_c(int x) { return raw[0] - '0'; }\n",
    );
    for n in ["3", "4"] {
        bench.write("raw.txt", n);
        assert_eq!(bench.run(&args), format!("{n}\n"));
    }
    assert_eq!(bench.entries("bin").len(), kept);
}

#[test]
fn damaged_entries_and_unusable_folders_fall_back_quietly() {
    let bench = Bench::new();
    bench.write("a.ph", HELLO);
    bench.run(&["a.ph"]);
    let entry = bench.only_entry("bin");
    let good = fs::read(&entry).unwrap();
    let mut flipped = good.clone();
    flipped[good.len() / 2] ^= 1;
    for bad in [&flipped[..], &good[..good.len() / 2], b"", b"#!/bin/sh\necho no\n"] {
        fs::write(&entry, bad).unwrap();
        assert_eq!(bench.run(&["a.ph"]), "hello\n");
        assert_eq!(fs::read(&entry).unwrap(), good, "the entry was not repaired");
    }
    fs::remove_file(sidecar(&entry)).unwrap();
    assert_eq!(bench.run(&["a.ph"]), "hello\n");

    bench.write("not_a_folder", "");
    for dir in ["not_a_folder", "not_a_folder/below", "/proc/no_such_place"] {
        let out = bench.phasec(&["run", "a.ph"]).env("PHASE_RT_CACHE_DIR", dir).output().unwrap();
        assert_eq!((out.stdout.as_slice(), out.stderr.as_slice()), (&b"hello\n"[..], &b""[..]));
    }
    // A budget too small for anything still runs the program.
    let out = bench.phasec(&["run", "a.ph"]).env("PHASE_RT_CACHE_MAX_BYTES", "100").output();
    assert_eq!(ok(out.unwrap()), "hello\n");
}

#[test]
fn runs_at_the_same_time_do_not_disturb_each_other() {
    let bench = Bench::new();
    for i in 0..3 {
        bench.write(&format!("p{i}.ph"), &format!("fn main() {{ println(\"{i}\") }}\n"));
    }
    std::thread::scope(|s| {
        for worker in 0..6 {
            let bench = &bench;
            s.spawn(move || {
                for turn in 0..6 {
                    let i = (worker + turn) % 3;
                    // Half the workers keep room for one program only, so entries come and go.
                    let mut cmd = bench.phasec(&["run", &format!("p{i}.ph")]);
                    if worker % 2 == 0 {
                        cmd.env("PHASE_RT_CACHE_MAX_BYTES", "60000");
                    }
                    let out = cmd.output().unwrap();
                    assert_eq!(ok(out), format!("{i}\n"));
                }
            });
        }
    });
    let leftovers = fs::read_dir(bench.cache())
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains(".tmp"))
        .count();
    assert_eq!(leftovers, 0);
}

#[test]
fn kept_programs_stay_within_the_size_limit_and_the_oldest_go_first() {
    let bench = Bench::new();
    const LIMIT: u64 = 60_000; // the runtime object and two small programs
    for i in 0..6 {
        bench.write("a.ph", &format!("fn main() {{ println(\"{i}\") }}\n"));
        let before = bench.entries("bin");
        let out = bench.phasec(&["run", "a.ph"]).env("PHASE_RT_CACHE_MAX_BYTES", LIMIT.to_string()).output();
        assert_eq!(ok(out.unwrap()), format!("{i}\n"));
        let after = bench.entries("bin");
        assert_eq!(after.iter().filter(|p| !before.contains(p)).count(), 1, "the newest must stay");
        let total: u64 = fs::read_dir(bench.cache()).unwrap().map(|e| e.unwrap().metadata().unwrap().len()).sum();
        assert!(total <= LIMIT, "{total} bytes kept");
    }
}
