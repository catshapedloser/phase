//! What a first-time user does: follow docs/START_HERE.md, ask, open, save, test and watch.
//! Also holds the programs that once gave a newcomer a wrong answer without saying so.
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PHASEC: &str = env!("CARGO_BIN_EXE_phasec");

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("repo")
}

fn exec(program: &Path, args: &[&str], dir: &Path, typed: &str) -> Output {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start");
    // A program that never reads may have closed its end already, and that's fine.
    let _ = child.stdin.take().expect("stdin").write_all(typed.as_bytes());
    child.wait_with_output().expect("wait")
}

fn phasec(args: &[&str], dir: &Path, typed: &str) -> Output {
    exec(Path::new(PHASEC), args, dir, typed)
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn run_src(src: &str, dir: &Path, typed: &str) -> Output {
    fs::write(dir.join("p.ph"), src).expect("write p.ph");
    phasec(&["run", "p.ph"], dir, typed)
}

fn build_app(rel: &str, dir: &Path) -> PathBuf {
    let bin = dir.join("app");
    let o = phasec(&["build", repo().join(rel).to_str().unwrap(), "-o", bin.to_str().unwrap()], dir, "");
    assert!(o.status.success(), "{rel}: {}", err(&o));
    bin
}

/// The text of one top level function, so a test can use it without the window around it.
fn lift_fn(src: &str, name: &str) -> String {
    let start = src.find(&format!("fn {name}(")).expect(name);
    let end = start + src[start..].find("\n}\n").expect("end of fn") + 3;
    src[start..end].to_string()
}

#[test]
fn every_program_in_the_guide_says_what_the_guide_says() {
    let guide = fs::read_to_string(repo().join("docs/START_HERE.md")).expect("guide");
    let start = repo().join("docs/start");
    let dir = tempfile::tempdir().expect("tempdir");
    for file in ["poem.txt", "contacts.txt"] {
        fs::copy(start.join(file), dir.path().join(file)).expect(file);
    }

    let mut current: Option<String> = None;
    let mut ran = 0;
    for block in guide.split("\n```").skip(1).step_by(2) {
        let (tag, body) = block.split_once('\n').expect("block");
        if let Some(name) = tag.strip_prefix("rust ") {
            let file = fs::read_to_string(start.join(name)).expect(name);
            assert_eq!(body.trim_end(), file.trim_end(), "the page and {name} differ");
            fs::write(dir.path().join(name), file).expect("copy");
            current = Some(name.to_string());
        } else if tag.starts_with("text") {
            let name = current.as_deref().expect("a program before its output");
            // The page shows what was typed. The program's own output doesn't hold it.
            let mut want = format!("{body}\n");
            let mut typed = String::new();
            let mut from = 0;
            for answer in tag.strip_prefix("text typed: ").map(|t| t.split(", ")).into_iter().flatten() {
                let line = format!("{answer}\n");
                let at = from + want[from..].find(&line).expect("typed answer on the page");
                want.replace_range(at..at + line.len(), "");
                from = at;
                typed.push_str(&line);
            }
            let o = phasec(&["run", name], dir.path(), &typed);
            assert!(o.status.success(), "{name}: {}", err(&o));
            assert_eq!(out(&o), want, "{name}");
            ran += 1;
        }
    }
    assert_eq!(ran, 11, "every sample on the page is run");
}

#[test]
fn a_missing_file_or_answer_stops_the_program_and_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cases = [
        ("let t = read_file(\"nope.txt\")\nprintln(\"{t.len}\")\n", "can't open nope.txt"),
        ("save_file(\"no/such/place.txt\", &trim(&stdin()))\nprintln(\"saved\")\n", "can't save no/such/place.txt"),
        ("while true {\n  let a = ask(\"> \")\n  println(\"[{a}]\")\n}\n", "nobody answered"),
    ];
    for (src, want) in cases {
        let o = run_src(src, dir.path(), "one\r\ntwo");
        assert!(!o.status.success(), "{src}");
        assert!(err(&o).contains(want), "{src}: {}", err(&o));
        assert!(!out(&o).contains("saved"));
    }
    assert!(out(&run_src(cases[2].0, dir.path(), "one\r\ntwo")).starts_with("> [one]\n> [two]\n"));
}

#[test]
fn stdin_and_the_word_count_example_answer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let o = run_src("fn main() {\n  let t = stdin()\n  println(\"{t.len}\")\n}\n", dir.path(), "abc\n");
    assert_eq!((o.status.code(), out(&o).as_str()), (Some(0), "4\n"), "{}", err(&o));
    let example = repo().join("tests/found/05_word_freq_top5.ph");
    let o = phasec(&["run", example.to_str().unwrap()], dir.path(), "z b b y a a b c d\n");
    assert_eq!(out(&o), "b 3\na 2\nc 1\nd 1\ny 1\n", "{}", err(&o));
}

#[test]
fn one_letter_of_text_can_be_read_but_not_changed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let o = run_src(
        "fn total(xs: &[u8]) -> i64 {\n  let mut t = 0\n  for i in 0..xs.len() { t += xs[i] as i64 }\n  t\n}\nfn main() {\n  let s = \"abc\"\n  println(\"{s[1]} {total(s.as_bytes())}\")\n}\n",
        dir.path(),
        "",
    );
    assert_eq!(out(&o), "98 294\n", "{}", err(&o));
    let o = run_src("fn main() {\n  let s = \"abc\"\n  let i = 7\n  println(\"{s[i]}\")\n}\n", dir.path(), "");
    assert!(!o.status.success() && err(&o).contains("index out of bounds"), "{}", err(&o));
    for bad in ["let mut s = \"abc\"\n  s[0] = 65", "let s = \"abc\"\n  let mut b = s.as_bytes()\n  b[0] = 65"] {
        fs::write(dir.path().join("p.ph"), format!("fn main() {{\n  {bad}\n}}\n")).expect("write");
        let o = phasec(&["check", "p.ph"], dir.path(), "");
        assert!(!o.status.success(), "{bad} was accepted");
    }
}

#[test]
fn phasec_test_runs_tests_on_this_machine() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("t.ph"), "#test\nfn good() {\n  assert(1 + 1 == 2)\n}\n#test\nfn bad() {\n  assert(1 + 1 == 3)\n}\n").expect("write");
    let said = out(&phasec(&["test", "t.ph"], dir.path(), ""));
    assert!(said.contains("1 passed, 1 failed, 2 total"), "{said}");
}

#[test]
fn watch_never_repeats_an_answer_from_another_compiler() {
    let dir = tempfile::tempdir().expect("tempdir");
    let work = dir.path().join("work");
    fs::create_dir(&work).expect("mkdir");
    fs::write(work.join("p.ph"), "fn half(n: i64) -> i64 requires n >= 0 {\n  n / 2\n}\nfn main() {\n  print_i64(half(6))\n}\n").expect("write");
    // The same compiler with one byte on the end stands in for a newer one: it runs, but it isn't
    // the program that gave the saved answer. Only where a changed program may still start.
    let other = dir.path().join("phasec-other");
    fs::copy(PHASEC, &other).expect("copy phasec");
    fs::OpenOptions::new().append(true).open(&other).and_then(|mut f| f.write_all(b"x")).expect("change phasec");

    let args = ["watch", "--once", "--mode", "verify", "work"];
    let look = |compiler: &Path| out(&exec(compiler, &args, dir.path(), ""));
    let me = Path::new(PHASEC);
    assert!(look(me).contains("rechecked=1, cached=0"));
    assert!(look(me).contains("rechecked=0, cached=1"), "the same compiler still reuses its answers");
    if cfg!(target_os = "linux") {
        assert!(look(&other).contains("rechecked=1, cached=0"), "another compiler has to look for itself");
    }
}

#[test]
fn watch_runs_the_tests_again_when_only_a_data_file_changed() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("t.ph"), "#test\nfn has_three_letters() {\n  assert(file_size_bytes(\"data.txt\") == 3)\n}\n").expect("write");
    let look = || phasec(&["watch", "--once", "--mode", "test", "."], dir.path(), "");
    fs::write(dir.path().join("data.txt"), "abc").expect("write");
    assert!(look().status.success());
    fs::write(dir.path().join("data.txt"), "abcd").expect("write");
    assert!(!look().status.success(), "an old pass was repeated");
}

#[test]
fn awk_powers_are_right() {
    let dir = tempfile::tempdir().expect("tempdir");
    let awk = build_app("apps/phase_awk/phase_awk.ph", dir.path());
    let prog = "BEGIN{print 2^100/2^90; printf \"%.6g %.6g %.6g %.15g\\n\", 2^65, 10^100, 10^-70, 2^0.5; print (-2)^3, 0^0}";
    let o = exec(&awk, &[prog], dir.path(), "");
    assert_eq!(out(&o), "1024\n3.68935e+19 1e+100 1e-70 1.4142135623731\n-8 1\n", "{}", err(&o));
}

#[test]
fn seq_with_a_whole_step_prints_what_it_always_printed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seq = build_app("apps/phase_seq/phase_seq.ph", dir.path());
    let say = |args: &[&str]| out(&exec(&seq, args, dir.path(), ""));
    assert_eq!(say(&["3", "-2", "-3"]), "3\n1\n-1\n-3\n");
    assert_eq!(say(&["999998", "7", "1000015"]), "999998\n1.00000e+06\n1.00001e+06\n");
    assert_eq!(say(&["9999990", "5", "9999999"]), "9.99999e+06\n1e+07\n");
    // `-f %g` takes the general path, so it has to agree with the quick one.
    for args in [["1", "3", "20000"], ["-1000100", "9", "-999000"], ["1000500", "-3", "990000"]] {
        assert_eq!(say(&args), say(&["-f", "%g", args[0], args[1], args[2]]), "{args:?}");
    }
}

#[test]
fn stop_prints_why_ends_the_program_and_verify_names_who_can_reach_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = "fn pick(n: i64) -> i64 {\n  match n {\n    1 => 10,\n    _ => stop(\"no number {n}\")\n  }\n}\nfn twice(n: i64) -> i64 { pick(n) * 2 }\nfn calm(n: i64) -> i64 { n }\nfn main() {\n  println(\"{twice(1)} {calm(1)}\")\n  println(\"{twice(7)}\")\n  println(\"after\")\n}\n";
    let o = run_src(src, dir.path(), "");
    assert_eq!((o.status.code(), out(&o).as_str()), (Some(1), "20 1\n"), "{}", err(&o));
    assert!(err(&o).contains("no number 7"), "{}", err(&o));

    let o = phasec(&["verify", "p.ph"], dir.path(), "");
    assert!(o.status.success(), "{}{}", out(&o), err(&o));
    let said = out(&o);
    for want in ["can_stop (3)", "- pick: stop", "- twice: ", "- main: "] {
        assert!(said.contains(want), "{want}: {said}");
    }
    assert!(!said.contains("- calm"), "{said}");

    let o = run_src("stop()\n", dir.path(), "");
    assert!(!o.status.success() && err(&o).contains("needs the reason"), "{}", err(&o));
    let o = run_src("fn stop(n: i64) -> i64 { n + 1 }\nfn main() { println(\"{stop(1)}\") }\n", dir.path(), "");
    assert_eq!(out(&o), "2\n", "your own stop wins: {}", err(&o));
}

#[test]
fn verify_does_not_pass_a_program_that_calls_c_abort_or_fakes_the_built_in_checks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let check = |src: &str| {
        fs::write(dir.path().join("p.ph"), src).expect("write");
        phasec(&["verify", "p.ph"], dir.path(), "")
    };
    let o = check("extern \"C\" { fn abort() -> (); }\nfn main() { unsafe { abort() } }\n");
    assert!(!o.status.success(), "{}", out(&o));
    // A function that only shares the name of a built-in check proves nothing.
    let o = check("fn ensure(ok: bool) -> bool { ok }\nfn at(xs: &[i64], i: usize) -> i64 {\n  let _ = ensure(i < xs.len())\n  xs[i]\n}\nfn main() { println(\"{at(&[1, 2], 5)}\") }\n");
    assert!(out(&o).contains("elided_bounds_checks (0)"), "{}", out(&o));
}

#[test]
fn text_is_built_with_format_and_taken_apart_with_a_dot() {
    let dir = tempfile::tempdir().expect("tempdir");
    let o = run_src(
        "let parts = \"kit, 9, 2.5\".split(\", \")\nlet a = format(\"{parts[0]}:{parts[1].int() + 1}:{parts[2].float():.2}:{255:x}:{true}\")\nlet at = a.find(\"zz\")\nprintln(\"{a} {a.len} {at}\")\nprintln(a.replace(\":\", \"-\"))\nprintln(4)\n",
        dir.path(),
        "",
    );
    assert_eq!(out(&o), "kit:10:2.50:ff:true 19 -1\nkit-10-2.50-ff-true\n4\n", "{}", err(&o));

    // Later slots may change what earlier ones showed. The text keeps what was read.
    let o = run_src(
        "fn eat(b: &mut StrBuf) -> i64 {\n  for i in 0..500 { sb_push_str(b, \"x\") }\n  500\n}\nfn main() {\n  let mut b = buf()\n  sb_push_str(&mut b, \"cat\")\n  let t = format(\"{sb_bytes(&b)} {eat(&mut b)}\")\n  println(\"{t}\")\n}\n",
        dir.path(),
        "",
    );
    assert_eq!(out(&o), "cat 500\n", "{}", err(&o));

    let o = run_src("let xs = stdin.lines()\nfor i in 0..xs.n { println(\"{i} {xs[i]}\") }\n", dir.path(), "one\ntwo\n");
    assert_eq!(out(&o), "0 one\n1 two\n", "{}", err(&o));
    let o = run_src("let a = \"x\"\nprintln(a + \"y\")\n", dir.path(), "");
    assert!(err(&o).contains("format("), "{}", err(&o));
}

#[test]
fn a_function_kept_in_a_variable_beats_a_built_in_of_the_same_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let o = run_src("fn main() {\n  let h = |x: i64| x + 1\n  let max = max(3, 9)\n  println(\"{h(1)} {max(max, 2)}\")\n}\n", dir.path(), "");
    assert_eq!(out(&o), "2 9\n", "{}", err(&o));
}

#[test]
fn verify_names_c_functions_that_end_the_program_from_outside() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = "extern \"C\" { fn kill(p: i32, s: i32) -> i32; fn getpid() -> i32; }\nfn bye() { unsafe { let _ = kill(getpid(), 9) } }\nbye()\n";
    fs::write(dir.path().join("p.ph"), src).expect("write");
    let said = out(&phasec(&["verify", "p.ph"], dir.path(), ""));
    assert!(said.contains("- bye: C's kill") && said.contains("- main: through bye"), "{said}");
}
