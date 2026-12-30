//! `str` holds any text: typed, read from a file or put together, in structs, lists, maps, enums
//! and what a function gives back. Lists say what to write.
//!
//! Each program in `typed_text/` runs with the same two typed lines and has to print its `.says`.
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const TYPED: &str = "Tom,3\nHello There,9\n";

fn phasec(args: &[&str], dir: &Path) -> Output {
    let mut run = Command::new(env!("CARGO_BIN_EXE_phasec"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("phasec");
    // A program that asks nothing may be done before this arrives.
    let _ = run.stdin.take().expect("stdin").write_all(TYPED.as_bytes());
    run.wait_with_output().expect("output")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn programs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/typed_text")
}

/// Writes `src` to a file of its own and runs `word` on it.
fn on(word: &str, src: &str) -> (bool, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("p.ph"), src).expect("write");
    let o = phasec(&[word, "p.ph"], dir.path());
    (o.status.success(), text(&o.stdout) + &text(&o.stderr))
}

fn says(src: &str, want: &str) {
    let (ok, out) = on("run", src);
    assert!(ok && out == want, "{src}\n{out}");
}

fn refused(src: &str, want: &str) {
    let (ok, out) = on("check", src);
    assert!(!ok && out.contains(want), "{src}\n{out}");
}

#[test]
fn programs_a_beginner_would_write() {
    let mut ran = 0;
    for entry in fs::read_dir(programs()).expect("programs") {
        let program = entry.expect("entry").path();
        if program.extension().is_none_or(|x| x != "ph") {
            continue;
        }
        let want = fs::read_to_string(program.with_extension("says")).expect("what it says");
        let dir = tempfile::tempdir().expect("tempdir");
        let o = phasec(&["run", program.to_str().expect("path")], dir.path());
        assert!(o.status.success(), "{}: {}", program.display(), text(&o.stderr));
        assert_eq!(text(&o.stdout), want, "{}", program.display());
        ran += 1;
    }
    assert_eq!(ran, 14);
}

/// Every text is freed once, and nothing looks at one that is gone. Needs clang's checking library.
#[test]
fn no_text_is_read_after_it_is_freed() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("h.ph"), "println(\"hi\")\n").expect("write");
    if !phasec(&["build", "--sanitize", "h.ph", "-o", "h"], dir.path()).status.success() {
        eprintln!("skipped: this machine can't build with --sanitize");
        return;
    }
    let program = programs().join("many_rounds.ph");
    let o = phasec(&["build", "--sanitize", program.to_str().expect("path"), "-o", "m"], dir.path());
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = Command::new(dir.path().join("m")).output().expect("run");
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(text(&o.stdout), fs::read_to_string(program.with_extension("says")).expect("says"));
}

#[test]
fn a_look_at_text_that_is_gone_is_still_refused() {
    // Spelled out by hand, so nothing is copied: the checker has the last word.
    refused(
        "struct Pet { name: str }\nfn mk() -> Pet {\n  let t = format(\"x{1}\")\n  return Pet(bytes_to_str(&t, t.len))\n}\nprintln(\"{mk().name}\")\n",
        "E_USE_AFTER_FREE",
    );
    refused(
        "let mut kept = \"\"\nfor i in 0..2 {\n  let t = format(\"x{i}\")\n  kept = bytes_to_str(&t, t.len)\n}\nprintln(\"{kept}\")\n",
        "E_USE_AFTER_FREE",
    );
}

#[test]
fn showing_a_text_twice_does_not_move_it() {
    let own = |last: &str| format!("struct Pet {{ name: tensor<u8>[0], n: i64 }}\nfn eat(p: Pet) -> i64 {{ return p.n }}\nlet p = Pet(\"Rex\", 1)\nprintln(\"{last}\")\n");
    says(&own("{p.name}{p.name}"), "RexRex\n");
    refused(&own("{p.name}{eat(p)}"), "E_BORROW_ALIAS");
}

#[test]
fn what_was_a_look_stays_a_look() {
    // Only quoted text goes in, so the struct can still be handed to C and copied for free.
    let dir = tempfile::tempdir().expect("tempdir");
    let src = "struct Pet { name: str, age: i64 }\nfn main() {\n  let a = Pet(\"Rex\", 4)\n  let b = a\n  println(\"{a.name}{b.name}\")\n}\n";
    fs::write(dir.path().join("p.ph"), src).expect("write");
    let o = phasec(&["emit-mir", "p.ph"], dir.path());
    assert!(o.status.success() && !text(&o.stdout).contains("format"), "{}", text(&o.stdout));
    // A layout promised to C keeps its fields as they are, and says so when made text goes in.
    refused("#repr(C)\nstruct Pet { name: str }\nlet p = Pet(ask(\"? \"))\nprintln(\"{p.name}\")\n", "E_TYPE_MISMATCH");
    refused("struct In { name: str }\n#repr(C)\nstruct Out { p: In, n: i64 }\nlet o = Out(In(ask(\"? \")), 3)\nprintln(\"{o.n}\")\n", "E_TYPE_MISMATCH");
}

#[test]
fn one_comes_off_any_list() {
    says("let mut xs = [1, 2, 3]\nxs.remove(1)\nprintln(\"{xs}\")\n", "[1, 3]\n");
    says("let mut xs = []\nxs.push(1.5)\nxs.push(2.5)\nremove(&mut xs, 0)\nprintln(\"{xs}\")\n", "[2.5]\n");
    says("let mut xs = [\"a\", \"b\"]\nxs.remove(0)\nprintln(\"{xs}\")\n", "[\"b\"]\n");
    let (ok, out) = on("run", "struct P { n: i64, s: str }\nlet mut ps = [P(1, \"a\")]\nps.push(P(2, \"b\"))\nps.remove(2)\n");
    assert!(!ok && out.contains("can't remove number 2, the list has 2"), "{out}");
}

#[test]
fn a_programs_own_words_stay_its_own() {
    // Its `remove` is the one that runs, and the lists inside still find the library's.
    says("fn remove(xs: &mut List<i64>, i: usize) { println(\"mine {i}\") }\nlet mut xs = []\nxs.push(4)\nxs.push(5)\nxs.remove(0)\nprintln(\"{xs}\")\n", "mine 0\n[4, 5]\n");
    says("struct P { s: str, n: i64 }\nfn remove(a: i64, b: i64) -> i64 { return a - b }\nlet mut ps = []\nps.push(P(format(\"x{1}\"), 1))\nprintln(\"{ps.len()} {remove(5, 2)}\")\n", "1 3\n");
    says("struct Bag { s: str }\nimpl Bag { fn remove(self: &mut Bag, what: str) { self.s = what } }\nlet mut b = Bag(\"a\")\nb.remove(ask(\"\"))\nprintln(\"{b.s}\")\n", "Tom,3\n");
    says("struct P { s: str }\nfn format(a: str) -> str { return \"mine\" }\nlet p = P(ask(\"\"))\nlet q = p\nprintln(\"{p.s} {q.s}\")\n", "Tom,3 Tom,3\n");
}

#[test]
fn smaller_places_for_a_text() {
    says("let mut cur: str = \"c\"\nfor l in lines() { cur = l }\nprintln(\"{cur}\")\n", "Hello There,9\n");
    says("struct P { s: str, n: i64 }\nlet p = P(ask(\"\"), 2)\nlet t = (p.s, p.n)\nlet (a, b) = t\nprintln(\"{p.s} {a} {b}\")\n", "Tom,3 Tom,3 2\n");
    says("enum Msg { Say(str), Quit }\nfn f(m: Msg) -> str { match m { Msg::Say(t) => t, Msg::Quit => \"bye\" } }\nlet a = f(Msg::Say(ask(\"\")))\nlet b = f(Msg::Quit)\nprintln(\"{a} {b}\")\n", "Tom,3 bye\n");
}

#[test]
fn a_list_type_from_another_language_is_put_right() {
    for (typed, right) in [("[str]", "List<str>"), ("Vec<str>", "List<str>"), ("Array<str>", "List<str>")] {
        let src = |ty: &str| format!("fn f() -> {ty} {{ return [\"a\", \"b\"] }}\nprintln(\"{{f().len()}}\")\n");
        refused(&src(typed), "List<str>");
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("p.ph"), src(typed)).expect("write");
        phasec(&["check", "--fix", "p.ph"], dir.path());
        assert_eq!(fs::read_to_string(dir.path().join("p.ph")).expect("read"), src(right));
        says(&src(right), "2\n");
    }
    refused("fn f(s: String) -> i64 { return s.len() }\nlet n = f(\"a\")\nprintln(\"{n}\")\n", "write `str`");
    refused("struct Item { n: i64 }\nfn add(xs: &mut [Item]) { xs.push(Item(1)) }\n", "write `&mut List<Item>`");
    refused("fn n(xs: &[str]) -> i64 { return xs.len() }\nlet w = \"a b\".split(\" \")\nlet k = n(&w)\n", "write `&List<str>`");
    // A type of the program's own keeps its name.
    says("struct Vec<T> { n: i64 }\nfn f(v: &Vec<i64>) -> i64 { return 3 }\nprintln(\"hi\")\n", "hi\n");
}
