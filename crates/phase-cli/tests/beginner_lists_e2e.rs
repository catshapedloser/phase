//! Lists, word maps and letters the way a first-time user types them, and small `|x| ..` functions
//! that must never lose a change without saying so (issues 309 and 310).
use std::fs;
use std::process::Command;

fn phasec(word: &str, src: &str) -> (bool, String, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("p.ph"), src).expect("write");
    let o = Command::new(env!("CARGO_BIN_EXE_phasec")).args([word, "p.ph"]).current_dir(dir.path()).output().expect("run");
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (o.status.success(), text(&o.stdout), text(&o.stderr))
}

fn says(src: &str, want: &str) {
    let (ok, out, err) = phasec("run", src);
    assert!(ok, "{src}\n{err}");
    assert_eq!(out, want, "{src}");
}

/// `check` refuses it, so nobody has to run it to find out.
fn refused(src: &str, want: &str) {
    let (ok, out, err) = phasec("check", src);
    assert!(!ok, "passed: {src}");
    assert!(format!("{out}{err}").contains(want), "{src}\n{out}{err}");
}

#[test]
fn a_list_starts_with_what_goes_in_it() {
    says("let mut xs = list()\nxs.push(3)\nxs.push(4)\nprintln(\"{xs.sum()} {xs.n}\")\n", "7 2\n");
    says("let mut xs = []\nxs.push(2.5)\nxs.push(1)\nprintln(\"{xs.sum():.1}\")\n", "3.5\n");
    says("let mut xs = [1, 2]\nfor i in 0..3 { xs.push(i * 10) }\nprintln(\"{xs.sum()} {xs[4]}\")\n", "33 20\n");
    says("let mut ws = []\nws.push(\"tea\")\nws.push(format(\"jam\"))\nprintln(\"{ws.len()} {ws[1]}\")\n", "2 jam\n");
    // Texts stay a list of texts, and a plain list stays plain.
    says("let mut ws = list()\nws.push(\"tea\")\nprintln(\"{ws[0]}\")\n", "tea\n");
    says("let mut xs = [1, 2]\nxs[0] = 9\nprintln(\"{xs[0] + xs[1]}\")\n", "11\n");
    refused("let mut xs = list()\nxs.push(\"a\")\nxs.push(3)\n", "E_TYPE_MISMATCH");
}

#[test]
fn one_place_in_a_list_can_change() {
    says("let mut xs = \"1 2 3\".ints()\nxs[0] = 5\nxs[1] += 5\nxs[2] *= 5\nxs[2] -= 1\nprintln(\"{xs[0]} {xs[1]} {xs[2]}\")\n", "5 7 14\n");
    says("let mut ws = \"a b\".split(\" \")\nws[1] = \"c\"\nprintln(\"{ws[0]}{ws[1]}\")\n", "ac\n");
    says("fn up(xs: &mut VecI64) { xs[0] += 1 }\nfn main() {\n  let mut xs = vec()\n  xs.push(1)\n  up(&mut xs)\n  println(\"{xs[0]}\")\n}\n", "2\n");
    // The place is worked out once, whatever it does on the way.
    says(
        "struct Shop { counts: VecI64 }\nfn next(n: &mut i64) -> i64 {\n  *n += 1\n  *n\n}\nfn main() {\n  let mut s = Shop { counts: vec() }\n  s.counts.push(1)\n  let mut n = -1\n  s.counts[next(&mut n)] += 10\n  println(\"{s.counts[0]} {n}\")\n}\n",
        "11 0\n",
    );
}

#[test]
fn a_place_past_the_end_stops_the_program() {
    for src in ["let mut xs = []\nxs.push(1)\nprintln(\"{xs[5]}\")\n", "let mut xs = []\nxs.push(1.5)\nxs[5] = 2.5\n", "let mut xs = []\nxs.push(1)\nxs[1] += 2\n"] {
        let (ok, _, err) = phasec("run", src);
        assert!(!ok && err.contains("the list has 1"), "{src}\n{err}");
    }
}

#[test]
fn a_word_map_counts_adds_and_sorts() {
    says(
        "let mut m = map()\nm[\"tea\"] = 3\nm[\"tea\"] -= 1\nm[\"jam\"] += 2\nm[\"bun\"] += 9\nfor (k, v) in m.most_first() { println(\"{k} {v}\") }\nfor (k, v) in m { println(\"{k} {v}\") }\n",
        "bun 9\njam 2\ntea 2\ntea 2\njam 2\nbun 9\n",
    );
    says(
        "let mut m = {}\nm[\"a\"] = 0\nm[\"a\"] += 1.5\nm[\"b\"] = 2.25\nm[\"b\"] *= 2.0\nfor (k, v) in m.most_first() { println(\"{k} {v:.2}\") }\nprintln(\"{m.len()}\")\n",
        "b 4.50\na 1.50\n2\n",
    );
    refused("let mut m = StrMapI64::new()\n", "a word map starts with `map()`");
    refused("let m = map()\nprintln(\"{m.len}\")\n", "its length is `.len()`");
}

#[test]
fn text_starts_empty_and_goes_letter_by_letter() {
    says("let mut s = \"\"\nfor c in \"héy\".letters() { s = format(\"{s}{c}.\") }\nprintln(s)\ns = \"\"\nprintln(\"{s.len()}\")\n", "h.é.y.\n0\n");
    refused("let s = \"abc\"\nif s[0] == \"a\" { println(\"yes\") }\n", "text.letters()");
}

#[test]
fn the_formatter_leaves_these_as_typed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = "let mut xs = []\nxs.push(3)\nxs[0] += 1\nlet mut s = \"\"\ns = format(\"{s}a\")\nprintln(\"{s}\")\n";
    fs::write(dir.path().join("p.ph"), src).expect("write");
    let o = Command::new(env!("CARGO_BIN_EXE_phasec")).args(["fmt", "p.ph"]).current_dir(dir.path()).output().expect("fmt");
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(out.contains("let mut xs = []") && out.contains("xs[0] += 1") && out.contains("let mut s = \"\""), "{out}");
}

/// Every way a `|x| ..` function can try to change something outside it.
#[test]
fn a_change_from_inside_a_small_function_is_never_lost_quietly() {
    let lost = "so the change would be lost";
    for src in [
        "let mut t = 0\nlet f = |x: i64| { t += x }\nf(1)\nprintln(\"{t}\")\n",
        "let mut found = false\nlet f = |x: i64| { if x == 2 { found = true } }\nf(2)\nprintln(\"{found}\")\n",
        "let mut a = [0, 0]\nlet f = |i: i64| { a[i] = 1 }\nf(0)\nprintln(\"{a[0]}\")\n",
        "let mut t = 0\nlet ys = [1, 2].map(|x| { t += x; x * 2 })\nprintln(\"{t} {ys.sum()}\")\n",
        "let mut t = 0\nlet f = |x: i64| {\n  let g = |y: i64| { t += y }\n  g(x)\n}\nf(1)\nprintln(\"{t}\")\n",
        "fn add(t: &mut i64, x: i64) { *t += x }\nfn main() {\n  let mut t = 0\n  let f = |x: i64| { add(&mut t, x) }\n  f(1)\n  println(\"{t}\")\n}\n",
        "struct P { n: i64 }\nfn main() {\n  let mut p = P { n: 0 }\n  let f = |x: i64| { p.n += x }\n  f(1)\n  println(\"{p.n}\")\n}\n",
        "struct P { n: i64 }\nfn bump(p: &mut P, x: i64) { p.n += x }\nfn main() {\n  let mut p = P { n: 0 }\n  let f = |x: i64| { p.bump(x) }\n  f(1)\n  println(\"{p.n}\")\n}\n",
    ] {
        refused(src, lost);
    }
    // A list or text goes along into the function. Using it afterwards is refused, and says why.
    refused("let mut v = vec()\nlet f = |i: i64| { v.push(i) }\nf(4)\nprintln(\"{v.n}\")\n", "took it along");
    // The other way round: the outside changes and the function would go on with the old value.
    refused("let mut rate = 2\nlet f = |x: i64| x * rate\nrate = 10\nprintln(\"{f(3)}\")\n", "still has the old `rate`");
    refused("let mut rate = 2\nlet f = |x: i64| x * rate\nfor i in 0..3 {\n  println(\"{f(i)}\")\n  rate += 1\n}\n", "still has the old `rate`");
}

#[test]
fn small_functions_that_lose_nothing_still_work() {
    says("let mut rate = 2\nrate = 5\nlet f = |x: i64| x * rate\nfor r in 1..3 {\n  rate = r\n  let g = |x: i64| x * rate\n  println(\"{g(10)}\")\n}\n", "10\n20\n");
    says("let f = |x: i64| {\n  let mut t = 0\n  for i in 0..x { t += i }\n  t\n}\nprintln(\"{f(4)}\")\n", "6\n");
    // What the message says to write instead.
    says("fn add(total: &mut i64, x: i64) { *total += x }\nfn main() {\n  let mut total = 0\n  for i in 1..4 { add(&mut total, i) }\n  println(\"{total}\")\n}\n", "6\n");
    says("let mut total = 0\nlet add = |t: i64, x: i64| t + x\nfor i in 1..4 { total = add(total, i) }\nprintln(\"{total}\")\n", "6\n");
}

/// `[]` and `{}` wherever the kind of list or map is known.
#[test]
fn empty_starts_work_everywhere() {
    says("let mut m = {}\nprintln(\"{m.len()}\")\n", "0\n");
    says("let mut xs = []\nxs.push(1)\nxs = []\nxs.push(2)\nlet mut m = {}\nm[\"a\"] += 1\nm = {}\nprintln(\"{xs.len()} {xs[0]} {m.len()}\")\n", "1 2 0\n");
    says("struct Bag { xs: VecI64, m: StrMapI64 }\nfn main() {\n  let mut b = Bag { xs: [], m: {} }\n  b.xs.push(4)\n  b.m[\"q\"] += 3\n  println(\"{b.xs.len()} {b.m.len()}\")\n}\n", "1 1\n");
    says("fn none() -> VecI64 { [] }\nfn few(n: i64) -> StrList {\n  if n > 3 { return [] }\n  [\"a\"]\n}\nprintln(\"{none().len()} {few(9).len()} {few(1).len()}\")\n", "0 0 1\n");
    says("fn fill(xs: &mut VecF64) { xs.push(4.5) }\nfn count(m: &mut StrMapI64, w: str) { m[w] += 1 }\nfn main() {\n  let mut xs = []\n  let mut m = {}\n  fill(&mut xs)\n  count(&mut m, \"a\")\n  println(\"{xs.sum()} {m.len()}\")\n}\n", "4.5 1\n");
    // A text that changes can take any text later on.
    says("let names = [\"b\", \"a\"]\nlet mut best = names[0]\nbest = format(\"{best}!\")\nprintln(best)\nbest = names[1]\nprintln(best)\n", "b!\na\n");
}

#[test]
fn a_list_is_picked_once() {
    // Read from one list and written to the other before.
    refused(
        "fn pick(a: &mut VecI64, b: &mut VecI64, n: &mut i64) -> &mut VecI64 {\n  *n += 1\n  if *n == 1 { a } else { b }\n}\nfn main() {\n  let mut a = vec()\n  let mut b = vec()\n  a.push(1)\n  b.push(50)\n  let mut n = 0\n  pick(&mut a, &mut b, &mut n)[0] += 1\n}\n",
        "xs.set(i, value)",
    );
}

#[test]
fn a_wrong_kind_says_what_to_write() {
    for (src, want) in [
        ("let mut xs = []\nxs.push(\"a\")\nxs.push(1)\n", "`format(\"{n}\")` makes a text"),
        ("let mut m = map()\nm[3] = 1\n", "`format(\"{n}\")` makes a text"),
        ("let mut m = map()\nm[\"a\"] = \"x\"\nm[\"b\"] = 1\n", "`format(\"{n}\")` makes a text"),
        ("let mut m = map()\nm[\"b\"] = 1\nlet n: i64 = \"x\"\n", "`int(&t)`"),
        ("let mut xs = []\nlet n = 3\nxs.push(n)\nxs.push(2.5)\n", "`n as f64`"),
        ("let mut xs = []\nxs.push(1)\nxs[-1] = 5\n", "`xs[xs.len() - 1]`"),
        ("let mut xs = []\nxs.push(true)\n", "a growing list can hold numbers or texts"),
        ("fn main() {\n  let mut t = 0\n  let r = &mut t\n  let f = |x: i64| { *r += x }\n  f(1)\n  f(2)\n}\n", "it can run only once"),
    ] {
        refused(src, want);
    }
    says("let mut x = 7\nx %= 3\nprintln(\"{x}\")\n", "1\n");
    let (ok, _, err) = phasec("run", "let mut xs = []\nxs.push(1)\nlet i = -1\nprintln(\"{xs[i]}\")\n");
    assert!(!ok && err.contains("there is no number -1"), "{err}");
}
