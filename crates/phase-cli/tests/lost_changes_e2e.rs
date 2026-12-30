//! Changes that would be gone without a word are refused, and nothing else is.
use std::fs;
use std::process::Command;

fn phasec(verb: &str, src: &str) -> (bool, String, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("p.ph"), src).expect("write");
    let o = Command::new(env!("CARGO_BIN_EXE_phasec")).args([verb, "p.ph"]).current_dir(dir.path()).output().expect("run");
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

fn refused(src: &str, want: &str) {
    let (ok, out, err) = phasec("check", src);
    assert!(!ok, "passed: {src}");
    assert!(format!("{out}{err}").contains(want), "{src}\n{out}{err}");
}

fn says(src: &str, want: &str) {
    let (ok, out, err) = phasec("run", src);
    assert!(ok, "{src}\n{err}");
    assert_eq!(out, want, "{src}");
}

/// Every road an old copy can take to the place where it is used.
#[test]
fn an_old_copy_is_found_wherever_it_went() {
    let old = "still has the old `rate`: the `|..|` on line";
    for way in [
        "let f = |x: i64| x * rate\nlet g = f\nrate = 10\nprintln(\"{g(3)}\")\n",
        "let mut f = |x: i64| x + 1\nf = |x: i64| x * rate\nrate = 10\nprintln(\"{f(3)}\")\n",
        "let f = if rate > 1 { |x: i64| x * rate } else { |x: i64| x + rate }\nrate = 10\nprintln(\"{f(3)}\")\n",
        "let f = { |x: i64| x * rate }\nrate = 10\nprintln(\"{f(3)}\")\n",
        "let fs = [|x: i64| x * rate]\nrate = 10\nlet g = fs[0]\nprintln(\"{g(3)}\")\n",
        "let f = |x: i64| x * rate\nlet g = |x: i64| f(x) + 1\nrate = 10\nprintln(\"{g(3)}\")\n",
        "let f = |x: i64| x * rate\nlet mut i = 0\nwhile f(i) < 9 {\n  i += 1\n  rate = 5\n}\n",
        "let f = |x: i64| x * rate\nif rate == 2 { rate = 7 }\nprintln(\"{f(3)}\")\n",
        "let r = &mut rate\nlet f = |x: i64| x * rate\n*r = 9\nprintln(\"{f(3)}\")\n",
    ] {
        refused(&format!("let mut rate = 2\n{way}"), old);
    }
    refused(
        "fn same(f: fn(i64) -> i64) -> fn(i64) -> i64 { f }\nfn main() {\n  let mut rate = 2\n  let g = same(|x: i64| x * rate)\n  rate = 10\n  println(\"{g(3)}\")\n}\n",
        old,
    );
    refused("fn main() {\n  let mut rate = [1, 2]\n  let mut p = rate[0..2]\n  let f = |i: i64| rate[i]\n  p[0] = 9\n  println(\"{f(0)}\")\n}\n", old);
}

#[test]
fn a_function_with_the_newest_value_is_fine() {
    says("let mut rate = 2\nlet mut f = |x: i64| x * rate\nrate = 10\nf = |x: i64| x * rate\nprintln(\"{f(3)}\")\n", "30\n");
    says("let mut rate = 1\nlet mut f = |x: i64| x * rate\nfor r in 1..4 {\n  rate = r\n  f = |x: i64| x * rate\n  println(\"{f(10)}\")\n}\n", "10\n20\n30\n");
    says("let mut rate = 1\nlet f = |x: i64| x * rate\nfor r in 1..4 {\n  println(\"{f(10)}\")\n  if r == 1 {\n    rate = 5\n    break\n  }\n}\n", "10\n");
    says("fn main() {\n  let mut rate = 2\n  let f = |x: i64| x * rate\n  if f(1) > 5 {\n    rate = 10\n    return\n  }\n  println(\"{f(3)}\")\n}\n", "6\n");
    // What a filter picked is a list, not the function that did it.
    says("let xs = [1, 2, 3]\nlet mut n = 0\nlet k = xs.filter(|x| x > n)\nn = 2\nprintln(\"{k.len()} {n}\")\n", "3 2\n");
}

/// Part of a list is a window onto it: a change through it reaches the list.
#[test]
fn a_window_onto_a_list_can_change_the_list() {
    says("fn main() {\n  let mut a = [1, 2, 3]\n  let mut p = a[0..3]\n  let f = |v: i64| { p[1] = v }\n  f(9)\n  println(\"{p[1]}\")\n}\n", "9\n");
    says("fn main() {\n  let mut a = [1, 2, 3]\n  let mut p = a[0..3]\n  let f = |i: i64| p[i]\n  p[0] = 50\n  println(\"{f(0)}\")\n}\n", "50\n");
    refused("fn main() {\n  let mut a = [1, 2, 3]\n  let mut b = [4, 5, 6]\n  let mut p = a[0..3]\n  let f = |v: i64| { p = b[0..3] }\n  f(9)\n  println(\"{p[1]}\")\n}\n", "so the change would be lost");
}

#[test]
fn a_change_to_a_copy_nobody_reads_is_refused() {
    let p = "struct P { n: i64 }\n";
    refused(&format!("{p}fn grow(p: P) {{ p.n += 1 }}\nfn main() {{\n  let mut p = P {{ n: 1 }}\n  grow(p)\n  println(\"{{p.n}}\")\n}}\n"), "`grow` gets its own copy of `p`");
    refused(&format!("{p}fn take(p: P, x: i64) -> bool {{\n  if p.n < x {{ return false }}\n  p.n -= x\n  true\n}}\nfn main() {{ println(\"{{take(P {{ n: 1 }}, 1)}}\") }}\n"), "borrow it with `p: &mut P`");
    refused(&format!("{p}fn main() {{\n  let mut ps = [P {{ n: 1 }}, P {{ n: 2 }}]\n  for p in ps {{ p.n += 1 }}\n  println(\"{{ps[0].n}}\")\n}}\n"), "never reaches the list");
    refused(&format!("{p}fn main() {{\n  let mut p = P {{ n: 1 }}\n  let f = |q: P| {{ q.n += 1 }}\n  f(p)\n  println(\"{{p.n}}\")\n}}\n"), "gets its own copy of `q`");
    refused("fn grow(mut n: i64) { n += 1 }\nfn main() {\n  let mut n = 1\n  grow(n)\n  println(\"{n}\")\n}\n", "`grow` gets its own copy of `n`");
    refused("fn first(mut xs: [i64; 2]) { xs[0] = 7 }\nfn main() {\n  let mut xs = [1, 2]\n  first(xs)\n  println(\"{xs[0]}\")\n}\n", "`xs: &mut [i64; 2]`");
}

#[test]
fn a_copy_that_is_used_after_the_change_is_fine() {
    let p = "struct P { n: i64 }\n";
    says(&format!("{p}fn more(p: P) -> P {{\n  p.n += 1\n  p\n}}\nfn main() {{ println(\"{{more(P {{ n: 1 }}).n}}\") }}\n"), "2\n");
    says(&format!("{p}fn down(p: P) {{\n  while p.n > 0 {{\n    println(\"{{p.n}}\")\n    p.n -= 1\n  }}\n}}\nfn main() {{ down(P {{ n: 2 }}) }}\n"), "2\n1\n");
    says("fn down(mut n: i64) {\n  for i in 0..2 {\n    println(\"{n}\")\n    n -= 1\n  }\n}\nfn main() { down(5) }\n", "5\n4\n");
    // What a function promises is checked on the changed one.
    says("fn down(mut n: i64)\n  ensures n >= 0\n{\n  n = 3\n}\nfn main() {\n  down(5)\n  println(\"ok\")\n}\n", "ok\n");
    // What the message says to write instead.
    says(&format!("{p}fn grow(p: &mut P) {{ p.n += 1 }}\nfn main() {{\n  let mut ps = [P {{ n: 1 }}, P {{ n: 2 }}]\n  let mut p = P {{ n: 1 }}\n  grow(&mut p)\n  for i in 0..ps.len() {{ ps[i].n += 1 }}\n  println(\"{{p.n}} {{ps[1].n}}\")\n}}\n"), "2 3\n");
}

/// Forgetting the `*` used to be answered with `mut n: &mut i64`, which leads nowhere.
#[test]
fn a_lent_number_or_list_is_changed_with_a_star() {
    refused("fn grow(n: &mut i64) { n += 1 }\nfn main() {\n  let mut n = 1\n  grow(&mut n)\n}\n", "`*n`");
    refused("fn empty(xs: &mut VecI64) { xs = [] }\nfn main() {\n  let mut xs = [1]\n  empty(&mut xs)\n}\n", "`*xs`");
    says(
        "fn grow(n: &mut i64) { *n += 1 }\nfn empty(xs: &mut VecI64) { *xs = [] }\nfn main() {\n  let mut n = 1\n  let mut xs = [1]\n  grow(&mut n)\n  empty(&mut xs)\n  println(\"{n} {xs.len()}\")\n}\n",
        "2 0\n",
    );
}
