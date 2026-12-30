//! The everyday words for lists and text in std/lists.ph, and the lists they are made for.
use std::fs;
use std::process::{Command, Output};

fn run(src: &str) -> Output {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("p.ph");
    fs::write(&file, src).expect("write");
    Command::new(env!("CARGO_BIN_EXE_phasec")).arg("run").arg(&file).output().expect("phasec")
}

#[track_caller]
fn says(src: &str, want: &str) {
    let o = run(src);
    let (out, err) = (String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(o.status.success(), "{src}\n{err}");
    assert_eq!(out, want, "{src}");
}

#[track_caller]
fn stops(src: &str, why: &str) {
    let o = run(src);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "should not finish: {src}");
    assert!(err.contains(why), "{src}\nsaid: {err}");
}

#[test]
fn numbers_share_one_set_of_words() {
    for list in ["[3, 1, 2]", "\"3 1 2\".ints()", "\"3 1 2\".nums()"] {
        says(
            &format!(
                "let xs = {list}\nlet k = 10\n\
                 println(\"{{xs.sum()}} {{xs.min()}} {{xs.max()}} {{xs.first()}} {{xs.last()}} {{xs.count(3)}} {{xs.has(9)}}\")\n\
                 println(\"{{xs.mean():.2}} {{xs.median():.2}} {{xs.sorted()[0]}} {{xs.reversed()[0]}}\")\n\
                 println(\"{{xs.map(|x| x * k).filter(|x| x > 10).sum()}} {{xs.any(|x| x > 2)}} {{xs.all(|x| x > 2)}}\")\n"
            ),
            "6 1 3 3 2 1 false\n2.00 2.00 1 2\n50 true false\n",
        );
    }
    says("println([1.5, 2.5].mean())\nprintln([true, false, true].count(true))\n", "2\n2\n");
}

#[test]
fn text_and_lists_of_text() {
    says("for (w, n) in [\"tea\", \"jam\", \"tea\"].counts() { println(\"{w} {n}\") }\n", "tea 2\njam 1\n");
    says("println(\"a bbb cc\".words().filter(|w| w.len > 1).map(|w| w.upper()).join(\"+\"))\n", "BBB+CC\n");
    says("println(\"add milk\".before(\" \"))\nprintln(\"add milk\".after(\" \"))\n", "add\nmilk\n");
    says("for run in \"aabccc\".runs() { println(run) }\nprintln(\"\".runs().n)\n", "aa\nb\nccc\n0\n");
    says("println(\"ab\".repeat(3))\nprintln(\"banana\".count(\"an\"))\nprintln(\"aB1\".filter(is_alpha))\n", "ababab\n2\naB\n");
    says("let g = grid_of(&\"#.\\n.#\".lines(), '#')\nprintln(g.sum())\nprintln(g.draw(\".#\"))\n", "2\n#.\n.#\n");
}

#[test]
fn a_loop_walks_a_growing_list_of_numbers() {
    says("let mut v = vec()\nv.push(4)\nv.push(5)\nfor (i, x) in v { println(\"{i} {x}\") }\n", "0 4\n1 5\n");
    says("let mut v = fvec()\nv.push(1.5)\nfor x in v { println(x) }\nfor x in vec() { println(x) }\n", "1.5\n");
    stops("let mut v = \"1 2\".ints()\nfor x in v { v.push(x) }\n", "E_BORROW_ALIAS");
    stops("let mut v = \"1 2\".ints()\nv.n = 99\nfor x in v { println(x) }\n", "more than it has room for");
}

#[test]
fn a_plain_list_goes_to_a_function_that_only_reads() {
    let total = "fn total(xs: &[i64]) -> i64 { xs[0] + xs[1] }\n";
    says(&format!("{total}let a = [4, 5]\nprintln(total(a))\nprintln(a.total())\nprintln(total([1, 2]))\n"), "9\n9\n3\n");
    // A view that comes back could outlive the list, so there the `&` stays.
    let same = "fn same(xs: &[i64]) -> &[i64] { xs }\n";
    stops(&format!("{same}let v = same([1, 2])\nprintln(v[0])\n"), "E_TYPE_MISMATCH");
    stops(&format!("{same}let v = [1, 2].same()\nprintln(v[0])\n"), "E_TYPE_MISMATCH");
    stops(&format!("{total}println(total([1.5, 2.5]))\n"), "E_TYPE_MISMATCH");
}

#[test]
fn no_answer_is_made_up() {
    says(
        "for t in [\"12\", \" -3 \", \"2.5\", \"x\", \"\"] { print(\"{is_int(t)} {t.is_float()} \") }\nprintln(\"\")\n",
        "true true true true false true false false false false \n",
    );
    stops("println(\"12 cats\".int())\n", "'12 cats' is not a whole number");
    stops("println(float(\"x\"))\n", "'x' is not a number");
    stops("println(\"1 x\".ints().sum())\n", "'x' is not a whole number");
    stops("println(vec().max())\n", "max() needs a list with something in it");
    stops("println([9223372036854775807, 1].sum())\n", "too big for a whole number");
    says("println(\" -7 \".int() + int(\"+2\"))\nprintln(money(\"18.5\".units(2)))\n", "-5\n18.50\n");
}

#[test]
fn a_word_works_before_the_list_as_well_as_after_a_dot() {
    says(
        "let words = [\"b\", \"a\", \"b\"]\n\
         println(\"{sm_key(&counts(words), 0)} {sm_val(&counts(&words), 0)}\")\nprintln(join(words, \"-\"))\n\
         let xs = [3, 1, 2]\nlet ys = \"4 5 6\".ints()\n\
         println(\"{sum(xs)} {sorted(&xs)[0]} {sum([1, 2])} {sum(ys)} {mean(&ys):.1} {max(1, 2)}\")\n",
        "b 2\nb-a-b\n6 1 3 15 5.0 2\n",
    );
    // A function of the program's own comes first.
    says("fn sum(xs: &[i64]) -> i64 { 7 }\nlet xs = [3, 1]\nprintln(\"{sum(&xs)} {xs.sum()}\")\n", "7 4\n");
    stops("println(sum(3))\n", "sum");
}

#[test]
fn text_can_be_lent_with_or_without_the_sign() {
    says(
        "let words = [\"b\", \"a\"]\nlet mut all = list()\n\
         for w in words { push_str(&mut all, &w) }\n\
         for i in 0..words.len() { push_str(&mut all, &words[i]) }\n\
         let mut b = buf()\nfor w in words { sb_push_str(&mut b, &w) }\n\
         println(join(&all, \"+\"))\nprintln(sb_bytes(&b))\nprintln(upper(&words[1]))\n",
        "b+a+b+a\nba\nA\n",
    );
}

#[test]
fn a_mistake_inside_a_text_is_shown_where_it_is() {
    for (line, col) in [
        ("println(\"x {a} {nope + 1}\")", 17),
        ("println(\"it's\\n {nope}\")", 18),
        ("println(\"é {nope}\")", 14),
    ] {
        let o = run(&format!("let a = 1\nprintln(a)\n{line}\n"));
        let said = String::from_utf8_lossy(&o.stderr);
        assert!(said.contains(&format!("at 3:{col}")), "{line}\n{said}");
    }
}

#[test]
fn a_question_with_no_answer_stops_instead_of_saying_0() {
    stops("let mut v = vec()\nprintln(v.pop())\n", "pop() needs a list with something in it");
    stops("let mut v = fvec()\nprintln(v.pop())\n", "pop() needs a list with something in it");
    stops("let a = \"25-5\"\nprintln(int_base(a, 10))\n", "'25-5' is not a number in base 10");
    stops("println(int_base(\"\", 10))\n", "is not a number in base 10");
    stops("println(int_base(\"8000000000000000\", 16))\n", "is not a number in base 16");
    stops("println(to_base(255, 1))\n", "base 1 is not between 2 and 16");
    says("println(int_base(\" -ff \", 16))\nprintln(to_base(-255, 16))\n", "-255\n-FF\n");
}

#[test]
fn money_never_loses_a_digit_in_silence() {
    stops("println(\"2.675\".units(2))\n", "'2.675' has more than 2 digits after the point");
    says("println(\"2.6700\".units(2))\nprintln(\"-3\".units(2))\nprintln(\"7.\".units(0))\n", "267\n-300\n7\n");
}

#[test]
fn a_place_before_the_start_stops() {
    for word in ["\"hello\".head(n)", "\"hello\".tail(n)", "\"hello\".slice(0, n)", "\"hello\".from(n)", "[1, 2].from(n).sum()"] {
        stops(&format!("let n = -1\nprintln({word})\n"), "-1 is not a place in a text or list");
    }
    says("println(\"hello\".head(99))\nprintln(\"hello\".slice(1, 99))\n", "hello\nello\n");
}

#[test]
fn asking_first_agrees_with_reading() {
    says("for t in [\"1e400\", \"inf\", \"-2.5\", \"7\", \"\"] { println(is_float(t)) }\n", "false\nfalse\ntrue\ntrue\nfalse\n");
}

#[track_caller]
fn check_says(src: &str, want: &str) {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("p.ph");
    fs::write(&file, src).expect("write");
    let o = Command::new(env!("CARGO_BIN_EXE_phasec")).arg("check").arg(&file).output().expect("phasec");
    let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && said.contains(want), "{src}\nsaid: {said}");
}

#[test]
fn check_names_the_way_out() {
    for field in ["n", "length", "size"] {
        check_says(&format!("let xs = [3, 1].sorted()\nprintln(xs.{field})\n"), "its length is `.len`");
    }
    check_says("let ws = [\"a\", \"b\"]\nprintln(\"{ws.join(\"-\")}\")\n", "a quote inside `{ }` ends the text");
    check_says("println(\"{oops\")\n", "unclosed `{`");
}
