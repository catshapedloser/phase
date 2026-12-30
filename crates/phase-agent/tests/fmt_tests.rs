//! `phasec fmt` writes the short way, keeps what a program means and every comment, and gives the
//! same text when it runs twice.

use phase_agent::fmt::format_source;
use std::path::Path;

/// `written` comes out as `want`, and `want` stays as it is.
fn tidies(written: &str, want: &str) {
    assert_eq!(format_source(written).unwrap(), want);
    assert_eq!(format_source(want).unwrap(), want, "the second time");
}

fn stays(text: &str) {
    tidies(text, text);
}

#[test]
fn a_script_stays_a_script() {
    stays("let n = 3\nprintln(\"a{n}\")\n");
    stays("use std::text::{trim}\n\nfn twice(n: i64) -> i64 { n * 2 }\n\nif twice(2) > 9 { return }\nprintln(\"no\")\n".replace("{trim}\n", "{trim};\n").as_str());
    // A `main` that somebody wrote stays too.
    stays("fn main() -> i32 {\n  println(\"a\")\n  0i32\n}\n");
}

#[test]
fn values_stand_inside_the_text() {
    tidies("let x = 2.5\nprintln(\"{:.2} {{}} {}\", x, x)\n", "let x = 2.5\nprintln(\"{x:.2} {{}} {x}\")\n");
    // A quote would end the text, so this value stays outside.
    stays("let w = [\"a\"]\nprintln(\"{}!\", w.join(\"-\"))\n");
}

#[test]
fn a_short_block_keeps_its_line() {
    stays("let a = 3\nif a > 2 { println(\"big\") } else { println(\"small\") }\n");
    stays("if 1 > 2 {\n  println(\"opened up by hand\")\n}\n");
    // A block in a block gets lines of its own.
    tidies(
        "for i in 0..3 { if i > 1 { println(\"{i}\") } }\n",
        "for i in 0..3 {\n  if i > 1 { println(\"{i}\") }\n}\n",
    );
    // So does one that would make the line too long.
    let long = "a".repeat(90);
    tidies(&format!("if 1 < 2 {{ println(\"{long}\") }}\n"), &format!("if 1 < 2 {{\n  println(\"{long}\")\n}}\n"));
}

#[test]
fn what_was_written_short_stays_short() {
    stays("let mut a = [0; 26]\na[0] = 1\nloop {\n  break\n}\n");
    stays("let c = 'a'\nmatch c {\n  'a' | 'b' => println(\"yes\")\n  _ => {}\n}\n");
    stays("println([1, 2].sum() |> max(2))\n");
    stays("let f = |x: i64| x + 1\nprintln(f(1))\n");
    stays("struct Card { up: bool }\n\nimpl Card {\n  fn flip(&mut self) { self.up = !self.up }\n}\n");
}

#[test]
fn comments_and_empty_lines_stay() {
    stays("// what it does\nlet a = [ // first\n  1, // one\n  2,\n]\n\n// then\nprintln(a.sum()) // three\n".replace("2,\n]", "2\n]").as_str());
}

/// Everything somebody wrote stays, even where the parser drops it or turns it into something else.
#[test]
fn what_the_parser_forgets_stays() {
    stays("#![no_prelude]\n\nfn main() {}\n");
    stays("impl Card {}\n\nimpl Empty { /* nothing yet */ }\n");
    stays("impl A {\n  fn x(self) {}\n}\n\nimpl A {\n  fn y(self) { let impl1 = 2 }\n}\n");
    // The types around a closure.
    stays("let g = |x: i64| -> i64 { x + 1 }\nlet h = |x: Pair<fn(i64)->i64, Vec<Vec<i64>>>, y| x\nlet i = || -> i64 3\n");
    tidies("println(\"{}\", ap(|x: u8| x+1u8))\n", "println(\"{ap(|x: u8| x + 1u8)}\")\n");
    // It made 300 zeros of the first and `[0u64]` of the second.
    tidies("println(\"{}\", [0; 300].len())\n", "println(\"{[0; 300].len()}\")\n");
    stays("let o = [0u64; 1]\n");
    stays("let n = ~a\nfor _ in 0..3 { f() }\n");
    stays("let p = P { x: 1, y }\nif (P { x: 1 } == p) { g() }\n");
    stays("println(\"a\")\n0i32\n");
    stays("if a { return 0i32 }\nprintln(\"b\")\n");
    stays("let w = xs[..3]\nfor (w, c) in (ws |> counts)[..5] { println(\"{w}\") }\nlet c = xs |> f == 3\n");
    stays("let q = matches!(x, 1 | 2)\nif matches!(x, 1..=3) { f() }\n");
}

#[test]
fn texts_and_letters_stay_as_written() {
    stays("let re = r\"\\d+\\s*(\\w+)\"\nlet e = \"caf\\u{e9} \\x41 é 🎉\"\nlet c = '\\x0f'\nprintln(\"\\x41{}\", re)\n");
    stays("let two = \"first line\n   second // not a comment\nthird\"\n");
    // The comment after a text that ends in a backslash was lost.
    stays("let p = r\"C:\\\"\n// after \"it\nf(p) // it's here\n");
    // A text with its values inside isn't pulled apart.
    stays("println(\"{if t > 1 { 2 } else { 3 }} {'c'}\")\n");
}

#[test]
fn list_patterns_are_tidied_around() {
    tidies(
        "let   z=2\nmatch xs {\n  [] => f() // none\n  [a, b] => g(a) // two\n  _ => {}\n}\nlet [mut a, _, b] = xs // ab\nlet   y=2\n",
        "let z = 2\nmatch xs {\n  [] => f() // none\n  [a, b] => g(a) // two\n  _ => {}\n}\nlet [mut a, _, b] = xs // ab\nlet y = 2\n",
    );
}

#[test]
fn lines_between_brackets_keep_their_signs() {
    stays("ap(c, |q| {\n  q.s = 1;\n  f(q);\n  2\n})\nlet a = f(match x {\n  1 => a,\n  2 => b\n})\n");
}

/// A comment stays beside what it is about.
#[test]
fn comments_stay_where_they_stood() {
    stays("fn g(a: i64) -> i64 { a } // about g\n\nfn h() {}\n");
    stays("impl Card { // cards\n  // first\n  fn flip(&mut self) { self.up = !self.up } // flips\n\n  // last in here\n}\n\nfn f() {}\n");
    stays("fn f(a: i64, // the first\n     b: i64) -> i64 { // open\n  a /* mid */ + b // sum\n} // close\n");
    stays("let c = f(1, /* width */ 3)\nlet d = // why\n  4\n");
    stays("let l = [\n  1, 2,\n  // between\n  3\n  // end\n]\n");
    stays("let e = P {\n  x: 1, // ex\n  // alone\n  y: 2 // why\n}\n");
    tidies("let a = 1; let b = 2 // both\n", "let a = 1\nlet b = 2 // both\n");
    let long = "a".repeat(90);
    tidies(
        &format!("fn f() {{\n  if x {{ g({long}) }} // HEAD\n  h()\n}}\n"),
        &format!("fn f() {{\n  if x {{\n    g({long})\n  }} // HEAD\n  h()\n}}\n"),
    );
    tidies("/* a */ struct D { x: i64 }\n", "/* a */\nstruct D { x: i64 }\n");
}

#[test]
fn windows_line_ends_stay() {
    tidies("let   a = 1 // one\r\n\r\nprintln(\"{}\", a)\r\n", "let a = 1 // one\r\n\r\nprintln(\"{a}\")\r\n");
}

/// Half a file is an error, never a changed file.
#[test]
fn what_cant_be_read_is_an_error() {
    for text in ["let a = 1 /* un", "let a = \"x\ny", "fn f( {\n", "match x {\n"] {
        assert!(format_source(text).is_err(), "{text:?}");
    }
    assert_eq!(format_source("").unwrap(), "");
    // Phase reads a file that Notepad marked in front, and the mark stays.
    assert_eq!(format_source("\u{feff}let   a = 1\n").unwrap(), "\u{feff}let a = 1\n");
}

/// Comments put between the words of real programs, anywhere: every one is still there, in order.
#[test]
fn a_comment_anywhere_is_kept() {
    let apps = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/first_30");
    let (mut tried, mut left) = (0, 0);
    for e in std::fs::read_dir(apps).unwrap().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "ph")) {
        let text = std::fs::read_to_string(e.path()).unwrap();
        let tokens = phase_lexer::tokenize(0, &text).unwrap();
        for (n, t) in tokens.iter().enumerate().filter(|(n, t)| n % 5 == 0 && t.span.end > t.span.start) {
            for comment in ["/* here */ ", "// here\n"] {
                let mut with = text.clone();
                with.insert_str(t.span.start as usize, comment);
                // A line end can end a statement, so some of these are no programs.
                if phase_parser::parse_program(&phase_lexer::tokenize(0, &with).unwrap()).is_err() {
                    continue;
                }
                tried += 1;
                let Ok(tidy) = format_source(&with) else {
                    left += 1;
                    continue;
                };
                assert_eq!(tidy.matches("here").count(), with.matches("here").count(), "{} at {n}", e.path().display());
                assert_eq!(format_source(&tidy).unwrap(), tidy, "{} at {n}", e.path().display());
            }
        }
    }
    assert!(tried > 1000 && left * 100 < tried, "{left} of {tried} left alone");
}

/// Real programs: the text is stable, and no comment is lost.
#[test]
fn the_programs_in_the_repo_come_out_whole() {
    let apps = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps");
    let mut seen = 0;
    for dir in ["first_30", "everyday_100", "phase_cad", "phase_awk", "phase_fst"] {
        for e in std::fs::read_dir(apps.join(dir)).unwrap().flatten() {
            let path = e.path();
            if path.extension().is_none_or(|x| x != "ph") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let tidy = format_source(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            assert_eq!(format_source(&tidy).unwrap(), tidy, "{}", path.display());
            let slashes = |t: &str| t.matches("//").count();
            assert_eq!(slashes(&text), slashes(&tidy), "a comment of {}", path.display());
            seen += 1;
        }
    }
    assert!(seen > 100, "only {seen} programs");
}
