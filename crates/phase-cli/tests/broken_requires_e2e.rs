//! A call that can never give a function what it `requires` is refused before the program runs.
//! A call that only might, or that never happens, is left alone.
use std::process::{Command, Output};

fn phasec(cmd: &str, file: &str) -> Output {
    let src = format!("{}/tests/broken_requires/{file}", env!("CARGO_MANIFEST_DIR"));
    if let Some(stem) = file.strip_suffix(".txt") {
        let dir = tempfile::tempdir().expect("tempdir");
        let dst = dir.path().join(format!("{stem}.ph"));
        std::fs::copy(&src, &dst).expect("copy fixture");
        return Command::new(env!("CARGO_BIN_EXE_phasec")).arg(cmd).arg(dst).output().expect("phasec");
    }
    Command::new(env!("CARGO_BIN_EXE_phasec")).arg(cmd).arg(src).output().expect("phasec")
}

#[test]
fn a_call_that_breaks_the_rule_is_refused_and_says_why() {
    let o = phasec("check", "refused.txt");
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success());
    for why in [
        "`half` needs `n > 0`, but here `n` is at most -1",
        "`half` needs `n > 0`, but here `n` is 0",
        "`half` needs `n > 0`, but here `n` is -3",
        "`third` needs `xs.len() > 2`, but here `xs` has length 2",
        "`root` needs `x >= 0.0`, but here `x` is -1.5",
        "`part` needs `a <= b`, but here `a` is 3 and `b` is 2",
        "`part` needs `b < 100`, but here `b` is 200",
        "`word` needs `s.len > 0`, but here `s` has length 0",
    ] {
        assert!(said.contains(why), "missing: {why}\n{said}");
    }
    assert!(said.contains("found 9 error(s)"), "{said}");
    assert!(!phasec("run", "refused.txt").status.success());
}

#[test]
fn a_call_that_never_happens_or_only_might_break_it_is_left_alone() {
    let o = phasec("check", "accepted.ph");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = phasec("run", "accepted.ph");
    let (out, err) = (String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(err.contains("the end"), "{out}\n{err}");
    assert_eq!(out, "none\n2\n3\n1\n");
}
