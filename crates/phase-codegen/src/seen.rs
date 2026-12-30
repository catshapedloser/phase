//! Holds the built code against what the check of freed memory saw.
//!
//! That check walks its own list of the calls in a program (`phase-hir/src/steps.rs`). When the
//! language learns a new way to run a function and the list doesn't, a function that frees
//! memory runs unseen. So a call that is in the built code and not in the list stops the build.

use crate::CodegenError;
use std::collections::{BTreeMap, BTreeSet};

type Calls = BTreeMap<String, BTreeSet<String>>;

/// The function written in Phase that a symbol belongs to: `put__str` is `put` for one type.
fn written<'a>(symbol: &'a str, calls: &Calls) -> Option<&'a str> {
    let mut name = symbol;
    while !calls.contains_key(name) {
        name = &name[..name.rfind("__")?];
    }
    Some(name)
}

fn symbols(line: &str) -> impl Iterator<Item = &str> {
    let end = |s: &str| s.find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.');
    line.split('@').skip(1).map(move |s| &s[..end(s).unwrap_or(s.len())])
}

/// Every function that runs or is handed on in `ir` has to be in `calls`, under the function it
/// happens in. Code that the build moves to a function of its own, such as a closure or the
/// inside of a `par for`, isn't tied to one, so there any place in the list will do.
pub(crate) fn all_calls_seen(ir: &str, calls: &Calls) -> Result<(), CodegenError> {
    // Programs that didn't come from the type checker have no list.
    if calls.is_empty() {
        return Ok(());
    }
    let (mut inside, mut from) = (false, None);
    for line in ir.lines() {
        if line.starts_with("define ") {
            let name = symbols(line).next().unwrap_or("");
            // The shell around `main`, and the table that a host reads.
            inside = name != "main" && !name.starts_with("__phase_plugin_");
            from = written(if name == "__phase_user_main" { "main" } else { name }, calls);
        } else if line.starts_with('}') {
            inside = false;
        } else if inside && line.contains('@') {
            for to in symbols(line)
                .filter(|s| *s != "phase_trap")
                .filter_map(|s| written(s, calls))
            {
                let seen = match from {
                    Some(f) => calls[f].contains(to),
                    None => calls.values().any(|c| c.contains(to)),
                };
                if !seen {
                    return Err(CodegenError::Internal(format!(
                        "E_CALL_NOT_CHECKED: `{}` runs `{to}`, and the check of freed memory \
                         never saw that call. This is a fault in phasec, not in your program",
                        from.unwrap_or("a closure or parallel loop"),
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const IR: &str = "define void @f() {\n  call void @Keep__reset(ptr %k)\n}\n";

    fn list(of_f: &[&str]) -> Calls {
        let f = of_f.iter().map(|s| s.to_string()).collect();
        [("f".into(), f), ("Keep__reset".into(), BTreeSet::new())].into()
    }

    #[test]
    fn a_call_the_check_never_saw_stops_the_build() {
        assert!(all_calls_seen(IR, &list(&["Keep__reset"])).is_ok());
        let e = all_calls_seen(IR, &list(&[])).unwrap_err().to_string();
        assert!(e.contains("E_CALL_NOT_CHECKED") && e.contains("`Keep__reset`"), "{e}");
    }

    #[test]
    fn one_type_of_a_generic_counts_as_the_generic() {
        let ir = IR.replace("@Keep__reset", "@Keep__reset__str");
        assert!(all_calls_seen(&ir, &list(&["Keep__reset"])).is_ok());
        assert!(all_calls_seen(&ir, &list(&[])).is_err());
    }
}
