//! A long file may take longer to check than a short one, but only as much longer as it is long.
//! Before, each of these took from half a minute to minutes. The limits leave room for a slow
//! machine and a build without optimizing.

use phase_agent::diagnostics::check_source_json;
use phase_agent::verify::verify_program;
use std::fmt::Write;
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(12);

fn in_time<T>(what: &str, work: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = work();
    assert!(start.elapsed() < LIMIT, "{what} took {:?}", start.elapsed());
    out
}

#[test]
fn verify_many_functions() {
    let mut src = String::new();
    for i in 0..16_000 {
        let _ = writeln!(src, "fn f{i}(x: i64) -> i64 {{\n  return x + {i};\n}}");
    }
    src.push_str("fn main() -> i64 { return f0(1); }\n");
    let report = in_time("16000 functions", || verify_program(&src)).expect("verifies");
    assert!(report.ok);
    assert_eq!(report.witnesses.len(), 16_001);
}

#[test]
fn verify_one_function_with_many_locals() {
    let mut src = String::from("fn main() -> i64 {\n  let v0: i64 = 1;\n");
    for i in 1..6_000 {
        let _ = writeln!(src, "  let v{i}: i64 = v{} + 1;", i - 1);
    }
    src.push_str("  return v5999;\n}\n");
    let report = in_time("6000 locals", || verify_program(&src)).expect("verifies");
    assert!(report.ok);
}

#[test]
fn report_an_unknown_name_in_each_of_many_functions() {
    let mut src = String::new();
    for i in 0..2_000 {
        let _ = writeln!(src, "fn f{i}(count: i64) -> i64 {{\n  return cuont + missing{i};\n}}");
    }
    let report = in_time("4000 unknown names", || check_source_json(0, "big.ph", &src));
    assert_eq!(report.diagnostics.len(), 4_000);
    for pair in report.diagnostics.chunks(2) {
        let fix = pair[0].suggested_fix.as_deref().unwrap_or_default();
        assert!(fix.contains("did you mean `count`"), "{fix}");
        assert!(pair[1].edits.is_empty());
    }
}
