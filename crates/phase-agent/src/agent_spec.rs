//! Token-minimal Phase Turn-1 Agent Specification.
//!
//! Kept short, because an AI helper pays for every word it reads:
//! - Compact JSON (~1.5-2.2 KB).
//! - Explicitly teaches Turn-1 Phase style:
//!   - auto-prelude / `std::text` & `std::collections` imports,
//!   - implicit `fn main` script mode (omit `fn main() -> i32 { ... 0i32 }` for scripts),
//!   - `{var}` string interpolation & `{x:.2f}` format specifiers,
//!   - zero beginner numeric suffixes (`0`, `1` instead of `0usize`/`0i64`/`0i32`),
//!   - zero magic ASCII bytes (`b' '`, `b'\n'`, `b'0'` instead of `32u8`/`10u8`/`48u8`),
//!   - safe defaults (`let mut`, `region r { alloc<T>(n) in r }`, `par for`/`par reduce`, `requires`),
//!   - 1-shot `phasec check --format json` fix-it loop (zero fabricated stubs).
//! - Keeps Rule 3c schema compatibility (`language`, `gbnf_rules`, `gbnf_lr_cycles`,
//!   `gbnf_undefined_refs`, `bison_conflicts`).

use serde::{Deserialize, Serialize};

use crate::diagnostics::UNKNOWN_IDENT_FIXIT_CONTRACT;

/// Compact, token-minimal Phase specification for AI coding agents on Turn 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UltraPhaseAgentSpec {
    pub language: &'static str,
    pub spec_version: &'static str,
    pub profile: &'static str,
    pub bison_conflicts: (usize, usize),
    pub gbnf_rules: usize,
    pub gbnf_lr_cycles: usize,
    pub gbnf_undefined_refs: usize,
    pub turn1_rules: Vec<&'static str>,
    pub core_types: Vec<&'static str>,
    pub std_imports: Vec<&'static str>,
    pub idioms: Vec<(&'static str, &'static str)>,
    pub fixit_contract: &'static str,
}

/// Builds the canonical token-minimal Phase Turn-1 Agent Spec.
///
/// Pass `gbnf_rules` from `generate_gbnf()` when available (defaults to `1241` for the
/// authoritative checked-in `grammar/phase.gbnf`).
pub fn build_ultra_phase_agent_spec(gbnf_rules: usize) -> UltraPhaseAgentSpec {
    UltraPhaseAgentSpec {
        language: "Phase",
        spec_version: "2.8-ultra",
        profile: "turn1-token-minimal",
        bison_conflicts: (0, 0),
        gbnf_rules,
        gbnf_lr_cycles: 0,
        gbnf_undefined_refs: 0,
        turn1_rules: vec![
            "Omit `fn main()` for short scripts; never mix top-level statements with `fn main`.",
            "Write unsuffixed integers (`0`, `1`, `n`) and floats (`1.5`), never `0usize` or `0i64`.",
            "Write character bytes as `' ' as u8`, `'\\n' as u8`, not ASCII numbers (`32u8`).",
            "Interpolate strings directly with `println(\"sum={total}\")`, or keep the text: `format(\"{a}{b}\")` (no `+`; specs: `:x :X :b :o :d :0Nd :0Nx :.Nf`; never `{:?}`).",
            "`let mut x = 0` for mutated locals, `mut x: T` params, `&mut [T]` slices; `|x| ..` can't change outer variables.",
            "Lists, typed `List<i64>`: `let mut xs = []`, `xs.push(v)`, `xs[i] += 1`, `xs.len() sum() min() max() mean() median() sorted() reversed() first() last() count(v) has(v) remove(i) map(|x| x * 2) filter(|x| x > 0) any(..) all(..)`; `for (i, x) in xs`. Word map: `let mut m = map()`, `m[k] += 1`, `m.has(k)`, `for (k, v) in m.most_first()`. `str` is any text, typed or read, in a struct too: `name: str`.",
            "Allocate dynamic buffers inside `region r { let mut buf = alloc<T>(n) in r }`; never return region refs past `r`.",
            "Write `for i in 0..n { ... }` sequentially; use `par for` only for disjoint `out[i]` writes and `par reduce(+, 0)` for sums.",
            "No import: `ask(\"Q? \")`, `file_exists(p)`, `read_file(p)`, `save_file(p, &text)`, `read_lines(p)`, `save_lines(p, &xs)`; `stop(\"why\")` exits with code 1.",
            "Any `fn f(x: T, ..)` is also `x.f(..)`. Text: `s.trim().upper() lower() int() ints() float() words() lines() split(\",\") replace(a, b) contains(a) starts_with(a) find(a) letters()`, `xs.counts()`, `stdin.lines()`.",
            "On a compile error run `phasec check --format json` and apply `machine_applicable` edits.",
        ],
        core_types: vec![
            "i64", "i32", "u8", "usize", "f64", "f32", "bool", "str", "&[T]", "&mut [T]",
            "struct", "enum", "soa", "tensor<T>[..]", "qbit", "qreg<N>",
        ],
        std_imports: vec![
            "std::text::{read_all_stdin, next_line, next_word, next_field, trim, skip_ws, is_space, is_alnum, lower_byte, last_dot, starts_with_lit, eq_lit, parse_int, parse_float}",
            "std::collections::{StrBuf, StrMap, VecU8}",
            "std::str::{bytes_eq, parse_f64}",
            "std::io::{cli_arg_len}",
        ],
        idioms: vec![
            (
                "script_interp",
                "let a = 6\nlet b = 7\nprintln(\"{a}*{b}={a * b}\")",
            ),
            (
                "fn_requires_sum",
                "fn sum(xs: &[i64]) -> i64 {\n  let mut acc = 0\n  for i in 0..xs.len() { acc += xs[i] }\n  acc\n}",
            ),
            (
                "mut_slice_region",
                "fn scale(xs: &mut [f64], k: f64) {\n  for i in 0..xs.len() { xs[i] = xs[i] * k }\n}",
            ),
            (
                "region_par_reduce",
                "fn dot(a: &[f64], b: &[f64]) -> f64 requires a.len() == b.len() {\n  par reduce(+, 0.0) for i in 0..a.len() { a[i] * b[i] }\n}",
            ),
            (
                "byte_scan",
                "fn count_spaces(xs: &[u8]) -> i64 {\n  let mut n = 0\n  for i in 0..xs.len() { if xs[i] == (' ' as u8) { n += 1 } }\n  n\n}",
            ),
        ],
        fixit_contract: UNKNOWN_IDENT_FIXIT_CONTRACT,
    }
}

/// Serializes the Phase Turn-1 Agent Spec as minified single-line JSON (lowest token count).
pub fn ultra_phase_agent_spec_compact_json(gbnf_rules: usize) -> String {
    let spec = build_ultra_phase_agent_spec(gbnf_rules);
    serde_json::to_string(&spec).expect("serialize UltraPhaseAgentSpec")
}

/// Serializes the Phase Turn-1 Agent Spec as pretty JSON.
pub fn ultra_phase_agent_spec_json(gbnf_rules: usize) -> String {
    let spec = build_ultra_phase_agent_spec(gbnf_rules);
    serde_json::to_string_pretty(&spec).expect("serialize UltraPhaseAgentSpec")
}

/// Renders an ultra-compact plain-text Turn-1 system prompt snippet for AI coding agents.
pub fn ultra_phase_turn1_prompt() -> String {
    let spec = build_ultra_phase_agent_spec(1241);
    let mut out = String::with_capacity(1200);
    out.push_str("Rules:\n");
    for rule in &spec.turn1_rules {
        out.push_str("- ");
        out.push_str(rule);
        out.push('\n');
    }
    out.push_str("Std: ");
    out.push_str(&spec.std_imports.join(" | "));
    out.push('\n');
    out
}

/// Counts words and symbols the way a reader of code would.
pub fn count_approx_tokens(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut count = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            count += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            count += 1;
            continue;
        }
        if b.is_ascii_digit() {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            count += 1;
            continue;
        }
        if i + 1 < bytes.len() {
            let pair = [b, bytes[i + 1]];
            if matches!(
                &pair,
                b"==" | b"!=" | b"<=" | b">=" | b"->" | b"=>" | b"&&" | b"||"
            ) {
                i += 2;
                count += 1;
                continue;
            }
        }
        i += 1;
        count += 1;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::check_source_json;

    #[test]
    fn ultra_phase_agent_spec_schema_and_token_budget() {
        let compact = ultra_phase_agent_spec_compact_json(1241);
        let val: serde_json::Value = serde_json::from_str(&compact).expect("valid json");
        assert_eq!(val["language"], "Phase");
        assert_eq!(val["gbnf_rules"], 1241);
        assert_eq!(val["gbnf_lr_cycles"], 0);
        assert_eq!(val["gbnf_undefined_refs"], 0);
        assert_eq!(val["bison_conflicts"], serde_json::json!([0, 0]));
        assert!(
            compact.len() < 3200,
            "compact agent spec should stay <3.2 KB (got {} B)",
            compact.len()
        );
        let toks = count_approx_tokens(&compact);
        assert!(
            toks < 900,
            "compact agent spec should stay <900 tokens (got {toks})"
        );
        assert!(compact.is_ascii(), "agent spec must be pure ASCII");
        let prompt = ultra_phase_turn1_prompt();
        assert!(prompt.is_ascii(), "turn1 prompt must be pure ASCII");
        assert!(prompt.contains("fn main"));
        assert!(prompt.contains("0usize"));
        assert!(prompt.contains("32u8"));
        assert!(prompt.contains("{total}"));
    }

    #[test]
    fn ultra_phase_agent_spec_idioms_all_check_cleanly_with_zero_noise() {
        let spec = build_ultra_phase_agent_spec(1241);
        for (name, src) in &spec.idioms {
            assert!(
                !src.contains("0usize")
                    && !src.contains("0i64")
                    && !src.contains("0i32")
                    && !src.contains("32u8")
                    && !src.contains("10u8")
                    && !src.contains("48u8"),
                "idiom `{name}` leaked numeric suffix or magic ASCII noise:\n{src}"
            );
            let rep = check_source_json(0, &format!("{name}.ph"), src);
            assert!(
                rep.ok,
                "idiom `{name}` failed check_source_json: {:?}",
                rep.diagnostics
            );
        }
    }
}
