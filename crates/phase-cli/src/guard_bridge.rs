//! Bridge from `phasec check` to the pure-Phase `phase_guard` binary (Ultra Steps 4 & 9).
//!
//! Runs `phase_guard --promises --doors` on Micro-MIR produced by `lower_hir_to_mir` so
//! `phasec check` surfaces `E_BROKEN_REQUIRES` (including loop-carried bounds like
//! `for i in 0..=xs.len()`) and `E_LIN_STOP` / `E_LIN_OPEN` (linear handles crossing
//! potentially-stopping calls) using the exact `@line:col name` source provenance tags.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use phase_agent::diagnostics::{AgentDiag, DiagSeverity, DiagSpan, DiagStage, DiagnosticsReport};
use phase_hir::check_program_unchecked;
use phase_mir::{format_mir, lower_hir_to_mir};
use serde::Deserialize;

use crate::parse_source;

#[derive(Debug, Deserialize)]
struct GuardFinding {
    code: String,
    line: u32,
    name: String,
    sure: u8,
    fix: String,
}

fn is_executable_file(p: &Path) -> bool {
    p.is_file()
}

/// Locate the pure-Phase `phase_guard` binary via `PHASE_GUARD`, next to `phasec`, or `~/.local/bin/phase-guard`.
pub fn find_phase_guard() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("PHASE_GUARD") {
        if !env_path.is_empty() {
            let p = PathBuf::from(env_path);
            if is_executable_file(&p) {
                return Some(p);
            }
            return None;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in ["phase-guard", "phase_guard"] {
                let cand = dir.join(name);
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let cand = PathBuf::from(home).join(".local").join("bin").join("phase-guard");
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

/// Fast comment/string-literal-aware token scan matching `phase-lexer` rules.
///
/// Returns `true` if `src` contains an identifier token `requires`, `ensures`, or `lin`
/// outside comments and string/char/byte literals (or if a comment/literal is unterminated,
/// failing safe to `true`).
pub(crate) fn source_may_use_guard_features(src: &str) -> bool {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        match b {
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i += 2;
                let mut depth = 1usize;
                while depth > 0 {
                    if i >= len {
                        return true;
                    }
                    if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            b'"' => {
                i += 1;
                loop {
                    if i >= len {
                        return true;
                    }
                    match bytes[i] {
                        b'\\' => {
                            if i + 1 >= len {
                                return true;
                            }
                            i += 2;
                        }
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'\'' => {
                // Match a single char literal (including escapes) without swallowing the file
                // on any stray single quote.
                i += 1;
                if i >= len || bytes[i] == b'\n' || bytes[i] == b'\r' {
                    return true;
                }
                if bytes[i] == b'\\' {
                    i += 1;
                    if i >= len {
                        return true;
                    }
                    match bytes[i] {
                        b'x' => {
                            if i + 2 >= len {
                                return true;
                            }
                            i += 3;
                        }
                        b'u' => {
                            i += 1;
                            while i < len && bytes[i] != b'}' {
                                if bytes[i] == b'\n' || bytes[i] == b'\r' {
                                    return true;
                                }
                                i += 1;
                            }
                            if i >= len {
                                return true;
                            }
                            i += 1;
                        }
                        _ => i += 1,
                    }
                } else {
                    let first = bytes[i];
                    if first < 0x80 {
                        i += 1;
                    } else {
                        // Advance one UTF-8 scalar value.
                        i += 1;
                        while i < len && (bytes[i] & 0xC0) == 0x80 {
                            i += 1;
                        }
                    }
                }
                if i >= len || bytes[i] != b'\'' {
                    return true;
                }
                i += 1;
            }
            b'r' if i + 1 < len && bytes[i + 1] == b'"' => {
                i += 2;
                while i < len && bytes[i] != b'"' {
                    i += 1;
                }
                if i >= len {
                    return true;
                }
                i += 1;
            }
            b'b' if i + 1 < len && bytes[i + 1] == b'\'' => {
                i += 2;
                if i >= len || bytes[i] == b'\n' || bytes[i] == b'\r' {
                    return true;
                }
                if bytes[i] == b'\\' {
                    i += 1;
                    if i >= len {
                        return true;
                    }
                    if bytes[i] == b'x' {
                        if i + 2 >= len {
                            return true;
                        }
                        i += 3;
                    } else {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
                if i >= len || bytes[i] != b'\'' {
                    return true;
                }
                i += 1;
            }
            c if c.is_ascii_digit() => {
                // Skip numeric literal + optional suffix (e.g. 0usize, 1lin) so suffixes are
                // never misread as standalone keywords.
                i += 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                i += 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if matches!(&bytes[start..i], b"requires" | b"ensures" | b"lin") {
                    return true;
                }
            }
            _ => i += 1,
        }
    }

    false
}

/// Run `phase_guard --promises --doors` against `resolved_src` and merge any `sure:1` findings into `rep`.
pub fn run_guard_checks(
    near: Option<&Path>,
    resolved_src: &str,
    file_id: u32,
    rep: &mut DiagnosticsReport,
    require_guard: bool,
) -> Result<(), String> {
    if !require_guard && !source_may_use_guard_features(resolved_src) {
        return Ok(());
    }
    let Some(guard_bin) = find_phase_guard() else {
        if require_guard {
            return Err(
                "phase_guard binary not found (set PHASE_GUARD or install ~/.local/bin/phase-guard)"
                    .to_string(),
            );
        }
        return Ok(());
    };

    let prog = parse_source(near, resolved_src)?;
    let (hir, _) = check_program_unchecked(&prog);
    let mir = match lower_hir_to_mir(&prog, &hir) {
        Ok(m) => m,
        Err(errs) => {
            if require_guard {
                return Err(errs
                    .into_iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("\n"));
            }
            return Ok(());
        }
    };
    let mir_text = format_mir(&mir);

    let mut child = Command::new(&guard_bin)
        .args(["--promises", "--doors"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to start `{}`: {e}", guard_bin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(mir_text.as_bytes())
            .map_err(|e| format!("failed to write MIR to `{}`: {e}", guard_bin.display()))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for `{}`: {e}", guard_bin.display()))?;

    let rc = output.status.code().unwrap_or(-1);
    if rc != 0 && rc != 1 {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`{}` failed (exit {rc}): {}",
            guard_bin.display(),
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut added = 0usize;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let finding: GuardFinding = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSON from `{}`: {e}: {trimmed}", guard_bin.display()))?;
        if finding.sure != 1 {
            continue;
        }
        if !matches!(
            finding.code.as_str(),
            "E_BROKEN_REQUIRES" | "E_LIN_STOP" | "E_LIN_OPEN"
        ) {
            continue;
        }
        let dup = rep
            .diagnostics
            .iter()
            .any(|d| d.code == finding.code && d.span.line == finding.line);
        if dup {
            continue;
        }
        let line_start = line_byte_offset(resolved_src, finding.line);
        let msg = if finding.name.is_empty() {
            finding.fix.clone()
        } else {
            format!("`{}`: {}", finding.name, finding.fix)
        };
        rep.diagnostics.push(AgentDiag {
            code: finding.code,
            severity: DiagSeverity::Error,
            stage: DiagStage::Hir,
            message: msg,
            span: DiagSpan {
                file_id,
                start: line_start,
                end: line_start,
                line: finding.line,
                col: 1,
            },
            node_id: None,
            suggested_fix: Some(finding.fix),
            explanation: None,
            edits: Vec::new(),
            diff: None,
            related_labels: Vec::new(),
        });
        added += 1;
    }
    if added > 0 {
        rep.ok = false;
    }
    Ok(())
}

fn line_byte_offset(src: &str, one_based_line: u32) -> u32 {
    if one_based_line <= 1 {
        return 0;
    }
    let mut cur = 1u32;
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            cur += 1;
            if cur == one_based_line {
                return (idx + 1) as u32;
            }
        }
    }
    src.len().min(u32::MAX as usize) as u32
}

#[cfg(test)]
mod tests {
    use super::source_may_use_guard_features;

    #[test]
    fn ignores_strings_comments_and_non_keyword_idents() {
        let cases = [
            "",
            "fn main() -> i32 { println(\"option requires two arguments\"); 0 }",
            "let s = r\"lin struct Door { id: i64 } ensures true\"",
            "let s = \"escaped \\\" requires \\\" quote\"",
            "// requires x > 0\nfn f() -> i64 { 1 }",
            "/* lin struct Door {}\n ensures false */ fn f() -> i64 { 1 }",
            "/* outer /* inner */ requires x > 0 */ fn f() -> i64 { 1 }",
            "let c = '\\''; let s = \"requires\"; let b = b'r'; let d = b'\\x41'",
            "let prerequisites = 1; let online = 2; let linear = 3; let requires_arg = 4; let x = 0requires",
            "fn f() -> i64 { let msg = \"startswith() requires string inputs|\"; msg.len() }",
        ];
        for src in cases {
            assert!(
                !source_may_use_guard_features(src),
                "unexpected guard trigger for: {src}"
            );
        }
    }

    #[test]
    fn detects_real_keywords_and_fails_safe_on_unterminated() {
        let cases = [
            "fn pick(xs: &[i64], i: i64) -> i64 requires i < xs.len() { xs[i] }",
            "fn f(x: i64) -> i64 requires(x > 0) { x }",
            "fn f(x: i64) -> i64 ensures true { x }",
            "lin struct Door { id: i64 }",
            "lin\nstruct Door { id: i64 }",
            "/* closed */ requires x > 0",
            "let s = \"ok \\\\\"; requires x > 0",
            "let s = \"unterminated string",
            "/* unterminated /* nested */ comment",
            "let x = 'a",
        ];
        for src in cases {
            assert!(
                source_may_use_guard_features(src),
                "missed guard trigger for: {src}"
            );
        }
    }
}
