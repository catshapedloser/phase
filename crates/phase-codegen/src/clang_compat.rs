//! Compatibility sanitizer for older LLVM/clang toolchains (e.g. Ubuntu clang 18.1.3).
//!
//! `getelementptr inbounds nuw` was introduced in LLVM 19. On LLVM 18 and earlier,
//! clang rejects `nuw` on `getelementptr` with `error: expected type`.
//!
//! We detect support once per process by compiling a tiny IR snippet with `clang`
//! (handles Apple Clang, Homebrew Clang, and distro Clang uniformly without fragile
//! version-string parsing), and strip `nuw` from `getelementptr inbounds nuw` only
//! when clang rejects it.

use std::borrow::Cow;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const GEP_NUW: &str = "getelementptr inbounds nuw ";
const GEP_PLAIN: &str = "getelementptr inbounds ";
const PROBE_IR: &str = "define void @__phase_gep_probe(ptr %p) {\n  %q = getelementptr inbounds nuw i8, ptr %p, i64 1\n  ret void\n}\n";

/// Returns `true` if the active `clang` binary accepts `getelementptr inbounds nuw`.
/// Cached once per process; defaults to `true` if `clang` cannot be invoked.
pub fn clang_supports_gep_nuw() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| probe_clang_gep_nuw("clang"))
}

fn probe_clang_gep_nuw(clang_bin: &str) -> bool {
    let Ok(mut child) = Command::new(clang_bin)
        .args(["-x", "ir", "-", "-c", "-Wno-override-module", "-o", if cfg!(windows) { "NUL" } else { "/dev/null" }])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return true;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(PROBE_IR.as_bytes());
    }
    child
        .wait()
        .map(|s| s.success())
        .unwrap_or(true)
}

/// Rewrite `getelementptr inbounds nuw ` to `getelementptr inbounds ` on LLVM IR
/// instruction lines when `supports_gep_nuw` is `false`. Leaves string literals and
/// `;` comments untouched. Zero-copy when unchanged.
pub fn sanitize_ir_for_clang<'a>(ir: &'a str, supports_gep_nuw: bool) -> Cow<'a, str> {
    if supports_gep_nuw || !ir.contains(GEP_NUW) {
        return Cow::Borrowed(ir);
    }
    let mut out = String::with_capacity(ir.len());
    let mut changed = false;
    for chunk in ir.split_inclusive('\n') {
        let (line, nl) = match chunk.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (chunk, ""),
        };
        if line.contains(GEP_NUW) && !line.trim_start().starts_with(';') {
            let rewritten = rewrite_gep_nuw_outside_strings(line);
            if rewritten != line {
                changed = true;
            }
            out.push_str(&rewritten);
        } else {
            out.push_str(line);
        }
        out.push_str(nl);
    }
    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(ir)
    }
}

fn rewrite_gep_nuw_outside_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    let mut seg_start = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                out.push_str(&line[seg_start..=i]);
                in_str = false;
                seg_start = i + 1;
            }
            i += 1;
            continue;
        }
        if b == b';' {
            // Everything from ';' to EOL is a comment; flush code segment then copy comment verbatim.
            out.push_str(&line[seg_start..i].replace(GEP_NUW, GEP_PLAIN));
            out.push_str(&line[i..]);
            return out;
        }
        if b == b'"' {
            out.push_str(&line[seg_start..i].replace(GEP_NUW, GEP_PLAIN));
            in_str = true;
            seg_start = i;
        }
        i += 1;
    }
    if in_str {
        out.push_str(&line[seg_start..]);
    } else {
        out.push_str(&line[seg_start..].replace(GEP_NUW, GEP_PLAIN));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_rewrites_when_unsupported_and_preserves_when_supported() {
        let ir = "\
@.str = private constant [35 x i8] c\"getelementptr inbounds nuw i8, ptr\\00\"
; comment: getelementptr inbounds nuw i8, ptr %p, i64 1
define ptr @f(ptr %p, i64 %i) {
  %q = getelementptr inbounds nuw i8, ptr %p, i64 %i ; keep getelementptr inbounds nuw here
  %r = getelementptr inbounds nuw float, ptr %q, i64 4
  %s = getelementptr inbounds i64, ptr %r, i64 2
  ret ptr %s
}
";
        assert!(matches!(sanitize_ir_for_clang(ir, true), Cow::Borrowed(_)));
        let fixed = sanitize_ir_for_clang(ir, false);
        let expected = "\
@.str = private constant [35 x i8] c\"getelementptr inbounds nuw i8, ptr\\00\"
; comment: getelementptr inbounds nuw i8, ptr %p, i64 1
define ptr @f(ptr %p, i64 %i) {
  %q = getelementptr inbounds i8, ptr %p, i64 %i ; keep getelementptr inbounds nuw here
  %r = getelementptr inbounds float, ptr %q, i64 4
  %s = getelementptr inbounds i64, ptr %r, i64 2
  ret ptr %s
}
";
        assert_eq!(fixed.as_ref(), expected);
    }

    #[test]
    fn sanitize_handles_escaped_quotes_and_trailing_code() {
        let line = r#"%a = getelementptr inbounds nuw i8, ptr %p, i64 1 ; "getelementptr inbounds nuw ""#;
        let out = sanitize_ir_for_clang(line, false);
        assert_eq!(
            out.as_ref(),
            r#"%a = getelementptr inbounds i8, ptr %p, i64 1 ; "getelementptr inbounds nuw ""#
        );
        let no_nuw = "define void @g() { ret void }\n";
        assert!(matches!(sanitize_ir_for_clang(no_nuw, false), Cow::Borrowed(_)));
    }

    #[test]
    fn sanitize_skips_code_unchanged_when_only_in_string() {
        let ir = "@.s = constant [30 x i8] c\"getelementptr inbounds nuw x \\00\"\n";
        assert!(matches!(sanitize_ir_for_clang(ir, false), Cow::Borrowed(_)));
    }

    #[test]
    fn probe_missing_clang_defaults_true() {
        assert!(probe_clang_gep_nuw("clang-definitely-not-installed-phase-test"));
    }

    #[test]
    fn host_probe_runs_without_panic() {
        let _ = clang_supports_gep_nuw();
    }
}
