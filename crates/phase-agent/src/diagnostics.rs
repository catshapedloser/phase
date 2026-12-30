use phase_ast::Program;
use phase_hir::{TypedHir, check_program};
use phase_lexer::{LexError, Span, TokenKind, tokenize};
use phase_parser::parse_program;
use serde::{Deserialize, Serialize};

use std::collections::HashMap;

#[path = "source_index.rs"]
mod source_index;
use source_index::{Source, is_ident_byte, letters, letters_within, slips_within};

/// Non-fabrication safety contract for `E_UNBOUND_VAR` / `E_UNRESOLVED` fix-its.
///
/// `phase-agent` emits structured edits ONLY for unambiguous, semantics-preserving repairs:
/// known stdlib imports (`use std::...`), cross-language aliases (`len(x)`, `assert_eq`,
/// `True`/`False`, C math aliases), or close in-scope identifier typos. It NEVER fabricates
/// stub functions/variables or deletes calls for nonexistent names like `frobnicate(1)`.
pub const UNKNOWN_IDENT_FIXIT_CONTRACT: &str = "never fabricate stub declarations or delete calls for unknown identifiers; emit structured edits only for unambiguous stdlib imports, known cross-language aliases, or in-scope typos";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagStage {
    Lexer,
    Parser,
    Hir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixApplicability {
    /// Safe to apply automatically for one-shot AI or IDE repair.
    MachineApplicable,
    /// Usually right, but may need a quick review before applying.
    MaybeIncorrect,
    /// Contains a placeholder or default choice the caller may want to refine.
    HasPlaceholders,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagEdit {
    pub start: u32,
    pub end: u32,
    pub replacement: String,
    pub description: String,
    pub applicability: FixApplicability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagSpan {
    pub file_id: u32,
    pub start: u32,
    pub end: u32,
    pub line: u32,
    pub col: u32,
}

impl From<Span> for DiagSpan {
    fn from(s: Span) -> Self {
        Self {
            file_id: s.file_id,
            start: s.start,
            end: s.end,
            line: s.line,
            col: s.col,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagLabel {
    pub message: String,
    pub span: DiagSpan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDiag {
    pub code: String,
    pub severity: DiagSeverity,
    pub stage: DiagStage,
    pub message: String,
    pub span: DiagSpan,
    pub node_id: Option<u32>,
    pub suggested_fix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explanation: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edits: Vec<DiagEdit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_labels: Vec<DiagLabel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub schema_version: u32,
    pub path: String,
    pub ok: bool,
    pub diagnostics: Vec<AgentDiag>,
}

pub fn to_pretty_json(report: &DiagnosticsReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

pub fn check_source_json(file_id: u32, path: &str, src: &str) -> DiagnosticsReport {
    check_source_json_with_hir(file_id, path, src).0
}

pub fn check_source_json_with_hir(
    file_id: u32,
    path: &str,
    src: &str,
) -> (DiagnosticsReport, Option<(Program, TypedHir)>) {
    let tokens = match tokenize(file_id, src) {
        Ok(toks) => toks,
        Err(lex_err) => {
            return (
                DiagnosticsReport {
                    schema_version: 1,
                    path: path.to_string(),
                    ok: false,
                    diagnostics: vec![map_lex_error(file_id, path, src, &lex_err)],
                },
                None,
            );
        }
    };

    let mut prog = match parse_program(&tokens) {
        Ok(p) => p,
        Err(parse_diags) => {
            let src = &Source::new(src);
            let diagnostics = parse_diags
                .into_iter()
                .map(|pd| {
                    let span: DiagSpan = pd.span.into();
                    let mut explanation = explain_parse_error(&pd.code, &pd.message);
                    let mut suggested_fix = suggest_parse_fix(&pd.code, &pd.message);
                    if pd.code == "E_PARSE_IDENT" && pd.message.contains("LBracket") {
                        if let Some((_, inner)) = parse_rust_style_attr(src, span.start as usize) {
                            explanation = Some(format!(
                                "Phase uses `#{inner}` attribute syntax without square brackets, not Rust's `#[{inner}]` syntax"
                            ));
                            suggested_fix = Some(format!(
                                "replace Rust-style `#[{inner}]` with Phase attribute `#{inner}`"
                            ));
                        }
                    } else if pd.code == "E_PARSE_ITEM" {
                        if let Some((found, repl, lang, hint)) = cross_lang_item_keyword_fix(src, span) {
                            explanation = Some(format!(
                                "Phase uses `{repl}` instead of {lang}'s `{found}` for top-level declarations"
                            ));
                            suggested_fix = Some(hint.to_string());
                        }
                    } else if pd.code == "E_FORMAT_SPEC" {
                        if let Some((_, _, _, _, fmt_expl, fmt_fix)) =
                            format_spec_fix(src, &pd.message, span)
                        {
                            explanation = Some(fmt_expl);
                            suggested_fix = Some(fmt_fix);
                        }
                    } else if pd.code == "E_PARSE_SEMI" && is_vec_macro_bang(src, span) {
                        explanation = Some("Phase has no `vec!` macro".to_string());
                        suggested_fix = Some(
                            "use an array literal `[...]` or region-allocated `alloc<T>(n) in r` instead of `vec![...]`"
                                .to_string(),
                        );
                    } else if pd.code == "E_PARSE_SEMI" {
                        if let Some((_, _, _, desc)) = rust_macro_bang_fix(src, span) {
                            explanation = Some("Phase has no `!` macros".to_string());
                            suggested_fix = Some(desc);
                        }
                    } else if let Some((_, _, _, stmt_expl, stmt_fix)) =
                        beginner_stmt_keyword_fix(src, &pd.code, span)
                    {
                        explanation = Some(stmt_expl);
                        suggested_fix = Some(stmt_fix);
                    }
                    let edits = build_edits_for_parse(src, &pd.code, &pd.message, span);
                    let diff = render_diff(path, src, &edits);
                    let related_labels =
                        build_related_labels_for_parse(file_id, src, &pd.code, &pd.message, span);
                    let clean_msg = sanitize_diag_message(&pd.message);
                    let clean_expl = explanation.map(|s| sanitize_diag_message(&s));
                    let clean_fix = suggested_fix.map(|s| sanitize_diag_message(&s));
                    AgentDiag {
                        suggested_fix: clean_fix,
                        explanation: clean_expl,
                        edits,
                        diff,
                        related_labels,
                        code: pd.code,
                        severity: DiagSeverity::Error,
                        stage: DiagStage::Parser,
                        message: clean_msg,
                        span,
                        node_id: None,
                    }
                })
                .collect();
            return (
                DiagnosticsReport {
                    schema_version: 1,
                    path: path.to_string(),
                    ok: false,
                    diagnostics,
                },
                None,
            );
        }
    };
    phase_ast::renumber_preorder(&mut prog);

    match check_program(&prog) {
        Ok(hir) => (
            DiagnosticsReport {
                schema_version: 1,
                path: path.to_string(),
                ok: true,
                diagnostics: Vec::new(),
            },
            Some((prog, hir)),
        ),
        Err(hir_diags) => {
            let src = &Source::new(src);
            let mut diagnostics: Vec<AgentDiag> = hir_diags
                .into_iter()
                .map(|hd| {
                    let span: DiagSpan = hd.span.into();
                    let mut explanation = explain_hir_error(&hd.code, &hd.message);
                    let edits = build_edits_for_hir(src, &hd.code, &hd.message, span);
                    let diff = render_diff(path, src, &edits);
                    let related_labels =
                        build_related_labels_for_hir(file_id, src, &hd.code, &hd.message, span);
                    let mut suggested_fix = suggest_hir_fix(&hd.code, &hd.message);
                    if hd.code == "E_UNBOUND_VAR" || hd.code == "E_UNRESOLVED" {
                        if let Some(ident) = extract_backtick_ident(&hd.message) {
                            if ident == "True" {
                                explanation = Some("Phase boolean literals are lowercase (`true`/`false`), not Python's `True`".to_string());
                            } else if ident == "False" {
                                explanation = Some("Phase boolean literals are lowercase (`true`/`false`), not Python's `False`".to_string());
                            } else if matches!(ident, "None" | "NULL" | "null" | "nullptr") {
                                explanation = Some(format!(
                                    "Phase does not use bare `{ident}` values; use an explicit `Option` enum or a concrete typed sentinel"
                                ));
                            } else if let Some((_, _, _, imp_expl, imp_fix)) =
                                missing_stdlib_import_fix(src, ident)
                            {
                                explanation = Some(imp_expl);
                                suggested_fix = Some(imp_fix);
                            } else if let Some((_, _, _, math_expl, math_fix)) =
                                c_math_alias_fix(src, ident, span)
                            {
                                explanation = Some(math_expl);
                                suggested_fix = Some(math_fix);
                            } else if !is_known_cross_lang_alias(ident) {
                                if let Some((best, source)) = suggest_unbound_ident(
                                    src,
                                    span.start as usize,
                                    span.end as usize,
                                    ident,
                                ) {
                                    suggested_fix = Some(format_unbound_suggestion_hint(
                                        ident, &best, source,
                                    ));
                                }
                            }
                        }
                    } else if hd.code == "E_TYPE_MISMATCH" {
                        if let Some((_, _, _, lit_expl, lit_fix)) =
                            numeric_literal_type_mismatch_fix(src, &hd.message, span)
                        {
                            explanation = Some(lit_expl);
                            suggested_fix = Some(lit_fix);
                        } else if let Some((_, _, _, rng_expl, rng_fix)) =
                            range_endpoint_suffix_fix(src, &hd.message, span)
                        {
                            explanation = Some(rng_expl);
                            suggested_fix = Some(rng_fix);
                        } else if let Some((_, _, _, semi_expl, semi_fix)) =
                            stray_return_semi_fix(src, &hd.message, span)
                        {
                            explanation = Some(semi_expl);
                            suggested_fix = Some(semi_fix);
                        } else if let Some((_, _, _, bin_expl, bin_fix)) =
                            binop_int_float_mismatch_fix(src, &hd.message, span)
                        {
                            explanation = Some(bin_expl);
                            suggested_fix = Some(bin_fix);
                        }
                    } else if hd.code == "E_INVALID_LITERAL_SUFFIX" {
                        if let Some((_, _, _, suf_expl, suf_fix)) =
                            invalid_literal_suffix_fix(src, &hd.message, span)
                        {
                            explanation = Some(suf_expl);
                            suggested_fix = Some(suf_fix);
                        }
                    } else if hd.code == "E_CLOSURE_COPY" && hd.message.contains("still has the old") {
                        explanation = Some("a `|x| ..` function copies the numbers around it when it is made".into());
                        suggested_fix = Some("move the `let` with the `|..|` below the change, or hand the value over each time: `|x, rate| x * rate`".into());
                    } else if hd.code == "E_IMMUT_ASSIGN" && hd.message.contains("is lent to this function") {
                        explanation = Some("a `&mut` input stands for something outside, and `*` reaches it".into());
                        suggested_fix = Some("write `*n += 1` for a number `n: &mut i64`; fields and places need no `*`: `p.n += 1`, `xs[0] = 5`".into());
                    } else if hd.code == "E_IMMUT_ASSIGN" && hd.message.contains(".set(i, value)") {
                        explanation = Some("`xs[i]` hands out a copy of what is there, so there is nothing to write to".into());
                        suggested_fix = Some("write `xs.set(i, value)` instead of `xs[i] = value`".into());
                    } else if hd.code == "E_IMMUT_ASSIGN" || hd.code == "E_IMMUT_BORROW" {
                        if let Some((_, _, _, ref_expl, ref_fix, _)) =
                            immut_ref_mutation_fix(src, &hd.message, span)
                        {
                            explanation = Some(ref_expl);
                            suggested_fix = Some(ref_fix);
                        }
                    } else if hd.code == "E_UNKNOWN_METHOD" {
                        if let Some((_, _, _, _, m_expl, m_fix)) =
                            unknown_method_fix(src, &hd.message, span)
                        {
                            explanation = Some(m_expl);
                            suggested_fix = Some(m_fix);
                        }
                    } else if hd.code == "E_FORMAT_SPEC" {
                        if let Some((_, _, _, _, fmt_expl, fmt_fix)) =
                            format_spec_fix(src, &hd.message, span)
                        {
                            explanation = Some(fmt_expl);
                            suggested_fix = Some(fmt_fix);
                        }
                    } else if hd.code == "E_FORMAT_TYPE" {
                        if let Some((_, _, _, ft_expl, ft_fix)) =
                            format_type_fix(src, &hd.message, span)
                        {
                            explanation = Some(ft_expl);
                            suggested_fix = Some(ft_fix);
                        }
                    } else if hd.code == "E_ARG_COUNT" {
                        if let Some((_, _, _, ac_expl, ac_fix)) =
                            arg_count_zero_args_fix(src, &hd.message, span)
                        {
                            explanation = Some(ac_expl);
                            suggested_fix = Some(ac_fix);
                        }
                    } else if hd.code == "E_UNKNOWN_FIELD" {
                        if let Some((field, owner, is_soa)) = extract_field_and_owner(&hd.message) {
                            if let Some((_, _, decl_fields)) =
                                find_type_decl_fields(src, owner, is_soa)
                            {
                                if let Some(best) = suggest_closest_name(&decl_fields, field) {
                                    let kind = if is_soa { "soa table" } else { "struct" };
                                    suggested_fix = Some(format!(
                                        "did you mean `{best}` on {kind} `{owner}`?"
                                    ));
                                }
                            }
                        }
                    }
                    let clean_msg = sanitize_diag_message(&hd.message);
                    let clean_expl = explanation.map(|s| sanitize_diag_message(&s));
                    let clean_fix = suggested_fix.map(|s| sanitize_diag_message(&s));
                    AgentDiag {
                        suggested_fix: clean_fix,
                        explanation: clean_expl,
                        edits,
                        diff,
                        related_labels,
                        code: hd.code,
                        severity: DiagSeverity::Error,
                        stage: DiagStage::Hir,
                        message: clean_msg,
                        span,
                        node_id: hd.node_id.map(|id| id.0),
                    }
                })
                .collect();
            synthesize_swapped_arg_fixes(src, path, &mut diagnostics);
            (
                DiagnosticsReport {
                    schema_version: 1,
                    path: path.to_string(),
                    ok: false,
                    diagnostics,
                },
                None,
            )
        }
    }
}

/// `edits` in file order, or why they can't be applied to `src`.
fn edits_in_order<'e>(src: &str, edits: &'e [DiagEdit]) -> Result<Vec<&'e DiagEdit>, String> {
    let len = src.len();
    let mut sorted: Vec<&DiagEdit> = edits.iter().collect();
    sorted.sort_by_key(|e| (e.start, e.end));

    let mut prev_end = 0usize;
    for edit in &sorted {
        let start = edit.start as usize;
        let end = edit.end as usize;
        if start > end || end > len {
            return Err(format!(
                "edit span {start}..{end} out of bounds for source length {len}"
            ));
        }
        if !src.is_char_boundary(start) || !src.is_char_boundary(end) {
            return Err(format!("edit span {start}..{end} splits a UTF-8 character"));
        }
        if start < prev_end {
            return Err(format!(
                "overlapping edit spans around byte offset {start} (previous edit ended at {prev_end})"
            ));
        }
        prev_end = end;
    }
    Ok(sorted)
}

/// The text of `src[from..to]` after `sorted`, which all lie inside it.
fn edited(src: &str, from: usize, to: usize, sorted: &[&DiagEdit]) -> String {
    let mut out = String::with_capacity(to - from);
    let mut at = from;
    for edit in sorted {
        out.push_str(&src[at..edit.start as usize]);
        out.push_str(&edit.replacement);
        at = edit.end as usize;
    }
    out.push_str(&src[at..to]);
    out
}

/// Applies non-overlapping UTF-8 byte-span edits to `src` for one-shot repair.
pub fn apply_edits_to_source(src: &str, edits: &[DiagEdit]) -> Result<String, String> {
    let sorted = edits_in_order(src, edits)?;
    Ok(edited(src, 0, src.len(), &sorted))
}

/// Applies all `MachineApplicable` non-overlapping edits from a report in one shot.
/// Returns `(patched_source, applied_edit_count)`.
pub fn apply_machine_applicable_fixes(
    src: &str,
    report: &DiagnosticsReport,
) -> Result<(String, usize), String> {
    let mut edits: Vec<DiagEdit> = Vec::new();
    for diag in &report.diagnostics {
        for edit in &diag.edits {
            if edit.applicability == FixApplicability::MachineApplicable {
                edits.push(edit.clone());
            }
        }
    }
    if edits.is_empty() {
        return Ok((src.to_string(), 0));
    }
    // Deduplicate identical spans/replacements emitted by cascading diagnostics.
    edits.sort_by(|a, b| (a.start, a.end, &a.replacement).cmp(&(b.start, b.end, &b.replacement)));
    edits.dedup_by(|a, b| a.start == b.start && a.end == b.end && a.replacement == b.replacement);
    let count = edits.len();
    let patched = apply_edits_to_source(src, &edits)?;
    Ok((patched, count))
}

/// Builds a human-readable unified diff preview with 1 line of context and exact hunk counts.
pub fn render_unified_diff(path: &str, src: &str, edits: &[DiagEdit]) -> Option<String> {
    if edits.is_empty() {
        return None;
    }
    render_diff(path, &Source::new(src), edits)
}

/// Compares the file before and after `edits`, but reads only the lines the edits touch: every line
/// above and below them is the same on both sides.
fn render_diff(path: &str, src: &Source, edits: &[DiagEdit]) -> Option<String> {
    let sorted = edits_in_order(src, edits).ok()?;
    let first = src.line_of(sorted.first()?.start as usize);
    let last = src.line_of(sorted.last()?.end as usize);
    let (from, to) = (src.line_start(first), src.line_start(last + 1));
    let patched = edited(src, from, to, &sorted);
    if patched == src[from..to] {
        return None;
    }
    let patched: Vec<&str> = patched.lines().collect();

    // The first line below the edits, counted in the old file and in the new one.
    let old_below = (last + 1).min(src.line_count());
    let new_below = first + patched.len();
    let old_count = src.line_count();
    let new_count = new_below + (old_count - old_below);
    let old_line = |n: usize| src.line(n);
    let new_line = |n: usize| {
        if n < first {
            src.line(n)
        } else if n < new_below {
            patched.get(n - first).copied()
        } else {
            src.line(n - new_below + old_below)
        }
    };

    let mut prefix = first;
    while prefix < old_count && prefix < new_count && old_line(prefix) == new_line(prefix) {
        prefix += 1;
    }

    // The same number of lines is left on both sides, and the lines above may have claimed some.
    let claimed = prefix.saturating_sub(old_below.min(new_below));
    let mut old_end = old_below + claimed;
    let mut new_end = new_below + claimed;
    while old_end > prefix && new_end > prefix && old_line(old_end - 1) == new_line(new_end - 1) {
        old_end -= 1;
        new_end -= 1;
    }

    if prefix == old_end && prefix == new_end {
        return None;
    }

    let ctx_start = prefix.saturating_sub(1);
    let old_ctx_end = (old_end + 1).min(old_count);
    let new_ctx_end = (new_end + 1).min(new_count);
    let old_shown = old_ctx_end.saturating_sub(ctx_start);
    let new_shown = new_ctx_end.saturating_sub(ctx_start);

    let mut out = String::new();
    out.push_str(&format!("--- a/{path}\n+++ b/{path}\n"));
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        ctx_start + 1,
        old_shown,
        ctx_start + 1,
        new_shown
    ));
    for line in (ctx_start..prefix).filter_map(old_line) {
        out.push_str(&format!(" {line}\n"));
    }
    for line in (prefix..old_end).filter_map(old_line) {
        out.push_str(&format!("-{line}\n"));
    }
    for line in (prefix..new_end).filter_map(new_line) {
        out.push_str(&format!("+{line}\n"));
    }
    for line in (old_end..old_ctx_end).filter_map(old_line) {
        out.push_str(&format!(" {line}\n"));
    }
    Some(out)
}

/// Renders one diagnostic in a crisp human-readable format with exact spans,
/// carets, causal explanation, help hint, and unified diff preview.
pub fn format_diagnostic_human(path: &str, src: &str, diag: &AgentDiag) -> String {
    format_diagnostic(path, &Source::new(src), diag)
}

fn format_diagnostic(path: &str, src: &Source, diag: &AgentDiag) -> String {
    let sev = match diag.severity {
        DiagSeverity::Error => "error",
        DiagSeverity::Warning => "warning",
    };
    let stage = match diag.stage {
        DiagStage::Lexer => "lexer",
        DiagStage::Parser => "parser",
        DiagStage::Hir => "hir",
    };
    let line_num = diag.span.line.max(1) as usize;
    let col_num = diag.span.col.max(1) as usize;

    let mut out = String::new();
    out.push_str(&format!(
        "{sev}[{}] ({stage}): {}\n",
        diag.code, diag.message
    ));
    out.push_str(&format!("  --> {path}:{line_num}:{col_num}\n"));

    let max_line_num = diag
        .related_labels
        .iter()
        .map(|l| l.span.line.max(1) as usize)
        .fold(line_num, usize::max);
    let gutter_w = max_line_num.to_string().len();

    let span_char_len = |span: DiagSpan, line_text: &str, start_col: usize| -> usize {
        let s = (span.start as usize).min(src.len());
        let e = (span.end as usize).min(src.len()).max(s);
        let raw_chars = src
            .get(s..e)
            .map(|slice| slice.chars().count())
            .unwrap_or(0);
        let max_w = line_text.chars().count().saturating_sub(start_col).max(1);
        if raw_chars == 0 {
            1
        } else {
            raw_chars.min(max_w).max(1)
        }
    };

    if let Some(line_text) = src.line(line_num.saturating_sub(1)) {
        let pad = " ".repeat(gutter_w);
        out.push_str(&format!("{pad} |\n"));
        out.push_str(&format!("{line_num:>gutter_w$} | {line_text}\n"));

        let start_col = col_num.saturating_sub(1);
        let caret_len = span_char_len(diag.span, line_text, start_col);
        let spaces = " ".repeat(start_col);
        let carets = "^".repeat(caret_len);
        out.push_str(&format!("{pad} | {spaces}{carets}\n"));
    }

    for label in &diag.related_labels {
        let lbl_line = label.span.line.max(1) as usize;
        let lbl_col = label.span.col.max(1) as usize;
        out.push_str(&format!(
            "  note: {} ({path}:{lbl_line}:{lbl_col})\n",
            label.message
        ));
        if let Some(line_text) = src.line(lbl_line.saturating_sub(1)) {
            let pad = " ".repeat(gutter_w);
            out.push_str(&format!("  {lbl_line:>gutter_w$} | {line_text}\n"));
            let start_col = lbl_col.saturating_sub(1);
            let mark_len = span_char_len(label.span, line_text, start_col);
            let spaces = " ".repeat(start_col);
            let dashes = "-".repeat(mark_len);
            out.push_str(&format!("  {pad} | {spaces}{dashes}\n"));
        }
    }

    if let Some(cause) = &diag.explanation {
        out.push_str(&format!("  = cause: {cause}\n"));
    }
    if let Some(fix) = &diag.suggested_fix {
        out.push_str(&format!("  = help: {fix}\n"));
    }
    if !diag.edits.is_empty() {
        out.push_str(&format!(
            "  = patch: {} structured edit(s) available\n",
            diag.edits.len()
        ));
    }
    if let Some(diff) = &diag.diff {
        out.push_str("  = diff:\n");
        for line in diff.lines() {
            out.push_str(&format!("    {line}\n"));
        }
    }
    out
}

/// Renders an entire `DiagnosticsReport` as human-readable text.
pub fn format_report_human(report: &DiagnosticsReport, src: &str) -> String {
    if report.ok || report.diagnostics.is_empty() {
        return format!("ok: {}\n", report.path);
    }
    let src = &Source::new(src);
    let mut out = String::new();
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format_diagnostic(&report.path, src, diag));
    }
    let count = report.diagnostics.len();
    let patchable = report
        .diagnostics
        .iter()
        .filter(|d| !d.edits.is_empty())
        .count();
    out.push_str(&format!(
        "\nfound {count} error(s) ({patchable} with structured fix-it patch)\n"
    ));
    out
}

fn map_lex_error(file_id: u32, path: &str, src: &str, err: &LexError) -> AgentDiag {
    let (code, line, col, offset, len, fix) = match err {
        LexError::UnexpectedChar {
            ch,
            line,
            col,
            offset,
        } => {
            let hint = if *ch == '?' {
                "the '?' try operator is not supported yet; remove '?' and handle the check with 'match' or 'if' instead".to_string()
            } else {
                format!("remove or replace unexpected character '{ch}'")
            };
            (
                "E_LEX_UNEXPECTED_CHAR",
                *line,
                *col,
                *offset,
                ch.len_utf8() as u32,
                Some(hint),
            )
        }
        LexError::UnterminatedString { line, col, offset } => (
            "E_LEX_UNTERMINATED_STRING",
            *line,
            *col,
            *offset,
            1,
            Some("close the string literal with a matching '\"'".to_string()),
        ),
        LexError::UnterminatedChar { line, col, offset } => (
            "E_LEX_UNTERMINATED_CHAR",
            *line,
            *col,
            *offset,
            1,
            Some("close the character literal with a matching '\\''".to_string()),
        ),
        LexError::InvalidCharLiteral {
            line, col, offset, ..
        } => (
            "E_LEX_INVALID_CHAR",
            *line,
            *col,
            *offset,
            1,
            Some("character literals must contain exactly one Unicode scalar or escape".to_string()),
        ),
        LexError::UnterminatedBlockComment { line, col, offset } => (
            "E_LEX_UNTERMINATED_COMMENT",
            *line,
            *col,
            *offset,
            2,
            Some("add a matching '*/' to close the nested block comment".to_string()),
        ),
        LexError::InvalidEscape {
            ch,
            line,
            col,
            offset,
        } => (
            "E_LEX_INVALID_ESCAPE",
            *line,
            *col,
            *offset,
            2,
            Some(format!(
                "replace invalid escape '\\{ch}' with a valid escape (\\n, \\r, \\t, \\\\, \\\", \\', \\0, \\xHH, \\u{{...}})"
            )),
        ),
        LexError::InvalidNumber {
            raw,
            line,
            col,
            offset,
            ..
        } => (
            "E_LEX_INVALID_NUMBER",
            *line,
            *col,
            *offset,
            raw.len().max(1) as u32,
            Some(format!("fix numeric literal syntax near '{raw}'")),
        ),
    };
    let end = (offset.saturating_add(len)).min(src.len() as u32);
    let span = DiagSpan {
        file_id,
        start: offset,
        end,
        line,
        col,
    };
    let msg = err.to_string();
    let explanation = explain_lex_error(code);
    let edits = build_edits_for_lex(src, code, span);
    let diff = render_unified_diff(path, src, &edits);
    AgentDiag {
        code: code.to_string(),
        severity: DiagSeverity::Error,
        stage: DiagStage::Lexer,
        message: msg,
        span,
        node_id: None,
        suggested_fix: fix,
        explanation,
        edits,
        diff,
        related_labels: Vec::new(),
    }
}

fn explain_lex_error(code: &str) -> Option<String> {
    let text = match code {
        "E_LEX_UNEXPECTED_CHAR" => "the lexer encountered a character that is not valid in Phase source syntax outside strings or comments",
        "E_LEX_UNTERMINATED_STRING" => "a string literal started with '\"' and reached newline or end-of-file without a closing quote",
        "E_LEX_UNTERMINATED_CHAR" => "a character literal started with '\\'' without a matching closing quote",
        "E_LEX_INVALID_CHAR" => "character literals in Phase represent exactly one Unicode scalar value or valid escape sequence",
        "E_LEX_UNTERMINATED_COMMENT" => "Phase block comments nest (`/* ... */`), and at least one opening `/*` was never closed",
        "E_LEX_INVALID_ESCAPE" => "the backslash escape inside a string or char literal is not recognized by the Phase lexer",
        "E_LEX_INVALID_NUMBER" => "the numeric literal has malformed digits, radix prefix, exponent, or type suffix",
        _ => return None,
    };
    Some(text.to_string())
}

fn explain_parse_error(code: &str, message: &str) -> Option<String> {
    let text = match code {
        "E_PARSE_SEMI" => "two statements on one line need `;` or a new line between them",
        "E_PARSE_ATTR" => "attributes like `#repr(C)` must either omit parentheses or include at least one argument",
        "E_PARSE_ASSIGN" => "only assignable memory places (variables, fields, dereferences, or indexed elements) may appear on the left side of `=`",
        "E_PARSE_IDENT" => "the parser expected a valid identifier name at this position",
        "E_PARSE_TYPE" => "the parser expected a type expression after `:` or `->`",
        "E_PARSE_DIM" => "quantum register dimensions in `qreg<...>` must be compile-time integers, identifiers, or parenthesized expressions",
        "E_PARSE_EXTERN" => "`extern` declarations require an explicit ABI string literal such as `\"C\"`",
        "E_PARSE_REDUCE" => "`par reduce(op, init)` requires a known associative reduction operator",
        "E_PARSE_SOA_LOCALITY" => "`soa` column locality annotations accept only `@hot` or `@cold`",
        "E_PARSE_EXPR" => "the token here cannot begin a valid Phase expression",
        "E_PARSE_ITEM" => "only top-level declarations (`fn`, `struct`, `enum`, `soa`, `extern`, `type`, `qkernel`, or `#attr`) are allowed at module scope",
        "E_PARSE_TOP_LEVEL_MAIN" => "top-level script statements cannot be mixed with an explicit `fn main` in the same file",
        "E_FORMAT_SPEC" => "a format placeholder or specifier inside a string interpolation or `format`/`print` template is malformed",
        "E_FORMAT_EXPR" => "an expression embedded inside `{...}` in an interpolated string failed to lex or parse",
        "E_PARSE_PATTERN" => "the token here cannot begin a valid match or let-binding pattern",
        "E_PARSE_STMT" => "the token here cannot begin a valid statement inside a block",
        "E_LIST_TYPE" => "a list that grows and an array of a fixed length are two different types here",
        "E_PARSE_UNEXPECTED" => "this token does not fit the active grammar production at this position",
        _ if message.contains("expected '}'") => "an opening `{` block or struct literal is missing its matching closing `}`",
        _ if message.contains("expected ')'") => "an opening `(` call, parameter list, or grouped expression is missing its matching `)`",
        _ if message.contains("expected ']'") => "an opening `[` index or slice expression is missing its matching `]`",
        _ if message.contains("expected '>'") => "an opening `<` generic, tensor, or quantum type argument list is missing its matching `>`",
        _ if message.contains("expected ','") => "consecutive arguments, fields, or tuple elements must be separated by `,`",
        _ if message.contains("expected ';'") => "the previous statement is missing a terminating `;`",
        _ => return None,
    };
    Some(text.to_string())
}

fn explain_hir_error(code: &str, _message: &str) -> Option<String> {
    let text = match code {
        "E_USE_AFTER_MOVE" => "a non-Copy value was moved into an earlier expression and cannot be read again unless duplicated or borrowed",
        "E_USE_AFTER_FREE" => "text, bytes and references only look at memory that something else owns; once the owner is freed there is nothing left to look at",
        "E_LIN_LEAK" => "a linear resource (`qbit`, `qreg`, or `lin struct`) must be consumed exactly once on every control-flow path",
        "E_LIN_BRANCH_MISMATCH" => "branches of an `if`/`else` or `match` disagreed on whether a linear binding was consumed",
        "E_QUANTUM_CLONE" => "the no-cloning theorem forbids duplicating `qbit` or `qreg<N>` values",
        "E_QUANTUM_SHARED_BORROW" => "quantum state operations require exclusive `&mut` access to prevent aliasing qubits",
        "E_REGION_ESCAPE" => "a value allocated in a lexical `region r` cannot outlive `r`, because the arena is reclaimed deterministically at scope exit",
        "E_BORROW_ALIAS" => "mutable borrows require exclusive access; no overlapping `&` or `&mut` borrow of the same binding may be live simultaneously",
        "E_PAR_ALIAS" => "inside `par for`/`par reduce`, writes must be provably disjoint per iteration to guarantee data-race freedom",
        "E_NO_ACTIVE_REGION" => "non-scalar allocations in Phase must belong to an explicit lexical `region r { ... }` slab (zero hidden GC)",
        "E_HIDDEN_ALLOC" => "Phase forbids implicit heap allocation outside an explicit lexical region slab",
        "E_MODE_MISMATCH" => "a composite type's ownership mode must be at least as strict as its strictest field (`copy < aff < lin`)",
        "E_UNKNOWN_FIELD" => "the referenced field or column name does not exist on this struct or `soa` table",
        "E_RESERVED_FIELD" => "`len` is reserved for the built-in row count property on `soa` tables",
        "E_DUPLICATE_FIELD" => "each column name inside an `soa` table must be unique",
        "E_SOA_COLUMN_TYPE" => "`soa` columns require zero-initializable Copy/POD types so arenas stay contiguous and safe",
        "E_UNKNOWN_METHOD" => "no built-in method or callable field with this name exists for the receiver type",
        "E_NOT_CALLABLE" => "this field holds a value rather than a callable function",
        "E_ARG_COUNT" => "the number of arguments supplied does not match the callee signature",
        "E_DEREF_NON_PTR" => "the `*` dereference operator applies only to references (`&T`, `&mut T`) or raw pointers (`*T`)",
        "E_IMMUT_ASSIGN" => "bindings in Phase are immutable by default; mutation requires `let mut`",
        "E_CHANGE_LOST" => "a function or a loop that gets a struct by its plain type works on a copy of it",
        "E_CLOSURE_COPY" => "a `|x| ..` function can read what is around it, and can't change it",
        "E_IMMUT_BORROW" => "taking `&mut` requires the target binding to be declared `let mut`",
        "E_INT_LITERAL_OVERFLOW" => "the integer literal value falls outside the representable range of its target type",
        "E_INVALID_ATTR" => "the attribute name or argument list does not match any recognized Phase compiler attribute",
        "E_INVALID_LITERAL_SUFFIX" => "the numeric literal suffix is not a supported Phase primitive width",
        "E_LIN_IN_REGION_ALLOC" => "linear resources require deterministic consume tracking and cannot be stored in region slabs",
        "E_NOT_DUP" => "`dup(...)` is restricted to `T: Dup` non-linear values",
        "E_PAR_IMPURE" => "parallel loop bodies must be pure and free of I/O or global barriers",
        "E_TYPE_MISMATCH" => "the inferred type of this expression does not match the type required by its context",
        "E_UNBOUND_VAR" => "no variable, parameter, or function with this name is in scope here",
        "E_UNRESOLVED" => "the referenced symbol could not be resolved in the current scope or module",
        "E_UNSUPPORTED_GENERIC_SOA" => "`soa` tables require concrete column types to compute exact memory layout",
        "E_FORMAT_TEMPLATE" => "format and print template builtins require a string literal as their first argument so placeholders are checked at compile time",
        "E_FORMAT_SPEC" => "a format placeholder or specifier inside the template string is malformed or unsupported",
        "E_BROKEN_REQUIRES" => "the function says what it needs with `requires`, and this call can never give it that, so the program would only stop here",
        "E_BROKEN_ENSURES" => "the function promises something about its answer with `ensures`, and this answer can never keep it",
        "E_FORMAT_TYPE" => "the value passed for this format placeholder does not match the type required by its format specifier",
        "W_UNUSED_VAR" | "E_UNUSED_VAR" => "this local binding is never read; prefix it with `_` to mark it intentionally unused",
        "E_DIV_ZERO" => "the verifier could not prove the divisor is non-zero on all reachable paths",
        "E_OVERFLOW" => "the verifier could not prove this arithmetic operation stays within integer bounds",
        "E_NAN" => "the verifier could not prove floating-point inputs cannot produce NaN",
        "E_INDEX_OOB" => "the verifier could not prove the array/slice index is strictly less than the length",
        _ => return None,
    };
    Some(text.to_string())
}

fn build_edits_for_lex(src: &str, code: &str, span: DiagSpan) -> Vec<DiagEdit> {
    let start = span.start as usize;
    let end = (span.end as usize).min(src.len());
    match code {
        "E_LEX_UNTERMINATED_STRING" => {
            if start < src.len() {
                let tail = &src[start..];
                let line_end = tail.find('\n').map(|i| start + i).unwrap_or(src.len());
                vec![DiagEdit {
                    start: line_end as u32,
                    end: line_end as u32,
                    replacement: "\"".to_string(),
                    description: "insert missing closing quote".to_string(),
                    applicability: FixApplicability::MaybeIncorrect,
                }]
            } else {
                Vec::new()
            }
        }
        "E_LEX_UNTERMINATED_CHAR" => vec![DiagEdit {
            start: end as u32,
            end: end as u32,
            replacement: "'".to_string(),
            description: "insert missing closing single quote".to_string(),
            applicability: FixApplicability::MaybeIncorrect,
        }],
        "E_LEX_UNTERMINATED_COMMENT" => vec![DiagEdit {
            start: src.len() as u32,
            end: src.len() as u32,
            replacement: " */".to_string(),
            description: "close unterminated block comment at end of file".to_string(),
            applicability: FixApplicability::MaybeIncorrect,
        }],
        _ => Vec::new(),
    }
}

fn parse_rust_style_attr(src: &str, lbracket_byte: usize) -> Option<(usize, String)> {
    let bytes = src.as_bytes();
    if lbracket_byte == 0 || lbracket_byte >= bytes.len() {
        return None;
    }
    if bytes[lbracket_byte - 1] != b'#' || bytes[lbracket_byte] != b'[' {
        return None;
    }
    let mut i = lbracket_byte + 1;
    let mut depth = 1usize;
    let mut in_str = false;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' {
            return None;
        }
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    let inner = src.get(lbracket_byte + 1..i)?.trim();
                    let first = inner.chars().next()?;
                    if !(first.is_ascii_alphabetic() || first == '_') {
                        return None;
                    }
                    return Some((i, inner.to_string()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn cross_lang_item_keyword_fix(
    src: &str,
    span: DiagSpan,
) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let found = src.get(start..end)?;
    match found {
        "def" => Some(("def", "fn", "Python", "replace `def` with `fn` for Phase function declarations")),
        "func" => Some(("func", "fn", "Go/Swift", "replace `func` with `fn` for Phase function declarations")),
        "function" => Some(("function", "fn", "JavaScript/TypeScript", "replace `function` with `fn` for Phase function declarations")),
        "class" => Some(("class", "struct", "OOP", "replace `class` with `struct` (Phase uses structs and impl blocks)")),
        _ => None,
    }
}

/// Detects common beginner statement-level binding keyword mistakes and returns
/// `(replace_start, replace_end, replacement, explanation, suggested_fix)`:
/// - `var x = ...` -> `let mut x = ...`
/// - `val x = ...` / `const x = ...` -> `let x = ...`
/// - `lte x = ...` / `elt x = ...` (`let` typo) -> `let x = ...`
/// - `mut let x = ...` -> `let mut x = ...`
fn beginner_stmt_keyword_fix(
    src: &Source,
    code: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String, String)> {
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let bytes = src.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';

    let followed_by_binding_ident = |after_kw: usize| -> bool {
        let mut p = after_kw;
        while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
            p += 1;
        }
        if p == after_kw || p >= bytes.len() || !(bytes[p].is_ascii_alphabetic() || bytes[p] == b'_') {
            return false;
        }
        let mut q = p;
        while q < bytes.len() && is_ident(bytes[q]) {
            q += 1;
        }
        if &src[p..q] == "mut" {
            let mut r = q;
            while r < bytes.len() && matches!(bytes[r], b' ' | b'\t') {
                r += 1;
            }
            if r == q || r >= bytes.len() || !(bytes[r].is_ascii_alphabetic() || bytes[r] == b'_') {
                return false;
            }
            q = r;
            while q < bytes.len() && is_ident(bytes[q]) {
                q += 1;
            }
        }
        while q < bytes.len() && matches!(bytes[q], b' ' | b'\t') {
            q += 1;
        }
        matches!(bytes.get(q), Some(b'=' | b':'))
    };

    if code == "E_PARSE_UNEXPECTED" && src.get(start..end) == Some("=") {
        // Untyped local `const x = 1` inside a function body: offer `let x = 1`.
        let line_start = src[..start].rfind('\n').map_or(0, |i| i + 1);
        let prefix = src[line_start..start].trim_start();
        if let Some(rest) = prefix.strip_prefix("const") {
            let after_kw = rest.trim_start();
            let kw_offset = src[line_start..start].len() - prefix.len();
            let kw_start = line_start + kw_offset;
            let kw_end = kw_start + 5;
            let (opens, closes) = src.braces_before(kw_start);
            if opens > closes
                && !rest.is_empty()
                && rest.as_bytes()[0].is_ascii_whitespace()
                && !after_kw.is_empty()
                && after_kw.bytes().all(|b| is_ident(b) || b == b' ' || b == b'\t')
            {
                return Some((
                    kw_start,
                    kw_end,
                    "let".to_string(),
                    "Untyped local `const` requires `: type`; use `let` for a local binding"
                        .to_string(),
                    "replace `const` with `let`".to_string(),
                ));
            }
        }
    }

    if code == "E_PARSE_EXPR" {
        let tok = src.get(start..end)?;
        if tok == "const" && followed_by_binding_ident(end) {
            return Some((
                start,
                end,
                "let".to_string(),
                "Phase declares immutable local bindings with `let`, not `const`".to_string(),
                "replace `const` with `let`".to_string(),
            ));
        }
        if tok == "mut" {
            let mut p = end;
            while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                p += 1;
            }
            if src.get(p..)?.starts_with("let") {
                let after_let = p + 3;
                if after_let < bytes.len()
                    && matches!(bytes[after_let], b' ' | b'\t')
                    && followed_by_binding_ident(after_let)
                {
                    return Some((
                        start,
                        after_let,
                        "let mut".to_string(),
                        "Phase places `mut` after `let` (`let mut`), not before it".to_string(),
                        "replace `mut let` with `let mut`".to_string(),
                    ));
                }
            }
        }
    }

    if code == "E_PARSE_SEMI" {
        // Parser saw `<kw> <ident> = ...` as an expression `<kw>` followed by `<ident>` without `;`.
        let mut p = start;
        while p > 0 && matches!(bytes[p - 1], b' ' | b'\t') {
            p -= 1;
        }
        let kw_end = p;
        while p > 0 && is_ident(bytes[p - 1]) {
            p -= 1;
        }
        let kw_start = p;
        // Must be the first token on its line (or right after `{` / `;`).
        let mut q = kw_start;
        while q > 0 && matches!(bytes[q - 1], b' ' | b'\t') {
            q -= 1;
        }
        let at_stmt_start = q == 0 || matches!(bytes[q - 1], b'\n' | b'\r' | b'{' | b';');
        if at_stmt_start && kw_start < kw_end && followed_by_binding_ident(kw_end) {
            let kw = src.get(kw_start..kw_end)?;
            return match kw {
                "var" => Some((
                    kw_start,
                    kw_end,
                    "let mut".to_string(),
                    "Phase uses `let mut` instead of `var` for mutable local bindings".to_string(),
                    "replace `var` with `let mut`".to_string(),
                )),
                "val" => Some((
                    kw_start,
                    kw_end,
                    "let".to_string(),
                    "Phase uses `let` instead of `val` for immutable local bindings".to_string(),
                    "replace `val` with `let`".to_string(),
                )),
                "lte" | "elt" => Some((
                    kw_start,
                    kw_end,
                    "let".to_string(),
                    format!("`{kw}` looks like a typo for the `let` binding keyword"),
                    format!("replace `{kw}` with `let`"),
                )),
                _ => None,
            };
        }
    }
    None
}

fn is_vec_macro_bang(src: &str, span: DiagSpan) -> bool {
    let start = (span.start as usize).min(src.len());
    let bytes = src.as_bytes();
    if bytes.get(start) != Some(&b'!') || bytes.get(start + 1) != Some(&b'[') {
        return false;
    }
    let mut p = start;
    while p > 0 && (bytes[p - 1].is_ascii_alphanumeric() || bytes[p - 1] == b'_') {
        p -= 1;
    }
    src.get(p..start) == Some("vec")
}

fn rust_macro_bang_fix(src: &str, span: DiagSpan) -> Option<(usize, usize, String, String)> {
    let start = (span.start as usize).min(src.len());
    let bytes = src.as_bytes();
    if bytes.get(start) != Some(&b'!') || bytes.get(start + 1) != Some(&b'(') {
        return None;
    }
    let mut p = start;
    while p > 0 && (bytes[p - 1].is_ascii_alphanumeric() || bytes[p - 1] == b'_') {
        p -= 1;
    }
    let name = src.get(p..start)?;
    if matches!(name, "println" | "eprintln" | "print" | "eprint" | "format") {
        Some((
            start,
            start + 1,
            String::new(),
            format!("Phase has no `!` macros; remove `!` to call `{name}(...)`"),
        ))
    } else {
        None
    }
}

/// `[str]` and `Vec<str>` are `List<str>`, whatever is in them. `String` is `str`.
fn list_type_fix(src: &Source, code: &str, message: &str, span: DiagSpan) -> Vec<DiagEdit> {
    if code != "E_LIST_TYPE" && !(code == "E_UNKNOWN_TYPE" && message.contains("; write `")) {
        return Vec::new();
    }
    let Some(text) = src.get(span.start as usize..span.end as usize).map(str::trim) else { return Vec::new() };
    let inside = |open: char, close: char| Some(text[text.find(open)? + 1..].strip_suffix(close)?.trim());
    let list = if code == "E_LIST_TYPE" { inside('[', ']') } else { inside('<', '>') };
    let replacement = match list {
        Some(one) => format!("List<{one}>"),
        None if code == "E_UNKNOWN_TYPE" => "str".to_string(),
        None => return Vec::new(),
    };
    vec![DiagEdit {
        start: span.start,
        end: span.end,
        description: format!("write `{replacement}`"),
        replacement,
        applicability: FixApplicability::MachineApplicable,
    }]
}

fn build_edits_for_parse(src: &Source, code: &str, message: &str, span: DiagSpan) -> Vec<DiagEdit> {
    let list = list_type_fix(src, code, message, span);
    if !list.is_empty() {
        return list;
    }
    let start = (span.start as usize).min(src.len());
    if code == "E_PARSE_SEMI" {
        if is_vec_macro_bang(src, span) {
            return Vec::new();
        }
        if let Some((s, e, repl, desc)) = rust_macro_bang_fix(src, span) {
            return vec![DiagEdit {
                start: s as u32,
                end: e as u32,
                replacement: repl,
                description: desc,
                applicability: FixApplicability::MachineApplicable,
            }];
        }
    }
    if let Some((s, e, repl, _, desc)) = beginner_stmt_keyword_fix(src, code, span) {
        return vec![DiagEdit {
            start: s as u32,
            end: e as u32,
            replacement: repl,
            description: desc,
            applicability: FixApplicability::MachineApplicable,
        }];
    }
    if code == "E_PARSE_IDENT" && message.contains("LBracket") {
        if let Some((close_byte, inner)) = parse_rust_style_attr(src, start) {
            return vec![DiagEdit {
                start: (start - 1) as u32,
                end: (close_byte + 1) as u32,
                replacement: format!("#{inner}"),
                description: format!("replace Rust-style `#[{inner}]` with Phase attribute `#{inner}`"),
                applicability: FixApplicability::MachineApplicable,
            }];
        }
    }
    if code == "E_FORMAT_SPEC" {
        if let Some((s, e, repl, app, _, desc)) = format_spec_fix(src, message, span) {
            return vec![DiagEdit {
                start: s as u32,
                end: e as u32,
                replacement: repl,
                description: desc,
                applicability: app,
            }];
        }
    }
    if code == "E_PARSE_ITEM" {
        if let Some((found, repl, _, hint)) = cross_lang_item_keyword_fix(src, span) {
            let end = (span.end as usize).min(src.len());
            if src.get(start..end) == Some(found) {
                return vec![DiagEdit {
                    start: start as u32,
                    end: end as u32,
                    replacement: repl.to_string(),
                    description: hint.to_string(),
                    applicability: FixApplicability::MaybeIncorrect,
                }];
            }
        }
    }
    if code == "E_PARSE_SEMI" || message.contains("expected ';'") {
        let mut insert_pos = start;
        if insert_pos > 0 && insert_pos <= src.len() && src.is_char_boundary(insert_pos) {
            // Walk back across leading whitespace on the token line so ';' lands right after the previous statement token.
            let bytes = src.as_bytes();
            let mut p = insert_pos;
            while p > 0 && matches!(bytes[p - 1], b' ' | b'\t' | b'\r' | b'\n') {
                p -= 1;
            }
            if p > 0 && bytes[p - 1] != b';' && bytes[p - 1] != b'{' {
                insert_pos = p;
            }
        }
        return vec![DiagEdit {
            start: insert_pos as u32,
            end: insert_pos as u32,
            replacement: ";".to_string(),
            description: "insert missing ';'".to_string(),
            applicability: FixApplicability::MachineApplicable,
        }];
    }
    let delim = if message.contains("expected '}'") {
        Some(("}", "insert missing closing '}'"))
    } else if message.contains("expected ')'") {
        Some((")", "insert missing closing ')'"))
    } else if message.contains("expected ']'") {
        Some(("]", "insert missing closing ']'"))
    } else if message.contains("expected '>'") {
        Some((">", "insert missing closing '>'"))
    } else if message.contains("expected ','") {
        Some((",", "insert missing ','"))
    } else {
        None
    };
    if let Some((tok, desc)) = delim {
        return vec![DiagEdit {
            start: start as u32,
            end: start as u32,
            replacement: tok.to_string(),
            description: desc.to_string(),
            applicability: FixApplicability::MaybeIncorrect,
        }];
    }
    Vec::new()
}

fn extract_backtick_ident(message: &str) -> Option<&str> {
    let start = message.find('`')?;
    let rest = &message[start + 1..];
    let end = rest.find('`')?;
    Some(&rest[..end])
}

/// True for text that is one whole name and nothing else.
fn is_word(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(is_ident_byte)
}

fn find_let_binding_insert_pos(src: &Source, before_byte: usize, ident: &str) -> Option<usize> {
    if is_word(ident) {
        return src.last_let(before_byte, ident);
    }
    let search_slice = src.get(..before_byte)?;
    let bytes = search_slice.as_bytes();
    let is_ident = is_ident_byte;
    let mut best = None;
    let mut offset = 0usize;
    while let Some(rel) = search_slice[offset..].find("let") {
        let abs = offset + rel;
        let valid_before = abs == 0 || !is_ident(bytes[abs - 1]);
        let after_let = abs + 3;
        if valid_before && after_let < bytes.len() && matches!(bytes[after_let], b' ' | b'\t') {
            let mut p = after_let;
            while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                p += 1;
            }
            if search_slice[p..].starts_with(ident) {
                let after_ident = p + ident.len();
                let valid_after = after_ident == bytes.len() || !is_ident(bytes[after_ident]);
                if valid_after {
                    best = Some(p);
                }
            }
        }
        offset = after_let;
    }
    best
}

fn find_fn_param_insert_pos(src: &str, before_byte: usize, ident: &str) -> Option<usize> {
    let slice = src.get(..before_byte.min(src.len()))?;
    let bytes = slice.as_bytes();
    // Find the nearest preceding `fn <name>(...)` header before `before_byte`.
    let (p_start, p_end) = slice.rmatch_indices("fn ").find_map(|(abs, _)| {
        if abs > 0 && is_ident_byte(bytes[abs - 1]) {
            return None;
        }
        let tail = &slice[abs + 3..];
        let lp = tail.find('(')?;
        let rp = tail[lp + 1..].find(')')?;
        let p_start = abs + 3 + lp + 1;
        Some((p_start, p_start + rp))
    })?;
    let params = &slice[p_start..p_end];
    let mut cur = 0usize;
    for part in params.split(',') {
        let part_start = p_start + cur;
        if let Some((lhs, _)) = part.split_once(':') {
            let trimmed = lhs.trim();
            if trimmed == ident {
                let lead = lhs.len() - lhs.trim_start().len();
                return Some(part_start + lead);
            }
        }
        cur += part.len() + 1;
    }
    None
}

fn offset_to_span(file_id: u32, src: &Source, start: usize, end: usize) -> DiagSpan {
    let clamped_start = start.min(src.len());
    let clamped_end = end.max(clamped_start).min(src.len());
    let (line, col) = if src.is_char_boundary(clamped_start) {
        let line = src.line_of(clamped_start);
        let col = src[src.line_start(line)..clamped_start].chars().count();
        (line as u32 + 1, col as u32 + 1)
    } else {
        (1, 1)
    };
    DiagSpan {
        file_id,
        start: clamped_start as u32,
        end: clamped_end as u32,
        line,
        col,
    }
}

fn find_unmatched_open_delim(src: &str, before_byte: usize, open_ch: char, close_ch: char) -> Option<usize> {
    let slice = src.get(..before_byte)?;
    let bytes = slice.as_bytes();
    let mut depth: i32 = 0;
    let mut i = bytes.len();
    let ob = open_ch as u8;
    let cb = close_ch as u8;
    while i > 0 {
        i -= 1;
        let b = bytes[i];
        if b == cb {
            depth += 1;
        } else if b == ob {
            if depth == 0 {
                return Some(i);
            }
            depth -= 1;
        }
    }
    None
}

fn find_enclosing_region(src: &str, before_byte: usize) -> Option<(usize, usize, String)> {
    let slice = src.get(..before_byte)?;
    let bytes = slice.as_bytes();
    slice.rmatch_indices("region ").find_map(|(abs, _)| {
        let name_start = abs + 7;
        let name_len = bytes[name_start..].iter().take_while(|&&b| is_ident_byte(b)).count();
        let name_end = name_start + name_len;
        ((abs == 0 || !is_ident_byte(bytes[abs - 1])) && name_len > 0)
            .then(|| (abs, name_end, slice[name_start..name_end].to_string()))
    })
}

fn find_prev_ident_use(src: &str, before_byte: usize, ident: &str) -> Option<(usize, usize)> {
    if ident.is_empty() {
        return None;
    }
    let slice = src.get(..before_byte)?;
    let bytes = slice.as_bytes();
    last_match(slice, ident, |abs| {
        let end = abs + ident.len();
        (abs == 0 || !is_ident_byte(bytes[abs - 1]))
            && bytes.get(end).is_none_or(|&b| !is_ident_byte(b))
    })
    .map(|abs| (abs, abs + ident.len()))
}

/// The last place in `text` where `needle` stands and `fits` agrees, going through the places a
/// search from the start would stop at. When two places can't overlap in a way that matters, the
/// search starts from the end and stops at the first hit.
fn last_match(text: &str, needle: &str, fits: impl Fn(usize) -> bool) -> Option<usize> {
    let can_overlap = (1..needle.len())
        .any(|n| needle.as_bytes()[..n] == needle.as_bytes()[needle.len() - n..]);
    if can_overlap {
        return text.match_indices(needle).map(|(at, _)| at).filter(|&at| fits(at)).last();
    }
    text.rmatch_indices(needle).map(|(at, _)| at).find(|&at| fits(at))
}

fn find_prev_borrow(src: &str, before_byte: usize, ident: &str) -> Option<(usize, usize)> {
    if ident.is_empty() {
        return None;
    }
    let slice = src.get(..before_byte)?;
    let bytes = slice.as_bytes();
    let last = |pat: String| {
        last_match(slice, &pat, |abs| {
            bytes.get(abs + pat.len()).is_none_or(|&b| !is_ident_byte(b))
        })
        .map(|abs| (abs, abs + pat.len()))
    };
    let exclusive = last(format!("&mut {ident}"));
    let shared = last(format!("&{ident}"));
    match (exclusive, shared) {
        (Some(m), Some(s)) if s.0 < m.0 => Some(m),
        (m, s) => s.or(m),
    }
}

fn build_related_labels_for_parse(
    file_id: u32,
    src: &Source,
    _code: &str,
    message: &str,
    span: DiagSpan,
) -> Vec<DiagLabel> {
    let before = (span.start as usize).min(src.len());
    let pair = if message.contains("expected '}'") {
        Some(('{', '}'))
    } else if message.contains("expected ')'") {
        Some(('(', ')'))
    } else if message.contains("expected ']'") {
        Some(('[', ']'))
    } else {
        None
    };
    if let Some((open_ch, close_ch)) = pair {
        if let Some(pos) = find_unmatched_open_delim(src, before, open_ch, close_ch) {
            return vec![DiagLabel {
                message: format!("unmatched opening '{open_ch}' here"),
                span: offset_to_span(file_id, src, pos, pos + 1),
            }];
        }
    }
    Vec::new()
}

fn build_related_labels_for_hir(
    file_id: u32,
    src: &Source,
    code: &str,
    message: &str,
    span: DiagSpan,
) -> Vec<DiagLabel> {
    let start = (span.start as usize).min(src.len());
    match code {
        "E_IMMUT_ASSIGN" | "E_IMMUT_BORROW" => {
            if let Some(ident) = extract_backtick_ident(message) {
                if let Some(insert_pos) = find_let_binding_insert_pos(src, start, ident) {
                    let decl_start = insert_pos.saturating_sub(4);
                    let decl_end = (insert_pos + ident.len()).min(src.len());
                    return vec![DiagLabel {
                        message: format!("binding `{ident}` declared immutable here"),
                        span: offset_to_span(file_id, src, decl_start, decl_end),
                    }];
                }
                if let Some(insert_pos) = find_fn_param_insert_pos(src, start, ident) {
                    let decl_end = (insert_pos + ident.len()).min(src.len());
                    return vec![DiagLabel {
                        message: format!("parameter `{ident}` declared immutable here"),
                        span: offset_to_span(file_id, src, insert_pos, decl_end),
                    }];
                }
            }
            if let Some((_, _, _, _, _, Some((lbl_s, lbl_e, root_name)))) =
                immut_ref_mutation_fix(src, message, span)
            {
                return vec![DiagLabel {
                    message: format!("immutable reference `{root_name}` declared here"),
                    span: offset_to_span(file_id, src, lbl_s, lbl_e),
                }];
            }
            Vec::new()
        }
        "E_ARG_COUNT" => {
            if let Some(callee) = extract_callee_from_arg_count(src, message, span) {
                if let Some((fn_s, fn_e)) = find_fn_decl_span(src, callee) {
                    return vec![DiagLabel {
                        message: format!("function `{callee}` defined here"),
                        span: offset_to_span(file_id, src, fn_s, fn_e),
                    }];
                }
            }
            Vec::new()
        }
        "E_REGION_ESCAPE" => {
            if let Some((r_start, r_end, name)) = find_enclosing_region(src, start) {
                return vec![DiagLabel {
                    message: format!("region `{name}` scope begins here"),
                    span: offset_to_span(file_id, src, r_start, r_end),
                }];
            }
            Vec::new()
        }
        "E_USE_AFTER_MOVE" => {
            if let Some(ident) = extract_backtick_ident(message) {
                if let Some((u_start, u_end)) = find_prev_ident_use(src, start, ident) {
                    return vec![DiagLabel {
                        message: format!("value `{ident}` previously used or moved here"),
                        span: offset_to_span(file_id, src, u_start, u_end),
                    }];
                }
            }
            Vec::new()
        }
        "E_BORROW_ALIAS" => {
            if let Some(ident) = extract_backtick_ident(message) {
                if let Some((b_start, b_end)) = find_prev_borrow(src, start, ident) {
                    return vec![DiagLabel {
                        message: format!("earlier borrow of `{ident}` starts here"),
                        span: offset_to_span(file_id, src, b_start, b_end),
                    }];
                }
            }
            Vec::new()
        }
        "E_UNKNOWN_FIELD" => {
            if let Some((_field, owner, is_soa)) = extract_field_and_owner(message) {
                if let Some((d_start, d_end, _)) = find_type_decl_fields(src, owner, is_soa) {
                    let kind = if is_soa { "soa table" } else { "struct" };
                    return vec![DiagLabel {
                        message: format!("{kind} `{owner}` defined here"),
                        span: offset_to_span(file_id, src, d_start, d_end),
                    }];
                }
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

/// Parses a balanced 2-argument call like `assert_eq(a, b)` starting at `start`.
/// Returns `(call_end_byte, arg1_trimmed, arg2_trimmed)` when cleanly matched.
fn parse_two_arg_call(src: &str, start: usize, callee: &str) -> Option<(usize, String, String)> {
    let tail = src.get(start..)?;
    if !tail.starts_with(callee) {
        return None;
    }
    let after_name = &tail[callee.len()..];
    if !after_name.starts_with('(') {
        return None;
    }
    let args_start = callee.len() + 1;
    let mut depth = 0i32;
    let mut comma_pos: Option<usize> = None;
    let mut in_str = false;
    let mut prev_esc = false;
    for (idx, ch) in tail[args_start..].char_indices() {
        if in_str {
            if prev_esc {
                prev_esc = false;
            } else if ch == '\\' {
                prev_esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' | '[' | '{' => depth += 1,
            ']' | '}' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            ')' => {
                if depth == 0 {
                    let cp = comma_pos?;
                    let a = tail[args_start..args_start + cp].trim().to_string();
                    let b = tail[args_start + cp + 1..args_start + idx].trim().to_string();
                    if a.is_empty() || b.is_empty() {
                        return None;
                    }
                    let call_end = start + args_start + idx + 1;
                    return Some((call_end, a, b));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                if comma_pos.is_some() {
                    return None;
                }
                comma_pos = Some(idx);
            }
            _ => {}
        }
    }
    None
}

/// Parses a balanced 1-argument call like `len(get_items())` starting at `start`.
/// Returns `(call_end_byte, arg_trimmed)` when cleanly matched.
fn parse_one_arg_call(src: &str, start: usize, callee: &str) -> Option<(usize, String)> {
    let tail = src.get(start..)?;
    if !tail.starts_with(callee) {
        return None;
    }
    let after_name = &tail[callee.len()..];
    if !after_name.starts_with('(') {
        return None;
    }
    let args_start = callee.len() + 1;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut prev_esc = false;
    for (idx, ch) in tail[args_start..].char_indices() {
        if in_str {
            if prev_esc {
                prev_esc = false;
            } else if ch == '\\' {
                prev_esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' | '[' | '{' => depth += 1,
            ']' | '}' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            ')' => {
                if depth == 0 {
                    let arg = tail[args_start..args_start + idx].trim().to_string();
                    if arg.is_empty() {
                        return None;
                    }
                    let call_end = start + args_start + idx + 1;
                    return Some((call_end, arg));
                }
                depth -= 1;
            }
            ',' if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

fn parse_expected_got_types(message: &str) -> Option<(&str, &str)> {
    let exp_prefix = "expected `";
    let exp_start = message.find(exp_prefix)? + exp_prefix.len();
    let exp_end = exp_start + message[exp_start..].find('`')?;
    let expected = &message[exp_start..exp_end];

    let got_prefix = "got `";
    let got_start = message[exp_end..].find(got_prefix)? + exp_end + got_prefix.len();
    let got_end = got_start + message[got_start..].find('`')?;
    let got = &message[got_start..got_end];
    Some((expected, got))
}

fn strip_return_prefix(src: &str, start: usize, end: usize) -> (usize, usize) {
    let Some(slice) = src.get(start..end) else {
        return (start, end);
    };
    let trimmed_start = slice.len() - slice.trim_start().len();
    let s = start + trimmed_start;
    let e = start + slice.trim_end().len();
    let inner = match src.get(s..e) {
        Some(v) => v,
        None => return (start, end),
    };
    if let Some(rest) = inner.strip_prefix("return") {
        let first = rest.chars().next();
        if matches!(first, Some(' ' | '\t')) {
            let lead = rest.len() - rest.trim_start().len();
            return (s + "return".len() + lead, e);
        }
    }
    // Handle block spans like `{ ... 1 }` where the tail expression is a bare literal.
    if inner.starts_with('{') && inner.ends_with('}') && inner.len() >= 2 {
        let body = &inner[1..inner.len() - 1];
        let body_trim_end = body.trim_end();
        if !body_trim_end.is_empty() && !body_trim_end.ends_with(';') {
            let tail_end = s + 1 + body_trim_end.len();
            let line_start_rel = body_trim_end
                .rfind(|c| c == '\n' || c == ';')
                .map(|i| i + 1)
                .unwrap_or(0);
            let tail_slice = &body_trim_end[line_start_rel..];
            let lead = tail_slice.len() - tail_slice.trim_start().len();
            let tail_start = s + 1 + line_start_rel + lead;
            if tail_start < tail_end {
                return (tail_start, tail_end);
            }
        }
    }
    (s, e)
}

fn parse_int_literal_core(lit: &str) -> Option<&str> {
    let (sign, rest) = if let Some(r) = lit.strip_prefix('-') {
        ("-", r)
    } else {
        ("", lit)
    };
    let suffixes = [
        "isize", "usize", "i128", "u128", "i64", "u64", "i32", "u32", "i16", "u16", "i8", "u8",
    ];
    let mut digits = rest;
    for suf in suffixes {
        if let Some(d) = rest.strip_suffix(suf) {
            digits = d;
            break;
        }
    }
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        return None;
    }
    if !digits.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    let core_len = sign.len() + digits.len();
    lit.get(..core_len)
}

fn parse_float_literal_core(lit: &str) -> Option<&str> {
    let (sign, rest) = if let Some(r) = lit.strip_prefix('-') {
        ("-", r)
    } else {
        ("", lit)
    };
    let mut num = rest;
    for suf in ["f64", "f32"] {
        if let Some(d) = rest.strip_suffix(suf) {
            num = d;
            break;
        }
    }
    if num.is_empty() || num.bytes().filter(|&b| b == b'.').count() > 1 {
        return None;
    }
    if !num
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'_' || b == b'.')
    {
        return None;
    }
    if !num.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    let core_len = sign.len() + num.len();
    lit.get(..core_len)
}

fn is_int_type_name(ty: &str) -> bool {
    matches!(
        ty,
        "i8" | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
    ) || ty.starts_with("Int(")
        || ty.starts_with("UInt(")
}

fn int_core_fits_type(core: &str, ty: &str) -> bool {
    let clean: String = core.chars().filter(|&c| c != '_').collect();
    let Ok(val) = clean.parse::<i128>() else {
        return false;
    };
    match ty {
        "i8" | "Int(8)" => val >= i8::MIN as i128 && val <= i8::MAX as i128,
        "i16" | "Int(16)" => val >= i16::MIN as i128 && val <= i16::MAX as i128,
        "i32" | "Int(32)" => val >= i32::MIN as i128 && val <= i32::MAX as i128,
        "i64" | "Int(64)" | "isize" => val >= i64::MIN as i128 && val <= i64::MAX as i128,
        "i128" | "Int(128)" => true,
        "u8" | "UInt(8)" => val >= 0 && val <= u8::MAX as i128,
        "u16" | "UInt(16)" => val >= 0 && val <= u16::MAX as i128,
        "u32" | "UInt(32)" => val >= 0 && val <= u32::MAX as i128,
        "u64" | "UInt(64)" | "usize" => val >= 0 && val <= u64::MAX as i128,
        "u128" | "UInt(128)" => val >= 0,
        _ => false,
    }
}

fn is_float_type_name(ty: &str) -> bool {
    matches!(ty, "f32" | "f64" | "Float(32)" | "Float(64)")
}

fn canonical_float_type_name(ty: &str) -> Option<&'static str> {
    match ty {
        "f64" | "Float(64)" => Some("f64"),
        "f32" | "Float(32)" => Some("f32"),
        _ => None,
    }
}

/// Parses HIR binary operator type mismatch messages:
/// - "operator `<op>` cannot be applied to `<lty>` and `<rty>`"
/// - "comparison operator `<op>` is not valid for types `<lty>` and `<rty>`"
/// - "cannot compare values of incompatible types `<lty>` and `<rty>`"
fn parse_binop_mismatch_types(message: &str) -> Option<(Option<&str>, &str, &str)> {
    if let Some(rest) = message.strip_prefix("operator `") {
        let op_end = rest.find('`')?;
        let op = &rest[..op_end];
        let after_op = rest[op_end + 1..].strip_prefix(" cannot be applied to `")?;
        let lhs_end = after_op.find('`')?;
        let lty = &after_op[..lhs_end];
        let after_lhs = after_op[lhs_end + 1..].strip_prefix(" and `")?;
        let rhs_end = after_lhs.find('`')?;
        let rty = &after_lhs[..rhs_end];
        return Some((Some(op), lty, rty));
    }
    if let Some(rest) = message.strip_prefix("comparison operator `") {
        let op_end = rest.find('`')?;
        let op = &rest[..op_end];
        let after_op = rest[op_end + 1..].strip_prefix(" is not valid for types `")?;
        let lhs_end = after_op.find('`')?;
        let lty = &after_op[..lhs_end];
        let after_lhs = after_op[lhs_end + 1..].strip_prefix(" and `")?;
        let rhs_end = after_lhs.find('`')?;
        let rty = &after_lhs[..rhs_end];
        return Some((Some(op), lty, rty));
    }
    if let Some(rest) = message.strip_prefix("cannot compare values of incompatible types `") {
        let lhs_end = rest.find('`')?;
        let lty = &rest[..lhs_end];
        let after_lhs = rest[lhs_end + 1..].strip_prefix(" and `")?;
        let rhs_end = after_lhs.find('`')?;
        let rty = &after_lhs[..rhs_end];
        return Some((None, lty, rty));
    }
    None
}

/// Finds the top-level binary operator `op` (1- or 2-byte) inside `expr_src`,
/// returning `(op_start, op_end)` relative to `expr_src`.
fn find_top_level_binop(expr_src: &str, op: &str) -> Option<(usize, usize)> {
    let bytes = expr_src.as_bytes();
    let op_bytes = op.as_bytes();
    if op_bytes.is_empty() || op_bytes.len() > 2 {
        return None;
    }
    let mut depth = 0i32;
    let mut in_str = false;
    let mut in_char = false;
    let mut esc = false;
    let mut prev_non_ws: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_char {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'\'' {
                in_char = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'\'' => in_char = true,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 && bytes[i..].starts_with(op_bytes) => {
                if op_bytes.len() == 2 {
                    return Some((i, i + 2));
                }
                let next_b = bytes.get(i + 1).copied();
                let prev_b = if i > 0 { Some(bytes[i - 1]) } else { None };
                let part_of_two_char = matches!(
                    (b, next_b),
                    (b'<' | b'>' | b'=' | b'!', Some(b'=')) | (b'=', Some(b'>'))
                ) || matches!(
                    (prev_b, b),
                    (Some(b'<' | b'>' | b'=' | b'!'), b'=')
                );
                if !part_of_two_char {
                    // Skip unary +/- at expression start or right after another operator.
                    let is_unary = matches!(b, b'+' | b'-')
                        && matches!(
                            prev_non_ws,
                            None | Some(b'+' | b'-' | b'*' | b'/' | b'%' | b'(' | b'[' | b',' | b'=' | b'<' | b'>' | b'!')
                        );
                    if !is_unary {
                        return Some((i, i + 1));
                    }
                }
            }
            _ => {}
        }
        if !b.is_ascii_whitespace() {
            prev_non_ws = Some(b);
        }
        i += 1;
    }
    None
}

/// Suggests a machine-applicable cast for mixed integer/float binary arithmetic or comparisons
/// like `1 + 1.5` -> `(1 as f64) + 1.5`, `1 < 1.5` -> `(1 as f64) < 1.5`, or `1 == 1.5` -> `(1 as f64) == 1.5`.
fn binop_int_float_mismatch_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String, String)> {
    let (maybe_op, lty, rty) = parse_binop_mismatch_types(message)?;
    if let Some(op) = maybe_op {
        if !matches!(op, "+" | "-" | "*" | "/" | "<" | "<=" | ">" | ">=" | "==" | "!=") {
            return None;
        }
    }
    let (cast_lhs, float_ty) = if is_int_type_name(lty) && is_float_type_name(rty) {
        (true, canonical_float_type_name(rty)?)
    } else if is_float_type_name(lty) && is_int_type_name(rty) {
        (false, canonical_float_type_name(lty)?)
    } else {
        return None;
    };

    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let expr_src = src.get(start..end)?;
    if expr_src.contains('\n') {
        return None;
    }
    let (op, (op_rel_start, op_rel_end)) = match maybe_op {
        Some(op) => (op, find_top_level_binop(expr_src, op)?),
        None => {
            if let Some(pos) = find_top_level_binop(expr_src, "==") {
                ("==", pos)
            } else if let Some(pos) = find_top_level_binop(expr_src, "!=") {
                ("!=", pos)
            } else {
                return None;
            }
        }
    };
    let (raw_s, raw_e) = if cast_lhs {
        (start, start + op_rel_start)
    } else {
        (start + op_rel_end, end)
    };
    let slice = src.get(raw_s..raw_e)?;
    let trimmed = slice.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lead = slice.len() - slice.trim_start().len();
    let op_start = raw_s + lead;
    let op_end = op_start + trimmed.len();
    let repl = format!("({trimmed} as {float_ty})");
    let expl = format!(
        "Phase does not implicitly coerce integer operand `{trimmed}` to `{float_ty}` in `{op}`"
    );
    let fix = format!("cast `{trimmed}` to `{float_ty}` with `{repl}`");
    Some((op_start, op_end, repl, expl, fix))
}

/// Suggests a fix when a user or AI writes a wrong or misspelled method name:
/// - `.size()`, `.length()`, `.count()`, `.len_bytes()` -> `.len()` (MachineApplicable)
/// - `.empty()`, `.isEmpty()` -> `.is_empty()` (MachineApplicable)
/// - `.rotl(k)` / `.rotr(k)` -> `.rotate_left(k)` / `.rotate_right(k)` (MachineApplicable)
/// - Closest real built-in method typo on the receiver type (e.g. `.sqtr()` -> `.sqrt()`,
///   `.is_empy()` -> `.is_empty()`): unique distance-1 typo is MachineApplicable, distance-2 is MaybeIncorrect.
fn unknown_method_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, FixApplicability, String, String)> {
    let rest = message.strip_prefix("no method `")?;
    let m_end = rest.find('`')?;
    let method = &rest[..m_end];
    let after = &rest[m_end + 1..];

    let is_len_recv = after.contains("Slice")
        || after.contains("RefSlice")
        || after.contains("Array")
        || after.contains("Str")
        || after.contains("`str`")
        || after.contains("`[")
        || after.contains("QReg");
    let is_float_recv =
        after.contains("Float(") || after.contains("`f32`") || after.contains("`f64`");
    let is_uint_recv = after.contains("UInt(")
        || after.contains("`u8`")
        || after.contains("`u16`")
        || after.contains("`u32`")
        || after.contains("`u64`")
        || after.contains("`usize`");
    let is_int_recv = after.contains("Int(")
        || after.contains("`i8`")
        || after.contains("`i16`")
        || after.contains("`i32`")
        || after.contains("`i64`")
        || after.contains("`isize`");

    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let slice = src.get(start..end)?;
    let needle = format!(".{method}(");
    let rel = slice.rfind(&needle)?;
    let m_start = start + rel + 1;
    let m_end_pos = m_start + method.len();

    if is_len_recv {
        if matches!(method, "size" | "length" | "count" | "len_bytes") {
            return Some((
                m_start,
                m_end_pos,
                "len".to_string(),
                FixApplicability::MachineApplicable,
                format!("Phase uses `.len()` rather than `.{method}()` for collection/string length"),
                format!("replace `.{method}()` with `.len()`"),
            ));
        }
        if matches!(method, "empty" | "isEmpty") {
            return Some((
                m_start,
                m_end_pos,
                "is_empty".to_string(),
                FixApplicability::MachineApplicable,
                format!("Phase uses `.is_empty()` rather than `.{method}()`"),
                format!("replace `.{method}()` with `.is_empty()`"),
            ));
        }
    }
    if is_uint_recv {
        if method == "rotl" {
            return Some((
                m_start,
                m_end_pos,
                "rotate_left".to_string(),
                FixApplicability::MachineApplicable,
                "Phase uses `.rotate_left(k)` rather than `.rotl(k)`".to_string(),
                "replace `.rotl(...)` with `.rotate_left(...)`".to_string(),
            ));
        }
        if method == "rotr" {
            return Some((
                m_start,
                m_end_pos,
                "rotate_right".to_string(),
                FixApplicability::MachineApplicable,
                "Phase uses `.rotate_right(k)` rather than `.rotr(k)`".to_string(),
                "replace `.rotr(...)` with `.rotate_right(...)`".to_string(),
            ));
        }
    }

    let builtins: &[&str] = if is_len_recv {
        &["len", "is_empty"]
    } else if is_float_recv {
        &[
            "sqrt", "sin", "cos", "tan", "atan", "abs", "fabs", "exp", "log", "ln", "tanh",
            "floor", "ceil", "round", "max", "min",
        ]
    } else if is_uint_recv {
        &["rotate_left", "rotate_right", "max", "min"]
    } else if is_int_recv {
        &["max", "min"]
    } else {
        &[]
    };
    if !builtins.is_empty() && method.len() >= 2 {
        let lower = method.to_ascii_lowercase();
        let max_d = if method.len() <= 3 { 1 } else { 2 };
        let mut best: Option<(usize, &str, usize)> = None;
        for &cand in builtins {
            let d = levenshtein_distance(&lower, cand);
            if d > 0 && d <= max_d {
                match best {
                    None => best = Some((d, cand, 1)),
                    Some((bd, _, _)) if d < bd => best = Some((d, cand, 1)),
                    Some((bd, bc, cnt)) if d == bd => {
                        let pick = if cand < bc { cand } else { bc };
                        best = Some((bd, pick, cnt + 1));
                    }
                    _ => {}
                }
            }
        }
        if let Some((dist, cand, ties)) = best {
            let app = if dist == 1 && ties == 1 {
                FixApplicability::MachineApplicable
            } else {
                FixApplicability::MaybeIncorrect
            };
            return Some((
                m_start,
                m_end_pos,
                cand.to_string(),
                app,
                format!("unknown method `.{method}` looks like a typo for built-in `.{cand}`"),
                format!("replace `.{method}` with `.{cand}`"),
            ));
        }
    }
    None
}

/// Finds the enclosing `par for` keywords `(par_start, for_end)` for a diagnostic inside a `par for` loop body.
fn find_enclosing_par_for_span(src: &str, before_byte: usize) -> Option<(usize, usize)> {
    let slice = src.get(..before_byte.min(src.len()))?;
    let bytes = slice.as_bytes();
    let mut depth = 0i32;
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b'}' => depth += 1,
            b'{' => {
                if depth > 0 {
                    depth -= 1;
                } else {
                    // Found an enclosing `{` at byte `i`. Inspect the header preceding it.
                    let mut h_start = i;
                    while h_start > 0
                        && !matches!(bytes[h_start - 1], b'{' | b'}' | b';')
                    {
                        h_start -= 1;
                    }
                    let header = &slice[h_start..i];
                    let h_bytes = header.as_bytes();
                    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
                    let mut pos = 0usize;
                    while let Some(rel) = header[pos..].find("par") {
                        let p = pos + rel;
                        let before_ok = p == 0 || !is_ident(h_bytes[p - 1]);
                        let after_par = p + 3;
                        if before_ok
                            && after_par < h_bytes.len()
                            && h_bytes[after_par].is_ascii_whitespace()
                        {
                            let mut q = after_par;
                            while q < h_bytes.len() && h_bytes[q].is_ascii_whitespace() {
                                q += 1;
                            }
                            if header[q..].starts_with("for") {
                                let after_for = q + 3;
                                if after_for < h_bytes.len()
                                    && h_bytes[after_for].is_ascii_whitespace()
                                {
                                    return Some((h_start + p, h_start + after_for));
                                }
                            }
                        }
                        pos = after_par;
                    }
                    // Stop if we crossed out of the enclosing function header.
                    if header.contains("fn ") {
                        return None;
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Suggests replacing a single-quoted ASCII char literal `'a'` with a byte literal `b'a'`
/// when `u8` is expected. Fails closed (returns `None`) for non-ASCII chars.
fn char_u8_literal_mismatch_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String)> {
    if !message.contains("expected `u8`, got `char`") {
        return None;
    }
    let s = (span.start as usize).min(src.len());
    let e = (span.end as usize).min(src.len());
    if e <= s {
        return None;
    }
    let raw = src.get(s..e)?;
    if raw.len() < 3 || !raw.starts_with('\'') || !raw.ends_with('\'') {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    let is_ascii_byte_char = match inner.as_bytes() {
        [b] => b.is_ascii() && *b != b'\\',
        [b'\\', esc] => matches!(esc, b'n' | b'r' | b't' | b'0' | b'\\' | b'\'' | b'"'),
        _ => false,
    };
    if !is_ascii_byte_char {
        return None;
    }
    let repl = format!("b{raw}");
    let desc = format!("prefix `{raw}` with `b` to make it a `u8` byte literal `{repl}`");
    Some((s, e, repl, desc))
}

/// Suggests a machine-applicable numeric literal conversion for common `E_TYPE_MISMATCH` errors
/// such as `let x: f64 = 0;`, `return 0;`, `let x: f32 = 3.14;`, or `let x: f64 = 1.5f32;`.
fn numeric_literal_type_mismatch_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String, String)> {
    let (expected, got) = parse_expected_got_types(message)?;
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let (lit_start, lit_end) = strip_return_prefix(src, start, end);
    let lit = src.get(lit_start..lit_end)?;
    if lit.is_empty() || lit.contains('\n') {
        return None;
    }

    match (expected, got) {
        ("f64" | "Float(64)", g) if is_int_type_name(g) => {
            let core = parse_int_literal_core(lit)?;
            let repl = format!("{core}.0");
            let expl = format!(
                "Phase does not implicitly coerce integer literal `{lit}` to `f64`; write `{repl}`"
            );
            let fix = format!("change integer literal `{lit}` to float literal `{repl}`");
            Some((lit_start, lit_end, repl, expl, fix))
        }
        ("f32" | "Float(32)", g) if is_int_type_name(g) => {
            let core = parse_int_literal_core(lit)?;
            let repl = format!("{core}.0f32");
            let expl = format!(
                "Phase does not implicitly coerce integer literal `{lit}` to `f32`; write `{repl}`"
            );
            let fix = format!("change integer literal `{lit}` to float literal `{repl}`");
            Some((lit_start, lit_end, repl, expl, fix))
        }
        ("f32" | "Float(32)", "f64" | "Float(64)") => {
            let core = parse_float_literal_core(lit)?;
            let repl = if core.contains('.') {
                format!("{core}f32")
            } else {
                format!("{core}.0f32")
            };
            let expl = format!(
                "unsuffixed or `f64` float literal `{lit}` does not match expected `f32`; add the `f32` suffix"
            );
            let fix = format!("change float literal `{lit}` to `{repl}`");
            Some((lit_start, lit_end, repl, expl, fix))
        }
        ("f64" | "Float(64)", "f32" | "Float(32)") => {
            let core = parse_float_literal_core(lit)?;
            let repl = if core.contains('.') {
                core.to_string()
            } else {
                format!("{core}.0")
            };
            let expl = format!(
                "`f32` literal `{lit}` does not match expected `f64`; use `{repl}`"
            );
            let fix = format!("change float literal `{lit}` to `{repl}`");
            Some((lit_start, lit_end, repl, expl, fix))
        }
        (e, g) if is_int_type_name(e) && is_int_type_name(g) => {
            let core = parse_int_literal_core(lit)?;
            if core != lit && int_core_fits_type(core, e) {
                let repl = core.to_string();
                let clean_e = sanitize_diag_message(e);
                let expl = format!(
                    "suffixed integer literal `{lit}` conflicts with expected `{clean_e}`; unsuffixed `{repl}` adapts to context automatically"
                );
                let fix = format!("remove mismatched integer suffix from `{lit}` -> `{repl}`");
                Some((lit_start, lit_end, repl, expl, fix))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Sanitizes any residual compiler-internal type or token debug strings (`Int(64)`, `Float(64)`,
/// `UInt(64)`, `RefSlice { ... }`, `Slice(...)`, `Array(...)`, `id:7`, `LBracket`, etc.) into
/// clean, human/agent-readable Phase surface syntax so zero jargon leaks reach callers.
pub fn sanitize_diag_message(msg: &str) -> String {
    let mut s = msg.to_string();

    // 1. Replace primitive HirType Debug forms (UInt BEFORE Int so `UInt(64)` never becomes `Ui64`).
    let prim_pairs = [
        ("UInt(128)", "u128"),
        ("UInt(64)", "u64"),
        ("UInt(32)", "u32"),
        ("UInt(16)", "u16"),
        ("UInt(8)", "u8"),
        ("Int(128)", "i128"),
        ("Int(64)", "i64"),
        ("Int(32)", "i32"),
        ("Int(16)", "i16"),
        ("Int(8)", "i8"),
        ("Float(64)", "f64"),
        ("Float(32)", "f32"),
        ("Float(16)", "f16"),
        ("`Bool`", "`bool`"),
        ("`Str`", "`str`"),
        ("`Unit`", "`()`"),
        ("`Char`", "`char`"),
        ("`QBit`", "`qbit`"),
        ("`Bit1`", "`b1`"),
        ("`Trit2`", "`t2`"),
    ];
    for (from, to) in prim_pairs {
        if s.contains(from) {
            s = s.replace(from, to);
        }
    }

    // 2. Replace nested wrapper Debug forms like `RefSlice { is_mut: false, elem: i64 }`,
    // `Slice(i64)`, `Array(i64, 4)`, `Ref { inner: i64 }`, `MutRef { inner: i64 }`, `Ptr { ... }`.
    for _ in 0..4 {
        let before = s.clone();
        s = replace_debug_ref_slice(&s);
        s = replace_debug_slice_struct(&s);
        s = replace_debug_array_struct(&s);
        s = replace_debug_elem_wrap(&s, "Tensor {", "tensor<", ">");
        s = replace_debug_elem_wrap(&s, "Mps {", "mps<", ">");
        s = replace_debug_ref_or_ptr(&s, "MutRef {", "&mut ");
        s = replace_debug_ref_or_ptr(&s, "Ref {", "&");
        s = replace_debug_ptr(&s);
        s = replace_debug_unary_wrap(&s, "Slice(", "[", "]");
        s = replace_debug_array(&s);
        s = replace_debug_named(&s);
        if s == before {
            break;
        }
    }

    // 3. Scrub residual internal binding IDs like `id:7` (word-boundary guarded).
    s = scrub_internal_id_refs(&s);

    // 4. Humanize raw parser `TokenKind` Debug names when preceded by `found ` / `got `.
    let tok_pairs = [
        ("found LBracket", "found '['"),
        ("found RBracket", "found ']'"),
        ("found LBrace", "found '{'"),
        ("found RBrace", "found '}'"),
        ("found LParen", "found '('"),
        ("found RParen", "found ')'"),
        ("found Semi", "found ';'"),
        ("found Comma", "found ','"),
        ("found Colon", "found ':'"),
        ("found KwLet", "found 'let'"),
        ("found KwFn", "found 'fn'"),
        ("found KwMut", "found 'mut'"),
        ("found KwReturn", "found 'return'"),
        ("found KwIf", "found 'if'"),
        ("found KwElse", "found 'else'"),
        ("found KwWhile", "found 'while'"),
        ("found KwFor", "found 'for'"),
        ("found KwStruct", "found 'struct'"),
        ("found KwEnum", "found 'enum'"),
        ("found KwConst", "found 'const'"),
        ("found KwUse", "found 'use'"),
        ("found Eof", "found end of file"),
    ];
    for (from, to) in tok_pairs {
        if s.contains(from) {
            s = s.replace(from, to);
        }
    }
    s
}

fn replace_debug_ref_slice(s: &str) -> String {
    let mut out = s.to_string();
    while let Some(pos) = out.find("RefSlice {") {
        let tail = &out[pos + "RefSlice {".len()..];
        let mut depth = 1i32;
        let mut close = None;
        for (i, ch) in tail.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end_rel) = close else { break };
        let body = &tail[..end_rel];
        let is_mut = body.contains("is_mut: true") || body.contains("mutable: true");
        let elem = body
            .split("elem:")
            .nth(1)
            .map(|r| r.split(',').next().unwrap_or(r).trim())
            .unwrap_or("T");
        let repl = if is_mut {
            format!("&mut [{elem}]")
        } else {
            format!("&[{elem}]")
        };
        let end_abs = pos + "RefSlice {".len() + end_rel + 1;
        out.replace_range(pos..end_abs, &repl);
    }
    out
}

fn replace_debug_slice_struct(s: &str) -> String {
    let mut out = s.to_string();
    let mut search_from = 0usize;
    while let Some(rel) = out[search_from..].find("Slice {") {
        let pos = search_from + rel;
        if pos >= 3 && &out[pos - 3..pos] == "Ref" {
            search_from = pos + 7;
            continue;
        }
        let tail = &out[pos + "Slice {".len()..];
        let mut depth = 1i32;
        let mut close = None;
        for (i, ch) in tail.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end_rel) = close else { break };
        let body = &tail[..end_rel];
        let elem = body
            .split("elem:")
            .nth(1)
            .map(|r| r.split(',').next().unwrap_or(r).trim())
            .unwrap_or("T");
        let repl = format!("[{elem}]");
        let end_abs = pos + "Slice {".len() + end_rel + 1;
        out.replace_range(pos..end_abs, &repl);
        search_from = pos + repl.len();
    }
    out
}

fn replace_debug_array_struct(s: &str) -> String {
    let mut out = s.to_string();
    while let Some(pos) = out.find("Array {") {
        let tail = &out[pos + "Array {".len()..];
        let mut depth = 1i32;
        let mut close = None;
        for (i, ch) in tail.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end_rel) = close else { break };
        let body = &tail[..end_rel];
        let elem = body
            .split("elem:")
            .nth(1)
            .map(|r| r.split(',').next().unwrap_or(r).trim())
            .unwrap_or("T");
        let raw_len = body
            .split("len:")
            .nth(1)
            .map(|r| r.split(',').next().unwrap_or(r).trim())
            .unwrap_or("N");
        let len = raw_len
            .strip_prefix("Some(")
            .and_then(|s| s.strip_suffix(')'))
            .map(str::trim)
            .unwrap_or(raw_len);
        let repl = format!("[{elem}; {len}]");
        let end_abs = pos + "Array {".len() + end_rel + 1;
        out.replace_range(pos..end_abs, &repl);
    }
    out
}

fn replace_debug_elem_wrap(s: &str, prefix: &str, open: &str, close_str: &str) -> String {
    let mut out = s.to_string();
    while let Some(pos) = out.find(prefix) {
        let tail = &out[pos + prefix.len()..];
        let mut depth = 1i32;
        let mut close = None;
        for (i, ch) in tail.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end_rel) = close else { break };
        let body = &tail[..end_rel];
        let elem = body
            .split("elem:")
            .nth(1)
            .map(|r| r.split(',').next().unwrap_or(r).trim())
            .unwrap_or("T");
        let repl = format!("{open}{elem}{close_str}");
        let end_abs = pos + prefix.len() + end_rel + 1;
        out.replace_range(pos..end_abs, &repl);
    }
    out
}

fn replace_debug_ref_or_ptr(s: &str, prefix: &str, sigil: &str) -> String {
    let mut out = s.to_string();
    while let Some(pos) = out.find(prefix) {
        // Avoid matching `MutRef {` when scanning for `Ref {`.
        if prefix == "Ref {" && pos >= 3 && &out[pos - 3..pos] == "Mut" {
            break;
        }
        let tail = &out[pos + prefix.len()..];
        let mut depth = 1i32;
        let mut close = None;
        for (i, ch) in tail.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end_rel) = close else { break };
        let body = &tail[..end_rel];
        let inner = body
            .split("inner:")
            .nth(1)
            .map(|r| r.split(',').next().unwrap_or(r).trim())
            .unwrap_or("T");
        let repl = format!("{sigil}{inner}");
        let end_abs = pos + prefix.len() + end_rel + 1;
        out.replace_range(pos..end_abs, &repl);
    }
    out
}

fn replace_debug_ptr(s: &str) -> String {
    let mut out = s.to_string();
    while let Some(pos) = out.find("Ptr {") {
        let tail = &out[pos + "Ptr {".len()..];
        let mut depth = 1i32;
        let mut close = None;
        for (i, ch) in tail.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end_rel) = close else { break };
        let body = &tail[..end_rel];
        let is_mut = body.contains("is_mut: true") || body.contains("mutable: true");
        let inner = body
            .split("inner:")
            .nth(1)
            .map(|r| r.split(',').next().unwrap_or(r).trim())
            .unwrap_or("T");
        let repl = if is_mut {
            format!("*mut {inner}")
        } else {
            format!("*{inner}")
        };
        let end_abs = pos + "Ptr {".len() + end_rel + 1;
        out.replace_range(pos..end_abs, &repl);
    }
    out
}

fn replace_debug_unary_wrap(s: &str, prefix: &str, open: &str, close_str: &str) -> String {
    let mut out = s.to_string();
    while let Some(pos) = out.find(prefix) {
        let tail = &out[pos + prefix.len()..];
        let mut depth = 1i32;
        let mut close = None;
        for (i, ch) in tail.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end_rel) = close else { break };
        let inner = tail[..end_rel].trim();
        let repl = format!("{open}{inner}{close_str}");
        let end_abs = pos + prefix.len() + end_rel + 1;
        out.replace_range(pos..end_abs, &repl);
    }
    out
}

fn replace_debug_array(s: &str) -> String {
    let mut out = s.to_string();
    while let Some(pos) = out.find("Array(") {
        let tail = &out[pos + "Array(".len()..];
        let mut depth = 1i32;
        let mut close = None;
        for (i, ch) in tail.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end_rel) = close else { break };
        let inner = tail[..end_rel].trim();
        let repl = if let Some((ty, len)) = inner.rsplit_once(',') {
            format!("[{}; {}]", ty.trim(), len.trim())
        } else {
            format!("[{inner}]")
        };
        let end_abs = pos + "Array(".len() + end_rel + 1;
        out.replace_range(pos..end_abs, &repl);
    }
    out
}

fn replace_debug_named(s: &str) -> String {
    let mut out = s.to_string();
    while let Some(pos) = out.find("Named(\"") {
        let tail = &out[pos + "Named(\"".len()..];
        let Some(q_end) = tail.find("\")") else { break };
        let name = tail[..q_end].to_string();
        let end_abs = pos + "Named(\"".len() + q_end + 2;
        out.replace_range(pos..end_abs, &name);
    }
    out
}

fn scrub_internal_id_refs(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    while i < bytes.len() {
        if bytes[i..].starts_with(b"id:")
            && (i == 0 || !is_ident(bytes[i - 1]))
            && i + 3 < bytes.len()
            && bytes[i + 3].is_ascii_digit()
        {
            let mut j = i + 3;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j == bytes.len() || !is_ident(bytes[j]) {
                out.push_str("<binding>");
                i = j;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Maps unambiguous Phase stdlib symbol names to their canonical `std::<module>` path.
fn stdlib_symbol_module(ident: &str) -> Option<&'static str> {
    match ident {
        "read_all_stdin"
        | "next_line"
        | "next_word"
        | "next_field"
        | "trim"
        | "skip_ws"
        | "is_space"
        | "is_alnum"
        | "lower_byte"
        | "last_dot"
        | "starts_with_lit"
        | "eq_lit"
        | "parse_int"
        | "parse_float" => Some("std::text"),
        "StrBuf" | "StrList" | "StrMapI64" | "StrMap" | "VecI64" | "VecU8" => {
            Some("std::collections")
        }
        "bytes_eq" | "parse_f64" => Some("std::str"),
        "cli_arg_len" => Some("std::io"),
        _ => None,
    }
}

/// Emits a non-fabricating `use std::<mod>::<sym>;` (or merges into an existing `use std::<mod>::`)
/// when an unbound identifier matches an unambiguous Phase stdlib export.
fn missing_stdlib_import_fix(src: &Source, ident: &str) -> Option<source_index::ImportFix> {
    stdlib_symbol_module(ident).and_then(|module| {
        src.import_fix(ident, || stdlib_import_fix(src, module, ident))
    })
}

fn stdlib_import_fix(
    src: &str,
    module: &str,
    ident: &str,
) -> Option<source_index::ImportFix> {
    let prefix = format!("use {module}::");

    // Check existing `use std::<mod>::...` lines so we merge cleanly or skip if already imported.
    let mut line_start = 0usize;
    let mut last_use_end: Option<usize> = None;
    let mut first_code_line: Option<usize> = None;

    for raw_line in src.split_inclusive('\n') {
        let trimmed = raw_line.trim();
        let line_end = line_start + raw_line.len();
        if trimmed.starts_with(&prefix) {
            let after = &trimmed[prefix.len()..];
            let without_semi = after.trim_end_matches(';').trim();
            if without_semi == ident {
                return None; // Already imported
            }
            if without_semi.starts_with('{') && without_semi.ends_with('}') {
                let inner = &without_semi[1..without_semi.len() - 1];
                if inner.split(',').any(|p| p.trim() == ident) {
                    return None; // Already imported inside group
                }
                let brace_rel = raw_line.rfind('}')?;
                let insert_at = line_start + brace_rel;
                let repl = if inner.trim().is_empty() {
                    ident.to_string()
                } else {
                    format!(", {ident}")
                };
                return Some((
                    insert_at,
                    insert_at,
                    repl,
                    format!("`{ident}` is provided by `{module}` and is not yet listed in its `use` import"),
                    format!("add `{ident}` to `use {module}::{{...}};`"),
                ));
            } else if !without_semi.is_empty()
                && without_semi
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                let item_rel = raw_line.find(without_semi)?;
                let item_start = line_start + item_rel;
                let item_end = item_start + without_semi.len();
                return Some((
                    item_start,
                    item_end,
                    format!("{{{without_semi}, {ident}}}"),
                    format!("`{ident}` is provided by `{module}` and is not yet imported"),
                    format!("import `{ident}` alongside `{without_semi}` from `{module}`"),
                ));
            }
        }
        if trimmed.starts_with("use ") {
            last_use_end = Some(line_end);
        } else if first_code_line.is_none() && !trimmed.is_empty() && !trimmed.starts_with("//") {
            first_code_line = Some(line_start);
        }
        line_start = line_end;
    }

    let insert_pos = last_use_end.or(first_code_line).unwrap_or(0);
    Some((
        insert_pos,
        insert_pos,
        format!("use {module}::{ident};\n"),
        format!("`{ident}` is a Phase standard library symbol in `{module}` that has not been imported"),
        format!("add `use {module}::{ident};` at the top of the file"),
    ))
}

/// Rewrites common C/C++ float-suffixed math function names (`sqrtf`, `fabsf`, `sinf`, ...)
/// to Phase's polymorphic built-in math functions (`sqrt`, `fabs`, `sin`, ...).
fn c_math_alias_fix(
    src: &str,
    ident: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String, String)> {
    let target = match ident {
        "sqrtf" => "sqrt",
        "sinf" => "sin",
        "cosf" => "cos",
        "tanf" => "tan",
        "atanf" => "atan",
        "atan2f" => "atan2",
        "fabsf" => "fabs",
        "expf" => "exp",
        "logf" => "log",
        "tanhf" => "tanh",
        "floorf" => "floor",
        "ceilf" => "ceil",
        "roundf" => "round",
        "powf" => "pow",
        _ => return None,
    };
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    if src.get(start..end) != Some(ident) {
        return None;
    }
    Some((
        start,
        end,
        target.to_string(),
        format!("Phase math builtins are type-generic (`{target}`), not C's `{ident}`"),
        format!("replace `{ident}` with `{target}`"),
    ))
}

/// Fixes borrowed slice / immutable reference mutation (`xs[0] = 1`, `*p = 1`, `p.x = 0`, `&mut xs[0]`)
/// by upgrading the enclosing parameter or local binding annotation `&T` / `&[T]` -> `&mut T` / `&mut [T]`.
fn immut_ref_mutation_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String, String, Option<(usize, usize, String)>)> {
    if !message.contains("immutable reference") {
        return None;
    }
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let expr_text = src.get(start..end)?.trim();

    // Peel leading `&mut `, `&`, `*`, and parentheses to find the root variable name.
    let mut s = expr_text;
    loop {
        let prev = s;
        s = s.trim_start();
        if let Some(r) = s.strip_prefix("&mut") {
            if r.starts_with(char::is_whitespace) || r.starts_with('(') {
                s = r.trim_start();
                continue;
            }
        }
        if let Some(r) = s.strip_prefix('&') {
            s = r.trim_start();
            continue;
        }
        if let Some(r) = s.strip_prefix('*') {
            s = r.trim_start();
            continue;
        }
        if let Some(r) = s.strip_prefix('(') {
            s = r.trim_start();
            continue;
        }
        if s == prev {
            break;
        }
    }
    let ident_len = s
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    if ident_len == 0 {
        return None;
    }
    let ident = &s[..ident_len];

    // 1. Search nearest preceding `fn ... (..., ident: &[T] / &T, ...)` parameter list.
    if let Some((amp_pos, lbl_s, lbl_e)) = find_fn_param_immut_ref_amp(src, start, ident) {
        let kind = if src.get(amp_pos + 1..).is_some_and(|t| t.starts_with('[')) {
            "slice"
        } else {
            "reference"
        };
        return Some((
            amp_pos,
            amp_pos + 1,
            "&mut ".to_string(),
            format!(
                "parameter `{ident}` is borrowed immutably (`&`); mutating through it requires `&mut`"
            ),
            format!("change parameter `{ident}` {kind} type from `&` to `&mut `"),
            Some((lbl_s, lbl_e, ident.to_string())),
        ));
    }

    // 2. Fallback: local `let ident: &T = ...` annotation before `start`.
    if let Some((amp_pos, lbl_s, lbl_e)) = find_let_immut_ref_amp(src, start, ident) {
        return Some((
            amp_pos,
            amp_pos + 1,
            "&mut ".to_string(),
            format!("local `{ident}` has an immutable reference type `&`; mutating through it requires `&mut`"),
            format!("change `{ident}` reference type from `&` to `&mut `"),
            Some((lbl_s, lbl_e, ident.to_string())),
        ));
    }

    None
}

fn find_fn_param_immut_ref_amp(
    src: &str,
    before_byte: usize,
    ident: &str,
) -> Option<(usize, usize, usize)> {
    let slice = src.get(..before_byte.min(src.len()))?;
    let bytes = slice.as_bytes();
    let (p_start, p_end) = slice.rmatch_indices("fn ").find_map(|(abs, _)| {
        if abs > 0 && is_ident_byte(bytes[abs - 1]) {
            return None;
        }
        let tail = &slice[abs + 3..];
        let lp = tail.find('(')?;
        let mut depth = 0i32;
        for (i, ch) in tail[lp..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((abs + 3 + lp + 1, abs + 3 + lp + i));
                    }
                }
                _ => {}
            }
        }
        None
    })?;
    let params = &slice[p_start..p_end];
    let mut cur = 0usize;
    for part in params.split(',') {
        let part_start = p_start + cur;
        if let Some((lhs, rhs)) = part.split_once(':') {
            let name = lhs.trim().trim_start_matches("mut ").trim();
            if name == ident {
                let rhs_lead = rhs.len() - rhs.trim_start().len();
                let ty_trimmed = rhs.trim_start();
                if ty_trimmed.starts_with('&') && !ty_trimmed.starts_with("&mut") {
                    let amp_pos = part_start + lhs.len() + 1 + rhs_lead;
                    let lbl_s = part_start + (lhs.len() - lhs.trim_start().len());
                    let lbl_e = part_start + part.trim_end().len();
                    return Some((amp_pos, lbl_s, lbl_e));
                }
            }
        }
        cur += part.len() + 1;
    }
    None
}

fn find_let_immut_ref_amp(
    src: &str,
    before_byte: usize,
    ident: &str,
) -> Option<(usize, usize, usize)> {
    let slice = src.get(..before_byte.min(src.len()))?;
    let needle = format!("{ident}:");
    // Where the type starts, when it is a `&` that isn't `&mut`.
    let shared_ref_at = |abs: usize| {
        let after_colon = abs + needle.len();
        let trimmed = slice[after_colon..].trim_start();
        (trimmed.starts_with('&') && !trimmed.starts_with("&mut"))
            .then_some(slice.len() - trimmed.len())
    };
    let abs = last_match(slice, &needle, |abs| shared_ref_at(abs).is_some())?;
    let amp_pos = shared_ref_at(abs)?;
    Some((amp_pos, abs, (amp_pos + 1).min(src.len())))
}

/// Cleans suffixed range endpoints like `0usize..n` or `0i64..xs.len()` when HIR reports
/// mismatched integer types on range endpoints.
fn range_endpoint_suffix_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String, String)> {
    if !message.contains("range endpoints have mismatched integer types") {
        return None;
    }
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let slice = src.get(start..end)?;
    if slice.contains('\n') {
        return None;
    }
    let (sep_pos, sep_len) = if let Some(p) = slice.find("..=") {
        (p, 3)
    } else if let Some(p) = slice.find("..") {
        (p, 2)
    } else {
        return None;
    };
    let lhs_raw = &slice[..sep_pos];
    let rhs_raw = &slice[sep_pos + sep_len..];
    let lhs = lhs_raw.trim();
    let rhs = rhs_raw.trim();

    if let Some(core) = parse_int_literal_core(lhs) {
        if core != lhs {
            let lead = lhs_raw.len() - lhs_raw.trim_start().len();
            let s = start + lead;
            let e = s + lhs.len();
            return Some((
                s,
                e,
                core.to_string(),
                format!("range start `{lhs}` has an explicit integer suffix that conflicts with `{rhs}`; unsuffixed `{core}` infers automatically"),
                format!("remove suffix from `{lhs}` -> `{core}`"),
            ));
        }
    }
    if let Some(core) = parse_int_literal_core(rhs) {
        if core != rhs {
            let lead = rhs_raw.len() - rhs_raw.trim_start().len();
            let s = start + sep_pos + sep_len + lead;
            let e = s + rhs.len();
            return Some((
                s,
                e,
                core.to_string(),
                format!("range end `{rhs}` has an explicit integer suffix that conflicts with `{lhs}`; unsuffixed `{core}` infers automatically"),
                format!("remove suffix from `{rhs}` -> `{core}`"),
            ));
        }
    }
    None
}

/// Cleans C/C++/Java numeric literal suffixes (`1L`, `1LL`, `0u`, `1.0f`, `1.0d`) on `E_INVALID_LITERAL_SUFFIX`.
fn invalid_literal_suffix_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String, String)> {
    let bad = extract_backtick_ident(message)?;
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let lit = src.get(start..end)?;
    let stem = lit.strip_suffix(bad)?;
    if stem.is_empty() {
        return None;
    }
    if message.contains("integer literal suffix") {
        if matches!(
            bad,
            "l" | "L" | "ll" | "LL" | "u" | "U" | "ul" | "UL" | "lu" | "LU" | "ull" | "ULL" | "llu" | "LLU"
        ) {
            return Some((
                start,
                end,
                stem.to_string(),
                format!("Phase does not use C/Java integer suffix `{bad}`; unsuffixed `{stem}` adapts to context"),
                format!("remove invalid suffix `{bad}` -> `{stem}`"),
            ));
        }
    } else if message.contains("float literal suffix") {
        if matches!(bad, "f" | "F") {
            let repl = format!("{stem}f32");
            return Some((
                start,
                end,
                repl.clone(),
                format!("Phase uses `f32` rather than C's `{bad}` for 32-bit float literals"),
                format!("replace `{lit}` with `{repl}`"),
            ));
        }
        if matches!(bad, "d" | "D") {
            return Some((
                start,
                end,
                stem.to_string(),
                format!("Phase float literals default to `f64` without a `{bad}` suffix"),
                format!("remove `{bad}` suffix -> `{stem}`"),
            ));
        }
    }
    None
}

/// Removes a stray trailing `;` on the final value expression of a function body when HIR
/// reports `expected <T>, got ()` (the classic missing-return / extra-semicolon trap).
fn stray_return_semi_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String, String)> {
    let (expected, got) = parse_expected_got_types(message)?;
    if !matches!(got, "()" | "Unit") || matches!(expected, "()" | "Unit") {
        return None;
    }
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let block = src.get(start..end)?;
    if !(block.starts_with('{') && block.ends_with('}')) {
        return None;
    }
    let inner = &block[1..block.len() - 1];
    let trimmed_end = inner.trim_end();
    if !trimmed_end.ends_with(';') {
        return None;
    }
    let semi_abs = start + 1 + trimmed_end.len() - 1;
    let before_semi = &trimmed_end[..trimmed_end.len() - 1];
    let stmt_start_rel = before_semi
        .rfind(|c| c == '\n' || c == ';')
        .map(|i| i + 1)
        .unwrap_or(0);
    let last_stmt = before_semi[stmt_start_rel..].trim();
    if last_stmt.is_empty()
        || last_stmt.starts_with("let ")
        || last_stmt.starts_with("return ")
        || last_stmt == "return"
        || last_stmt.starts_with("while ")
        || last_stmt.starts_with("for ")
        || last_stmt.starts_with("par ")
        || last_stmt.starts_with("region ")
        || last_stmt.starts_with("assert")
        || last_stmt.starts_with("//")
    {
        return None;
    }
    // Skip assignments (`x = 1`, `x += 1`) which evaluate to `()` anyway.
    if find_top_level_binop(last_stmt, "=").is_some()
        || last_stmt.contains("+=")
        || last_stmt.contains("-=")
        || last_stmt.contains("*=")
        || last_stmt.contains("/=")
    {
        return None;
    }
    Some((
        semi_abs,
        semi_abs + 1,
        String::new(),
        format!(
            "the trailing `;` turns `{last_stmt}` into a unit statement `()` instead of returning `{expected}`"
        ),
        format!("remove the trailing `;` after `{last_stmt}` so it is returned"),
    ))
}

/// Fixes common invalid format specifiers (`{:?}`, `{:#?}`, `{:s}`, `{:f}`, `{:i}`, `{:u}`,
/// `{:04}`, `{:4x}`, or unescaped braces) in both interpolated strings and `println`/`format` templates.
fn format_spec_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, FixApplicability, String, String)> {
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let slice = src.get(start..end)?;

    if let Some(rest) = message.strip_prefix("invalid format specifier `:") {
        let bad_end = rest.find('`')?;
        let bad = &rest[..bad_end];
        let needle = format!(":{bad}}}");
        let rel = slice.find(&needle)?;
        let edit_s = start + rel;
        let edit_e = edit_s + 1 + bad.len(); // covers `:<bad>` before `}`

        let (repl, expl, fix) = match bad {
            "?" | "#?" => (
                String::new(),
                format!("Phase does not have Rust debug specifier `:{bad}`; use default `{{}}` formatting"),
                format!("remove `:{bad}` to use default formatting"),
            ),
            "s" | "f" => (
                String::new(),
                format!("Phase uses default `{{}}` rather than `:{bad}` (use `:.Nf` for fixed float precision)"),
                format!("remove `:{bad}` to use default formatting"),
            ),
            "i" | "u" => (
                ":d".to_string(),
                format!("Phase uses `:d` rather than `:{bad}` for decimal integer formatting"),
                format!("replace `:{bad}` with `:d`"),
            ),
            other if other.starts_with('0') && other.len() >= 2 && other.bytes().all(|b| b.is_ascii_digit()) => (
                format!(":{other}d"),
                format!("zero-padded format specifier `:{other}` requires a radix letter such as `d` or `x`"),
                format!("replace `:{other}` with `:{other}d`"),
            ),
            other if other.len() >= 2 => {
                let last = other.as_bytes()[other.len() - 1];
                let width = &other[..other.len() - 1];
                if matches!(last, b'x' | b'X' | b'b' | b'o' | b'd')
                    && !width.starts_with('0')
                    && width.bytes().all(|b| b.is_ascii_digit())
                {
                    let repl = format!(":0{other}");
                    (
                        repl.clone(),
                        format!("Phase padded format specifiers require a leading `0` (e.g. `{repl}`)"),
                        format!("replace `:{other}` with `{repl}`"),
                    )
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        return Some((
            edit_s,
            edit_e,
            repl,
            FixApplicability::MachineApplicable,
            expl,
            fix,
        ));
    }

    if message.contains("unclosed `{`") {
        if let Some(rel) = slice.rfind('{') {
            let p = start + rel;
            return Some((
                p,
                p + 1,
                "{{".to_string(),
                FixApplicability::MaybeIncorrect,
                "literal `{` inside a format string must be escaped as `{{`".to_string(),
                "escape literal `{` as `{{`".to_string(),
            ));
        }
    }
    if message.contains("unmatched `}`") {
        if let Some(rel) = slice.find('}') {
            let p = start + rel;
            return Some((
                p,
                p + 1,
                "}}".to_string(),
                FixApplicability::MaybeIncorrect,
                "literal `}` inside a format string must be escaped as `}}`".to_string(),
                "escape literal `}` as `}}`".to_string(),
            ));
        }
    }
    None
}

/// Fixes format-argument type mismatches (`E_FORMAT_TYPE`) by casting int->f64 for float specs
/// or float->i64 for integer specs when the span covers a single-line value expression.
fn format_type_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String, String)> {
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let expr = src.get(start..end)?.trim();
    if expr.is_empty() || expr.contains('\n') || expr.starts_with('"') {
        return None;
    }
    let lead = src.get(start..end)?.len() - src.get(start..end)?.trim_start().len();
    let e_start = start + lead;
    let e_end = e_start + expr.len();

    if message.contains("requires a floating-point value, got `") {
        let repl = format!("({expr} as f64)");
        return Some((
            e_start,
            e_end,
            repl.clone(),
            "fixed-precision format specifiers like `:.2f` require a floating-point value".to_string(),
            format!("cast `{expr}` to `f64` with `{repl}`"),
        ));
    }
    if message.contains("requires an integer value, got `") {
        let repl = format!("({expr} as i64)");
        return Some((
            e_start,
            e_end,
            repl.clone(),
            "integer radix format specifiers (`:x`, `:X`, `:b`, `:o`, `:d`) require an integer value".to_string(),
            format!("cast `{expr}` to `i64` with `{repl}`"),
        ));
    }
    None
}

/// Fixes 0-argument calls that were accidentally passed extraneous arguments (`xs.is_empty(1)` -> `xs.is_empty()`).
fn arg_count_zero_args_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String, String)> {
    if !(message.contains("expects 0 arguments") || message.contains("expects 0 argument(s)")) {
        return None;
    }
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let call_text = src.get(start..end)?;
    let lp = call_text.rfind('(')?;
    let rp = call_text[lp..].rfind(')')? + lp;
    if rp <= lp + 1 {
        return None;
    }
    Some((
        start + lp + 1,
        start + rp,
        String::new(),
        "this callee takes 0 arguments; extra arguments are not accepted".to_string(),
        "remove the extraneous arguments inside `(...)`".to_string(),
    ))
}

fn extract_callee_from_arg_count<'a>(
    src: &'a str,
    message: &'a str,
    span: DiagSpan,
) -> Option<&'a str> {
    if let Some(ident) = extract_backtick_ident(message) {
        let clean = ident.trim_end_matches("()");
        if !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Some(clean);
        }
    }
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    let call_text = src.get(start..end)?;
    let lp = call_text.find('(')?;
    let callee = call_text[..lp].trim();
    if !callee.is_empty() && callee.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Some(callee)
    } else {
        None
    }
}

fn find_fn_decl_span(src: &Source, fn_name: &str) -> Option<(usize, usize)> {
    let abs = src.first_fn(fn_name)?;
    let after = abs + "fn ".len() + fn_name.len();
    let line_end = src[abs..].find('{').map(|i| abs + i).unwrap_or(after);
    Some((abs, src[abs..line_end].trim_end().len() + abs))
}

/// Detects pairs of swapped call arguments (arg A expected T0 got T1, arg B expected T1 got T0
/// within the same call) and attaches an atomic `MachineApplicable` 2-edit swap.
fn synthesize_swapped_arg_fixes(src: &Source, path: &str, diagnostics: &mut [AgentDiag]) {
    let mut handled = vec![false; diagnostics.len()];
    // Two arguments of one call only count when no line break stands between them, so the other
    // one is looked for among the errors that start or end on the same line.
    let mut starts_on: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut ends_on: HashMap<usize, Vec<usize>> = HashMap::new();
    for (i, diag) in diagnostics.iter().enumerate() {
        if diag.code == "E_TYPE_MISMATCH" {
            starts_on.entry(src.line_of(diag.span.start as usize)).or_default().push(i);
            ends_on.entry(src.line_of(diag.span.end as usize)).or_default().push(i);
        }
    }
    for i in 0..diagnostics.len() {
        if handled[i] || diagnostics[i].code != "E_TYPE_MISMATCH" {
            continue;
        }
        let Some((exp_i_raw, got_i_raw)) = parse_expected_got_types(&diagnostics[i].message) else {
            continue;
        };
        let (exp_i, got_i) = (exp_i_raw.to_string(), got_i_raw.to_string());
        if exp_i == got_i {
            continue;
        }
        let s_i = diagnostics[i].span.start as usize;
        let e_i = diagnostics[i].span.end as usize;
        if s_i >= e_i || e_i > src.len() {
            continue;
        }
        let after = |on: Option<&Vec<usize>>| -> Vec<usize> {
            on.map_or(Vec::new(), |on| on[on.partition_point(|&j| j <= i)..].to_vec())
        };
        let mut near = after(starts_on.get(&src.line_of(e_i)));
        near.extend(after(ends_on.get(&src.line_of(s_i))));
        near.sort_unstable();
        near.dedup();
        for j in near {
            if handled[j] {
                continue;
            }
            let Some((exp_j_raw, got_j_raw)) = parse_expected_got_types(&diagnostics[j].message)
            else {
                continue;
            };
            if !(exp_i == got_j_raw && got_i == exp_j_raw) {
                continue;
            }
            let s_j = diagnostics[j].span.start as usize;
            let e_j = diagnostics[j].span.end as usize;
            if s_j >= e_j || e_j > src.len() {
                continue;
            }
            let (a_s, a_e, b_s, b_e) = if e_i <= s_j {
                (s_i, e_i, s_j, e_j)
            } else if e_j <= s_i {
                (s_j, e_j, s_i, e_i)
            } else {
                continue;
            };
            let Some(between) = src.get(a_e..b_s) else {
                continue;
            };
            if !between.contains(',')
                || between.contains(';')
                || between.contains('\n')
                || between.contains(')')
                || between.contains('(')
            {
                continue;
            }
            let Some(a_txt) = src.get(a_s..a_e) else {
                continue;
            };
            let Some(b_txt) = src.get(b_s..b_e) else {
                continue;
            };
            let swap_edits = vec![
                DiagEdit {
                    start: a_s as u32,
                    end: a_e as u32,
                    replacement: b_txt.to_string(),
                    description: format!("swap argument `{a_txt}` with `{b_txt}`"),
                    applicability: FixApplicability::MachineApplicable,
                },
                DiagEdit {
                    start: b_s as u32,
                    end: b_e as u32,
                    replacement: a_txt.to_string(),
                    description: format!("swap argument `{b_txt}` with `{a_txt}`"),
                    applicability: FixApplicability::MachineApplicable,
                },
            ];
            let diff = render_diff(path, src, &swap_edits);
            diagnostics[i].explanation = Some(format!(
                "arguments `{a_txt}` (`{got_i}`) and `{b_txt}` (`{exp_i}`) appear to be in swapped order"
            ));
            diagnostics[i].suggested_fix = Some(format!(
                "swap the two arguments to pass `{b_txt}` first and `{a_txt}` second"
            ));
            diagnostics[i].edits = swap_edits;
            diagnostics[i].diff = diff;
            diagnostics[j].edits.clear();
            diagnostics[j].diff = None;
            handled[i] = true;
            handled[j] = true;
            break;
        }
    }
}

/// Emits a `MachineApplicable` `_name` prefix edit for `W_UNUSED_VAR` / `E_UNUSED_VAR`.
fn unused_var_prefix_fix(src: &Source, message: &str, span: DiagSpan) -> Vec<DiagEdit> {
    let Some(ident) = extract_backtick_ident(message) else {
        return Vec::new();
    };
    if ident.starts_with('_') {
        return Vec::new();
    }
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    if src.get(start..end) == Some(ident) {
        return vec![DiagEdit {
            start: start as u32,
            end: start as u32,
            replacement: "_".to_string(),
            description: format!("prefix unused variable `{ident}` with `_`"),
            applicability: FixApplicability::MachineApplicable,
        }];
    }
    if let Some(pos) = find_let_binding_insert_pos(src, end.min(src.len()), ident) {
        return vec![DiagEdit {
            start: pos as u32,
            end: pos as u32,
            replacement: "_".to_string(),
            description: format!("prefix unused variable `{ident}` with `_`"),
            applicability: FixApplicability::MachineApplicable,
        }];
    }
    Vec::new()
}

/// Runs Phase hygiene lints on valid Phase source (`W_UNUSED_VAR`, `W_NUMERIC_SUFFIX`,
/// `W_MAGIC_ASCII`) with verified `MachineApplicable` fix-its.
///
/// If the source has compile errors, returns `check_source_json` directly without adding lint noise.
pub fn lint_source_json(file_id: u32, path: &str, src: &str) -> DiagnosticsReport {
    let base = check_source_json(file_id, path, src);
    if !base.ok {
        return base;
    }
    let Ok(tokens) = tokenize(file_id, src) else {
        return base;
    };

    let mut warnings: Vec<AgentDiag> = Vec::new();

    // 1. W_MAGIC_ASCII and W_NUMERIC_SUFFIX on IntLit tokens.
    let magic_ascii_map = |raw: &str| -> Option<(&'static str, &'static str)> {
        match raw {
            "9u8" => Some(("b'\\t'", "('\\t' as u8)")),
            "10u8" => Some(("b'\\n'", "('\\n' as u8)")),
            "13u8" => Some(("b'\\r'", "('\\r' as u8)")),
            "32u8" => Some(("b' '", "(' ' as u8)")),
            "45u8" => Some(("b'-'", "('-' as u8)")),
            "46u8" => Some(("b'.'", "('.' as u8)")),
            "48u8" => Some(("b'0'", "('0' as u8)")),
            "57u8" => Some(("b'9'", "('9' as u8)")),
            _ => None,
        }
    };

    for tok in &tokens {
        if let TokenKind::IntLit { .. } = &tok.kind {
            let s = tok.span.start as usize;
            let e = tok.span.end as usize;
            let Some(raw) = src.get(s..e) else { continue };
            if let Some((byte_lit, char_cast)) = magic_ascii_map(raw) {
                let mut chosen: Option<(DiagEdit, &str)> = None;
                for repl in [byte_lit, char_cast] {
                    let edit = DiagEdit {
                        start: s as u32,
                        end: e as u32,
                        replacement: repl.to_string(),
                        description: format!("replace magic ASCII byte `{raw}` with `{repl}`"),
                        applicability: FixApplicability::MachineApplicable,
                    };
                    if let Ok(candidate) = apply_edits_to_source(src, std::slice::from_ref(&edit)) {
                        if check_source_json(file_id, path, &candidate).ok {
                            chosen = Some((edit, repl));
                            break;
                        }
                    }
                }
                if let Some((edit, repl)) = chosen {
                    let diff = render_unified_diff(path, src, std::slice::from_ref(&edit));
                    warnings.push(AgentDiag {
                        code: "W_MAGIC_ASCII".to_string(),
                        severity: DiagSeverity::Warning,
                        stage: DiagStage::Hir,
                        message: format!("magic ASCII byte literal `{raw}` can be written as `{repl}`"),
                        span: tok.span.into(),
                        node_id: None,
                        suggested_fix: Some(format!("replace `{raw}` with `{repl}`")),
                        explanation: Some(
                            "Phase prefers readable character byte expressions over magic ASCII numbers".to_string(),
                        ),
                        edits: vec![edit],
                        diff,
                        related_labels: Vec::new(),
                    });
                    continue;
                }
            }
            if let Some(core) = parse_int_literal_core(raw) {
                if core != raw
                    && (raw.ends_with("usize")
                        || raw.ends_with("i64")
                        || raw.ends_with("i32")
                        || raw.ends_with("u8"))
                {
                    let edit = DiagEdit {
                        start: s as u32,
                        end: e as u32,
                        replacement: core.to_string(),
                        description: format!("remove redundant integer suffix `{raw}` -> `{core}`"),
                        applicability: FixApplicability::MachineApplicable,
                    };
                    if let Ok(candidate) = apply_edits_to_source(src, std::slice::from_ref(&edit)) {
                        if check_source_json(file_id, path, &candidate).ok {
                            let diff = render_unified_diff(path, src, std::slice::from_ref(&edit));
                            warnings.push(AgentDiag {
                                code: "W_NUMERIC_SUFFIX".to_string(),
                                severity: DiagSeverity::Warning,
                                stage: DiagStage::Hir,
                                message: format!("redundant integer suffix on `{raw}`; `{core}` is inferred from context"),
                                span: tok.span.into(),
                                node_id: None,
                                suggested_fix: Some(format!("simplify `{raw}` to `{core}`")),
                                explanation: Some(
                                    "Phase infers integer literal widths from context without beginner suffix noise".to_string(),
                                ),
                                edits: vec![edit],
                                diff,
                                related_labels: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
    }

    // 2. W_UNUSED_VAR: local `let [mut] ident` whose name never appears anywhere else in the file.
    let mut i = 0usize;
    while i < tokens.len() {
        if matches!(tokens[i].kind, TokenKind::KwLet) {
            let mut idx = i + 1;
            if idx < tokens.len() && matches!(tokens[idx].kind, TokenKind::KwMut) {
                idx += 1;
            }
            if let Some(tok) = tokens.get(idx) {
                if let TokenKind::Ident(name) = &tok.kind {
                    if !name.starts_with('_') {
                        // Count total occurrences of `Ident(name)` across tokens + inside `{...}` string interpolations.
                        let ident_uses = tokens
                            .iter()
                            .enumerate()
                            .filter(|&(k, t)| {
                                k != idx
                                    && match &t.kind {
                                        TokenKind::Ident(other) => other == name,
                                        TokenKind::StrLit(s) => s.contains(name.as_str()),
                                        _ => false,
                                    }
                            })
                            .count();
                        if ident_uses == 0 {
                            let s = tok.span.start as usize;
                            let edit = DiagEdit {
                                start: s as u32,
                                end: s as u32,
                                replacement: "_".to_string(),
                                description: format!("prefix unused variable `{name}` with `_`"),
                                applicability: FixApplicability::MachineApplicable,
                            };
                            let diff = render_unified_diff(path, src, std::slice::from_ref(&edit));
                            warnings.push(AgentDiag {
                                code: "W_UNUSED_VAR".to_string(),
                                severity: DiagSeverity::Warning,
                                stage: DiagStage::Hir,
                                message: format!("unused local variable `{name}`"),
                                span: tok.span.into(),
                                node_id: None,
                                suggested_fix: Some(format!("rename `{name}` to `_{name}`")),
                                explanation: Some(
                                    "this local binding is never read; prefix it with `_` to mark it intentionally unused".to_string(),
                                ),
                                edits: vec![edit],
                                diff,
                                related_labels: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
        i += 1;
    }

    DiagnosticsReport {
        schema_version: 1,
        path: path.to_string(),
        ok: true,
        diagnostics: warnings,
    }
}

fn hex_u64_overflow_cast_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String)> {
    if !message.contains("overflows type `i64`") {
        return None;
    }
    let s = (span.start as usize).min(src.len());
    let e = (span.end as usize).min(src.len());
    let slice = src.get(s..e)?;
    let raw = slice.trim();
    if raw.is_empty() || !(raw.starts_with("0x") || raw.starts_with("0X")) {
        return None;
    }
    let hex_body = &raw[2..];
    if hex_body.is_empty() || !hex_body.bytes().all(|b| b.is_ascii_hexdigit() || b == b'_') {
        return None;
    }
    let clean: String = hex_body.chars().filter(|&c| c != '_').collect();
    if clean.is_empty() {
        return None;
    }
    let val = u64::from_str_radix(&clean, 16).ok()?;
    if val <= i64::MAX as u64 {
        return None;
    }
    let lead = slice.len() - slice.trim_start().len();
    let trail = slice.len() - slice.trim_end().len();
    let ls = s + lead;
    let le = e.saturating_sub(trail);
    Some((
        ls,
        le,
        format!("({raw}u64 as i64)"),
        format!("cast hex `u64` literal `{raw}` to `i64` bit pattern"),
    ))
}

fn print_str_typed_callee_fix(
    src: &str,
    message: &str,
    span: DiagSpan,
) -> Option<(usize, usize, String, String)> {
    let is_err = if message.contains("eprint_str() expects `str`, got") {
        true
    } else if message.contains("print_str() expects `str`, got") {
        false
    } else {
        return None;
    };
    let expected_callee = if is_err { "eprint_str" } else { "print_str" };
    let replacement = if message.contains("`i64`") || message.contains("`i32`") {
        if is_err { "eprint_i64" } else { "print_i64" }
    } else if message.contains("`f64`") {
        if is_err { "eprint_f64" } else { "print_f64" }
    } else if message.contains("`f32`") && !is_err {
        "print_f32"
    } else if message.contains("`bool`") && !is_err {
        "print_bool"
    } else {
        return None;
    };
    let bytes = src.as_bytes();
    let mut p = (span.start as usize).min(src.len());
    while p > 0 && matches!(bytes[p - 1], b' ' | b'\t' | b'\r' | b'\n') {
        p -= 1;
    }
    if p == 0 || bytes[p - 1] != b'(' {
        return None;
    }
    let mut name_end = p - 1;
    while name_end > 0 && matches!(bytes[name_end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        name_end -= 1;
    }
    let mut name_start = name_end;
    while name_start > 0
        && (bytes[name_start - 1].is_ascii_alphanumeric() || bytes[name_start - 1] == b'_')
    {
        name_start -= 1;
    }
    if src.get(name_start..name_end)? != expected_callee {
        return None;
    }
    Some((
        name_start,
        name_end,
        replacement.to_string(),
        format!("replace `{expected_callee}` with `{replacement}`"),
    ))
}

fn build_edits_for_hir(src: &Source, code: &str, message: &str, span: DiagSpan) -> Vec<DiagEdit> {
    let list = list_type_fix(src, code, message, span);
    if !list.is_empty() {
        return list;
    }
    let start = (span.start as usize).min(src.len());
    let end = (span.end as usize).min(src.len());
    match code {
        "E_INT_LITERAL_OVERFLOW" => {
            if let Some((ls, le, repl, desc)) = hex_u64_overflow_cast_fix(src, message, span) {
                return vec![DiagEdit {
                    start: ls as u32,
                    end: le as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MaybeIncorrect,
                }];
            }
            Vec::new()
        }
        "E_QUANTUM_SHARED_BORROW" => {
            if let Some(slice) = src.get(start..end) {
                if slice.starts_with('&') && !slice.starts_with("&mut") {
                    return vec![DiagEdit {
                        start: start as u32,
                        end: (start + 1) as u32,
                        replacement: "&mut ".to_string(),
                        description: "replace shared borrow `&` with exclusive `&mut `".to_string(),
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
            }
            Vec::new()
        }
        "E_IMMUT_ASSIGN" | "E_IMMUT_BORROW" => {
            if let Some(ident) = extract_backtick_ident(message) {
                if let Some(insert_pos) = find_let_binding_insert_pos(src, start, ident) {
                    return vec![DiagEdit {
                        start: insert_pos as u32,
                        end: insert_pos as u32,
                        replacement: "mut ".to_string(),
                        description: format!("declare `{ident}` as mutable with `let mut`"),
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
                if let Some(insert_pos) = find_fn_param_insert_pos(src, start, ident) {
                    return vec![DiagEdit {
                        start: insert_pos as u32,
                        end: insert_pos as u32,
                        replacement: "mut ".to_string(),
                        description: format!("declare parameter `{ident}` as mutable with `mut {ident}`"),
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
            }
            if let Some((s, e, repl, _, desc, _)) = immut_ref_mutation_fix(src, message, span) {
                return vec![DiagEdit {
                    start: s as u32,
                    end: e as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MachineApplicable,
                }];
            }
            Vec::new()
        }
        "E_PAR_ALIAS" => {
            if message.starts_with("parallel loop ") {
                if let Some((par_start, for_end)) = find_enclosing_par_for_span(src, start) {
                    return vec![DiagEdit {
                        start: par_start as u32,
                        end: for_end as u32,
                        replacement: "for".to_string(),
                        description: "replace `par for` with sequential `for` to eliminate the data race while preserving reduction semantics".to_string(),
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
            }
            Vec::new()
        }
        "E_UNBOUND_VAR" => {
            if message.contains("`println`") || message.contains("`printf`") || message.contains("`print`") {
                if let Some(slice) = src.get(start..end) {
                    if matches!(slice, "println" | "printf" | "print") {
                        return vec![DiagEdit {
                            start: start as u32,
                            end: end as u32,
                            replacement: "print_i64".to_string(),
                            description: "replace with typed Phase builtin `print_i64` (use `print_f64` for floats)".to_string(),
                            applicability: FixApplicability::HasPlaceholders,
                        }];
                    }
                }
            } else if message.contains("`assert_eq`") {
                if let Some((call_end, a, b)) = parse_two_arg_call(src, start, "assert_eq") {
                    return vec![DiagEdit {
                        start: start as u32,
                        end: call_end as u32,
                        replacement: format!("assert({a} == {b})"),
                        description: format!("rewrite `assert_eq({a}, {b})` to `assert({a} == {b})`"),
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
                if let Some(slice) = src.get(start..end) {
                    if slice == "assert_eq" {
                        return vec![DiagEdit {
                            start: start as u32,
                            end: end as u32,
                            replacement: "assert".to_string(),
                            description: "replace `assert_eq(a, b)` with `assert(a == b)`".to_string(),
                            applicability: FixApplicability::HasPlaceholders,
                        }];
                    }
                }
            } else if message.contains("`assert_ne`") {
                if let Some((call_end, a, b)) = parse_two_arg_call(src, start, "assert_ne") {
                    return vec![DiagEdit {
                        start: start as u32,
                        end: call_end as u32,
                        replacement: format!("assert({a} != {b})"),
                        description: format!("rewrite `assert_ne({a}, {b})` to `assert({a} != {b})`"),
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
                if let Some(slice) = src.get(start..end) {
                    if slice == "assert_ne" {
                        return vec![DiagEdit {
                            start: start as u32,
                            end: end as u32,
                            replacement: "assert".to_string(),
                            description: "replace `assert_ne(a, b)` with `assert(a != b)`".to_string(),
                            applicability: FixApplicability::HasPlaceholders,
                        }];
                    }
                }
            } else if message.contains("`len`") {
                // Rewrite balanced `len(expr)` -> `expr.len()` including nested calls/indexing.
                if let Some((call_end, arg)) = parse_one_arg_call(src, start, "len") {
                    if !arg.contains('\n') {
                        return vec![DiagEdit {
                            start: start as u32,
                            end: call_end as u32,
                            replacement: format!("{arg}.len()"),
                            description: format!("rewrite free function `len({arg})` to method `{arg}.len()`"),
                            applicability: FixApplicability::MachineApplicable,
                        }];
                    }
                }
            } else if message.contains("`True`") {
                if src.get(start..end) == Some("True") {
                    return vec![DiagEdit {
                        start: start as u32,
                        end: end as u32,
                        replacement: "true".to_string(),
                        description: "replace Python-style `True` with lowercase `true`".to_string(),
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
            } else if message.contains("`False`") {
                if src.get(start..end) == Some("False") {
                    return vec![DiagEdit {
                        start: start as u32,
                        end: end as u32,
                        replacement: "false".to_string(),
                        description: "replace Python-style `False` with lowercase `false`".to_string(),
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
            } else if let Some(ident) = extract_backtick_ident(message) {
                if let Some((s, e, repl, _, desc)) = missing_stdlib_import_fix(src, ident) {
                    return vec![DiagEdit {
                        start: s as u32,
                        end: e as u32,
                        replacement: repl,
                        description: desc,
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
                if let Some((s, e, repl, _, desc)) = c_math_alias_fix(src, ident, span) {
                    return vec![DiagEdit {
                        start: s as u32,
                        end: e as u32,
                        replacement: repl,
                        description: desc,
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
                if !is_known_cross_lang_alias(ident) {
                    if let Some((best, source)) = suggest_unbound_ident(src, start, end, ident) {
                        if src.get(start..end) == Some(ident) {
                            return vec![DiagEdit {
                                start: start as u32,
                                end: end as u32,
                                description: format_unbound_edit_desc(ident, &best, source),
                                replacement: best,
                                applicability: FixApplicability::MaybeIncorrect,
                            }];
                        }
                    }
                }
            }
            Vec::new()
        }
        "E_UNRESOLVED" => {
            if let Some(ident) = extract_backtick_ident(message) {
                if let Some((s, e, repl, _, desc)) = missing_stdlib_import_fix(src, ident) {
                    return vec![DiagEdit {
                        start: s as u32,
                        end: e as u32,
                        replacement: repl,
                        description: desc,
                        applicability: FixApplicability::MachineApplicable,
                    }];
                }
                if let Some((i_start, i_end)) = find_leading_ident_span(src, start, end, ident) {
                    if let Some((best, source)) = suggest_unbound_ident(src, i_start, i_end, ident)
                    {
                        return vec![DiagEdit {
                            start: i_start as u32,
                            end: i_end as u32,
                            description: format_unbound_edit_desc(ident, &best, source)
                                .replace("replace unbound ", "replace unresolved "),
                            replacement: best,
                            applicability: FixApplicability::MaybeIncorrect,
                        }];
                    }
                }
            }
            Vec::new()
        }
        "E_UNKNOWN_METHOD" => {
            if let Some((m_start, m_end, repl, app, _, desc)) =
                unknown_method_fix(src, message, span)
            {
                return vec![DiagEdit {
                    start: m_start as u32,
                    end: m_end as u32,
                    replacement: repl,
                    description: desc,
                    applicability: app,
                }];
            }
            Vec::new()
        }
        "E_INVALID_LITERAL_SUFFIX" => {
            if let Some((s, e, repl, _, desc)) = invalid_literal_suffix_fix(src, message, span) {
                return vec![DiagEdit {
                    start: s as u32,
                    end: e as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MachineApplicable,
                }];
            }
            Vec::new()
        }
        "E_FORMAT_SPEC" => {
            if let Some((s, e, repl, app, _, desc)) = format_spec_fix(src, message, span) {
                return vec![DiagEdit {
                    start: s as u32,
                    end: e as u32,
                    replacement: repl,
                    description: desc,
                    applicability: app,
                }];
            }
            Vec::new()
        }
        "E_FORMAT_TYPE" => {
            if let Some((s, e, repl, _, desc)) = format_type_fix(src, message, span) {
                return vec![DiagEdit {
                    start: s as u32,
                    end: e as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MachineApplicable,
                }];
            }
            Vec::new()
        }
        "E_ARG_COUNT" => {
            if let Some((s, e, repl, _, desc)) = arg_count_zero_args_fix(src, message, span) {
                return vec![DiagEdit {
                    start: s as u32,
                    end: e as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MachineApplicable,
                }];
            }
            Vec::new()
        }
        "W_UNUSED_VAR" | "E_UNUSED_VAR" => unused_var_prefix_fix(src, message, span),
        "E_UNKNOWN_FIELD" => {
            if let Some((field, owner, is_soa)) = extract_field_and_owner(message) {
                if let Some((_, _, decl_fields)) = find_type_decl_fields(src, owner, is_soa) {
                    if let Some(best) = suggest_closest_name(&decl_fields, field) {
                        if let Some((f_start, f_end)) = find_field_span_in_range(src, start, end, field) {
                            let kind = if is_soa { "soa table" } else { "struct" };
                            return vec![DiagEdit {
                                start: f_start as u32,
                                end: f_end as u32,
                                replacement: best.clone(),
                                description: format!("replace unknown field `{field}` with `{best}` on {kind} `{owner}`"),
                                applicability: FixApplicability::MaybeIncorrect,
                            }];
                        }
                    }
                }
            }
            Vec::new()
        }
        "E_TYPE_MISMATCH" => {
            if (message.contains("write_stdout_bytes() argument #1 expects")
                || message.contains("write_stdout_bytes() expects"))
                && (message.contains("got [u8]")
                    || message.contains("got `[u8]`")
                    || message.contains("got Slice { elem: UInt(8) }"))
            {
                let s = (span.start as usize).min(src.len());
                let e = (span.end as usize).min(src.len());
                if e > s {
                    if let Some(raw) = src.get(s..e) {
                        let trimmed = raw.trim_start();
                        if !trimmed.is_empty() && !trimmed.starts_with('&') {
                            let offset = s + (raw.len() - trimmed.len());
                            return vec![DiagEdit {
                                start: offset as u32,
                                end: offset as u32,
                                replacement: "&".to_string(),
                                description: "borrow the `[u8]` slice with `&` for `write_stdout_bytes`".to_string(),
                                applicability: FixApplicability::MachineApplicable,
                            }];
                        }
                    }
                }
            }
            if let Some((cs, ce, repl, desc)) = print_str_typed_callee_fix(src, message, span) {
                return vec![DiagEdit {
                    start: cs as u32,
                    end: ce as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MachineApplicable,
                }];
            }
            if let Some((cs, ce, repl, desc)) = char_u8_literal_mismatch_fix(src, message, span) {
                return vec![DiagEdit {
                    start: cs as u32,
                    end: ce as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MachineApplicable,
                }];
            }
            if let Some((lit_start, lit_end, repl, _, desc)) =
                numeric_literal_type_mismatch_fix(src, message, span)
            {
                return vec![DiagEdit {
                    start: lit_start as u32,
                    end: lit_end as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MachineApplicable,
                }];
            }
            if let Some((s, e, repl, _, desc)) = range_endpoint_suffix_fix(src, message, span) {
                return vec![DiagEdit {
                    start: s as u32,
                    end: e as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MachineApplicable,
                }];
            }
            if let Some((s, e, repl, _, desc)) = stray_return_semi_fix(src, message, span) {
                return vec![DiagEdit {
                    start: s as u32,
                    end: e as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MachineApplicable,
                }];
            }
            if let Some((op_start, op_end, repl, _, desc)) =
                binop_int_float_mismatch_fix(src, message, span)
            {
                return vec![DiagEdit {
                    start: op_start as u32,
                    end: op_end as u32,
                    replacement: repl,
                    description: desc,
                    applicability: FixApplicability::MachineApplicable,
                }];
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn is_known_cross_lang_alias(ident: &str) -> bool {
    matches!(
        ident,
        "println"
            | "printf"
            | "print"
            | "assert_eq"
            | "assert_ne"
            | "len"
            | "malloc"
            | "free"
            | "True"
            | "False"
            | "None"
            | "NULL"
            | "null"
            | "nullptr"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuggestionSource {
    Local,
    Builtin,
    Prelude,
}

/// Core compiler built-ins (len >= 4) verified against `crates/phase-hir/src/lib.rs`.
/// Excludes 1-3 char names (quantum gates, `log`, `pow`, `abs`, `min`, `max`) to avoid noisy
/// false-positive suggestions on short unknown identifiers like `dog` or `baz`.
const CORE_BUILTIN_TYPO_CANDIDATES: &[&str] = &[
    "print",
    "println",
    "eprint",
    "eprintln",
    "stop",
    "format",
    "print_i64",
    "print_f64",
    "print_f32",
    "print_bool",
    "print_str",
    "eprint_i64",
    "eprint_f64",
    "eprint_str",
    "assert",
    "sqrt",
    "atan",
    "atan2",
    "fabs",
    "tanh",
    "floor",
    "ceil",
    "round",
    "now_ns",
    "prng_u64",
    "prng_f64",
    "stdout_write_byte",
    "stdout_flush",
    "stderr_flush",
    "stdin_read_byte",
    "read_stdin_bytes",
    "read_stdin_line",
    "write_stdout_bytes",
    "write_stderr_bytes",
    "cli_arg_count",
    "cli_arg_bytes",
    "file_read_u8_at",
    "file_size_bytes",
    "bytes_to_str",
    "append_bytes_len",
    "write_bytes",
    "read_bytes",
    "wrapping_add",
    "wrapping_sub",
    "wrapping_mul",
    "rotl32",
    "rotr32",
    "rotl64",
    "rotr64",
    "bswap16",
    "bswap32",
    "bswap64",
    "clz32",
    "ctz32",
    "popcnt32",
    "rbit32",
    "clz64",
    "ctz64",
    "popcnt64",
    "rbit64",
    "load_le32",
    "load_be32",
    "load_le64",
    "load_be64",
    "store_le32",
    "store_be32",
    "bitcast_f32_u32",
    "bitcast_u32_f32",
    "bitcast_f64_u64",
    "bitcast_u64_f64",
];

/// Curated `std/prelude.ph` auto-prelude helper functions (len >= 4).
/// Considered only at call sites (`name(...)`) when `#![no_prelude]` is absent.
const PRELUDE_TYPO_CANDIDATES: &[&str] = &[
    "stdin",
    "lines",
    "nonempty_lines",
    "trimmed_lines",
    "stdin_ints",
    "words",
    "fields",
    "ints",
    "int_base",
    "float",
    "is_float",
    "trim",
    "head",
    "tail",
    "filter_in",
    "lower",
    "upper",
    "alnum_lower",
    "alnum_words",
    "sorted_chars",
    "json",
    "ascii_vis",
    "join",
    "sort",
    "counts",
    "groups",
    "list",
    "fvec",
    "grid",
    "get_trim",
    "get_int",
    "get_float",
    "get_eq",
    "get_words",
    "get_fields",
    "get_ints",
    "starts",
    "to_base",
    "bsearch",
    "repeat",
    "head_field",
    "dot_pos",
    "add_map",
    "add_set",
    "add_group",
    "push_str",
    "push_buf",
    "sayln",
    "args",
    "lines_of",
    "has_set",
    "sort_keys",
    "to_hex",
    "from_hex",
    "to_b64",
    "join_ints",
    "heap",
    "deque",
    "omap",
    "nums",
    "stdin_nums",
    "split_nums",
    "or_str",
    "inc_map",
    "put_set",
    "re_findall",
    "re_match",
    "vec2",
    "join_arr",
];

fn format_unbound_suggestion_hint(ident: &str, best: &str, source: SuggestionSource) -> String {
    match source {
        SuggestionSource::Local => {
            format!("did you mean `{best}`? otherwise declare `{ident}` before using it")
        }
        SuggestionSource::Builtin => {
            format!("did you mean built-in `{best}`? otherwise declare `{ident}` before using it")
        }
        SuggestionSource::Prelude => {
            format!(
                "did you mean prelude helper `{best}`? otherwise declare `{ident}` before using it"
            )
        }
    }
}

fn format_unbound_edit_desc(ident: &str, best: &str, source: SuggestionSource) -> String {
    match source {
        SuggestionSource::Local => {
            format!("replace unbound `{ident}` with similar in-scope identifier `{best}`")
        }
        SuggestionSource::Builtin => {
            format!("replace unbound `{ident}` with similar built-in `{best}`")
        }
        SuggestionSource::Prelude => {
            format!("replace unbound `{ident}` with similar prelude helper `{best}`")
        }
    }
}

/// Optimal String Alignment (Damerau-Levenshtein) distance so adjacent transpositions
/// like `pirnt` <-> `print` or `sqtr` <-> `sqrt` count as edit distance 1.
fn levenshtein_distance(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let la = ac.len();
    let lb = bc.len();
    if la == 0 {
        return lb;
    }
    if lb == 0 {
        return la;
    }
    let mut prev2 = vec![0usize; lb + 1];
    let mut prev: Vec<usize> = (0..=lb).collect();
    let mut curr = vec![0usize; lb + 1];
    for i in 0..la {
        curr[0] = i + 1;
        for j in 0..lb {
            let cost = usize::from(ac[i] != bc[j]);
            let mut best = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
            if i > 0 && j > 0 && ac[i] == bc[j - 1] && ac[i - 1] == bc[j] {
                best = best.min(prev2[j - 1] + 1);
            }
            curr[j + 1] = best;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[lb]
}

/// Replaces bytes inside comments and string/char literals with ASCII spaces (preserving
/// newlines and exact byte length) so lexical scanning never leaks fake identifiers.
fn mask_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                    break;
                }
                if bytes[i] != b'\n' {
                    out[i] = b' ';
                }
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            out[i] = b' ';
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c != b'\n' {
                    out[i] = b' ';
                }
                if c == b'\\' && i + 1 < bytes.len() {
                    if bytes[i + 1] != b'\n' {
                        out[i + 1] = b' ';
                    }
                    i += 2;
                    continue;
                }
                i += 1;
                if c == quote {
                    break;
                }
            }
            continue;
        }
        i += 1;
    }
    // Every non-ASCII byte is unchanged; only ASCII bytes were overwritten with ASCII space.
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

fn is_call_site(src: &str, ident_end: usize) -> bool {
    let tail = src.as_bytes().get(ident_end..).unwrap_or(&[]);
    let mut i = 0usize;
    while i < tail.len() && tail[i].is_ascii_whitespace() {
        i += 1;
    }
    tail.get(i) == Some(&b'(')
}

fn has_no_prelude_attr(src: &str) -> bool {
    src.lines().any(|line| {
        let t = line.trim();
        t.starts_with("#![no_prelude]")
    })
}

fn suggest_closest_name(candidates: &[String], ident: &str) -> Option<String> {
    if ident.len() < 2 {
        return None;
    }
    let max_dist = if ident.len() <= 3 { 1 } else { 2 };
    let ident_lower = ident.to_ascii_lowercase();
    let mut best: Option<(usize, String)> = None;
    for cand in candidates {
        if cand == ident {
            continue;
        }
        let d = levenshtein_distance(&ident_lower, &cand.to_ascii_lowercase());
        if d <= max_dist {
            let replace = match &best {
                None => true,
                Some((bd, bname)) => d < *bd || (d == *bd && cand < bname),
            };
            if replace {
                best = Some((d, cand.clone()));
            }
        }
    }
    best.map(|(_, name)| name)
}

fn suggest_closest_global_name(candidates: &[&str], ident: &str) -> Option<String> {
    if ident.len() < 4 {
        return None;
    }
    let max_dist = if ident.len() <= 5 { 1 } else { 2 };
    let ident_lower = ident.to_ascii_lowercase();
    let ident_letters = letters(&ident_lower);
    let mut best: Option<(usize, &str)> = None;
    for &cand in candidates {
        if cand == ident {
            continue;
        }
        if cand.len().abs_diff(ident.len()) > max_dist {
            continue;
        }
        let cand_lower = cand.to_ascii_lowercase();
        if !letters_within(ident_letters, letters(&cand_lower), max_dist) {
            continue;
        }
        let Some(d) = slips_within(&ident_lower, &cand_lower, max_dist) else {
            continue;
        };
        if d * 2 < ident.len().max(cand.len()) {
            let replace = match best {
                None => true,
                Some((bd, bname)) => d < bd || (d == bd && cand < bname),
            };
            if replace {
                best = Some((d, cand));
            }
        }
    }
    best.map(|(_, name)| name.to_string())
}

fn suggest_unbound_ident(
    src: &Source,
    start: usize,
    end: usize,
    ident: &str,
) -> Option<(String, SuggestionSource)> {
    if let Some(best) = src.names().closest(start, ident) {
        return Some((best, SuggestionSource::Local));
    }
    if is_call_site(src, end) {
        if let Some(best) = suggest_closest_global_name(CORE_BUILTIN_TYPO_CANDIDATES, ident) {
            return Some((best, SuggestionSource::Builtin));
        }
        if !src.no_prelude() {
            if let Some(best) = suggest_closest_global_name(PRELUDE_TYPO_CANDIDATES, ident) {
                return Some((best, SuggestionSource::Prelude));
            }
        }
    }
    None
}

/// Parses HIR `E_UNKNOWN_FIELD` messages:
/// - "no field `<field>` on struct `<name>`"
/// - "no column `<field>` on soa table `<name>`"
fn extract_field_and_owner(message: &str) -> Option<(&str, &str, bool)> {
    let (rest, is_soa) = if let Some(r) = message.strip_prefix("no field `") {
        (r, false)
    } else if let Some(r) = message.strip_prefix("no column `") {
        (r, true)
    } else {
        return None;
    };
    let field_end = rest.find('`')?;
    let field = &rest[..field_end];
    let after_field = &rest[field_end + 1..];
    let sep = if is_soa {
        " on soa table `"
    } else {
        " on struct `"
    };
    let owner_rest = after_field.strip_prefix(sep)?;
    let owner_end = owner_rest.find('`')?;
    let owner = &owner_rest[..owner_end];
    if field.is_empty() || owner.is_empty() {
        return None;
    }
    Some((field, owner, is_soa))
}

/// Finds `struct <name> { ... }` or `soa <name> { ... }` and collects its declared field/column names.
fn find_type_decl_fields(src: &Source, type_name: &str, is_soa: bool) -> Option<(usize, usize, Vec<String>)> {
    let bytes = src.as_bytes();
    for &(name_start, p) in src.type_names(type_name, is_soa) {
        let mut q = p;
        // Skip optional generic parameter list `<...>` before `{`.
        while q < bytes.len() && bytes[q].is_ascii_whitespace() {
            q += 1;
        }
        if q < bytes.len() && bytes[q] == b'<' {
            let mut gdepth = 0i32;
            while q < bytes.len() {
                if bytes[q] == b'<' {
                    gdepth += 1;
                } else if bytes[q] == b'>' {
                    gdepth -= 1;
                    if gdepth == 0 {
                        q += 1;
                        break;
                    }
                }
                q += 1;
            }
            while q < bytes.len() && bytes[q].is_ascii_whitespace() {
                q += 1;
            }
        }
        if q < bytes.len() && bytes[q] == b'{' {
            let body_start = q + 1;
            let mut bdepth = 1i32;
            let mut r = body_start;
            while r < bytes.len() && bdepth > 0 {
                if bytes[r] == b'{' {
                    bdepth += 1;
                } else if bytes[r] == b'}' {
                    bdepth -= 1;
                    if bdepth == 0 {
                        break;
                    }
                }
                r += 1;
            }
            let body = &src[body_start..r];
            let mut fields = Vec::new();
            for line in body.lines() {
                let mut t = line.trim();
                if t.is_empty() || t.starts_with("//") {
                    continue;
                }
                // Strip optional leading attributes like `@hot ` / `@cold ` / `pub ` / `mut `.
                loop {
                    if t.starts_with('@') {
                        if let Some(sp) = t.find(char::is_whitespace) {
                            t = t[sp..].trim_start();
                            continue;
                        }
                        break;
                    }
                    if let Some(rest) = t.strip_prefix("pub ") {
                        t = rest.trim_start();
                        continue;
                    }
                    if let Some(rest) = t.strip_prefix("mut ") {
                        t = rest.trim_start();
                        continue;
                    }
                    break;
                }
                if let Some(colon) = t.find(':') {
                    let fname = t[..colon].trim();
                    if !fname.is_empty()
                        && fname.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        fields.push(fname.to_string());
                    }
                }
            }
            return Some((name_start, p, fields));
        }
    }
    None
}

/// Locates the exact byte span of `ident` at the start of `src[start..end]` (for assignment spans like `countr = 1`).
fn find_leading_ident_span(src: &str, start: usize, end: usize, ident: &str) -> Option<(usize, usize)> {
    let slice = src.get(start..end)?;
    if slice == ident {
        return Some((start, end));
    }
    let trimmed = slice.trim_start();
    let leading_ws = slice.len() - trimmed.len();
    if trimmed.starts_with(ident) {
        let i_start = start + leading_ws;
        let i_end = i_start + ident.len();
        let next_ok = src
            .as_bytes()
            .get(i_end)
            .map(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
            .unwrap_or(true);
        if next_ok {
            return Some((i_start, i_end));
        }
    }
    None
}

/// Locates the exact byte span of `field` inside `src[start..end]` (after a `.` if present).
fn find_field_span_in_range(src: &str, start: usize, end: usize, field: &str) -> Option<(usize, usize)> {
    let slice = src.get(start..end)?;
    if slice == field {
        return Some((start, end));
    }
    if let Some(dot_rel) = slice.rfind('.') {
        let after_dot = &slice[dot_rel + 1..];
        let trimmed = after_dot.trim_start();
        let leading_ws = after_dot.len() - trimmed.len();
        if trimmed.starts_with(field) {
            let f_start = start + dot_rel + 1 + leading_ws;
            let f_end = f_start + field.len();
            let next_ok = src
                .as_bytes()
                .get(f_end)
                .map(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
                .unwrap_or(true);
            if next_ok {
                return Some((f_start, f_end));
            }
        }
    }
    None
}

fn suggest_parse_fix(code: &str, message: &str) -> Option<String> {
    match code {
        "E_PARSE_SEMI" => Some("insert ';' or newline before the next statement, or close the block with '}'".to_string()),
        "E_PARSE_ATTR" => Some("remove empty `()` from attribute or supply at least one argument".to_string()),
        "E_PARSE_ASSIGN" => Some("assign only to an lvalue (variable, field, deref, or indexed element); wrap complex lvalues if intended".to_string()),
        "E_PARSE_IDENT" => Some("provide a valid identifier here".to_string()),
        "E_PARSE_TYPE" => Some("provide a valid Phase type expression (e.g. f64, &[f32], tensor<f32>[M, N], qreg<N>)".to_string()),
        "E_PARSE_DIM" => Some("use an integer literal, identifier, or parenthesized expression `(expr)` for `qreg<...>`".to_string()),
        "E_PARSE_EXTERN" => Some("specify an ABI string literal such as `extern \"C\"`".to_string()),
        "E_PARSE_REDUCE" => Some("use a valid reduction operator (+, *, &, |, ^, or identifier) in `par reduce(op, init)`".to_string()),
        "E_PARSE_SOA_LOCALITY" => Some("annotate soa table columns with `@cold` or `@hot` (or omit for default hot)".to_string()),
        "E_PARSE_EXPR" => Some("replace the unexpected token with a valid expression (literal, identifier, call, block, or parenthesized expr)".to_string()),
        "E_PARSE_ITEM" => Some("top-level items must start with `fn`, `struct`, `enum`, `soa`, `extern`, `type`, `qkernel`, or an attribute `#...`".to_string()),
        "E_PARSE_TOP_LEVEL_MAIN" => Some("move top-level statements inside `fn main() { ... }`, or remove `fn main` to run as a script".to_string()),
        "E_FORMAT_SPEC" => Some("fix the `{...}` placeholder syntax (use `{{` or `}}` for literal braces and valid format specifiers like `{:.2f}` or `{:x}`)".to_string()),
        "E_FORMAT_EXPR" => Some("replace the contents of `{...}` with a valid Phase expression".to_string()),
        "E_PARSE_PATTERN" => Some("use a valid pattern (identifier, `_`, literal, tuple, or enum variant constructor)".to_string()),
        "E_PARSE_STMT" => Some("start statements with `let`, `return`, `region`, `par for`, `if`, `match`, `while`, `for`, or an expression".to_string()),
        "E_PARSE_UNEXPECTED" => Some("remove the unexpected token or insert the delimiter expected at this span".to_string()),
        _ => {
            if message.contains("expected '}'") {
                Some("insert missing closing '}'".to_string())
            } else if message.contains("expected ')'") {
                Some("insert missing closing ')'".to_string())
            } else if message.contains("expected ']'") {
                Some("insert missing closing ']'".to_string())
            } else if message.contains("expected '>'") {
                Some("insert missing closing '>' for generic or tensor/qreg type arguments".to_string())
            } else if message.contains("expected ','") {
                Some("insert ',' between arguments, fields, or tuple elements".to_string())
            } else if message.contains("expected ';'") {
                Some("insert ';' to terminate the previous statement".to_string())
            } else {
                Some("check syntax against docs/GRAMMAR.md".to_string())
            }
        }
    }
}

fn suggest_hir_fix(code: &str, message: &str) -> Option<String> {
    match code {
        "E_UNSAFE_REQUIRED" => {
            if message.contains("extern") {
                Some("prefer pure-Phase `std` or built-in functions first; otherwise wrap the FFI call in `unsafe { ... }`".to_string())
            } else {
                Some("prefer safe pure-Phase alternatives first; otherwise wrap this operation in `unsafe { ... }`".to_string())
            }
        }
        "E_USE_AFTER_MOVE" => Some("bind/return the value once, or explicitly call `dup(...)` on `T: Dup` (non-`lin`) values before reusing".to_string()),
        "E_USE_AFTER_FREE" => Some("keep the owner alive for longer: name it with `let` outside this block, or hand back the owned value (`a[0]`, a tensor, a list) and make the text where it is used".to_string()),
        "E_LIN_LEAK" => Some("consume the linear value (`qbit`/`qreg`/`lin struct`) via `measure`/`measure_all`, move, or return on every control-flow path".to_string()),
        "E_LIN_BRANCH_MISMATCH" => Some("ensure every `if`/`else` or `match` arm leaves the linear binding in the exact same consumed/owned state".to_string()),
        "E_QUANTUM_CLONE" => Some("quantum types (`qbit`, `qreg<N>`) are strictly linear (no-cloning); pass `&mut` borrows or move ownership instead of `dup`".to_string()),
        "E_QUANTUM_SHARED_BORROW" => Some("quantum qubits require exclusive `&mut` access; replace shared `&q` borrow with `&mut q`".to_string()),
        "E_REGION_ESCAPE" => Some("allocate or copy the returned value into an outer/caller region (e.g. `fn f(...) in r -> ...`) rather than returning a local region reference".to_string()),
        "E_BORROW_ALIAS" => Some("avoid overlapping `&mut` and `&`/`&mut` borrows of the same binding or pass distinct indices in a single call".to_string()),
        "E_PAR_ALIAS" => Some("index mutated slices inside `par for`/`par reduce` strictly at the loop induction variable (e.g. `out[i]`)".to_string()),
        "E_NO_ACTIVE_REGION" => Some("wrap non-scalar `grad(...)` or `alloc<T>(n)` inside a `region r { ... }` block".to_string()),
        "E_HIDDEN_ALLOC" => Some("replace heap/implicit allocation with a lexical `region r { alloc<T>(n) in r }` slab".to_string()),
        "E_MODE_MISMATCH" => Some("promote the enclosing struct/enum mode to match its strictest field/variant mode (`copy < aff < lin`)".to_string()),
        "E_UNKNOWN_FIELD" => Some("check the struct or soa table definition and use a declared field/column name".to_string()),
        "E_RESERVED_FIELD" => Some("rename the column; `len` is reserved for the soa table's length property".to_string()),
        "E_DUPLICATE_FIELD" => Some("remove or rename the duplicate column in the soa table declaration".to_string()),
        "E_SOA_COLUMN_TYPE" => Some("use zero-initializable Copy/POD column types (scalars, b1, t2, Copy POD structs/arrays) in soa table declarations".to_string()),
        "E_UNKNOWN_METHOD" => {
            if (message.contains("`is_ascii`")
                || message.contains("`is_ascii_digit`")
                || message.contains("`is_ascii_alphabetic`")
                || message.contains("`is_ascii_alphanumeric`")
                || message.contains("`is_ascii_whitespace`")
                || message.contains("`is_ascii_hexdigit`")
                || message.contains("`is_ascii_lowercase`")
                || message.contains("`is_ascii_uppercase`")
                || message.contains("`is_ascii_punctuation`")
                || message.contains("`is_ascii_control`")
                || message.contains("`is_ascii_graphic`")
                || message.contains("`to_ascii_lowercase`")
                || message.contains("`to_ascii_uppercase`")
                || message.contains("`eq_ignore_ascii_case`"))
                && !message.contains("`u8`")
            {
                if message.contains("`str`") || message.contains("`Str`") {
                    Some("ASCII methods work on `u8` bytes; extract a byte with `str_byte(s, i)` first".to_string())
                } else {
                    Some("ASCII methods work on `u8` bytes; use a byte literal like `b'a'` or cast with `as u8`".to_string())
                }
            } else if message.contains("`rem_floor`")
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("unsigned `%` is already floored; use `%` directly".to_string())
            } else if message.contains("`rem_floor`")
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("`.rem_floor()` is integer-only; use `.rem_euclid()` or `%` for floating-point values".to_string())
            } else if message.contains("`strict_abs`")
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("unsigned integers are already non-negative; `.strict_abs()` is only needed on signed integers".to_string())
            } else if message.contains("`prev_power_of_two`")
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("`.prev_power_of_two()` only works on unsigned integers (like `usize`, `u64`, or `u32`)".to_string())
            } else if (message.contains("`wrapping_align_up`")
                || message.contains("`wrapping_next_multiple_of`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on unsigned integers (like `usize`, `u64`, or `u32`); convert with `as usize` or use plain arithmetic for floats".to_string())
            } else if (message.contains("`smooth_max`") || message.contains("`bias_schlick`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this method is float-only; convert with `as f64` first".to_string())
            } else if (message.contains("`strict_align_up`")
                || message.contains("`wrapping_next_power_of_two`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on unsigned integers (like `usize`, `u64`, or `u32`); convert with `as usize` or use plain arithmetic for floats".to_string())
            } else if (message.contains("`is_whole`") || message.contains("`smooth_min`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this method is float-only; convert with `as f64` first".to_string())
            } else if (message.contains("`strict_next_power_of_two`")
                || message.contains("`strict_next_multiple_of`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on unsigned integers (like `usize`, `u64`, or `u32`); convert with `as usize` or use plain arithmetic for floats".to_string())
            } else if (message.contains("`clamp_range`") || message.contains("`cubic_hermite`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this method is float-only; convert with `as f64` first".to_string())
            } else if message.contains("`strict_pow`")
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("`.strict_pow()` is integer-only; use `.powi()` or `.powf()` for floats".to_string())
            } else if message.contains("`midpoint_ceil`")
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("`.midpoint_ceil()` is integer-only; use `.midpoint()` for floats".to_string())
            } else if (message.contains("`snap`") || message.contains("`hypot_sq`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this method is float-only; convert with `as f64` first".to_string())
            } else if (message.contains("`wrapping_sub_unsigned`")
                || message.contains("`saturating_sub_unsigned`")
                || message.contains("`strict_sub_unsigned`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on signed integers; use `.wrapping_sub()`/`.saturating_sub()`/`.strict_sub()` for unsigned integers and `-` for floats".to_string())
            } else if (message.contains("`move_towards`") || message.contains("`ping_pong`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this method is float-only; convert with `as f64` first".to_string())
            } else if (message.contains("`wrapping_add_unsigned`")
                || message.contains("`saturating_add_unsigned`")
                || message.contains("`strict_add_unsigned`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on signed integers; use `.wrapping_add()`/`.saturating_add()`/`.strict_add()` for unsigned integers and `+` for floats".to_string())
            } else if (message.contains("`rcp_safe`") || message.contains("`wrap_range`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this method is float-only; convert with `as f64` first".to_string())
            } else if (message.contains("`strict_add_signed`")
                || message.contains("`strict_sub_signed`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on unsigned integers; use `.strict_add()`/`.strict_sub()` for signed integers and `+`/`-` for floats".to_string())
            } else if message.contains("`approx_ne`")
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("`.approx_ne()` is float-only; use `!=` or `.abs_diff()` for integers".to_string())
            } else if message.contains("`sign_nonzero`")
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("`.sign_nonzero()` is float-only; use `.signum()` or convert with `as f64` first".to_string())
            } else if (message.contains("`strict_rem_ceil`")
                || message.contains("`wrapping_rem_ceil`")
                || message.contains("`saturating_rem_ceil`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on signed integers; use `%` for unsigned integers and `.rem_euclid()` or `.ceil()` for floats".to_string())
            } else if (message.contains("`inv_lerp_clamped`") || message.contains("`fade`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this interpolation method is float-only; convert with `as f64` first".to_string())
            } else if (message.contains("`strict_div_ceil`")
                || message.contains("`wrapping_div_ceil`")
                || message.contains("`saturating_div_ceil`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on signed integers; use `.div_ceil()` for unsigned integers and `.ceil()` for floats".to_string())
            } else if (message.contains("`lerp_clamped`") || message.contains("`clamp_sym`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this math method is float-only; convert with `as f64` first".to_string())
            } else if (message.contains("`wrapping_div_floor`")
                || message.contains("`wrapping_rem_floor`")
                || message.contains("`saturating_rem_floor`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on signed integers; use `/` or `%` for unsigned integers and `.div_euclid()` / `.rem_euclid()` or `.floor()` for floats".to_string())
            } else if message.contains("`pulse`")
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("`.pulse()` is float-only; convert with `as f64` first".to_string())
            } else if (message.contains("`strict_div_floor`")
                || message.contains("`strict_rem_floor`")
                || message.contains("`saturating_div_floor`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on signed integers; use `/` or `%` for unsigned integers and `.div_euclid()` / `.rem_euclid()` or `.floor()` for floats".to_string())
            } else if (message.contains("`approx_zero`") || message.contains("`sign_bit`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                if message.contains("`approx_zero`") {
                    Some("`.approx_zero()` is float-only; use `x == 0` or `.is_zero()` for integers, or convert with `as f64`".to_string())
                } else {
                    Some("`.sign_bit()` is float-only; use `.is_negative()` for signed integers, or convert with `as f64`".to_string())
                }
            } else if (message.contains("`wrapping_abs`") || message.contains("`saturating_abs`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("unsigned integers are already non-negative; wrapping/saturating abs is only needed on signed integers".to_string())
            } else if (message.contains("`wrapping_abs`") || message.contains("`saturating_abs`"))
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("use `.abs()` for floating-point values instead of `.wrapping_abs()` / `.saturating_abs()`".to_string())
            } else if (message.contains("`smootherstep`") || message.contains("`approx_eq`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                if message.contains("`approx_eq`") {
                    Some("`.approx_eq()` is float-only; use `==` or `.abs_diff()` for integers, or convert with `as f64`".to_string())
                } else {
                    Some("`.smootherstep()` is float-only; convert with `as f64` first".to_string())
                }
            } else if message.contains("`strict_abs`")
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("use `.abs()` for floating-point values instead of `.strict_abs()`".to_string())
            } else if message.contains("`saturating_rem_euclid`")
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("`.saturating_rem_euclid()` is only defined on signed integers; use `%` for unsigned integers and `.rem_euclid()` for floats".to_string())
            } else if (message.contains("`step`") || message.contains("`wrap_01`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this math method is float-only; convert with `as f64` first".to_string())
            } else if (message.contains("`strict_div_euclid`")
                || message.contains("`strict_rem_euclid`")
                || message.contains("`saturating_div_euclid`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on signed integers; use `/` or `%` for unsigned integers and `.div_euclid()` / `.rem_euclid()` for floats".to_string())
            } else if (message.contains("`saturate`") || message.contains("`fract_pos`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                if message.contains("`saturate`") {
                    Some("`.saturate()` is float-only; use `.clamp(0, 1)` for integers or convert with `as f64`".to_string())
                } else {
                    Some("`.fract_pos()` is float-only; convert with `as f64` first".to_string())
                }
            } else if (message.contains("`is_aligned_to`")
                || message.contains("`align_down`")
                || message.contains("`align_up`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("alignment helpers only work on unsigned integers (like `usize`, `u64`, or `u32`) with a power-of-two alignment".to_string())
            } else if (message.contains("`sq_diff`") || message.contains("`remap`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this math method is float-only (`f64`/`f32`); convert with `as f64` first".to_string())
            } else if (message.contains("`wrapping_sub_signed`")
                || message.contains("`saturating_sub_signed`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on unsigned integers; use `.wrapping_sub()` / `.saturating_sub()` for signed integers or `-` for floats".to_string())
            } else if (message.contains("`wrapping_div_euclid`")
                || message.contains("`wrapping_rem_euclid`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on signed integers; use `/` or `%` for unsigned integers and `.div_euclid()` / `.rem_euclid()` for floats".to_string())
            } else if (message.contains("`smoothstep`") || message.contains("`inv_lerp`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this interpolation method is float-only; cast to `f64` (e.g. `as f64`) first".to_string())
            } else if (message.contains("`wrapping_add_signed`")
                || message.contains("`saturating_add_signed`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("this method is only defined on unsigned integers; use `.wrapping_add()` / `.saturating_add()` for signed integers or `+` for floats".to_string())
            } else if message.contains("`is_one`")
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("`.is_one()` is integer-only; compare directly with `x == 1.0` for floating-point values".to_string())
            } else if (message.contains("`cube`") || message.contains("`clamp_01`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                if message.contains("`cube`") {
                    Some("`.cube()` is float-only; use `x * x * x` for integers".to_string())
                } else {
                    Some("`.clamp_01()` is float-only; use `.clamp(0, 1)` for integers".to_string())
                }
            } else if (message.contains("`strict_div`")
                || message.contains("`strict_rem`")
                || message.contains("`strict_shl`")
                || message.contains("`strict_shr`")
                || message.contains("`strict_neg`"))
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("this strict operation is integer-only; use `/`, `%`, or unary `-` for floating-point values".to_string())
            } else if message.contains("`strict_neg`")
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("unsigned integers cannot be negated; use a signed type or `.wrapping_neg()`".to_string())
            } else if (message.contains("`lerp`")
                || message.contains("`inv_sqrt`")
                || message.contains("`square`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                if message.contains("`square`") {
                    Some("`.square()` is float-only; use `x * x` for integers".to_string())
                } else {
                    Some("this math method is float-only; cast to `f64` (e.g. `as f64`) first".to_string())
                }
            } else if (message.contains("`strict_add`")
                || message.contains("`strict_sub`")
                || message.contains("`strict_mul`"))
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("strict overflow arithmetic is integer-only; use `+`, `-`, or `*` for floating-point values".to_string())
            } else if message.contains("`is_zero`")
                && (message.contains("`bool`") || message.contains("`str`") || message.contains("`Str`"))
            {
                Some("`.is_zero()` only works on integers and floating-point numbers".to_string())
            } else if (message.contains("`wrapping_div`") || message.contains("`wrapping_rem`"))
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("wrapping division and remainder are integer-only; use `/` or `%` for floating-point values".to_string())
            } else if message.contains("`signum`")
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("unsigned integers are never negative; check `x > 0` or use a signed integer type for `.signum()`".to_string())
            } else if message.contains("`bit_width`")
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`f32`")
                    || message.contains("`f64`"))
            {
                Some("`.bit_width()` is only defined on unsigned integers; cast to an unsigned type (e.g. `as u64`) first".to_string())
            } else if (message.contains("`min_num`")
                || message.contains("`max_num`")
                || message.contains("`minimum`")
                || message.contains("`maximum`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("this IEEE-754 method is float-only; use `.min()` or `.max()` for integers".to_string())
            } else if message.contains("`ilog`")
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("`.ilog()` is integer-only; use `.log(base)`, `.log2()`, or `.log10()` for floating-point values".to_string())
            } else if (message.contains("`count_zeros`")
                || message.contains("`leading_ones`")
                || message.contains("`trailing_ones`")
                || message.contains("`is_even`")
                || message.contains("`is_odd`"))
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("this method is integer-only; cast to an integer type first".to_string())
            } else if message.contains("`powi`")
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`")
                    || message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("`.powi()` is float-only; use `.wrapping_pow()` or `.saturating_pow()` for integers".to_string())
            } else if (message.contains("`unbounded_shl`")
                || message.contains("`unbounded_shr`")
                || message.contains("`wrapping_pow`")
                || message.contains("`saturating_pow`"))
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                if message.contains("pow`") {
                    Some("this method is integer-only; use `.pow()` or `.powf()` for floating-point values".to_string())
                } else {
                    Some("bit shifts are integer-only; cast to an integer type first".to_string())
                }
            } else if (message.contains("`is_positive`") || message.contains("`is_negative`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("unsigned integers are never negative; use `x > 0` or a signed integer type".to_string())
            } else if message.contains("`div_floor`")
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("unsigned `/` already floors toward zero and negative infinity; use `/` directly".to_string())
            } else if message.contains("`saturating_neg`")
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("unsigned integers cannot be negative; use a signed type or `.wrapping_neg()` if two's-complement wrap is intended".to_string())
            } else if (message.contains("`div_ceil`")
                || message.contains("`next_multiple_of`")
                || message.contains("`next_power_of_two`")
                || message.contains("`is_multiple_of`"))
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`"))
            {
                Some("this method is only defined on unsigned integers; cast to an unsigned type (e.g. `as u64`) first".to_string())
            } else if message.contains("`isqrt`")
                && (message.contains("`f32`") || message.contains("`f64`"))
            {
                Some("use `.sqrt()` for floating-point values instead of `.isqrt()`".to_string())
            } else if message.contains("`abs`")
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`"))
            {
                Some("signed `.abs()` is not built in yet; use `if x < 0 { -x } else { x }` or overflow-free `x.abs_diff(0)` for unsigned magnitude".to_string())
            } else if message.contains("`as_bytes`")
                && (message.contains("`str`") || message.contains("`Str`"))
            {
                Some("use `str_byte(s, i)` and `str_len(s)` to read UTF-8 bytes directly".to_string())
            } else if message.contains("`is_power_of_two`")
                && (message.contains("`i8`")
                    || message.contains("`i16`")
                    || message.contains("`i32`")
                    || message.contains("`i64`")
                    || message.contains("`i128`")
                    || message.contains("`isize`"))
            {
                Some("`.is_power_of_two()` is only defined on unsigned integers; check `x > 0 && (x & (x - 1)) == 0` or cast to an unsigned type (e.g. `as u64`)".to_string())
            } else if (message.contains("`div_euclid`") || message.contains("`rem_euclid`"))
                && (message.contains("`u8`")
                    || message.contains("`u16`")
                    || message.contains("`u32`")
                    || message.contains("`u64`")
                    || message.contains("`u128`")
                    || message.contains("`usize`"))
            {
                Some("unsigned `/` and `%` are already Euclidean; use `/` or `%` directly".to_string())
            } else if message.contains("`split`")
                && (message.contains("`str`") || message.contains("`Str`"))
            {
                Some("strings do not have a `.split()` method; scan bytes with `str_byte(s, i)` or use `split_lines` / `split_ws` from `std`".to_string())
            } else if message.contains("write `&mut List<") {
                Some("make the input `&mut List<..>`, and hand over a list that grows: `add(&mut xs)`".to_string())
            } else if message.contains("`push`")
                && (message.contains("`[") || message.contains("Array {"))
            {
                Some("fixed-size arrays cannot grow with `.push()`; start with `let mut xs = []`, or use a fixed-capacity buffer with an index counter or `alloc<T>(n) in r`".to_string())
            } else {
                Some("use a valid built-in method for the receiver type or a declared callable struct field".to_string())
            }
        }
        "E_NOT_CALLABLE" => Some("access the struct field as a value rather than invoking it with `(...)`".to_string()),
        "E_ARG_COUNT" => Some("adjust the call arguments to match the callee parameter count and signature".to_string()),
        "E_DEREF_NON_PTR" => Some("remove the `*` dereference or ensure the operand has a reference/pointer type (`&T`, `&mut T`, or `*T`)".to_string()),
        "E_IMMUT_ASSIGN" => Some("declare the binding with `let mut` (or take `&mut`) before assigning to it".to_string()),
        "E_CHANGE_LOST" => Some("borrow it to change the real one: `fn grow(p: &mut P) { p.n += 1 }`, called as `grow(&mut p)`; in a list, change `ps[i].n` with `for i in 0..ps.len()`".to_string()),
        "E_CLOSURE_COPY" => Some("give the new value back and keep it outside (`total = add(total, x)`), use a `for` loop, or write a function that borrows it: `fn add(total: &mut i64, x: i64) { *total += x }`, called as `add(&mut total, x)`".to_string()),
        "E_IMMUT_BORROW" => Some("declare the binding with `let mut` before taking a mutable borrow `&mut`".to_string()),
        "E_INT_LITERAL_OVERFLOW" => {
            let fits_u64 = message.contains("overflows type `i64`")
                && message
                    .find("integer literal `")
                    .map(|i| i + "integer literal `".len())
                    .and_then(|start| message[start..].find('`').map(|rel| &message[start..start + rel]))
                    .and_then(|raw| raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")))
                    .is_some_and(|hex| {
                        let clean: String = hex.chars().filter(|&c| c != '_').collect();
                        !clean.is_empty() && u64::from_str_radix(&clean, 16).is_ok()
                    });
            if fits_u64 {
                Some("this hex literal fits in `u64` but not signed `i64`; append `u64` (or write `...u64 as i64` if a signed value is intended)".to_string())
            } else {
                Some("use a smaller literal value or a wider integer type suffix".to_string())
            }
        }
        "E_INVALID_ATTR" => Some("use a recognized Phase attribute (e.g. `#test`, `#repr(C)`, `#kernel`) with valid arguments".to_string()),
        "E_INVALID_LITERAL_SUFFIX" => Some("use a supported numeric suffix (`i8`, `i16`, `i32`, `i64`, `u8`, `u16`, `u32`, `u64`, `f32`, `f64`)".to_string()),
        "E_LIN_IN_REGION_ALLOC" => Some("do not allocate linear values (`qbit`, `qreg`, `lin struct`) inside a region slab; bind them directly in scope".to_string()),
        "E_NOT_DUP" => Some("avoid calling `dup(...)` on non-`Dup` or linear values; move ownership or pass a borrow instead".to_string()),
        "E_PAR_IMPURE" => Some("move I/O, barriers, or side-effecting calls outside `par for`/`par reduce` loop bodies".to_string()),
        "E_TYPE_MISMATCH" => {
            if message.contains("cannot index `str` directly")
                || message.contains("cannot index `Str` directly")
            {
                Some("strings are UTF-8 byte views; read bytes with `str_byte(text, i)` and length with `str_len(text)`".to_string())
            } else if message.contains("expected `u8`, got `char`") {
                Some("use a byte literal prefix (e.g. `b'a'`) for a single ASCII byte, or cast with `as u8`".to_string())
            } else if message.contains("operator `+` cannot be applied to `str` and `str`") {
                Some("strings cannot be joined with `+`; use a `StrBuf` (`sb_push_str`) or `format(...)` instead".to_string())
            } else if message.contains("operator `+` cannot be applied to `i64` and `f64`")
                || message.contains("operator `+` cannot be applied to `f64` and `i64`")
            {
                Some("Phase does not mix integers and floats in `+`; cast the integer with `as f64`".to_string())
            } else if message.contains("print_str() expects `str`, got")
                || message.contains("eprint_str() expects `str`, got")
            {
                let is_err = message.contains("eprint_str()");
                let pfx = if is_err { "eprint" } else { "print" };
                let bytes_fn = if is_err {
                    "write_stderr_bytes"
                } else {
                    "write_stdout_bytes"
                };
                if message.contains("`i64`") || message.contains("`i32`") {
                    Some(format!("use `{pfx}_i64(val)` to print an integer instead of `{pfx}_str`"))
                } else if message.contains("`u64`") || message.contains("`usize`") {
                    Some(format!("use `{pfx}_i64(val as i64)` to print an integer instead of `{pfx}_str`"))
                } else if message.contains("`f64`") {
                    Some(format!("use `{pfx}_f64(val)` to print an `f64` instead of `{pfx}_str`"))
                } else if message.contains("`f32`") && !is_err {
                    Some("use `print_f32(val)` to print an `f32` instead of `print_str`".to_string())
                } else if message.contains("`bool`") && !is_err {
                    Some("use `print_bool(val)` to print a `bool` instead of `print_str`".to_string())
                } else if message.contains("u8") {
                    Some(format!("use `{bytes_fn}(buf)` to print a byte buffer instead of `{pfx}_str`"))
                } else {
                    Some(format!("pass a `str` value to `{pfx}_str`, or use a typed print builtin"))
                }
            } else if (message.contains("write_stdout_bytes() argument #1 expects")
                || message.contains("write_stdout_bytes() expects"))
                && (message.contains("got [u8]")
                    || message.contains("got `[u8]`")
                    || message.contains("got Slice { elem: UInt(8) }"))
            {
                Some("prefix the byte slice argument with `&` (e.g. `write_stdout_bytes(&buf[..])`)".to_string())
            } else if message.contains("expected `&str`, got `str`")
                || (message.contains("expected `Ref {")
                    && message.contains("inner: Str")
                    && message.contains("got `Str`"))
            {
                Some("Phase strings are already borrowed views (`str`); remove `&` from the parameter type (use `str` instead of `&str`)".to_string())
            } else {
                Some("convert, annotate, or replace the expression so its type matches the expected type".to_string())
            }
        }
        "E_UNBOUND_VAR" => {
            if message.contains("`StrBuf::new`")
                || message.contains("`VecU8::new`")
                || message.contains("`Map::new`")
            {
                Some("use Phase constructors from `std::collections` (`sb_new()` for `StrBuf`, `vu_new()` for `VecU8`, `sm_new()` / `omap_new()` for maps) or a region-allocated `alloc<T>(n) in r` buffer".to_string())
            } else if message.contains("`println`") || message.contains("`printf`") || message.contains("`print`") {
                Some("Phase uses typed print builtins: replace with `print_i64(val)` or `print_f64(val)`".to_string())
            } else if message.contains("`assert_eq`") {
                Some("use `assert(a == b)` instead of `assert_eq(a, b)`".to_string())
            } else if message.contains("`assert_ne`") {
                Some("use `assert(a != b)` instead of `assert_ne(a, b)`".to_string())
            } else if message.contains("`malloc`") || message.contains("`calloc`") {
                Some("replace heap allocation with a lexical `region r { let buf = alloc<T>(n) in r }` slab".to_string())
            } else if message.contains("`free`") {
                Some("remove manual `free(...)`; Phase frees lexical `region` slabs automatically at scope exit".to_string())
            } else if message.contains("`len`") {
                Some("use method syntax `arr.len()` instead of free function `len(arr)`".to_string())
            } else if message.contains("`True`") {
                Some("replace Python-style `True` with lowercase `true`".to_string())
            } else if message.contains("`False`") {
                Some("replace Python-style `False` with lowercase `false`".to_string())
            } else if message.contains("`None`")
                || message.contains("`NULL`")
                || message.contains("`null`")
                || message.contains("`nullptr`")
            {
                Some("use an explicit `Option` enum or a typed sentinel value instead of bare null/None".to_string())
            } else {
                Some("declare the binding with `let` in an enclosing scope or fix the variable spelling".to_string())
            }
        }
        "E_UNRESOLVED" => Some("declare or import the missing symbol before referencing it".to_string()),
        "E_UNSUPPORTED_GENERIC_SOA" => Some("replace generic type parameters in `soa` table declarations with concrete Copy/POD column types".to_string()),
        "E_FORMAT_TEMPLATE" => Some("pass a string literal as the first argument to the format or print call".to_string()),
        "E_FORMAT_SPEC" => Some("fix the `{...}` placeholder syntax (escape literal braces as `{{` or `}}` and use a supported specifier)".to_string()),
        "E_BROKEN_REQUIRES" => Some("pass a value that fits the rule, or test for it with `if` before the call".to_string()),
        "E_BROKEN_ENSURES" => Some("give back an answer that keeps the promise, or change what `ensures` says".to_string()),
        "E_FORMAT_TYPE" => Some("match the format specifier to the argument type (or cast the argument with `as`)".to_string()),
        "W_UNUSED_VAR" | "E_UNUSED_VAR" => Some("prefix the unused binding name with `_` (e.g. `let _x = ...`) or remove it".to_string()),
        "E_DIV_ZERO" => Some("prove the divisor is non-zero (e.g. `if d != 0 { x / d } else { ... }`) or use a non-zero refined type".to_string()),
        "E_OVERFLOW" => Some("widen the integer type or use wrapping/saturating ops (`wrapping_add`, `saturating_add`) to satisfy the proof".to_string()),
        "E_NAN" => Some("guard floating-point inputs with `is_finite()` / clamping before division, `sqrt`, or `log`".to_string()),
        "E_INDEX_OOB" => Some("prove `i < arr.len()` via a range loop (`for i in 0..arr.len()`) or an explicit bounds guard".to_string()),
        _ => {
            if message.contains("undefined") || message.contains("unresolved") {
                Some("declare or import the missing symbol before use".to_string())
            } else {
                Some("adjust types, lifetimes/regions, or linearity modes to satisfy HIR checks".to_string())
            }
        }
    }
}

#[cfg(test)]
mod diag_ux_tests {
    use super::*;

    #[test]
    fn parse_delimiter_fallbacks_are_specific() {
        assert_eq!(suggest_parse_fix("E_PARSE_OTHER", "expected ']'").as_deref(), Some("insert missing closing ']'"));
        assert!(suggest_parse_fix("E_PARSE_OTHER", "expected '>'").unwrap().contains("'>'"));
        assert!(suggest_parse_fix("E_PARSE_OTHER", "expected ','").unwrap().contains("','"));
        assert!(suggest_parse_fix("E_PARSE_OTHER", "expected ';'").unwrap().contains("';'"));
        assert_eq!(suggest_parse_fix("E_PARSE_OTHER", "expected '}'").as_deref(), Some("insert missing closing '}'"));
        assert_eq!(suggest_parse_fix("E_PARSE_OTHER", "expected ')'").as_deref(), Some("insert missing closing ')'"));
    }

    #[test]
    fn proof_safety_hir_fixes_are_actionable() {
        for code in ["E_DIV_ZERO", "E_OVERFLOW", "E_NAN", "E_INDEX_OOB"] {
            let hint = suggest_hir_fix(code, "proof obligation failed").expect("hint");
            assert!(
                !hint.starts_with("adjust types"),
                "expected specific fix-it hint for {code}, got generic fallback: {hint}"
            );
        }
    }

    #[test]
    fn unbound_var_cross_lang_aliases_are_specific() {
        let p_hint = suggest_hir_fix("E_UNBOUND_VAR", "unbound variable or path `println`").unwrap();
        assert!(p_hint.contains("print_i64") && p_hint.contains("print_f64"));
        let a_hint = suggest_hir_fix("E_UNBOUND_VAR", "unbound variable or path `assert_eq`").unwrap();
        assert!(a_hint.contains("assert(a == b)"));
        let m_hint = suggest_hir_fix("E_UNBOUND_VAR", "unbound variable or path `malloc`").unwrap();
        assert!(m_hint.contains("region r"));
        let f_hint = suggest_hir_fix("E_UNBOUND_VAR", "unbound variable or path `free`").unwrap();
        assert!(f_hint.contains("automatically at scope exit"));
        let l_hint = suggest_hir_fix("E_UNBOUND_VAR", "unbound variable or path `len`").unwrap();
        assert!(l_hint.contains("arr.len()"));
        let g_hint = suggest_hir_fix("E_UNBOUND_VAR", "unbound variable or path `foo_bar`").unwrap();
        assert!(g_hint.contains("declare the binding"));
    }

    #[test]
    fn missing_semicolon_emits_patch_diff_and_repairs_one_shot() {
        let bad = "fn f() -> i64 {\n  let x: i64 = 1 return x;\n}\n";
        let rep = check_source_json(0, "semi.ph", bad);
        assert!(!rep.ok);
        let d = &rep.diagnostics[0];
        assert!(d.explanation.is_some(), "expected causal explanation");
        assert!(!d.edits.is_empty(), "expected structured edit for missing ';'");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let diff = d.diff.as_deref().expect("expected unified diff preview");
        assert!(diff.contains("--- a/semi.ph"));
        assert!(diff.contains("+++ b/semi.ph"));
        assert!(diff.contains("+  let x: i64 = 1; return x;"));
        let repaired = apply_edits_to_source(bad, &d.edits).expect("apply edits");
        let rep2 = check_source_json(0, "semi.ph", &repaired);
        assert!(rep2.ok, "expected repaired source to check cleanly, got: {:?}", rep2.diagnostics);
    }

    #[test]
    fn unbound_len_emits_machine_applicable_patch_and_repairs() {
        let bad = "fn f(xs: &[i64]) -> usize {\n  return len(xs);\n}\n";
        let rep = check_source_json(0, "len.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert!(!d.edits.is_empty(), "expected structured len(xs) -> xs.len() edit");
        assert_eq!(d.edits[0].replacement, "xs.len()");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let repaired = apply_edits_to_source(bad, &d.edits).expect("apply edits");
        assert!(repaired.contains("xs.len()"));
        let rep2 = check_source_json(0, "len.ph", &repaired);
        assert!(rep2.ok, "expected repaired len() code to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn immut_assign_emits_let_mut_patch_and_repairs_one_shot() {
        let bad = "fn f() -> i64 {\n  let x: i64 = 1;\n  x = 2;\n  return x;\n}\n";
        let rep = check_source_json(0, "mut.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_IMMUT_ASSIGN").expect("E_IMMUT_ASSIGN");
        assert!(d.explanation.as_deref().unwrap_or("").contains("let mut"));
        assert!(!d.edits.is_empty(), "expected let mut edit");
        let repaired = apply_edits_to_source(bad, &d.edits).expect("apply edits");
        assert!(repaired.contains("let mut x: i64 = 1;"));
        let rep2 = check_source_json(0, "mut.ph", &repaired);
        assert!(rep2.ok, "expected repaired mut code to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn human_formatter_renders_span_caret_cause_help_and_diff() {
        let bad = "fn f() -> i64 {\n  let x: i64 = 1 return x;\n}\n";
        let rep = check_source_json(0, "ui.ph", bad);
        let rendered = format_report_human(&rep, bad);
        assert!(rendered.contains("error[E_PARSE_SEMI] (parser):"));
        assert!(rendered.contains("--> ui.ph:"));
        assert!(rendered.contains("^"));
        assert!(rendered.contains("= cause:"));
        assert!(rendered.contains("= help:"));
        assert!(rendered.contains("= diff:"));
        assert!(rendered.contains("found 1 error(s) (1 with structured fix-it patch)"));
    }

    #[test]
    fn apply_edits_rejects_overlapping_and_out_of_bounds_spans() {
        let src = "let x = 1;";
        let oob = vec![DiagEdit {
            start: 0,
            end: 99,
            replacement: "y".to_string(),
            description: "oob".to_string(),
            applicability: FixApplicability::MaybeIncorrect,
        }];
        assert!(apply_edits_to_source(src, &oob).is_err());

        let overlap = vec![
            DiagEdit {
                start: 0,
                end: 5,
                replacement: "a".to_string(),
                description: "e1".to_string(),
                applicability: FixApplicability::MaybeIncorrect,
            },
            DiagEdit {
                start: 4,
                end: 7,
                replacement: "b".to_string(),
                description: "e2".to_string(),
                applicability: FixApplicability::MaybeIncorrect,
            },
        ];
        assert!(apply_edits_to_source(src, &overlap).is_err());
    }

    #[test]
    fn assert_eq_emits_machine_applicable_full_rewrite_and_repairs() {
        let bad = "fn f(a: i64, b: i64) {\n  assert_eq(a + 1, b);\n}\n";
        let rep = check_source_json(0, "aeq.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "assert(a + 1 == b)");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let (repaired, count) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert_eq!(count, 1);
        assert!(repaired.contains("assert(a + 1 == b);"));
        let rep2 = check_source_json(0, "aeq.ph", &repaired);
        assert!(rep2.ok, "expected repaired assert_eq code to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn immut_assign_emits_related_label_to_let_binding() {
        let bad = "fn f() -> i64 {\n  let x: i64 = 1;\n  x = 2;\n  return x;\n}\n";
        let rep = check_source_json(0, "lbl.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_IMMUT_ASSIGN").expect("E_IMMUT_ASSIGN");
        assert_eq!(d.related_labels.len(), 1, "expected related label pointing to let x");
        assert_eq!(d.related_labels[0].span.line, 2);
        assert!(d.related_labels[0].message.contains("declared immutable here"));
        let rendered = format_report_human(&rep, bad);
        assert!(rendered.contains("note: binding `x` declared immutable here (lbl.ph:2:"));
        assert!(rendered.contains("----"));
    }

    #[test]
    fn parse_missing_brace_emits_related_label_to_opening_brace() {
        let bad = "fn f() -> i64 {\n  return 1;\n";
        let rep = check_source_json(0, "brace.ph", bad);
        assert!(!rep.ok);
        let d = &rep.diagnostics[0];
        assert_eq!(d.related_labels.len(), 1, "expected unmatched opening brace label");
        assert_eq!(d.related_labels[0].span.line, 1);
        assert!(d.related_labels[0].message.contains("unmatched opening '{'"));
    }

    #[test]
    fn apply_machine_applicable_fixes_skips_maybe_incorrect() {
        let bad = "fn f(total_count: i64) -> i64 {\n  return totl_count;\n}\n";
        let rep = check_source_json(0, "skip.ph", bad);
        let (patched, count) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert_eq!(count, 0);
        assert_eq!(patched, bad);
    }

    #[test]
    fn rule3b_probes_have_zero_jargon_leaks_and_recheck_cleanly() {
        // 1. missing_mut -> MachineApplicable `let mut`
        let missing_mut = "fn main() -> i32 {\n  let x = 1\n  x = 2\n  0i32\n}\n";
        let rep = check_source_json(0, "missing_mut.ph", missing_mut);
        assert!(!rep.ok);
        let d = &rep.diagnostics[0];
        assert_eq!(d.code, "E_IMMUT_ASSIGN");
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let (fixed, cnt) = apply_machine_applicable_fixes(missing_mut, &rep).expect("apply");
        assert_eq!(cnt, 1);
        assert!(check_source_json(0, "missing_mut.ph", &fixed).ok);

        // 2. add_int_float -> clean `i64`/`f64` message + MachineApplicable `(1 as f64)`
        let add_if = "fn main() -> i32 {\n  let x = 1 + 1.5\n  0i32\n}\n";
        let rep = check_source_json(0, "add_if.ph", add_if);
        assert!(!rep.ok);
        let d = &rep.diagnostics[0];
        assert_eq!(d.code, "E_TYPE_MISMATCH");
        assert!(d.message.contains("`i64`") && d.message.contains("`f64`"), "msg: {}", d.message);
        assert!(!d.message.contains("Int(") && !d.message.contains("Float("), "jargon leak: {}", d.message);
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "(1 as f64)");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let (fixed, cnt) = apply_machine_applicable_fixes(add_if, &rep).expect("apply");
        assert_eq!(cnt, 1);
        assert!(check_source_json(0, "add_if.ph", &fixed).ok);

        // 3. par_alias -> real variable name `out` (no `id:N`) + MachineApplicable `par for` -> `for`
        let par_alias = "fn main() -> i32 {\n  region r {\n    let mut out = alloc<i64>(4) in r\n    let xs = alloc<i64>(4) in r\n    par for i in 0..4 {\n      out[0] = out[0] + xs[i]\n    }\n  }\n  0i32\n}\n";
        let rep = check_source_json(0, "par_alias.ph", par_alias);
        assert!(!rep.ok);
        let d = &rep.diagnostics[0];
        assert_eq!(d.code, "E_PAR_ALIAS");
        assert!(d.message.contains("`out`"), "expected `out`, got: {}", d.message);
        assert!(!d.message.contains("id:"), "jargon leak: {}", d.message);
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "for");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let (fixed, cnt) = apply_machine_applicable_fixes(par_alias, &rep).expect("apply");
        assert_eq!(cnt, 1);
        assert!(check_source_json(0, "par_alias.ph", &fixed).ok);

        // 4. unknown_name -> no fake stub for nonexistent `frobnicate`
        let unknown = "fn main() -> i32 {\n  let x = frobnicate(1)\n  0i32\n}\n";
        let rep = check_source_json(0, "unknown.ph", unknown);
        assert!(!rep.ok);
        let d = &rep.diagnostics[0];
        assert_eq!(d.code, "E_UNBOUND_VAR");
        assert!(d.edits.is_empty(), "should not invent fake stub: {:?}", d.edits);
    }

    #[test]
    fn assert_ne_emits_machine_applicable_full_rewrite_and_repairs() {
        let bad = "fn f(a: i64, b: i64) {\n  assert_ne(a + 1, b);\n}\n";
        let rep = check_source_json(0, "ane.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "assert(a + 1 != b)");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let (repaired, count) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert_eq!(count, 1);
        assert!(repaired.contains("assert(a + 1 != b);"));
        let rep2 = check_source_json(0, "ane.ph", &repaired);
        assert!(rep2.ok, "expected repaired assert_ne code to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn unbound_var_typo_suggests_similar_in_scope_ident_and_skips_auto_fix() {
        let bad = "fn f(total_count: i64) -> i64 {\n  let bonus: i64 = 1;\n  return totl_count + bonus;\n}\n";
        let rep = check_source_json(0, "typo.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert!(
            d.suggested_fix.as_deref().unwrap_or("").contains("did you mean `total_count`?"),
            "unexpected hint: {:?}",
            d.suggested_fix
        );
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "total_count");
        assert_eq!(d.edits[0].applicability, FixApplicability::MaybeIncorrect);
        let (patched, count) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert_eq!(count, 0);
        assert_eq!(patched, bad);
        let repaired = apply_edits_to_source(bad, &d.edits).expect("manual one-shot apply");
        let rep2 = check_source_json(0, "typo.ph", &repaired);
        assert!(rep2.ok, "expected repaired typo code to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn unified_diff_includes_context_and_accurate_hunk_counts() {
        let src = "fn f() -> i64 {\n  let x: i64 = 1;\n  let y: i64 = 2;\n  return x + y;\n}\n";
        let pos = src.find("1").unwrap();
        let edits = vec![DiagEdit {
            start: pos as u32,
            end: (pos + 1) as u32,
            replacement: "10".to_string(),
            description: "bump".to_string(),
            applicability: FixApplicability::MaybeIncorrect,
        }];
        let diff = render_unified_diff("ctx.ph", src, &edits).expect("diff");
        assert!(diff.contains("@@ -1,3 +1,3 @@"), "diff was:\n{diff}");
        assert!(diff.contains(" fn f() -> i64 {"));
        assert!(diff.contains("-  let x: i64 = 1;"));
        assert!(diff.contains("+  let x: i64 = 10;"));
        assert!(diff.contains("   let y: i64 = 2;"));
    }

    #[test]
    fn human_formatter_aligns_gutter_and_handles_utf8_caret_width() {
        let mut bad = String::new();
        for _ in 0..8 {
            bad.push_str("// pad\n");
        }
        bad.push_str("fn f() -> i64 {\n  let x: i64 = 1;\n  let s: i64 = 0;\n  x = 2;\n  return x + s;\n}\n");
        let rep = check_source_json(0, "align.ph", &bad);
        assert!(!rep.ok);
        let rendered = format_report_human(&rep, &bad);
        assert!(rendered.contains("12 |   x = 2;"), "rendered:\n{rendered}");
        assert!(rendered.contains("  10 |   let x: i64 = 1;"), "rendered:\n{rendered}");
    }

    #[test]
    fn unknown_field_struct_typo_emits_related_label_and_fix_it() {
        let bad = "struct Point {\n  x_coord: i64,\n  y_coord: i64,\n}\nfn f(p: Point) -> i64 {\n  return p.x_cord;\n}\n";
        let rep = check_source_json(0, "pt.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNKNOWN_FIELD").expect("E_UNKNOWN_FIELD");
        assert!(
            d.suggested_fix.as_deref().unwrap_or("").contains("did you mean `x_coord` on struct `Point`?"),
            "unexpected hint: {:?}",
            d.suggested_fix
        );
        assert_eq!(d.related_labels.len(), 1);
        assert!(d.related_labels[0].message.contains("struct `Point` defined here"));
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "x_coord");
        assert_eq!(d.edits[0].applicability, FixApplicability::MaybeIncorrect);
        let repaired = apply_edits_to_source(bad, &d.edits).expect("apply");
        let rep2 = check_source_json(0, "pt.ph", &repaired);
        assert!(rep2.ok, "expected repaired struct field to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn unknown_field_soa_column_parser_and_struct_assign_fix_it() {
        let soa_src = "soa Bodies {\n  @hot pos_x: f64,\n  @cold mass: f64,\n}\n";
        let (field, owner, is_soa) =
            extract_field_and_owner("no column `pos_z` on soa table `Bodies`").expect("parse");
        assert_eq!((field, owner, is_soa), ("pos_z", "Bodies", true));
        let (_ds, _de, cols) = find_type_decl_fields(&Source::new(soa_src), owner, is_soa).expect("decl");
        assert_eq!(cols, vec!["pos_x".to_string(), "mass".to_string()]);
        assert_eq!(suggest_closest_name(&cols, field).as_deref(), Some("pos_x"));

        // Also verify real HIR struct field assignment LHS emits exact field-only replacement.
        let bad = "copy struct Point {\n  x_coord: i64,\n  y_coord: i64,\n}\nfn f(mut p: Point) -> i64 {\n  p.x_cord = 7;\n  return p.x_coord;\n}\n";
        let rep = check_source_json(0, "pt_assign.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNKNOWN_FIELD").expect("E_UNKNOWN_FIELD");
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "x_coord");
        let repaired = apply_edits_to_source(bad, &d.edits).expect("apply");
        let rep2 = check_source_json(0, "pt_assign.ph", &repaired);
        assert!(rep2.ok, "expected repaired struct field assign to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn unresolved_assign_typo_suggests_similar_ident_and_skips_auto_fix() {
        let bad = "fn f() -> i64 {\n  let mut counter: i64 = 0;\n  countr = 1;\n  return counter;\n}\n";
        let rep = check_source_json(0, "unres.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNRESOLVED").expect("E_UNRESOLVED");
        assert!(
            d.suggested_fix.as_deref().unwrap_or("").contains("did you mean `counter`?"),
            "unexpected hint: {:?}",
            d.suggested_fix
        );
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "counter");
        assert_eq!(d.edits[0].applicability, FixApplicability::MaybeIncorrect);
        let (patched, count) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert_eq!(count, 0);
        assert_eq!(patched, bad);
        let repaired = apply_edits_to_source(bad, &d.edits).expect("manual apply");
        let rep2 = check_source_json(0, "unres.ph", &repaired);
        assert!(rep2.ok, "expected repaired unresolved assignment to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn len_nested_arg_rewrites_cleanly_with_balanced_parens() {
        let bad = "fn get(xs: &[i64]) -> &[i64] {\n  return xs;\n}\nfn f(xs: &[i64]) -> u64 {\n  return len(get(xs));\n}\n";
        let rep = check_source_json(0, "len_nest.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "get(xs).len()");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let (repaired, count) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert_eq!(count, 1);
        assert!(repaired.contains("return get(xs).len();"), "repaired:\n{repaired}");
        let rep2 = check_source_json(0, "len_nest.ph", &repaired);
        assert!(rep2.ok, "expected repaired nested len() to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn rust_style_test_attr_emits_machine_applicable_rewrite_and_repairs() {
        let bad = "#[test]\nfn test_ok() -> i32 {\n  return 1;\n}\n";
        let rep = check_source_json(0, "rust_test.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_PARSE_IDENT").expect("E_PARSE_IDENT");
        assert!(d.explanation.as_deref().unwrap_or("").contains("not Rust's `#[test]`"));
        assert!(d.suggested_fix.as_deref().unwrap_or("").contains("#test"));
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "#test");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        assert!(d.diff.as_deref().unwrap_or("").contains("-#[test]"));
        assert!(d.diff.as_deref().unwrap_or("").contains("+#test"));
        let (repaired, count) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert_eq!(count, 1);
        assert_eq!(repaired, "#test\nfn test_ok() -> i32 {\n  return 1;\n}\n");
        let rep2 = check_source_json(0, "rust_test.ph", &repaired);
        assert!(rep2.ok, "expected repaired #test file to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn rust_style_repr_c_attr_emits_machine_applicable_rewrite_and_repairs() {
        let bad = "#[repr(C)]\nstruct Pair { a: i32, b: i32 }\n";
        let rep = check_source_json(0, "rust_repr.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_PARSE_IDENT").expect("E_PARSE_IDENT");
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "#repr(C)");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let (repaired, count) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert_eq!(count, 1);
        assert_eq!(repaired, "#repr(C)\nstruct Pair { a: i32, b: i32 }\n");
        let rep2 = check_source_json(0, "rust_repr.ph", &repaired);
        assert!(rep2.ok, "expected repaired #repr(C) file to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn rust_style_attr_rejects_multiline_and_non_ident() {
        assert!(parse_rust_style_attr("#[123]\n", 1).is_none());
        assert!(parse_rust_style_attr("#[test\n]", 1).is_none());
        assert!(parse_rust_style_attr("x[test]", 1).is_none());
        assert_eq!(
            parse_rust_style_attr("#[test]", 1),
            Some((6, "test".to_string()))
        );
        assert_eq!(
            parse_rust_style_attr("#[cfg(a = \"]\")]", 1),
            Some((14, "cfg(a = \"]\")".to_string()))
        );
    }

    #[test]
    fn cross_lang_item_keyword_emits_maybe_incorrect_hint_and_skips_auto_fix() {
        let bad = "def add_one(x: i32) -> i32 {\n  return x + 1;\n}\n";
        let rep = check_source_json(0, "py_def.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_PARSE_ITEM").expect("E_PARSE_ITEM");
        assert!(d.explanation.as_deref().unwrap_or("").contains("Python"));
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "fn");
        assert_eq!(d.edits[0].applicability, FixApplicability::MaybeIncorrect);
        assert!(d.diff.as_deref().unwrap_or("").contains("-def add_one"));
        assert!(d.diff.as_deref().unwrap_or("").contains("+fn add_one"));
        let (patched, count) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert_eq!(count, 0);
        assert_eq!(patched, bad);
        let repaired = apply_edits_to_source(bad, &d.edits).expect("manual apply");
        let rep2 = check_source_json(0, "py_def.ph", &repaired);
        assert!(rep2.ok, "expected repaired def->fn file to check cleanly: {:?}", rep2.diagnostics);
    }

    #[test]
    fn python_true_false_emit_machine_applicable_fixes_and_repair() {
        let bad = "fn f() -> i32 {
  let a: bool = True;
  let b: bool = False;
  if a && !b { return 1; };
  return 0;
}
";
        let rep = check_source_json(0, "bools.ph", bad);
        assert!(!rep.ok);
        let d_true = rep.diagnostics.iter().find(|d| d.message.contains("`True`")).expect("True diag");
        assert_eq!(d_true.edits.len(), 1);
        assert_eq!(d_true.edits[0].replacement, "true");
        assert_eq!(d_true.edits[0].applicability, FixApplicability::MachineApplicable);
        assert!(d_true.explanation.as_deref().unwrap_or("").contains("lowercase"));
        let (repaired, count) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert!(count >= 1);
        // Apply iteratively if HIR stops at the first unbound variable.
        let mut cur = repaired;
        for _ in 0..2 {
            let r = check_source_json(0, "bools.ph", &cur);
            if r.ok {
                break;
            }
            let (next, c) = apply_machine_applicable_fixes(&cur, &r).expect("apply next");
            assert!(c >= 1, "expected progress on: {:?}", r.diagnostics);
            cur = next;
        }
        assert!(cur.contains("let a: bool = true;"), "cur:
{cur}");
        assert!(cur.contains("let b: bool = false;"), "cur:
{cur}");
        let final_rep = check_source_json(0, "bools.ph", &cur);
        assert!(final_rep.ok, "expected repaired bools file to check cleanly: {:?}", final_rep.diagnostics);
    }

    #[test]
    fn cross_lang_null_none_skip_typo_and_auto_fix() {
        let bad = "fn f() -> i32 {
  let tone: i32 = 1;
  let x: i32 = None;
  return x + tone;
}
";
        let rep = check_source_json(0, "none.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.message.contains("`None`")).expect("None diag");
        assert!(d.edits.is_empty(), "expected no unsafe edit for None, got {:?}", d.edits);
        assert!(
            d.suggested_fix.as_deref().unwrap_or("").contains("Option"),
            "unexpected suggested_fix: {:?}",
            d.suggested_fix
        );
        assert!(
            !d.suggested_fix.as_deref().unwrap_or("").contains("did you mean"),
            "None should not trigger Levenshtein typo hint: {:?}",
            d.suggested_fix
        );
    }

    #[test]
    fn type_mismatch_int_to_f64_bare_and_return_repair() {
        let bad_let = "fn f() -> f64 {
  let x: f64 = 0;
  return x;
}
";
        let rep_let = check_source_json(0, "let_f64.ph", bad_let);
        assert!(!rep_let.ok);
        let d = rep_let.diagnostics.iter().find(|d| d.code == "E_TYPE_MISMATCH").expect("E_TYPE_MISMATCH");
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "0.0");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        assert!(d.diff.as_deref().unwrap_or("").contains("+  let x: f64 = 0.0;"));
        let (repaired, count) = apply_machine_applicable_fixes(bad_let, &rep_let).expect("apply");
        assert_eq!(count, 1);
        assert!(check_source_json(0, "let_f64.ph", &repaired).ok);

        let bad_ret = "fn f() -> f64 {
  return 0;
}
";
        let rep_ret = check_source_json(0, "ret_f64.ph", bad_ret);
        assert!(!rep_ret.ok);
        let dr = rep_ret.diagnostics.iter().find(|d| d.code == "E_TYPE_MISMATCH").expect("E_TYPE_MISMATCH");
        assert_eq!(dr.edits.len(), 1);
        assert_eq!(dr.edits[0].replacement, "0.0");
        assert_eq!(dr.edits[0].applicability, FixApplicability::MachineApplicable);
        let (repaired_ret, count_ret) = apply_machine_applicable_fixes(bad_ret, &rep_ret).expect("apply ret");
        assert_eq!(count_ret, 1);
        assert_eq!(repaired_ret, "fn f() -> f64 {
  return 0.0;
}
");
        assert!(check_source_json(0, "ret_f64.ph", &repaired_ret).ok);
    }

    #[test]
    fn type_mismatch_f64_to_f32_and_f32_to_f64_repair() {
        let bad_f32 = "fn f() -> f32 {
  let x: f32 = 3.14;
  return x;
}
";
        let rep_f32 = check_source_json(0, "f32.ph", bad_f32);
        assert!(!rep_f32.ok);
        let (repaired_f32, c1) = apply_machine_applicable_fixes(bad_f32, &rep_f32).expect("apply f32");
        assert_eq!(c1, 1);
        assert!(repaired_f32.contains("let x: f32 = 3.14f32;"), "repaired:
{repaired_f32}");
        assert!(check_source_json(0, "f32.ph", &repaired_f32).ok);

        let bad_f64 = "fn f() -> f64 {
  let x: f64 = 1.5f32;
  return x;
}
";
        let rep_f64 = check_source_json(0, "f64.ph", bad_f64);
        assert!(!rep_f64.ok);
        let (repaired_f64, c2) = apply_machine_applicable_fixes(bad_f64, &rep_f64).expect("apply f64");
        assert_eq!(c2, 1);
        assert!(repaired_f64.contains("let x: f64 = 1.5;"), "repaired:
{repaired_f64}");
        assert!(check_source_json(0, "f64.ph", &repaired_f64).ok);
    }

    #[test]
    fn type_mismatch_non_literal_leaves_generic_without_edit() {
        let bad = "fn f(n: i64) -> f64 {
  let x: f64 = n;
  return x;
}
";
        let rep = check_source_json(0, "var_mismatch.ph", bad);
        assert!(!rep.ok);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_TYPE_MISMATCH").expect("E_TYPE_MISMATCH");
        assert!(d.edits.is_empty(), "non-literal mismatch should not fabricate literal edit: {:?}", d.edits);
    }

    #[test]
    fn beginner_stmt_keywords_and_let_typo_repair_cleanly() {
        for (name, bad, expected_sub) in [
            ("var_kw", "fn f() -> i64 {\n  var x = 1\n  x = 2\n  return x\n}\n", "let mut x = 1"),
            ("val_kw", "fn f() -> i64 {\n  val x = 1\n  return x\n}\n", "let x = 1"),
            ("const_kw", "fn f() -> i64 {\n  const x = 1\n  return x\n}\n", "let x = 1"),
            ("mut_let", "fn f() -> i64 {\n  mut let x = 1\n  x = 2\n  return x\n}\n", "let mut x = 1"),
            ("let_typo", "fn f() -> i64 {\n  lte x = 1\n  return x\n}\n", "let x = 1"),
        ] {
            let rep = check_source_json(0, &format!("{name}.ph"), bad);
            assert!(!rep.ok, "{name} should fail initially");
            let d = &rep.diagnostics[0];
            assert_eq!(d.edits.len(), 1, "{name} edits: {:?}", d.edits);
            assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable, "{name}");
            let (fixed, cnt) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
            assert_eq!(cnt, 1, "{name}");
            assert!(fixed.contains(expected_sub), "{name} fixed:\n{fixed}");
            let rep2 = check_source_json(0, &format!("{name}.ph"), &fixed);
            assert!(rep2.ok, "{name} did not recheck cleanly: {:?}", rep2.diagnostics);
        }
    }

    #[test]
    fn mixed_int_float_comparisons_and_tail_return_repair_cleanly() {
        for (name, bad, expected_sub) in [
            ("lt_if", "fn f() -> bool {\n  return 1 < 1.5\n}\n", "(1 as f64) < 1.5"),
            ("eq_if", "fn f() -> bool {\n  return 1 == 1.5\n}\n", "(1 as f64) == 1.5"),
            ("tail_f64", "fn f() -> f64 {\n  1\n}\n", "1.0"),
        ] {
            let rep = check_source_json(0, &format!("{name}.ph"), bad);
            assert!(!rep.ok, "{name} should fail initially");
            let d = &rep.diagnostics[0];
            assert_eq!(d.code, "E_TYPE_MISMATCH", "{name}");
            assert_eq!(d.edits.len(), 1, "{name} edits: {:?}", d.edits);
            assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable, "{name}");
            let (fixed, cnt) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
            assert_eq!(cnt, 1, "{name}");
            assert!(fixed.contains(expected_sub), "{name} fixed:\n{fixed}");
            let rep2 = check_source_json(0, &format!("{name}.ph"), &fixed);
            assert!(rep2.ok, "{name} did not recheck cleanly: {:?}", rep2.diagnostics);
        }
    }

    #[test]
    fn immut_fn_param_and_slice_size_method_repair_cleanly() {
        let bad_param = "fn f(x: i64) -> i64 {\n  x = 2\n  return x\n}\n";
        let rep = check_source_json(0, "param.ph", bad_param);
        assert!(!rep.ok);
        let d = &rep.diagnostics[0];
        assert_eq!(d.code, "E_IMMUT_ASSIGN");
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        assert_eq!(d.related_labels.len(), 1);
        let (fixed, cnt) = apply_machine_applicable_fixes(bad_param, &rep).expect("apply");
        assert_eq!(cnt, 1);
        assert!(fixed.contains("fn f(mut x: i64)"), "fixed:\n{fixed}");
        assert!(check_source_json(0, "param.ph", &fixed).ok);

        let bad_size = "fn f(xs: &[i64]) -> u64 {\n  return xs.size()\n}\n";
        let rep_s = check_source_json(0, "size.ph", bad_size);
        assert!(!rep_s.ok);
        let ds = &rep_s.diagnostics[0];
        assert_eq!(ds.code, "E_UNKNOWN_METHOD");
        assert_eq!(ds.edits.len(), 1);
        assert_eq!(ds.edits[0].replacement, "len");
        assert_eq!(ds.edits[0].applicability, FixApplicability::MachineApplicable);
        let (fixed_s, cnt_s) = apply_machine_applicable_fixes(bad_size, &rep_s).expect("apply");
        assert_eq!(cnt_s, 1);
        assert!(fixed_s.contains("xs.len()"), "fixed:\n{fixed_s}");
        assert!(check_source_json(0, "size.ph", &fixed_s).ok);
    }

    #[test]
    fn format_and_top_level_main_diagnostics_have_specific_jargon_free_guidance() {
        let parse_cases = [
            ("E_PARSE_TOP_LEVEL_MAIN", "cannot mix top-level script statements with an explicit `fn main`", "fn main"),
            ("E_FORMAT_SPEC", "unclosed `{` in format string", "placeholder"),
            ("E_FORMAT_EXPR", "invalid expression `1 +` in format string", "expression"),
        ];
        for (code, msg, needle) in parse_cases {
            let expl = explain_parse_error(code, msg).expect(code);
            let fix = suggest_parse_fix(code, msg).expect(code);
            assert_ne!(fix, "check syntax against docs/GRAMMAR.md", "generic fallback for {code}");
            assert!(expl.contains(needle) || fix.contains(needle), "{code}: expl={expl} fix={fix}");
            assert!(!expl.contains("Int(") && !expl.contains("Float(") && !expl.contains("id:"));
            assert!(!fix.contains("Int(") && !fix.contains("Float(") && !fix.contains("id:"));
        }

        let hir_cases = [
            ("E_FORMAT_TEMPLATE", "first argument to `format()` must be a string literal", "string literal"),
            ("E_FORMAT_SPEC", "invalid format specifier `:z`", "placeholder"),
            ("E_FORMAT_TYPE", "format specifier `:x` requires an integer value, got `f64`", "specifier"),
        ];
        for (code, msg, needle) in hir_cases {
            let expl = explain_hir_error(code, msg).expect(code);
            let fix = suggest_hir_fix(code, msg).expect(code);
            assert_ne!(
                fix,
                "adjust types, lifetimes/regions, or linearity modes to satisfy HIR checks",
                "generic fallback for {code}"
            );
            assert!(expl.contains(needle) || fix.contains(needle), "{code}: expl={expl} fix={fix}");
            assert!(!expl.contains("Int(") && !expl.contains("Float(") && !expl.contains("id:"));
            assert!(!fix.contains("Int(") && !fix.contains("Float(") && !fix.contains("id:"));
        }
    }

    #[test]
    fn jargon_sanitizer_scrubs_all_hir_and_parser_debug_leaks() {
        assert_eq!(
            sanitize_diag_message("`while` condition must be `Bool`, got `Int(64)`"),
            "`while` condition must be `bool`, got `i64`"
        );
        assert_eq!(
            sanitize_diag_message("range endpoints have mismatched integer types: `UInt(64)` vs `Int(64)`"),
            "range endpoints have mismatched integer types: `u64` vs `i64`"
        );
        assert_eq!(
            sanitize_diag_message("no method `bogus` found for type `RefSlice { is_mut: false, elem: Int(64) }`"),
            "no method `bogus` found for type `&[i64]`"
        );
        assert_eq!(
            sanitize_diag_message("got `MutRef { region: 0, inner: Float(64) }` and `Ptr { is_mut: false, inner: UInt(8) }`"),
            "got `&mut f64` and `*u8`"
        );
        assert_eq!(
            sanitize_diag_message("write to `id:7` aliases"),
            "write to `<binding>` aliases"
        );
        assert_eq!(
            sanitize_diag_message("expected identifier, found LBracket"),
            "expected identifier, found '['"
        );

        // Live HIR diagnostics that previously leaked `Int(64)` / `UInt(64)` / `RefSlice`.
        let probes = [
            "fn f() { while 1 { break } }\n",
            "fn f(n: i64) { for i in 0usize..n { } }\n",
            "fn f(xs: &[i64]) { xs.bogus() }\n",
            "#[test]\nfn f() -> i32 { 0 }\n",
        ];
        for (idx, src) in probes.iter().enumerate() {
            let rep = check_source_json(0, &format!("jargon_{idx}.ph"), src);
            assert!(!rep.ok, "probe {idx} should fail");
            for d in &rep.diagnostics {
                for field in [
                    d.message.as_str(),
                    d.explanation.as_deref().unwrap_or(""),
                    d.suggested_fix.as_deref().unwrap_or(""),
                ] {
                    assert!(
                        !field.contains("Int(")
                            && !field.contains("UInt(")
                            && !field.contains("Float(")
                            && !field.contains("RefSlice {")
                            && !field.contains("Slice {")
                            && !field.contains("Array {")
                            && !field.contains("id:")
                            && !field.contains("LBracket"),
                        "jargon leak in probe {idx}: {field}"
                    );
                }
            }
        }
    }

    #[test]
    fn missing_stdlib_import_and_c_math_aliases_emit_machine_applicable_fixes() {
        let bad_imp = "fn main() {\n  let data = read_all_stdin()\n}\n";
        let rep = check_source_json(0, "imp.ph", bad_imp);
        assert!(!rep.ok);
        let d = rep
            .diagnostics
            .iter()
            .find(|d| d.code == "E_UNBOUND_VAR")
            .expect("E_UNBOUND_VAR");
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "use std::text::read_all_stdin;\n");
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let (patched, cnt) = apply_machine_applicable_fixes(bad_imp, &rep).expect("apply");
        assert_eq!(cnt, 1);
        assert!(patched.starts_with("use std::text::read_all_stdin;\n"));
        // Verify merged import parses cleanly.
        let toks = tokenize(0, &patched).expect("lex");
        assert!(parse_program(&toks).is_ok(), "patched import must parse cleanly:\n{patched}");

        // Merging into existing single-item `use std::text::next_line;`
        let bad_merge = "use std::text::next_line;\nfn main() {\n  let x = read_all_stdin()\n}\n";
        let rep_m = check_source_json(0, "imp_merge.ph", bad_merge);
        let (patched_m, cnt_m) = apply_machine_applicable_fixes(bad_merge, &rep_m).expect("apply");
        assert_eq!(cnt_m, 1);
        assert!(
            patched_m.contains("use std::text::{next_line, read_all_stdin};"),
            "patched_m:\n{patched_m}"
        );

        // C math alias `sqrtf` -> `sqrt` rechecks cleanly!
        let bad_math = "fn f(x: f64) -> f64 {\n  return sqrtf(x)\n}\n";
        let rep_math = check_source_json(0, "math.ph", bad_math);
        let (fixed_math, cnt_math) =
            apply_machine_applicable_fixes(bad_math, &rep_math).expect("apply");
        assert_eq!(cnt_math, 1);
        assert!(fixed_math.contains("sqrt(x)"), "fixed:\n{fixed_math}");
        assert!(check_source_json(0, "math.ph", &fixed_math).ok);
    }

    #[test]
    fn wrong_method_aliases_and_typos_repair_one_shot() {
        for (name, bad, expected_sub) in [
            ("count_to_len", "fn f(xs: &[i64]) -> u64 { xs.count() }\n", "xs.len()"),
            ("empty_to_is_empty", "fn f(xs: &[i64]) -> bool { xs.empty() }\n", "xs.is_empty()"),
            ("isEmpty_to_is_empty", "fn f(xs: &[i64]) -> bool { xs.isEmpty() }\n", "xs.is_empty()"),
            ("rotl_to_rotate_left", "fn f(x: u32) -> u32 { x.rotl(3) }\n", "x.rotate_left(3)"),
            ("typo_sqrt", "fn f(x: f64) -> f64 { x.sqrr() }\n", "x.sqrt()"),
            ("typo_is_empty", "fn f(xs: &[i64]) -> bool { xs.is_empy() }\n", "xs.is_empty()"),
        ] {
            let rep = check_source_json(0, &format!("{name}.ph"), bad);
            assert!(!rep.ok, "{name} should fail initially");
            let d = rep
                .diagnostics
                .iter()
                .find(|d| d.code == "E_UNKNOWN_METHOD")
                .unwrap_or_else(|| panic!("{name} missing E_UNKNOWN_METHOD: {:?}", rep.diagnostics));
            assert_eq!(d.edits.len(), 1, "{name} edits: {:?}", d.edits);
            assert_eq!(
                d.edits[0].applicability,
                FixApplicability::MachineApplicable,
                "{name}"
            );
            let (fixed, cnt) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
            assert_eq!(cnt, 1, "{name}");
            assert!(fixed.contains(expected_sub), "{name} fixed:\n{fixed}");
            let rep2 = check_source_json(0, &format!("{name}.ph"), &fixed);
            assert!(rep2.ok, "{name} did not recheck cleanly: {:?}", rep2.diagnostics);
        }
    }

    #[test]
    fn borrowed_slice_and_ref_mutation_upgrade_to_mut_ref_one_shot() {
        let cases = [
            (
                "slice_mut",
                "fn zero_first(xs: &[i64]) {\n  xs[0] = 0\n}\n",
                "xs: &mut [i64]",
            ),
            (
                "deref_mut",
                "fn set_one(p: &i64) {\n  *p = 1\n}\n",
                "p: &mut i64",
            ),
            (
                "field_mut",
                "copy struct Pt { x: i64 }\nfn reset(p: &Pt) {\n  p.x = 0\n}\n",
                "p: &mut Pt",
            ),
        ];
        for (name, bad, expected_sub) in cases {
            let rep = check_source_json(0, &format!("{name}.ph"), bad);
            assert!(!rep.ok, "{name} should fail initially");
            let d = rep
                .diagnostics
                .iter()
                .find(|d| d.code == "E_IMMUT_ASSIGN")
                .unwrap_or_else(|| panic!("{name} missing E_IMMUT_ASSIGN: {:?}", rep.diagnostics));
            assert_eq!(d.edits.len(), 1, "{name} edits: {:?}", d.edits);
            assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable, "{name}");
            assert_eq!(d.related_labels.len(), 1, "{name} expected related label");
            let (fixed, cnt) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
            assert_eq!(cnt, 1, "{name}");
            assert!(fixed.contains(expected_sub), "{name} fixed:\n{fixed}");
            let rep2 = check_source_json(0, &format!("{name}.ph"), &fixed);
            assert!(rep2.ok, "{name} did not recheck cleanly: {:?}", rep2.diagnostics);
        }
    }

    #[test]
    fn suffix_cleanup_range_mismatch_and_invalid_c_suffix_repair_one_shot() {
        let cases = [
            (
                "range_usize_i64",
                "fn f(n: i64) -> i64 {\n  let mut s = 0\n  for i in 0usize..n { s += i }\n  s\n}\n",
                "for i in 0..n",
            ),
            (
                "range_i64_slice_len",
                "fn f(xs: &[i64]) -> i64 {\n  let mut s = 0\n  for i in 0i64..xs.len() { s += xs[i] }\n  s\n}\n",
                "for i in 0..xs.len()",
            ),
            (
                "c_long_suffix",
                "fn f() -> i64 {\n  let x = 42L\n  x\n}\n",
                "let x = 42",
            ),
            (
                "c_float_suffix",
                "fn f() -> f32 {\n  let x: f32 = 1.5f\n  x\n}\n",
                "let x: f32 = 1.5f32",
            ),
            (
                "c_double_suffix",
                "fn f() -> f64 {\n  let x: f64 = 1.5d\n  x\n}\n",
                "let x: f64 = 1.5",
            ),
        ];
        for (name, bad, expected_sub) in cases {
            let rep = check_source_json(0, &format!("{name}.ph"), bad);
            assert!(!rep.ok, "{name} should fail initially");
            let (fixed, cnt) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
            assert_eq!(cnt, 1, "{name} diags: {:?}", rep.diagnostics);
            assert!(fixed.contains(expected_sub), "{name} fixed:\n{fixed}");
            let rep2 = check_source_json(0, &format!("{name}.ph"), &fixed);
            assert!(rep2.ok, "{name} did not recheck cleanly: {:?}", rep2.diagnostics);
        }
    }

    #[test]
    fn stray_trailing_semicolon_on_return_expr_repairs_one_shot() {
        let bad = "fn add(a: i64, b: i64) -> i64 {\n  a + b;\n}\n";
        let rep = check_source_json(0, "semi_ret.ph", bad);
        assert!(!rep.ok);
        let d = rep
            .diagnostics
            .iter()
            .find(|d| d.code == "E_TYPE_MISMATCH")
            .expect("E_TYPE_MISMATCH");
        assert_eq!(d.edits.len(), 1, "edits: {:?}", d.edits);
        assert_eq!(d.edits[0].applicability, FixApplicability::MachineApplicable);
        let (fixed, cnt) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
        assert_eq!(cnt, 1);
        assert_eq!(fixed, "fn add(a: i64, b: i64) -> i64 {\n  a + b\n}\n");
        let rep2 = check_source_json(0, "semi_ret.ph", &fixed);
        assert!(rep2.ok, "repaired stray semi failed: {:?}", rep2.diagnostics);
    }

    #[test]
    fn invalid_format_spec_and_format_type_repair_one_shot() {
        let cases = [
            (
                "interp_debug",
                "fn f(x: i64) {\n  println(\"{x:?}\")\n}\n",
                "println(\"{x}\")",
            ),
            (
                "tpl_debug",
                "fn f(x: i64) {\n  println(\"{:?}\", x)\n}\n",
                "println(\"{}\", x)",
            ),
            (
                "tpl_pad_missing_radix",
                "fn f(x: i64) {\n  println(\"{:04}\", x)\n}\n",
                "println(\"{:04d}\", x)",
            ),
            (
                "tpl_width_missing_zero",
                "fn f(x: i64) {\n  println(\"{:4x}\", x)\n}\n",
                "println(\"{:04x}\", x)",
            ),
            (
                "fmt_type_int_as_float",
                "fn f(x: i64) {\n  println(\"{:.2f}\", x)\n}\n",
                "(x as f64)",
            ),
        ];
        for (name, bad, expected_sub) in cases {
            let rep = check_source_json(0, &format!("{name}.ph"), bad);
            assert!(!rep.ok, "{name} should fail initially");
            let (fixed, cnt) = apply_machine_applicable_fixes(bad, &rep).expect("apply");
            assert_eq!(cnt, 1, "{name} diags: {:?}", rep.diagnostics);
            assert!(fixed.contains(expected_sub), "{name} fixed:\n{fixed}");
            let rep2 = check_source_json(0, &format!("{name}.ph"), &fixed);
            assert!(rep2.ok, "{name} did not recheck cleanly: {:?}", rep2.diagnostics);
        }
    }

    #[test]
    fn arg_count_zero_args_and_swapped_arg_order_repair_one_shot() {
        let bad_arity = "fn f(xs: &[i64]) -> bool {\n  xs.is_empty(1)\n}\n";
        let rep = check_source_json(0, "arity.ph", bad_arity);
        assert!(!rep.ok);
        let (fixed, cnt) = apply_machine_applicable_fixes(bad_arity, &rep).expect("apply");
        assert_eq!(cnt, 1, "diags: {:?}", rep.diagnostics);
        assert!(fixed.contains("xs.is_empty()"), "fixed:\n{fixed}");
        assert!(check_source_json(0, "arity.ph", &fixed).ok);

        let bad_swap = "fn greet(name: str, count: i64) -> i64 {\n  println(\"{name}\")\n  count\n}\nfn main() -> i64 {\n  greet(42, \"hi\")\n}\n";
        let rep_s = check_source_json(0, "swap.ph", bad_swap);
        assert!(!rep_s.ok);
        let (fixed_s, cnt_s) = apply_machine_applicable_fixes(bad_swap, &rep_s).expect("apply");
        assert_eq!(cnt_s, 2, "diags: {:?}", rep_s.diagnostics);
        assert!(fixed_s.contains("greet(\"hi\", 42)"), "fixed_s:\n{fixed_s}");
        let rep_s2 = check_source_json(0, "swap.ph", &fixed_s);
        assert!(rep_s2.ok, "swapped args did not recheck cleanly: {:?}", rep_s2.diagnostics);
    }

    #[test]
    fn lint_source_json_fixes_unused_var_numeric_suffix_and_magic_ascii() {
        let noisy = "fn f(xs: &[u8]) -> i64 {\n  let unused = 7\n  let mut n: i64 = 0i64\n  for i in 0usize..xs.len() {\n    if xs[i] == 32u8 { n += 1 }\n  }\n  n\n}\n";
        // Valid program: check_source_json stays strictly clean (`ok: true`, 0 diagnostics).
        let chk = check_source_json(0, "lint.ph", noisy);
        assert!(chk.ok && chk.diagnostics.is_empty());

        let lint = lint_source_json(0, "lint.ph", noisy);
        assert!(lint.ok);
        let codes: Vec<&str> = lint.diagnostics.iter().map(|d| d.code.as_str()).collect();
        assert!(codes.contains(&"W_UNUSED_VAR"), "codes: {codes:?}");
        assert!(codes.contains(&"W_NUMERIC_SUFFIX"), "codes: {codes:?}");
        assert!(codes.contains(&"W_MAGIC_ASCII"), "codes: {codes:?}");

        let (cleaned, cnt) = apply_machine_applicable_fixes(noisy, &lint).expect("apply lint");
        assert!(cnt >= 3, "expected >= 3 lint edits, got {cnt}:\n{cleaned}");
        assert!(cleaned.contains("let _unused = 7"), "cleaned:\n{cleaned}");
        assert!(cleaned.contains("let mut n: i64 = 0\n"), "cleaned:\n{cleaned}");
        assert!(cleaned.contains("for i in 0..xs.len()"), "cleaned:\n{cleaned}");
        assert!(
            cleaned.contains("xs[i] == (' ' as u8)") || cleaned.contains("xs[i] == b' '"),
            "cleaned:\n{cleaned}"
        );
        assert!(check_source_json(0, "lint.ph", &cleaned).ok);
        assert!(
            lint_source_json(0, "lint.ph", &cleaned).diagnostics.is_empty(),
            "remaining lint warnings: {:?}",
            lint_source_json(0, "lint.ph", &cleaned).diagnostics
        );
    }

    #[test]
    fn unbound_builtin_and_transposition_typos_emit_maybe_incorrect_edits() {
        for (name, bad, expected_repl) in [
            ("prnt_str", "fn main() -> i32 {\n  prnt(\"hi\")\n  0i32\n}\n", "print"),
            ("pirnt_swap", "fn main() -> i32 {\n  pirnt(\"hi\")\n  0i32\n}\n", "print"),
            ("prntln_str", "fn main() -> i32 {\n  prntln(\"hi\")\n  0i32\n}\n", "println"),
            ("sqtr_swap", "fn f(x: f64) -> f64 {\n  sqtr(x)\n}\n", "sqrt"),
            ("asert_typo", "fn f(ok: bool) {\n  asert(ok)\n}\n", "assert"),
            ("print_case", "fn main() -> i32 {\n  Print(\"hi\")\n  0i32\n}\n", "print"),
        ] {
            let rep = check_source_json(0, &format!("{name}.ph"), bad);
            assert!(!rep.ok, "{name} should fail initially");
            let d = rep
                .diagnostics
                .iter()
                .find(|d| d.code == "E_UNBOUND_VAR")
                .unwrap_or_else(|| panic!("{name} missing E_UNBOUND_VAR: {:?}", rep.diagnostics));
            assert!(
                d.suggested_fix
                    .as_deref()
                    .unwrap_or("")
                    .contains(&format!("did you mean built-in `{expected_repl}`?")),
                "{name} unexpected hint: {:?}",
                d.suggested_fix
            );
            assert_eq!(d.edits.len(), 1, "{name} edits: {:?}", d.edits);
            assert_eq!(d.edits[0].replacement, expected_repl, "{name}");
            assert_eq!(d.edits[0].applicability, FixApplicability::MaybeIncorrect, "{name}");
            let (auto, cnt) = apply_machine_applicable_fixes(bad, &rep).expect("auto apply");
            assert_eq!(cnt, 0, "{name} must not auto-apply MaybeIncorrect");
            assert_eq!(auto, bad);
            let repaired = apply_edits_to_source(bad, &d.edits).expect("manual apply");
            let rep2 = check_source_json(0, &format!("{name}.ph"), &repaired);
            assert!(rep2.ok, "{name} did not recheck cleanly: {:?}", rep2.diagnostics);
        }

        // Calling `prnt(1)` still honestly suggests built-in `print` (MaybeIncorrect, never fake stub).
        let prnt_int = "fn main() -> i32 {\n  let x = prnt(1)\n  0i32\n}\n";
        let rep = check_source_json(0, "prnt_int.ph", prnt_int);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "print");
        assert_eq!(d.edits[0].applicability, FixApplicability::MaybeIncorrect);
    }

    #[test]
    fn unbound_prelude_typo_respects_call_site_and_no_prelude() {
        let call_bad = "fn main() -> i32 {\n  let ls = linse()\n  0i32\n}\n";
        let rep = check_source_json(0, "linse.ph", call_bad);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert!(
            d.suggested_fix
                .as_deref()
                .unwrap_or("")
                .contains("did you mean prelude helper `lines`?"),
            "unexpected hint: {:?}",
            d.suggested_fix
        );
        assert_eq!(d.edits.len(), 1);
        assert_eq!(d.edits[0].replacement, "lines");
        assert_eq!(d.edits[0].applicability, FixApplicability::MaybeIncorrect);

        // `#![no_prelude]` opts out cleanly.
        let opted_out = "#![no_prelude]\nfn main() -> i32 {\n  let ls = linse()\n  0i32\n}\n";
        let rep_no = check_source_json(0, "linse_no.ph", opted_out);
        let d_no = rep_no.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert!(d_no.edits.is_empty(), "must not suggest prelude under #![no_prelude]: {:?}", d_no.edits);

        // Bare variable `count` must NOT falsely suggest prelude helper `counts()`.
        let var_bad = "fn main() -> i32 {\n  let y = count\n  0i32\n}\n";
        let rep_v = check_source_json(0, "count_var.ph", var_bad);
        let d_v = rep_v.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert!(d_v.edits.is_empty(), "bare var `count` must not match prelude fn `counts`: {:?}", d_v.edits);
    }

    #[test]
    fn unbound_typo_does_not_leak_comments_strings_or_closed_fn_params() {
        let src = r#"
// let frobnicat = 1
fn other(secret_name: i64) -> i64 {
  return secret_name
}
extern "C" {
  fn ext_only(ext_param: i64);
}
fn main() -> i32 {
  let msg = "let total_msg = 1"
  let _ = frobnicate(1)
  0i32
}
"#;
        let rep = check_source_json(0, "noleak.ph", src);
        let d = rep.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert!(d.edits.is_empty(), "comment must not leak suggestion: {:?}", d.edits);

        let src_param = r#"
fn other(secret_name: i64) -> i64 {
  return secret_name
}
extern "C" fn ext_only(ext_param: i64);
fn main() -> i32 {
  let a = secret_nmae
  0i32
}
"#;
        let rep_p = check_source_json(0, "noleak_param.ph", src_param);
        let dp = rep_p.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert!(dp.edits.is_empty(), "closed fn param must not leak into main: {:?}", dp.edits);

        let src_ext = r#"
extern "C" fn ext_only(ext_param: i64);
fn main() -> i32 {
  let a = ext_parm
  0i32
}
"#;
        let rep_e = check_source_json(0, "noleak_ext.ph", src_ext);
        let de = rep_e.diagnostics.iter().find(|d| d.code == "E_UNBOUND_VAR").expect("E_UNBOUND_VAR");
        assert!(de.edits.is_empty(), "extern fn param must not leak into main: {:?}", de.edits);
    }

    #[test]
    fn test_char_u8_mismatch_fixit_ascii_and_non_ascii_fail_closed() {
        let ascii_src = "pub fn main() -> i32 {\n  let b: u8 = 'a'\n  b as i32\n}\n";
        let rep_ascii = check_source_json(0, "ascii.ph", ascii_src);
        let d_ascii = rep_ascii
            .diagnostics
            .iter()
            .find(|d| d.code == "E_TYPE_MISMATCH")
            .expect("E_TYPE_MISMATCH for char vs u8");
        assert!(
            !d_ascii.suggested_fix.as_deref().unwrap_or("").contains("`message`"),
            "suggested_fix must not leak internal field name `message`: {:?}",
            d_ascii.suggested_fix
        );
        assert_eq!(d_ascii.edits.len(), 1);
        assert_eq!(d_ascii.edits[0].replacement, "b'a'");
        assert_eq!(d_ascii.edits[0].applicability, FixApplicability::MachineApplicable);

        let non_ascii_src = "pub fn main() -> i32 {\n  let b: u8 = '\u{00e9}'\n  b as i32\n}\n";
        let rep_non_ascii = check_source_json(0, "non_ascii.ph", non_ascii_src);
        let d_non_ascii = rep_non_ascii
            .diagnostics
            .iter()
            .find(|d| d.code == "E_TYPE_MISMATCH")
            .expect("E_TYPE_MISMATCH for non-ASCII char vs u8");
        assert!(
            d_non_ascii.edits.is_empty(),
            "must NOT suggest invalid byte literal for non-ASCII char: {:?}",
            d_non_ascii.edits
        );
    }

    #[test]
    fn test_try_operator_qmark_lex_hint_and_generic_fallback() {
        let rep_q = check_source_json(0, "try_q.ph", "pub fn main() -> i32 {\n  let x = f()?\n  0\n}\n");
        let dq = rep_q
            .diagnostics
            .iter()
            .find(|d| d.code == "E_LEX_UNEXPECTED_CHAR")
            .expect("E_LEX_UNEXPECTED_CHAR for '?'");
        let hint_q = dq.suggested_fix.as_deref().unwrap_or("");
        assert!(hint_q.contains("try operator is not supported yet"), "unexpected hint: {hint_q}");
        assert!(hint_q.contains("match") && hint_q.contains("if"), "hint should suggest match/if: {hint_q}");

        let rep_d = check_source_json(0, "dollar.ph", "pub fn main() -> i32 {\n  let $x = 1\n  0\n}\n");
        let dd = rep_d
            .diagnostics
            .iter()
            .find(|d| d.code == "E_LEX_UNEXPECTED_CHAR")
            .expect("E_LEX_UNEXPECTED_CHAR for '$'");
        let hint_d = dd.suggested_fix.as_deref().unwrap_or("");
        assert!(hint_d.contains("remove or replace unexpected character '$'"), "unexpected hint: {hint_d}");
    }

    #[test]
    fn test_ai02_hex_u64_overflow_help_and_over_u64_fail_closed() {
        let pos = check_source_json(
            0,
            "hex_u64.ph",
            "pub fn mask64(sum: i64) -> i64 {\n  sum & 0xFFFF_FFFF_FFFF_FFFF\n}\n",
        );
        let dp = pos
            .diagnostics
            .iter()
            .find(|d| d.code == "E_INT_LITERAL_OVERFLOW")
            .expect("E_INT_LITERAL_OVERFLOW for 0xFFFF_FFFF_FFFF_FFFF");
        let hp = dp.suggested_fix.as_deref().unwrap_or("");
        assert!(hp.contains("fits in `u64`") && hp.contains("...u64 as i64"), "unexpected help: {hp}");
        assert_eq!(dp.edits.len(), 1, "expected hex u64 cast edit: {:?}", dp.edits);
        assert_eq!(dp.edits[0].replacement, "(0xFFFF_FFFF_FFFF_FFFFu64 as i64)");
        assert_eq!(dp.edits[0].applicability, FixApplicability::MaybeIncorrect);

        let over = check_source_json(
            0,
            "hex_over_u64.ph",
            "pub fn too_big(sum: i64) -> i64 {\n  sum & 0x1_0000_0000_0000_0000\n}\n",
        );
        if let Some(d_over) = over.diagnostics.iter().find(|d| d.code == "E_INT_LITERAL_OVERFLOW") {
            assert!(d_over.edits.is_empty(), "must not emit cast edit for > u64::MAX: {:?}", d_over.edits);
        }

        let hn = suggest_hir_fix(
            "E_INT_LITERAL_OVERFLOW",
            "integer literal `0x1_0000_0000_0000_0000` overflows type `i64`",
        )
        .unwrap_or_default();
        assert!(!hn.contains("fits in `u64`"), "must not claim > u64::MAX fits in u64: {hn}");
    }

    #[test]
    fn test_w14_rule3_subslice_write_stdout_and_str_concat_help() {
        let sub_src = "fn main() -> i32 {\n  region r {\n    let mut buf = alloc<u8>(8) in r\n    let _ = write_stdout_bytes(buf[0..4])\n  }\n  0\n}\n";
        let rep_sub = check_source_json(0, "sub_ws.ph", sub_src);
        let ds = rep_sub
            .diagnostics
            .iter()
            .find(|d| d.code == "E_TYPE_MISMATCH")
            .expect("E_TYPE_MISMATCH for write_stdout_bytes([u8])");
        assert_eq!(ds.edits.len(), 1, "expected & prefix edit: {:?}", ds.edits);
        assert_eq!(ds.edits[0].replacement, "&");
        assert_eq!(ds.edits[0].applicability, FixApplicability::MachineApplicable);
        assert!(
            ds.suggested_fix.as_deref().unwrap_or("").contains("&"),
            "unexpected help: {:?}",
            ds.suggested_fix
        );

        let cat_src = "pub fn main() -> i32 {\n  let a = \"hi\"\n  let b = \"!\"\n  let _ = a + b\n  0\n}\n";
        let rep_cat = check_source_json(0, "str_cat.ph", cat_src);
        let dc = rep_cat
            .diagnostics
            .iter()
            .find(|d| d.code == "E_TYPE_MISMATCH")
            .expect("E_TYPE_MISMATCH for str + str");
        assert!(dc.edits.is_empty(), "str + str must not auto-edit: {:?}", dc.edits);
        let hc = dc.suggested_fix.as_deref().unwrap_or("");
        assert!(hc.contains("StrBuf") && hc.contains("format"), "unexpected help: {hc}");

        // Negative: write_stdout_bytes(i64) must NOT emit `&` prefix edit (str is now accepted)
        let bad_src = "pub fn main() -> i32 {\n  let _ = write_stdout_bytes(42)\n  0\n}\n";
        let rep_bad = check_source_json(0, "bad_ws.ph", bad_src);
        let dr = rep_bad
            .diagnostics
            .iter()
            .find(|d| d.code == "E_TYPE_MISMATCH")
            .expect("E_TYPE_MISMATCH for write_stdout_bytes(i64)");
        assert!(dr.edits.is_empty(), "i64 must not get & prefix edit: {:?}", dr.edits);
    }

    #[test]
    fn test_020_ref_str_param_help_and_mutref_sanitizer() {
        let help = suggest_hir_fix("E_TYPE_MISMATCH", "type mismatch: expected `&str`, got `str`")
            .unwrap_or_default();
        assert!(
            help.contains("use `str` instead of `&str`"),
            "unexpected help for &str vs str: {help}"
        );

        let sanitized = sanitize_diag_message(
            "expected `&mut [u8]`, got `MutRef { region: Some(1), inner: Slice { elem: UInt(8) } }`",
        );
        assert!(
            !sanitized.contains("MutRef {"),
            "sanitizer leaked MutRef: {sanitized}"
        );
    }

    #[test]
    fn test_local_const_brace_mask_ignores_strings() {
        let src = "fn f() { println(\"{\") }\nconst X = 1\n";
        let rep = check_source_json(0, "brace_mask.ph", src);
        let has_local_const_edit = rep.diagnostics.iter().any(|d| {
            d.edits.iter().any(|e| e.replacement == "let")
        });
        assert!(!has_local_const_edit, "top-level const after println(\"{{\") must not trigger local const let edit");
    }

    #[test]
    fn test_015_macros_and_array_len_some_sanitizer() {
        let rep_p = check_source_json(0, "p_bang.ph", "fn main() {\n  println!(\"hi\")\n}\n");
        let dp = rep_p
            .diagnostics
            .iter()
            .find(|d| d.code == "E_PARSE_SEMI")
            .expect("E_PARSE_SEMI for println!");
        assert_eq!(dp.edits.len(), 1, "expected ! removal edit: {:?}", dp.edits);
        assert_eq!(dp.edits[0].replacement, "");
        assert_eq!(dp.edits[0].applicability, FixApplicability::MachineApplicable);
        let hp = dp.suggested_fix.as_deref().unwrap_or("");
        assert!(
            hp.contains("remove `!`") && hp.contains("println"),
            "help must match ! removal patch: {hp}"
        );

        let rep_ps = check_source_json(0, "ps_int.ph", "fn main() { print_str(42) }\n");
        let dps = rep_ps
            .diagnostics
            .iter()
            .find(|d| d.code == "E_TYPE_MISMATCH")
            .expect("E_TYPE_MISMATCH for print_str(42)");
        assert_eq!(dps.edits.len(), 1, "expected print_i64 edit: {:?}", dps.edits);
        assert_eq!(dps.edits[0].replacement, "print_i64");
        assert_eq!(dps.edits[0].applicability, FixApplicability::MachineApplicable);

        let rep_eps = check_source_json(0, "eps_f64.ph", "fn main() { eprint_str(3.5) }\n");
        let deps = rep_eps
            .diagnostics
            .iter()
            .find(|d| d.code == "E_TYPE_MISMATCH")
            .expect("E_TYPE_MISMATCH for eprint_str(3.5)");
        assert_eq!(deps.edits.len(), 1, "expected eprint_f64 edit: {:?}", deps.edits);
        assert_eq!(deps.edits[0].replacement, "eprint_f64");

        let sanitized = sanitize_diag_message("got `Array { elem: Int(64), len: Some(3) }`");
        assert_eq!(sanitized, "got `[i64; 3]`");
        assert!(!sanitized.contains("Some("), "leaked Some(): {sanitized}");

        let rep_v = check_source_json(0, "vec_bang.ph", "fn main() {\n  let xs = vec![1, 2, 3]\n}\n");
        let dv = rep_v
            .diagnostics
            .iter()
            .find(|d| d.code == "E_PARSE_SEMI")
            .expect("E_PARSE_SEMI for vec!");
        assert!(dv.edits.is_empty(), "vec! must not emit broken ! removal edit: {:?}", dv.edits);
        let hv = dv.suggested_fix.as_deref().unwrap_or("");
        assert!(hv.contains("alloc<T>(n) in r") && hv.contains("[...]"), "unexpected vec! help: {hv}");
    }

    #[test]
    fn test_wave14_char_u8_and_jargon_sanitizer_audit() {
        let rep_lit = check_source_json(0, "c_lit.ph", "pub fn main() -> i32 {\n  let b: u8 = 'a'\n  b as i32\n}\n");
        let dl = rep_lit.diagnostics.iter().find(|d| d.code == "E_TYPE_MISMATCH").expect("E_TYPE_MISMATCH");
        assert_eq!(dl.edits.len(), 1);
        assert_eq!(dl.edits[0].replacement, "b'a'");
        assert_eq!(dl.edits[0].applicability, FixApplicability::MachineApplicable);

        let rep_ok = check_source_json(0, "c_ok.ph", "pub fn main() -> i32 {\n  let b: u8 = b'a'\n  b as i32\n}\n");
        assert!(rep_ok.ok, "b'a' must check clean: {:?}", rep_ok.diagnostics);

        let rep_var = check_source_json(0, "c_var.ph", "pub fn f(c: char) -> u8 { c }\n");
        let dv = rep_var.diagnostics.iter().find(|d| d.code == "E_TYPE_MISMATCH").expect("E_TYPE_MISMATCH");
        assert!(dv.edits.is_empty(), "char variable must not get b'...' edit: {:?}", dv.edits);
        let hv = dv.suggested_fix.as_deref().unwrap_or("");
        assert!(hv.contains("as u8") && hv.contains("b'a'"), "unexpected help: {hv}");

        for raw in [
            "got `MutRef { region: Some(1), inner: Slice { elem: UInt(8) } }`",
            "got `Array { elem: Int(64), len: Some(3) }`",
            "got `Float(64)`",
        ] {
            let clean = sanitize_diag_message(raw);
            for bad in ["UInt(", "Int(", "Float(", "Some(", "MutRef {", "Slice {"] {
                assert!(!clean.contains(bad), "leaked {bad} in: {clean}");
            }
        }
    }

    #[test]
    fn test_wave15_print_str_and_int_float_add_help() {
        let h_int = suggest_hir_fix("E_TYPE_MISMATCH", "print_str() expects `str`, got `i64`")
            .unwrap_or_default();
        assert!(h_int.contains("print_i64"), "unexpected help: {h_int}");

        let h_f64 = suggest_hir_fix("E_TYPE_MISMATCH", "eprint_str() expects `str`, got `f64`")
            .unwrap_or_default();
        assert!(h_f64.contains("eprint_f64"), "unexpected help: {h_f64}");

        let h_buf = suggest_hir_fix("E_TYPE_MISMATCH", "print_str() expects `str`, got `tensor<u8>[0]`")
            .unwrap_or_default();
        assert!(h_buf.contains("write_stdout_bytes"), "unexpected help: {h_buf}");

        let h_add = suggest_hir_fix(
            "E_TYPE_MISMATCH",
            "operator `+` cannot be applied to `i64` and `f64`",
        )
        .unwrap_or_default();
        assert!(h_add.contains("as f64"), "unexpected help: {h_add}");

        for h in [h_int, h_f64, h_buf, h_add] {
            for bad in ["Int(", "UInt(", "Float(", "Some(", "Array {"] {
                assert!(!h.contains(bad), "leaked {bad} in help: {h}");
            }
        }
    }

    #[test]
    fn test_wave16_print_u64_cast_and_unknown_method_help() {
        let h_u64 = suggest_hir_fix("E_TYPE_MISMATCH", "print_str() expects `str`, got `u64`")
            .unwrap_or_default();
        assert!(h_u64.contains("print_i64(val as i64)"), "unexpected help: {h_u64}");

        let h_usize = suggest_hir_fix("E_TYPE_MISMATCH", "eprint_str() expects `str`, got `usize`")
            .unwrap_or_default();
        assert!(h_usize.contains("eprint_i64(val as i64)"), "unexpected help: {h_usize}");

        let h_split = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `split` found for type `str`")
            .unwrap_or_default();
        assert!(h_split.contains("str_byte"), "unexpected split help: {h_split}");

        let h_push = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `push` found for type `[i64; 3]`")
            .unwrap_or_default();
        assert!(h_push.contains("alloc<T>(n) in r"), "unexpected push help: {h_push}");
    }

    #[test]
    fn test_wave17_euclid_pow2_and_std_new_help() {
        let h_pow2 = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `is_power_of_two` found for type `i64`")
            .unwrap_or_default();
        assert!(h_pow2.contains("unsigned integers") && h_pow2.contains("as u64"), "unexpected help: {h_pow2}");

        let h_div = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `div_euclid` found for type `u64`")
            .unwrap_or_default();
        assert!(h_div.contains("already Euclidean"), "unexpected help: {h_div}");

        let h_rem = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `rem_euclid` found for type `usize`")
            .unwrap_or_default();
        assert!(h_rem.contains("already Euclidean"), "unexpected help: {h_rem}");

        for sym in ["StrBuf::new", "VecU8::new", "Map::new"] {
            let h = suggest_hir_fix("E_UNBOUND_VAR", &format!("unbound path `{sym}`"))
                .unwrap_or_default();
            assert!(h.contains("std") && h.contains("alloc<T>(n) in r"), "unexpected help for {sym}: {h}");
        }
    }

    #[test]
    fn test_wave18_str_idx_abs_and_as_bytes_help() {
        let h_idx = suggest_hir_fix("E_TYPE_MISMATCH", "cannot index `str` directly")
            .unwrap_or_default();
        assert!(h_idx.contains("str_byte(text, i)") && h_idx.contains("str_len(text)"), "unexpected help: {h_idx}");

        let h_abs = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `abs` found for type `i64`")
            .unwrap_or_default();
        assert!(h_abs.contains("abs_diff(0)") && h_abs.contains("if x < 0"), "unexpected help: {h_abs}");

        let h_bytes = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `as_bytes` found for type `str`")
            .unwrap_or_default();
        assert!(h_bytes.contains("str_byte(s, i)") && h_bytes.contains("str_len(s)"), "unexpected help: {h_bytes}");
    }

    #[test]
    fn test_wave19_extern_unsafe_and_new_method_help() {
        let h_ext = suggest_hir_fix("E_UNSAFE_REQUIRED", "call to extern C function requires unsafe block")
            .unwrap_or_default();
        assert!(h_ext.contains("pure-Phase") && h_ext.contains("unsafe"), "unexpected help: {h_ext}");

        let h_sneg = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `saturating_neg` found for type `u64`")
            .unwrap_or_default();
        assert!(h_sneg.contains("cannot be negative"), "unexpected help: {h_sneg}");

        for m in ["div_ceil", "next_multiple_of", "next_power_of_two", "is_multiple_of"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `i64`"))
                .unwrap_or_default();
            assert!(h.contains("unsigned integers"), "unexpected help for {m}: {h}");
        }

        let h_isqrt = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `isqrt` found for type `f64`")
            .unwrap_or_default();
        assert!(h_isqrt.contains(".sqrt()"), "unexpected help: {h_isqrt}");
    }

    #[test]
    fn test_wave20_ascii_sign_and_div_floor_help() {
        let h_str = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `is_ascii_digit` found for type `str`")
            .unwrap_or_default();
        assert!(h_str.contains("str_byte(s, i)"), "unexpected help: {h_str}");

        let h_char = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `to_ascii_lowercase` found for type `char`")
            .unwrap_or_default();
        assert!(h_char.contains("b'a'") && h_char.contains("as u8"), "unexpected help: {h_char}");

        let h_pos = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `is_positive` found for type `u64`")
            .unwrap_or_default();
        assert!(h_pos.contains("never negative") && h_pos.contains("x > 0"), "unexpected help: {h_pos}");

        let h_neg = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `is_negative` found for type `usize`")
            .unwrap_or_default();
        assert!(h_neg.contains("never negative"), "unexpected help: {h_neg}");

        let h_floor = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `div_floor` found for type `u64`")
            .unwrap_or_default();
        assert!(h_floor.contains("use `/` directly"), "unexpected help: {h_floor}");
    }

    #[test]
    fn test_wave21_ascii_part2_and_float_pow_hints() {
        for m in [
            "is_ascii_hexdigit",
            "is_ascii_lowercase",
            "is_ascii_uppercase",
            "is_ascii_punctuation",
            "is_ascii_control",
            "is_ascii_graphic",
            "eq_ignore_ascii_case",
        ] {
            let h_s = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `str`"))
                .unwrap_or_default();
            assert!(h_s.contains("str_byte(s, i)"), "unexpected str help for {m}: {h_s}");
            let h_c = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `char`"))
                .unwrap_or_default();
            assert!(h_c.contains("as u8"), "unexpected char help for {m}: {h_c}");
        }

        for m in ["wrapping_pow", "saturating_pow"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `f64`"))
                .unwrap_or_default();
            assert!(h.contains(".pow()") && h.contains(".powf()"), "unexpected help for {m}: {h}");
        }
        for m in ["unbounded_shl", "unbounded_shr"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `f32`"))
                .unwrap_or_default();
            assert!(h.contains("integer-only"), "unexpected help for {m}: {h}");
        }
    }

    #[test]
    fn test_wave22_float_bit_methods_and_int_powi_hints() {
        let h_ilog = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `ilog` found for type `f64`")
            .unwrap_or_default();
        assert!(h_ilog.contains(".log(base)") && h_ilog.contains(".log2()") && h_ilog.contains(".log10()"), "unexpected help: {h_ilog}");

        for m in ["count_zeros", "leading_ones", "trailing_ones", "is_even", "is_odd"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `f32`"))
                .unwrap_or_default();
            assert!(h.contains("integer-only"), "unexpected help for {m}: {h}");
        }

        for ty in ["i64", "u64", "usize"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `powi` found for type `{ty}`"))
                .unwrap_or_default();
            assert!(h.contains(".wrapping_pow()") && h.contains(".saturating_pow()"), "unexpected help for {ty}: {h}");
        }
    }

    #[test]
    fn test_wave23_hints() {
        for m in ["wrapping_div", "wrapping_rem"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `f64`"))
                .unwrap_or_default();
            assert!(h.contains("integer-only"), "unexpected help for {m}: {h}");
        }

        let h_sig = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `signum` found for type `u64`")
            .unwrap_or_default();
        assert!(h_sig.contains("never negative"), "unexpected help: {h_sig}");

        for ty in ["i64", "f64"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `bit_width` found for type `{ty}`"))
                .unwrap_or_default();
            assert!(h.contains("unsigned integers"), "unexpected help for {ty}: {h}");
        }

        for m in ["min_num", "max_num", "minimum", "maximum"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `i64`"))
                .unwrap_or_default();
            assert!(h.contains(".min()") && h.contains(".max()"), "unexpected help for {m}: {h}");
        }
    }

    #[test]
    fn test_wave24_hints() {
        let h_rem_u = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `rem_floor` found for type `u64`")
            .unwrap_or_default();
        assert!(h_rem_u.contains("use `%` directly"), "unexpected help: {h_rem_u}");

        let h_rem_f = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `rem_floor` found for type `f64`")
            .unwrap_or_default();
        assert!(h_rem_f.contains("integer-only"), "unexpected help: {h_rem_f}");

        for m in ["strict_add", "strict_sub", "strict_mul"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `f64`"))
                .unwrap_or_default();
            assert!(h.contains("integer-only"), "unexpected help for {m}: {h}");
        }

        let h_zero = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `is_zero` found for type `bool`")
            .unwrap_or_default();
        assert!(h_zero.contains("integers and floating-point"), "unexpected help: {h_zero}");
    }

    #[test]
    fn test_wave25_hints() {
        for m in ["strict_div", "strict_rem", "strict_shl", "strict_shr", "strict_neg"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `f64`"))
                .unwrap_or_default();
            assert!(h.contains("integer-only"), "unexpected help for {m}: {h}");
        }

        let h_uneg = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `strict_neg` found for type `u64`")
            .unwrap_or_default();
        assert!(h_uneg.contains("cannot be negated"), "unexpected help: {h_uneg}");

        let h_sq = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `square` found for type `i64`")
            .unwrap_or_default();
        assert!(h_sq.contains("x * x"), "unexpected help: {h_sq}");

        for m in ["lerp", "inv_sqrt"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `i64`"))
                .unwrap_or_default();
            assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}: {h}");
        }
    }

    #[test]
    fn test_wave26_hints() {
        for m in ["wrapping_add_signed", "saturating_add_signed"] {
            for ty in ["i64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("unsigned integers"), "unexpected help for {m}/{ty}: {h}");
            }
        }

        let h_one = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `is_one` found for type `f64`")
            .unwrap_or_default();
        assert!(h_one.contains("x == 1.0"), "unexpected help: {h_one}");

        let h_cube = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `cube` found for type `i64`")
            .unwrap_or_default();
        assert!(h_cube.contains("x * x * x"), "unexpected help: {h_cube}");

        let h_c01 = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `clamp_01` found for type `i32`")
            .unwrap_or_default();
        assert!(h_c01.contains(".clamp(0, 1)"), "unexpected help: {h_c01}");
    }

    #[test]
    fn test_wave27_hints() {
        for m in ["wrapping_sub_signed", "saturating_sub_signed"] {
            for ty in ["i64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("unsigned integers"), "unexpected help for {m}/{ty}: {h}");
            }
        }

        for m in ["wrapping_div_euclid", "wrapping_rem_euclid"] {
            for ty in ["u64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("signed integers"), "unexpected help for {m}/{ty}: {h}");
            }
        }

        for m in ["smoothstep", "inv_lerp"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `i64`"))
                .unwrap_or_default();
            assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}: {h}");
        }
    }

    #[test]
    fn test_wave28_hints() {
        for m in ["is_aligned_to", "align_down", "align_up"] {
            for ty in ["i64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(
                    h.contains("unsigned integers") && h.contains("power-of-two"),
                    "unexpected help for {m}/{ty}: {h}"
                );
            }
        }

        for m in ["sq_diff", "remap"] {
            for ty in ["i64", "u32"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(
                    h.contains("float-only") && h.contains("as f64"),
                    "unexpected help for {m}/{ty}: {h}"
                );
            }
        }
    }

    #[test]
    fn test_wave29_hints() {
        for m in ["strict_div_euclid", "strict_rem_euclid", "saturating_div_euclid"] {
            for ty in ["u64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("signed integers"), "unexpected help for {m}/{ty}: {h}");
            }
        }

        let h_sat = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `saturate` found for type `i64`")
            .unwrap_or_default();
        assert!(h_sat.contains(".clamp(0, 1)") && h_sat.contains("as f64"), "unexpected help: {h_sat}");

        let h_fp = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `fract_pos` found for type `u32`")
            .unwrap_or_default();
        assert!(h_fp.contains("float-only") && h_fp.contains("as f64"), "unexpected help: {h_fp}");
    }

    #[test]
    fn test_wave30_hints() {
        let h_au = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `strict_abs` found for type `u64`")
            .unwrap_or_default();
        assert!(h_au.contains("non-negative"), "unexpected help: {h_au}");

        let h_af = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `strict_abs` found for type `f64`")
            .unwrap_or_default();
        assert!(h_af.contains(".abs()"), "unexpected help: {h_af}");

        for ty in ["u64", "f64"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `saturating_rem_euclid` found for type `{ty}`"))
                .unwrap_or_default();
            assert!(h.contains("signed integers"), "unexpected help for {ty}: {h}");
        }

        for m in ["step", "wrap_01"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `i64`"))
                .unwrap_or_default();
            assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}: {h}");
        }
    }

    #[test]
    fn test_wave31_hints() {
        for ty in ["i64", "f64"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `prev_power_of_two` found for type `{ty}`"))
                .unwrap_or_default();
            assert!(h.contains("unsigned integers"), "unexpected help for {ty}: {h}");
        }

        for m in ["wrapping_abs", "saturating_abs"] {
            let h_u = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `u64`"))
                .unwrap_or_default();
            assert!(h_u.contains("non-negative"), "unexpected help for {m}: {h_u}");
            let h_f = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `f64`"))
                .unwrap_or_default();
            assert!(h_f.contains(".abs()"), "unexpected help for {m}: {h_f}");
        }

        let h_sm = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `smootherstep` found for type `i64`")
            .unwrap_or_default();
        assert!(h_sm.contains("float-only") && h_sm.contains("as f64"), "unexpected help: {h_sm}");

        let h_ae = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `approx_eq` found for type `u32`")
            .unwrap_or_default();
        assert!(h_ae.contains("`==`") && h_ae.contains(".abs_diff()"), "unexpected help: {h_ae}");
    }

    #[test]
    fn test_wave32_hints() {
        for m in ["strict_div_floor", "strict_rem_floor", "saturating_div_floor"] {
            for ty in ["u64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("signed integers"), "unexpected help for {m}/{ty}: {h}");
            }
        }

        let h_az = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `approx_zero` found for type `i64`")
            .unwrap_or_default();
        assert!(h_az.contains(".is_zero()") && h_az.contains("as f64"), "unexpected help: {h_az}");

        let h_sb = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `sign_bit` found for type `i32`")
            .unwrap_or_default();
        assert!(h_sb.contains(".is_negative()") && h_sb.contains("as f64"), "unexpected help: {h_sb}");
    }

    #[test]
    fn test_wave33_hints() {
        for m in ["wrapping_div_floor", "wrapping_rem_floor", "saturating_rem_floor"] {
            for ty in ["u64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("signed integers"), "unexpected help for {m}/{ty}: {h}");
            }
        }

        let h_pulse = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `pulse` found for type `i64`")
            .unwrap_or_default();
        assert!(h_pulse.contains("float-only") && h_pulse.contains("as f64"), "unexpected help: {h_pulse}");

        let h_zero_str = suggest_hir_fix("E_UNKNOWN_METHOD", "no method `is_zero` found for type `str`")
            .unwrap_or_default();
        assert!(h_zero_str.contains("integers and floating-point"), "unexpected help: {h_zero_str}");
    }

    #[test]
    fn test_wave34_hints() {
        for m in ["strict_div_ceil", "wrapping_div_ceil", "saturating_div_ceil"] {
            for ty in ["u64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(
                    h.contains("signed integers") && h.contains(".div_ceil()") && h.contains(".ceil()"),
                    "unexpected help for {m}/{ty}: {h}"
                );
            }
        }

        for m in ["lerp_clamped", "clamp_sym"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `i64`"))
                .unwrap_or_default();
            assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}: {h}");
        }
    }

    #[test]
    fn test_wave35_hints() {
        for m in ["strict_rem_ceil", "wrapping_rem_ceil", "saturating_rem_ceil"] {
            for ty in ["u64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(
                    h.contains("signed integers") && h.contains("`%`") && h.contains(".rem_euclid()"),
                    "unexpected help for {m}/{ty}: {h}"
                );
            }
        }

        for m in ["inv_lerp_clamped", "fade"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `i64`"))
                .unwrap_or_default();
            assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}: {h}");
        }
    }

    #[test]
    fn test_wave36_hints() {
        for m in ["strict_add_signed", "strict_sub_signed"] {
            for ty in ["i64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(
                    h.contains("unsigned integers") && h.contains(".strict_add()") && h.contains("`+`/`-`"),
                    "unexpected help for {m}/{ty}: {h}"
                );
            }
        }

        for ty in ["i64", "u64"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `approx_ne` found for type `{ty}`"))
                .unwrap_or_default();
            assert!(h.contains("float-only") && h.contains("`!=`") && h.contains(".abs_diff()"), "unexpected help for approx_ne/{ty}: {h}");

            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `sign_nonzero` found for type `{ty}`"))
                .unwrap_or_default();
            assert!(h.contains("float-only") && h.contains(".signum()") && h.contains("as f64"), "unexpected help for sign_nonzero/{ty}: {h}");
        }
    }

    #[test]
    fn test_wave37_hints() {
        for m in [
            "wrapping_add_unsigned",
            "saturating_add_unsigned",
            "strict_add_unsigned",
        ] {
            for ty in ["u64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(
                    h.contains("signed integers") && h.contains(".strict_add()") && h.contains("`+`"),
                    "unexpected help for {m}/{ty}: {h}"
                );
            }
        }

        for m in ["rcp_safe", "wrap_range"] {
            for ty in ["i64", "u64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}/{ty}: {h}");
            }
        }
    }

    #[test]
    fn test_wave38_hints() {
        for m in [
            "wrapping_sub_unsigned",
            "saturating_sub_unsigned",
            "strict_sub_unsigned",
        ] {
            for ty in ["u64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(
                    h.contains("signed integers") && h.contains(".strict_sub()") && h.contains("`-`"),
                    "unexpected help for {m}/{ty}: {h}"
                );
            }
        }

        for m in ["move_towards", "ping_pong"] {
            for ty in ["i64", "u64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}/{ty}: {h}");
            }
        }
    }

    #[test]
    fn test_wave39_hints() {
        for ty in ["f32", "f64"] {
            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `strict_pow` found for type `{ty}`"))
                .unwrap_or_default();
            assert!(
                h.contains("integer-only") && h.contains(".powi()") && h.contains(".powf()"),
                "unexpected help for strict_pow/{ty}: {h}"
            );

            let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `midpoint_ceil` found for type `{ty}`"))
                .unwrap_or_default();
            assert!(
                h.contains("integer-only") && h.contains(".midpoint()"),
                "unexpected help for midpoint_ceil/{ty}: {h}"
            );
        }

        for m in ["snap", "hypot_sq"] {
            for ty in ["i64", "u64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}/{ty}: {h}");
            }
        }
    }

    #[test]
    fn test_wave40_hints() {
        for m in ["strict_next_power_of_two", "strict_next_multiple_of"] {
            for ty in ["i64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(
                    h.contains("unsigned integers") && h.contains("as usize"),
                    "unexpected help for {m}/{ty}: {h}"
                );
            }
        }

        for m in ["clamp_range", "cubic_hermite"] {
            for ty in ["i64", "u64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}/{ty}: {h}");
            }
        }
    }

    #[test]
    fn test_wave41_hints() {
        for m in ["strict_align_up", "wrapping_next_power_of_two"] {
            for ty in ["i64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(
                    h.contains("unsigned integers") && h.contains("as usize"),
                    "unexpected help for {m}/{ty}: {h}"
                );
            }
        }

        for m in ["is_whole", "smooth_min"] {
            for ty in ["i64", "u64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}/{ty}: {h}");
            }
        }
    }

    #[test]
    fn test_wave42_hints() {
        for m in ["wrapping_align_up", "wrapping_next_multiple_of"] {
            for ty in ["i64", "f64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(
                    h.contains("unsigned integers") && h.contains("as usize"),
                    "unexpected help for {m}/{ty}: {h}"
                );
            }
        }

        for m in ["smooth_max", "bias_schlick"] {
            for ty in ["i64", "u64"] {
                let h = suggest_hir_fix("E_UNKNOWN_METHOD", &format!("no method `{m}` found for type `{ty}`"))
                    .unwrap_or_default();
                assert!(h.contains("float-only") && h.contains("as f64"), "unexpected help for {m}/{ty}: {h}");
            }
        }
    }
}
