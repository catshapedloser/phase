use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use phase_ast::{
    Attr, BaseType, EnumDecl, FnDecl, Item, ItemBody, Param, Program, RefInner, StructDecl,
    TypeExpr,
};
use phase_lexer::tokenize;
use phase_parser::parse_program;
use serde::Serialize;

use crate::OutputFormat;

const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct WasmLintIssue {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub line: u32,
    pub col: u32,
    pub symbol: String,
    pub message: String,
    pub fix_it: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WasmLintReport {
    pub schema_version: u32,
    pub ok: bool,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub issue_count: usize,
    pub issues: Vec<WasmLintIssue>,
}

struct TypeIndex<'a> {
    structs: HashMap<&'a str, (&'a StructDecl, &'a [Attr], u32, u32)>,
    enums: HashMap<&'a str, (&'a EnumDecl, u32, u32)>,
    aliases: HashMap<&'a str, &'a TypeExpr>,
}

fn has_export_or_abi_attr(attrs: &[Attr]) -> bool {
    for attr in attrs {
        match attr.name.as_str() {
            "export" | "wasm_export" | "wasm" | "no_mangle" | "extern" | "ffi" | "c_abi"
            | "link_name" => return true,
            "abi" | "repr" => {
                // Any #abi(...) or #repr(C) marks an ABI boundary item.
                return true;
            }
            _ => {}
        }
    }
    false
}

fn is_exported_fn(item: &Item, fn_decl: &FnDecl) -> bool {
    if has_export_or_abi_attr(&item.attrs) {
        return true;
    }
    // Treat public functions as potential WASM/C ABI exports, except `main`.
    item.is_pub && fn_decl.sig.name != "main"
}

fn is_repr_or_export_struct(item: &Item) -> bool {
    has_export_or_abi_attr(&item.attrs)
}

fn is_owned_dynamic_name(name: &str) -> bool {
    matches!(
        name,
        "String"
            | "str"
            | "Vec"
            | "Bytes"
            | "ByteBuf"
            | "HashMap"
            | "BTreeMap"
            | "HashSet"
            | "BTreeSet"
            | "Box"
    )
}

fn is_buffer_name(name: &str) -> bool {
    matches!(
        name,
        "Vec" | "Bytes" | "ByteBuf" | "Buffer" | "Slice" | "MutSlice" | "String" | "str"
    )
}

fn base_name_of_path(path: &phase_ast::Path) -> &str {
    path.segments.last().map(|s| s.as_str()).unwrap_or("")
}

/// Checks whether a type directly or transitively contains `bool` or an `enum`.
/// Returns a short plain-English description of the offending part.
fn find_trap_risk_type(
    ty: &TypeExpr,
    index: &TypeIndex<'_>,
    visited: &mut HashSet<String>,
) -> Option<String> {
    match &ty.base {
        BaseType::Named { path, type_args } => {
            let name = base_name_of_path(path);
            if name == "bool" {
                return Some("bool".to_string());
            }
            if index.enums.contains_key(name) {
                return Some(format!("enum {name}"));
            }
            if let Some(alias_ty) = index.aliases.get(name) {
                if visited.insert(format!("alias:{name}")) {
                    let found = find_trap_risk_type(alias_ty, index, visited);
                    visited.remove(&format!("alias:{name}"));
                    if found.is_some() {
                        return found;
                    }
                }
            }
            if let Some((st, _, _, _)) = index.structs.get(name) {
                if visited.insert(format!("struct:{name}")) {
                    for f in &st.fields {
                        if let Some(inner) = find_trap_risk_type(&f.ty, index, visited) {
                            visited.remove(&format!("struct:{name}"));
                            return Some(format!("struct {name} (field '{}' has {inner})", f.name));
                        }
                    }
                    visited.remove(&format!("struct:{name}"));
                }
            }
            for arg in type_args {
                if let Some(inner) = find_trap_risk_type(arg, index, visited) {
                    return Some(inner);
                }
            }
            None
        }
        BaseType::Ref { inner, .. } => match inner.as_ref() {
            RefInner::Slice { elem, .. } => find_trap_risk_type(elem, index, visited),
            RefInner::Type(t) => find_trap_risk_type(t, index, visited),
        },
        BaseType::Ptr { inner, .. } => find_trap_risk_type(inner, index, visited),
        BaseType::Array { elem, .. } => find_trap_risk_type(elem, index, visited),
        BaseType::Tuple(elems) => {
            for e in elems {
                if let Some(inner) = find_trap_risk_type(e, index, visited) {
                    return Some(inner);
                }
            }
            None
        }
        BaseType::Tensor { elem, .. } => find_trap_risk_type(elem, index, visited),
        _ => None,
    }
}

/// Checks whether a parameter is a mutable slice or writable buffer view.
fn is_mut_slice_or_buffer_param(param: &Param) -> bool {
    match &param.ty.base {
        BaseType::Ref { is_mut: true, inner } => match inner.as_ref() {
            RefInner::Slice { .. } => true,
            RefInner::Type(t) => match &t.base {
                BaseType::Array { .. } => true,
                BaseType::Named { path, .. } => is_buffer_name(base_name_of_path(path)),
                _ => false,
            },
        },
        BaseType::Ptr { is_mut: true, .. } => true,
        BaseType::Ref { is_mut: false, inner } => {
            param.is_mut && matches!(inner.as_ref(), RefInner::Slice { .. })
        }
        _ => false,
    }
}

/// Checks whether a return type is an owned or dynamic string/collection handle.
fn find_owned_handle_return(
    ty: &TypeExpr,
    index: &TypeIndex<'_>,
    visited: &mut HashSet<String>,
) -> Option<String> {
    match &ty.base {
        BaseType::Named { path, .. } => {
            let name = base_name_of_path(path);
            if is_owned_dynamic_name(name) {
                return Some(name.to_string());
            }
            if let Some(alias_ty) = index.aliases.get(name) {
                if visited.insert(format!("alias:{name}")) {
                    let found = find_owned_handle_return(alias_ty, index, visited);
                    visited.remove(&format!("alias:{name}"));
                    return found;
                }
            }
            if let Some((st, _, _, _)) = index.structs.get(name) {
                if visited.insert(format!("struct:{name}")) {
                    for f in &st.fields {
                        if let Some(inner) = find_owned_handle_return(&f.ty, index, visited) {
                            visited.remove(&format!("struct:{name}"));
                            return Some(format!("struct {name} (field '{}' has {inner})", f.name));
                        }
                    }
                    visited.remove(&format!("struct:{name}"));
                }
            }
            None
        }
        BaseType::Tuple(elems) => {
            for e in elems {
                if let Some(inner) = find_owned_handle_return(e, index, visited) {
                    return Some(inner);
                }
            }
            None
        }
        _ => None,
    }
}

fn build_fix_for_trap_risk(detail: &str) -> String {
    if detail == "bool" {
        "Replace bool with u8 or i32 (0 = false, 1 = true) and validate the value inside the function."
            .to_string()
    } else if let Some(enum_name) = detail.strip_prefix("enum ") {
        format!(
            "Replace enum {enum_name} with a u32 or i32 number tag and check that it is in range before matching."
        )
    } else {
        format!(
            "Change the bool or enum field in {detail} to u8 or i32 and validate incoming values at the boundary."
        )
    }
}

pub fn lint_program(program: &Program) -> Vec<WasmLintIssue> {
    let mut index = TypeIndex {
        structs: HashMap::new(),
        enums: HashMap::new(),
        aliases: HashMap::new(),
    };

    for item in &program.items {
        match &item.body {
            ItemBody::Struct(st) => {
                index.structs.insert(
                    st.name.as_str(),
                    (st, item.attrs.as_slice(), item.span.line.max(1), item.span.col.max(1)),
                );
            }
            ItemBody::Enum(en) => {
                index.enums.insert(
                    en.name.as_str(),
                    (en, item.span.line.max(1), item.span.col.max(1)),
                );
            }
            ItemBody::TypeAlias { name, ty, .. } => {
                index.aliases.insert(name.as_str(), ty);
            }
            _ => {}
        }
    }

    let mut issues = Vec::new();

    // Check structs explicitly marked as C/WASM ABI types.
    for item in &program.items {
        if let ItemBody::Struct(st) = &item.body {
            if is_repr_or_export_struct(item) {
                for field in &st.fields {
                    let mut visited = HashSet::new();
                    visited.insert(format!("struct:{}", st.name));
                    if let Some(detail) = find_trap_risk_type(&field.ty, &index, &mut visited) {
                        issues.push(WasmLintIssue {
                            rule_id: "WASM-ABI-001",
                            severity: "error",
                            line: field.span.line.max(1),
                            col: field.span.col.max(1),
                            symbol: format!("{}.{}", st.name, field.name),
                            message: format!(
                                "ABI struct '{}' has field '{}' containing {}, which can trap on non-zeroed host memory.",
                                st.name, field.name, detail
                            ),
                            fix_it: format!(
                                "Change field '{}' in struct '{}' to u8 or i32 and validate incoming values before use.",
                                field.name, st.name
                            ),
                        });
                    }
                }
            }
        }
    }

    // Check exported functions.
    for item in &program.items {
        let ItemBody::Fn(fn_decl) = &item.body else {
            continue;
        };
        if !is_exported_fn(item, fn_decl) {
            continue;
        }
        let fn_name = &fn_decl.sig.name;
        let fn_line = fn_decl.sig.span.line.max(1);
        let fn_col = fn_decl.sig.span.col.max(1);

        // Rule (a): parameters and return type containing bool or enum.
        let mut mut_buf_params: Vec<&Param> = Vec::new();
        for param in &fn_decl.sig.params {
            let mut visited = HashSet::new();
            if let Some(detail) = find_trap_risk_type(&param.ty, &index, &mut visited) {
                issues.push(WasmLintIssue {
                    rule_id: "WASM-ABI-001",
                    severity: "error",
                    line: param.span.line.max(1),
                    col: param.span.col.max(1),
                    symbol: fn_name.clone(),
                    message: format!(
                        "Exported function '{}' takes parameter '{}' with {}, which can trap on non-zeroed host memory.",
                        fn_name, param.name, detail
                    ),
                    fix_it: build_fix_for_trap_risk(&detail),
                });
            }
            if is_mut_slice_or_buffer_param(param) {
                mut_buf_params.push(param);
            }
        }

        if let Some(ret_ty) = &fn_decl.sig.ret_type {
            let mut visited = HashSet::new();
            if let Some(detail) = find_trap_risk_type(ret_ty, &index, &mut visited) {
                issues.push(WasmLintIssue {
                    rule_id: "WASM-ABI-001",
                    severity: "error",
                    line: ret_ty.span.line.max(1),
                    col: ret_ty.span.col.max(1),
                    symbol: fn_name.clone(),
                    message: format!(
                        "Exported function '{}' returns {}, which can trap or carry invalid bits across the host boundary.",
                        fn_name, detail
                    ),
                    fix_it: build_fix_for_trap_risk(&detail),
                });
            }

            // Rule (c): returning owned/dynamic string or collection handle.
            let mut owned_visited = HashSet::new();
            if let Some(handle) = find_owned_handle_return(ret_ty, &index, &mut owned_visited) {
                issues.push(WasmLintIssue {
                    rule_id: "WASM-ABI-003",
                    severity: "error",
                    line: ret_ty.span.line.max(1),
                    col: ret_ty.span.col.max(1),
                    symbol: fn_name.clone(),
                    message: format!(
                        "Exported function '{}' returns owned dynamic type {}, which cannot safely cross a raw WASM/C boundary without an explicit length and free rule.",
                        fn_name, handle
                    ),
                    fix_it: "Write output into a caller-provided buffer with a length return value, or return a plain numeric struct with (ptr, len).".to_string(),
                });
            }
        }

        // Rule (b): 2+ mutable slice/buffer parameters risk overlapping host writes.
        if mut_buf_params.len() >= 2 {
            let names: Vec<&str> = mut_buf_params.iter().map(|p| p.name.as_str()).collect();
            issues.push(WasmLintIssue {
                rule_id: "WASM-ABI-002",
                severity: "warning",
                line: fn_line,
                col: fn_col,
                symbol: fn_name.clone(),
                message: format!(
                    "Exported function '{}' takes {} writable slice/buffer parameters ({}), which may overlap across the host boundary and corrupt memory.",
                    fn_name,
                    mut_buf_params.len(),
                    names.join(", ")
                ),
                fix_it: "Pass a single writable buffer, or use read-only inputs with one output buffer, or pass explicit non-overlapping offsets checked at entry.".to_string(),
            });
        }
    }

    issues
}

pub fn lint_source(path_label: &str, src: &str) -> WasmLintReport {
    let toks = match tokenize(0, src) {
        Ok(t) => t,
        Err(e) => {
            return WasmLintReport {
                schema_version: SCHEMA_VERSION,
                ok: false,
                file: path_label.to_string(),
                error: Some(format!("syntax error while reading tokens: {e}")),
                issue_count: 0,
                issues: Vec::new(),
            };
        }
    };
    let program = match parse_program(&toks) {
        Ok(p) => p,
        Err(diags) => {
            let msg = diags
                .into_iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return WasmLintReport {
                schema_version: SCHEMA_VERSION,
                ok: false,
                file: path_label.to_string(),
                error: Some(format!("syntax error while parsing: {msg}")),
                issue_count: 0,
                issues: Vec::new(),
            };
        }
    };

    let issues = lint_program(&program);
    WasmLintReport {
        schema_version: SCHEMA_VERSION,
        ok: issues.is_empty(),
        file: path_label.to_string(),
        error: None,
        issue_count: issues.len(),
        issues,
    }
}

pub fn cmd_wasm_lint(file: &Path, format: OutputFormat) -> i32 {
    let file_label = file.display().to_string();
    let src = match fs::read_to_string(file) {
        Ok(s) => s,
        Err(e) => {
            let err_msg = format!("could not read '{file_label}': {e}");
            if format == OutputFormat::Json {
                let rep = WasmLintReport {
                    schema_version: SCHEMA_VERSION,
                    ok: false,
                    file: file_label,
                    error: Some(err_msg),
                    issue_count: 0,
                    issues: Vec::new(),
                };
                if let Ok(json) = serde_json::to_string_pretty(&rep) {
                    println!("{json}");
                }
            } else {
                eprintln!("error: {err_msg}");
            }
            return 2;
        }
    };

    let report = lint_source(&file_label, &src);
    if let Some(err_msg) = &report.error {
        if format == OutputFormat::Json {
            if let Ok(json) = serde_json::to_string_pretty(&report) {
                println!("{json}");
            }
        } else {
            eprintln!("error: {err_msg}");
        }
        return 2;
    }

    if format == OutputFormat::Json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("error: failed to format JSON report: {e}");
                return 2;
            }
        }
    } else if report.issues.is_empty() {
        println!("wasm-lint: 0 issues in {file_label}");
    } else {
        for issue in &report.issues {
            println!(
                "{}:{}:{}: [{}] {} ({})",
                report.file, issue.line, issue.col, issue.rule_id, issue.message, issue.severity
            );
            println!("  fix: {}", issue.fix_it);
        }
        println!(
            "wasm-lint: {} issue(s) found in {}",
            report.issue_count, report.file
        );
    }

    if report.issues.is_empty() { 0 } else { 1 }
}
