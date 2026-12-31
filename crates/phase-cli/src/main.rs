mod agent_spec;
mod bindgen;
mod blend;
mod evolve_cmd;
mod gpu_bridge;
mod guard_bridge;
mod lift;
mod lsp_cmd;
mod pkg_cmd;
mod migrate;
mod phase_back_bridge;
mod rt_cache;
mod scaffold;
mod skill;
mod std_loader;
mod wasm_lint;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Parser, Subcommand, ValueEnum};
use phase_agent::autotune::{AutotuneConfig, autotune_source};
use phase_agent::diagnostics::{
    apply_machine_applicable_fixes, check_source_json, check_source_json_with_hir,
    format_report_human, to_pretty_json,
};
use phase_agent::fmt::{format_program, format_source};
use phase_agent::patch::{
    DecodedPhpt, PatchOp, PatchRequest, PhptPatch, PhptSourcePatch, apply_patch, apply_phpt,
    apply_phpt_source, crc32c, decode_phpt_any, encode_phpt_patch, encode_phpt_source,
    resolve_graph_node_to_ast_id,
};
use phase_agent::verify::{verify_program, verify_program_checked};
use phase_agent::{BackendKind, ScheduleConfig};
use phase_ast::{
    Attr, BaseType, Block, CastType, ConstDim, ContractKind, ElseBranch, Expr, ExprKind, FnDecl,
    FnSig, Item, ItemBody, NodeId, Pattern, PatternKind, Program, RefInner, Stmt, TailStmt,
    TypeExpr, TypeParam, TypeParamKind, renumber_preorder,
};
use phase_codegen::{
    CompileOptions, DylibLinkMode, Target, compile_to_dylib_with_mode,
    compile_to_wasm, default_dylib_link_mode, emit_llvm_ir_with_exports, verify_nvptx64_ir,
};
use phase_graph::{NodeKind, ast_to_graph, ast_to_graph_with_hir, encode_binary, encode_json};
use phase_hir::{TypedHir, check_program, check_program_unchecked};
use phase_lexer::tokenize;
use phase_mir::{format_mir, lower_hir_to_mir, run_mem2reg, run_wuffs_bce, verify_mir};
use phase_parser::{parse_as_written, parse_program};
use phase_qasm::{
    EquivProofMethod, SimBackend, circuit_to_cudaq, circuits_to_openqasm3, estimate_resources,
    lower_program_to_circuits, optimize_circuit, synthesize_circuit_clifford_t_with_raw,
    validate_openqasm3, verify_circuit_equivalence,
};
use serde::{Deserialize, Serialize};

#[derive(Parser)]
#[command(name = "phasec", version, about = "The Phase compiler and its tools")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum WatchMode {
    Check,
    Verify,
    Test,
    Run,
}

impl WatchMode {
    fn as_str(self) -> &'static str {
        match self {
            WatchMode::Check => "check",
            WatchMode::Verify => "verify",
            WatchMode::Test => "test",
            WatchMode::Run => "run",
        }
    }
}

#[derive(Serialize)]
struct EmitIrReceipt {
    schema_version: u32,
    ok: bool,
    cmd: &'static str,
    file: String,
    out: String,
    target: String,
    opt_level: u8,
    dylib: bool,
    bytes: usize,
    idx_oob_count: usize,
    check_ms: f64,
    codegen_ms: f64,
    total_ms: f64,
}

#[derive(Serialize)]
struct BuildReceipt {
    schema_version: u32,
    ok: bool,
    cmd: &'static str,
    file: String,
    out: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    abi_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wit: Option<String>,
    target: String,
    opt_level: u8,
    dylib: bool,
    emit_obj: bool,
    bytes: u64,
    check_ms: f64,
    codegen_ms: f64,
    link_ms: f64,
    total_ms: f64,
}

const ABI_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AbiSchema {
    pub(crate) schema_version: u32,
    pub(crate) abi: String,
    pub(crate) link_mode: String,
    pub(crate) target: String,
    pub(crate) module: String,
    pub(crate) exported_functions: Vec<AbiExportedFunction>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AbiExportedFunction {
    pub(crate) name: String,
    pub(crate) c_symbol: String,
    pub(crate) params: Vec<AbiParam>,
    pub(crate) return_type: String,
    pub(crate) c_return_type: String,
    pub(crate) no_trap: bool,
    pub(crate) requires: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AbiParam {
    pub(crate) name: String,
    pub(crate) phase_type: String,
    pub(crate) c_type: String,
    pub(crate) kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) slice_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mutable: Option<bool>,
}

#[derive(Serialize)]
struct BlendBindingArtifact {
    target: String,
    path: String,
    bytes: u64,
}

#[derive(Serialize)]
struct BlendReceipt {
    schema_version: u32,
    ok: bool,
    cmd: &'static str,
    file: String,
    out_dir: String,
    module: String,
    link_mode: String,
    opt_level: u8,
    abi_json: String,
    wit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    dylib: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dylib_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wasm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wasm_bytes: Option<u64>,
    exported_functions: usize,
    bindings: Vec<BlendBindingArtifact>,
    total_ms: f64,
}

fn default_abi_json_path(out: &Path) -> PathBuf {
    match out.extension().and_then(|e| e.to_str()) {
        Some("dylib" | "so" | "dll" | "o" | "obj" | "wasm") => out.with_extension("abi.json"),
        _ => {
            let mut os = out.as_os_str().to_os_string();
            os.push(".abi.json");
            PathBuf::from(os)
        }
    }
}

fn sanitize_ascii_ident(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "module".to_string()
    } else {
        cleaned
    }
}

fn abi_module_name(file: &Path, prog: &Program) -> String {
    for item in &prog.items {
        if let ItemBody::Mod { name } = &item.body {
            return sanitize_ascii_ident(name);
        }
    }
    if file == Path::new("-") {
        return "stdin".to_string();
    }
    let stem = file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("module");
    sanitize_ascii_ident(stem)
}

fn has_abi_export_attr(attrs: &[Attr]) -> bool {
    attrs.iter().any(|a| {
        matches!(
            a.name.as_str(),
            "export"
                | "wasm_export"
                | "wasm"
                | "no_mangle"
                | "extern"
                | "ffi"
                | "c_abi"
                | "link_name"
                | "abi"
        )
    })
}

fn extract_abi_c_symbol(attrs: &[Attr], default_name: &str) -> String {
    for attr in attrs {
        if attr.name == "link_name" {
            if let Some(arg) = attr.args.first() {
                if let ExprKind::Literal(phase_ast::Literal::Str(ref s)) = arg.value.kind {
                    if !s.is_empty() {
                        return s.clone();
                    }
                }
            }
        }
    }
    default_name.to_string()
}

fn is_abi_exported_fn(item: &Item, fn_decl: &FnDecl, include_plugin_entry: bool) -> bool {
    let is_generic = fn_decl
        .sig
        .type_params
        .iter()
        .any(|tp| matches!(tp.kind, TypeParamKind::Type { .. }));
    if is_generic {
        return false;
    }
    if has_abi_export_attr(&item.attrs) {
        return true;
    }
    if include_plugin_entry && matches!(fn_decl.sig.name.as_str(), "phase_plugin_step" | "step") {
        return true;
    }
    item.is_pub && fn_decl.sig.name != "main"
}

// std_loader appends transitive library code after the original
// source. Only the user's declarations form the native interface.
fn native_exports(
    prog: &Program,
    raw_src: &str,
    target: Target,
    dylib: bool,
) -> Option<std::collections::HashSet<String>> {
    if target == Target::Nvptx64 {
        return None;
    }
    let mut names = std::collections::HashSet::new();
    for item in &prog.items {
        if item.span.start as usize >= raw_src.len() {
            continue;
        }
        // The graphics chip or the browser runs these. Nobody calls them in the module.
        if item.attrs.iter().any(|a| matches!(a.name.as_str(), "gpu" | "page")) && target.is_wasm32() {
            continue;
        }
        match &item.body {
            ItemBody::Fn(f) if f.sig.name == "main" || is_abi_exported_fn(item, f, dylib) => {
                names.insert(f.sig.name.clone());
            }
            ItemBody::QKernel(q) if item.is_pub || has_abi_export_attr(&item.attrs) => {
                names.insert(q.name.clone());
            }
            _ => {}
        }
    }
    // A page calls a module's `pub fn`s. A private `main` beside them is the same file's command
    // line, and keeping it would make the page supply printing, files and arguments.
    let private_main = prog.items.iter().any(|item| {
        !item.is_pub && matches!(&item.body, ItemBody::Fn(f) if f.sig.name == "main")
    });
    if target == Target::Wasm32 && private_main && names.len() > 1 {
        names.remove("main");
    }
    Some(names)
}

fn format_phase_type_expr(ty: &TypeExpr) -> String {
    match &ty.base {
        BaseType::Named { path, type_args } => {
            let base = path.as_joined();
            if type_args.is_empty() {
                base
            } else {
                let args: Vec<String> = type_args.iter().map(format_phase_type_expr).collect();
                format!("{base}<{}>", args.join(", "))
            }
        }
        BaseType::QBit => "qbit".to_string(),
        BaseType::QReg { .. } => "qreg".to_string(),
        BaseType::Tensor { elem, .. } => format!("tensor<{}>", format_phase_type_expr(elem)),
        BaseType::Mps { elem, .. } => format!("mps<{}>", format_phase_type_expr(elem)),
        BaseType::Ref { is_mut, inner } => {
            let m = if *is_mut { "mut " } else { "" };
            match inner.as_ref() {
                RefInner::Slice { elem, len } => {
                    if len.is_some() {
                        format!("&{m}[{}; _]", format_phase_type_expr(elem))
                    } else {
                        format!("&{m}[{}]", format_phase_type_expr(elem))
                    }
                }
                RefInner::Type(t) => format!("&{m}{}", format_phase_type_expr(t)),
            }
        }
        BaseType::Ptr { is_mut, inner } => {
            let kw = if *is_mut { "*mut" } else { "*const" };
            format!("{kw} {}", format_phase_type_expr(inner))
        }
        BaseType::Array { elem, .. } => format!("[{}]", format_phase_type_expr(elem)),
        BaseType::Unit => "void".to_string(),
        BaseType::Tuple(elems) => {
            if elems.is_empty() {
                "void".to_string()
            } else {
                let parts: Vec<String> = elems.iter().map(format_phase_type_expr).collect();
                format!("({})", parts.join(", "))
            }
        }
        BaseType::Fn { .. } => "fn".to_string(),
    }
}

fn phase_scalar_to_c_type(name: &str) -> Option<&'static str> {
    match name {
        "i8" => Some("int8_t"),
        "i16" => Some("int16_t"),
        "i32" => Some("int32_t"),
        "i64" => Some("int64_t"),
        "isize" => Some("intptr_t"),
        "u8" => Some("uint8_t"),
        "u16" => Some("uint16_t"),
        "u32" => Some("uint32_t"),
        "u64" => Some("uint64_t"),
        "usize" => Some("size_t"),
        "f32" => Some("float"),
        "f64" => Some("double"),
        "bool" => Some("bool"),
        "void" => Some("void"),
        _ => None,
    }
}

fn format_c_type_expr(ty: &TypeExpr) -> (String, &'static str) {
    match &ty.base {
        BaseType::Unit => ("void".to_string(), "void"),
        BaseType::Named { path, type_args } => {
            let name = path.segments.last().map(|s| s.as_str()).unwrap_or("void");
            if type_args.is_empty() {
                if let Some(c_ty) = phase_scalar_to_c_type(name) {
                    return (c_ty.to_string(), "scalar");
                }
                if matches!(name, "str" | "String") {
                    return ("const char*".to_string(), "opaque");
                }
                return (sanitize_ascii_ident(name), "struct");
            }
            ("void*".to_string(), "opaque")
        }
        BaseType::Ref { is_mut, inner } => match inner.as_ref() {
            RefInner::Slice { elem, .. } => {
                let (elem_c, _) = format_c_type_expr(elem);
                let ptr = if *is_mut {
                    format!("{elem_c}*")
                } else {
                    format!("const {elem_c}*")
                };
                (ptr, "ptr")
            }
            RefInner::Type(t) => {
                let (inner_c, _) = format_c_type_expr(t);
                let ptr = if *is_mut {
                    format!("{inner_c}*")
                } else {
                    format!("const {inner_c}*")
                };
                (ptr, "ptr")
            }
        },
        BaseType::Ptr { is_mut, inner } => {
            let (inner_c, _) = format_c_type_expr(inner);
            let ptr = if *is_mut {
                format!("{inner_c}*")
            } else {
                format!("const {inner_c}*")
            };
            (ptr, "ptr")
        }
        BaseType::Tensor { .. } | BaseType::Mps { .. } | BaseType::QReg { .. } => {
            ("void*".to_string(), "opaque")
        }
        BaseType::QBit => ("uint32_t".to_string(), "scalar"),
        BaseType::Array { elem, .. } => {
            let (elem_c, _) = format_c_type_expr(elem);
            (format!("{elem_c}*"), "ptr")
        }
        BaseType::Tuple(elems) => {
            if elems.is_empty() {
                ("void".to_string(), "void")
            } else {
                ("void*".to_string(), "opaque")
            }
        }
        BaseType::Fn { .. } => ("void*".to_string(), "opaque"),
    }
}

fn expand_abi_param(param: &phase_ast::Param, out: &mut Vec<AbiParam>) {
    if let BaseType::Ref { is_mut, inner } = &param.ty.base {
        if let RefInner::Slice { elem, len: None } = inner.as_ref() {
            let (elem_c, _) = format_c_type_expr(elem);
            let ptr_c = if *is_mut {
                format!("{elem_c}*")
            } else {
                format!("const {elem_c}*")
            };
            out.push(AbiParam {
                name: format!("{}_ptr", param.name),
                phase_type: format_phase_type_expr(&param.ty),
                c_type: ptr_c,
                kind: "slice_ptr".to_string(),
                slice_of: Some(param.name.clone()),
                mutable: Some(*is_mut),
            });
            out.push(AbiParam {
                name: format!("{}_len", param.name),
                phase_type: "usize".to_string(),
                c_type: "size_t".to_string(),
                kind: "slice_len".to_string(),
                slice_of: Some(param.name.clone()),
                mutable: None,
            });
            return;
        }
    }
    let (c_type, kind) = format_c_type_expr(&param.ty);
    let mutable = match &param.ty.base {
        BaseType::Ref { is_mut, .. } | BaseType::Ptr { is_mut, .. } => Some(*is_mut),
        _ => None,
    };
    out.push(AbiParam {
        name: param.name.clone(),
        phase_type: format_phase_type_expr(&param.ty),
        c_type,
        kind: kind.to_string(),
        slice_of: None,
        mutable,
    });
}

fn parse_ir_defined_fn_name(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if !trimmed.starts_with("define ") {
        return None;
    }
    let at_pos = trimmed.find('@')?;
    let rest = &trimmed[at_pos + 1..];
    let end = rest.find('(')?;
    let name = &rest[..end];
    if name.is_empty() { None } else { Some(name) }
}

fn extract_ir_called_symbols(line: &str) -> (Vec<String>, bool) {
    let mut symbols = Vec::new();
    let mut has_indirect = false;
    let trimmed = line.trim();
    if trimmed.starts_with(';') || !(trimmed.contains("call ") || trimmed.contains("invoke ")) {
        return (symbols, false);
    }
    let mut rest = trimmed;
    let mut found_direct = false;
    while let Some(pos) = rest.find('@') {
        let after = &rest[pos + 1..];
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$'))
            .unwrap_or(after.len());
        if end > 0 && after[end..].starts_with('(') {
            symbols.push(after[..end].to_string());
            found_direct = true;
        }
        rest = &after[end..];
    }
    if !found_direct {
        // Check for indirect call through a register (`call ... %fnptr(...)`)
        if let Some(call_pos) = trimmed.find("call ") {
            let after_call = &trimmed[call_pos + 5..];
            if after_call.contains('%') && after_call.contains('(') {
                has_indirect = true;
            }
        }
    }
    (symbols, has_indirect)
}

fn compute_ir_no_trap_map(ll_ir: &str) -> std::collections::BTreeMap<String, bool> {
    let mut defined: std::collections::BTreeMap<String, (bool, Vec<String>)> =
        std::collections::BTreeMap::new();
    let mut cur_fn: Option<String> = None;
    let mut cur_direct_trap = false;
    let mut cur_callees: Vec<String> = Vec::new();

    for line in ll_ir.lines() {
        if let Some(fn_name) = parse_ir_defined_fn_name(line) {
            if let Some(prev) = cur_fn.take() {
                defined.insert(prev, (cur_direct_trap, std::mem::take(&mut cur_callees)));
            }
            cur_fn = Some(fn_name.to_string());
            cur_direct_trap = false;
            cur_callees.clear();
            continue;
        }
        if cur_fn.is_some() {
            let trimmed = line.trim();
            if trimmed == "}" {
                if let Some(prev) = cur_fn.take() {
                    defined.insert(prev, (cur_direct_trap, std::mem::take(&mut cur_callees)));
                }
                cur_direct_trap = false;
                continue;
            }
            let (callees, has_indirect) = extract_ir_called_symbols(trimmed);
            if has_indirect {
                cur_direct_trap = true;
            }
            for sym in callees {
                if sym == "phase_trap" || sym == "llvm.trap" || sym == "llvm.ubsantrap" {
                    cur_direct_trap = true;
                } else {
                    cur_callees.push(sym);
                }
            }
        }
    }
    if let Some(prev) = cur_fn.take() {
        defined.insert(prev, (cur_direct_trap, cur_callees));
    }

    let mut may_trap: std::collections::BTreeMap<String, bool> = std::collections::BTreeMap::new();
    for (name, (direct_trap, callees)) in &defined {
        let ext_may_trap = callees.iter().any(|c| {
            !defined.contains_key(c) && !c.starts_with("llvm.")
        });
        may_trap.insert(name.clone(), *direct_trap || ext_may_trap);
    }

    loop {
        let mut changed = false;
        for (name, (_, callees)) in &defined {
            if *may_trap.get(name).unwrap_or(&true) {
                continue;
            }
            if callees
                .iter()
                .any(|c| defined.contains_key(c) && *may_trap.get(c).unwrap_or(&true))
            {
                may_trap.insert(name.clone(), true);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    may_trap
        .into_iter()
        .map(|(k, traps)| (k, !traps))
        .collect()
}

fn extract_requires_clauses(fn_decl: &FnDecl, src_for_spans: &str) -> Vec<String> {
    let mut reqs = Vec::new();
    for cl in &fn_decl.contracts {
        if cl.kind != ContractKind::Requires {
            continue;
        }
        let start = cl.expr.span.start as usize;
        let end = cl.expr.span.end as usize;
        if start < end && end <= src_for_spans.len() {
            if let Some(slice) = src_for_spans.get(start..end) {
                let normalized = slice.split_whitespace().collect::<Vec<_>>().join(" ");
                if !normalized.is_empty() {
                    reqs.push(normalized);
                }
            }
        }
    }
    reqs
}

fn encode_json_pure_ascii(raw_json: &str) -> String {
    let mut out = String::with_capacity(raw_json.len() + 1);
    for ch in raw_json.chars() {
        if ch == '\r' {
            continue;
        }
        if ch.is_ascii() {
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("\\u{:04x}", unit));
            }
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn build_abi_schema(
    file: &Path,
    raw_src: &str,
    resolved_prog: &Program,
    ll_ir: &str,
    target: Target,
    dylib: bool,
    link_mode: DylibLinkMode,
) -> AbiSchema {
    let raw_parsed = tokenize(0, raw_src)
        .ok()
        .and_then(|toks| parse_program(&toks).ok());
    let (prog_for_exports, span_src): (&Program, &str) = match raw_parsed.as_ref() {
        Some(p) => (p, raw_src),
        None => (resolved_prog, ""),
    };

    let no_trap_map = compute_ir_no_trap_map(ll_ir);
    let mut exported_functions = Vec::new();

    for item in &prog_for_exports.items {
        if let ItemBody::Fn(ref fn_decl) = item.body {
            if !is_abi_exported_fn(item, fn_decl, dylib) {
                continue;
            }
            let requested_sym = extract_abi_c_symbol(&item.attrs, &fn_decl.sig.name);
            let c_symbol = if no_trap_map.contains_key(&requested_sym) {
                requested_sym
            } else {
                fn_decl.sig.name.clone()
            };
            let mut params = Vec::new();
            for p in &fn_decl.sig.params {
                expand_abi_param(p, &mut params);
            }
            if fn_decl.sig.in_region.is_some() {
                params.push(AbiParam {
                    name: "__in_region".to_string(),
                    phase_type: "region".to_string(),
                    c_type: "void*".to_string(),
                    kind: "opaque".to_string(),
                    slice_of: None,
                    mutable: None,
                });
            }
            let (return_type, c_return_type) = match &fn_decl.sig.ret_type {
                Some(rt) => (format_phase_type_expr(rt), format_c_type_expr(rt).0),
                None => ("void".to_string(), "void".to_string()),
            };
            let no_trap = no_trap_map
                .get(&c_symbol)
                .or_else(|| no_trap_map.get(&fn_decl.sig.name))
                .copied()
                .unwrap_or(false);
            let requires = extract_requires_clauses(fn_decl, span_src);
            exported_functions.push(AbiExportedFunction {
                name: fn_decl.sig.name.clone(),
                c_symbol,
                params,
                return_type,
                c_return_type,
                no_trap,
                requires,
            });
        }
    }

    exported_functions.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.c_symbol.cmp(&b.c_symbol)));

    AbiSchema {
        schema_version: ABI_SCHEMA_VERSION,
        abi: "phase-flat-c-v1".to_string(),
        link_mode: link_mode.as_str().to_string(),
        target: target.triple().to_string(),
        module: abi_module_name(file, prog_for_exports),
        exported_functions,
    }
}

fn serialize_abi_schema(schema: &AbiSchema) -> Result<String, String> {
    let raw = serde_json::to_string_pretty(schema).map_err(|e| e.to_string())?;
    Ok(encode_json_pure_ascii(&raw))
}

#[derive(Serialize)]
struct RunReceipt {
    schema_version: u32,
    ok: bool,
    cmd: &'static str,
    file: String,
    opt_level: u8,
    exit_code: i32,
    stdout: String,
    stderr: String,
    check_ms: f64,
    codegen_ms: f64,
    link_ms: f64,
    run_ms: f64,
    total_ms: f64,
}

#[derive(Serialize)]
struct WatchCycleReceipt {
    schema_version: u32,
    cmd: &'static str,
    cycle: u64,
    mode: &'static str,
    file: String,
    ok: bool,
    elapsed_ms: f64,
    content_hash: String,
    error_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    witness_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discharged_contracts: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    files_checked: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    files_rechecked: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_hits: Option<usize>,
}

const WATCH_CACHE_SCHEMA_VERSION: u32 = 3;

/// Which phasec this is: a hash of its own program file. A saved "ok" only counts when the very
/// same compiler said it, so anything saved by another build is thrown away. `None` means the
/// program file can't be read, and then nothing is reused.
fn compiler_fingerprint() -> Option<&'static str> {
    static FINGERPRINT: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    FINGERPRINT
        .get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            let bytes = fs::read(exe).ok()?;
            Some(format!("{:016x}-{}", fnv1a_bytes(&bytes), bytes.len()))
        })
        .as_deref()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WatchStdDep {
    path: String,
    content_hash: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct WatchFileCacheEntry {
    file_hash: u64,
    #[serde(default)]
    std_deps: Vec<WatchStdDep>,
    #[serde(default)]
    std_load_failed: bool,
    verified: bool,
    ok: bool,
    error_count: usize,
    first_error: Option<String>,
    discharged_contracts: usize,
    witness_sha256: Option<String>,
    #[serde(skip_serializing, default)]
    human_failure: Option<String>,
}

fn snapshot_std_deps(paths: &[PathBuf]) -> Vec<WatchStdDep> {
    paths
        .iter()
        .map(|p| WatchStdDep {
            path: p.to_string_lossy().into_owned(),
            content_hash: fs::read(p).ok().map(|b| fnv1a_bytes(&b)),
        })
        .collect()
}

fn std_deps_unchanged(deps: &[WatchStdDep]) -> bool {
    for dep in deps {
        let current = fs::read(&dep.path).ok().map(|b| fnv1a_bytes(&b));
        if current != dep.content_hash {
            return false;
        }
    }
    true
}

/// Per file check and verify answers, kept between runs of `phasec watch`. Test results are never
/// kept: a test can read any file, the clock or the network, so an old pass proves nothing.
#[derive(Clone, Default, Serialize, Deserialize)]
struct PersistedWatchCache {
    schema_version: u32,
    #[serde(default)]
    compiler: String,
    #[serde(default)]
    entries: std::collections::BTreeMap<String, WatchFileCacheEntry>,
}

type WatchFileCache = std::collections::HashMap<PathBuf, WatchFileCacheEntry>;

fn watch_cache_path(root: &Path) -> PathBuf {
    root.join(".phase").join("watch_cache.json")
}

fn watch_cache_key(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

fn load_watch_cache(root: &Path, compiler: Option<&str>) -> WatchFileCache {
    let Some(compiler) = compiler else {
        return WatchFileCache::new();
    };
    let Some(saved) = fs::read(watch_cache_path(root))
        .ok()
        .and_then(|raw| serde_json::from_slice::<PersistedWatchCache>(&raw).ok())
        .filter(|c| c.schema_version == WATCH_CACHE_SCHEMA_VERSION && c.compiler == compiler)
    else {
        return WatchFileCache::new();
    };
    // `join` keeps a key that is already a full path as it is.
    saved
        .entries
        .into_iter()
        .map(|(k, v)| (root.join(k), v))
        .collect()
}

fn save_watch_cache(root: &Path, compiler: Option<&str>, cache: &WatchFileCache) {
    let Some(compiler) = compiler else {
        return;
    };
    let cp = watch_cache_path(root);
    if let Some(parent) = cp.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    let payload = PersistedWatchCache {
        schema_version: WATCH_CACHE_SCHEMA_VERSION,
        compiler: compiler.to_string(),
        entries: cache
            .iter()
            .map(|(k, v)| (watch_cache_key(root, k), v.clone()))
            .collect(),
    };
    let bytes = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(_) => return,
    };
    let tmp = cp.with_file_name(format!("watch_cache.json.tmp.{}", std::process::id()));
    if fs::write(&tmp, bytes).is_ok() {
        let _ = fs::rename(&tmp, &cp);
    }
}

struct DirWatchCachedSummary {
    ok: bool,
    error_count: usize,
    first_error: Option<String>,
    total_discharged: usize,
    witness_hash: u64,
    any_verify: bool,
    human_failures: Vec<String>,
    files_rechecked: usize,
    cache_hits: usize,
    pruned_entries: usize,
}

fn run_dir_watch_check_verify_cached(
    ph_files: &[PathBuf],
    do_verify: bool,
    want_text_failures: bool,
    cache: &mut std::collections::HashMap<PathBuf, WatchFileCacheEntry>,
) -> Result<DirWatchCachedSummary, String> {
    let active: std::collections::HashSet<&PathBuf> = ph_files.iter().collect();
    let before_len = cache.len();
    cache.retain(|k, _| active.contains(k));
    let pruned_entries = before_len.saturating_sub(cache.len());

    let mut summary = DirWatchCachedSummary {
        ok: true,
        error_count: 0,
        first_error: None,
        total_discharged: 0,
        witness_hash: 0xcbf29ce484222325,
        any_verify: false,
        human_failures: Vec::new(),
        files_rechecked: 0,
        cache_hits: 0,
        pruned_entries,
    };

    for pf in ph_files {
        let bytes = fs::read(pf)
            .map_err(|e| format!("failed to read `{}`: {e}", pf.display()))?;
        let file_hash = fnv1a_bytes(&bytes);
        let entry = match cache.get(pf) {
            Some(existing)
                if existing.file_hash == file_hash
                    && !existing.std_load_failed
                    && std_deps_unchanged(&existing.std_deps)
                    && (existing.verified == do_verify || (!do_verify && existing.verified))
                    && (!want_text_failures || existing.ok || existing.human_failure.is_some()) =>
            {
                summary.cache_hits += 1;
                existing.clone()
            }
            _ => {
                summary.files_rechecked += 1;
                let file_src = String::from_utf8_lossy(&bytes).into_owned();
                let mut next = WatchFileCacheEntry {
                    file_hash,
                    std_deps: Vec::new(),
                    std_load_failed: false,
                    verified: false,
                    ok: true,
                    error_count: 0,
                    first_error: None,
                    discharged_contracts: 0,
                    witness_sha256: None,
                    human_failure: None,
                };
                match std_loader::resolve_std_source_with_deps(Some(pf), &file_src) {
                    Err(e) => {
                        next.std_load_failed = true;
                        next.ok = false;
                        next.error_count = 1;
                        next.first_error = Some(format!("{}: {e}", pf.display()));
                        if want_text_failures {
                            next.human_failure = Some(format!("error: {}: {e}\n", pf.display()));
                        }
                    }
                    Ok(resolved_std) => {
                        next.std_deps = snapshot_std_deps(&resolved_std.std_deps);
                        let resolved = resolved_std.source;
                        let rep = check_source_json(0, &pf.display().to_string(), &resolved);
                        if !rep.ok {
                            next.ok = false;
                            next.error_count = rep.diagnostics.len();
                            next.first_error = rep
                                .diagnostics
                                .first()
                                .map(|d| format!("{}: {}: {}", pf.display(), d.code, d.message));
                            if want_text_failures {
                                next.human_failure = Some(format_report_human(&rep, &resolved));
                            }
                        } else if do_verify {
                            next.verified = true;
                            match verify_program(&resolved) {
                                Ok(vrep) => {
                                    next.discharged_contracts = vrep.discharged_contracts.len();
                                    next.witness_sha256 = Some(vrep.witness_sha256.clone());
                                    if !vrep.ok {
                                        next.ok = false;
                                        next.error_count = vrep.unproven_contracts.len();
                                        next.first_error = vrep
                                            .unproven_contracts
                                            .first()
                                            .map(|c| {
                                                format!(
                                                    "{}: [{}] {}: {}",
                                                    pf.display(),
                                                    c.fn_name,
                                                    c.kind,
                                                    c.description
                                                )
                                            })
                                            .or_else(|| {
                                                Some(format!("{}: one or more contracts unproven", pf.display()))
                                            });
                                    }
                                }
                                Err(e) => {
                                    next.ok = false;
                                    next.error_count = 1;
                                    next.first_error = Some(format!("{}: {e}", pf.display()));
                                }
                            }
                        }
                    }
                }
                cache.insert(pf.clone(), next.clone());
                next
            }
        };

        if !entry.ok {
            summary.ok = false;
            summary.error_count += entry.error_count;
            if summary.first_error.is_none() {
                summary.first_error = entry.first_error;
            }
            if want_text_failures {
                if let Some(hf) = entry.human_failure {
                    summary.human_failures.push(hf);
                }
            }
        }
        if do_verify && entry.verified {
            summary.any_verify = true;
            summary.total_discharged += entry.discharged_contracts;
            if let Some(w) = entry.witness_sha256.as_deref() {
                summary.witness_hash = fnv1a_update(summary.witness_hash, w.as_bytes());
            }
        }
    }

    Ok(summary)
}

/// Puts the new text in place in one step, so a full disk or a crash never leaves half a file.
fn replace_file(path: &Path, text: &str) -> std::io::Result<()> {
    // A link stays a link: the file it points to changes.
    let path = fs::canonicalize(path)?;
    let allowed = fs::metadata(&path)?.permissions();
    if allowed.readonly() {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "this file may only be read"));
    }
    let mut new = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    std::io::Write::write_all(&mut new, text.as_bytes())?;
    new.as_file().set_permissions(allowed)?;
    new.as_file().sync_all()?;
    new.persist(&path)?;
    Ok(())
}

fn read_source_arg(file: &Path) -> Result<(String, String), String> {
    if file == Path::new("-") {
        use std::io::Read;
        let mut src = String::new();
        std::io::stdin()
            .read_to_string(&mut src)
            .map_err(|e| format!("failed to read `<stdin>`: {e}"))?;
        Ok(("<stdin>".to_string(), src))
    } else {
        let src = fs::read_to_string(file)
            .map_err(|e| format!("failed to read `{}`: {e}", file.display()))?;
        Ok((file.display().to_string(), src))
    }
}

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn fnv1a_update(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn is_ignored_watch_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "node_modules" | ".phase" | "progress" | "__pycache__"
    )
}

fn collect_ph_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory `{}`: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to read entry in `{}`: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        let ft = entry
            .file_type()
            .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
        if ft.is_dir() {
            if !is_ignored_watch_dir(&name) {
                collect_ph_files_recursive(&path, out)?;
            }
        } else if ft.is_file() && path.extension().and_then(|s| s.to_str()) == Some("ph") {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
fn hash_ph_files(root: &Path, files: &[PathBuf]) -> Result<u64, String> {
    hash_ph_files_with_std(root, files, &[])
}

fn hash_ph_files_with_std(
    root: &Path,
    files: &[PathBuf],
    std_files: &[PathBuf],
) -> Result<u64, String> {
    let mut h: u64 = 0xcbf29ce484222325;
    for f in files {
        let rel = f.strip_prefix(root).unwrap_or(f);
        h = fnv1a_update(h, rel.to_string_lossy().as_bytes());
        h = fnv1a_update(h, &[0u8]);
        let bytes = fs::read(f)
            .map_err(|e| format!("failed to read `{}`: {e}", f.display()))?;
        h = fnv1a_update(h, &bytes);
        h = fnv1a_update(h, &[0xffu8]);
    }
    if !std_files.is_empty() {
        h = fnv1a_update(h, b"__std__");
        for sf in std_files {
            h = fnv1a_update(h, sf.to_string_lossy().as_bytes());
            h = fnv1a_update(h, &[0u8]);
            if let Ok(bytes) = fs::read(sf) {
                h = fnv1a_update(h, &bytes);
            }
            h = fnv1a_update(h, &[0xfeu8]);
        }
    }
    Ok(h)
}

fn hash_single_file_with_std(bytes: &[u8], std_files: &[PathBuf]) -> u64 {
    let mut h = fnv1a_bytes(bytes);
    if !std_files.is_empty() {
        h = fnv1a_update(h, b"__std__");
        for sf in std_files {
            h = fnv1a_update(h, sf.to_string_lossy().as_bytes());
            h = fnv1a_update(h, &[0u8]);
            if let Ok(sb) = fs::read(sf) {
                h = fnv1a_update(h, &sb);
            }
            h = fnv1a_update(h, &[0xfeu8]);
        }
    }
    h
}

fn emit_json_check_failure(file: &Path, src: &str) -> Result<i32, String> {
    let rep = check_source_json(0, &file.display().to_string(), src);
    let json = to_pretty_json(&rep).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(1)
}

#[cfg(test)]
fn load_and_check_str_timed(src: &str) -> Result<(Program, TypedHir, f64), String> {
    load_and_check_str_timed_with_path(None, src)
}

fn load_and_check_str_timed_with_path(
    path: Option<&Path>,
    src: &str,
) -> Result<(Program, TypedHir, f64), String> {
    let t0 = std::time::Instant::now();
    let resolved = std_loader::resolve_std_source(path, src)?;
    let toks = tokenize(0, &resolved).map_err(|e| format!("lex error: {e}"))?;
    let prog = parse_program(&toks).map_err(|diags| {
        diags
            .into_iter()
            .map(|d| d.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    let hir = check_program(&prog).map_err(|diags| {
        diags
            .into_iter()
            .map(|d| d.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    Ok((prog, hir, t0.elapsed().as_secs_f64() * 1e3))
}

#[derive(Clone, Copy, ValueEnum)]
enum GraphFormat {
    Json,
    Phir,
}

#[derive(Clone, Copy, ValueEnum)]
enum QasmEmitFormat {
    Qasm,
    Cudaq,
}

#[derive(Subcommand)]
enum Cmd {
    /// Lex, parse, and type/linearity/region check a .ph file
    Check {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Apply all machine-applicable one-shot fix-it patches in place and re-check
        #[arg(long)]
        fix: bool,
        /// Require the pure-Phase `phase_guard` binary to verify `requires` and `lin` paths
        #[arg(long)]
        guard: bool,
    },
    /// Deterministically format a .ph file (idempotent AST & Graph IR invariant)
    Fmt {
        file: PathBuf,
        #[arg(long, conflicts_with = "write")]
        check: bool,
        #[arg(long, conflicts_with = "check")]
        write: bool,
        #[arg(short = 'o', long, conflicts_with_all = ["check", "write"])]
        out: Option<PathBuf>,
    },
    /// Apply a JSON AST/HIR patch or binary PHPT patch to a .ph file
    Patch {
        #[arg(value_name = "FILE", required_unless_present = "input")]
        file: Option<PathBuf>,
        #[arg(long = "input", conflicts_with = "file")]
        input: Option<PathBuf>,
        #[arg(long)]
        patch: PathBuf,
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        #[arg(long = "emit-phpt")]
        emit_phpt: Option<PathBuf>,
    },
    /// Inspect AST/HIR nodes, contracts, attributes, and types using unified preorder NodeIds
    Query {
        file: PathBuf,
        #[arg(long)]
        node: Option<u32>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
    },
    /// Statically verify contracts, elided bounds checks, and SHA-256 witnesses
    Verify {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Run live native Apple silicon PGO superoptimization via Contextual LinTS + PHPT rollback
    Autotune {
        file: PathBuf,
        #[arg(long, default_value_t = 6)]
        iters: usize,
        #[arg(long, default_value_t = 5)]
        runs: usize,
        #[arg(long = "target-fn")]
        target_fn: Option<String>,
        #[arg(long = "no-gpu")]
        no_gpu: bool,
        #[arg(long = "no-fast-math")]
        no_fast_math: bool,
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Emit Dual-Representation Graph IR (.json or binary .phir)
    EmitGraph {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = GraphFormat::Json)]
        format: GraphFormat,
        #[arg(short = 'o', long)]
        out: PathBuf,
    },
    /// Emit canonical SSA/CFG Micro-MIR text representation
    EmitMir {
        file: PathBuf,
        #[arg(long)]
        opt: bool,
        /// Give the list of a program that `check` refuses too, and print what is wrong with it
        #[arg(long)]
        unchecked: bool,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Emit LLVM IR (.ll) for a target
    EmitIr {
        file: PathBuf,
        #[arg(long, default_value = "native")]
        target: String,
        #[arg(long = "opt-level", default_value_t = 2, value_parser = clap::value_parser!(u8).range(0..=3))]
        opt_level: u8,
        #[arg(long)]
        dylib: bool,
        #[arg(short = 'o', long)]
        out: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Compile a .ph file to native executable, object file, or self-contained .dylib via clang
    Build {
        file: PathBuf,
        #[arg(short = 'o', long)]
        out: PathBuf,
        #[arg(long, default_value = "native")]
        target: String,
        #[arg(long)]
        sanitize: bool,
        #[arg(long = "opt-level", default_value_t = 2, value_parser = clap::value_parser!(u8).range(0..=3))]
        opt_level: u8,
        /// Make the smallest file instead of the fastest one
        #[arg(long, conflicts_with = "opt_level")]
        small: bool,
        /// Keep every check the compiler has a proof for, and stop with the line if one was needed after all
        #[arg(long = "test-proofs")]
        test_proofs: bool,
        #[arg(long, conflicts_with = "dylib")]
        emit_obj: bool,
        #[arg(long, conflicts_with = "emit_obj")]
        dylib: bool,
        /// Link `--dylib` against a Phase host binary's exported runtime tables (requires `--dylib`)
        #[arg(long = "host-plugin", requires = "dylib")]
        host_plugin: bool,
        /// Emit deterministic ABI schema JSON to this path (defaults to `<out>.abi.json` with `--dylib`)
        #[arg(long = "emit-abi")]
        emit_abi: Option<PathBuf>,
        /// Emit deterministic WebAssembly Interface Types (`.wit`) manifest (`--emit-wit` for `<out>.wit`, or `--emit-wit=<path>`)
        #[arg(long = "emit-wit", num_args = 0..=1, require_equals = true)]
        emit_wit: Option<Option<PathBuf>>,
        #[arg(long = "link-c")]
        link_c: Vec<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// One-command zero-rewrite blend-in: build self-contained shared library (+ optional zero-import .wasm), emit single-schema abi.json & .wit, and generate bindings for up to 10 host languages
    Blend {
        file: PathBuf,
        /// Output directory for shared library, abi.json, .wit, .wasm, and host bindings
        #[arg(short = 'o', long = "out-dir")]
        out_dir: PathBuf,
        /// Comma-separated host targets: all, c, cpp, rust, swift, python, node, ruby, go, java, cs
        #[arg(long, default_value = "all")]
        targets: String,
        #[arg(long = "opt-level", default_value_t = 3, value_parser = clap::value_parser!(u8).range(0..=3))]
        opt_level: u8,
        /// Link the native shared library against a Phase host binary instead of self-contained mode
        #[arg(long = "host-plugin")]
        host_plugin: bool,
        /// Also compile a zero-import freestanding wasm32 module (auto-enabled when `node` or `all` is targeted)
        #[arg(long, conflicts_with = "no_wasm")]
        wasm: bool,
        /// Skip compiling the wasm32 module (error if `node`/`js` is explicitly targeted)
        #[arg(long = "no-wasm", conflicts_with = "wasm")]
        no_wasm: bool,
        /// Emit abi.json, .wit, and host bindings only without compiling the native shared library
        #[arg(long = "no-dylib")]
        no_dylib: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Build and run a .ph program natively
    Run {
        file: PathBuf,
        #[arg(long)]
        sanitize: bool,
        #[arg(long = "opt-level", default_value_t = 2, value_parser = clap::value_parser!(u8).range(0..=3))]
        opt_level: u8,
        /// Keep every check the compiler has a proof for, and stop with the line if one was needed after all
        #[arg(long = "test-proofs")]
        test_proofs: bool,
        #[arg(long = "link-c")]
        link_c: Vec<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Watch a .ph file and re-run check, test, or run on every content change
    Watch {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = WatchMode::Check)]
        mode: WatchMode,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long = "interval-ms", default_value_t = 150)]
        interval_ms: u64,
        #[arg(long = "opt-level", default_value_t = 1, value_parser = clap::value_parser!(u8).range(0..=3))]
        opt_level: u8,
        /// Execute a single cycle and exit (useful for CI and scripts)
        #[arg(long)]
        once: bool,
    },
    /// Lower qkernels to OpenQASM 3.0 or CUDA-Q with optional ZX optimization, validation, equivalence verification, Clifford+T synthesis, and resource estimates
    Qasm {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = QasmEmitFormat::Qasm)]
        emit: QasmEmitFormat,
        #[arg(long)]
        opt: bool,
        #[arg(long)]
        verify_equiv: bool,
        #[arg(long)]
        clifford_t: bool,
        #[arg(long, default_value_t = 1e-5)]
        synth_eps: f64,
        #[arg(long)]
        resources: bool,
        #[arg(long)]
        validate: bool,
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
    },
    /// Scaffold a new runnable Phase project (Phase.toml, src/main.ph, tests/basic.ph)
    New {
        name: PathBuf,
    },
    /// Discover and execute `#test` and `test_*` functions with pass/fail timing summary
    Test {
        path: Option<PathBuf>,
        #[arg(long)]
        sanitize: bool,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Generate Phase `extern "C"` and layout-matched `#repr(C)` struct bindings from a C header
    Bindgen {
        header: PathBuf,
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
    },
    /// Check WASM/C ABI exports for bool/enum trap risks, overlapping writable slices, and owned handles
    WasmLint {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Emit machine-readable agent JSON specification and/or authoritative PURE-GBNF grammar
    AgentSpec {
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
        #[arg(long)]
        gbnf: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Emit the legacy verbose AgentSpec JSON/text (default is the compact one)
        #[arg(long)]
        full: bool,
    },
    /// Emit a short SKILL.md guide to Phase for AI helpers
    Skill {
        #[arg(long)]
        format: Option<String>,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Translate C, C++, Rust, or Python numerical/systems code into Phase `.ph` (+ optional `.phir` and differential equivalence verification)
    Migrate {
        file: PathBuf,
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        #[arg(long)]
        lossless: bool,
        #[arg(long = "verify-equiv")]
        verify_equiv: bool,
    },
    /// Lossless static lifter from LLVM IR (`.ll`), Mach-O ARM64 object (`.o`), or ARM64 assembly (`.s`) to compilable Phase `.ph`
    Lift {
        file: PathBuf,
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        #[arg(long = "verify-equiv")]
        verify_equiv: bool,
    },
    /// Experimental: propose, check and keep small compiler improvements
    Evolve {
        #[command(subcommand)]
        sub: evolve_cmd::EvolveCmd,
    },
    /// Manage Phase packages, SemVer checks, and deterministic phase.lock files
    Pkg {
        #[command(subcommand)]
        sub: pkg_cmd::PkgCmd,
    },
    /// Language Server Protocol (JSON-RPC 2.0 over stdio)
    Lsp {
        /// Communicate over stdin/stdout (default)
        #[arg(long)]
        stdio: bool,
    },
}

fn join_lines<T: std::fmt::Display>(all: &[T]) -> String {
    all.iter().map(T::to_string).collect::<Vec<_>>().join("\n")
}

/// The program with the library it asks for, before any check of types. `near` is its file.
fn parse_source(near: Option<&Path>, src: &str) -> Result<Program, String> {
    let resolved = std_loader::resolve_std_source(near, src)?;
    let toks = tokenize(0, &resolved).map_err(|e| format!("lex error: {e}"))?;
    parse_program(&toks).map_err(|diags| join_lines(&diags))
}

fn load_and_check(path: &Path) -> Result<(Program, TypedHir), String> {
    let src = fs::read_to_string(path)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    let resolved = std_loader::resolve_std_source(Some(path), &src)?;
    let toks = tokenize(0, &resolved).map_err(|e| format!("lex error: {e}"))?;
    let prog = parse_program(&toks).map_err(|diags| {
        diags
            .into_iter()
            .map(|d| d.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    let hir = check_program(&prog).map_err(|diags| {
        diags
            .into_iter()
            .map(|d| d.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    Ok((prog, hir))
}

fn parse_target(s: &str) -> Result<Target, String> {
    Target::from_str(s).ok_or_else(|| {
        format!("unknown target `{s}` (expected native|arm64|ios-arm64|android-arm64|linux-arm64|linux-x86_64|windows-x86_64|windows-arm64|x86_64|wasm32|wasm32-wasip2|nvptx64)")
    })
}

fn run_cli() -> Result<i32, String> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Check {
            file,
            format,
            fix,
            guard,
        } => {
            let is_stdin = file == Path::new("-");
            if fix && is_stdin {
                return Err("--fix cannot be used with stdin (`-`)".to_string());
            }
            let (path_str, mut src) = read_source_arg(&file)?;
            let fp_opt = if is_stdin { None } else { Some(file.as_path()) };
            let resolved_src = std_loader::resolve_std_source(fp_opt, &src)?;
            let mut rep = check_source_json(0, &path_str, &resolved_src);
            let mut fixed_count = 0usize;
            if fix && !rep.ok {
                let (patched, count) = apply_machine_applicable_fixes(&src, &rep)?;
                if count > 0 {
                    fs::write(&file, &patched)
                        .map_err(|e| format!("failed to write `{}`: {e}", file.display()))?;
                    src = patched;
                    fixed_count = count;
                    let resolved_after = std_loader::resolve_std_source(fp_opt, &src)?;
                    rep = check_source_json(0, &path_str, &resolved_after);
                }
            }
            if rep.ok {
                let final_src = std_loader::resolve_std_source(fp_opt, &src)?;
                guard_bridge::run_guard_checks(fp_opt, &final_src, 0, &mut rep, guard)?;
            }
            match format {
                OutputFormat::Text => {
                    if fixed_count > 0 {
                        eprintln!("fixed {fixed_count} issue(s) in {path_str}");
                    }
                    if rep.ok {
                        println!("ok: {path_str}");
                        Ok(0)
                    } else {
                        eprint!("{}", format_report_human(&rep, &src));
                        Ok(1)
                    }
                }
                OutputFormat::Json => {
                    let json = to_pretty_json(&rep).map_err(|e| e.to_string())?;
                    println!("{json}");
                    Ok(if rep.ok { 0 } else { 1 })
                }
            }
        }
        Cmd::Fmt {
            file,
            check,
            write,
            out,
        } => {
            if write && file == Path::new("-") {
                return Err("--write cannot be used with stdin (`-`)".to_string());
            }
            let (path_str, src) = read_source_arg(&file)?;
            let formatted = format_source(&src).map_err(|e| format!("format error: {e}"))?;
            if check {
                if formatted == src {
                    Ok(0)
                } else {
                    eprintln!("not formatted: {path_str}");
                    Ok(1)
                }
            } else if write {
                if formatted != src {
                    replace_file(&file, &formatted).map_err(|e| format!("can't save `{}`: {e}", file.display()))?;
                }
                Ok(0)
            } else if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                fs::write(&out_path, &formatted).map_err(|e| e.to_string())?;
                Ok(0)
            } else {
                print!("{formatted}");
                Ok(0)
            }
        }
        Cmd::Patch {
            file,
            input,
            patch,
            out,
            emit_phpt,
        } => {
            let file = file
                .or(input)
                .ok_or_else(|| "missing input .ph file (pass <FILE> or --input <FILE>)".to_string())?;
            let src = fs::read_to_string(&file)
                .map_err(|e| format!("failed to read `{}`: {e}", file.display()))?;
            let patch_bytes = fs::read(&patch)
                .map_err(|e| format!("failed to read patch `{}`: {e}", patch.display()))?;
            let is_phpt = patch.extension().and_then(|e| e.to_str()) == Some("phpt")
                || patch_bytes.starts_with(b"PHPT");

            let mod_name = file
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("main")
                .to_string();

            let (result, phpt_wire) = if is_phpt {
                let decoded = decode_phpt_any(&patch_bytes).map_err(|e| e.to_string())?;
                let res = match &decoded {
                    DecodedPhpt::Source(_) => {
                        apply_phpt_source(&src, Some(&mod_name), &patch_bytes)
                            .map_err(|e| e.to_string())?
                    }
                    DecodedPhpt::Compact(cp) => {
                        let toks = tokenize(0, &src).map_err(|e| format!("lex error: {e}"))?;
                        let mut prog = parse_as_written(&toks).map_err(|diags| {
                            diags
                                .into_iter()
                                .map(|d| d.to_string())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })?;
                        renumber_preorder(&mut prog);
                        let mut ir = ast_to_graph(&prog);
                        apply_phpt(&mut ir, &patch_bytes).map_err(|e| e.to_string())?;
                        match cp {
                            PhptPatch::SwapSchedule { .. }
                            | PhptPatch::SwapScheduleFastMath { .. }
                            | PhptPatch::DeleteNode { .. } => {
                                apply_phpt_source(&src, Some(&mod_name), &patch_bytes)
                                    .map_err(|e| e.to_string())?
                            }
                            _ => {
                                let op = phpt_to_patch_op(&decoded, &src)?;
                                let req = PatchRequest {
                                    module_name: Some(mod_name),
                                    ops: vec![op],
                                };
                                apply_patch(&src, &req).map_err(|e| e.to_string())?
                            }
                        }
                    }
                };
                (res, patch_bytes)
            } else {
                let req: PatchRequest = serde_json::from_slice(&patch_bytes)
                    .map_err(|e| format!("invalid JSON patch `{}`: {e}", patch.display()))?;
                let res = apply_patch(&src, &req).map_err(|e| e.to_string())?;
                let wire = if emit_phpt.is_some() {
                    let toks = tokenize(0, &src).map_err(|e| format!("lex error: {e}"))?;
                    let mut prog = parse_as_written(&toks).map_err(|diags| {
                        diags
                            .into_iter()
                            .map(|d| d.to_string())
                            .collect::<Vec<_>>()
                            .join("\n")
                    })?;
                    renumber_preorder(&mut prog);
                    patch_req_to_phpt(&prog, &req)?
                } else {
                    Vec::new()
                };
                (res, wire)
            };

            if let Some(phpt_out) = emit_phpt {
                if let Some(parent) = phpt_out.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                fs::write(&phpt_out, &phpt_wire).map_err(|e| e.to_string())?;
            }

            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                fs::write(&out_path, &result.formatted_source).map_err(|e| e.to_string())?;
                if !phpt_wire.is_empty() {
                    let crc = crc32c(&phpt_wire[..phpt_wire.len() - 4]);
                    println!(
                        "patched {} -> {} (graph_ir_sha256={}, nodes={}, edges={}, phpt={}B, crc32c=0x{:08x})",
                        file.display(),
                        out_path.display(),
                        result.graph_ir_sha256,
                        result.node_count,
                        result.edge_count,
                        phpt_wire.len(),
                        crc
                    );
                } else {
                    println!(
                        "patched {} -> {} (graph_ir_sha256={}, nodes={}, edges={})",
                        file.display(),
                        out_path.display(),
                        result.graph_ir_sha256,
                        result.node_count,
                        result.edge_count
                    );
                }
            } else {
                print!("{}", result.formatted_source);
            }
            Ok(0)
        }
        Cmd::Query { file, node, format } => {
            let src = fs::read_to_string(&file)
                .map_err(|e| format!("failed to read `{}`: {e}", file.display()))?;
            let report = build_query_report(&file.display().to_string(), &src, node)?;
            match format {
                OutputFormat::Json => {
                    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                    println!("{json}");
                }
                OutputFormat::Text => {
                    println!("query: {} (hir_ok={})", report.path, report.hir_ok);
                    for n in &report.nodes {
                        println!(
                            "  node_id={} kind={} name={} attrs={:?} hir_type={} line={}",
                            n.node_id,
                            n.kind,
                            n.name.as_deref().unwrap_or("-"),
                            n.attrs,
                            n.hir_type.as_deref().unwrap_or("-"),
                            n.span.line
                        );
                    }
                    if !report.hir_diagnostics.is_empty() {
                        println!("  hir_diagnostics ({}):", report.hir_diagnostics.len());
                        for d in &report.hir_diagnostics {
                            println!("    - {d}");
                        }
                    }
                }
            }
            Ok(0)
        }
        Cmd::Verify { file, format } => {
            let (path_str, src) = read_source_arg(&file)?;
            let fp_opt = if file == Path::new("-") {
                None
            } else {
                Some(file.as_path())
            };
            let resolved = std_loader::resolve_std_source(fp_opt, &src)?;
            // A program that `check` refuses gets the same words, and the same JSON, here.
            // Reuse the parsed AST and checked HIR so `verify` never checks the program twice.
            let (checked, checked_ir) = check_source_json_with_hir(0, &path_str, &resolved);
            if !checked.ok {
                match format {
                    OutputFormat::Text => eprint!("{}", format_report_human(&checked, &src)),
                    OutputFormat::Json => {
                        println!("{}", to_pretty_json(&checked).map_err(|e| e.to_string())?)
                    }
                }
                return Ok(1);
            }
            let rep = match checked_ir {
                Some((prog, hir)) => {
                    verify_program_checked(&resolved, &prog, hir).map_err(|e| e.to_string())?
                }
                None => verify_program(&resolved).map_err(|e| e.to_string())?,
            };
            match format {
                OutputFormat::Json => {
                    let json = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
                    println!("{json}");
                }
                OutputFormat::Text => {
                    println!(
                        "verify: {} ({})",
                        path_str,
                        if rep.ok { "VERIFIED" } else { "UNPROVEN" }
                    );
                    println!(
                        "  discharged_contracts ({}):",
                        rep.discharged_contracts.len()
                    );
                    for c in &rep.discharged_contracts {
                        println!("    - [{}] {}: {}", c.fn_name, c.kind, c.description);
                    }
                    println!(
                        "  unproven_contracts ({}):",
                        rep.unproven_contracts.len()
                    );
                    for c in &rep.unproven_contracts {
                        println!("    - [{}] {}: {}", c.fn_name, c.kind, c.description);
                    }
                    println!(
                        "  elided_bounds_checks ({}): {}",
                        rep.elided_bounds_checks.len(),
                        if rep.elided_bounds_checks.is_empty() {
                            "none".to_string()
                        } else {
                            rep.elided_bounds_checks.join(", ")
                        }
                    );
                    println!(
                        "  checked_bounds_checks ({})",
                        rep.checked_bounds_checks.len()
                    );
                    println!("  proven_no_overflow_ops: {}", rep.proven_no_overflow_ops);
                    println!("  can_stop ({}):", rep.can_stop.len());
                    for s in &rep.can_stop {
                        let how: Vec<String> = s
                            .directly
                            .iter()
                            .cloned()
                            .chain(s.through.iter().map(|f| format!("through {f}")))
                            .collect();
                        println!("    - {}: {}", s.fn_name, how.join(", "));
                    }
                    println!("  witness_sha256: {}", rep.witness_sha256);
                    println!("  proof_latency_ms: {:.3}", rep.proof_latency_ms);
                }
            }
            Ok(if rep.ok { 0 } else { 1 })
        }
        Cmd::Autotune {
            file,
            iters,
            runs,
            target_fn,
            no_gpu,
            no_fast_math,
            out,
            report,
        } => {
            let src = fs::read_to_string(&file)
                .map_err(|e| format!("failed to read `{}`: {e}", file.display()))?;
            let mut cfg = AutotuneConfig::default();
            cfg.budget = iters;
            cfg.runs_per_candidate = runs.max(1);
            cfg.target_fn = target_fn;
            cfg.allow_gpu = !no_gpu;
            cfg.allow_fast_math = !no_fast_math;
            cfg.measure_pmu = true;

            let res = autotune_source(&src, &cfg).map_err(|e| e.to_string())?;

            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                fs::write(&out_path, &res.best_source).map_err(|e| e.to_string())?;
            }
            if let Some(rep_path) = report {
                if let Some(parent) = rep_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                let json = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                fs::write(&rep_path, json).map_err(|e| e.to_string())?;
            }

            println!(
                "autotune: {} (target_fn={})",
                file.display(),
                res.target_fn
            );
            println!(
                "  baseline: {:.3} ms | pmu_instructions_retired: {}",
                res.baseline_ms,
                res.baseline_instructions
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".into())
            );
            println!(
                "  best:     {:.3} ms | pmu_instructions_retired: {} | schedule: {}",
                res.best_ms,
                res.best_instructions
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".into()),
                res.best_schedule.label()
            );
            println!(
                "  speedup: {:.3}x | verified_win: {} | crc_rejects: {} | oracle_rejects: {} | rollbacks: {}",
                res.speedup,
                res.verified_win,
                res.crc_rejects,
                res.oracle_rejects,
                res.rollbacks
            );
            for (idx, tr) in res.trials.iter().enumerate() {
                println!(
                    "  trial #{}: {} | phpt={}B | accepted={} | ms={} | insts={}",
                    idx + 1,
                    tr.label,
                    tr.phpt_bytes,
                    tr.accepted,
                    tr.median_ms
                        .map(|m| format!("{m:.3}"))
                        .unwrap_or_else(|| "n/a".into()),
                    tr.instructions_retired
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "n/a".into())
                );
            }
            Ok(0)
        }
        Cmd::EmitGraph { file, format, out } => {
            let (prog, hir) = load_and_check(&file)?;
            let mod_name = file
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("main");
            let gir = ast_to_graph_with_hir(&prog, Some(&hir), mod_name);
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
            }
            match format {
                GraphFormat::Json => {
                    let json = encode_json(&gir).map_err(|e| e.to_string())?;
                    fs::write(&out, json).map_err(|e| e.to_string())?;
                }
                GraphFormat::Phir => {
                    let bytes = encode_binary(&gir).map_err(|e| e.to_string())?;
                    fs::write(&out, bytes).map_err(|e| e.to_string())?;
                }
            }
            Ok(0)
        }
        Cmd::EmitMir { file, opt, unchecked, out } => {
            let from_stdin = file == Path::new("-");
            let (_, src) = read_source_arg(&file)?;
            let near = (!from_stdin).then_some(file.as_path());
            let prog = parse_source(near, &src)?;
            let hir = if unchecked {
                let (hir, diags) = check_program_unchecked(&prog);
                diags.iter().for_each(|d| eprintln!("{d}"));
                hir
            } else {
                check_program(&prog).map_err(|diags| join_lines(&diags))?
            };
            let mut mir = lower_hir_to_mir(&prog, &hir).map_err(|errs| {
                errs.into_iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("\n")
            })?;
            verify_mir(&mir).map_err(|errs| {
                errs.into_iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("\n")
            })?;
            if opt {
                let _ = run_mem2reg(&mut mir).map_err(|errs| {
                    errs.into_iter()
                        .map(|e| e.to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                })?;
                let _ = run_wuffs_bce(&mut mir).map_err(|errs| {
                    errs.into_iter()
                        .map(|e| e.to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                })?;
                verify_mir(&mir).map_err(|errs| {
                    errs.into_iter()
                        .map(|e| e.to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                })?;
            }
            let text = format_mir(&mir);
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                fs::write(&out_path, text).map_err(|e| e.to_string())?;
            } else {
                print!("{text}");
            }
            Ok(0)
        }
        Cmd::EmitIr {
            file,
            target,
            opt_level,
            dylib,
            out,
            format,
        } => {
            let t0 = std::time::Instant::now();
            let (path_str, src) = read_source_arg(&file)?;
            let fp_opt = if file == Path::new("-") {
                None
            } else {
                Some(file.as_path())
            };
            let resolved = std_loader::resolve_std_source(fp_opt, &src)?;
            let (prog, hir) = if format == OutputFormat::Json {
                let toks = match tokenize(0, &resolved) {
                    Ok(t) => t,
                    Err(_) => return emit_json_check_failure(&file, &resolved),
                };
                let prog = match parse_program(&toks) {
                    Ok(p) => p,
                    Err(_) => return emit_json_check_failure(&file, &resolved),
                };
                let hir = match check_program(&prog) {
                    Ok(h) => h,
                    Err(_) => return emit_json_check_failure(&file, &resolved),
                };
                (prog, hir)
            } else if file == Path::new("-") {
                let toks = tokenize(0, &resolved).map_err(|e| e.to_string())?;
                let prog = parse_program(&toks).map_err(|e| format!("{e:?}"))?;
                let hir = check_program(&prog).map_err(|e| format!("{e:?}"))?;
                (prog, hir)
            } else {
                let toks = tokenize(0, &resolved).map_err(|e| format!("lex error: {e}"))?;
                let prog = parse_program(&toks).map_err(|diags| {
                    diags
                        .into_iter()
                        .map(|d| d.to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                })?;
                let hir = check_program(&prog).map_err(|diags| {
                    diags
                        .into_iter()
                        .map(|d| d.to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                })?;
                (prog, hir)
            };
            let check_ms = t0.elapsed().as_secs_f64() * 1e3;
            let tgt = parse_target(&target)?;
            let t1 = std::time::Instant::now();
            let ir = emit_llvm_ir_with_exports(
                &prog,
                &hir,
                tgt,
                &path_str,
                false,
                opt_level,
                dylib,
                true,
                native_exports(&prog, &src, tgt, dylib),
            )
            .map_err(|e| e.to_string())?;
            let codegen_ms = t1.elapsed().as_secs_f64() * 1e3;
            if tgt == Target::Nvptx64 {
                verify_nvptx64_ir(&ir).map_err(|e| e.to_string())?;
            }
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
            }
            let bytes = ir.len();
            let idx_oob_count = ir.matches("bb.idx_oob").count();
            fs::write(&out, ir).map_err(|e| e.to_string())?;
            if format == OutputFormat::Json {
                let rec = EmitIrReceipt {
                    schema_version: 1,
                    ok: true,
                    cmd: "emit-ir",
                    file: path_str,
                    out: out.display().to_string(),
                    target,
                    opt_level,
                    dylib,
                    bytes,
                    idx_oob_count,
                    check_ms,
                    codegen_ms,
                    total_ms: t0.elapsed().as_secs_f64() * 1e3,
                };
                let json = serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?;
                println!("{json}");
            }
            Ok(0)
        }
        Cmd::Build {
            file,
            out,
            target,
            sanitize,
            opt_level,
            small,
            test_proofs,
            emit_obj,
            dylib,
            host_plugin,
            emit_abi,
            emit_wit,
            link_c,
            format,
        } => {
            if test_proofs {
                phase_codegen::test_proofs();
            }
            if host_plugin && !dylib {
                return Err("`--host-plugin` requires `--dylib`".to_string());
            }
            let opt_level = if small { phase_codegen::OPT_SMALL } else { opt_level };
            let t_all = std::time::Instant::now();
            let (display_name, raw_src) = read_source_arg(&file)?;
            let fp_opt = if file == Path::new("-") {
                None
            } else {
                Some(file.as_path())
            };
            let (prog, hir, check_ms) = match load_and_check_str_timed_with_path(fp_opt, &raw_src) {
                Ok(v) => v,
                Err(e) => {
                    if format == OutputFormat::Json {
                        let resolved = std_loader::resolve_std_source(fp_opt, &raw_src).unwrap_or(raw_src);
                        return emit_json_check_failure(Path::new(&display_name), &resolved);
                    }
                    return Err(e);
                }
            };
            let tgt = parse_target(&target)?;
            if !dylib && !emit_obj && link_c.is_empty() && !sanitize && emit_abi.is_none() && emit_wit.is_none() {
                if let Some((codegen_ms, link_ms)) =
                    phase_back_bridge::try_build_with_phase_back(&prog, &hir, tgt, &out)?
                {
                    if format == OutputFormat::Json {
                        let bytes = fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
                        let rec = BuildReceipt {
                            schema_version: 1,
                            ok: true,
                            cmd: "build",
                            file: display_name,
                            out: out.display().to_string(),
                            abi_json: None,
                            wit: None,
                            target,
                            opt_level,
                            dylib,
                            emit_obj,
                            bytes,
                            check_ms,
                            codegen_ms,
                            link_ms,
                            total_ms: t_all.elapsed().as_secs_f64() * 1e3,
                        };
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?
                        );
                    }
                    return Ok(0);
                }
            }
            let t_cg = std::time::Instant::now();
            let ir = emit_llvm_ir_with_exports(
                &prog,
                &hir,
                tgt,
                &display_name,
                sanitize,
                opt_level,
                dylib,
                true,
                native_exports(&prog, &raw_src, tgt, dylib),
            )
            .map_err(|e| e.to_string())?;
            let ir = if !dylib && !emit_obj {
                gpu_bridge::rewrite_gpu_kernels_for_metal(&prog, &hir, tgt, ir, fp_opt)?
            } else {
                ir
            };
            let codegen_ms = t_cg.elapsed().as_secs_f64() * 1e3;
            let opts = CompileOptions {
                target: tgt,
                opt_level,
                sanitize,
                emit_obj,
                extra_c_sources: link_c,
                runtime_c_path: None,
            };
            let effective_link_mode = if dylib {
                if host_plugin {
                    DylibLinkMode::HostPlugin
                } else {
                    default_dylib_link_mode(&ir)
                }
            } else {
                DylibLinkMode::SelfContained
            };
            let t_lk = std::time::Instant::now();
            if dylib {
                compile_to_dylib_with_mode(&ir, &opts, &out, effective_link_mode)
                    .map_err(|e| e.to_string())?;
            } else {
                rt_cache::compile_executable(&ir, &opts, &out).map_err(|e| e.to_string())?;
            }
            let link_ms = t_lk.elapsed().as_secs_f64() * 1e3;

            let abi_path_out = emit_abi.or_else(|| {
                if dylib {
                    Some(default_abi_json_path(&out))
                } else {
                    None
                }
            });
            let wit_path_out = emit_wit.map(|opt_p| {
                opt_p.unwrap_or_else(|| blend::default_wit_path(&out))
            });
            let cached_schema = if abi_path_out.is_some() || wit_path_out.is_some() {
                Some(build_abi_schema(
                    &file,
                    &raw_src,
                    &prog,
                    &ir,
                    tgt,
                    dylib,
                    effective_link_mode,
                ))
            } else {
                None
            };
            if let Some(ref abi_path) = abi_path_out {
                let schema = cached_schema.as_ref().expect("abi schema");
                let abi_json_str = serialize_abi_schema(schema)?;
                if let Some(parent) = abi_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                fs::write(abi_path, abi_json_str)
                    .map_err(|e| format!("failed to write `{}`: {e}", abi_path.display()))?;
            }
            if let Some(ref wit_path) = wit_path_out {
                let schema = cached_schema.as_ref().expect("wit schema");
                let wit_str = blend::emit_wit(schema)?;
                if let Some(parent) = wit_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                fs::write(wit_path, wit_str)
                    .map_err(|e| format!("failed to write `{}`: {e}", wit_path.display()))?;
            }

            if format == OutputFormat::Json {
                let bytes = fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
                let rec = BuildReceipt {
                    schema_version: 1,
                    ok: true,
                    cmd: "build",
                    file: display_name,
                    out: out.display().to_string(),
                    abi_json: abi_path_out.map(|p| p.display().to_string()),
                    wit: wit_path_out.map(|p| p.display().to_string()),
                    target,
                    opt_level,
                    dylib,
                    emit_obj,
                    bytes,
                    check_ms,
                    codegen_ms,
                    link_ms,
                    total_ms: t_all.elapsed().as_secs_f64() * 1e3,
                };
                println!("{}", serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?);
            }
            Ok(0)
        }
        Cmd::Blend {
            file,
            out_dir,
            targets,
            opt_level,
            host_plugin,
            wasm,
            no_wasm,
            no_dylib,
            format,
        } => {
            if host_plugin && no_dylib {
                return Err("`--host-plugin` cannot be combined with `--no-dylib`".to_string());
            }
            let t_all = std::time::Instant::now();
            let parsed_targets = blend::BlendTarget::parse(&targets)?;
            let has_node_target = parsed_targets.contains(&blend::BlendTarget::Node);
            if has_node_target && no_wasm {
                return Err(
                    "`--no-wasm` cannot be combined with `node`/`js` target (Node/JS binding requires zero-import `.wasm`)"
                        .to_string(),
                );
            }
            let build_wasm = wasm || (!no_wasm && has_node_target);

            let (display_name, raw_src) = read_source_arg(&file)?;
            let fp_opt = if file == Path::new("-") {
                None
            } else {
                Some(file.as_path())
            };
            let (prog, hir, _check_ms) = match load_and_check_str_timed_with_path(fp_opt, &raw_src) {
                Ok(v) => v,
                Err(e) => {
                    if format == OutputFormat::Json {
                        let resolved =
                            std_loader::resolve_std_source(fp_opt, &raw_src).unwrap_or(raw_src);
                        return emit_json_check_failure(Path::new(&display_name), &resolved);
                    }
                    return Err(e);
                }
            };

            let host_tgt = Target::host();
            let ir = emit_llvm_ir_with_exports(
                &prog,
                &hir,
                host_tgt,
                &display_name,
                false,
                opt_level,
                true,
                true,
                native_exports(&prog, &raw_src, host_tgt, true),
            )
            .map_err(|e| e.to_string())?;
            let effective_link_mode = if host_plugin {
                DylibLinkMode::HostPlugin
            } else {
                default_dylib_link_mode(&ir)
            };
            let schema = build_abi_schema(
                &file,
                &raw_src,
                &prog,
                &ir,
                host_tgt,
                true,
                effective_link_mode,
            );
            // Fail closed BEFORE writing any output artifacts.
            blend::validate_schema_for_targets(&schema, &parsed_targets, build_wasm)?;
            let stem = schema.module.clone();
            let abi_json_str = serialize_abi_schema(&schema)?;
            let wit_str = blend::emit_wit(&schema)?;
            let mut rendered_bindings: Vec<(blend::BlendTarget, String, String)> =
                Vec::with_capacity(parsed_targets.len());
            for &bt in &parsed_targets {
                let code = blend::emit_host_binding(bt, &schema, &stem)?;
                let fname = bt.output_filename(&stem);
                rendered_bindings.push((bt, fname, code));
            }

            fs::create_dir_all(&out_dir)
                .map_err(|e| format!("failed to create `{}`: {e}", out_dir.display()))?;

            let (dylib_out, dylib_bytes) = if !no_dylib {
                let dylib_path = out_dir.join(blend::native_dylib_filename(&stem));
                let opts = CompileOptions {
                    target: host_tgt,
                    opt_level,
                    sanitize: false,
                    emit_obj: false,
                    extra_c_sources: Vec::new(),
                    runtime_c_path: None,
                };
                compile_to_dylib_with_mode(&ir, &opts, &dylib_path, effective_link_mode)
                    .map_err(|e| e.to_string())?;
                let bytes = fs::metadata(&dylib_path).map(|m| m.len()).unwrap_or(0);
                (Some(dylib_path), Some(bytes))
            } else {
                (None, None)
            };

            let (wasm_out, wasm_bytes) = if build_wasm {
                let wasm_path = out_dir.join(format!("{stem}.wasm"));
                let wasm_ir = emit_llvm_ir_with_exports(
                    &prog,
                    &hir,
                    Target::Wasm32,
                    &display_name,
                    false,
                    opt_level,
                    false,
                    true,
                    native_exports(&prog, &raw_src, Target::Wasm32, true),
                )
                .map_err(|e| e.to_string())?;
                compile_to_wasm(&wasm_ir, Target::Wasm32, &wasm_path, opt_level, false)
                    .map_err(|e| e.to_string())?;
                let bytes = fs::metadata(&wasm_path).map(|m| m.len()).unwrap_or(0);
                (Some(wasm_path), Some(bytes))
            } else {
                (None, None)
            };

            let abi_path = out_dir.join(format!("{stem}.abi.json"));
            fs::write(&abi_path, &abi_json_str)
                .map_err(|e| format!("failed to write `{}`: {e}", abi_path.display()))?;
            let wit_path = out_dir.join(format!("{stem}.wit"));
            fs::write(&wit_path, &wit_str)
                .map_err(|e| format!("failed to write `{}`: {e}", wit_path.display()))?;

            let mut binding_artifacts = Vec::with_capacity(rendered_bindings.len());
            for (bt, fname, code) in rendered_bindings {
                let bpath = out_dir.join(&fname);
                fs::write(&bpath, code.as_bytes())
                    .map_err(|e| format!("failed to write `{}`: {e}", bpath.display()))?;
                binding_artifacts.push(BlendBindingArtifact {
                    target: bt.as_str().to_string(),
                    path: bpath.display().to_string(),
                    bytes: code.len() as u64,
                });
            }

            if format == OutputFormat::Json {
                let rec = BlendReceipt {
                    schema_version: 1,
                    ok: true,
                    cmd: "blend",
                    file: display_name,
                    out_dir: out_dir.display().to_string(),
                    module: stem,
                    link_mode: effective_link_mode.as_str().to_string(),
                    opt_level,
                    abi_json: abi_path.display().to_string(),
                    wit: wit_path.display().to_string(),
                    dylib: dylib_out.as_ref().map(|p| p.display().to_string()),
                    dylib_bytes,
                    wasm: wasm_out.as_ref().map(|p| p.display().to_string()),
                    wasm_bytes,
                    exported_functions: schema.exported_functions.len(),
                    bindings: binding_artifacts,
                    total_ms: t_all.elapsed().as_secs_f64() * 1e3,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "blended `{}` ({} exported fn(s), link_mode={}) into {}",
                    stem,
                    schema.exported_functions.len(),
                    effective_link_mode.as_str(),
                    out_dir.display()
                );
                if let (Some(dp), Some(db)) = (&dylib_out, dylib_bytes) {
                    println!("  dylib:    {} ({db} bytes)", dp.display());
                }
                if let (Some(wp), Some(wb)) = (&wasm_out, wasm_bytes) {
                    println!("  wasm:     {} ({wb} bytes)", wp.display());
                }
                println!("  abi.json: {}", abi_path.display());
                println!("  wit:      {}", wit_path.display());
                for b in &binding_artifacts {
                    println!("  {:8}  {} ({} bytes)", b.target, b.path, b.bytes);
                }
            }
            Ok(0)
        }
        Cmd::Run {
            file,
            sanitize,
            opt_level,
            test_proofs,
            link_c,
            format,
            args,
        } => {
            if test_proofs {
                phase_codegen::test_proofs();
            }
            let t_all = std::time::Instant::now();
            let (display_name, raw_src) = read_source_arg(&file)?;
            let fp_opt = if file == Path::new("-") {
                None
            } else {
                Some(file.as_path())
            };
            let (prog, hir, check_ms) = match load_and_check_str_timed_with_path(fp_opt, &raw_src) {
                Ok(v) => v,
                Err(e) => {
                    if format == OutputFormat::Json {
                        let resolved = std_loader::resolve_std_source(fp_opt, &raw_src).unwrap_or(raw_src);
                        return emit_json_check_failure(Path::new(&display_name), &resolved);
                    }
                    return Err(e);
                }
            };
            let t_cg = std::time::Instant::now();
            let ir = emit_llvm_ir_with_exports(
                &prog,
                &hir,
                Target::host(),
                &display_name,
                sanitize,
                opt_level,
                false,
                true,
                native_exports(&prog, &raw_src, Target::host(), false),
            )
            .map_err(|e| e.to_string())?;
            let ir = gpu_bridge::rewrite_gpu_kernels_for_metal(
                &prog,
                &hir,
                Target::host(),
                ir,
                fp_opt,
            )?;
            let codegen_ms = t_cg.elapsed().as_secs_f64() * 1e3;
            let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
            let bin = tmp.path().join("phase_run_bin");
            let opts = CompileOptions {
                target: Target::host(),
                opt_level,
                sanitize,
                emit_obj: false,
                extra_c_sources: link_c,
                runtime_c_path: None,
            };
            let t_lk = std::time::Instant::now();
            rt_cache::compile_for_run(&ir, &opts, &bin).map_err(|e| e.to_string())?;
            let link_ms = t_lk.elapsed().as_secs_f64() * 1e3;
            let t_run = std::time::Instant::now();
            if format == OutputFormat::Json {
                let output = Command::new(&bin)
                    .args(&args)
                    .output()
                    .map_err(|e| format!("failed to execute `{}`: {e}", bin.display()))?;
                let run_ms = t_run.elapsed().as_secs_f64() * 1e3;
                let code = output.status.code().unwrap_or(1);
                let rec = RunReceipt {
                    schema_version: 1,
                    ok: output.status.success(),
                    cmd: "run",
                    file: display_name,
                    opt_level,
                    exit_code: code,
                    stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                    check_ms,
                    codegen_ms,
                    link_ms,
                    run_ms,
                    total_ms: t_all.elapsed().as_secs_f64() * 1e3,
                };
                println!("{}", serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?);
                Ok(code)
            } else {
                let status = Command::new(&bin)
                    .args(&args)
                    .status()
                    .map_err(|e| format!("failed to execute `{}`: {e}", bin.display()))?;
                Ok(status.code().unwrap_or(1))
            }
        }
        Cmd::Watch {
            file,
            mode,
            format,
            interval_ms,
            opt_level,
            once,
        } => {
            let is_dir = file.is_dir();
            if is_dir && matches!(mode, WatchMode::Run) {
                return Err("`phasec watch --mode run` requires a single `.ph` file, not a directory".to_string());
            }
            let mut last_hash: Option<u64> = None;
            let mut cycle: u64 = 0;
            let mut dir_cache = if is_dir {
                load_watch_cache(&file, compiler_fingerprint())
            } else {
                WatchFileCache::new()
            };
            loop {
                if is_dir {
                    let mut ph_files = Vec::new();
                    collect_ph_files_recursive(&file, &mut ph_files)?;
                    let std_files = std_loader::collect_std_dir_ph_files(Some(&file));
                    let hash = hash_ph_files_with_std(&file, &ph_files, &std_files)?;
                    if last_hash == Some(hash) && !once {
                        std::thread::sleep(std::time::Duration::from_millis(interval_ms.max(25)));
                        continue;
                    }
                    last_hash = Some(hash);
                    cycle += 1;
                    let t0 = std::time::Instant::now();
                    let mut ok = true;
                    let mut error_count: usize = 0;
                    let mut first_error: Option<String> = None;
                    let mut total_discharged: usize = 0;
                    let mut witness_hash: u64 = 0xcbf29ce484222325;
                    let mut any_verify = false;
                    let mut human_failures: Vec<String> = Vec::new();
                    let files_rechecked: Option<usize>;
                    let cache_hits: Option<usize>;

                    match mode {
                        WatchMode::Check | WatchMode::Verify => {
                            let summary = run_dir_watch_check_verify_cached(
                                &ph_files,
                                matches!(mode, WatchMode::Verify),
                                format == OutputFormat::Text,
                                &mut dir_cache,
                            )?;
                            if summary.files_rechecked > 0 || summary.pruned_entries > 0 {
                                save_watch_cache(&file, compiler_fingerprint(), &dir_cache);
                            }
                            ok = summary.ok;
                            error_count = summary.error_count;
                            first_error = summary.first_error;
                            total_discharged = summary.total_discharged;
                            witness_hash = summary.witness_hash;
                            any_verify = summary.any_verify;
                            human_failures = summary.human_failures;
                            files_rechecked = Some(summary.files_rechecked);
                            cache_hits = Some(summary.cache_hits);
                        }
                        WatchMode::Test => {
                            let code = scaffold::cmd_test_with_options(
                                Some(&file),
                                false,
                                None,
                                format == OutputFormat::Json,
                            );
                            if code != ExitCode::SUCCESS {
                                ok = false;
                                error_count = 1;
                                first_error = Some("one or more tests failed".to_string());
                            }
                            files_rechecked = Some(ph_files.len());
                            cache_hits = Some(0);
                        }
                        WatchMode::Run => unreachable!(),
                    }

                    let elapsed_ms = t0.elapsed().as_secs_f64() * 1e3;
                    let witness_sha256 = if any_verify {
                        Some(format!("{witness_hash:016x}"))
                    } else {
                        None
                    };
                    let discharged_contracts = if any_verify {
                        Some(total_discharged)
                    } else {
                        None
                    };
                    match format {
                        OutputFormat::Json => {
                            let rec = WatchCycleReceipt {
                                schema_version: 1,
                                cmd: "watch",
                                cycle,
                                mode: mode.as_str(),
                                file: file.display().to_string(),
                                ok,
                                elapsed_ms,
                                content_hash: format!("{hash:016x}"),
                                error_count,
                                first_error,
                                witness_sha256,
                                discharged_contracts,
                                files_checked: Some(ph_files.len()),
                                files_rechecked,
                                cache_hits,
                            };
                            let line = serde_json::to_string(&rec).map_err(|e| e.to_string())?;
                            println!("{line}");
                        }
                        OutputFormat::Text => {
                            let cache_note = match (files_rechecked, cache_hits) {
                                (Some(r), Some(c)) => format!(", rechecked={r}, cached={c}"),
                                _ => String::new(),
                            };
                            if ok {
                                println!(
                                    "[watch #{cycle} {}] ok: {} ({} files{cache_note}, {elapsed_ms:.1} ms, hash={hash:016x})",
                                    mode.as_str(),
                                    file.display(),
                                    ph_files.len()
                                );
                            } else {
                                eprintln!(
                                    "[watch #{cycle} {}] fail ({error_count} error(s) across {} files{cache_note}, {elapsed_ms:.1} ms): {}",
                                    mode.as_str(),
                                    ph_files.len(),
                                    first_error.as_deref().unwrap_or("unknown")
                                );
                                for hf in human_failures {
                                    eprint!("{hf}");
                                }
                            }
                        }
                    }
                    if once {
                        return Ok(if ok { 0 } else { 1 });
                    }
                    std::thread::sleep(std::time::Duration::from_millis(interval_ms.max(25)));
                    continue;
                }

                let bytes = fs::read(&file)
                    .map_err(|e| format!("failed to read `{}`: {e}", file.display()))?;
                let std_files = std_loader::collect_std_dir_ph_files(Some(&file));
                let hash = hash_single_file_with_std(&bytes, &std_files);
                if last_hash == Some(hash) && !once {
                    std::thread::sleep(std::time::Duration::from_millis(interval_ms.max(25)));
                    continue;
                }
                last_hash = Some(hash);
                cycle += 1;
                let t0 = std::time::Instant::now();
                let src = String::from_utf8_lossy(&bytes).into_owned();
                let mut human_report: Option<String> = None;
                let (ok, error_count, first_error, witness_sha256, discharged_contracts) =
                    match std_loader::resolve_std_source(Some(&file), &src) {
                        Err(e) => (false, 1, Some(e), None, None),
                        Ok(resolved) => {
                            let rep = check_source_json(0, &file.display().to_string(), &resolved);
                            if !rep.ok {
                                let first = rep
                                    .diagnostics
                                    .first()
                                    .map(|d| format!("{}: {}", d.code, d.message));
                                if format == OutputFormat::Text {
                                    human_report = Some(format_report_human(&rep, &resolved));
                                }
                                (false, rep.diagnostics.len(), first, None, None)
                            } else {
                                match mode {
                                    WatchMode::Check => (true, 0, None, None, None),
                                    WatchMode::Verify => match verify_program(&resolved) {
                                        Ok(vrep) => {
                                            let first = if vrep.ok {
                                                None
                                            } else {
                                                vrep.unproven_contracts
                                                    .first()
                                                    .map(|c| format!("[{}] {}: {}", c.fn_name, c.kind, c.description))
                                                    .or_else(|| Some("one or more contracts unproven".to_string()))
                                            };
                                            (
                                                vrep.ok,
                                                vrep.unproven_contracts.len(),
                                                first,
                                                Some(vrep.witness_sha256),
                                                Some(vrep.discharged_contracts.len()),
                                            )
                                        }
                                        Err(e) => (false, 1, Some(e.to_string()), None, None),
                                    },
                                    WatchMode::Test => {
                                        let code = scaffold::cmd_test_with_options(
                                            Some(&file),
                                            false,
                                            None,
                                            format == OutputFormat::Json,
                                        );
                                        let passed = code == ExitCode::SUCCESS;
                                        (
                                            passed,
                                            if passed { 0 } else { 1 },
                                            if passed {
                                                None
                                            } else {
                                                Some("one or more tests failed".to_string())
                                            },
                                            None,
                                            None,
                                        )
                                    }
                                    WatchMode::Run => {
                                        let res: Result<(), String> = (|| {
                                            let toks = tokenize(0, &resolved).map_err(|e| e.to_string())?;
                                            let prog = parse_program(&toks).map_err(|_| "parse failed".to_string())?;
                                            let hir = check_program(&prog).map_err(|_| "hir check failed".to_string())?;
                                            let ir = emit_llvm_ir_with_exports(
                                                &prog,
                                                &hir,
                                                Target::host(),
                                                &file.display().to_string(),
                                                false,
                                                opt_level,
                                                false,
                                                true,
                                                native_exports(&prog, &src, Target::host(), false),
                                            )
                                            .map_err(|e| e.to_string())?;
                                            let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
                                            let bin = tmp.path().join("phase_watch_bin");
                                            let opts = CompileOptions {
                                                target: Target::host(),
                                                opt_level,
                                                sanitize: false,
                                                emit_obj: false,
                                                extra_c_sources: Vec::new(),
                                                runtime_c_path: None,
                                            };
                                            rt_cache::compile_for_run(&ir, &opts, &bin).map_err(|e| e.to_string())?;
                                            let out = Command::new(&bin).output().map_err(|e| e.to_string())?;
                                            if format == OutputFormat::Text && !out.stdout.is_empty() {
                                                print!("{}", String::from_utf8_lossy(&out.stdout));
                                            }
                                            if !out.status.success() {
                                                return Err(format!("exit {:?}", out.status.code()));
                                            }
                                            Ok(())
                                        })();
                                        match res {
                                            Ok(()) => (true, 0, None, None, None),
                                            Err(e) => (false, 1, Some(e), None, None),
                                        }
                                    }
                                }
                            }
                        }
                    };
                let elapsed_ms = t0.elapsed().as_secs_f64() * 1e3;
                match format {
                    OutputFormat::Json => {
                        let rec = WatchCycleReceipt {
                            schema_version: 1,
                            cmd: "watch",
                            cycle,
                            mode: mode.as_str(),
                            file: file.display().to_string(),
                            ok,
                            elapsed_ms,
                            content_hash: format!("{hash:016x}"),
                            error_count,
                            first_error,
                            witness_sha256,
                            discharged_contracts,
                            files_checked: None,
                            files_rechecked: None,
                            cache_hits: None,
                        };
                        let line = serde_json::to_string(&rec).map_err(|e| e.to_string())?;
                        println!("{line}");
                    }
                    OutputFormat::Text => {
                        if ok {
                            println!(
                                "[watch #{cycle} {}] ok: {} ({elapsed_ms:.1} ms, hash={hash:016x})",
                                mode.as_str(),
                                file.display()
                            );
                        } else {
                            eprintln!(
                                "[watch #{cycle} {}] fail ({error_count} error(s), {elapsed_ms:.1} ms): {}",
                                mode.as_str(),
                                first_error.as_deref().unwrap_or("unknown")
                            );
                            if let Some(hr) = human_report {
                                eprint!("{hr}");
                            }
                        }
                    }
                }
                if once {
                    return Ok(if ok { 0 } else { 1 });
                }
                std::thread::sleep(std::time::Duration::from_millis(interval_ms.max(25)));
            }
        }
        Cmd::Qasm {
            file,
            emit,
            opt,
            verify_equiv,
            clifford_t,
            synth_eps,
            resources,
            validate,
            out,
        } => {
            let (prog, _hir) = load_and_check(&file)?;
            let orig_circuits = lower_program_to_circuits(&prog).map_err(|e| e.to_string())?;
            for c in &orig_circuits {
                if c.num_qubits == 0 {
                    return Err(format!("qkernel `{}` declares 0 qubits", c.name));
                }
            }
            let mut circuits = if opt {
                orig_circuits
                    .iter()
                    .map(optimize_circuit)
                    .collect::<Vec<_>>()
            } else {
                orig_circuits.clone()
            };

            let mut equiv_lines: Vec<String> = Vec::new();
            if verify_equiv {
                for (orig_c, opt_c) in orig_circuits.iter().zip(circuits.iter()) {
                    let receipt = verify_circuit_equivalence(orig_c, opt_c)
                        .map_err(|e| e.to_string())?;
                    let m_str = match receipt.method {
                        EquivProofMethod::ExactCliffordTPathSum => "ExactCliffordTPathSum",
                        EquivProofMethod::ContinuousPhasePolyPathSum => "ContinuousPhasePolyPathSum",
                        EquivProofMethod::ParametricMultiProbePathSum { probes } => {
                            if probes == 3 {
                                "ParametricMultiProbePathSum(3)"
                            } else {
                                "ParametricMultiProbePathSum"
                            }
                        }
                        EquivProofMethod::DenseStatevectorCrossCheck => "DenseStatevectorCrossCheck",
                    };
                    equiv_lines.push(format!(
                        "verify-equiv {}: PASS (method={}, qubits={}, segments={}, gates={}->{})",
                        receipt.kernel,
                        m_str,
                        receipt.qubits,
                        receipt.segments_verified,
                        receipt.orig_gates,
                        receipt.opt_gates
                    ));
                }
            }

            if clifford_t {
                let mut synth_circuits = Vec::with_capacity(circuits.len());
                for c in &circuits {
                    let (raw_ct, opt_ct, rep) = synthesize_circuit_clifford_t_with_raw(c, synth_eps)
                        .map_err(|e| e.to_string())?;
                    if verify_equiv {
                        // Prove non-tautological Clifford+T ZX exact equivalence (`raw_ct -> opt_ct`)
                        // with our independent exact mod-8 Feynman Path-Sum verifier!
                        let ct_rec = verify_circuit_equivalence(&raw_ct, &opt_ct)
                            .map_err(|e| e.to_string())?;
                        equiv_lines.push(format!(
                            "gridsynth {}: PASS (rotations={}, unique_angles={}, T={}, max_proj_dist={:.3e}, kmm_exact={}, pathsum_gates={}->{}, pathsum_segments={})",
                            c.name,
                            rep.rotations_synthesized,
                            rep.unique_angles_synthesized,
                            rep.total_t_count,
                            rep.max_proj_dist,
                            rep.all_kmm_verified,
                            ct_rec.orig_gates,
                            ct_rec.opt_gates,
                            ct_rec.segments_verified
                        ));
                    } else {
                        equiv_lines.push(format!(
                            "gridsynth {}: OK (rotations={}, unique_angles={}, T={}, max_proj_dist={:.3e}, kmm_exact={})",
                            c.name,
                            rep.rotations_synthesized,
                            rep.unique_angles_synthesized,
                            rep.total_t_count,
                            rep.max_proj_dist,
                            rep.all_kmm_verified
                        ));
                    }
                    synth_circuits.push(opt_ct);
                }
                circuits = synth_circuits;
            }

            let qasm_text = circuits_to_openqasm3(&circuits).map_err(|e| e.to_string())?;
            if validate {
                validate_openqasm3(&qasm_text).map_err(|e| e.to_string())?;
            }

            let emitted = match emit {
                QasmEmitFormat::Qasm => qasm_text,
                QasmEmitFormat::Cudaq => {
                    let mut buf = String::from("#include <cudaq.h>\n\n");
                    let mut used_names = std::collections::HashSet::new();
                    for c in &circuits {
                        let snippet = circuit_to_cudaq(c);
                        let mut body = snippet
                            .strip_prefix("#include <cudaq.h>\n\n")
                            .unwrap_or(&snippet)
                            .to_string();
                        if let Some(rest) = body.strip_prefix("struct ") {
                            if let Some(sp_idx) = rest.find(|ch: char| ch.is_whitespace() || ch == '{') {
                                let base = rest[..sp_idx].to_string();
                                if !used_names.insert(base.clone()) {
                                    let mut suffix = 2usize;
                                    let mut cand = format!("{base}_{suffix}");
                                    while !used_names.insert(cand.clone()) {
                                        suffix += 1;
                                        cand = format!("{base}_{suffix}");
                                    }
                                    body = format!("struct {cand}{}", &rest[sp_idx..]);
                                }
                            }
                        }
                        buf.push_str(&body);
                        buf.push('\n');
                    }
                    buf
                }
            };

            let resource_lines: Vec<String> = circuits
                .iter()
                .map(|c| {
                    let est = estimate_resources(c);
                    let backend = match est.recommended_backend {
                        SimBackend::CliffordTableau => "CliffordTableau",
                        SimBackend::StatevectorFcma => "StatevectorFcma",
                        SimBackend::MpsTensorNet => "MpsTensorNet",
                        SimBackend::QpuExport => "QpuExport",
                    };
                    format!(
                        "qkernel {}: qubits={}, cbits={}, gate_1q={}, gate_2q={}, t_count={}, depth={}, is_clifford={}, backend={}",
                        c.name,
                        est.num_qubits,
                        est.num_cbits,
                        est.gate_1q,
                        est.gate_2q,
                        est.t_count,
                        est.depth,
                        est.is_clifford,
                        backend
                    )
                })
                .collect();

            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                fs::write(&out_path, &emitted).map_err(|e| e.to_string())?;
                for line in &equiv_lines {
                    println!("{line}");
                }
                if resources {
                    for line in &resource_lines {
                        println!("{line}");
                    }
                }
            } else {
                print!("{emitted}");
                for line in &equiv_lines {
                    println!("// {line}");
                }
                if resources {
                    for line in &resource_lines {
                        println!("// {line}");
                    }
                }
            }
            Ok(0)
        }
        Cmd::New { name } => Ok(if scaffold::cmd_new(&name) == ExitCode::SUCCESS {
            0
        } else {
            1
        }),
        Cmd::Test {
            path,
            sanitize,
            filter,
            format,
        } => {
            if path.as_deref() == Some(Path::new("-")) {
                let (_label, test_src) = read_source_arg(Path::new("-"))?;
                if format == OutputFormat::Json {
                    let rep = check_source_json(0, "<stdin>", &test_src);
                    if !rep.ok {
                        let json = to_pretty_json(&rep).map_err(|e| e.to_string())?;
                        println!("{json}");
                        return Ok(1);
                    }
                }
                let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
                let tmp_file = tmp.path().join("stdin_test.ph");
                fs::write(&tmp_file, &test_src)
                    .map_err(|e| format!("failed to write temporary stdin test file: {e}"))?;
                let code = scaffold::cmd_test_with_options(
                    Some(&tmp_file),
                    sanitize,
                    filter.as_deref(),
                    format == OutputFormat::Json,
                );
                return Ok(if code == ExitCode::SUCCESS { 0 } else { 1 });
            }
            let code = scaffold::cmd_test_with_options(
                path.as_deref(),
                sanitize,
                filter.as_deref(),
                format == OutputFormat::Json,
            );
            Ok(if code == ExitCode::SUCCESS { 0 } else { 1 })
        }
        Cmd::Bindgen { header, out } => {
            Ok(if bindgen::cmd_bindgen(&header, out.as_deref()) == ExitCode::SUCCESS {
                0
            } else {
                1
            })
        }
        Cmd::WasmLint { file, format } => Ok(wasm_lint::cmd_wasm_lint(&file, format)),
        Cmd::AgentSpec {
            format,
            gbnf,
            workspace,
            full,
        } => Ok(
            if agent_spec::cmd_agent_spec(format, gbnf.as_deref(), workspace.as_deref(), full)
                == ExitCode::SUCCESS
            {
                0
            } else {
                1
            },
        ),
        Cmd::Skill { format, out } => skill::cmd_skill(format.as_deref(), out.as_deref()),
        Cmd::Migrate {
            file,
            out,
            lossless,
            verify_equiv,
        } => Ok(
            if migrate::cmd_migrate(&file, out.as_deref(), lossless, verify_equiv)
                == ExitCode::SUCCESS
            {
                0
            } else {
                1
            },
        ),
        Cmd::Lift {
            file,
            out,
            verify_equiv,
        } => Ok(
            if lift::cmd_lift(&file, out.as_deref(), verify_equiv) == ExitCode::SUCCESS {
                0
            } else {
                1
            },
        ),
        Cmd::Evolve { sub } => Ok(if evolve_cmd::cmd_evolve(sub) == ExitCode::SUCCESS {
            0
        } else {
            1
        }),
        Cmd::Lsp { stdio } => Ok(if lsp_cmd::cmd_lsp(stdio) == ExitCode::SUCCESS {
            0
        } else {
            1
        }),
        Cmd::Pkg { sub } => Ok(if pkg_cmd::cmd_pkg(&sub) == ExitCode::SUCCESS {
            0
        } else {
            1
        }),
    }
}

fn phpt_to_patch_op(decoded: &DecodedPhpt, src: &str) -> Result<PatchOp, String> {
    match decoded {
        DecodedPhpt::Source(sp) => sp.to_patch_op().map_err(|e| e.to_string()),
        DecodedPhpt::Compact(cp) => match cp {
            PhptPatch::SwapSchedule { node_id, schedule } => {
                let ast_id = resolve_graph_node_to_ast_id(src, *node_id).ok_or_else(|| {
                    format!("PHPT SwapSchedule node_id {node_id} did not resolve to any AST node")
                })?;
                Ok(PatchOp::SwapSchedule {
                    target_id: Some(ast_id),
                    target_fn: None,
                    attrs: schedule.to_phase_attrs(),
                })
            }
            PhptPatch::SwapScheduleFastMath { node_id, schedule } => {
                let ast_id = resolve_graph_node_to_ast_id(src, *node_id).ok_or_else(|| {
                    format!("PHPT SwapScheduleFastMath node_id {node_id} did not resolve to any AST node")
                })?;
                let mut attrs = schedule.to_phase_attrs();
                attrs.push("#fast_math".to_string());
                Ok(PatchOp::SwapSchedule {
                    target_id: Some(ast_id),
                    target_fn: None,
                    attrs,
                })
            }
            PhptPatch::InsertAttr {
                node_id,
                attr_code,
                arg0,
                arg1,
            } => {
                let ast_id = resolve_graph_node_to_ast_id(src, *node_id).ok_or_else(|| {
                    format!("PHPT InsertAttr node_id {node_id} did not resolve to any AST node")
                })?;
                let attr_src = match *attr_code {
                    1 => "#inline".to_string(),
                    2 => format!("#tile({arg0}, {arg1})"),
                    3 => "#simd".to_string(),
                    4 => "#gpu".to_string(),
                    5 => "#fast_math".to_string(),
                    6 => format!("#unroll({arg0})"),
                    code => return Err(format!("unknown PHPT attr_code: {code}")),
                };
                Ok(PatchOp::InsertAttr {
                    target_id: Some(ast_id),
                    target_fn: None,
                    attr_src,
                })
            }
            PhptPatch::DeleteNode { node_id, .. } => {
                let ast_id = resolve_graph_node_to_ast_id(src, *node_id).ok_or_else(|| {
                    format!("PHPT DeleteNode node_id {node_id} did not resolve to any AST node")
                })?;
                Ok(PatchOp::DeleteNode {
                    target_id: Some(ast_id),
                    target_fn: None,
                })
            }
            PhptPatch::ReplaceNode { .. } | PhptPatch::AddContract { .. } => Err(
                "compact 20-24B PHPT ReplaceNode/AddContract lacks source payload; use source-payload PHPT (`encode_phpt_source`)".to_string(),
            ),
        },
    }
}

fn resolve_graph_node_id(
    prog: &Program,
    target_id: Option<u32>,
    target_fn: Option<&str>,
) -> Result<u32, String> {
    let mut p = prog.clone();
    renumber_preorder(&mut p);
    let ir = ast_to_graph(&p);
    if let Some(name) = target_fn {
        return ir
            .nodes
            .iter()
            .find(|n| {
                matches!(n.kind, NodeKind::FnDecl | NodeKind::QKernelDecl)
                    && n.op_or_name_str
                        .and_then(|sid| ir.strings.get(sid as usize))
                        .map(String::as_str)
                        == Some(name)
            })
            .map(|n| n.id)
            .ok_or_else(|| format!("target function `{name}` not found in Graph IR"));
    }
    if let Some(tid) = target_id {
        if (tid as usize) < ir.nodes.len() {
            return Ok(tid);
        }
        return Err(format!(
            "target node_id {tid} out of bounds (Graph IR has {} nodes)",
            ir.nodes.len()
        ));
    }
    Err("patch operation missing both target_id and target_fn".to_string())
}

fn validate_op_target(prog: &Program, op: &PatchOp) -> Result<(), String> {
    match op {
        PatchOp::InsertNode {
            position: phase_agent::InsertPosition::TopLevel,
            target_id: None,
            target_fn: None,
            ..
        } => Ok(()),
        PatchOp::ReplaceNode {
            target_id,
            target_fn,
            ..
        }
        | PatchOp::InsertNode {
            target_id,
            target_fn,
            ..
        }
        | PatchOp::DeleteNode {
            target_id,
            target_fn,
        }
        | PatchOp::InsertAttr {
            target_id,
            target_fn,
            ..
        }
        | PatchOp::SwapSchedule {
            target_id,
            target_fn,
            ..
        } => {
            if let Some(tid) = target_id {
                let mut p = prog.clone();
                renumber_preorder(&mut p);
                if !ast_contains_node_id(&p, *tid) {
                    return Err(format!("AST target_id {tid} not found"));
                }
                return Ok(());
            }
            if let Some(name) = target_fn.as_deref() {
                let _ = resolve_graph_node_id(prog, None, Some(name))?;
                return Ok(());
            }
            Err("patch operation missing target_id and target_fn".to_string())
        }
        PatchOp::AddContract { target_fn, .. } => {
            let _ = resolve_graph_node_id(prog, None, Some(target_fn.as_str()))?;
            Ok(())
        }
    }
}

fn ast_contains_node_id(prog: &Program, target_id: u32) -> bool {
    build_query_nodes(prog, None)
        .into_iter()
        .any(|n| n.node_id == target_id)
}

fn can_encode_compact_schedule(attrs: &[String]) -> bool {
    let mut tile_ok = true;
    let mut unroll_ok = true;
    let mut all_known = true;
    for raw in attrs {
        let s = raw.trim().trim_start_matches('#');
        if matches!(s, "gpu" | "simd" | "fast_math") {
            continue;
        } else if let Some(rest) = s.strip_prefix("tile(").and_then(|x| x.strip_suffix(')')) {
            let parts: Vec<&str> = rest.split(',').collect();
            if parts.len() == 1 {
                tile_ok &= parts[0].trim().parse::<u16>().is_ok_and(|v| v >= 1);
            } else if parts.len() == 2 {
                let a = parts[0].trim().parse::<u16>().ok();
                let b = parts[1].trim().parse::<u16>().ok();
                tile_ok &= matches!((a, b), (Some(x), Some(y)) if x >= 1 && x == y);
            } else {
                tile_ok = false;
            }
        } else if let Some(rest) = s.strip_prefix("unroll(").and_then(|x| x.strip_suffix(')')) {
            unroll_ok &= rest
                .trim()
                .parse::<u8>()
                .is_ok_and(|v| matches!(v, 1 | 2 | 4));
        } else {
            all_known = false;
        }
    }
    tile_ok && unroll_ok && all_known
}

fn parse_schedule_from_attrs(attrs: &[String]) -> (ScheduleConfig, bool) {
    let mut has_gpu = false;
    let mut has_simd = false;
    let mut has_fast = false;
    let mut has_assume = false;
    let mut tile: u16 = 1;
    let mut unroll: u8 = 1;
    let mut soa_fuse: Option<u8> = None;
    let mut explicit_backend: Option<BackendKind> = None;

    for raw in attrs {
        let s = raw.trim().trim_start_matches('#');
        if s == "gpu" {
            has_gpu = true;
        } else if s == "simd" || s.starts_with("simd(") {
            has_simd = true;
        } else if s == "fast_math" {
            has_fast = true;
        } else if s == "assume_contracts" {
            has_assume = true;
        } else if let Some(rest) = s.strip_prefix("schedule(").and_then(|x| x.strip_suffix(')')) {
            match rest.trim().trim_matches('"') {
                "cpu_gcd" => explicit_backend = Some(BackendKind::CpuGcd),
                "sme2_1t" => explicit_backend = Some(BackendKind::CpuSme2_1T),
                "sme2_gcd" => explicit_backend = Some(BackendKind::CpuSme2Gcd),
                "metal_gpu" => explicit_backend = Some(BackendKind::MetalGpu),
                "metal_msl" => explicit_backend = Some(BackendKind::MetalMsl),
                "metal_mps" | "metal_mpsgraph" => explicit_backend = Some(BackendKind::MetalMps),
                _ => {}
            }
        } else if let Some(rest) = s.strip_prefix("fuse(").and_then(|x| x.strip_suffix(')')) {
            if let Ok(v) = rest.trim().parse::<u8>() {
                if v <= 3 {
                    soa_fuse = Some(v);
                }
            }
        } else if let Some(rest) = s.strip_prefix("tile(").and_then(|x| x.strip_suffix(')')) {
            if let Some(first) = rest.split(',').next() {
                if let Ok(v) = first.trim().parse::<u16>() {
                    tile = v.max(1);
                }
            }
        } else if let Some(rest) = s.strip_prefix("unroll(").and_then(|x| x.strip_suffix(')')) {
            if let Ok(v) = rest.trim().parse::<u8>() {
                if matches!(v, 1 | 2 | 4) {
                    unroll = v;
                }
            }
        }
    }

    let backend = explicit_backend.unwrap_or_else(|| {
        if has_gpu {
            BackendKind::MetalGpu
        } else if has_simd {
            BackendKind::Neon1T
        } else {
            BackendKind::ScalarBaseline
        }
    });

    (
        ScheduleConfig {
            backend,
            tile,
            unroll,
            soa_fuse: soa_fuse.unwrap_or(0),
            requires_assume: has_assume,
            faulty_inject: false,
        },
        has_fast,
    )
}

fn patch_req_to_phpt(prog: &Program, req: &PatchRequest) -> Result<Vec<u8>, String> {
    if req.ops.is_empty() {
        return Err("cannot emit PHPT from empty PatchRequest".to_string());
    }
    if req.ops.len() > 1 {
        return Err(format!(
            "--emit-phpt expects a single-op PatchRequest (got {} ops)",
            req.ops.len()
        ));
    }
    let op = &req.ops[0];
    validate_op_target(prog, op)?;

    if let PatchOp::SwapSchedule {
        target_id,
        target_fn,
        attrs,
    } = op
    {
        if can_encode_compact_schedule(attrs) {
            let node_id = resolve_graph_node_id(prog, *target_id, target_fn.as_deref())?;
            let (schedule, has_fast_math) = parse_schedule_from_attrs(attrs);
            let phpt = if has_fast_math {
                PhptPatch::SwapScheduleFastMath { node_id, schedule }
            } else {
                PhptPatch::SwapSchedule { node_id, schedule }
            };
            return Ok(encode_phpt_patch(&phpt));
        }
    }

    let sp = PhptSourcePatch::from_patch_op(op);
    encode_phpt_source(&sp).map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct QuerySpan {
    line: u32,
    col: u32,
    start: u32,
    end: u32,
}

#[derive(Serialize)]
struct QueryContract {
    kind: String,
    expr: String,
}

#[derive(Serialize)]
struct QueryNode {
    node_id: u32,
    kind: String,
    name: Option<String>,
    parent_fn: Option<String>,
    attrs: Vec<String>,
    contracts: Vec<QueryContract>,
    hir_type: Option<String>,
    span: QuerySpan,
}

#[derive(Serialize)]
struct QueryReport {
    schema_version: u32,
    path: String,
    hir_ok: bool,
    hir_diagnostics: Vec<String>,
    total_nodes: usize,
    nodes: Vec<QueryNode>,
}

fn type_param_name(tp: &TypeParam) -> String {
    match &tp.kind {
        TypeParamKind::Type { name, .. } | TypeParamKind::Region { name } => name.clone(),
    }
}

fn format_phase_expr(expr: &Expr) -> String {
    let dummy_prog = Program {
        id: NodeId(0),
        span: expr.span,
        items: vec![Item {
            id: NodeId(0),
            span: expr.span,
            attrs: Vec::new(),
            is_pub: false,
            body: ItemBody::Fn(FnDecl {
                sig: FnSig {
                    id: NodeId(0),
                    span: expr.span,
                    name: "_q".to_string(),
                    type_params: Vec::new(),
                    params: Vec::new(),
                    in_region: None,
                    ret_type: None,
                },
                contracts: Vec::new(),
                body: Block {
                    id: NodeId(0),
                    span: expr.span,
                    stmts: Vec::new(),
                    tail: Some(Box::new(TailStmt::Expr(expr.clone()))),
                },
            }),
        }],
    };
    let s = format_program(&dummy_prog);
    if let Some(inner) = s
        .strip_prefix("fn _q() {\n")
        .and_then(|rest| rest.strip_suffix("\n}\n"))
    {
        inner
            .lines()
            .map(|l| l.strip_prefix("  ").unwrap_or(l))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        s.trim().to_string()
    }
}

fn format_attr_compact(a: &Attr) -> String {
    if a.args.is_empty() {
        format!("#{}", a.name)
    } else {
        let args: Vec<String> = a
            .args
            .iter()
            .map(|arg| format_phase_expr(&arg.value))
            .collect();
        format!("#{}({})", a.name, args.join(", "))
    }
}

fn build_query_report(
    path: &str,
    src: &str,
    filter_node: Option<u32>,
) -> Result<QueryReport, String> {
    let toks = tokenize(0, src).map_err(|e| format!("lex error: {e}"))?;
    let mut prog = parse_program(&toks).map_err(|diags| {
        diags
            .into_iter()
            .map(|d| d.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    renumber_preorder(&mut prog);

    let (hir_opt, hir_diagnostics) = match check_program(&prog) {
        Ok(h) => (Some(h), Vec::new()),
        Err(diags) => (None, diags.into_iter().map(|d| d.to_string()).collect()),
    };

    let all_nodes = build_query_nodes(&prog, hir_opt.as_ref());
    let total_nodes = all_nodes.len();
    let nodes = if let Some(target_nid) = filter_node {
        let found: Vec<QueryNode> = all_nodes
            .into_iter()
            .filter(|n| n.node_id == target_nid)
            .collect();
        if found.is_empty() {
            return Err(format!("node_id {target_nid} not found in `{path}`"));
        }
        found
    } else {
        all_nodes
    };

    Ok(QueryReport {
        schema_version: 1,
        path: path.to_string(),
        hir_ok: hir_opt.is_some(),
        hir_diagnostics,
        total_nodes,
        nodes,
    })
}

fn build_query_nodes(prog: &Program, hir: Option<&TypedHir>) -> Vec<QueryNode> {
    let mut out = Vec::new();
    let hir_ty = |id: NodeId| -> Option<String> {
        hir.and_then(|h| h.node_types.get(&id))
            .map(|t| format!("{t:?}"))
    };
    let mk_span = |sp: phase_lexer::Span| QuerySpan {
        line: sp.line,
        col: sp.col,
        start: sp.start,
        end: sp.end,
    };

    out.push(QueryNode {
        node_id: prog.id.0,
        kind: "Program".to_string(),
        name: None,
        parent_fn: None,
        attrs: Vec::new(),
        contracts: Vec::new(),
        hir_type: hir_ty(prog.id),
        span: mk_span(prog.span),
    });

    for item in &prog.items {
        let item_attrs: Vec<String> = item.attrs.iter().map(format_attr_compact).collect();
        let (kind, name, contracts) = match &item.body {
            ItemBody::Mod { name } | ItemBody::InlineMod { name, .. } => {
                ("Mod", Some(name.clone()), Vec::new())
            }
            ItemBody::Use(u) => ("Use", Some(u.path.as_joined()), Vec::new()),
            ItemBody::Const { name, .. } => ("Const", Some(name.clone()), Vec::new()),
            ItemBody::TypeAlias { name, .. } => ("TypeAlias", Some(name.clone()), Vec::new()),
            ItemBody::Struct(s) => ("StructDecl", Some(s.name.clone()), Vec::new()),
            ItemBody::SoaTable(s) => ("SoaTableDecl", Some(s.name.clone()), Vec::new()),
            ItemBody::Enum(e) => ("EnumDecl", Some(e.name.clone()), Vec::new()),
            ItemBody::Extern(ext) => ("ExternDecl", Some(ext.abi.clone()), Vec::new()),
            ItemBody::Fn(f) => {
                let cs = f
                    .contracts
                    .iter()
                    .map(|c| QueryContract {
                        kind: match c.kind {
                            ContractKind::Requires => "requires".to_string(),
                            ContractKind::Ensures => "ensures".to_string(),
                        },
                        expr: format_phase_expr(&c.expr),
                    })
                    .collect();
                ("FnDecl", Some(f.sig.name.clone()), cs)
            }
            ItemBody::QKernel(q) => {
                let cs = q
                    .contracts
                    .iter()
                    .map(|c| QueryContract {
                        kind: match c.kind {
                            ContractKind::Requires => "requires".to_string(),
                            ContractKind::Ensures => "ensures".to_string(),
                        },
                        expr: format_phase_expr(&c.expr),
                    })
                    .collect();
                ("QKernelDecl", Some(q.name.clone()), cs)
            }
        };

        out.push(QueryNode {
            node_id: item.id.0,
            kind: kind.to_string(),
            name: name.clone(),
            parent_fn: None,
            attrs: item_attrs,
            contracts,
            hir_type: hir_ty(item.id),
            span: mk_span(item.span),
        });

        let parent_fn = name.as_deref();
        for attr in &item.attrs {
            collect_query_attr(attr, parent_fn, hir, &mut out);
        }

        match &item.body {
            ItemBody::Mod { .. } | ItemBody::InlineMod { .. } | ItemBody::Use(_) => {}
            ItemBody::Const { ty, value, .. } => {
                collect_query_type_expr(ty, parent_fn, hir, &mut out);
                collect_query_expr(value, parent_fn, hir, &mut out);
            }
            ItemBody::TypeAlias {
                type_params, ty, ..
            } => {
                for tp in type_params {
                    out.push(QueryNode {
                        node_id: tp.id.0,
                        kind: "TypeParam".to_string(),
                        name: Some(type_param_name(tp)),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(tp.id),
                        span: mk_span(tp.span),
                    });
                }
                collect_query_type_expr(ty, parent_fn, hir, &mut out);
            }
            ItemBody::Struct(s) => {
                for tp in &s.type_params {
                    out.push(QueryNode {
                        node_id: tp.id.0,
                        kind: "TypeParam".to_string(),
                        name: Some(type_param_name(tp)),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(tp.id),
                        span: mk_span(tp.span),
                    });
                }
                for f in &s.fields {
                    out.push(QueryNode {
                        node_id: f.id.0,
                        kind: "Field".to_string(),
                        name: Some(f.name.clone()),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(f.id),
                        span: mk_span(f.span),
                    });
                    collect_query_type_expr(&f.ty, parent_fn, hir, &mut out);
                }
            }
            ItemBody::SoaTable(s) => {
                for tp in &s.type_params {
                    out.push(QueryNode {
                        node_id: tp.id.0,
                        kind: "TypeParam".to_string(),
                        name: Some(type_param_name(tp)),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(tp.id),
                        span: mk_span(tp.span),
                    });
                }
                for f in &s.fields {
                    out.push(QueryNode {
                        node_id: f.id.0,
                        kind: "SoaField".to_string(),
                        name: Some(f.name.clone()),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: if f.is_cold {
                            vec!["@cold".to_string()]
                        } else {
                            vec!["@hot".to_string()]
                        },
                        contracts: Vec::new(),
                        hir_type: hir_ty(f.id),
                        span: mk_span(f.span),
                    });
                    collect_query_type_expr(&f.ty, parent_fn, hir, &mut out);
                }
            }
            ItemBody::Enum(e) => {
                for tp in &e.type_params {
                    out.push(QueryNode {
                        node_id: tp.id.0,
                        kind: "TypeParam".to_string(),
                        name: Some(type_param_name(tp)),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(tp.id),
                        span: mk_span(tp.span),
                    });
                }
                for v in &e.variants {
                    out.push(QueryNode {
                        node_id: v.id.0,
                        kind: "Variant".to_string(),
                        name: Some(v.name.clone()),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(v.id),
                        span: mk_span(v.span),
                    });
                    for p in &v.payload {
                        collect_query_type_expr(p, parent_fn, hir, &mut out);
                    }
                }
            }
            ItemBody::Fn(f) => {
                for tp in &f.sig.type_params {
                    out.push(QueryNode {
                        node_id: tp.id.0,
                        kind: "TypeParam".to_string(),
                        name: Some(type_param_name(tp)),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(tp.id),
                        span: mk_span(tp.span),
                    });
                }
                for p in &f.sig.params {
                    out.push(QueryNode {
                        node_id: p.id.0,
                        kind: "Param".to_string(),
                        name: Some(p.name.clone()),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(p.id),
                        span: mk_span(p.span),
                    });
                    collect_query_type_expr(&p.ty, parent_fn, hir, &mut out);
                }
                if let Some(r) = &f.sig.ret_type {
                    collect_query_type_expr(r, parent_fn, hir, &mut out);
                }
                for cl in &f.contracts {
                    out.push(QueryNode {
                        node_id: cl.id.0,
                        kind: "Contract".to_string(),
                        name: Some(match cl.kind {
                            ContractKind::Requires => "requires".to_string(),
                            ContractKind::Ensures => "ensures".to_string(),
                        }),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: vec![QueryContract {
                            kind: match cl.kind {
                                ContractKind::Requires => "requires".to_string(),
                                ContractKind::Ensures => "ensures".to_string(),
                            },
                            expr: format_phase_expr(&cl.expr),
                        }],
                        hir_type: hir_ty(cl.id),
                        span: mk_span(cl.span),
                    });
                    collect_query_expr(&cl.expr, parent_fn, hir, &mut out);
                }
                collect_query_block(&f.body, parent_fn, hir, &mut out);
            }
            ItemBody::QKernel(q) => {
                for p in &q.params {
                    out.push(QueryNode {
                        node_id: p.id.0,
                        kind: "Param".to_string(),
                        name: Some(p.name.clone()),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(p.id),
                        span: mk_span(p.span),
                    });
                    collect_query_type_expr(&p.ty, parent_fn, hir, &mut out);
                }
                if let Some(r) = &q.ret_type {
                    collect_query_type_expr(r, parent_fn, hir, &mut out);
                }
                for cl in &q.contracts {
                    out.push(QueryNode {
                        node_id: cl.id.0,
                        kind: "Contract".to_string(),
                        name: Some(match cl.kind {
                            ContractKind::Requires => "requires".to_string(),
                            ContractKind::Ensures => "ensures".to_string(),
                        }),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: vec![QueryContract {
                            kind: match cl.kind {
                                ContractKind::Requires => "requires".to_string(),
                                ContractKind::Ensures => "ensures".to_string(),
                            },
                            expr: format_phase_expr(&cl.expr),
                        }],
                        hir_type: hir_ty(cl.id),
                        span: mk_span(cl.span),
                    });
                    collect_query_expr(&cl.expr, parent_fn, hir, &mut out);
                }
                collect_query_block(&q.body, parent_fn, hir, &mut out);
            }
            ItemBody::Extern(ext) => {
                for sig in &ext.sigs {
                    out.push(QueryNode {
                        node_id: sig.id.0,
                        kind: "FnSig".to_string(),
                        name: Some(sig.name.clone()),
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(sig.id),
                        span: mk_span(sig.span),
                    });
                    for tp in &sig.type_params {
                        out.push(QueryNode {
                            node_id: tp.id.0,
                            kind: "TypeParam".to_string(),
                            name: Some(type_param_name(tp)),
                            parent_fn: parent_fn.map(ToString::to_string),
                            attrs: Vec::new(),
                            contracts: Vec::new(),
                            hir_type: hir_ty(tp.id),
                            span: mk_span(tp.span),
                        });
                    }
                    for p in &sig.params {
                        out.push(QueryNode {
                            node_id: p.id.0,
                            kind: "Param".to_string(),
                            name: Some(p.name.clone()),
                            parent_fn: parent_fn.map(ToString::to_string),
                            attrs: Vec::new(),
                            contracts: Vec::new(),
                            hir_type: hir_ty(p.id),
                            span: mk_span(p.span),
                        });
                        collect_query_type_expr(&p.ty, parent_fn, hir, &mut out);
                    }
                    if let Some(r) = &sig.ret_type {
                        collect_query_type_expr(r, parent_fn, hir, &mut out);
                    }
                }
            }
        }
    }
    out
}

fn collect_query_attr(
    attr: &Attr,
    parent_fn: Option<&str>,
    hir: Option<&TypedHir>,
    out: &mut Vec<QueryNode>,
) {
    let hir_ty = |id: NodeId| -> Option<String> {
        hir.and_then(|h| h.node_types.get(&id))
            .map(|t| format!("{t:?}"))
    };
    let mk_span = |sp: phase_lexer::Span| QuerySpan {
        line: sp.line,
        col: sp.col,
        start: sp.start,
        end: sp.end,
    };

    out.push(QueryNode {
        node_id: attr.id.0,
        kind: "Attr".to_string(),
        name: Some(attr.name.clone()),
        parent_fn: parent_fn.map(ToString::to_string),
        attrs: Vec::new(),
        contracts: Vec::new(),
        hir_type: hir_ty(attr.id),
        span: mk_span(attr.span),
    });
    for arg in &attr.args {
        out.push(QueryNode {
            node_id: arg.id.0,
            kind: "Arg".to_string(),
            name: arg.name.clone(),
            parent_fn: parent_fn.map(ToString::to_string),
            attrs: Vec::new(),
            contracts: Vec::new(),
            hir_type: hir_ty(arg.id),
            span: mk_span(arg.span),
        });
        collect_query_expr(&arg.value, parent_fn, hir, out);
    }
}

fn collect_query_type_expr(
    ty: &TypeExpr,
    parent_fn: Option<&str>,
    hir: Option<&TypedHir>,
    out: &mut Vec<QueryNode>,
) {
    let hir_ty = |id: NodeId| -> Option<String> {
        hir.and_then(|h| h.node_types.get(&id))
            .map(|t| format!("{t:?}"))
    };
    let mk_span = |sp: phase_lexer::Span| QuerySpan {
        line: sp.line,
        col: sp.col,
        start: sp.start,
        end: sp.end,
    };

    out.push(QueryNode {
        node_id: ty.id.0,
        kind: "TypeExpr".to_string(),
        name: None,
        parent_fn: parent_fn.map(ToString::to_string),
        attrs: Vec::new(),
        contracts: Vec::new(),
        hir_type: hir_ty(ty.id),
        span: mk_span(ty.span),
    });
    match &ty.base {
        BaseType::Named { type_args, .. } => {
            for t in type_args {
                collect_query_type_expr(t, parent_fn, hir, out);
            }
        }
        BaseType::QReg { dim: ConstDim::Expr(e) } => {
            collect_query_expr(e, parent_fn, hir, out);
        }
        BaseType::Tensor { elem, dims } => {
            collect_query_type_expr(elem, parent_fn, hir, out);
            for d in dims {
                collect_query_expr(d, parent_fn, hir, out);
            }
        }
        BaseType::Mps { elem, length, chi } => {
            collect_query_type_expr(elem, parent_fn, hir, out);
            collect_query_expr(length, parent_fn, hir, out);
            collect_query_expr(chi, parent_fn, hir, out);
        }
        BaseType::Ref { inner, .. } => match inner.as_ref() {
            RefInner::Slice { elem, len } => {
                collect_query_type_expr(elem, parent_fn, hir, out);
                if let Some(l) = len {
                    collect_query_expr(l, parent_fn, hir, out);
                }
            }
            RefInner::Type(t) => collect_query_type_expr(t, parent_fn, hir, out),
        },
        BaseType::Ptr { inner, .. } => collect_query_type_expr(inner, parent_fn, hir, out),
        BaseType::Array { elem, len } => {
            collect_query_type_expr(elem, parent_fn, hir, out);
            collect_query_expr(len, parent_fn, hir, out);
        }
        BaseType::Tuple(ts) => {
            for t in ts {
                collect_query_type_expr(t, parent_fn, hir, out);
            }
        }
        BaseType::Fn { params, ret, .. } => {
            for p in params {
                collect_query_type_expr(p, parent_fn, hir, out);
            }
            if let Some(r) = ret {
                collect_query_type_expr(r, parent_fn, hir, out);
            }
        }
        BaseType::QBit | BaseType::QReg { .. } | BaseType::Unit => {}
    }
}

fn collect_query_cast_type(
    ct: &CastType,
    parent_fn: Option<&str>,
    hir: Option<&TypedHir>,
    out: &mut Vec<QueryNode>,
) {
    match ct {
        CastType::Path(_) => {}
        CastType::Ptr { inner, .. } => collect_query_cast_type(inner, parent_fn, hir, out),
        CastType::Paren(t) => collect_query_type_expr(t, parent_fn, hir, out),
    }
}

fn collect_query_pattern(
    pat: &Pattern,
    parent_fn: Option<&str>,
    hir: Option<&TypedHir>,
    out: &mut Vec<QueryNode>,
) {
    let hir_ty = |id: NodeId| -> Option<String> {
        hir.and_then(|h| h.node_types.get(&id))
            .map(|t| format!("{t:?}"))
    };
    let mk_span = |sp: phase_lexer::Span| QuerySpan {
        line: sp.line,
        col: sp.col,
        start: sp.start,
        end: sp.end,
    };

    let nm = match &pat.kind {
        PatternKind::Path(p) => Some(p.as_joined()),
        PatternKind::VariantTuple { path, .. } => Some(path.as_joined()),
        PatternKind::Wildcard => Some("_".to_string()),
        PatternKind::Int { raw, .. } => Some(raw.clone()),
        PatternKind::Char(c) => Some(format!("'{c}'")),
        PatternKind::Bool(b) => Some(b.to_string()),
        PatternKind::Str(s) => Some(format!("{s:?}")),
        PatternKind::Tuple(_) => None,
    };
    out.push(QueryNode {
        node_id: pat.id.0,
        kind: "Pattern".to_string(),
        name: nm,
        parent_fn: parent_fn.map(ToString::to_string),
        attrs: Vec::new(),
        contracts: Vec::new(),
        hir_type: hir_ty(pat.id),
        span: mk_span(pat.span),
    });
    match &pat.kind {
        PatternKind::VariantTuple { patterns, .. } | PatternKind::Tuple(patterns) => {
            for p in patterns {
                collect_query_pattern(p, parent_fn, hir, out);
            }
        }
        _ => {}
    }
}

fn collect_query_block(
    blk: &Block,
    parent_fn: Option<&str>,
    hir: Option<&TypedHir>,
    out: &mut Vec<QueryNode>,
) {
    let hir_ty = |id: phase_ast::NodeId| -> Option<String> {
        hir.and_then(|h| h.node_types.get(&id))
            .map(|t| format!("{t:?}"))
    };
    let mk_span = |sp: phase_lexer::Span| QuerySpan {
        line: sp.line,
        col: sp.col,
        start: sp.start,
        end: sp.end,
    };

    out.push(QueryNode {
        node_id: blk.id.0,
        kind: "Block".to_string(),
        name: None,
        parent_fn: parent_fn.map(ToString::to_string),
        attrs: Vec::new(),
        contracts: Vec::new(),
        hir_type: hir_ty(blk.id),
        span: mk_span(blk.span),
    });
    for s in &blk.stmts {
        collect_query_stmt(s, parent_fn, hir, out);
    }
    if let Some(t) = &blk.tail {
        collect_query_tail(t, parent_fn, hir, out);
    }
}

fn collect_query_stmt(
    stmt: &Stmt,
    parent_fn: Option<&str>,
    hir: Option<&TypedHir>,
    out: &mut Vec<QueryNode>,
) {
    let hir_ty = |id: phase_ast::NodeId| -> Option<String> {
        hir.and_then(|h| h.node_types.get(&id))
            .map(|t| format!("{t:?}"))
    };
    let mk_span = |sp: phase_lexer::Span| QuerySpan {
        line: sp.line,
        col: sp.col,
        start: sp.start,
        end: sp.end,
    };

    match stmt {
        Stmt::Tail(t) => collect_query_tail(t, parent_fn, hir, out),
        Stmt::ParBlock {
            id,
            span,
            attrs,
            body,
        } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "ParBlock".to_string(),
                name: None,
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: attrs.iter().map(format_attr_compact).collect(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            for a in attrs {
                collect_query_attr(a, parent_fn, hir, out);
            }
            collect_query_block(body, parent_fn, hir, out);
        }
        Stmt::ParFor {
            id,
            span,
            attrs,
            var,
            var_id,
            iter,
            body,
            ..
        } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "ParFor".to_string(),
                name: Some(var.clone()),
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: attrs.iter().map(format_attr_compact).collect(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            for a in attrs {
                collect_query_attr(a, parent_fn, hir, out);
            }
            out.push(QueryNode {
                node_id: var_id.0,
                kind: "LoopVar".to_string(),
                name: Some(var.clone()),
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: Vec::new(),
                contracts: Vec::new(),
                hir_type: hir_ty(*var_id),
                span: mk_span(*span),
            });
            collect_query_expr(iter, parent_fn, hir, out);
            collect_query_block(body, parent_fn, hir, out);
        }
        Stmt::For {
            id,
            span,
            attrs,
            var,
            var_id,
            iter,
            body,
            ..
        } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "For".to_string(),
                name: Some(var.clone()),
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: attrs.iter().map(format_attr_compact).collect(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            for a in attrs {
                collect_query_attr(a, parent_fn, hir, out);
            }
            out.push(QueryNode {
                node_id: var_id.0,
                kind: "LoopVar".to_string(),
                name: Some(var.clone()),
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: Vec::new(),
                contracts: Vec::new(),
                hir_type: hir_ty(*var_id),
                span: mk_span(*span),
            });
            collect_query_expr(iter, parent_fn, hir, out);
            collect_query_block(body, parent_fn, hir, out);
        }
        Stmt::While {
            id,
            span,
            cond,
            body,
        } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "While".to_string(),
                name: None,
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: Vec::new(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            collect_query_expr(cond, parent_fn, hir, out);
            collect_query_block(body, parent_fn, hir, out);
        }
        Stmt::Unsafe { id, span, body } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "Unsafe".to_string(),
                name: None,
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: Vec::new(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            collect_query_block(body, parent_fn, hir, out);
        }
    }
}

fn collect_query_tail(
    t: &TailStmt,
    parent_fn: Option<&str>,
    hir: Option<&TypedHir>,
    out: &mut Vec<QueryNode>,
) {
    let hir_ty = |id: phase_ast::NodeId| -> Option<String> {
        hir.and_then(|h| h.node_types.get(&id))
            .map(|t| format!("{t:?}"))
    };
    let mk_span = |sp: phase_lexer::Span| QuerySpan {
        line: sp.line,
        col: sp.col,
        start: sp.start,
        end: sp.end,
    };

    match t {
        TailStmt::Let {
            id,
            span,
            attrs,
            pattern,
            ty,
            init,
            ..
        } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "Let".to_string(),
                name: None,
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: attrs.iter().map(format_attr_compact).collect(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            for a in attrs {
                collect_query_attr(a, parent_fn, hir, out);
            }
            collect_query_pattern(pattern, parent_fn, hir, out);
            if let Some(t) = ty {
                collect_query_type_expr(t, parent_fn, hir, out);
            }
            collect_query_expr(init, parent_fn, hir, out);
        }
        TailStmt::Assign { id, span, lhs, rhs, .. } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "Assign".to_string(),
                name: None,
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: Vec::new(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            collect_query_expr(lhs, parent_fn, hir, out);
            collect_query_expr(rhs, parent_fn, hir, out);
        }
        TailStmt::Return { id, span, value } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "Return".to_string(),
                name: None,
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: Vec::new(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            if let Some(v) = value {
                collect_query_expr(v, parent_fn, hir, out);
            }
        }
        TailStmt::Break { id, span, value } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "Break".to_string(),
                name: None,
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: Vec::new(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            if let Some(v) = value {
                collect_query_expr(v, parent_fn, hir, out);
            }
        }
        TailStmt::Continue { id, span } => out.push(QueryNode {
            node_id: id.0,
            kind: "Continue".to_string(),
            name: None,
            parent_fn: parent_fn.map(ToString::to_string),
            attrs: Vec::new(),
            contracts: Vec::new(),
            hir_type: hir_ty(*id),
            span: mk_span(*span),
        }),
        TailStmt::Invariant { id, span, cond } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "Invariant".to_string(),
                name: None,
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: Vec::new(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            collect_query_expr(cond, parent_fn, hir, out);
        }
        TailStmt::Assert { id, span, cond } => {
            out.push(QueryNode {
                node_id: id.0,
                kind: "Assert".to_string(),
                name: None,
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: Vec::new(),
                contracts: Vec::new(),
                hir_type: hir_ty(*id),
                span: mk_span(*span),
            });
            collect_query_expr(cond, parent_fn, hir, out);
        }
        TailStmt::Expr(e) => collect_query_expr(e, parent_fn, hir, out),
    }
}

fn collect_query_expr(
    e: &Expr,
    parent_fn: Option<&str>,
    hir: Option<&TypedHir>,
    out: &mut Vec<QueryNode>,
) {
    if let ExprKind::Block(b) = &e.kind {
        collect_query_block(b, parent_fn, hir, out);
        return;
    }

    let hir_ty = |id: NodeId| -> Option<String> {
        hir.and_then(|h| h.node_types.get(&id))
            .map(|t| format!("{t:?}"))
    };
    let mk_span = |sp: phase_lexer::Span| QuerySpan {
        line: sp.line,
        col: sp.col,
        start: sp.start,
        end: sp.end,
    };

    let (kind_name, nm) = match &e.kind {
        ExprKind::Literal(_) => ("Literal", Some(format_phase_expr(e))),
        ExprKind::Path(p) => ("Path", Some(p.as_joined())),
        ExprKind::Unit => ("Unit", None),
        ExprKind::Tuple(_) => ("Tuple", None),
        ExprKind::Array(_) => ("Array", None),
        ExprKind::Block(_) => unreachable!(),
        ExprKind::Region { name, .. } => ("Region", Some(name.clone())),
        ExprKind::Alloc { .. } => ("Alloc", None),
        ExprKind::QRegNew { .. } => ("QRegNew", None),
        ExprKind::TensorNew { .. } => ("TensorNew", None),
        ExprKind::MpsNew { .. } => ("MpsNew", None),
        ExprKind::TensorContract { .. } => ("TensorContract", None),
        ExprKind::Unary { .. } => ("Unary", None),
        ExprKind::Binary { .. } => ("Binary", None),
        ExprKind::Range { .. } => ("Range", None),
        ExprKind::Cast { .. } => ("Cast", None),
        ExprKind::FieldAccess { field, .. } => ("FieldAccess", Some(field.clone())),
        ExprKind::Index { .. } => ("Index", None),
        ExprKind::Call { .. } => ("Call", None),
        ExprKind::If { .. } => ("If", None),
        ExprKind::Match { .. } => ("Match", None),
        ExprKind::ParReduce { var, .. } => ("ParReduce", Some(var.clone())),
        ExprKind::Closure { .. } => ("Closure", None),
    };
    out.push(QueryNode {
        node_id: e.id.0,
        kind: kind_name.to_string(),
        name: nm,
        parent_fn: parent_fn.map(ToString::to_string),
        attrs: Vec::new(),
        contracts: Vec::new(),
        hir_type: hir_ty(e.id),
        span: mk_span(e.span),
    });

    match &e.kind {
        ExprKind::Literal(_) | ExprKind::Path(_) | ExprKind::Unit => {}
        ExprKind::Block(_) => unreachable!(),
        ExprKind::Region { body, .. } => {
            collect_query_block(body, parent_fn, hir, out);
        }
        ExprKind::QRegNew {
            dim: ConstDim::Expr(d),
        } => {
            collect_query_expr(d, parent_fn, hir, out);
        }
        ExprKind::QRegNew { .. } => {}
        ExprKind::ParReduce {
            init,
            var,
            var_id,
            iter,
            body,
            ..
        } => {
            collect_query_expr(init, parent_fn, hir, out);
            out.push(QueryNode {
                node_id: var_id.0,
                kind: "LoopVar".to_string(),
                name: Some(var.clone()),
                parent_fn: parent_fn.map(ToString::to_string),
                attrs: Vec::new(),
                contracts: Vec::new(),
                hir_type: hir_ty(*var_id),
                span: mk_span(e.span),
            });
            collect_query_expr(iter, parent_fn, hir, out);
            collect_query_block(body, parent_fn, hir, out);
        }
        ExprKind::If { .. } => {
            let mut cur = e;
            let mut first = true;
            loop {
                let ExprKind::If {
                    cond,
                    then_block,
                    else_branch,
                } = &cur.kind
                else {
                    collect_query_expr(cur, parent_fn, hir, out);
                    break;
                };
                if !first {
                    out.push(QueryNode {
                        node_id: cur.id.0,
                        kind: "If".to_string(),
                        name: None,
                        parent_fn: parent_fn.map(ToString::to_string),
                        attrs: Vec::new(),
                        contracts: Vec::new(),
                        hir_type: hir_ty(cur.id),
                        span: mk_span(cur.span),
                    });
                }
                first = false;
                collect_query_expr(cond, parent_fn, hir, out);
                collect_query_block(then_block, parent_fn, hir, out);
                match else_branch {
                    Some(ElseBranch::Block(b)) => {
                        collect_query_block(b, parent_fn, hir, out);
                        break;
                    }
                    Some(ElseBranch::If(ie)) => {
                        cur = ie;
                    }
                    None => break,
                }
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            collect_query_expr(scrutinee, parent_fn, hir, out);
            for a in arms {
                out.push(QueryNode {
                    node_id: a.id.0,
                    kind: "MatchArm".to_string(),
                    name: None,
                    parent_fn: parent_fn.map(ToString::to_string),
                    attrs: Vec::new(),
                    contracts: Vec::new(),
                    hir_type: hir_ty(a.id),
                    span: mk_span(a.span),
                });
                collect_query_pattern(&a.pattern, parent_fn, hir, out);
                collect_query_expr(&a.body, parent_fn, hir, out);
            }
        }
        ExprKind::Call { callee, args, .. } => {
            collect_query_expr(callee, parent_fn, hir, out);
            for a in args {
                out.push(QueryNode {
                    node_id: a.id.0,
                    kind: "Arg".to_string(),
                    name: a.name.clone(),
                    parent_fn: parent_fn.map(ToString::to_string),
                    attrs: Vec::new(),
                    contracts: Vec::new(),
                    hir_type: hir_ty(a.id),
                    span: mk_span(a.span),
                });
                collect_query_expr(&a.value, parent_fn, hir, out);
            }
        }
        ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
            collect_query_expr(lhs, parent_fn, hir, out);
            collect_query_expr(rhs, parent_fn, hir, out);
        }
        ExprKind::Unary { expr: inner, .. } | ExprKind::FieldAccess { target: inner, .. } => {
            collect_query_expr(inner, parent_fn, hir, out);
        }
        ExprKind::Cast { expr: inner, ty } => {
            collect_query_expr(inner, parent_fn, hir, out);
            collect_query_cast_type(ty, parent_fn, hir, out);
        }
        ExprKind::Alloc { ty, size, .. } => {
            collect_query_type_expr(ty, parent_fn, hir, out);
            collect_query_expr(size, parent_fn, hir, out);
        }
        ExprKind::Closure { params, body, .. } => {
            for p in params {
                out.push(QueryNode {
                    node_id: p.id.0,
                    kind: "ClosureParam".to_string(),
                    name: Some(p.name.clone()),
                    parent_fn: parent_fn.map(ToString::to_string),
                    attrs: Vec::new(),
                    contracts: Vec::new(),
                    hir_type: hir_ty(p.id),
                    span: mk_span(p.span),
                });
            }
            collect_query_expr(body, parent_fn, hir, out);
        }
        ExprKind::Index { target, indices } => {
            collect_query_expr(target, parent_fn, hir, out);
            for idx in indices {
                collect_query_expr(idx, parent_fn, hir, out);
            }
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for item in es {
                collect_query_expr(item, parent_fn, hir, out);
            }
        }
        ExprKind::TensorNew {
            elem_ty,
            dims,
            args,
        } => {
            collect_query_type_expr(elem_ty, parent_fn, hir, out);
            for d in dims {
                collect_query_expr(d, parent_fn, hir, out);
            }
            for a in args {
                out.push(QueryNode {
                    node_id: a.id.0,
                    kind: "Arg".to_string(),
                    name: a.name.clone(),
                    parent_fn: parent_fn.map(ToString::to_string),
                    attrs: Vec::new(),
                    contracts: Vec::new(),
                    hir_type: hir_ty(a.id),
                    span: mk_span(a.span),
                });
                collect_query_expr(&a.value, parent_fn, hir, out);
            }
        }
        ExprKind::MpsNew {
            elem_ty,
            length,
            chi,
            args,
        } => {
            collect_query_type_expr(elem_ty, parent_fn, hir, out);
            collect_query_expr(length, parent_fn, hir, out);
            collect_query_expr(chi, parent_fn, hir, out);
            for a in args {
                out.push(QueryNode {
                    node_id: a.id.0,
                    kind: "Arg".to_string(),
                    name: a.name.clone(),
                    parent_fn: parent_fn.map(ToString::to_string),
                    attrs: Vec::new(),
                    contracts: Vec::new(),
                    hir_type: hir_ty(a.id),
                    span: mk_span(a.span),
                });
                collect_query_expr(&a.value, parent_fn, hir, out);
            }
        }
        ExprKind::TensorContract { terms, .. } => {
            for t in terms {
                out.push(QueryNode {
                    node_id: t.id.0,
                    kind: "TensorTerm".to_string(),
                    name: Some(t.tensor.clone()),
                    parent_fn: parent_fn.map(ToString::to_string),
                    attrs: Vec::new(),
                    contracts: Vec::new(),
                    hir_type: hir_ty(t.id),
                    span: mk_span(t.span),
                });
            }
        }
    }
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => ExitCode::from(code as u8),
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod ax_dx_ux_tests {
    use super::*;

    #[test]
    fn fnv1a_bytes_is_deterministic_and_sensitive() {
        let a = fnv1a_bytes(b"pub fn main() { }");
        let b = fnv1a_bytes(b"pub fn main() { }");
        let c = fnv1a_bytes(b"pub fn main() { let x: i64 = 1 }");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn build_and_run_receipt_json_fields() {
        let brec = BuildReceipt {
            schema_version: 1,
            ok: true,
            cmd: "build",
            file: "a.ph".to_string(),
            out: "a.bin".to_string(),
            abi_json: None,
            wit: None,
            target: "native".to_string(),
            opt_level: 2,
            dylib: false,
            emit_obj: false,
            bytes: 4096,
            check_ms: 1.2,
            codegen_ms: 3.4,
            link_ms: 12.5,
            total_ms: 17.1,
        };
        let bv: serde_json::Value = serde_json::to_value(&brec).expect("build json");
        assert_eq!(bv["schema_version"], 1);
        assert_eq!(bv["cmd"], "build");
        assert_eq!(bv["bytes"], 4096);

        let rrec = RunReceipt {
            schema_version: 1,
            ok: true,
            cmd: "run",
            file: "a.ph".to_string(),
            opt_level: 2,
            exit_code: 0,
            stdout: "42\n".to_string(),
            stderr: String::new(),
            check_ms: 1.0,
            codegen_ms: 2.0,
            link_ms: 10.0,
            run_ms: 0.5,
            total_ms: 13.5,
        };
        let rv: serde_json::Value = serde_json::to_value(&rrec).expect("run json");
        assert_eq!(rv["cmd"], "run");
        assert_eq!(rv["exit_code"], 0);
        assert_eq!(rv["stdout"], "42\n");
    }

    #[test]
    fn emit_ir_receipt_and_watch_verify_json_fields() {
        assert_eq!(WatchMode::Verify.as_str(), "verify");
        let irec = EmitIrReceipt {
            schema_version: 1,
            ok: true,
            cmd: "emit-ir",
            file: "<stdin>".to_string(),
            out: "out.ll".to_string(),
            target: "native".to_string(),
            opt_level: 3,
            dylib: false,
            bytes: 2048,
            idx_oob_count: 0,
            check_ms: 0.4,
            codegen_ms: 0.9,
            total_ms: 1.3,
        };
        let iv: serde_json::Value = serde_json::to_value(&irec).expect("emit-ir json");
        assert_eq!(iv["cmd"], "emit-ir");
        assert_eq!(iv["file"], "<stdin>");
        assert_eq!(iv["bytes"], 2048);
        assert_eq!(iv["idx_oob_count"], 0);

        let wrec = WatchCycleReceipt {
            schema_version: 1,
            cmd: "watch",
            cycle: 1,
            mode: WatchMode::Verify.as_str(),
            file: "a.ph".to_string(),
            ok: true,
            elapsed_ms: 2.5,
            content_hash: "0123456789abcdef".to_string(),
            error_count: 0,
            first_error: None,
            witness_sha256: Some("abcd".to_string()),
            discharged_contracts: Some(4),
            files_checked: Some(3),
            files_rechecked: Some(1),
            cache_hits: Some(2),
        };
        let wv: serde_json::Value = serde_json::to_value(&wrec).expect("watch verify json");
        assert_eq!(wv["mode"], "verify");
        assert_eq!(wv["witness_sha256"], "abcd");
        assert_eq!(wv["discharged_contracts"], 4);
        assert_eq!(wv["files_checked"], 3);
        assert_eq!(wv["files_rechecked"], 1);
        assert_eq!(wv["cache_hits"], 2);
    }

    #[test]
    fn watch_dir_incremental_cache_reuses_unchanged_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.ph");
        let b = dir.path().join("b.ph");
        fs::write(&a, "pub fn a() -> i64 { return 1; }
").expect("write a");
        fs::write(&b, "pub fn b() -> i64 { return 2; }
").expect("write b");

        let mut cache = std::collections::HashMap::new();
        let files = vec![a.clone(), b.clone()];

        // Cycle 1: cold cache rechecks both files.
        let s1 = run_dir_watch_check_verify_cached(&files, false, false, &mut cache).expect("c1");
        assert!(s1.ok);
        assert_eq!(s1.files_rechecked, 2);
        assert_eq!(s1.cache_hits, 0);

        // Cycle 2: edit only a.ph -> recheck 1, hit 1.
        fs::write(&a, "pub fn a() -> i64 { return 3; }
").expect("edit a");
        let s2 = run_dir_watch_check_verify_cached(&files, false, false, &mut cache).expect("c2");
        assert!(s2.ok);
        assert_eq!(s2.files_rechecked, 1);
        assert_eq!(s2.cache_hits, 1);

        // Cycle 3: upgrade to verify mode -> rechecks both files and captures witness.
        let s3 = run_dir_watch_check_verify_cached(&files, true, false, &mut cache).expect("c3");
        assert!(s3.ok);
        assert!(s3.any_verify);
        assert_eq!(s3.files_rechecked, 2);
        assert_eq!(s3.cache_hits, 0);

        // Cycle 4: drop b.ph -> prunes deleted entry, hits remaining a.ph.
        let files_after = vec![a.clone()];
        let s4 = run_dir_watch_check_verify_cached(&files_after, true, false, &mut cache).expect("c4");
        assert!(s4.ok);
        assert_eq!(s4.files_rechecked, 0);
        assert_eq!(s4.cache_hits, 1);
        assert_eq!(s4.pruned_entries, 1);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn watch_dir_persistent_cache_roundtrips_and_handles_corrupt_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.ph");
        let b = dir.path().join("b.ph");
        fs::write(&a, "pub fn a() -> i64 { return 10; }\n").expect("write a");
        fs::write(&b, "pub fn b() -> i64 { return 20; }\n").expect("write b");
        let files = vec![a.clone(), b.clone()];

        let mut cache = load_watch_cache(dir.path(), Some("phasec-a"));
        assert!(cache.is_empty());

        let s1 = run_dir_watch_check_verify_cached(&files, true, false, &mut cache).expect("s1");
        assert!(s1.ok);
        assert_eq!(s1.files_rechecked, 2);
        assert_eq!(s1.cache_hits, 0);
        save_watch_cache(dir.path(), Some("phasec-a"), &cache);

        let cp = watch_cache_path(dir.path());
        assert!(cp.exists());

        // Reload in a fresh map (simulates new CLI process).
        let mut reloaded_cache = load_watch_cache(dir.path(), Some("phasec-a"));
        let s2 = run_dir_watch_check_verify_cached(&files, true, false, &mut reloaded_cache).expect("s2");
        assert!(s2.ok);
        assert_eq!(s2.files_rechecked, 0);
        assert_eq!(s2.cache_hits, 2);

        // Another compiler, or one that can't say which it is, trusts none of it.
        assert!(load_watch_cache(dir.path(), Some("phasec-b")).is_empty());
        assert!(load_watch_cache(dir.path(), None).is_empty());

        // Corrupt JSON falls back gracefully to empty cache.
        fs::write(&cp, b"{not valid json").expect("corrupt write");
        assert!(load_watch_cache(dir.path(), Some("phasec-a")).is_empty());
    }

    #[test]
    fn watch_dir_cache_invalidates_when_imported_std_file_changes() {
        let root = tempfile::tempdir().expect("tempdir");
        let std_core = root.path().join("std").join("core");
        let proj = root.path().join("proj");
        fs::create_dir_all(&std_core).expect("mkdir std/core");
        fs::create_dir_all(&proj).expect("mkdir proj");

        let prelude = root.path().join("std").join("prelude.ph");
        let rt = std_core.join("rt.ph");
        fs::write(&prelude, "pub fn id(x: i64) -> i64 { x }\n").expect("write prelude");
        fs::write(&rt, "pub fn rt_val() -> i64 { 42 }\n").expect("write rt");

        let app = proj.join("app.ph");
        let plain = proj.join("plain.ph");
        fs::write(
            &app,
            "use std::core::rt::{rt_val};\npub fn a() -> i64 { rt_val() }\n",
        )
        .expect("write app");
        fs::write(&plain, "#![no_prelude]\npub fn b() -> i64 { 2 }\n").expect("write plain");

        let files = vec![app.clone(), plain.clone()];
        let mut cache = load_watch_cache(&proj, Some("phasec-a"));

        // Cycle 1: cold cache checks both files.
        let s1 = run_dir_watch_check_verify_cached(&files, false, false, &mut cache).expect("c1");
        assert!(s1.ok, "c1 failed: {:?}", s1.first_error);
        assert_eq!(s1.files_rechecked, 2);
        assert_eq!(s1.cache_hits, 0);

        // Cycle 2: unchanged files + unchanged std -> 2 cache hits.
        let s2 = run_dir_watch_check_verify_cached(&files, false, false, &mut cache).expect("c2");
        assert!(s2.ok);
        assert_eq!(s2.files_rechecked, 0);
        assert_eq!(s2.cache_hits, 2);

        // Hash before std/core/rt.ph edit.
        let std_files = std_loader::collect_std_dir_ph_files(Some(&proj));
        let h_before = hash_ph_files_with_std(&proj, &files, &std_files).expect("h_before");
        save_watch_cache(&proj, Some("phasec-a"), &cache);

        // Edit std/core/rt.ph to introduce a type mismatch in rt_val -> app.ph must invalidate!
        fs::write(&rt, "pub fn rt_val() -> bool { true }\n").expect("break rt");
        let h_after = hash_ph_files_with_std(&proj, &files, &std_files).expect("h_after");
        assert_ne!(h_before, h_after, "watch dir hash must change when std/core/rt.ph changes");

        // Reload persisted cache (simulates cross-process restart) and verify invalidation.
        let mut reloaded_cache = load_watch_cache(&proj, Some("phasec-a"));
        let s3 = run_dir_watch_check_verify_cached(&files, false, false, &mut reloaded_cache)
            .expect("c3");
        assert!(!s3.ok, "expected type mismatch after std/core/rt.ph changed return type");
        assert_eq!(s3.files_rechecked, 1, "only app.ph depends on std/core/rt.ph");
        assert_eq!(s3.cache_hits, 1, "plain.ph (#![no_prelude]) should stay cached");

        // Fix std/core/rt.ph back -> app.ph rechecks and passes again.
        fs::write(&rt, "pub fn rt_val() -> i64 { 99 }\n").expect("fix rt");
        let s4 = run_dir_watch_check_verify_cached(&files, false, false, &mut reloaded_cache)
            .expect("c4");
        assert!(s4.ok, "c4 failed: {:?}", s4.first_error);
        assert_eq!(s4.files_rechecked, 1);
        assert_eq!(s4.cache_hits, 1);
    }

    #[test]
    fn read_source_arg_reads_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("sample.ph");
        fs::write(&f, "pub fn main() { }").expect("write");
        let (label, src) = read_source_arg(&f).expect("read");
        assert!(label.ends_with("sample.ph"));
        assert_eq!(src, "pub fn main() { }");
    }

    #[test]
    fn collect_ph_files_recursive_skips_ignored_dirs_and_sorts() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
        fs::create_dir_all(dir.path().join("target")).expect("mkdir target");
        fs::create_dir_all(dir.path().join(".git")).expect("mkdir .git");
        fs::write(dir.path().join("b.ph"), "pub fn b() -> i64 { 1 }").expect("write b");
        fs::write(dir.path().join("src/a.ph"), "pub fn a() -> i64 { 2 }").expect("write a");
        fs::write(dir.path().join("src/readme.md"), "skip").expect("write md");
        fs::write(dir.path().join("target/ignored.ph"), "skip").expect("write target");
        fs::write(dir.path().join(".git/ignored.ph"), "skip").expect("write git");

        let mut files = Vec::new();
        collect_ph_files_recursive(dir.path(), &mut files).expect("collect");
        let rels: Vec<String> = files
            .iter()
            .map(|p| p.strip_prefix(dir.path()).unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(rels, vec!["b.ph", "src/a.ph"]);
    }

    #[test]
    fn hash_ph_files_detects_content_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("main.ph");
        fs::write(&f, "pub fn main() { }").expect("write v1");
        let h1 = hash_ph_files(dir.path(), std::slice::from_ref(&f)).expect("h1");
        let h2 = hash_ph_files(dir.path(), std::slice::from_ref(&f)).expect("h2");
        assert_eq!(h1, h2);
        fs::write(&f, "pub fn main() { let x: i64 = 1; }").expect("write v2");
        let h3 = hash_ph_files(dir.path(), std::slice::from_ref(&f)).expect("h3");
        assert_ne!(h1, h3);
    }

    #[test]
    fn load_and_check_str_timed_accepts_valid_and_rejects_invalid() {
        let ok = load_and_check_str_timed("pub fn main() -> i64 { return 42; }");
        assert!(ok.is_ok());
        let err = load_and_check_str_timed("pub fn main() { let x: i64 = 1; x = 2; }");
        assert!(err.is_err());
    }

    #[test]
    fn default_abi_json_path_handles_dylib_so_dll_and_plain_names() {
        assert_eq!(
            default_abi_json_path(Path::new("/tmp/libmath.dylib")),
            PathBuf::from("/tmp/libmath.abi.json")
        );
        assert_eq!(
            default_abi_json_path(Path::new("/tmp/libmath.so")),
            PathBuf::from("/tmp/libmath.abi.json")
        );
        assert_eq!(
            default_abi_json_path(Path::new("/tmp/libmath.dll")),
            PathBuf::from("/tmp/libmath.abi.json")
        );
        assert_eq!(
            default_abi_json_path(Path::new("/tmp/libmath")),
            PathBuf::from("/tmp/libmath.abi.json")
        );
        assert_eq!(
            default_abi_json_path(Path::new("/tmp/libmath.v1")),
            PathBuf::from("/tmp/libmath.v1.abi.json")
        );
    }

    #[test]
    fn abi_schema_is_deterministic_ascii_with_flat_slice_expansion_and_metadata() {
        let src = r#"
fn internal_helper(x: i64) -> i64 { x + 1i64 }

pub fn sum_bytes(data: &[u8]) -> i64 {
  let mut s: i64 = 0i64
  for i in 0usize..data.len {
    s = s + (data[i] as i64)
  }
  s
}

pub fn add_pair(a: i64, b: i64) -> i64 {
  internal_helper(a) + b - 1i64
}

pub fn checked_div(a: i64, b: i64) -> i64
  requires b != 0i64
{
  a / b
}

pub fn scale_inplace(buf: &mut [i64], factor: i64) {
  for i in 0usize..buf.len {
    buf[i] = buf[i] * factor
  }
}

pub fn main() -> i32 { 0i32 }
"#;
        let (prog, hir, _) = load_and_check_str_timed(src).expect("check");
        let ir = phase_codegen::emit_llvm_ir_with_dylib(&prog, &hir, Target::host(), "demo_lib.ph", false, 3, true)
            .expect("emit ir");

        for opt in 0..=3 {
            for dylib in [false, true] {
                let target = Target::host();
                let module = emit_llvm_ir_with_exports(
                    &prog, &hir, target, "demo_lib.ph", false, opt, dylib, true,
                    native_exports(&prog, src, target, dylib),
                )
                .expect("native module");
                assert!(module.contains("define internal i64 @internal_helper("));
                assert!(module.contains("define i64 @add_pair("));
                assert!(module.contains("define i64 @sum_bytes(ptr readonly %arg_0_ptr, i64 %arg_0_len)"));
                assert!(module.contains("define void @scale_inplace(ptr noalias %arg_0_ptr, i64 %arg_0_len, i64 %arg_1)"));
            }
        }

        let schema = build_abi_schema(
            Path::new("demo_lib.ph"),
            src,
            &prog,
            &ir,
            Target::host(),
            true,
            DylibLinkMode::SelfContained,
        );
        assert_eq!(schema.schema_version, 1);
        assert_eq!(schema.abi, "phase-flat-c-v1");
        assert_eq!(schema.link_mode, "self_contained");
        assert_eq!(schema.module, "demo_lib");

        let names: Vec<&str> = schema
            .exported_functions
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["add_pair", "checked_div", "scale_inplace", "sum_bytes"],
            "exported_functions must be sorted deterministically and omit private helpers and main"
        );

        let add_fn = &schema.exported_functions[0];
        assert_eq!(add_fn.c_symbol, "add_pair");
        assert_eq!(add_fn.return_type, "i64");
        assert_eq!(add_fn.c_return_type, "int64_t");
        assert!(add_fn.no_trap, "add_pair has no trap paths");
        assert!(add_fn.requires.is_empty());
        assert_eq!(add_fn.params.len(), 2);

        let div_fn = &schema.exported_functions[1];
        assert_eq!(div_fn.name, "checked_div");
        assert!(!div_fn.no_trap, "checked_div has requires/div trap");
        assert_eq!(div_fn.requires, vec!["b != 0i64"]);

        let scale_fn = &schema.exported_functions[2];
        assert_eq!(scale_fn.name, "scale_inplace");
        assert_eq!(scale_fn.return_type, "void");
        assert_eq!(scale_fn.c_return_type, "void");
        assert_eq!(scale_fn.params.len(), 3);
        assert_eq!(scale_fn.params[0].name, "buf_ptr");
        assert_eq!(scale_fn.params[0].c_type, "int64_t*");
        assert_eq!(scale_fn.params[0].kind, "slice_ptr");
        assert_eq!(scale_fn.params[0].slice_of.as_deref(), Some("buf"));
        assert_eq!(scale_fn.params[0].mutable, Some(true));
        assert_eq!(scale_fn.params[1].name, "buf_len");
        assert_eq!(scale_fn.params[1].c_type, "size_t");
        assert_eq!(scale_fn.params[1].kind, "slice_len");
        assert_eq!(scale_fn.params[1].slice_of.as_deref(), Some("buf"));
        assert_eq!(scale_fn.params[2].name, "factor");

        let sum_fn = &schema.exported_functions[3];
        assert_eq!(sum_fn.name, "sum_bytes");
        assert_eq!(sum_fn.params.len(), 2);
        assert_eq!(sum_fn.params[0].name, "data_ptr");
        assert_eq!(sum_fn.params[0].c_type, "const uint8_t*");
        assert_eq!(sum_fn.params[0].kind, "slice_ptr");
        assert_eq!(sum_fn.params[0].mutable, Some(false));
        assert_eq!(sum_fn.params[1].name, "data_len");
        assert_eq!(sum_fn.params[1].c_type, "size_t");
        assert_eq!(sum_fn.params[1].kind, "slice_len");

        let json_a = serialize_abi_schema(&schema).expect("serialize a");
        let json_b = serialize_abi_schema(&schema).expect("serialize b");
        assert_eq!(json_a, json_b, "abi.json must be byte-for-byte deterministic");
        assert!(json_a.is_ascii(), "abi.json must be pure ASCII");
        assert!(!json_a.contains('\r'), "abi.json must use LF line endings");
        let reparsed: AbiSchema = serde_json::from_str(&json_a).expect("valid json roundtrip");
        assert_eq!(reparsed, schema);

        let host_schema = build_abi_schema(
            Path::new("demo_lib.ph"),
            src,
            &prog,
            &ir,
            Target::host(),
            true,
            DylibLinkMode::HostPlugin,
        );
        assert_eq!(host_schema.link_mode, "host_plugin");
    }

    #[test]
    fn cli_build_host_plugin_requires_dylib_and_parses_with_dylib() {
        let missing = Cli::try_parse_from(["phasec", "build", "--host-plugin", "a.ph", "-o", "a.dylib"]);
        assert!(missing.is_err(), "--host-plugin without --dylib must fail closed");

        let parsed = Cli::try_parse_from([
            "phasec",
            "build",
            "--dylib",
            "--host-plugin",
            "a.ph",
            "-o",
            "a.dylib",
        ])
        .expect("--dylib --host-plugin should parse");
        match parsed.cmd {
            Cmd::Build {
                dylib,
                host_plugin,
                ..
            } => {
                assert!(dylib);
                assert!(host_plugin);
            }
            _ => panic!("expected Cmd::Build"),
        }
    }

    #[test]
    fn cli_emit_mir_parses_with_and_without_opt() {
        let parsed = Cli::try_parse_from([
            "phasec",
            "emit-mir",
            "--opt",
            "-o",
            "out.mir",
            "prog.ph",
        ])
        .expect("emit-mir with --opt -o should parse");
        match parsed.cmd {
            Cmd::EmitMir { file, opt, unchecked, out } => {
                assert_eq!(file, PathBuf::from("prog.ph"));
                assert!(opt);
                assert_eq!(out, Some(PathBuf::from("out.mir")));
            }
            _ => panic!("expected Cmd::EmitMir"),
        }

        let plain = Cli::try_parse_from(["phasec", "emit-mir", "prog.ph"])
            .expect("emit-mir without flags should parse");
        match plain.cmd {
            Cmd::EmitMir { file, opt, unchecked, out } => {
                assert_eq!(file, PathBuf::from("prog.ph"));
                assert!(!opt);
                assert!(out.is_none());
            }
            _ => panic!("expected Cmd::EmitMir"),
        }
    }

    #[test]
    fn cli_skill_parses_defaults_format_and_out() {
        let plain = Cli::try_parse_from(["phasec", "skill"]).expect("phasec skill should parse");
        match plain.cmd {
            Cmd::Skill { format, out } => {
                assert!(format.is_none());
                assert!(out.is_none());
            }
            _ => panic!("expected Cmd::Skill"),
        }

        let json = Cli::try_parse_from(["phasec", "skill", "--format", "json", "-o", "skill.json"])
            .expect("phasec skill --format json -o skill.json should parse");
        match json.cmd {
            Cmd::Skill { format, out } => {
                assert_eq!(format.as_deref(), Some("json"));
                assert_eq!(out, Some(PathBuf::from("skill.json")));
            }
            _ => panic!("expected Cmd::Skill"),
        }
    }

    #[test]
    fn cli_blend_and_build_emit_wit_parse() {
        let b = Cli::try_parse_from([
            "phasec",
            "blend",
            "kernel.ph",
            "-o",
            "out_dir",
            "--targets",
            "c,cpp,rust,swift,python,node,ruby,go,java,cs",
            "--opt-level",
            "3",
            "--format",
            "json",
        ])
        .expect("phasec blend should parse");
        match b.cmd {
            Cmd::Blend {
                file,
                out_dir,
                opt_level,
                format,
                ..
            } => {
                assert_eq!(file, PathBuf::from("kernel.ph"));
                assert_eq!(out_dir, PathBuf::from("out_dir"));
                assert_eq!(opt_level, 3);
                assert!(matches!(format, OutputFormat::Json));
            }
            _ => panic!("expected Cmd::Blend"),
        }

        let w = Cli::try_parse_from([
            "phasec",
            "build",
            "--dylib",
            "--emit-wit",
            "a.ph",
            "-o",
            "liba.dylib",
        ])
        .expect("phasec build --dylib --emit-wit should parse");
        match w.cmd {
            Cmd::Build {
                dylib,
                emit_wit,
                ..
            } => {
                assert!(dylib);
                assert_eq!(emit_wit, Some(None));
            }
            _ => panic!("expected Cmd::Build"),
        }

        let w_eq = Cli::try_parse_from([
            "phasec",
            "build",
            "--dylib",
            "--emit-wit=custom.wit",
            "a.ph",
            "-o",
            "liba.dylib",
        ])
        .expect("phasec build --dylib --emit-wit=custom.wit should parse");
        match w_eq.cmd {
            Cmd::Build { emit_wit, .. } => {
                assert_eq!(emit_wit, Some(Some(PathBuf::from("custom.wit"))));
            }
            _ => panic!("expected Cmd::Build"),
        }
    }
}
