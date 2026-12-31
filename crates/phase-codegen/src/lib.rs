mod build_cache;
mod clang_compat;
mod emit;
mod qfold;
mod seen;
mod small_code;
mod types;
mod windows;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use phase_ast::Program;
use phase_egraph::{HardwareCostModel, optimize_hir};
use phase_hir::TypedHir;
use phase_par::analyze_parallel;
use thiserror::Error;

pub use build_cache::{BuildCache, BuildKey, BuildOutput};
pub use types::Target;
pub use windows::{program_path, WindowsAnswers};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DylibLinkMode {
    SelfContained,
    HostPlugin,
}

impl DylibLinkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DylibLinkMode::SelfContained => "self_contained",
            DylibLinkMode::HostPlugin => "host_plugin",
        }
    }
}

pub fn default_dylib_link_mode(ll_ir: &str) -> DylibLinkMode {
    let has_plugin_descriptor = ll_ir.contains("define void @__phase_plugin_fill_descriptor(");
    let uses_stateful_host_table = ir_references_symbol(ll_ir, "@phase_qtt_cpu_")
        || ir_references_symbol(ll_ir, "@phase_qtt_gpu_")
        || ir_references_symbol(ll_ir, "@phase_hotreload_")
        || ir_references_symbol(ll_ir, "@phase_sb_cpu_")
        || ir_references_symbol(ll_ir, "@phase_sb_gpu_")
        || ir_references_symbol(ll_ir, "@phase_bitnet_cpu_")
        || ir_references_symbol(ll_ir, "@phase_bitnet_gpu_")
        || ir_references_symbol(ll_ir, "@phase_mmap_")
        || ir_references_symbol(ll_ir, "@phase_mpo_")
        || ir_references_symbol(ll_ir, "@phase_mps_");
    if has_plugin_descriptor && uses_stateful_host_table {
        DylibLinkMode::HostPlugin
    } else {
        DylibLinkMode::SelfContained
    }
}

#[derive(Debug, Error)]
pub enum CodegenError {
    #[error("unsupported construct in Stage 2 codegen: {0}")]
    Unsupported(String),
    #[error("undefined symbol in codegen: {0}")]
    Undefined(String),
    #[error("internal codegen error: {0}")]
    Internal(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("clang invocation failed: {0}")]
    ClangFailed(String),
    #[error("LLVM IR validation failed: {0}")]
    InvalidIr(String),
    #[error("runtime file not found: {0}")]
    RuntimeNotFound(String),
    /// Already a whole sentence for the person at the keyboard.
    #[error("{0}")]
    Plain(String),
}

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub target: Target,
    pub opt_level: u8,
    pub sanitize: bool,
    pub emit_obj: bool,
    pub extra_c_sources: Vec<PathBuf>,
    pub runtime_c_path: Option<PathBuf>,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            target: Target::host(),
            opt_level: 2,
            sanitize: false,
            emit_obj: false,
            extra_c_sources: Vec::new(),
            runtime_c_path: None,
        }
    }
}

pub fn emit_llvm_ir(
    prog: &Program,
    hir: &TypedHir,
    target: Target,
    source_name: &str,
) -> Result<String, CodegenError> {
    emit_llvm_ir_with_options(prog, hir, target, source_name, false, 2)
}

pub fn emit_llvm_ir_with_sanitize(
    prog: &Program,
    hir: &TypedHir,
    target: Target,
    source_name: &str,
    sanitize: bool,
) -> Result<String, CodegenError> {
    emit_llvm_ir_with_options(prog, hir, target, source_name, sanitize, if sanitize { 1 } else { 2 })
}

pub fn emit_llvm_ir_with_options(
    prog: &Program,
    hir: &TypedHir,
    target: Target,
    source_name: &str,
    sanitize: bool,
    opt_level: u8,
) -> Result<String, CodegenError> {
    emit_llvm_ir_with_dylib(prog, hir, target, source_name, sanitize, opt_level, false)
}

pub fn emit_llvm_ir_with_dylib(
    prog: &Program,
    hir: &TypedHir,
    target: Target,
    source_name: &str,
    sanitize: bool,
    opt_level: u8,
    dylib: bool,
) -> Result<String, CodegenError> {
    emit_llvm_ir_with_egraph_toggle(prog, hir, target, source_name, sanitize, opt_level, dylib, true)
}

fn program_has_plugin_entry(prog: &Program) -> bool {
    prog.items.iter().any(|item| match &item.body {
        phase_ast::ItemBody::Fn(fn_decl) => {
            matches!(fn_decl.sig.name.as_str(), "phase_plugin_step" | "step")
        }
        _ => false,
    })
}

pub fn emit_llvm_ir_with_egraph_toggle(
    prog: &Program,
    hir: &TypedHir,
    target: Target,
    source_name: &str,
    sanitize: bool,
    opt_level: u8,
    dylib: bool,
    enable_egraph: bool,
) -> Result<String, CodegenError> {
    emit_llvm_ir_with_exports(
        prog, hir, target, source_name, sanitize, opt_level, dylib, enable_egraph, None,
    )
}

/// A native object can be linked into a host with unrelated private
/// functions and system imports. Keep its public ABI explicit at all
/// optimization levels. None preserves the unrestricted IR inspection API.
#[allow(clippy::too_many_arguments)]
pub fn emit_llvm_ir_with_exports(
    prog: &Program,
    hir: &TypedHir,
    target: Target,
    source_name: &str,
    sanitize: bool,
    opt_level: u8,
    dylib: bool,
    enable_egraph: bool,
    exports: Option<std::collections::HashSet<String>>,
) -> Result<String, CodegenError> {
    let flat_prog = phase_hir::inline_mod::check_and_flatten(prog).flattened;
    let prog = flat_prog.as_ref().unwrap_or(prog);
    let vec_len_prog = rewrite_vec_len_field(prog, hir);
    let prog = vec_len_prog.as_ref().unwrap_or(prog);
    let as_ptr_prog = rewrite_as_ptr_calls(prog, hir);
    let prog = as_ptr_prog.as_ref().unwrap_or(prog);
    let emit_plugin_desc = dylib && program_has_plugin_entry(prog);
    let ir = if opt_level >= 2 && enable_egraph {
        let cost_model = HardwareCostModel::m5_pro();
        let egraph_report = optimize_hir(prog, hir, &cost_model);
        let par_plan = analyze_parallel(prog, hir, &egraph_report.plan, &cost_model);
        emit::emit_module_with_plans_dylib(
            prog,
            hir,
            target,
            source_name,
            sanitize,
            opt_level,
            Some(egraph_report.plan),
            Some(par_plan),
            emit_plugin_desc,
            dylib,
            exports,
        )
    } else if opt_level >= 2 {
        let cost_model = HardwareCostModel::m5_pro();
        let empty_plan = phase_egraph::OptimizationPlan::default();
        let par_plan = analyze_parallel(prog, hir, &empty_plan, &cost_model);
        emit::emit_module_with_plans_dylib(
            prog,
            hir,
            target,
            source_name,
            sanitize,
            opt_level,
            None,
            Some(par_plan),
            emit_plugin_desc,
            dylib,
            exports,
        )
    } else {
        let abi = exports.as_ref().map(|names| {
            let mut plan = phase_par::ParallelPlan::default();
            for item in &prog.items {
                if let phase_ast::ItemBody::Fn(f) = &item.body {
                    if names.contains(&f.sig.name) {
                        plan.plan_slice_abi(f);
                    }
                }
            }
            plan
        });
        emit::emit_module_with_plans_dylib(
            prog,
            hir,
            target,
            source_name,
            sanitize,
            opt_level,
            None,
            abi,
            emit_plugin_desc,
            dylib,
            exports,
        )
    }?;
    seen::all_calls_seen(&ir, &hir.calls)?;
    let ir = apply_extern_link_names(ir, prog);
    Ok(ir)
}

/// A function that takes nothing, and the number a program is asked for it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumberedEntry {
    pub number: u32,
    pub name: String,
    /// It returns an `i32`, which becomes the exit status. Otherwise it returns nothing.
    pub returns_i32: bool,
}

/// Turns the start of a program into a choice between `entries`, made by the first number in the
/// file name the program was started as: `/tmp/x/test_12_name` runs entry 12.
///
/// Arguments and environment stay as they are, so what runs can't tell. The program's own `main`
/// runs last, and has to be there and return nothing. `None` if `ll_ir` doesn't start the way
/// this expects.
pub fn choose_entry_by_file_name(ll_ir: &str, entries: &[NumberedEntry]) -> Option<String> {
    const START: &str = "define i32 @main(i32 %argc, ptr %argv) #0 {\nentry:\n  \
                         call void @phase_rt_init_args(i32 %argc, ptr %argv)\n";
    const END: &str = "  call void @__phase_user_main()\n  ret i32 0\n}\n";
    let (before, rest) = ll_ir.split_once(START)?;
    let after = rest.strip_prefix(END)?;

    let mut out = String::with_capacity(ll_ir.len() + 1024 + entries.len() * 160);
    out.push_str(before);
    out.push_str(START);
    // Walks over the name once. A folder separator starts the search again.
    out.push_str(
        "  %named = icmp sgt i32 %argc, 0
  br i1 %named, label %name, label %none
name:
  %first = load ptr, ptr %argv
  br label %look
look:
  %at = phi ptr [ %first, %name ], [ %at.next, %step ]
  %num = phi i32 [ 0, %name ], [ %num.next, %step ]
  %found = phi i1 [ false, %name ], [ %found.next, %step ]
  %c = load i8, ptr %at
  %end = icmp eq i8 %c, 0
  br i1 %end, label %pick, label %step
step:
  %at.next = getelementptr i8, ptr %at, i64 1
  %digit = sub i8 %c, 48
  %is.digit = icmp ult i8 %digit, 10
  %add = zext i8 %digit to i32
  %tens = mul i32 %num, 10
  %more = add i32 %tens, %add
  %not.found = xor i1 %found, true
  %use = and i1 %is.digit, %not.found
  %num.here = select i1 %use, i32 %more, i32 %num
  %begun = icmp ne i32 %num, 0
  %not.digit = xor i1 %is.digit, true
  %stops = and i1 %begun, %not.digit
  %found.here = or i1 %found, %stops
  %slash = icmp eq i8 %c, 47
  %backslash = icmp eq i8 %c, 92
  %folder = or i1 %slash, %backslash
  %num.next = select i1 %folder, i32 0, i32 %num.here
  %found.next = select i1 %folder, i1 false, i1 %found.here
  br label %look
pick:
  switch i32 %num, label %none [",
    );
    for e in entries {
        out.push_str(&format!(" i32 {0}, label %run.{0}", e.number));
    }
    out.push_str(" ]\nnone:\n  ret i32 1\n");
    for e in entries {
        let (n, name) = (e.number, &e.name);
        out.push_str(&if e.returns_i32 {
            format!(
                "run.{n}:\n  %r.{n} = call i32 @{name}()\n  \
                 call void @__phase_user_main()\n  ret i32 %r.{n}\n"
            )
        } else {
            format!(
                "run.{n}:\n  call void @{name}()\n  \
                 call void @__phase_user_main()\n  ret i32 0\n"
            )
        });
    }
    out.push_str("}\n");
    out.push_str(after);
    Some(out)
}

fn apply_sanitize_attr(ll_ir: &str, sanitize: bool) -> String {
    if !sanitize {
        return ll_ir.to_string();
    }
    let mut out = ll_ir.to_string();
    if out.contains("attributes #0 = { nounwind }") {
        out = out.replace(
            "attributes #0 = { nounwind }",
            "attributes #0 = { nounwind sanitize_address }",
        );
    }
    if out.contains("attributes #1 = { nounwind alwaysinline }") {
        out = out.replace(
            "attributes #1 = { nounwind alwaysinline }",
            "attributes #1 = { nounwind alwaysinline sanitize_address }",
        );
    }
    if out.contains("attributes #2 = { nounwind inlinehint }") {
        out = out.replace(
            "attributes #2 = { nounwind inlinehint }",
            "attributes #2 = { nounwind inlinehint sanitize_address }",
        );
    }
    if out.contains("attributes #3 = { nounwind noinline }") {
        out = out.replace(
            "attributes #3 = { nounwind noinline }",
            "attributes #3 = { nounwind noinline sanitize_address }",
        );
    }
    out
}

fn apply_wasm_freestanding_rt(ll_ir: &str) -> String {
    let mut out = ll_ir.to_string();
    const TRAP_DECL: &str = "declare void @phase_trap(ptr, ptr, i32) noreturn cold nounwind";
    const TRAP_DEF: &str = "define internal void @phase_trap(ptr %0, ptr %1, i32 %2) noreturn cold nounwind {
entry:
  call void @llvm.trap()
  unreachable
}";
    const LLVM_TRAP_DECL: &str = "declare void @llvm.trap() noreturn nounwind";
    if out.contains(TRAP_DECL) {
        // Without `llvm.trap` the optimizer takes a failed check for something that can't happen,
        // and drops the check with it.
        out = out.replace(TRAP_DECL, TRAP_DEF);
        if !out.contains("declare void @llvm.trap(") {
            out.push('\n');
            out.push_str(LLVM_TRAP_DECL);
            out.push('\n');
        }
    }
    multiply_without_imports(out)
}

/// A checked 64 bit multiply on wasm32 calls `__multi3`, a 128 bit multiply that C libraries bring.
/// A free-standing `.wasm` has no such library, so the page would have to hand it over. Phase
/// brings its own instead, and asks it only when a side needs more than 32 bits.
fn multiply_without_imports(ll_ir: String) -> String {
    let mut out = String::with_capacity(ll_ir.len() + 2048);
    let mut quick = [("smul", "ashr", false), ("umul", "lshr", false)];
    for line in ll_ir.lines() {
        let mut line = line.to_string();
        if !line.trim_start().starts_with("declare") {
            for (kind, _, used) in &mut quick {
                let slow = format!("@llvm.{kind}.with.overflow.i64(");
                if line.contains(&slow) {
                    line = line.replace(&slow, &format!("@phase_{kind}64("));
                    *used = true;
                }
            }
        }
        out.push_str(&line);
        out.push('\n');
    }
    for (kind, shift, used) in quick {
        if !used {
            continue;
        }
        // Signed: a side fits when widening its low half gives it back. Unsigned: no high half.
        let widen = if shift == "ashr" { "sext" } else { "zext" };
        let fits = |x: &str| {
            format!("  %{x}s = trunc i64 %{x} to i32\n  %{x}w = {widen} i32 %{x}s to i64\n  %{x}ok = icmp eq i64 %{x}w, %{x}\n")
        };
        out.push_str(&format!(
            "
define internal {{ i64, i1 }} @phase_{kind}64(i64 %a, i64 %b) alwaysinline nounwind {{
{}{}  %small = and i1 %aok, %bok
  br i1 %small, label %quick, label %full
quick:
  %p = mul i64 %a, %b
  %q0 = insertvalue {{ i64, i1 }} poison, i64 %p, 0
  %q = insertvalue {{ i64, i1 }} %q0, i1 false, 1
  ret {{ i64, i1 }} %q
full:
  %f = call {{ i64, i1 }} @llvm.{kind}.with.overflow.i64(i64 %a, i64 %b)
  ret {{ i64, i1 }} %f
}}
",
            fits("a"),
            fits("b"),
        ));
    }
    // `optnone`: the optimizer must not turn this back into the 128 bit multiply it stands for.
    out.push_str(
        "
define weak hidden void @__multi3(ptr %out, i64 %al, i64 %ah, i64 %bl, i64 %bh) noinline optnone nounwind {
  %a0 = and i64 %al, 4294967295
  %a1 = lshr i64 %al, 32
  %b0 = and i64 %bl, 4294967295
  %b1 = lshr i64 %bl, 32
  %p00 = mul i64 %a0, %b0
  %p01 = mul i64 %a0, %b1
  %p10 = mul i64 %a1, %b0
  %p11 = mul i64 %a1, %b1
  %c0 = lshr i64 %p00, 32
  %m0 = and i64 %p01, 4294967295
  %m1 = and i64 %p10, 4294967295
  %s0 = add i64 %c0, %m0
  %s1 = add i64 %s0, %m1
  %h0 = lshr i64 %s1, 32
  %h1 = lshr i64 %p01, 32
  %h2 = lshr i64 %p10, 32
  %t0 = add i64 %p11, %h0
  %t1 = add i64 %t0, %h1
  %t2 = add i64 %t1, %h2
  %x0 = mul i64 %al, %bh
  %x1 = mul i64 %ah, %bl
  %y0 = add i64 %t2, %x0
  %hi = add i64 %y0, %x1
  %lo = mul i64 %al, %bl
  store i64 %lo, ptr %out, align 8
  %second = getelementptr i8, ptr %out, i32 8
  store i64 %hi, ptr %second, align 8
  ret void
}
",
    );
    out
}

fn apply_standalone_trap_rt(ll_ir: &str) -> String {
    let mut out = ll_ir.to_string();
    const TRAP_DECL: &str = "declare void @phase_trap(ptr, ptr, i32) noreturn cold nounwind";
    const LLVM_TRAP_DECL: &str = "declare void @llvm.trap() noreturn nounwind";
    const TRAP_DEF: &str = "define internal void @phase_trap(ptr %0, ptr %1, i32 %2) noreturn cold nounwind {
entry:
  call void @llvm.trap()
  unreachable
}";
    if out.contains(TRAP_DECL) {
        out = out.replace(TRAP_DECL, TRAP_DEF);
        if !out.contains("declare void @llvm.trap(") {
            out.push('\n');
            out.push_str(LLVM_TRAP_DECL);
            out.push('\n');
        }
    }
    out
}

fn locate_wasm_ld() -> Option<PathBuf> {
    if Command::new("wasm-ld")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        return Some(PathBuf::from("wasm-ld"));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(PathBuf::from(home).join(".local/bin/wasm-ld"));
    }
    candidates.push(PathBuf::from("/opt/homebrew/opt/lld/bin/wasm-ld"));
    candidates.push(PathBuf::from("/usr/local/opt/lld/bin/wasm-ld"));
    candidates.into_iter().find(|c| c.exists())
}

pub fn locate_runtime_c(explicit: Option<&Path>) -> Result<PathBuf, CodegenError> {
    if let Some(p) = explicit {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(CodegenError::RuntimeNotFound(format!(
            "{} (explicit path)",
            p.display()
        )));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(rt_dir) = std::env::var("PHASE_RUNTIME_DIR") {
        if !rt_dir.is_empty() {
            candidates.push(PathBuf::from(rt_dir).join("phase_rt.c"));
        }
    }
    if let Ok(home) = std::env::var("PHASE_HOME") {
        if !home.is_empty() {
            candidates.push(PathBuf::from(home).join("runtime/phase_rt.c"));
        }
    }
    candidates.push(PathBuf::from("runtime/phase_rt.c"));
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1) {
            candidates.push(anc.join("runtime/phase_rt.c"));
            candidates.push(anc.join("share/phase/runtime/phase_rt.c"));
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    candidates.push(manifest_dir.join("../../runtime/phase_rt.c"));
    for c in candidates {
        if c.exists() {
            return Ok(c);
        }
    }
    Err(CodegenError::RuntimeNotFound(
        "could not locate runtime/phase_rt.c; run from a Phase checkout or set PHASE_HOME or PHASE_RUNTIME_DIR".to_string(),
    ))
}


#[cfg(test)]
mod locate_runtime_tests {
    use super::*;

    #[test]
    fn test_locate_runtime_explicit_missing_returns_runtime_not_found() {
        let err = locate_runtime_c(Some(Path::new("/nonexistent/phase_rt.c"))).unwrap_err();
        assert!(
            matches!(err, CodegenError::RuntimeNotFound(_)),
            "expected RuntimeNotFound, got {err:?}"
        );
    }

    #[test]
    fn test_locate_runtime_uses_manifest_or_env() {
        let p = locate_runtime_c(None).expect("runtime should be located");
        assert!(p.ends_with("phase_rt.c"), "unexpected path: {}", p.display());
    }
}

fn locate_runtime_sibling(rt_c: &Path, filename: &str) -> Result<PathBuf, CodegenError> {
    if let Some(parent) = rt_c.parent() {
        let p = parent.join(filename);
        if p.exists() {
            return Ok(p);
        }
    }
    if let Some(override_rt) = std::env::var_os("PHASE_RUNTIME_C") {
        if let Some(parent) = Path::new(&override_rt).parent() {
            let p = parent.join(filename);
            if p.exists() {
                return Ok(p);
            }
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        PathBuf::from("runtime").join(filename),
        manifest_dir.join("../../runtime").join(filename),
    ];
    for c in candidates {
        if c.exists() {
            return Ok(c);
        }
    }
    Err(CodegenError::InvalidIr(format!(
        "could not locate runtime/{filename}"
    )))
}

/// Pure-Phase C-ABI core runtime symbols implemented in `std/core/rt_abi.ph`.
/// When a program only references symbols in this set (and never links extra C sources
/// or shared-plugin runtime hooks), codegen compiles and links `std/core/rt_abi.ph`
/// directly in place of `runtime/phase_rt.c`.
const PURE_PHASE_RT_SYMBOLS: &[&str] = &[
    "phase_rt_init_args",
    "phase_cli_arg_count",
    "phase_cli_arg_bytes",
    "phase_cli_arg_count_linux",
    "phase_cli_arg_bytes_linux",
    "phase_prng_f64",
    "phase_write_stdout_bytes",
    "phase_write_stderr_bytes",
    "phase_stdout_write_byte",
    "phase_stdout_flush",
    "phase_stderr_flush",
    "phase_trap",
    "phase_stdin_read_byte",
    "phase_read_stdin_bytes",
    "phase_read_stdin_line",
    "phase_print_str",
    "phase_print_i64",
    "phase_now_ns",
    "phase_hw_num_cpus",
    "phase_hw_cacheline_bytes",
    "phase_hw_page_bytes",
    "phase_write_bytes",
    "phase_read_bytes",
    "phase_print_f64",
    "phase_file_size_bytes",
    "phase_file_read_u8_at",
    "phase_append_bytes_len",
    "phase_write_ppm",
    "phase_par_default_chunks",
    "phase_aligned_alloc",
    "phase_aligned_free",
    "phase_region_enter",
    "phase_region_alloc",
    "phase_region_reset",
    "phase_region_exit",
    "phase_region_allocated_bytes",
    "phase_splitmix64",
    "phase_prng_tls_seed",
    "phase_prng_tls_u64",
];

fn ir_uses_only_pure_phase_rt(ll_ir: &str) -> bool {
    for line in ll_ir.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("declare ") || trimmed.starts_with(';') {
            continue;
        }
        let mut rest = trimmed;
        while let Some(pos) = rest.find("@phase_") {
            let after = &rest[pos + 1..];
            let end = after
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(after.len());
            let sym = &after[..end];
            if !PURE_PHASE_RT_SYMBOLS.contains(&sym) {
                return false;
            }
            if !cfg!(target_os = "macos")
                && matches!(sym, "phase_cli_arg_count" | "phase_cli_arg_bytes")
            {
                return false;
            }
            rest = &after[end..];
        }
    }
    true
}

/// Whether building `ll_ir` with `opts` takes in `runtime/phase_rt.c`. Most small programs only
/// need the runtime written in Phase.
pub fn needs_c_runtime(ll_ir: &str, opts: &CompileOptions) -> bool {
    !opts.emit_obj
        && opts.target == Target::host()
        && !(opts.extra_c_sources.is_empty()
            && ir_uses_only_pure_phase_rt(ll_ir)
            && locate_pure_rt_abi_ph(None).is_some())
}

/// The parallel loops that `std/core/par_abi.ph` takes over from `runtime/phase_rt.c` in Linux
/// programs. The linker sends the calls to `__wrap_NAME` (`--wrap`), so the C versions stay as they
/// are for shared libraries and for the C tests.
const PHASE_POOL_CALLS: &[&str] = &[
    "phase_par_for",
    "phase_par_for_ranges",
    "phase_par_reduce_f64",
    "phase_par_reduce_f32",
    "phase_par_reduce_i64",
];

/// C functions that `std/core/par_abi.ph` calls and the threads in `runtime/phase_rt.c` do not. The
/// linker goes by the name alone, so a program that has its own function with one of these names
/// keeps the threads in C, see `pool_name_taken`.
const PHASE_POOL_NEW_NAMES: &[&str] = &[
    "clock_gettime",
    "malloc",
    "pthread_atfork",
    "pthread_detach",
    "pthread_mutex_trylock",
    "sem_init",
    "sem_post",
    "sem_trywait",
    "sem_wait",
];

/// What `std/core/par_abi.ph` needs and Phase has no words for: memory that lasts as long as the
/// program, a mark of its own for each thread, and calls through a plain C function pointer.
const PHASE_POOL_GLUE: &str = r#"
@phase_pool_bytes = internal global [4096 x i8] zeroinitializer, align 128
@phase_pool_mark = internal thread_local(localexec) global i32 0
@phase_pool_why = internal constant [42 x i8] c"parallel loop: no callback or no memory\00\00\00"
@phase_pool_file = internal constant [21 x i8] c"std/core/par_abi.ph\00\00"
declare void @phase_trap(ptr, ptr, i32) noreturn cold nounwind
define internal ptr @phase_pool_memory() #1 {
  ret ptr @phase_pool_bytes
}
define internal i32 @phase_pool_busy() #1 {
  %v = load i32, ptr @phase_pool_mark
  ret i32 %v
}
define internal void @phase_pool_set_busy(i32 %v) #1 {
  store i32 %v, ptr @phase_pool_mark
  ret void
}
define internal void @phase_pool_no_callback() #0 {
  call void @phase_trap(ptr @phase_pool_why, ptr @phase_pool_file, i32 0)
  unreachable
}
define internal void @phase_pool_call_item(ptr %f, ptr %ctx, i64 %i) #1 {
  call void %f(ptr %ctx, i64 %i)
  ret void
}
define internal void @phase_pool_call_range(ptr %f, ptr %ctx, i64 %c, i64 %a, i64 %b) #1 {
  call void %f(ptr %ctx, i64 %c, i64 %a, i64 %b)
  ret void
}
define internal double @phase_pool_call_f64(ptr %f, ptr %ctx, i64 %a, i64 %b) #1 {
  %r = call double %f(ptr %ctx, i64 %a, i64 %b)
  ret double %r
}
define internal float @phase_pool_call_f32(ptr %f, ptr %ctx, i64 %a, i64 %b) #1 {
  %r = call float %f(ptr %ctx, i64 %a, i64 %b)
  ret float %r
}
define internal i64 @phase_pool_call_i64(ptr %f, ptr %ctx, i64 %a, i64 %b) #1 {
  %r = call i64 %f(ptr %ctx, i64 %a, i64 %b)
  ret i64 %r
}
define internal double @phase_pool_join_f64(ptr %f, double %a, double %b) #1 {
  %r = call double %f(double %a, double %b)
  ret double %r
}
define internal float @phase_pool_join_f32(ptr %f, float %a, float %b) #1 {
  %r = call float %f(float %a, float %b)
  ret float %r
}
define internal i64 @phase_pool_join_i64(ptr %f, i64 %a, i64 %b) #1 {
  %r = call i64 %f(i64 %a, i64 %b)
  ret i64 %r
}
"#;

/// The part of the glue that asks Linux directly: reading a small file and the CPUs this program may
/// use. Through the C functions `open`, `read` and `close` it would run a program's own `open`.
fn pool_glue() -> String {
    let (step, open, read, close, affinity) = if cfg!(target_arch = "x86_64") {
        (r#""syscall", "={ax},{ax},{di},{si},{dx},{r10},~{rcx},~{r11},~{memory},~{cc}""#, 257, 0, 3, 204)
    } else if cfg!(target_arch = "aarch64") {
        (r#""svc #0", "={x0},{x8},{x0},{x1},{x2},{x3},~{memory},~{cc}""#, 56, 63, 57, 123)
    } else {
        // Answers -38, "no such call": then the pool goes by the number of CPUs alone.
        (r#""", "=r,r,r,r,r,r""#, 0, 0, 0, 0)
    };
    let result = if step.starts_with("\"\"") { "-38" } else { "%r" };
    format!(
        r#"{PHASE_POOL_GLUE}
define internal i64 @phase_pool_open(ptr %path) #1 {{
  %p = ptrtoint ptr %path to i64
  %r = call i64 asm sideeffect {step}(i64 {open}, i64 -100, i64 %p, i64 524288, i64 0)
  ret i64 {result}
}}
define internal i64 @phase_pool_read(i64 %fd, ptr %buf, i64 %n) #1 {{
  %p = ptrtoint ptr %buf to i64
  %r = call i64 asm sideeffect {step}(i64 {read}, i64 %fd, i64 %p, i64 %n, i64 0)
  ret i64 {result}
}}
define internal i64 @phase_pool_close(i64 %fd) #1 {{
  %r = call i64 asm sideeffect {step}(i64 {close}, i64 %fd, i64 0, i64 0, i64 0)
  ret i64 {result}
}}
define internal i64 @phase_pool_affinity(ptr %mask, i64 %size) #1 {{
  %p = ptrtoint ptr %mask to i64
  %r = call i64 asm sideeffect {step}(i64 {affinity}, i64 0, i64 %size, i64 %p, i64 0)
  ret i64 {result}
}}
"#
    )
}

/// True if the program or one of its C files has its own function with a name from
/// `PHASE_POOL_NEW_NAMES`.
fn pool_name_taken(ll_ir: &str, c_sources: &[PathBuf]) -> bool {
    let in_phase = ll_ir
        .lines()
        .filter_map(|l| l.strip_prefix("define "))
        .filter(|l| !l.starts_with("internal ") && !l.starts_with("private "))
        .filter_map(|l| l.split_once('@')?.1.split_once('('))
        .any(|(name, _)| PHASE_POOL_NEW_NAMES.contains(&name));
    in_phase
        || c_sources
            .iter()
            .filter_map(|path| fs::read(path).ok())
            .any(|text| PHASE_POOL_NEW_NAMES.iter().any(|name| c_defines(&text, name.as_bytes())))
}

/// True if C text has `name(...)` with a body or an attribute after it. After a call or a
/// declaration comes a `;`, a `)` or an operator. A wrong yes only costs speed.
fn c_defines(text: &[u8], name: &[u8]) -> bool {
    let word = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
    let skip_space = |mut i: usize| {
        while text.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        i
    };
    (0..text.len()).any(|at| {
        if !text[at..].starts_with(name) || (at > 0 && word(text.get(at - 1))) {
            return false;
        }
        let mut i = skip_space(at + name.len());
        if text.get(i) != Some(&b'(') {
            return false;
        }
        let mut depth = 0usize;
        while let Some(c) = text.get(i) {
            i += 1;
            match c {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                break;
            }
        }
        i = skip_space(i);
        text.get(i) == Some(&b'{') || word(text.get(i))
    })
}

/// Adds `glue` to a module, in place of the `declare` lines for what it defines.
fn with_glue(ir: String, glue: &str) -> String {
    if glue.is_empty() {
        return ir;
    }
    let defined: Vec<&str> = glue
        .lines()
        .filter_map(|l| l.split_once('@')?.1.split_once('('))
        .map(|(name, _)| name)
        .collect();
    let mut out: String = ir
        .lines()
        .filter(|l| {
            !l.starts_with("declare ")
                || !defined.iter().any(|name| l.contains(&format!("@{name}(")))
        })
        .flat_map(|l| [l, "\n"])
        .collect();
    out.push_str(glue);
    out
}

/// Header plus bytes of the room for typed input, the same sizes as `ABI_IN_*` in `rt_abi.ph`.
const STDIN_ROOM_BYTES: usize = 32 + 65536;

/// System functions that can't read the typed input, move it, start a program or start a thread.
const LEAVE_STDIN_ALONE: &[&str] = &[
    "calloc", "malloc", "realloc", "free", "aligned_alloc", "madvise", "getpagesize", "memcpy",
    "memmove", "memset", "memcmp", "strlen", "snprintf", "exit", "write", "getenv", "getpid",
    "clock_gettime", "time", "usleep", "nanosleep", "sysconf", "tanh", "tanhf", "sin", "sinf",
    "cos", "cosf", "tan", "tanf", "asin", "acos", "atan", "atan2", "sinh", "cosh", "exp", "expf",
    "log", "logf", "pow", "powf", "fmod", "fmodf",
];

/// Whether this program may read its input ahead. Bytes read ahead are out of reach for a program
/// it starts, for code in another language that reads the input too, and for a second thread. So it
/// needs a program that calls nothing outside but what is on the list above.
fn may_read_stdin_ahead(ll_ir: &str) -> bool {
    let name_of = |rest: &str| -> String {
        rest.chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$')).collect()
    };
    let is_declare = |l: &str| l.starts_with("declare ");
    let foreign: std::collections::HashSet<String> = ll_ir
        .lines()
        .map(str::trim_start)
        .filter(|l| is_declare(l))
        .filter_map(|l| l.split_once('@').map(|(_, rest)| name_of(rest)))
        .filter(|n| {
            !n.starts_with("llvm.")
                && !PURE_PHASE_RT_SYMBOLS.contains(&n.as_str())
                && !LEAVE_STDIN_ALONE.contains(&n.as_str())
        })
        .collect();
    !ll_ir.lines().map(str::trim_start).filter(|l| !is_declare(l) && !l.starts_with(';')).any(|l| {
        (l.contains(" asm ") && l.contains("call ") && !l.contains("\"cpuid\""))
            || l.split('@').skip(1).any(|rest| foreign.contains(&name_of(rest)))
    })
}

#[cfg(test)]
mod read_ahead_tests {
    use super::{may_read_stdin_ahead, stdin_room_ir};

    #[test]
    fn only_a_program_that_keeps_its_input_to_itself_reads_ahead() {
        let plain = "declare i32 @fork()\ndeclare ptr @calloc(i64, i64)\ndeclare i64 @phase_stdin_read_byte()\n\
define i32 @main() {\n  %p = call ptr @calloc(i64 1, i64 1)\n  %b = call i64 @phase_stdin_read_byte()\n  ret i32 0\n}\n";
        assert!(may_read_stdin_ahead(plain), "a name that is declared and never used does no harm");
        for outside in [
            "  %r = call i32 @fork()",
            "  store ptr @fork, ptr %p",
            "  call void asm sideeffect \"syscall\", \"\"()",
        ] {
            let ir = plain.replace("  ret i32 0", &format!("{outside}\n  ret i32 0"));
            assert!(!may_read_stdin_ahead(&ir), "{outside}");
        }
    }

    #[test]
    fn the_room_is_there_only_when_the_program_may_read_ahead() {
        let rt = "define void @before() {\n  ret void\n}\n\
define ptr @phase_stdin_room() #0 {\nentry:\n  ret ptr null\n}\n\
define ptr @after() {\n  %r = call ptr @phase_stdin_room()\n  ret ptr %r\n}\n";
        assert_eq!(stdin_room_ir(rt.to_string(), false), rt);
        let with = stdin_room_ir(rt.to_string(), true);
        assert!(with.contains("ret ptr @__phase_stdin_room\n}\n") && !with.contains("ret ptr null"), "{with}");
        assert!(with.contains("@before() {\n  ret void\n}\n") && with.contains("%r = call"), "{with}");
    }
}

/// Phase has no variables that outlive a call, so the memory `rt_abi.ph` keeps its input in comes
/// from here: `phase_stdin_room` gives nothing as it's written, and gets a body that gives a room
/// when the program may read ahead.
fn stdin_room_ir(rt_ir: String, read_ahead: bool) -> String {
    let start = rt_ir
        .match_indices("define ")
        .map(|(at, _)| at)
        .find(|&at| rt_ir[at..].lines().next().is_some_and(|l| l.contains("@phase_stdin_room(")));
    let (true, Some(start)) = (read_ahead, start) else { return rt_ir };
    let Some(end) = rt_ir[start..].find("\n}").map(|n| start + n + 2) else { return rt_ir };
    format!(
        "{}@__phase_stdin_room = internal global [{STDIN_ROOM_BYTES} x i8] zeroinitializer, align 16\n\
         define internal ptr @phase_stdin_room() {{\n  ret ptr @__phase_stdin_room\n}}{}",
        &rt_ir[..start],
        &rt_ir[end..]
    )
}

fn prng_tls_ir(rt_ir: String) -> String {
    let Some(start) = rt_ir.match_indices("define ").map(|(a, _)| a)
        .find(|&a| rt_ir[a..].lines().next().is_some_and(|l| l.contains("@phase_prng_tls_slot(")))
    else { return rt_ir };
    let Some(end) = rt_ir[start..].find("\n}").map(|n| start + n + 2) else { return rt_ir };
    format!(
        "{}@__phase_tls_rng_state = internal thread_local global i64 6364136223846793005, align 8\n         define internal ptr @phase_prng_tls_slot() {{\n  ret ptr @__phase_tls_rng_state\n}}{}",
        &rt_ir[..start], &rt_ir[end..]
    )
}

fn locate_pure_rt_abi_ph(explicit_rt: Option<&Path>) -> Option<PathBuf> {
    locate_core_ph(explicit_rt, "rt_abi.ph")
}

/// Finds `std/core/<file>`.
fn locate_core_ph(explicit_rt: Option<&Path>, file: &str) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(std_dir) = std::env::var("PHASE_STD_DIR") {
        if !std_dir.is_empty() {
            candidates.push(PathBuf::from(std_dir).join("core").join(file));
        }
    }
    if let Ok(home) = std::env::var("PHASE_HOME") {
        if !home.is_empty() {
            candidates.push(PathBuf::from(home).join("std/core").join(file));
        }
    }
    if let Some(rt) = explicit_rt {
        if let Some(parent) = rt.parent() {
            candidates.push(parent.join("../std/core").join(file));
        }
    }
    candidates.push(Path::new("std/core").join(file));
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1) {
            candidates.push(anc.join("std/core").join(file));
            candidates.push(anc.join("share/phase/std/core").join(file));
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    candidates.push(manifest_dir.join("../../std/core").join(file));
    candidates.into_iter().find(|p| p.exists())
}

/// Returns true if `ll_ir` actually references a symbol with `prefix` (call, pointer, or global
/// initializer), ignoring bare `declare ...` prototypes that `emit.rs` emits up front.
fn ir_references_symbol(ll_ir: &str, prefix: &str) -> bool {
    ll_ir.lines().any(|line| {
        let trimmed = line.trim_start();
        !trimmed.starts_with("declare ") && !trimmed.starts_with(';') && line.contains(prefix)
    })
}

fn clang_resource_libclang_rt() -> Option<PathBuf> {
    let out = Command::new("clang").arg("--print-resource-dir").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let res_dir = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let candidate = PathBuf::from(res_dir)
        .join("lib")
        .join("darwin")
        .join("libclang_rt.osx.a");
    if candidate.exists() {
        Some(candidate)
    } else {
        None
    }
}

pub fn verify_nvptx64_ir(ll_ir: &str) -> Result<(), CodegenError> {
    if !ll_ir.contains("target triple = \"nvptx64-nvidia-cuda\"") {
        return Err(CodegenError::InvalidIr(
            "missing nvptx64-nvidia-cuda target triple".to_string(),
        ));
    }
    if !ll_ir.contains("target datalayout = \"e-i64:64-i128:128-v16:16-v32:32-n16:32:64\"") {
        return Err(CodegenError::InvalidIr(
            "missing nvptx64 target datalayout".to_string(),
        ));
    }
    if !ll_ir.contains("define ") {
        return Err(CodegenError::InvalidIr(
            "nvptx64 IR module contains no function definitions".to_string(),
        ));
    }
    let host_symbols = [
        "@phase_region_",
        "@phase_qreg_",
        "@phase_print_",
        "@phase_trap",
        "@phase_now_ns",
        "@phase_splitmix64",
        "@phase_prng_f64",
        "@calloc",
        "@free",
    ];
    for sym in host_symbols {
        if ll_ir.contains(sym) {
            return Err(CodegenError::InvalidIr(format!(
                "nvptx64 device IR must not reference host symbol `{sym}`"
            )));
        }
    }
    // Basic structural check: balanced braces and defined function closures
    let open_braces = ll_ir.bytes().filter(|&b| b == b'{').count();
    let close_braces = ll_ir.bytes().filter(|&b| b == b'}').count();
    if open_braces != close_braces || open_braces == 0 {
        return Err(CodegenError::InvalidIr(format!(
            "unbalanced braces in nvptx64 IR ({open_braces} vs {close_braces})"
        )));
    }
    Ok(())
}

/// Keeps the C runtime's answers the same at every `-O` level, like the code Phase emits: no
/// fusing of `a * b + c`, and `sin`, `cos` and `pow` stay calls to the system library.
/// Without this clang turns `sin` next to `cos` into one paired call whose last digit can differ.
pub const EXACT_C_MATH: [&str; 7] = [
    "-ffp-contract=off",
    "-fno-builtin-sin",
    "-fno-builtin-sinf",
    "-fno-builtin-cos",
    "-fno-builtin-cosf",
    "-fno-builtin-pow",
    "-fno-builtin-powf",
];

/// The level behind `phasec build --small`: the smallest file, for programs people download.
pub const OPT_SMALL: u8 = 4;

pub fn compile_to_object(
    ll_ir: &str,
    target: Target,
    out_obj: &Path,
    opt_level: u8,
    sanitize: bool,
) -> Result<(), CodegenError> {
    compile_to_object_with_standalone_trap(ll_ir, target, out_obj, opt_level, sanitize, false)
}

pub fn compile_to_object_with_standalone_trap(
    ll_ir: &str,
    target: Target,
    out_obj: &Path,
    opt_level: u8,
    sanitize: bool,
    standalone_trap: bool,
) -> Result<(), CodegenError> {
    if target == Target::Nvptx64 {
        verify_nvptx64_ir(ll_ir)?;
        return Err(CodegenError::Unsupported(
            "nvptx64-nvidia-cuda machine object emission is unsupported on Apple Clang; emit .ll IR instead".to_string(),
        ));
    }
    let tmp = tempfile::tempdir()?;
    let ll_path = tmp.path().join("module.ll");
    let ir_san = apply_sanitize_attr(ll_ir, sanitize);
    let final_ir = if matches!(target, Target::Wasm32 | Target::WasiP2) {
        apply_wasm_freestanding_rt(&ir_san)
    } else if standalone_trap {
        apply_standalone_trap_rt(&ir_san)
    } else {
        ir_san
    };
    let final_ir = if opt_level == OPT_SMALL { small_code::ask_for_small_code(&final_ir) } else { final_ir };
    let final_ir = clang_compat::sanitize_ir_for_clang(&final_ir, clang_compat::clang_supports_gep_nuw());
    fs::write(&ll_path, final_ir.as_ref())?;

    let mut cmd = Command::new("clang");
    cmd.args(EXACT_C_MATH);
    cmd.arg("-x")
        .arg("ir")
        .arg(&ll_path)
        .arg("-c")
        .arg("-Wno-override-module")
        .arg(format!("--target={}", target.triple()));

    if sanitize {
        let san_opt = opt_level.min(1);
        cmd.arg(format!("-O{san_opt}")).arg("-g").arg("-fsanitize=address,undefined");
    } else {
        let opt = opt_level.min(3);
        cmd.arg(if opt_level == OPT_SMALL { "-Oz".to_string() } else { format!("-O{opt}") });
        if matches!(target, Target::NativeArm64 | Target::LinuxArm64) && opt >= 2 && cfg!(target_arch = "aarch64") {
            cmd.arg("-mcpu=native");
        } else if matches!(target, Target::LinuxX86_64 | Target::X86_64) && opt >= 2 && cfg!(target_arch = "x86_64") {
            cmd.arg("-march=native");
        } else if matches!(target, Target::Wasm32 | Target::WasiP2) && opt >= 2 {
            cmd.arg("-msimd128");
        }
    }

    if matches!(target, Target::Wasm32 | Target::WasiP2) {
        // Clears and copies become WebAssembly's own memory.fill and memory.copy. Before clang 20
        // they are calls to memset and memcpy unless asked, and a page has neither.
        cmd.arg("-mbulk-memory");
    }

    if matches!(target, Target::LinuxArm64 | Target::LinuxX86_64) {
        cmd.arg("-ffunction-sections").arg("-fdata-sections");
    }

    if let Some(parent) = out_obj.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    cmd.arg("-o").arg(out_obj);

    let output = cmd.output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CodegenError::ClangFailed(
                "`clang` was not found on PATH (required to compile LLVM IR with `-x ir`; `cc`/`gcc` cannot compile `.ll` IR). Install `clang` and retry.".to_string()
            )
        } else {
            CodegenError::Io(e)
        }
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CodegenError::ClangFailed(stderr.trim().to_string()));
    }
    Ok(())
}

pub fn compile_to_wasm(
    ll_ir: &str,
    target: Target,
    out_wasm: &Path,
    opt_level: u8,
    sanitize: bool,
) -> Result<(), CodegenError> {
    let tmp = tempfile::tempdir()?;
    let obj_path = tmp.path().join("module.o");
    compile_to_object(ll_ir, target, &obj_path, opt_level, sanitize)?;

    let wasm_ld = locate_wasm_ld().ok_or_else(|| {
        CodegenError::ClangFailed(
            "wasm-ld not found on PATH or standard locations; pass --emit-obj to emit a wasm32 .o file".to_string(),
        )
    })?;

    if let Some(parent) = out_wasm.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut cmd = Command::new(wasm_ld);
    cmd.arg("--no-entry")
        .arg("--export-dynamic")
        .arg("--gc-sections")
        .arg("--strip-debug")
        .arg("--allow-undefined")
        .arg("-o")
        .arg(out_wasm)
        .arg(&obj_path);

    let output = cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CodegenError::ClangFailed(format!(
            "wasm-ld failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

pub fn compile_to_executable(
    ll_ir: &str,
    opts: &CompileOptions,
    out_path: &Path,
) -> Result<(), CodegenError> {
    compile_native_artifact(ll_ir, opts, out_path, None, None, false)
}

/// Same as [`compile_to_executable`], but takes the runtime parts written in Phase from `cache`
/// when the very same ones were built before, and with `keep_program` the whole program too.
pub fn compile_to_executable_cached(
    ll_ir: &str,
    opts: &CompileOptions,
    out_path: &Path,
    cache: &dyn BuildCache,
    keep_program: bool,
) -> Result<(), CodegenError> {
    compile_native_artifact(ll_ir, opts, out_path, None, Some(cache), keep_program)
}

pub fn compile_to_dylib(
    ll_ir: &str,
    opts: &CompileOptions,
    out_path: &Path,
) -> Result<(), CodegenError> {
    let mode = default_dylib_link_mode(ll_ir);
    compile_to_dylib_with_mode(ll_ir, opts, out_path, mode)
}

pub fn compile_to_dylib_with_mode(
    ll_ir: &str,
    opts: &CompileOptions,
    out_path: &Path,
    mode: DylibLinkMode,
) -> Result<(), CodegenError> {
    if opts.emit_obj || opts.target != Target::host() {
        return Err(CodegenError::Unsupported(
            "`phasec build --dylib` is supported only for native host builds".to_string(),
        ));
    }
    compile_native_artifact(ll_ir, opts, out_path, Some(mode), None, false)
}

const PGFX_OBJC_MSG_SEND_ALIASES: [&str; 12] = [
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_0",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_0_v",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_0_u64",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_1p",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_1p_v",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_2u",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_2p",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_2p_v",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_3p",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_p2u",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_p2u_v",
    "-Wl,-alias,_objc_msgSend,_pgfx_oms_p2up",
];

const PSB_OBJC_MSG_SEND_ALIASES: [&str; 15] = [
    "-Wl,-alias,_objc_msgSend,_psb_oms_0",
    "-Wl,-alias,_objc_msgSend,_psb_oms_0_v",
    "-Wl,-alias,_objc_msgSend,_psb_oms_0_u64",
    "-Wl,-alias,_objc_msgSend,_psb_oms_0_f64",
    "-Wl,-alias,_objc_msgSend,_psb_oms_1p",
    "-Wl,-alias,_objc_msgSend,_psb_oms_1p_v",
    "-Wl,-alias,_objc_msgSend,_psb_oms_1p_u8",
    "-Wl,-alias,_objc_msgSend,_psb_oms_1i64_v",
    "-Wl,-alias,_objc_msgSend,_psb_oms_1u8_v",
    "-Wl,-alias,_objc_msgSend,_psb_oms_2u",
    "-Wl,-alias,_objc_msgSend,_psb_oms_2p",
    "-Wl,-alias,_objc_msgSend,_psb_oms_2p_v",
    "-Wl,-alias,_objc_msgSend,_psb_oms_3p",
    "-Wl,-alias,_objc_msgSend,_psb_oms_p2u",
    "-Wl,-alias,_objc_msgSend,_psb_oms_p2u_v",
];

const PQTT_OBJC_MSG_SEND_ALIASES: [&str; 18] = [
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_0",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_0_v",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_0_u8",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_0_u64",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_1p",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_1p_v",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_1p_u8",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_1u_v",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_1i64_v",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_1u8_v",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_2u",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_2p",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_2p_v",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_3p",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_pu_v",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_p2u",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_p2u_v",
    "-Wl,-alias,_objc_msgSend,_pqtt_oms_blit_copy",
];

fn mark_ir_definitions_hidden(ll_ir: &str) -> String {
    let mut out = String::with_capacity(ll_ir.len() + 256);
    for line in ll_ir.lines() {
        if let Some(rest) = line.strip_prefix("define ") {
            if !rest.starts_with("internal ")
                && !rest.starts_with("private ")
                && !rest.starts_with("hidden ")
            {
                out.push_str("define hidden ");
                out.push_str(rest);
            } else {
                out.push_str(line);
            }
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

/// A runtime part written in Phase, ready for clang. Its text and command are enough to say what
/// the object would be, so a kept program can be found without building it.
struct PhaseRuntimePart {
    ir: String,
    cmd: Command,
    ll_path: PathBuf,
    out_obj: PathBuf,
    sanitize: bool,
}

fn plan_phase_runtime_part(
    ph_path: &Path,
    out_obj: &Path,
    hidden: bool,
    read_stdin_ahead: bool,
    opts: &CompileOptions,
) -> Result<PhaseRuntimePart, CodegenError> {
    plan_phase_runtime_part_with(ph_path, "", out_obj, hidden, read_stdin_ahead, opts)
}

/// The LLVM IR of a runtime part written in Phase, with its glue.
fn runtime_part_ir(
    ph_path: &Path,
    glue: &str,
    hidden: bool,
    read_stdin_ahead: bool,
    opts: &CompileOptions,
) -> Result<String, CodegenError> {
    let src = fs::read_to_string(ph_path)?;
    let toks = phase_lexer::tokenize(0, &src)
        .map_err(|e| CodegenError::InvalidIr(format!("lex {}: {e:?}", ph_path.display())))?;
    let prog = phase_parser::parse_program(&toks)
        .map_err(|e| CodegenError::InvalidIr(format!("parse {}: {e:?}", ph_path.display())))?;
    let hir = phase_hir::check_program(&prog)
        .map_err(|e| CodegenError::InvalidIr(format!("check {}: {e:?}", ph_path.display())))?;
    let display = ph_path.to_string_lossy();
    let exports = (!glue.is_empty()).then(|| {
        let public = prog.items.iter().filter(|item| item.is_pub);
        public
            .filter_map(|item| match &item.body {
                phase_ast::ItemBody::Fn(f) => Some(f.sig.name.clone()),
                _ => None,
            })
            .collect()
    });
    let ir = emit_llvm_ir_with_exports(&prog, &hir, opts.target, &display, false, 2, false, true, exports)?;
    let raw_ir = prng_tls_ir(stdin_room_ir(with_glue(ir, glue), read_stdin_ahead));
    let san_ir = apply_sanitize_attr(&raw_ir, opts.sanitize);
    Ok(if hidden {
        mark_ir_definitions_hidden(&san_ir)
    } else {
        san_ir
    })
}

/// `glue` is LLVM IR that goes into the same module: functions that `ph_path` declares as
/// `extern "C"` and that can't be written in Phase yet. With glue, only the `pub fn`s can be seen
/// from outside the object, so the others can't clash with a program's own names.
fn plan_phase_runtime_part_with(
    ph_path: &Path,
    glue: &str,
    out_obj: &Path,
    hidden: bool,
    read_stdin_ahead: bool,
    opts: &CompileOptions,
) -> Result<PhaseRuntimePart, CodegenError> {
    let final_ir = runtime_part_ir(ph_path, glue, hidden, read_stdin_ahead, opts)?;
    let ll_path = out_obj.with_extension("ll");

    let mut cmd = Command::new("clang");
    cmd.args(EXACT_C_MATH).arg("-c");
    if cfg!(target_os = "linux") {
        cmd.arg("-fPIC")
            .arg("-ffunction-sections")
            .arg("-fdata-sections");
    }
    // Never level 0: clang on Linux takes minutes over this module there, and 2 seconds at level 1.
    // It's the runtime, so nobody steps through it.
    if opts.sanitize {
        cmd.arg("-O1")
            .arg("-g")
            .arg("-fsanitize=address,undefined");
        if hidden {
            cmd.arg("-mllvm").arg("-asan-globals=0");
        }
    } else {
        let opt = opts.opt_level.clamp(1, 3);
        cmd.arg(format!("-O{opt}"));
        if opt >= 2 {
            cmd.arg(if cfg!(target_arch = "aarch64") {
                "-mcpu=native"
            } else {
                "-march=native"
            });
        }
    }
    cmd.arg("-Wno-override-module")
        .arg("-x")
        .arg("ir")
        .arg(&ll_path)
        .arg("-o")
        .arg(out_obj);

    Ok(PhaseRuntimePart {
        ir: final_ir,
        cmd,
        ll_path,
        out_obj: out_obj.to_path_buf(),
        sanitize: opts.sanitize,
    })
}

impl PhaseRuntimePart {
    fn build(&mut self, cache: Option<&dyn BuildCache>) -> Result<PathBuf, CodegenError> {
        let Self { ir, cmd, ll_path, out_obj, sanitize } = self;
        let work_dir = out_obj.parent().unwrap_or(Path::new(""));
        // Debug builds record folder names, so they are always built afresh.
        let cache = cache.filter(|_| !*sanitize);
        let mut key = None;
        if let Some(cache) = cache {
            fs::write(&ll_path, "")?; // clang only has to see that its input is there
            let mut wanted = BuildKey::new(BuildOutput::RuntimeObject);
            wanted.borrow("ir", ir.as_bytes());
            if build_cache::add_clang_command(&mut wanted, cmd, work_dir, out_obj, &[ll_path]).is_some() {
                if cache.restore(&wanted, out_obj) {
                    return Ok(out_obj.clone());
                }
                key = Some(wanted);
            }
        }

        let clang_ir = clang_compat::sanitize_ir_for_clang(ir, clang_compat::clang_supports_gep_nuw());
        fs::write(&ll_path, clang_ir.as_ref())?;
        let output = cmd.output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(CodegenError::ClangFailed(stderr.trim().to_string()));
        }
        if let (Some(cache), Some(key)) = (cache, &key) {
            if build_cache::still_holds(key, cmd, work_dir, out_obj, &[ll_path]) {
                cache.store(key, out_obj);
            }
        }
        Ok(out_obj.clone())
    }
}

/// Everything a whole program depends on, or nothing when that can't be known in full. `covered`
/// are the inputs that `cmd` finds in `work_dir`; they are made empty here and built later.
fn program_key<'a>(
    ll_ir: &'a str,
    parts: &[PhaseRuntimePart],
    cmd: &Command,
    work_dir: &Path,
    out_path: &Path,
    covered: &[&Path],
) -> Result<Option<BuildKey<'a>>, CodegenError> {
    for input in covered {
        fs::write(input, "")?; // clang only has to see that its inputs are there
    }
    let mut wanted = BuildKey::new(BuildOutput::Program);
    wanted.borrow("ir", ll_ir.as_bytes());
    for part in parts {
        wanted.add_text("runtime_ir", &part.ir);
        wanted.add_flags(&part.cmd, work_dir);
    }
    let known = build_cache::add_clang_command(&mut wanted, cmd, work_dir, out_path, covered);
    Ok(known.map(|()| wanted))
}

fn compile_dylib_runtime_object(
    src: &Path,
    out_obj: &Path,
    is_objc: bool,
    rt_inc_dirs: &[PathBuf],
    opts: &CompileOptions,
    needs_native_cpu: bool,
) -> Result<PathBuf, CodegenError> {
    if src.extension().and_then(|e| e.to_str()) == Some("o") {
        return Ok(src.to_path_buf());
    }
    let mut cmd = Command::new("clang");
    cmd.args(EXACT_C_MATH);
    cmd.arg("-c").arg("-fvisibility=hidden");
    if cfg!(target_os = "linux") {
        cmd.arg("-fPIC")
            .arg("-ffunction-sections")
            .arg("-fdata-sections");
    }
    if opts.sanitize {
        let san_opt = opts.opt_level.min(1);
        cmd.arg(format!("-O{san_opt}"))
            .arg("-g")
            .arg("-fsanitize=address,undefined")
            .arg("-mllvm")
            .arg("-asan-globals=0");
        if needs_native_cpu {
            cmd.arg(if cfg!(target_arch = "aarch64") {
                "-mcpu=native"
            } else {
                "-march=native"
            });
        }
    } else {
        let opt = opts.opt_level.min(3);
        cmd.arg(format!("-O{opt}"));
        if opt >= 2 || needs_native_cpu {
            cmd.arg(if cfg!(target_arch = "aarch64") {
                "-mcpu=native"
            } else {
                "-march=native"
            });
        }
    }
    cmd.arg("-Wno-override-module");
    if is_objc {
        cmd.arg("-fobjc-arc");
    }
    for inc in rt_inc_dirs {
        cmd.arg("-I").arg(inc);
    }
    cmd.arg(src).arg("-o").arg(out_obj);

    let output = cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CodegenError::ClangFailed(stderr.trim().to_string()));
    }
    Ok(out_obj.to_path_buf())
}

#[cfg(not(windows))]
const NO_CLANG: &str = "Phase needs clang to finish a program, and there is none on this computer.\n\
  On a Mac:            xcode-select --install\n\
  On Ubuntu or Debian: sudo apt install clang";
#[cfg(windows)]
use windows::NO_CLANG;

fn compile_native_artifact(
    ll_ir: &str,
    opts: &CompileOptions,
    out_path: &Path,
    dylib_mode: Option<DylibLinkMode>,
    cache: Option<&dyn BuildCache>,
    keep_program: bool,
) -> Result<(), CodegenError> {
    let made = make_native_artifact(ll_ir, opts, out_path, dylib_mode, cache, keep_program);
    // "No such file" can only mean clang itself when clang can't be started at all.
    let not_found = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    match &made {
        Err(CodegenError::Io(e))
            if not_found(e)
                && Command::new("clang").arg("--version").output().is_err_and(|e| not_found(&e)) =>
        {
            Err(CodegenError::Plain(NO_CLANG.to_string()))
        }
        _ => made,
    }
}

fn make_native_artifact(
    ll_ir: &str,
    opts: &CompileOptions,
    out_path: &Path,
    dylib_mode: Option<DylibLinkMode>,
    cache: Option<&dyn BuildCache>,
    keep_program: bool,
) -> Result<(), CodegenError> {
    let is_dylib = dylib_mode.is_some();
    let is_host_plugin = dylib_mode == Some(DylibLinkMode::HostPlugin);
    let is_self_contained_dylib = dylib_mode == Some(DylibLinkMode::SelfContained);
    if !opts.emit_obj && !is_dylib && matches!(opts.target, Target::Wasm32 | Target::WasiP2) {
        return compile_to_wasm(ll_ir, opts.target, out_path, opts.opt_level, opts.sanitize);
    }
    if windows::makes_program(opts, out_path) {
        return windows::build_program(ll_ir, opts, out_path, is_dylib, cache, keep_program);
    }
    if opts.emit_obj || opts.target != Target::host() {
        return compile_to_object_with_standalone_trap(
            ll_ir,
            opts.target,
            out_path,
            opts.opt_level,
            opts.sanitize,
            opts.emit_obj,
        );
    }

    let pure_rt_abi_ph = if !is_dylib
        && opts.extra_c_sources.is_empty()
        && ir_uses_only_pure_phase_rt(ll_ir)
    {
        locate_pure_rt_abi_ph(opts.runtime_c_path.as_deref())
    } else {
        None
    };

    let rt_c_opt = if pure_rt_abi_ph.is_some() {
        None
    } else {
        Some(locate_runtime_c(opts.runtime_c_path.as_deref())?)
    };
    let host_exports_cpu_rt = !is_dylib && ir_references_symbol(ll_ir, "@phase_hotreload_");
    let uses_metal = ir_references_symbol(ll_ir, "@phase_metal_");
    let uses_mmap_rt =
        ir_references_symbol(ll_ir, "@phase_mmap_") || uses_metal || host_exports_cpu_rt;
    let uses_tensor_rt = ir_references_symbol(ll_ir, "@phase_tensor_")
        || ir_references_symbol(ll_ir, "@phase_mps_")
        || ir_references_symbol(ll_ir, "@phase_mpo_")
        || ir_references_symbol(ll_ir, "@phase_plan_contraction")
        || host_exports_cpu_rt;
    let uses_quantum_rt = ir_references_symbol(ll_ir, "@phase_qreg_")
        || ir_references_symbol(ll_ir, "@phase_sv_")
        || ir_references_symbol(ll_ir, "@phase_wv_")
        || ir_references_symbol(ll_ir, "@phase_clifford_")
        || host_exports_cpu_rt;
    let uses_sme2 = ir_references_symbol(ll_ir, "@phase_sme2_") || uses_tensor_rt;
    let uses_bitnet_gpu = ir_references_symbol(ll_ir, "@phase_bitnet_gpu_");
    let uses_bitnet_cpu =
        ir_references_symbol(ll_ir, "@phase_bitnet_cpu_") || uses_bitnet_gpu || host_exports_cpu_rt;
    let uses_sb_gpu = ir_references_symbol(ll_ir, "@phase_sb_gpu_");
    let uses_sb_cpu =
        ir_references_symbol(ll_ir, "@phase_sb_cpu_") || uses_sb_gpu || host_exports_cpu_rt;
    let uses_qtt_gpu = ir_references_symbol(ll_ir, "@phase_qtt_gpu_");
    let uses_qtt_cpu = ir_references_symbol(ll_ir, "@phase_qtt_cpu_") || uses_qtt_gpu;
    let has_plugin_descriptor =
        is_dylib && ll_ir.contains("define void @__phase_plugin_fill_descriptor(");
    let uses_hotreload =
        ir_references_symbol(ll_ir, "@phase_hotreload_") || has_plugin_descriptor;
    let uses_gfx_metal = ir_references_symbol(ll_ir, "@phase_gfx_metal_");
    let uses_gpu_cuda = ir_references_symbol(ll_ir, "@phase_gpu_cuda_");
    let needs_metal_fw =
        uses_metal || uses_bitnet_gpu || uses_sb_gpu || uses_qtt_gpu || uses_gfx_metal;
    let needs_accelerate_fw = uses_qtt_cpu;
    let needs_sme2_rt = uses_sme2 || uses_bitnet_cpu || uses_sb_cpu;
    let needs_native_cpu = !is_host_plugin && (needs_sme2_rt || uses_quantum_rt || uses_mmap_rt);
    let mmap_rt_c = if !is_host_plugin && uses_mmap_rt {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_llm_kv_mtp.c")?)
    } else {
        None
    };
    let tensor_rt_c = if !is_host_plugin && uses_tensor_rt {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_tensor_rt.c")?)
    } else {
        None
    };
    let quantum_rt_c = if !is_host_plugin && uses_quantum_rt {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_quantum_rt.c")?)
    } else {
        None
    };
    let sme2_c = if !is_host_plugin && uses_sme2 {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_sme2.c")?)
    } else {
        None
    };
    let bitnet_c = if !is_host_plugin && uses_bitnet_cpu {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_bitnet.c")?)
    } else {
        None
    };
    let bitnet_m = if !is_host_plugin && uses_bitnet_gpu {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_bitnet.m")?)
    } else {
        None
    };
    let sb_c = if !is_host_plugin && uses_sb_cpu {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_sb.c")?)
    } else {
        None
    };
    let sb_metal_ph = if !is_host_plugin && uses_sb_gpu {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_sb_metal.ph")?)
    } else {
        None
    };
    let qtt_c = if !is_host_plugin && uses_qtt_cpu {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_qtt.c")?)
    } else {
        None
    };
    let qtt_metal_ph = if !is_host_plugin && uses_qtt_gpu {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_qtt_metal.ph")?)
    } else {
        None
    };
    let hotreload_c = if !is_host_plugin && uses_hotreload {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_hotreload.c")?)
    } else {
        None
    };
    let plugin_entry_c = if has_plugin_descriptor {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_plugin_entry.c")?)
    } else {
        None
    };
    let metal_m = if !is_host_plugin && uses_metal {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_metal_bridge.m")?)
    } else {
        None
    };
    let gfx_metal_ph = if !is_host_plugin && uses_gfx_metal {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_gfx_metal.ph")?)
    } else {
        None
    };
    let gpu_cuda_ph = if !is_host_plugin && uses_gpu_cuda {
        Some(locate_runtime_sibling(rt_c_opt.as_deref().unwrap(), "phase_gpu_cuda.ph")?)
    } else {
        None
    };

    let tmp = tempfile::tempdir()?;
    let ll_path = tmp.path().join("module.ll");

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut rt_inc_dirs: Vec<PathBuf> = Vec::new();
    if let Some(ref rt_c) = rt_c_opt {
        if let Some(rt_dir) = rt_c.parent() {
            if !rt_dir.as_os_str().is_empty() {
                rt_inc_dirs.push(rt_dir.to_path_buf());
            }
        }
        if let Ok(rt_h) = locate_runtime_sibling(rt_c, "phase_rt.h") {
            if let Some(hdr_dir) = rt_h.parent() {
                if !hdr_dir.as_os_str().is_empty() && !rt_inc_dirs.iter().any(|d| d == hdr_dir) {
                    rt_inc_dirs.push(hdr_dir.to_path_buf());
                }
            }
        }
    }

    // Dylib runtime object compilation:
    // - `DylibLinkMode::SelfContained`: compile `phase_rt` and only the split runtime units
    //   referenced by `ll_ir` with `-fvisibility=hidden` and dead-strip directly into the shared
    //   library (zero `-Wl,-undefined,dynamic_lookup`, zero undefined `_phase_*` symbols).
    // - `DylibLinkMode::HostPlugin`: link ONLY `phase_plugin_entry.c` (when present) against the
    //   host Phase binary's single exported runtime so stateful runtime handle tables (QTT/SB/etc.)
    //   remain shared without split-brain copies (`[V23-1]`).
    let mut dylib_rt_objs: Vec<PathBuf> = Vec::new();
    if is_self_contained_dylib {
        let rt_c = rt_c_opt.as_deref().expect("dylib uses C runtime");
        let mut rt_units: Vec<(&Path, bool, &str)> = vec![(rt_c, false, "rt_core.o")];
        if let Some(ref mc) = mmap_rt_c {
            rt_units.push((mc.as_path(), false, "rt_mmap.o"));
        }
        if let Some(ref sc) = sme2_c {
            rt_units.push((sc.as_path(), false, "rt_sme2.o"));
        }
        if let Some(ref tc) = tensor_rt_c {
            rt_units.push((tc.as_path(), false, "rt_tensor.o"));
        }
        if let Some(ref qc) = quantum_rt_c {
            rt_units.push((qc.as_path(), false, "rt_quantum.o"));
        }
        if let Some(ref bc) = bitnet_c {
            rt_units.push((bc.as_path(), false, "rt_bitnet.o"));
        }
        if let Some(ref bm) = bitnet_m {
            rt_units.push((bm.as_path(), true, "rt_bitnet_m.o"));
        }
        if let Some(ref sbc) = sb_c {
            rt_units.push((sbc.as_path(), false, "rt_sb.o"));
        }
        if let Some(ref qtc) = qtt_c {
            rt_units.push((qtc.as_path(), false, "rt_qtt.o"));
        }
        if let Some(ref hrc) = hotreload_c {
            rt_units.push((hrc.as_path(), false, "rt_hotreload.o"));
        }
        if let Some(ref pec) = plugin_entry_c {
            rt_units.push((pec.as_path(), false, "rt_plugin_entry.o"));
        }
        if let Some(ref mm) = metal_m {
            rt_units.push((mm.as_path(), true, "rt_metal_m.o"));
        }
        for (src, is_objc, obj_name) in rt_units {
            let obj_path = tmp.path().join(obj_name);
            let built = compile_dylib_runtime_object(
                src,
                &obj_path,
                is_objc,
                &rt_inc_dirs,
                opts,
                needs_native_cpu,
            )?;
            dylib_rt_objs.push(built);
        }
        if let Some(ref gm_ph) = gfx_metal_ph {
            let obj_path = tmp.path().join("rt_gfx_metal_ph.o");
            let built = plan_phase_runtime_part(gm_ph.as_path(), &obj_path, true, false, opts)?.build(cache)?;
            dylib_rt_objs.push(built);
        }
        if let Some(ref gc_ph) = gpu_cuda_ph {
            let obj_path = tmp.path().join("rt_gpu_cuda_ph.o");
            let built = plan_phase_runtime_part(gc_ph.as_path(), &obj_path, true, false, opts)?.build(cache)?;
            dylib_rt_objs.push(built);
        }
        if let Some(ref sb_ph) = sb_metal_ph {
            let obj_path = tmp.path().join("rt_sb_metal_ph.o");
            let built = plan_phase_runtime_part(sb_ph.as_path(), &obj_path, true, false, opts)?.build(cache)?;
            dylib_rt_objs.push(built);
        }
        if let Some(ref qtt_ph) = qtt_metal_ph {
            let obj_path = tmp.path().join("rt_qtt_metal_ph.o");
            let built = plan_phase_runtime_part(qtt_ph.as_path(), &obj_path, true, false, opts)?.build(cache)?;
            dylib_rt_objs.push(built);
        }
    } else if is_host_plugin {
        if let Some(ref pec) = plugin_entry_c {
            let obj_path = tmp.path().join("rt_plugin_entry.o");
            let built = compile_dylib_runtime_object(
                pec.as_path(),
                &obj_path,
                false,
                &rt_inc_dirs,
                opts,
                false,
            )?;
            dylib_rt_objs.push(built);
        }
    }

    let exe_rt_abi_obj = if let Some(ref abi_ph) = pure_rt_abi_ph {
        let obj_path = tmp.path().join("rt_abi_ph.o");
        Some(plan_phase_runtime_part(
            abi_ph.as_path(),
            &obj_path,
            false,
            may_read_stdin_ahead(ll_ir),
            opts,
        )?)
    } else {
        None
    };

    // Shared libraries keep the C pool: it stops its threads when the library is unloaded.
    let loops_in_parallel = ir_references_symbol(ll_ir, "@phase_par_") || uses_quantum_rt || uses_mmap_rt;
    let exe_pool_obj = if cfg!(target_os = "linux")
        && !is_dylib
        && rt_c_opt.is_some()
        && loops_in_parallel
        && !pool_name_taken(ll_ir, &opts.extra_c_sources)
    {
        match locate_core_ph(opts.runtime_c_path.as_deref(), "par_abi.ph") {
            Some(pool_ph) => {
                let obj_path = tmp.path().join("par_abi_ph.o");
                Some(plan_phase_runtime_part_with(&pool_ph, &pool_glue(), &obj_path, false, false, opts)?)
            }
            None => None,
        }
    } else {
        None
    };

    let exe_gfx_metal_obj = if !is_dylib {
        if let Some(ref gm_ph) = gfx_metal_ph {
            let obj_path = tmp.path().join("rt_gfx_metal_ph.o");
            Some(plan_phase_runtime_part(
                gm_ph.as_path(),
                &obj_path,
                false,
                false,
                opts,
            )?)
        } else {
            None
        }
    } else {
        None
    };
    let exe_gpu_cuda_obj = if !is_dylib {
        if let Some(ref gc_ph) = gpu_cuda_ph {
            let obj_path = tmp.path().join("rt_gpu_cuda_ph.o");
            Some(plan_phase_runtime_part(
                gc_ph.as_path(),
                &obj_path,
                false,
                false,
                opts,
            )?)
        } else {
            None
        }
    } else {
        None
    };
    let exe_sb_metal_obj = if !is_dylib {
        if let Some(ref sb_ph) = sb_metal_ph {
            let obj_path = tmp.path().join("rt_sb_metal_ph.o");
            Some(plan_phase_runtime_part(
                sb_ph.as_path(),
                &obj_path,
                false,
                false,
                opts,
            )?)
        } else {
            None
        }
    } else {
        None
    };
    let exe_qtt_metal_obj = if !is_dylib {
        if let Some(ref qtt_ph) = qtt_metal_ph {
            let obj_path = tmp.path().join("rt_qtt_metal_ph.o");
            Some(plan_phase_runtime_part(
                qtt_ph.as_path(),
                &obj_path,
                false,
                false,
                opts,
            )?)
        } else {
            None
        }
    } else {
        None
    };

    let dylib_file_name = out_path.file_name().and_then(|s| s.to_str());
    let mut cmd = Command::new("clang");
    cmd.args(EXACT_C_MATH);
    if is_self_contained_dylib {
        if cfg!(target_os = "macos") {
            cmd.arg("-dynamiclib").arg("-Wl,-dead_strip");
            if let Some(fname) = dylib_file_name {
                cmd.arg(format!("-Wl,-install_name,@rpath/{fname}"));
            }
        } else if cfg!(target_os = "linux") {
            cmd.arg("-shared")
                .arg("-fPIC")
                .arg("-ffunction-sections")
                .arg("-fdata-sections")
                .arg("-Wl,--gc-sections");
            if let Some(fname) = dylib_file_name {
                cmd.arg(format!("-Wl,-soname,{fname}"));
            }
        } else {
            cmd.arg("-shared");
        }
    } else if is_host_plugin {
        if cfg!(target_os = "macos") {
            cmd.arg("-dynamiclib")
                .arg("-Wl,-undefined,dynamic_lookup")
                .arg("-Wl,-dead_strip");
            if let Some(fname) = dylib_file_name {
                cmd.arg(format!("-Wl,-install_name,@rpath/{fname}"));
            }
        } else if cfg!(target_os = "linux") {
            cmd.arg("-shared")
                .arg("-fPIC")
                .arg("-ffunction-sections")
                .arg("-fdata-sections")
                .arg("-Wl,--gc-sections");
            if let Some(fname) = dylib_file_name {
                cmd.arg(format!("-Wl,-soname,{fname}"));
            }
        } else {
            cmd.arg("-shared");
        }
    } else if uses_hotreload {
        cmd.arg("-Wl,-export_dynamic");
    } else if cfg!(target_os = "macos") {
        cmd.arg("-Wl,-dead_strip");
    } else if cfg!(target_os = "linux") {
        cmd.arg("-ffunction-sections")
            .arg("-fdata-sections")
            .arg("-Wl,--gc-sections");
    }
    if opts.sanitize {
        let san_opt = opts.opt_level.min(1);
        cmd.arg(format!("-O{san_opt}")).arg("-g").arg("-fsanitize=address,undefined");
        if is_dylib {
            // Avoid macOS dyld VA-reuse false-positive global redzone collisions across dlclose/dlopen
            cmd.arg("-mllvm").arg("-asan-globals=0");
        }
        if needs_native_cpu {
            cmd.arg(if cfg!(target_arch = "aarch64") { "-mcpu=native" } else { "-march=native" });
        }
    } else {
        let opt = opts.opt_level.min(3);
        cmd.arg(format!("-O{opt}"));
        if opt >= 2 || needs_native_cpu {
            cmd.arg(if cfg!(target_arch = "aarch64") { "-mcpu=native" } else { "-march=native" });
        }
    }
    cmd.arg("-Wno-override-module");
    for inc in &rt_inc_dirs {
        cmd.arg("-I").arg(inc);
    }
    if is_dylib {
        for obj in &dylib_rt_objs {
            cmd.arg(obj);
        }
    } else if let Some(ref abi_obj) = exe_rt_abi_obj {
        cmd.arg(&abi_obj.out_obj);
    } else {
        cmd.arg(rt_c_opt.as_ref().expect("rt_c present when pure rt not used"));
        if let Some(ref mc) = mmap_rt_c {
            cmd.arg(mc);
        }
        if let Some(ref sc) = sme2_c {
            cmd.arg(sc);
        }
        if let Some(ref tc) = tensor_rt_c {
            cmd.arg(tc);
        }
        if let Some(ref qc) = quantum_rt_c {
            cmd.arg(qc);
        }
        if let Some(ref bc) = bitnet_c {
            cmd.arg(bc);
        }
        if let Some(ref bm) = bitnet_m {
            cmd.arg("-fobjc-arc").arg(bm);
        }
        if let Some(ref sbc) = sb_c {
            cmd.arg(sbc);
        }
        if let Some(ref sb_obj) = exe_sb_metal_obj {
            cmd.arg(&sb_obj.out_obj);
        }
        if let Some(ref qtc) = qtt_c {
            cmd.arg(qtc);
        }
        if let Some(ref qtt_obj) = exe_qtt_metal_obj {
            cmd.arg(&qtt_obj.out_obj);
        }
        if let Some(ref hrc) = hotreload_c {
            cmd.arg(hrc);
        }
        if let Some(ref mm) = metal_m {
            cmd.arg("-fobjc-arc").arg(mm);
        }
        if let Some(ref gm_obj) = exe_gfx_metal_obj {
            cmd.arg(&gm_obj.out_obj);
        }
        if let Some(ref gc_obj) = exe_gpu_cuda_obj {
            cmd.arg(&gc_obj.out_obj);
        }
    }

    if let Some(ref pool_obj) = exe_pool_obj {
        cmd.arg(&pool_obj.out_obj);
        for call in PHASE_POOL_CALLS {
            cmd.arg(format!("-Wl,--wrap={call}"));
        }
    }
    for extra_c in &opts.extra_c_sources {
        cmd.arg(extra_c);
    }

    cmd.arg("-x")
        .arg("ir")
        .arg(&ll_path)
        .arg("-x")
        .arg("none");
    if !cfg!(target_os = "windows") {
        cmd.arg("-lm");
    }

    if !cfg!(target_os = "windows")
        && (is_dylib
            || uses_hotreload
            || uses_sb_cpu
            || uses_qtt_cpu
            || uses_tensor_rt
            || uses_mmap_rt)
    {
        cmd.arg("-lpthread");
    }
    if !is_host_plugin && needs_accelerate_fw && cfg!(target_os = "macos") {
        cmd.arg("-framework").arg("Accelerate");
    }
    if !is_host_plugin && needs_metal_fw && cfg!(target_os = "macos") {
        cmd.arg("-framework")
            .arg("Metal")
            .arg("-framework")
            .arg("Foundation");
    }
    if !is_host_plugin
        && (uses_gfx_metal || uses_sb_gpu || uses_qtt_gpu)
        && cfg!(target_os = "macos")
    {
        cmd.arg("-lobjc");
        if uses_gfx_metal {
            cmd.args(PGFX_OBJC_MSG_SEND_ALIASES);
        }
        if uses_sb_gpu {
            cmd.args(PSB_OBJC_MSG_SEND_ALIASES);
        }
        if uses_qtt_gpu {
            cmd.args(PQTT_OBJC_MSG_SEND_ALIASES);
        }
    }
    if !is_host_plugin && uses_gpu_cuda && cfg!(target_os = "linux") {
        let cuda_candidates = [
            "/usr/lib64-nvidia/libcuda.so.1",
            "/usr/lib/x86_64-linux-gnu/libcuda.so.1",
            "/usr/lib/aarch64-linux-gnu/libcuda.so.1",
            "/usr/lib64/libcuda.so.1",
            "/usr/lib/libcuda.so.1",
        ];
        if let Some(found) = cuda_candidates.iter().find(|p| Path::new(p).exists()) {
            cmd.arg(found);
            if let Some(parent) = Path::new(found).parent() {
                cmd.arg(format!("-Wl,-rpath,{}", parent.display()));
            }
        } else {
            cmd.arg("-lcuda");
        }
    }
    if !is_host_plugin && needs_sme2_rt && cfg!(target_os = "macos") {
        if let Some(rt_lib) = clang_resource_libclang_rt() {
            cmd.arg(rt_lib);
        }
    }
    cmd.arg("-o").arg(out_path);

    let mut runtime_parts: Vec<PhaseRuntimePart> =
        [exe_rt_abi_obj, exe_pool_obj, exe_gfx_metal_obj, exe_gpu_cuda_obj, exe_sb_metal_obj, exe_qtt_metal_obj]
            .into_iter()
            .flatten()
            .collect();
    let runtime_objs: Vec<PathBuf> = runtime_parts.iter().map(|p| p.out_obj.clone()).collect();
    let mut covered: Vec<&Path> = runtime_objs.iter().map(PathBuf::as_path).collect();
    covered.push(&ll_path);

    // Debug builds record folder names, and an "extra source" that is really a linker flag could
    // name files we can't see, so neither kind of program is kept.
    let program_cache = cache.filter(|_| {
        keep_program
            && !opts.sanitize
            && !opts.extra_c_sources.iter().any(|c| c.to_string_lossy().starts_with('-'))
    });
    let mut key = None;
    if let Some(cache) = program_cache {
        if let Some(wanted) = program_key(ll_ir, &runtime_parts, &cmd, tmp.path(), out_path, &covered)? {
            if cache.restore(&wanted, out_path) {
                return Ok(());
            }
            key = Some(wanted);
        }
    }

    let final_ir = apply_sanitize_attr(ll_ir, opts.sanitize);
    let final_ir = clang_compat::sanitize_ir_for_clang(&final_ir, clang_compat::clang_supports_gep_nuw());
    fs::write(&ll_path, final_ir.as_ref())?;
    for part in &mut runtime_parts {
        part.build(cache)?;
    }
    let output = cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CodegenError::ClangFailed(stderr.trim().to_string()));
    }
    if let (Some(cache), Some(key)) = (program_cache, &key) {
        if build_cache::still_holds(key, &cmd, tmp.path(), out_path, &covered) {
            cache.store(key, out_path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use phase_hir::check_program;
    use phase_lexer::tokenize;
    use phase_parser::parse_program;

    #[test]
    fn test_choose_entry_only_changes_a_start_it_knows() {
        let entry = |number, returns_i32| NumberedEntry {
            number,
            name: format!("t{number}"),
            returns_i32,
        };
        let entries = [entry(3, false), entry(14, true)];
        let ir = compile_src("pub fn main() {}\nfn t3() {}\nfn t14() -> i32 { 0 }\n", Target::host());
        let out = choose_entry_by_file_name(&ir, &entries).expect("known start");
        assert_eq!(out.matches("define i32 @main(").count(), 1);
        assert!(out.contains("switch i32 %num, label %none [ i32 3, label %run.3 i32 14, label %run.14 ]"));
        assert!(out.contains("  call void @t3()\n"));
        assert!(out.contains("  ret i32 %r.14\n"));

        // A `main` that returns something, takes something, or isn't there.
        for src in ["pub fn main() -> i32 { 4 }\n", "pub fn main(n: i64) {}\n", "fn a() {}\n"] {
            let ir = compile_src(src, Target::host());
            assert_eq!(choose_entry_by_file_name(&ir, &entries), None, "{src}");
        }
    }

    fn compile_src(src: &str, target: Target) -> String {
        let toks = tokenize(0, src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");
        emit_llvm_ir(&prog, &hir, target, "test.ph").expect("codegen")
    }

    #[test]
    fn test_zero_ub_ir_rules() {
        let src = r#"
pub fn add_wrap(a: i64, b: i64) -> i64 {
    a + b - 1
}

pub fn dot(a: &[f64], b: &[f64]) -> f64
  requires a.len == b.len
{
  par reduce(+, 0.0) for i in 0..a.len {
    a[i] * b[i]
  }
}

pub fn bump(x: &mut i64) {
  *x = *x + 1
}
"#;
        let ir = compile_src(src, Target::NativeArm64);
        assert!(!ir.contains("add nsw"), "user arithmetic must not emit nsw:\n{ir}");
        assert!(!ir.contains("add nuw"), "user arithmetic must not emit nuw:\n{ir}");
        assert!(!ir.contains("sub nsw"), "user arithmetic must not emit nsw:\n{ir}");
        assert!(!ir.contains("mul nsw"), "user arithmetic must not emit nsw:\n{ir}");
        assert!(ir.contains("define void @bump(ptr noalias"));
        let dot_sig = ir
            .lines()
            .find(|l| l.starts_with("define double @dot("))
            .expect("dot def");
        assert!(!dot_sig.contains("noalias"), "shared slices must never have noalias: {dot_sig}");
        assert!(ir.contains("call void @phase_trap"));
        assert!(ir.contains("getelementptr inbounds"));
    }

    #[test]
    fn test_cross_target_ir_and_objects() {
        let src = include_str!("../../../examples/side_by_side/01_parallel_reduce/phase.ph");
        let tmp = tempfile::tempdir().unwrap();

        let x64_ir = compile_src(src, Target::X86_64);
        assert!(x64_ir.contains("target triple = \"x86_64-apple-macos11\""));
        let x64_obj = tmp.path().join("out_x64.o");
        compile_to_object(&x64_ir, Target::X86_64, &x64_obj, 2, false).expect("x64 obj");
        assert!(x64_obj.exists());

        let wasm_ir = compile_src(src, Target::Wasm32);
        assert!(wasm_ir.contains("target triple = \"wasm32-unknown-unknown\""));
        let wasm_obj = tmp.path().join("out_wasm.o");
        compile_to_object(&wasm_ir, Target::Wasm32, &wasm_obj, 2, false).expect("wasm obj");
        assert!(wasm_obj.exists());

        if locate_wasm_ld().is_some() {
            let wasm_mod = tmp.path().join("out.wasm");
            let wasm_opts = CompileOptions {
                target: Target::Wasm32,
                opt_level: 3,
                ..CompileOptions::default()
            };
            compile_to_executable(&wasm_ir, &wasm_opts, &wasm_mod).expect("wasm link");
            let bytes = fs::read(&wasm_mod).expect("read wasm");
            assert!(bytes.len() > 8, "wasm module should be non-empty");
            assert_eq!(&bytes[0..4], b"\0asm", "wasm magic header");
            assert_eq!(&bytes[4..8], &[1, 0, 0, 0], "wasm version 1");
        }

        let nv_ir = compile_src(src, Target::Nvptx64);
        verify_nvptx64_ir(&nv_ir).expect("nvptx64 IR valid");
    }

    #[test]
    fn test_scalar_codegen_optimizations_and_safety() {
        let src = r#"
pub fn fma_step(a: f64, b: f64, c: f64) -> f64 {
  a * b + c
}

pub fn select_fill(i: usize) -> u8 {
  let m = i % 16
  if m == 0 { 10 } else if m == 5 { 58 } else { (65 + (i % 26)) as u8 }
}

pub fn dynamic_div(a: i64, b: i64) -> i64 {
  a / b
}

pub fn guarded_if(a: i64, b: i64) -> i64 {
  if b != 0 { a / b } else { 0 }
}
"#;
        let ir = compile_src(src, Target::NativeArm64);

        // 1. One rounding per operation at every level: nothing here asked for #fast_math
        let fma_fn = ir
            .split("define double @fma_step(")
            .nth(1)
            .and_then(|s| s.split("
}
").next())
            .expect("fma_step fn");
        assert!(fma_fn.contains("fmul double") && fma_fn.contains("fadd double"), "expected plain float math:
{fma_fn}");
        assert!(!fma_fn.contains("contract"), "scalar float must not be fused:
{fma_fn}");
        assert!(!fma_fn.contains("reassoc"), "scalar float must not emit reassoc:
{fma_fn}");

        // 2. Pure scalar if-else lowers to select, and constant non-zero div elides trap guard
        let sel_fn = ir
            .split("define i8 @select_fill(")
            .nth(1)
            .and_then(|s| s.split("
}
").next())
            .expect("select_fill fn");
        assert!(sel_fn.contains(" = select i1 "), "expected branchless select:
{sel_fn}");
        assert!(!sel_fn.contains("div_zero"), "const non-zero urem must elide div_zero guard:
{sel_fn}");
        assert!(!sel_fn.contains("bb.then_"), "pure if-else should not emit branch diamond:
{sel_fn}");

        // 3. Dynamic division MUST still emit zero + INT_MIN/-1 trap guards
        let dyn_fn = ir
            .split("define i64 @dynamic_div(")
            .nth(1)
            .and_then(|s| s.split("
}
").next())
            .expect("dynamic_div fn");
        assert!(dyn_fn.contains("div_zero"), "dynamic div must keep div_zero trap:
{dyn_fn}");
        assert!(dyn_fn.contains("div_ovf_trap"), "dynamic signed div must keep INT_MIN/-1 trap:
{dyn_fn}");

        // 4. Potentially trapping if-else MUST NOT speculate into select
        let guard_fn = ir
            .split("define i64 @guarded_if(")
            .nth(1)
            .and_then(|s| s.split("
}
").next())
            .expect("guarded_if fn");
        assert!(!guard_fn.contains(" = select i1 "), "trapping branch must not be speculated:
{guard_fn}");
        assert!(guard_fn.contains("bb.then_"), "trapping branch must keep control flow:
{guard_fn}");
    }

    #[test]
    fn test_small_leaf_helper_gets_alwaysinline_at_o2_and_o3() {
        let src = r#"
fn mix64(x: i64, y: i64) -> i64 {
    let a: i64 = (x ^ y) * 3;
    return a ^ (a >> 7);
}
fn rec_sum(n: i64) -> i64 {
    if n <= 0 { return 0; }
    return n + rec_sum(n - 1);
}
fn main() -> i32 {
    let v: i64 = mix64(11, 29) + rec_sum(4);
    return (v & 255) as i32;
}
"#;
        let toks = tokenize(0, src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");

        let ir_o3 = emit_llvm_ir_with_options(&prog, &hir, Target::NativeArm64, "inline_opt.ph", false, 3)
            .expect("emit o3");
        assert!(
            ir_o3.contains("define i64 @mix64(i64 %arg_0, i64 %arg_1) #1 {"),
            "small non-recursive leaf helper must get #1 (alwaysinline) at -O3"
        );
        assert!(
            ir_o3.contains("define i64 @rec_sum(i64 %arg_0) #0 {"),
            "self-recursive function must stay #0"
        );
        assert!(
            ir_o3.contains("define i32 @__phase_user_main() #0 {"),
            "user main must stay #0"
        );
        assert!(ir_o3.contains("attributes #1 = { nounwind alwaysinline }"));
        assert!(ir_o3.contains("attributes #2 = { nounwind inlinehint }"));

        let ir_o0 = emit_llvm_ir_with_options(&prog, &hir, Target::NativeArm64, "inline_opt.ph", false, 0)
            .expect("emit o0");
        assert!(
            ir_o0.contains("define i64 @mix64(i64 %arg_0, i64 %arg_1) #0 {"),
            "at -O0 small helper must stay #0 for debuggability"
        );
    }

    #[test]
    fn test_apply_sanitize_attr_updates_inline_groups() {
        let ir = "attributes #0 = { nounwind }
attributes #1 = { nounwind alwaysinline }
attributes #2 = { nounwind inlinehint }
attributes #3 = { nounwind noinline }
";
        let san = apply_sanitize_attr(ir, true);
        assert!(san.contains("attributes #0 = { nounwind sanitize_address }"));
        assert!(san.contains("attributes #1 = { nounwind alwaysinline sanitize_address }"));
        assert!(san.contains("attributes #2 = { nounwind inlinehint sanitize_address }"));
        assert!(san.contains("attributes #3 = { nounwind noinline sanitize_address }"));
        assert_eq!(apply_sanitize_attr(ir, false), ir);
    }

    #[test]
    fn test_requires_emits_llvm_assume_only_when_verified_and_optimizing() {
        let verified_src = r#"
pub fn checked_sum(a: &[i64], b: &[i64]) -> i64
  requires a.len == b.len
{
  let mut s: i64 = 0
  for i in 0..a.len {
    s = s + a[i] + b[i]
  }
  s
}
"#;
        let toks = tokenize(0, verified_src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");

        let ir_o3 = emit_llvm_ir_with_options(&prog, &hir, Target::NativeArm64, "assume_ok.ph", false, 3)
            .expect("emit o3");
        assert!(
            ir_o3.contains("declare void @llvm.assume(i1) nounwind"),
            "optimized build with verified requires must declare @llvm.assume:\n{ir_o3}"
        );
        assert!(
            ir_o3.contains("call void @llvm.assume(i1 "),
            "verified requires must emit @llvm.assume in req_ok block:\n{ir_o3}"
        );
        let req_ok_pos = ir_o3.find("req_ok_").expect("req_ok label");
        let assume_pos = ir_o3.find("call void @llvm.assume(i1 ").expect("assume call");
        assert!(
            assume_pos > req_ok_pos,
            "@llvm.assume must be emitted strictly after the trapping requires branch"
        );

        let ir_o0 = emit_llvm_ir_with_options(&prog, &hir, Target::NativeArm64, "assume_o0.ph", false, 0)
            .expect("emit o0");
        assert!(
            !ir_o0.contains("llvm.assume"),
            "-O0 build must not declare or emit @llvm.assume:\n{ir_o0}"
        );

        let unproven_src = r#"
pub fn unchecked_add(x: i64, y: i64) -> i64 {
  x + y
}
"#;
        let toks_u = tokenize(0, unproven_src).expect("lex");
        let prog_u = parse_program(&toks_u).expect("parse");
        let hir_u = check_program(&prog_u).expect("hir");
        let ir_u = emit_llvm_ir_with_options(&prog_u, &hir_u, Target::NativeArm64, "no_assume.ph", false, 3)
            .expect("emit o3 unproven");
        assert!(
            !ir_u.contains("llvm.assume"),
            "unproven function without requires must not declare or emit @llvm.assume:\n{ir_u}"
        );

        let const_req_src = r#"
pub fn const_req(x: i64) -> i64
  requires false
{
  x
}
"#;
        let toks_c = tokenize(0, const_req_src).expect("lex");
        let prog_c = parse_program(&toks_c).expect("parse");
        let hir_c = check_program(&prog_c).expect("hir");
        let ir_c = emit_llvm_ir_with_options(&prog_c, &hir_c, Target::NativeArm64, "const_req.ph", false, 3)
            .expect("emit o3 const req");
        assert!(
            !ir_c.contains("call void @llvm.assume(i1 false)"),
            "constant false requires must never emit assume(false):\n{ir_c}"
        );
    }

    #[test]
    fn test_ir_references_symbol_ignores_bare_declarations() {
        let decl_only = "\
declare i64 @phase_mmap_open(ptr, i64)
declare ptr @phase_qreg_new(i32)
; comment mentioning @phase_mmap_open and @phase_qreg_new
define i32 @main() {
entry:
  ret i32 0
}
";
        assert!(!ir_references_symbol(decl_only, "@phase_mmap_"));
        assert!(!ir_references_symbol(decl_only, "@phase_qreg_"));

        let with_call = "\
declare i64 @phase_mmap_open(ptr, i64)
define i64 @f(ptr %p) {
  %h = call i64 @phase_mmap_open(ptr %p, i64 4)
  ret i64 %h
}
";
        assert!(ir_references_symbol(with_call, "@phase_mmap_"));
        assert!(!ir_references_symbol(with_call, "@phase_qreg_"));
    }

    #[test]
    fn test_dead_strip_and_modular_optional_runtime_linking() {
        let minimal_src = r#"
pub fn main() -> i32 {
  0i32
}
"#;
        let tmp = tempfile::tempdir().expect("tempdir");
        let min_ir = compile_src(minimal_src, Target::host());
        assert!(!ir_references_symbol(&min_ir, "@phase_mmap_"));
        assert!(!ir_references_symbol(&min_ir, "@phase_qreg_"));

        let min_bin = tmp.path().join("minimal_bin");
        let opts = CompileOptions {
            target: Target::host(),
            opt_level: 3,
            ..CompileOptions::default()
        };
        compile_to_executable(&min_ir, &opts, &min_bin).expect("link minimal bin");
        let min_run = Command::new(&min_bin).status().expect("run minimal bin");
        assert!(min_run.success());

        let nm_out = Command::new("nm").arg(&min_bin).output().expect("nm minimal bin");
        let nm_txt = String::from_utf8_lossy(&nm_out.stdout);
        assert!(
            !nm_txt.contains("phase_mmap_"),
            "minimal binary must not contain phase_mmap_* symbols:\n{nm_txt}"
        );
        assert!(
            !nm_txt.contains("phase_qreg_"),
            "minimal binary must not contain phase_qreg_* symbols:\n{nm_txt}"
        );

        let qkernel_src = r#"
pub qkernel non_clifford_bell(theta: f64) -> [bool; 2] {
  let mut q = qreg<2>()
  h(&mut q[0])
  rz(&mut q[0], theta)
  cnot(&mut q[0], &mut q[1])
  measure_all(q)
}
pub fn main() -> i32 {
  let b = non_clifford_bell(0.25)
  if b[0] == b[1] { 0i32 } else { 1i32 }
}
"#;
        let qkernel_ir = compile_src(qkernel_src, Target::host());
        assert!(
            ir_references_symbol(&qkernel_ir, "@phase_sv_")
                || ir_references_symbol(&qkernel_ir, "@phase_qreg_")
        );
        let qkernel_bin = tmp.path().join("qkernel_bin");
        compile_to_executable(&qkernel_ir, &opts, &qkernel_bin).expect("link qkernel bin");
        let qkernel_run = Command::new(&qkernel_bin).status().expect("run qkernel bin");
        assert!(qkernel_run.success());

        // Also directly exercise the legacy phase_qreg_* symbols moved into phase_quantum_rt.c.
        let qreg_ir = "\
declare ptr @phase_qreg_new(i32)
declare void @phase_qreg_h(ptr, i32)
declare void @phase_qreg_cnot(ptr, i32, i32)
declare double @phase_qreg_exp_zz(ptr, i32, i32)
declare void @phase_qreg_free(ptr)
define i32 @main() {
entry:
  %q = call ptr @phase_qreg_new(i32 2)
  call void @phase_qreg_h(ptr %q, i32 0)
  call void @phase_qreg_cnot(ptr %q, i32 0, i32 1)
  %zz = call double @phase_qreg_exp_zz(ptr %q, i32 0, i32 1)
  call void @phase_qreg_free(ptr %q)
  %ok = fcmp ogt double %zz, 0.99
  %rc = select i1 %ok, i32 0, i32 1
  ret i32 %rc
}
";
        assert!(ir_references_symbol(qreg_ir, "@phase_qreg_"));
        let qreg_bin = tmp.path().join("qreg_bin");
        compile_to_executable(qreg_ir, &opts, &qreg_bin).expect("link qreg bin");
        let qreg_run = Command::new(&qreg_bin).status().expect("run qreg bin");
        assert!(qreg_run.success());

        let mmap_src = r#"
pub fn main() -> i32 {
  let h: i64 = mmap_open("/nonexistent_phase_deadstrip_test_path")
  if h < 0i64 { 0i32 } else { 1i32 }
}
"#;
        let mmap_ir = compile_src(mmap_src, Target::host());
        assert!(ir_references_symbol(&mmap_ir, "@phase_mmap_"));
        let mmap_bin = tmp.path().join("mmap_bin");
        compile_to_executable(&mmap_ir, &opts, &mmap_bin).expect("link mmap bin");
        let mmap_run = Command::new(&mmap_bin).status().expect("run mmap bin");
        assert!(mmap_run.success());
    }

    #[test]
    fn test_self_contained_dylib_zero_undefined_phase_symbols_and_dead_strip() {
        let lib_src = r#"
pub fn add_i64(a: i64, b: i64) -> i64 {
  a + b
}

pub fn sum_bytes(data: &[u8]) -> i64 {
  let mut acc: i64 = 0i64
  for i in 0usize..data.len {
    acc = acc + (data[i] as i64)
  }
  acc
}

pub fn checked_div(a: i64, b: i64) -> i64
  requires b != 0i64
{
  a / b
}
"#;
        let toks = tokenize(0, lib_src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");
        let ir = emit_llvm_ir_with_dylib(&prog, &hir, Target::host(), "mathlib.ph", false, 3, true)
            .expect("emit dylib ir");
        assert!(
            !ir.contains("__phase_plugin_fill_descriptor"),
            "general library module without phase_plugin_step must not emit plugin descriptor"
        );
        assert!(
            ir.contains("call void @phase_trap"),
            "checked_div requires trap must reference @phase_trap so phase_rt linking is exercised"
        );

        let tmp = tempfile::tempdir().expect("tempdir");
        let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
        let out_lib = tmp.path().join(format!("libmath.{ext}"));
        let opts = CompileOptions {
            target: Target::host(),
            opt_level: 3,
            ..CompileOptions::default()
        };
        compile_to_dylib(&ir, &opts, &out_lib).expect("compile_to_dylib");
        assert!(out_lib.exists());

        let nm_u = Command::new("nm")
            .arg("-u")
            .arg(&out_lib)
            .output()
            .expect("nm -u");
        assert!(nm_u.status.success(), "nm -u failed");
        let undef_txt = String::from_utf8_lossy(&nm_u.stdout);
        let bad_undefs: Vec<&str> = undef_txt
            .lines()
            .filter(|l| l.contains("phase_"))
            .collect();
        assert!(
            bad_undefs.is_empty(),
            "self-contained dylib must have 0 undefined phase_* symbols, found: {bad_undefs:?}\nfull nm -u:\n{undef_txt}"
        );

        let nm_def = if cfg!(target_os = "macos") {
            Command::new("nm").args(["-gU"]).arg(&out_lib).output().expect("nm -gU")
        } else {
            Command::new("nm").args(["-D", "--defined-only"]).arg(&out_lib).output().expect("nm -D")
        };
        let def_txt = String::from_utf8_lossy(&nm_def.stdout);
        assert!(def_txt.contains("add_i64"), "expected add_i64 exported:\n{def_txt}");
        assert!(def_txt.contains("sum_bytes"), "expected sum_bytes exported:\n{def_txt}");
        assert!(def_txt.contains("checked_div"), "expected checked_div exported:\n{def_txt}");
        assert!(
            !def_txt.contains("phase_trap") && !def_txt.contains("phase_mmap_") && !def_txt.contains("phase_qreg_"),
            "hidden runtime symbols must not leak as public dylib exports:\n{def_txt}"
        );

        if cfg!(target_os = "macos") {
            let otool = Command::new("otool")
                .args(["-L"])
                .arg(&out_lib)
                .output()
                .expect("otool -L");
            let libs = String::from_utf8_lossy(&otool.stdout);
            assert!(
                !libs.contains("Metal") && !libs.contains("Accelerate"),
                "pure CPU dylib must not link Metal or Accelerate:\n{libs}"
            );
        }
    }

    #[test]
    fn test_dylib_hotreload_plugin_self_contained_zero_undefined_phase_symbols() {
        let plugin_src = r#"
const PHASE_PLUGIN_VERSION: u32 = 1u32
struct World { x: f32 }
pub fn phase_plugin_step(w: &mut World, dt: f32, _frame: u64) {
  w.x = w.x + dt
}
"#;
        let toks = tokenize(0, plugin_src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");
        let ir = emit_llvm_ir_with_dylib(&prog, &hir, Target::host(), "plug.ph", false, 2, true)
            .expect("emit plugin dylib ir");
        assert!(ir.contains("define void @__phase_plugin_fill_descriptor("));

        let tmp = tempfile::tempdir().expect("tempdir");
        let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
        let out_lib = tmp.path().join(format!("plug.{ext}"));
        let opts = CompileOptions {
            target: Target::host(),
            opt_level: 2,
            ..CompileOptions::default()
        };
        compile_to_dylib(&ir, &opts, &out_lib).expect("compile plugin dylib");

        let nm_u = Command::new("nm")
            .arg("-u")
            .arg(&out_lib)
            .output()
            .expect("nm -u");
        let undef_txt = String::from_utf8_lossy(&nm_u.stdout);
        let bad_undefs: Vec<&str> = undef_txt.lines().filter(|l| l.contains("phase_")).collect();
        assert!(
            bad_undefs.is_empty(),
            "plugin dylib must have 0 undefined phase_* symbols, found: {bad_undefs:?}"
        );

        let nm_def = if cfg!(target_os = "macos") {
            Command::new("nm").args(["-gU"]).arg(&out_lib).output().expect("nm -gU")
        } else {
            Command::new("nm").args(["-D", "--defined-only"]).arg(&out_lib).output().expect("nm -D")
        };
        let def_txt = String::from_utf8_lossy(&nm_def.stdout);
        assert!(
            def_txt.contains("phase_plugin_describe"),
            "plugin dylib must export phase_plugin_describe:\n{def_txt}"
        );
        assert!(
            def_txt.contains("phase_plugin_step"),
            "plugin dylib must export phase_plugin_step:\n{def_txt}"
        );
    }

    #[test]
    fn test_dylib_link_mode_auto_selection_and_host_plugin_mode() {
        let pure_lib_src = r#"
pub fn add(a: i64, b: i64) -> i64 { a + b }
"#;
        let toks = tokenize(0, pure_lib_src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");
        let pure_ir = emit_llvm_ir_with_dylib(&prog, &hir, Target::host(), "pure.ph", false, 2, true)
            .expect("emit pure");
        assert_eq!(default_dylib_link_mode(&pure_ir), DylibLinkMode::SelfContained);

        let soa_plugin_src = r#"
struct W { x: f32 }
pub fn phase_plugin_step(w: &mut W, dt: f32, _frame: u64) { w.x = w.x + dt }
"#;
        let toks_s = tokenize(0, soa_plugin_src).expect("lex");
        let prog_s = parse_program(&toks_s).expect("parse");
        let hir_s = check_program(&prog_s).expect("hir");
        let soa_ir = emit_llvm_ir_with_dylib(&prog_s, &hir_s, Target::host(), "soa.ph", false, 2, true)
            .expect("emit soa");
        assert_eq!(default_dylib_link_mode(&soa_ir), DylibLinkMode::SelfContained);

        let qtt_plugin_src = r#"
struct Shared { qtt_h: i64, plug_v: f32 }
pub fn phase_plugin_step(s: &mut Shared, _dt: f32, _tick: u64) {
  s.plug_v = qtt_eval_voxel(s.qtt_h, 0usize, 0usize, 0usize, 0usize)
}
"#;
        let toks_q = tokenize(0, qtt_plugin_src).expect("lex");
        let prog_q = parse_program(&toks_q).expect("parse");
        let hir_q = check_program(&prog_q).expect("hir");
        let qtt_ir = emit_llvm_ir_with_dylib(&prog_q, &hir_q, Target::host(), "qtt_plug.ph", false, 2, true)
            .expect("emit qtt");
        assert_eq!(default_dylib_link_mode(&qtt_ir), DylibLinkMode::HostPlugin);

        let tmp = tempfile::tempdir().expect("tempdir");
        let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
        let host_plug_out = tmp.path().join(format!("qtt_host_plug.{ext}"));
        let opts = CompileOptions {
            target: Target::host(),
            opt_level: 2,
            ..CompileOptions::default()
        };
        compile_to_dylib_with_mode(&qtt_ir, &opts, &host_plug_out, DylibLinkMode::HostPlugin)
            .expect("compile host_plugin dylib");
        assert!(host_plug_out.exists());

        let nm_u = Command::new("nm")
            .arg("-u")
            .arg(&host_plug_out)
            .output()
            .expect("nm -u");
        let undef_txt = String::from_utf8_lossy(&nm_u.stdout);
        assert!(
            undef_txt.contains("phase_qtt_cpu_eval_voxel")
                && undef_txt.contains("phase_hotreload_finalize_manifest"),
            "HostPlugin mode must resolve stateful QTT/hotreload symbols from host:\n{undef_txt}"
        );
    }

    /// The pool behind parallel loops compiles, shows nothing but its five entry points, and calls
    /// no C function by name that `runtime/phase_rt.c` doesn't call too, except the listed ones.
    #[test]
    fn test_parallel_pool_keeps_to_its_names() {
        let ph = locate_core_ph(None, "par_abi.ph").expect("std/core/par_abi.ph");
        let tmp = tempfile::tempdir().expect("tempdir");
        let obj = tmp.path().join("pool.o");
        let opts = CompileOptions::default();
        plan_phase_runtime_part_with(&ph, &pool_glue(), &obj, false, false, &opts)
            .and_then(|mut part| part.build(None))
            .expect("compile the pool");
        let ir = fs::read_to_string(obj.with_extension("ll")).expect("pool.ll");
        let name = |l: &str| l.split_once('@').unwrap().1.split_once('(').unwrap().0.to_string();
        let mut shown: Vec<String> = ir
            .lines()
            .filter(|l| l.starts_with("define ") && !l.starts_with("define internal "))
            .map(name)
            .collect();
        shown.sort();
        let mut entries: Vec<String> = PHASE_POOL_CALLS.iter().map(|c| format!("__wrap_{c}")).collect();
        entries.sort();
        assert_eq!(shown, entries);
        let rt_c = fs::read_to_string(locate_runtime_c(None).unwrap()).unwrap();
        let in_use = |f: &String| {
            let (call, pass) = (format!("@{f}("), format!("ptr @{f}"));
            ir.lines().any(|l| !l.starts_with("declare ") && (l.contains(&call) || l.contains(&pass)))
        };
        for called in ir.lines().filter(|l| l.starts_with("declare ")).map(name).filter(in_use) {
            assert!(
                called.starts_with("llvm.")
                    || PHASE_POOL_NEW_NAMES.contains(&called.as_str())
                    || (rt_c.contains(&format!("{called}(")) && !["open", "read", "close"].contains(&called.as_str())),
                "{called} is a new outside name: a program's own function would be called instead"
            );
        }
    }

    #[test]
    fn test_pool_name_taken() {
        assert!(pool_name_taken("define i32 @sem_wait(i64 %a) #0 {\n", &[]));
        assert!(!pool_name_taken("define internal i32 @sem_wait(i64 %a) #0 {\n", &[]));
        assert!(!pool_name_taken("declare i32 @sem_wait(ptr)\n  call i32 @sem_wait(ptr %a)\n", &[]));
        for (text, own) in [
            ("int sem_wait(sem_t *s) { return 0; }", true),
            ("int sem_wait (void (*f)(int), int b)\n\n{", true),
            ("int sem_wait(sem_t *s) __attribute__((used)) {", true),
            ("extern int sem_wait(sem_t *);", false),
            ("if (sem_wait(&s)) { go(); } while (sem_wait(&s) == 0) {}", false),
            ("int my_sem_wait(int a) { return a; } int sem_waiter(int a) { return a; }", false),
            ("sem_wait(", false),
            ("sem_wait", false),
        ] {
            assert_eq!(c_defines(text.as_bytes(), b"sem_wait"), own, "{text}");
        }
    }

    #[test]
    fn test_fn_symbol_as_ptr_in_extern_callback() {
        let src = r#"
#![no_prelude]
extern "C" {
  fn register_cb(cb: *u8);
}
fn my_cb(h: i64, slot: usize) {
  let _ = h
  let _ = slot
}
pub fn wire_cb() {
  register_cb(my_cb as *u8)
}
"#;
        let toks = tokenize(0, src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");
        let ir = emit_llvm_ir(&prog, &hir, Target::host(), "cb_test.ph").expect("emit ir");
        assert!(
            ir.contains("call void @register_cb(ptr @my_cb)"),
            "expected fn symbol pointer passed directly to extern callback:\n{ir}"
        );
    }

    #[test]
    fn test_dylib_narrow_int_bool_c_abi_and_windows_dllexport() {
        let src = r#"
#![no_prelude]
fn helper_i8(x: i8) -> i8 { x + 1i8 }
pub fn add_i8(x: i8) -> i8 { helper_i8(x) }
pub fn add_u8(x: u8) -> u8 { x + 1u8 }
pub fn add_i16(x: i16) -> i16 { x + 1i16 }
pub fn add_u16(x: u16) -> u16 { x + 1u16 }
pub fn flip_bool(x: bool) -> bool { !x }
pub fn call_exported(x: u8) -> u8 { add_u8(x) }
"#;
        let toks = tokenize(0, src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");
        let mut exports = std::collections::HashSet::new();
        for name in ["add_i8", "add_u8", "add_i16", "add_u16", "flip_bool", "call_exported"] {
            exports.insert(name.to_string());
        }
        let host_ir = emit_llvm_ir_with_exports(
            &prog,
            &hir,
            Target::host(),
            "narrow_abi.ph",
            false,
            2,
            true,
            true,
            Some(exports.clone()),
        )
        .expect("emit host dylib ir");
        assert!(host_ir.contains("define internal i8 @helper_i8(i8 %arg_0)"));
        assert!(host_ir.contains("define signext i8 @add_i8(i8 signext %arg_0)"));
        assert!(host_ir.contains("define zeroext i8 @add_u8(i8 zeroext %arg_0)"));
        assert!(host_ir.contains("define signext i16 @add_i16(i16 signext %arg_0)"));
        assert!(host_ir.contains("define zeroext i16 @add_u16(i16 zeroext %arg_0)"));
        assert!(host_ir.contains("define zeroext i1 @flip_bool(i1 zeroext %arg_0)"));
        assert!(host_ir.contains("call zeroext i8 @add_u8(i8 zeroext "));

        let win_ir = emit_llvm_ir_with_exports(
            &prog,
            &hir,
            Target::WindowsX86_64,
            "narrow_abi.ph",
            false,
            2,
            true,
            true,
            Some(exports),
        )
        .expect("emit windows dylib ir");
        assert!(win_ir.contains("define internal i8 @helper_i8("));
        assert!(win_ir.contains("define dllexport zeroext i8 @add_u8(i8 zeroext %arg_0)"));
        assert!(win_ir.contains("define dllexport zeroext i1 @flip_bool(i1 zeroext %arg_0)"));
    }

    #[test]
    fn test_top_level_fn_as_closure_value_generates_env_thunk_and_runs_exact() {
        let src = r#"
#![no_prelude]
fn add_i64(a: i64, b: i64) -> i64 {
  a + b
}
fn add_f64(a: f64, b: f64) -> f64 {
  a + b
}
fn apply_i64(f: copy fn(i64, i64) -> i64, x: i64, y: i64) -> i64 {
  f(x, y)
}
fn apply_f64(f: copy fn(f64, f64) -> f64, x: f64, y: f64) -> f64 {
  f(x, y)
}
pub fn main() -> i32 {
  let a = apply_i64(add_i64, 10, 32)
  let f = add_i64
  let b = f(100, 23)
  let c = apply_f64(add_f64, 1.5, 2.5)
  if a == 42 && b == 123 && c == 4.0 {
    0i32
  } else {
    1i32
  }
}
"#;
        let toks = tokenize(0, src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");
        let ir = emit_llvm_ir(&prog, &hir, Target::host(), "fn_closure_test.ph").expect("emit ir");
        assert!(
            ir.contains("define internal i64 @__phase_fn_thunk_add_i64(ptr %_env, i64 %p_0, i64 %p_1)"),
            "expected env-stripping closure thunk for add_i64:\n{ir}"
        );
        assert!(
            ir.contains("insertvalue { ptr, ptr, [8 x i64] } zeroinitializer, ptr @__phase_fn_thunk_add_i64, 0"),
            "expected closure struct materialization for add_i64:\n{ir}"
        );
        let tmp = tempfile::tempdir().expect("tempdir");
        let out_bin = tmp.path().join("fn_closure_test");
        let opts = CompileOptions {
            target: Target::host(),
            opt_level: 2,
            sanitize: false,
            emit_obj: false,
            extra_c_sources: Vec::new(),
            runtime_c_path: Some(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("runtime/phase_rt.c"),
            ),
        };
        compile_to_executable(&ir, &opts, &out_bin).expect("compile fn_closure_test");
        let status = Command::new(&out_bin).status().expect("run fn_closure_test");
        assert!(status.success(), "expected add_i64(10,32)==42, got {status:?}");
    }

    #[test]
    fn test_ultra_step2_pure_phase_rt_empty_c() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let empty_c = tmp.path().join("phase_rt.c");
        fs::write(&empty_c, "").expect("write empty phase_rt.c");

        let opts = CompileOptions {
            target: Target::host(),
            opt_level: 2,
            sanitize: false,
            emit_obj: false,
            extra_c_sources: Vec::new(),
            runtime_c_path: Some(empty_c.clone()),
        };

        // 1. Named 02_no_c_inside.ph shape (in-memory string).
        let src_02 = r#"
pub fn main() -> i32 {
  let names = ["mochi", "bean", "olive"]
  for (i, name) in names {
    println("{i + 1}. {name}")
  }
  0i32
}
"#;
        let toks = tokenize(0, src_02).expect("lex 02");
        let prog = parse_program(&toks).expect("parse 02");
        let hir = check_program(&prog).expect("hir 02");
        let ir = emit_llvm_ir(&prog, &hir, Target::host(), "no_c_02.ph").expect("emit 02");
        assert!(ir_uses_only_pure_phase_rt(&ir), "02 must only use pure-Phase runtime");

        let out_02 = tmp.path().join("no_c_02");
        compile_to_executable(&ir, &opts, &out_02).expect("compile 02 with empty phase_rt.c");
        let run = Command::new(&out_02).output().expect("run 02");
        assert!(run.status.success(), "02 exited non-zero: {:?}", run.status);
        assert_eq!(
            String::from_utf8_lossy(&run.stdout),
            "1. mochi\n2. bean\n3. olive\n"
        );

        // Verify zero C runtime symbols appear in nm.
        let nm = Command::new("nm").arg(&out_02).output().expect("nm 02");
        assert!(nm.status.success());
        let nm_text = String::from_utf8_lossy(&nm.stdout);
        for forbidden in [
            "_phase_region_enter",
            "_phase_mmap_open",
            "_phase_qreg_new",
            "_calloc",
            "_fprintf",
            "_snprintf",
            "_printf",
            "_fwrite",
            "_fflush",
        ] {
            assert!(
                !nm_text.contains(forbidden),
                "binary unexpectedly contains C runtime symbol `{forbidden}`:\n{nm_text}"
            );
        }

        // 2. Trap path via pure-Phase phase_trap prints reason to stderr and exits 134.
        let src_trap = r#"
fn pick(a: &[i64], i: usize) -> i64 { a[i] }
pub fn main() -> i32 {
  let xs: [i64; 2] = [10, 20]
  let _ = pick(&xs, 5usize)
  0i32
}
"#;
        let t_toks = tokenize(0, src_trap).expect("lex trap");
        let t_prog = parse_program(&t_toks).expect("parse trap");
        let t_hir = check_program(&t_prog).expect("hir trap");
        let t_ir = emit_llvm_ir(&t_prog, &t_hir, Target::host(), "trap_rt.ph").expect("emit trap");
        assert!(ir_uses_only_pure_phase_rt(&t_ir), "trap test must only use pure-Phase runtime");
        let out_trap = tmp.path().join("trap_rt");
        compile_to_executable(&t_ir, &opts, &out_trap).expect("compile trap with empty phase_rt.c");
        let t_run = Command::new(&out_trap).output().expect("run trap");
        assert_eq!(t_run.status.code(), Some(134), "expected trap exit 134, got {:?}", t_run.status);
        let t_err = String::from_utf8_lossy(&t_run.stderr);
        assert!(
            t_err.contains("phase runtime trap at") && t_err.contains("index out of bounds"),
            "unexpected trap stderr: {t_err}"
        );
    }
}

fn is_vec_len_target(hir: &TypedHir, target_id: phase_ast::NodeId) -> bool {
    let Some(mut ty) = hir.node_types.get(&target_id) else {
        return false;
    };
    loop {
        match ty {
            phase_hir::HirType::Ref { inner, .. } | phase_hir::HirType::MutRef { inner, .. } => {
                ty = inner.as_ref();
            }
            phase_hir::HirType::Struct { name, .. } | phase_hir::HirType::Named(name) => {
                return matches!(name.as_str(), "VecI64" | "VecF64");
            }
            _ => return false,
        }
    }
}

fn rewrite_vec_len_in_tail(ts: &mut phase_ast::TailStmt, hir: &TypedHir, changed: &mut bool) {
    use phase_ast::TailStmt;
    match ts {
        TailStmt::Expr(e) => rewrite_vec_len_in_expr(e, hir, changed),
        TailStmt::Let { init, .. } => rewrite_vec_len_in_expr(init, hir, changed),
        TailStmt::Assign { lhs, rhs, .. } => {
            rewrite_vec_len_in_expr(lhs, hir, changed);
            rewrite_vec_len_in_expr(rhs, hir, changed);
        }
        TailStmt::Return { value: Some(v), .. } | TailStmt::Break { value: Some(v), .. } => {
            rewrite_vec_len_in_expr(v, hir, changed);
        }
        TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
            rewrite_vec_len_in_expr(cond, hir, changed);
        }
        _ => {}
    }
}

fn rewrite_vec_len_in_expr(expr: &mut phase_ast::Expr, hir: &TypedHir, changed: &mut bool) {
    use phase_ast::{ElseBranch, ExprKind};
    match &mut expr.kind {
        ExprKind::FieldAccess { target, field } => {
            rewrite_vec_len_in_expr(target, hir, changed);
            if field == "len" && is_vec_len_target(hir, target.id) {
                *field = "n".to_string();
                *changed = true;
            }
        }
        ExprKind::Unary { expr: inner, .. } | ExprKind::Cast { expr: inner, .. } => {
            rewrite_vec_len_in_expr(inner, hir, changed);
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            rewrite_vec_len_in_expr(lhs, hir, changed);
            rewrite_vec_len_in_expr(rhs, hir, changed);
        }
        ExprKind::Call { callee, args, .. } => {
            rewrite_vec_len_in_expr(callee, hir, changed);
            for a in args {
                rewrite_vec_len_in_expr(&mut a.value, hir, changed);
            }
        }
        ExprKind::Index { target, indices } => {
            rewrite_vec_len_in_expr(target, hir, changed);
            for idx in indices {
                rewrite_vec_len_in_expr(idx, hir, changed);
            }
        }
        ExprKind::Range { start, end, .. } => {
            rewrite_vec_len_in_expr(start, hir, changed);
            rewrite_vec_len_in_expr(end, hir, changed);
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for e in es {
                rewrite_vec_len_in_expr(e, hir, changed);
            }
        }
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
            rewrite_vec_len_in_block(b, hir, changed);
        }
        ExprKind::If { cond, then_block, else_branch } => {
            rewrite_vec_len_in_expr(cond, hir, changed);
            rewrite_vec_len_in_block(then_block, hir, changed);
            if let Some(eb) = else_branch {
                match eb {
                    ElseBranch::Block(b) => rewrite_vec_len_in_block(b, hir, changed),
                    ElseBranch::If(e) => rewrite_vec_len_in_expr(e, hir, changed),
                }
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            rewrite_vec_len_in_expr(scrutinee, hir, changed);
            for arm in arms {
                rewrite_vec_len_in_expr(&mut arm.body, hir, changed);
            }
        }
        ExprKind::Closure { body, .. } => rewrite_vec_len_in_expr(body, hir, changed),
        _ => {}
    }
}

fn rewrite_vec_len_in_block(block: &mut phase_ast::Block, hir: &TypedHir, changed: &mut bool) {
    use phase_ast::Stmt;
    for st in &mut block.stmts {
        match st {
            Stmt::Tail(ts) => rewrite_vec_len_in_tail(ts, hir, changed),
            Stmt::For { iter, body, .. } | Stmt::ParFor { iter, body, .. } => {
                rewrite_vec_len_in_expr(iter, hir, changed);
                rewrite_vec_len_in_block(body, hir, changed);
            }
            Stmt::While { cond, body, .. } => {
                rewrite_vec_len_in_expr(cond, hir, changed);
                rewrite_vec_len_in_block(body, hir, changed);
            }
            Stmt::Unsafe { body, .. } | Stmt::ParBlock { body, .. } => {
                rewrite_vec_len_in_block(body, hir, changed);
            }
        }
    }
    if let Some(tail) = &mut block.tail {
        rewrite_vec_len_in_tail(tail, hir, changed);
    }
}

fn rewrite_vec_len_field(prog: &Program, hir: &TypedHir) -> Option<Program> {
    let mut cloned = prog.clone();
    let mut changed = false;
    for item in &mut cloned.items {
        match &mut item.body {
            phase_ast::ItemBody::Fn(f) => rewrite_vec_len_in_block(&mut f.body, hir, &mut changed),
            _ => {}
        }
    }
    changed.then_some(cloned)
}

fn hir_elem_type_name(ty: &phase_hir::HirType) -> Option<&str> {
    match ty {
        phase_hir::HirType::Int(8) => Some("i8"),
        phase_hir::HirType::Int(16) => Some("i16"),
        phase_hir::HirType::Int(32) => Some("i32"),
        phase_hir::HirType::Int(64) => Some("i64"),
        phase_hir::HirType::UInt(8) => Some("u8"),
        phase_hir::HirType::UInt(16) => Some("u16"),
        phase_hir::HirType::UInt(32) => Some("u32"),
        phase_hir::HirType::UInt(64) => Some("u64"),
        phase_hir::HirType::Float(32) => Some("f32"),
        phase_hir::HirType::Float(64) => Some("f64"),
        phase_hir::HirType::Bool => Some("bool"),
        phase_hir::HirType::Struct { name, .. } | phase_hir::HirType::Named(name) => Some(name.as_str()),
        _ => None,
    }
}

fn as_ptr_elem_type(hir: &TypedHir, target_id: phase_ast::NodeId) -> Option<phase_hir::HirType> {
    let mut ty = hir.node_types.get(&target_id)?;
    loop {
        match ty {
            phase_hir::HirType::Ref { inner, .. } | phase_hir::HirType::MutRef { inner, .. } => {
                ty = inner.as_ref();
            }
            phase_hir::HirType::Array { elem, .. }
            | phase_hir::HirType::Slice { elem, .. }
            | phase_hir::HirType::RefSlice { elem, .. }
            | phase_hir::HirType::Tensor { elem, .. } => return Some((**elem).clone()),
            phase_hir::HirType::Str => return Some(phase_hir::HirType::UInt(8)),
            _ => return None,
        }
    }
}

fn rewrite_as_ptr_in_tail(ts: &mut phase_ast::TailStmt, hir: &TypedHir, changed: &mut bool) {
    use phase_ast::TailStmt;
    match ts {
        TailStmt::Expr(e) => rewrite_as_ptr_in_expr(e, hir, changed),
        TailStmt::Let { init, .. } => rewrite_as_ptr_in_expr(init, hir, changed),
        TailStmt::Assign { lhs, rhs, .. } => {
            rewrite_as_ptr_in_expr(lhs, hir, changed);
            rewrite_as_ptr_in_expr(rhs, hir, changed);
        }
        TailStmt::Return { value: Some(v), .. } | TailStmt::Break { value: Some(v), .. } => {
            rewrite_as_ptr_in_expr(v, hir, changed);
        }
        TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
            rewrite_as_ptr_in_expr(cond, hir, changed);
        }
        _ => {}
    }
}

fn rewrite_as_ptr_in_expr(expr: &mut phase_ast::Expr, hir: &TypedHir, changed: &mut bool) {
    use phase_ast::{ElseBranch, Expr, ExprKind, Literal, UnaryOp};
    if let ExprKind::Call { callee, args, .. } = &mut expr.kind {
        if args.is_empty() {
            if let ExprKind::FieldAccess { target, field } = &mut callee.kind {
                if field == "as_ptr" {
                    rewrite_as_ptr_in_expr(target, hir, changed);
                    if let Some(elem_ty) = as_ptr_elem_type(hir, target.id) {
                        if let Some(ename) = hir_elem_type_name(&elem_ty) {
                            let sp = expr.span;
                            let ptr_ct = phase_ast::CastType::Ptr {
                                is_mut: false,
                                inner: Box::new(phase_ast::CastType::Path(phase_ast::Path {
                                    segments: vec![ename.to_string()],
                                    span: sp,
                                })),
                            };
                            let zero = Expr {
                                id: phase_ast::NodeId(0),
                                span: sp,
                                kind: ExprKind::Literal(Literal::Int {
                                    value: 0,
                                    suffix: Some("usize".to_string()),
                                    raw: "0usize".to_string(),
                                }),
                            };
                            let idx = Expr {
                                id: phase_ast::NodeId(0),
                                span: sp,
                                kind: ExprKind::Index {
                                    target: target.clone(),
                                    indices: vec![zero],
                                },
                            };
                            let ref_e = Expr {
                                id: phase_ast::NodeId(0),
                                span: sp,
                                kind: ExprKind::Unary {
                                    op: UnaryOp::Ref,
                                    expr: Box::new(idx),
                                },
                            };
                            expr.kind = ExprKind::Cast {
                                expr: Box::new(ref_e),
                                ty: ptr_ct,
                            };
                            *changed = true;
                            return;
                        }
                    }
                }
            }
        }
    }
    match &mut expr.kind {
        ExprKind::FieldAccess { target, .. }
        | ExprKind::Unary { expr: target, .. }
        | ExprKind::Cast { expr: target, .. } => rewrite_as_ptr_in_expr(target, hir, changed),
        ExprKind::Binary { lhs, rhs, .. } => {
            rewrite_as_ptr_in_expr(lhs, hir, changed);
            rewrite_as_ptr_in_expr(rhs, hir, changed);
        }
        ExprKind::Call { callee, args, .. } => {
            rewrite_as_ptr_in_expr(callee, hir, changed);
            for a in args {
                rewrite_as_ptr_in_expr(&mut a.value, hir, changed);
            }
        }
        ExprKind::Index { target, indices } => {
            rewrite_as_ptr_in_expr(target, hir, changed);
            for i in indices {
                rewrite_as_ptr_in_expr(i, hir, changed);
            }
        }
        ExprKind::Range { start, end, .. } => {
            rewrite_as_ptr_in_expr(start, hir, changed);
            rewrite_as_ptr_in_expr(end, hir, changed);
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for e in es {
                rewrite_as_ptr_in_expr(e, hir, changed);
            }
        }
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
            rewrite_as_ptr_in_block(b, hir, changed);
        }
        ExprKind::If { cond, then_block, else_branch } => {
            rewrite_as_ptr_in_expr(cond, hir, changed);
            rewrite_as_ptr_in_block(then_block, hir, changed);
            if let Some(eb) = else_branch {
                match eb {
                    ElseBranch::Block(b) => rewrite_as_ptr_in_block(b, hir, changed),
                    ElseBranch::If(e) => rewrite_as_ptr_in_expr(e, hir, changed),
                }
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            rewrite_as_ptr_in_expr(scrutinee, hir, changed);
            for arm in arms {
                rewrite_as_ptr_in_expr(&mut arm.body, hir, changed);
            }
        }
        ExprKind::Closure { body, .. } => rewrite_as_ptr_in_expr(body, hir, changed),
        _ => {}
    }
}

fn rewrite_as_ptr_in_block(block: &mut phase_ast::Block, hir: &TypedHir, changed: &mut bool) {
    use phase_ast::Stmt;
    for st in &mut block.stmts {
        match st {
            Stmt::Tail(ts) => rewrite_as_ptr_in_tail(ts, hir, changed),
            Stmt::For { iter, body, .. } | Stmt::ParFor { iter, body, .. } => {
                rewrite_as_ptr_in_expr(iter, hir, changed);
                rewrite_as_ptr_in_block(body, hir, changed);
            }
            Stmt::While { cond, body, .. } => {
                rewrite_as_ptr_in_expr(cond, hir, changed);
                rewrite_as_ptr_in_block(body, hir, changed);
            }
            Stmt::Unsafe { body, .. } | Stmt::ParBlock { body, .. } => {
                rewrite_as_ptr_in_block(body, hir, changed);
            }
        }
    }
    if let Some(tail) = &mut block.tail {
        rewrite_as_ptr_in_tail(tail, hir, changed);
    }
}

fn rewrite_as_ptr_calls(prog: &Program, hir: &TypedHir) -> Option<Program> {
    let mut cloned = prog.clone();
    let mut changed = false;
    for item in &mut cloned.items {
        if let phase_ast::ItemBody::Fn(f) = &mut item.body {
            rewrite_as_ptr_in_block(&mut f.body, hir, &mut changed);
        }
    }
    changed.then_some(cloned)
}

fn apply_extern_link_names(mut ir: String, prog: &Program) -> String {
    let mut renames: Vec<(String, String)> = Vec::new();
    for item in &prog.items {
        if let phase_ast::ItemBody::Extern(ext) = &item.body {
            let item_link = item.attrs.iter().find_map(|a| {
                if a.name == "link_name" {
                    a.args.first().and_then(|arg| match &arg.value.kind {
                        phase_ast::ExprKind::Literal(phase_ast::Literal::Str(s)) if !s.is_empty() => {
                            Some(s.clone())
                        }
                        _ => None,
                    })
                } else {
                    None
                }
            });
            for sig in &ext.sigs {
                if let Some(ref sym) = item_link {
                    if sym != &sig.name {
                        renames.push((sig.name.clone(), sym.clone()));
                    }
                }
            }
        }
    }
    for (local, sym) in renames {
        let from = format!("@{local}(");
        let to = format!("@{sym}(");
        ir = ir.replace(&from, &to);
    }
    ir
}
