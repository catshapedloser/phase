//! Pure-Phase `#gpu` Metal dispatch bridge for `phasec build` / `phasec run`.
//!
//! For any `#gpu` function whose signature is `1..=16` `&[f32]` / `&mut [f32]` slices
//! returning `()`, this bridge:
//! 1. Lowers the checked program to Micro-MIR via `phase_mir`.
//! 2. Runs the pure-Phase `phase_chip` CLI (`std/core/write_metal.ph`) to emit Metal Shading
//!    Language (`.metal`) source.
//! 3. Replaces the CPU loop body of `@<name>` in the emitted LLVM IR with a fail-closed stub
//!    calling `phase_gfx_metal_run_kernel_1d_f32` (implemented in pure safe Phase inside
//!    `runtime/phase_gfx_metal.ph`), trapping on slice-length mismatch or any GPU/PHASE_NO_GPU
//!    failure (zero silent CPU fallback).

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use phase_ast::{BaseType, ItemBody, Program, RefInner};
use phase_codegen::Target;
use phase_hir::TypedHir;

const MAX_GPU_BUFS: usize = 16;

struct GpuKernelSpec {
    name: String,
    is_mut: Vec<bool>,
}

fn find_slice_f32_gpu_kernels(prog: &Program) -> Vec<GpuKernelSpec> {
    let mut out = Vec::new();
    for item in &prog.items {
        let has_gpu = item.attrs.iter().any(|a| a.name == "gpu");
        if !has_gpu {
            continue;
        }
        let ItemBody::Fn(f) = &item.body else {
            continue;
        };
        if !f.sig.type_params.is_empty() || !f.contracts.is_empty() {
            continue;
        }
        if let Some(rt) = &f.sig.ret_type {
            if !matches!(rt.base, BaseType::Unit) {
                continue;
            }
        }
        if f.sig.params.is_empty() || f.sig.params.len() > MAX_GPU_BUFS {
            continue;
        }
        let mut is_mut = Vec::with_capacity(f.sig.params.len());
        let mut ok = true;
        for p in &f.sig.params {
            match &p.ty.base {
                BaseType::Ref { is_mut: m, inner } => match inner.as_ref() {
                    RefInner::Slice { elem, .. } => match &elem.base {
                        BaseType::Named { path, type_args }
                            if type_args.is_empty() && path.as_joined() == "f32" =>
                        {
                            is_mut.push(*m);
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    },
                    _ => {
                        ok = false;
                        break;
                    }
                },
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && is_mut.iter().any(|&m| m) {
            out.push(GpuKernelSpec {
                name: f.sig.name.clone(),
                is_mut,
            });
        }
    }
    out
}

fn is_executable_file(p: &Path) -> bool {
    if !p.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        p.metadata()
            .map(|m| (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_phase_chip_src(src_path: Option<&Path>) -> Option<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("PHASE_HOME") {
        roots.push(PathBuf::from(home));
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    if let Some(sp) = src_path {
        let mut cur = sp.parent();
        for _ in 0..8 {
            if let Some(d) = cur {
                roots.push(d.to_path_buf());
                cur = d.parent();
            } else {
                break;
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..8 {
            if let Some(d) = cur {
                roots.push(d.to_path_buf());
                cur = d.parent();
            } else {
                break;
            }
        }
    }
    for r in roots {
        let cand = r.join("apps/phase_chip/phase_chip.ph");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn locate_or_build_phase_chip(src_path: Option<&Path>) -> Result<(PathBuf, Option<tempfile::TempDir>), String> {
    if let Ok(env_p) = std::env::var("PHASE_CHIP") {
        let p = PathBuf::from(&env_p);
        if is_executable_file(&p) {
            return Ok((p, None));
        }
        return Err(format!("PHASE_CHIP is set to `{env_p}`, which is not an executable file"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in ["phase-chip", "phase_chip"] {
                let cand = dir.join(name);
                if is_executable_file(&cand) {
                    return Ok((cand, None));
                }
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let cand = PathBuf::from(home).join(".local/bin/phase-chip");
        if is_executable_file(&cand) {
            return Ok((cand, None));
        }
    }
    let Some(chip_src) = find_phase_chip_src(src_path) else {
        return Err(
            "pure-Phase Metal emitter `phase-chip` not found (set PHASE_CHIP or run from a Phase checkout)"
                .to_string(),
        );
    };
    let tmp = tempfile::tempdir().map_err(|e| format!("phase-chip tempdir: {e}"))?;
    let bin = tmp.path().join("phase_chip");
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let build = Command::new(&exe)
        .args(["build", "-o"])
        .arg(&bin)
        .arg(&chip_src)
        .env("PHASE_NO_GPU", "0")
        .output()
        .map_err(|e| format!("failed to build `apps/phase_chip/phase_chip.ph`: {e}"))?;
    if !build.status.success() {
        return Err(format!(
            "failed to build `apps/phase_chip/phase_chip.ph`: {}",
            String::from_utf8_lossy(&build.stderr).trim()
        ));
    }
    Ok((bin, Some(tmp)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GpuBackend {
    Metal,
    CudaPtx,
}

impl GpuBackend {
    fn chip_flag(self) -> &'static str {
        match self {
            GpuBackend::Metal => "--metal",
            GpuBackend::CudaPtx => "--ptx",
        }
    }
    fn runtime_fn(self) -> &'static str {
        match self {
            GpuBackend::Metal => "phase_gfx_metal_run_kernel_1d_f32",
            GpuBackend::CudaPtx => "phase_gpu_cuda_run_kernel_1d_f32",
        }
    }
    fn run_err_msg(self) -> &'static [u8] {
        match self {
            GpuBackend::Metal => b"#gpu Metal dispatch failed (zero CPU fallback)\0",
            GpuBackend::CudaPtx => b"#gpu CUDA dispatch failed (zero CPU fallback)\0",
        }
    }
}

fn select_gpu_backend(target: Target) -> Option<GpuBackend> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64"))
        && matches!(target, Target::NativeArm64)
    {
        Some(GpuBackend::Metal)
    } else if (cfg!(all(target_os = "linux", target_arch = "x86_64"))
        && matches!(target, Target::LinuxX86_64))
        || (cfg!(all(target_os = "linux", target_arch = "aarch64"))
            && matches!(target, Target::LinuxArm64))
    {
        Some(GpuBackend::CudaPtx)
    } else {
        None
    }
}

fn emit_shader_via_phase_chip(
    chip_bin: &Path,
    backend: GpuBackend,
    mir_text: &str,
    fn_name: &str,
    expected_num_bufs: usize,
) -> Result<String, String> {
    let flag = backend.chip_flag();
    let mut child = Command::new(chip_bin)
        .args([flag, "--fn", fn_name])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch `{}`: {e}", chip_bin.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(mir_text.as_bytes())
            .map_err(|e| format!("failed writing MIR to phase_chip: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on phase_chip: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "phase_chip {flag} --fn {fn_name} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let src = String::from_utf8(out.stdout)
        .map_err(|e| format!("phase_chip emitted non-UTF-8 shader ({flag}): {e}"))?;
    match backend {
        GpuBackend::Metal => {
            let expected_kern = format!("kernel void {fn_name}(");
            let expected_len_buf = format!("[[buffer({expected_num_bufs})]]");
            if !src.contains(&expected_kern) || !src.contains(&expected_len_buf) {
                return Err(format!(
                    "phase_chip MSL for `{fn_name}` does not match expected 1D f32 kernel ABI ({expected_len_buf})"
                ));
            }
        }
        GpuBackend::CudaPtx => {
            let expected_entry = format!(".visible .entry {fn_name}(");
            if !src.contains(".version ") || !src.contains(&expected_entry) {
                return Err(format!(
                    "phase_chip PTX for `{fn_name}` does not match expected 1D f32 kernel ABI ({expected_entry})"
                ));
            }
        }
    }
    Ok(src)
}

fn escape_llvm_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if b.is_ascii_graphic() && b != b'"' && b != b'\\' || b == b' ' {
            out.push(b as char);
        } else {
            let _ = write!(out, "\\{b:02X}");
        }
    }
    out
}

fn find_fn_range(ir: &str, name: &str) -> Option<(usize, usize, String)> {
    let needle = format!("@{name}(");
    let mut search_from = 0usize;
    while let Some(rel) = ir[search_from..].find("define ") {
        let start = search_from + rel;
        let line_end = ir[start..].find('\n').map(|n| start + n).unwrap_or(ir.len());
        if start == 0 || ir.as_bytes()[start - 1] == b'\n' {
            let header = &ir[start..line_end];
            if header.contains(&needle) && header.contains('{') {
                let body_end = ir[line_end..].find("\n}\n").map(|n| line_end + n + 3)?;
                return Some((start, body_end, header.to_string()));
            }
        }
        search_from = line_end;
    }
    None
}

fn parse_slice_param_mode(header: &str, num_bufs: usize) -> Result<Vec<(String, String, bool)>, String> {
    let open = header.find('(').ok_or("missing '(' in GPU fn header")?;
    let close = header[open..].find(')').ok_or("missing ')' in GPU fn header")? + open;
    let params_str = &header[open + 1..close];
    let parts: Vec<&str> = params_str.split(',').map(|s| s.trim()).collect();
    if parts.len() == num_bufs * 2 {
        // Split-slice ABI: ptr [readonly|noalias] %arg_i_ptr, i64 %arg_i_len
        let mut out = Vec::with_capacity(num_bufs);
        for i in 0..num_bufs {
            let p_tok = parts[i * 2].split_whitespace().last().ok_or("bad split ptr param")?;
            let l_tok = parts[i * 2 + 1].split_whitespace().last().ok_or("bad split len param")?;
            out.push((p_tok.to_string(), l_tok.to_string(), true));
        }
        return Ok(out);
    }
    // Fat-slice ABI: { ptr, i64 } %arg_i (may contain a comma inside `{ ptr, i64 }`)
    let mut joined = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in params_str.chars() {
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
        }
        if ch == ',' && depth == 0 {
            joined.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        joined.push(cur.trim().to_string());
    }
    if joined.len() == num_bufs {
        let mut out = Vec::with_capacity(num_bufs);
        for p in joined {
            let tok = p.split_whitespace().last().ok_or("bad fat slice param")?;
            out.push((tok.to_string(), String::new(), false));
        }
        return Ok(out);
    }
    Err(format!(
        "unexpected LLVM IR parameter layout for #gpu kernel ({num_bufs} slice params): {header}"
    ))
}

fn build_gpu_stub_fn(
    backend: GpuBackend,
    spec: &GpuKernelSpec,
    header: &str,
    msl_sym: &str,
    msl_len: usize,
    name_sym: &str,
    name_len: usize,
) -> Result<String, String> {
    let n = spec.is_mut.len();
    let params = parse_slice_param_mode(header, n)?;
    let mut out = String::new();
    let _ = writeln!(out, "{header}");
    let _ = writeln!(out, "entry:");

    let mut ptr_regs = Vec::with_capacity(n);
    let mut len_regs = Vec::with_capacity(n);
    for (i, (p_tok, l_tok, is_split)) in params.iter().enumerate() {
        if *is_split {
            ptr_regs.push(p_tok.clone());
            len_regs.push(l_tok.clone());
        } else {
            let pr = format!("%gp_{i}");
            let lr = format!("%gl_{i}");
            let _ = writeln!(out, "  {pr} = extractvalue {{ ptr, i64 }} {p_tok}, 0");
            let _ = writeln!(out, "  {lr} = extractvalue {{ ptr, i64 }} {p_tok}, 1");
            ptr_regs.push(pr);
            len_regs.push(lr);
        }
    }

    let len0 = &len_regs[0];
    let mut prev_label = "entry".to_string();
    for (i, li) in len_regs.iter().enumerate().skip(1) {
        let ok_lbl = format!("len_ok_{i}");
        let bad_lbl = format!("len_bad_{i}");
        let _ = writeln!(out, "  %lcmp_{i} = icmp eq i64 {li}, {len0}");
        let _ = writeln!(out, "  br i1 %lcmp_{i}, label %{ok_lbl}, label %{bad_lbl}");
        let _ = writeln!(out, "{bad_lbl}:");
        let _ = writeln!(
            out,
            "  call void @phase_trap(ptr @__phase_gpu_err_len, ptr {name_sym}, i32 0)"
        );
        let _ = writeln!(out, "  unreachable");
        let _ = writeln!(out, "{ok_lbl}:");
        prev_label = ok_lbl;
    }
    let _ = prev_label;

    let _ = writeln!(out, "  %buf_ptrs = alloca [{n} x ptr], align 8");
    let _ = writeln!(out, "  %buf_mut = alloca [{n} x i8], align 1");
    for (i, pr) in ptr_regs.iter().enumerate() {
        let _ = writeln!(
            out,
            "  %pp_{i} = getelementptr inbounds [{n} x ptr], ptr %buf_ptrs, i64 0, i64 {i}"
        );
        let _ = writeln!(out, "  store ptr {pr}, ptr %pp_{i}");
        let _ = writeln!(
            out,
            "  %mp_{i} = getelementptr inbounds [{n} x i8], ptr %buf_mut, i64 0, i64 {i}"
        );
        let flag = if spec.is_mut[i] { 1 } else { 0 };
        let _ = writeln!(out, "  store i8 {flag}, ptr %mp_{i}");
    }

    let _ = writeln!(
        out,
        "  %gpu_rc = call i32 @{}(ptr {msl_sym}, i64 {msl_len}, ptr {name_sym}, i64 {name_len}, ptr %buf_ptrs, ptr %buf_mut, i64 {n}, i64 {len0})", backend.runtime_fn()
    );
    let _ = writeln!(out, "  %gpu_ok = icmp eq i32 %gpu_rc, 0");
    let _ = writeln!(out, "  br i1 %gpu_ok, label %gpu_done, label %gpu_fail");
    let _ = writeln!(out, "gpu_fail:");
    let _ = writeln!(
        out,
        "  call void @phase_trap(ptr @__phase_gpu_err_run, ptr {name_sym}, i32 0)"
    );
    let _ = writeln!(out, "  unreachable");
    let _ = writeln!(out, "gpu_done:");
    let _ = writeln!(out, "  ret void");
    let _ = writeln!(out, "}}");
    Ok(out)
}

fn fail_closed_non_metal_target(specs: &[GpuKernelSpec]) -> Result<(), String> {
    if let Some(first) = specs.first() {
        return Err(format!(
            "phase gpu error: #gpu kernel `{}` requires Apple Metal (macOS ARM64) or CUDA PTX (Linux x86-64); no GPU compute backend on this target (zero silent CPU fallback)",
            first.name
        ));
    }
    Ok(())
}

pub fn rewrite_gpu_kernels_for_metal(
    prog: &Program,
    hir: &TypedHir,
    target: Target,
    mut ll_ir: String,
    src_path: Option<&Path>,
) -> Result<String, String> {
    let specs = find_slice_f32_gpu_kernels(prog);
    if specs.is_empty() {
        return Ok(ll_ir);
    }
    let backend = match select_gpu_backend(target) {
        Some(b) => b,
        None => {
            fail_closed_non_metal_target(&specs)?;
            unreachable!();
        }
    };

    let mir = phase_mir::lower_hir_to_mir(prog, hir)
        .map_err(|errs| format!("failed lowering #gpu module to MIR: {:?}", errs[0]))?;
    let mir_text = phase_mir::format_mir(&mir);
    let (chip_bin, _tmp_guard) = locate_or_build_phase_chip(src_path)?;

    let mut globals = String::new();
    let mut rewrote_any = false;
    for spec in &specs {
        let msl = emit_shader_via_phase_chip(&chip_bin, backend, &mir_text, &spec.name, spec.is_mut.len())?;
        let Some((start, end, header)) = find_fn_range(&ll_ir, &spec.name) else {
            return Err(format!("could not locate emitted LLVM IR for #gpu fn `{}`", spec.name));
        };
        let msl_sym = format!("@__phase_gpu_msl_{}", spec.name);
        let name_sym = format!("@__phase_gpu_name_{}", spec.name);
        let mut name_c = spec.name.as_bytes().to_vec();
        name_c.push(0);
        let msl_bytes = msl.as_bytes();
        let _ = writeln!(
            globals,
            "{msl_sym} = private unnamed_addr constant [{} x i8] c\"{}\", align 1",
            msl_bytes.len(),
            escape_llvm_bytes(msl_bytes)
        );
        let _ = writeln!(
            globals,
            "{name_sym} = private unnamed_addr constant [{} x i8] c\"{}\", align 1",
            name_c.len(),
            escape_llvm_bytes(&name_c)
        );
        let stub = build_gpu_stub_fn(
            backend,
            spec,
            &header,
            &msl_sym,
            msl_bytes.len(),
            &name_sym,
            spec.name.len(),
        )?;
        ll_ir.replace_range(start..end, &stub);
        rewrote_any = true;
    }

    if rewrote_any {
        let len_msg = b"#gpu slice length mismatch\0";
        let run_msg = backend.run_err_msg();
        let _ = writeln!(
            globals,
            "@__phase_gpu_err_len = private unnamed_addr constant [{} x i8] c\"{}\", align 1",
            len_msg.len(),
            escape_llvm_bytes(len_msg)
        );
        let _ = writeln!(
            globals,
            "@__phase_gpu_err_run = private unnamed_addr constant [{} x i8] c\"{}\", align 1",
            run_msg.len(),
            escape_llvm_bytes(run_msg)
        );
        let rt_fn = backend.runtime_fn();
        let decl_needle = format!("declare i32 @{rt_fn}(");
        if !ll_ir.contains(&decl_needle) {
            let _ = writeln!(
                globals,
                "declare i32 @{rt_fn}(ptr, i64, ptr, i64, ptr, ptr, i64, i64)"
            );
        }
        if !ll_ir.contains("declare void @phase_trap(") {
            let _ = writeln!(globals, "declare void @phase_trap(ptr, ptr, i32)");
        }
        ll_ir.push('\n');
        ll_ir.push_str(&globals);
    }

    Ok(ll_ir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_metal_target_fails_closed_for_gpu_kernels() {
        assert!(fail_closed_non_metal_target(&[]).is_ok());
        let specs = vec![GpuKernelSpec {
            name: "warm".to_string(),
            is_mut: vec![false, true],
        }];
        let err = fail_closed_non_metal_target(&specs).unwrap_err();
        assert!(err.contains("phase gpu error:"), "unexpected err: {err}");
        assert!(err.contains("`warm`"), "missing kernel name: {err}");
        assert!(
            err.contains("zero silent CPU fallback"),
            "missing fail-closed note: {err}"
        );
    }

    #[test]
    fn cuda_ptx_backend_stub_uses_phase_gpu_cuda_runtime() {
        let spec = GpuKernelSpec {
            name: "warm".to_string(),
            is_mut: vec![false, true],
        };
        let stub = build_gpu_stub_fn(
            GpuBackend::CudaPtx,
            &spec,
            "define void @warm({ ptr, i64 } %a, { ptr, i64 } %b) {",
            "@__phase_gpu_msl_warm",
            42,
            "@__phase_gpu_name_warm",
            4,
        )
        .unwrap();
        assert!(stub.contains("call i32 @phase_gpu_cuda_run_kernel_1d_f32("), "stub: {stub}");
        assert!(!stub.contains("phase_gfx_metal_run_kernel_1d_f32"), "stub: {stub}");
    }
}
