//! Bridge from `phasec build` to the pure-Phase `phase_back` backend.
//!
//! When `clang` is unavailable on `PATH` (e.g. `PATH=/nowhere`), or when `PHASE_BACKEND=phase`
//! is set, compiles `emit-mir`-capable programs directly through the pure-Phase `phase_back`
//! binary to emit signed ARM64 Mach-O executables or zero-import Wasm 1.0 modules with zero
//! `execve` of `clang`, `ld`, `codesign`, or `wasm-ld`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use phase_ast::Program;
use phase_codegen::Target;
use phase_hir::TypedHir;
use phase_mir::{format_mir, lower_hir_to_mir, verify_mir};

fn is_executable_file(p: &Path) -> bool {
    let Ok(meta) = p.metadata() else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// True iff an executable `clang` exists on `PATH` (never probes hardcoded `/usr/bin/clang`).
pub fn clang_on_path() -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(format!("clang{}", std::env::consts::EXE_SUFFIX));
        if is_executable_file(&cand) {
            return true;
        }
    }
    false
}

/// Locate the pure-Phase `phase_back` binary via `PHASE_BACK`, next to `phasec`, or `~/.local/bin/phase-back`.
pub fn find_phase_back() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("PHASE_BACK") {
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
            for name in ["phase-back", "phase_back"] {
                let cand = dir.join(name);
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        for name in ["phase-back", "phase_back"] {
            let cand = PathBuf::from(&home).join(".local").join("bin").join(name);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

/// Attempt to build `out` with pure-Phase `phase_back` when `clang` is not on `PATH`
/// or `PHASE_BACKEND=phase` is explicitly requested.
///
/// Returns `Ok(Some((codegen_ms, link_ms)))` when `phase_back` produced `out`,
/// `Ok(None)` when the normal `clang` pipeline should run, or `Err(...)` loudly
/// when pure-Phase mode was triggered and failed.
pub fn try_build_with_phase_back(
    prog: &Program,
    hir: &TypedHir,
    tgt: Target,
    out: &Path,
) -> Result<Option<(f64, f64)>, String> {
    let force_pure = std::env::var("PHASE_BACKEND")
        .map(|v| v == "phase" || v == "pure")
        .unwrap_or(false);
    let no_clang = !clang_on_path();
    if !force_pure && !no_clang {
        return Ok(None);
    }

    let is_wasm = tgt == Target::Wasm32;
    let is_elf_x64 = tgt == Target::LinuxX86_64;
    let is_mac_arm64 = tgt == Target::NativeArm64 && cfg!(all(target_os = "macos", target_arch = "aarch64"));
    if !is_wasm && !is_elf_x64 && !is_mac_arm64 {
        if force_pure {
            return Err(format!(
                "PHASE_BACKEND=phase does not support target `{tgt:?}` yet (supports macOS ARM64 native, Linux x86-64 ELF64, and wasm32)"
            ));
        }
        return Ok(None);
    }

    let Some(back_bin) = find_phase_back() else {
        if force_pure {
            return Err(
                "phase_back binary not found (set PHASE_BACK or install ~/.local/bin/phase-back)"
                    .to_string(),
            );
        }
        return Ok(None);
    };

    let t_cg = Instant::now();
    let mir = lower_hir_to_mir(prog, hir).map_err(|errs| {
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
    let mir_text = format_mir(&mir);
    let codegen_ms = t_cg.elapsed().as_secs_f64() * 1e3;

    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create output directory `{}`: {e}", parent.display()))?;
        }
    }

    let t_lk = Instant::now();
    let mut cmd = Command::new(&back_bin);
    if is_wasm {
        cmd.arg("--wasm");
    } else if is_elf_x64 {
        cmd.arg("--elf-x64");
    }
    cmd.arg(out)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to start `{}`: {e}", back_bin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(mir_text.as_bytes())
            .map_err(|e| format!("failed to write MIR to `{}`: {e}", back_bin.display()))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for `{}`: {e}", back_bin.display()))?;
    let link_ms = t_lk.elapsed().as_secs_f64() * 1e3;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "`{}` failed (exit {:?}): {detail}",
            back_bin.display(),
            output.status.code()
        ));
    }

    Ok(Some((codegen_ms, link_ms)))
}
