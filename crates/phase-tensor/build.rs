use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let runtime_dir = manifest_dir.join("../../runtime");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    // Windows has no C library with what these files need. Nothing in phasec calls them, only the
    // tests of this crate do, and those don't run there.
    if target_os == "windows" {
        return;
    }

    let cc = env::var("CC").unwrap_or_else(|_| {
        if target_os == "macos" {
            "clang".to_string()
        } else {
            "cc".to_string()
        }
    });
    let is_clang = Command::new(&cc)
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_ascii_lowercase().contains("clang"))
        .unwrap_or(false);

    let c_files = ["phase_rt.c", "phase_sme2.c", "phase_tensor_rt.c"];
    for f in &c_files {
        println!("cargo:rerun-if-changed={}", runtime_dir.join(f).display());
    }
    println!(
        "cargo:rerun-if-changed={}",
        runtime_dir.join("phase_rt.h").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        runtime_dir.join("phase_tensor_rt.h").display()
    );
    println!("cargo:rerun-if-env-changed=CC");

    let mut objs = Vec::new();
    for f in &c_files {
        let src = runtime_dir.join(f);
        let obj = out_dir.join(format!("{}.o", f.trim_end_matches(".c")));
        let mut cmd = Command::new(&cc);
        cmd.arg("-std=c11")
            .arg("-O3")
            // The same flags as `EXACT_C_MATH` in phase-codegen, which this crate comes before.
            .args(["-ffp-contract=off", "-fno-builtin-sin", "-fno-builtin-sinf", "-fno-builtin-cos"])
            .args(["-fno-builtin-cosf", "-fno-builtin-pow", "-fno-builtin-powf"])
            .arg(if target_arch == "aarch64" { "-mcpu=native" } else { "-march=native" })
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror");
        if is_clang {
            cmd.arg("-Wno-unknown-warning-option")
                .arg("-Wno-invalid-feature-combination");
        }
        if target_arch != "aarch64" {
            cmd.arg("-DPHASE_FORCE_PORTABLE_SIMD=1");
        }
        let status = cmd
            .arg("-I")
            .arg(&runtime_dir)
            .arg("-c")
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .status()
            .expect("failed to invoke C compiler");
        assert!(status.success(), "{} failed compiling {}", cc, src.display());
        objs.push(obj);
    }

    let archive = out_dir.join("libphase_tensor_rt.a");
    let _ = std::fs::remove_file(&archive);
    let mut ar_cmd = Command::new("ar");
    ar_cmd.arg("rcs").arg(&archive);
    for obj in &objs {
        ar_cmd.arg(obj);
    }
    let ar_status = ar_cmd.status().expect("failed to invoke ar");
    assert!(ar_status.success(), "ar failed creating static library");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=phase_tensor_rt");
    println!("cargo:rustc-link-lib=m");
    if target_os == "linux" {
        println!("cargo:rustc-link-lib=pthread");
    }

    // Link clang runtime for SME2 helper symbols (__arm_tpidr2_save / __arm_sme_state)
    if target_os == "macos" {
        if let Ok(out) = Command::new(&cc).arg("--print-resource-dir").output() {
            if out.status.success() {
                let res_dir = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let darwin_dir = PathBuf::from(res_dir).join("lib").join("darwin");
                if darwin_dir.join("libclang_rt.osx.a").exists() {
                    println!("cargo:rustc-link-search=native={}", darwin_dir.display());
                    println!("cargo:rustc-link-lib=static=clang_rt.osx");
                }
            }
        }
    }
}
