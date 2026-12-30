use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use phase_agent::agent_spec::{
    build_ultra_phase_agent_spec, ultra_phase_agent_spec_compact_json, ultra_phase_turn1_prompt,
};
use phase_agent::evolve::{PromotedCapability, load_registry_readonly};
use phase_agent::gbnf::{
    DEFAULT_PHASE_KEYWORDS, extract_keywords_from_lexer_src, generate_gbnf,
};
use phase_agent::sha256_hex;
use serde::Serialize;

use crate::OutputFormat;

const EMBEDDED_PHASE_Y: &str = include_str!("../../../grammar/phase.y");
const EMBEDDED_LEXER_RS: &str = include_str!("../../phase-lexer/src/lib.rs");

#[derive(Serialize)]
struct AgentSpec {
    language: &'static str,
    spec_version: &'static str,
    bison_conflicts: (usize, usize),
    keywords: Vec<String>,
    ownership_modes: Vec<&'static str>,
    primitive_types: Vec<&'static str>,
    composite_types: Vec<&'static str>,
    attributes: Vec<String>,
    re_primitives: Vec<String>,
    math_ml_builtins: Vec<&'static str>,
    builtin_signatures: Vec<&'static str>,
    cli_commands: Vec<&'static str>,
    gbnf_rules: usize,
    gbnf_lr_cycles: usize,
    gbnf_undefined_refs: usize,
    gbnf_sha256: String,
    evolution_generation: u64,
    active_capabilities: Vec<PromotedCapability>,
}

pub fn base_agent_spec_attributes() -> Vec<String> {
    vec![
        "#simd",
        "#gpu",
        "#inline",
        "#noinline",
        "#tile(M, N)",
        "#unroll(K)",
        "#fuse(L)",
        "#schedule(\"backend\")",
        "#assume_contracts",
        "#fast_math",
        "#mps(chi)",
        "#statevector",
        "#exact",
        "#clifford",
        "#soa",
        "#repr(C)",
        "#packed",
        "#offset(N)",
        "#orig_addr(0x...)",
        "#orig_sym(\"...\")",
        "#test",
        "#pure",
        "#link_name(\"...\")",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

pub fn locate_workspace_root() -> Option<PathBuf> {
    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors() {
            if anc.join("grammar/phase.y").exists()
                || anc.join(".phase/evolution_registry.json").exists()
            {
                return Some(anc.to_path_buf());
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors() {
            if anc.join("grammar/phase.y").exists() {
                return Some(anc.to_path_buf());
            }
        }
    }
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for anc in manifest_dir.ancestors() {
        if anc.join("grammar/phase.y").exists() {
            return Some(anc.to_path_buf());
        }
    }
    None
}

pub(crate) fn render_compact_agent_spec_json(
    gbnf_rules: usize,
    gbnf_lr_cycles: usize,
    gbnf_undefined_refs: usize,
) -> String {
    if gbnf_lr_cycles == 0 && gbnf_undefined_refs == 0 {
        ultra_phase_agent_spec_compact_json(gbnf_rules)
    } else {
        let mut spec = build_ultra_phase_agent_spec(gbnf_rules);
        spec.gbnf_lr_cycles = gbnf_lr_cycles;
        spec.gbnf_undefined_refs = gbnf_undefined_refs;
        serde_json::to_string(&spec).expect("serialize UltraPhaseAgentSpec")
    }
}

pub fn cmd_agent_spec(
    format: OutputFormat,
    gbnf_out: Option<&Path>,
    workspace_root: Option<&Path>,
    full: bool,
) -> ExitCode {
    let root = workspace_root
        .map(PathBuf::from)
        .or_else(locate_workspace_root);

    let reg = root.as_deref().and_then(load_registry_readonly);

    // Prefer active evolved grammar in `.phase/active_phase.y`, then repo `grammar/phase.y`, then embedded
    let yacc_src = root
        .as_deref()
        .and_then(|r| {
            let active = r.join(".phase/active_phase.y");
            if active.exists() {
                fs::read_to_string(active).ok()
            } else {
                fs::read_to_string(r.join("grammar/phase.y")).ok()
            }
        })
        .unwrap_or_else(|| EMBEDDED_PHASE_Y.to_string());

    let lexer_src = root
        .as_deref()
        .and_then(|r| fs::read_to_string(r.join("crates/phase-lexer/src/lib.rs")).ok())
        .unwrap_or_else(|| EMBEDDED_LEXER_RS.to_string());

    let cache_enabled = std::env::var_os("PHASE_NO_CACHE").is_none();
    let cache_key_input = format!(
        "agent_spec_v1:{}:{}:{}",
        env!("CARGO_PKG_VERSION"),
        sha256_hex(yacc_src.as_bytes()),
        sha256_hex(lexer_src.as_bytes())
    );
    let cache_key = sha256_hex(cache_key_input.as_bytes());
    let cache_dir = std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join(".cache/phasec/agent_spec"))
        .unwrap_or_else(|| std::env::temp_dir().join("phasec_agent_spec_cache"));
    let meta_path = cache_dir.join(format!("{cache_key}.meta"));
    let gbnf_cache_path = cache_dir.join(format!("{cache_key}.gbnf"));

    let cached_meta = if cache_enabled {
        fs::read_to_string(&meta_path).ok().and_then(|s| {
            let parts: Vec<&str> = s.trim().split('|').collect();
            if parts.len() == 4 {
                Some((
                    parts[0].parse::<usize>().ok()?,
                    parts[1].parse::<usize>().ok()?,
                    parts[2].parse::<usize>().ok()?,
                    parts[3].to_string(),
                ))
            } else {
                None
            }
        })
    } else {
        None
    };

    let (gbnf_rules, gbnf_lr_cycles, gbnf_undefined_refs, gbnf_sha256) =
        if let Some((rules, cycles, undef, digest)) = cached_meta
            .filter(|_| gbnf_out.is_none() || gbnf_cache_path.exists())
        {
            if let Some(dest) = gbnf_out {
                if let Some(parent) = dest.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = fs::create_dir_all(parent);
                    }
                }
                if let Err(e) = fs::copy(&gbnf_cache_path, dest) {
                    eprintln!("error: failed to write `{}`: {e}", dest.display());
                    return ExitCode::from(1);
                }
            }
            (rules, cycles, undef, digest)
        } else {
            let generated = match generate_gbnf(&yacc_src, Some(&lexer_src)) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("error: failed to generate PURE GBNF: {e}");
                    return ExitCode::from(1);
                }
            };
            let digest = sha256_hex(generated.gbnf_text.as_bytes());
            if cache_enabled {
                let _ = fs::create_dir_all(&cache_dir);
                let tmp_gbnf = cache_dir.join(format!("{cache_key}.{}.gbnf.tmp", std::process::id()));
                let tmp_meta = cache_dir.join(format!("{cache_key}.{}.meta.tmp", std::process::id()));
                let meta_body = format!(
                    "{}|{}|{}|{}
",
                    generated.rule_count,
                    generated.lr_cycles,
                    generated.undefined_refs,
                    digest
                );
                if fs::write(&tmp_gbnf, &generated.gbnf_text).is_ok() {
                    let _ = fs::rename(&tmp_gbnf, &gbnf_cache_path);
                }
                if fs::write(&tmp_meta, meta_body).is_ok() {
                    let _ = fs::rename(&tmp_meta, &meta_path);
                }
            }
            if let Some(dest) = gbnf_out {
                if let Some(parent) = dest.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = fs::create_dir_all(parent);
                    }
                }
                if let Err(e) = fs::write(dest, &generated.gbnf_text) {
                    eprintln!("error: failed to write `{}`: {e}", dest.display());
                    return ExitCode::from(1);
                }
            }
            (
                generated.rule_count,
                generated.lr_cycles,
                generated.undefined_refs,
                digest,
            )
        };

    if !full {
        match format {
            OutputFormat::Json => {
                println!(
                    "{}",
                    render_compact_agent_spec_json(
                        gbnf_rules,
                        gbnf_lr_cycles,
                        gbnf_undefined_refs,
                    )
                );
            }
            OutputFormat::Text => {
                let compact = build_ultra_phase_agent_spec(gbnf_rules);
                println!(
                    "Phase Agent Spec v{} ({})",
                    compact.spec_version, compact.profile
                );
                println!(
                    "  GBNF: {} rules | {} LR cycles | {} undefined refs | sha256={}",
                    gbnf_rules,
                    gbnf_lr_cycles,
                    gbnf_undefined_refs,
                    &gbnf_sha256[..16]
                );
                print!("{}", ultra_phase_turn1_prompt());
                if let Some(dest) = gbnf_out {
                    println!("  Wrote GBNF: {}", dest.display());
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    let mut keywords = extract_keywords_from_lexer_src(&lexer_src);
    if keywords.is_empty() {
        keywords = DEFAULT_PHASE_KEYWORDS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
    }

    let mut active_caps = reg
        .as_ref()
        .map(|r| r.active_capabilities.clone())
        .unwrap_or_default();
    let generation = reg.as_ref().map(|r| r.generation).unwrap_or(0);

    // Surface any builtins/attributes added by active promoted capabilities
    let mut re_primitives: Vec<String> = vec![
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
        "clz64",
        "ctz64",
        "popcnt32",
        "popcnt64",
        "bitcast_f32_u32",
        "bitcast_u32_f32",
        "bitcast_f64_u64",
        "bitcast_u64_f64",
        "load_le32",
        "load_be32",
        "store_le32",
        "store_be32",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut attributes: Vec<String> = base_agent_spec_attributes();
    for cap in &active_caps {
        for b in &cap.cli_capability.builtins {
            if !re_primitives.contains(b) {
                re_primitives.push(b.clone());
            }
        }
        for a in &cap.cli_capability.attributes {
            if !attributes.contains(a) {
                attributes.push(a.clone());
            }
        }
    }
    re_primitives.sort_unstable();

    let spec = AgentSpec {
        language: "Phase",
        spec_version: "2.7",
        bison_conflicts: (0, 0),
        keywords,
        ownership_modes: vec!["copy", "aff", "lin"],
        primitive_types: vec![
            "bool", "char", "str", "i8", "i16", "i32", "i64", "isize", "u8", "u16", "u32", "u64",
            "usize", "f16", "f32", "f64", "b1", "t2", "qbit",
        ],
        composite_types: vec![
            "struct",
            "soa table",
            "enum",
            "tensor<T>[dims...]",
            "mps<T>[n; chi]",
            "qreg<N>",
            "&[T]",
            "&mut [T]",
            "[T; N]",
            "*T",
            "*mut T",
        ],
        attributes,
        re_primitives,
        math_ml_builtins: vec![
            "sqrt",
            "sin",
            "cos",
            "tan",
            "atan",
            "atan2",
            "abs",
            "fabs",
            "exp",
            "log",
            "tanh",
            "floor",
            "ceil",
            "round",
            "pow",
            "min",
            "max",
            "relu",
            "gelu",
            "silu",
            "sigmoid",
            "softmax",
            "bias_relu",
            "grad",
            "prng_f64",
            "prng_u64",
            "bitnet_pack_t2",
            "bitnet_pack_b1",
            "bitnet_gemv_t2",
            "bitnet_gemv_t2_cpu",
            "bitnet_gemm_t2_cpu",
            "bitnet_gemv_b1",
            "mpo_create",
            "mpo_forward",
            "mpo_backward_adamw",
            "mpo_verify_fd",
            "mpo_total_params",
            "mpo_dim_total",
            "mpo_export_f32",
            "mpo_import_f32",
            "mpo_free",
            "mpo_live_allocs",
            "mpo_live_bytes",
            "tensor_rmsnorm_f32",
            "tensor_silu_mul_f32",
            "tensor_softmax_f32",
            "tensor_rope_f32",
            "tensor_kl_div_f32",
            "tensor_adamw_f32",
            "tensor_flash_attn_f32",
            "tensor_fp8_e4m3_quant_f32",
            "tensor_fp8_e4m3_dequant_f32",
            "tensor_sme2_available",
            "tensor_metal_available",
            "tensor_metal_batch_begin",
            "tensor_metal_batch_commit",
            "tensor_metal_batch_barrier",
            "tensor_metal_batch_commit_async",
            "tensor_metal_batch_wait",
            "tensor_kv_write_and_flash_attn_decode_fp8_metal_f32",
            "tensor_kv_write_and_flash_attn_prefill_fp8_metal_f32",
            "tensor_argmax_metal_f32",
            "tensor_fp8_e4m3_quant_metal_f32",
            "tensor_vec_add_metal_f32",
            "tensor_kv_cache_write_fp8_metal_f32",
            "tensor_bias_add_metal_f32",
            "tensor_bias_gelu_metal_f32",
            "tensor_rmsnorm_offset_metal_f32",
            "tensor_layernorm_metal_f32",
            "tensor_add_rmsnorm_offset_metal_f32",
            "tensor_add_layernorm_offset_metal_f32",
            "tensor_gelu_metal_f32",
            "tensor_kv_cache_write_f32_metal",
            "tensor_matmul_f32",
            "tensor_matmul_metal_f32",
            "tensor_matmul_metal_bf16_f32",
            "tensor_matmul_metal_f16_f32",
            "tensor_flash_attn_metal_f32",
            "tensor_flash_attn_batched_metal_f32",
            "tensor_flash_attn_decode_metal_f32",
            "tensor_matmul_metal_fp8_e4m3_f32",
            "tensor_rmsnorm_metal_f32",
            "tensor_silu_mul_metal_f32",
            "tensor_softmax_metal_f32",
            "tensor_rope_metal_f32",
            "tensor_rope_batched_metal_f32",
            "tensor_rope_interleaved_metal_f32",
            "tensor_rope_interleaved_batched_metal_f32",
            "tensor_matmul_metal_t2_f32",
            "tensor_matmul_metal_q8_0_f32",
            "tensor_matmul_metal_q4_0_f32",
            "tensor_matmul_metal_q4_k_f32",
            "tensor_matmul_metal_q5_k_f32",
            "tensor_matmul_metal_q6_k_f32",
            "tensor_matmul_fp8_e4m3_f32",
            "tensor_matmul_bf16_f32",
            "tensor_matmul_f16_f32",
            "tensor_flash_attn_decode_f32",
            "tensor_argmax_f32",
            "tensor_flash_attn_decode_fp8_f32",
            "tensor_flash_attn_decode_fp8_metal_f32",
            "tensor_apply_rep_penalty_f32",
            "tensor_sample_top_p_f32",
            "gpu_shader_load",
            "gpu_dispatch_rgb",
            "gpu_shader_free",
            "gpu_gfx_live_allocs",
            "write_ppm",
            "write_bytes",
            "read_bytes",
            "mmap_open",
            "mmap_close",
            "mmap_size",
            "mmap_live_handles",
            "mmap_read_u8",
            "mmap_read_u32_le",
            "mmap_read_i64_le",
            "mmap_read_slice",
            "mmap_read_f32",
            "mmap_read_f16_to_f32",
            "mmap_read_bf16_to_f32",
            "mmap_matvec_bf16_f32",
            "mmap_matvec_f16_f32",
            "mmap_matmul_bf16_f32",
            "mmap_matmul_f16_f32",
            "mmap_read_q4_0_to_f32",
            "mmap_read_q8_0_to_f32",
            "mmap_matvec_q4_0_f32",
            "mmap_matvec_q8_0_f32",
            "mmap_read_q4_k_to_f32",
            "mmap_matvec_q4_k_f32",
            "mmap_matmul_q4_k_f32",
            "mmap_read_q6_k_to_f32",
            "mmap_matvec_q6_k_f32",
            "mmap_matmul_q6_k_f32",
            "mmap_read_q5_k_to_f32",
            "mmap_matvec_q5_k_f32",
            "mmap_matmul_q5_k_f32",
            "mmap_matmul_metal_q4_k_f32",
            "mmap_matmul_metal_q5_k_f32",
            "mmap_matmul_metal_q6_k_f32",
            "mmap_matmul_metal_bf16_f32",
            "mmap_matmul_metal_f16_f32",
            "mmap_matmul_metal_f32",
            "mmap_matmul_metal_q8_0_f32",
            "mmap_matmul_metal_q4_0_f32",
            "mmap_matmul_metal_fp8_e4m3_f32",
            "mmap_matmul_metal_t2_f32",
            "write_stdout_bytes",
            "read_stdin_bytes",
            "read_stdin_line",
            "write_stderr_bytes",
            "stderr_flush",
            "cli_arg_count",
            "cli_arg_bytes",
        ],
        builtin_signatures: vec![
            // Scalar math & PRNG
            "sqrt(x: f32|f64) -> f32|f64",
            "sin(x: f32|f64) -> f32|f64",
            "cos(x: f32|f64) -> f32|f64",
            "tan(x: f32|f64) -> f32|f64",
            "atan(x: f32|f64) -> f32|f64",
            "atan2(y: f32|f64, x: f32|f64) -> f32|f64",
            "floor(x: f32|f64) -> f32|f64",
            "ceil(x: f32|f64) -> f32|f64",
            "round(x: f32|f64) -> f32|f64",
            "pow(base: f32|f64, exp: f32|f64) -> f32|f64",
            "exp(x: f32|f64) -> f32|f64",
            "log(x: f32|f64) -> f32|f64",
            "tanh(x: f32|f64) -> f32|f64",
            "abs(x: iN|uN|f32|f64) -> iN|uN|f32|f64",
            "fabs(x: f32|f64) -> f32|f64",
            "min(a: T, b: T) -> T",
            "max(a: T, b: T) -> T",
            "prng_f64(seed: u64, iter: u64) -> f64",
            "prng_u64(seed: u64, iter: u64) -> u64",
            // I/O & CLI args
            "write_ppm(path: &str, width: usize, height: usize, rgb: &[u8]) -> i32",
            "write_bytes(path: &str, data: &[u8]) -> i64",
            "read_bytes(path: &str, buf: &mut [u8]) -> i64",
            "mmap_open(path: &str) -> i64",
            "mmap_close(handle: i64) -> i64",
            "mmap_size(handle: i64) -> i64",
            "mmap_live_handles() -> i64",
            "mmap_read_u8(handle: i64, offset: i64) -> i64",
            "mmap_read_u32_le(handle: i64, offset: i64) -> i64",
            "mmap_read_i64_le(handle: i64, offset: i64) -> i64",
            "mmap_read_slice(handle: i64, offset: i64, out: &mut [u8]) -> i64",
            "mmap_read_f32(handle: i64, offset: i64, out: &mut [f32]) -> i64",
            "mmap_read_f16_to_f32(handle: i64, offset: i64, out: &mut [f32]) -> i64",
            "mmap_read_bf16_to_f32(handle: i64, offset: i64, out: &mut [f32]) -> i64",
            "mmap_matvec_bf16_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], rows: usize, cols: usize) -> i32",
            "mmap_matvec_f16_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], rows: usize, cols: usize) -> i32",
            "mmap_matmul_bf16_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_matmul_f16_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_read_q4_0_to_f32(handle: i64, offset: i64, out: &mut [f32]) -> i64",
            "mmap_read_q8_0_to_f32(handle: i64, offset: i64, out: &mut [f32]) -> i64",
            "mmap_matvec_q4_0_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], rows: usize, cols: usize) -> i32",
            "mmap_matvec_q8_0_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], rows: usize, cols: usize) -> i32",
            "mmap_read_q4_k_to_f32(handle: i64, offset: i64, out: &mut [f32]) -> i64",
            "mmap_matvec_q4_k_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], rows: usize, cols: usize) -> i32",
            "mmap_matmul_q4_k_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_read_q6_k_to_f32(handle: i64, offset: i64, out: &mut [f32]) -> i64",
            "mmap_matvec_q6_k_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], rows: usize, cols: usize) -> i32",
            "mmap_matmul_q6_k_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_read_q5_k_to_f32(handle: i64, offset: i64, out: &mut [f32]) -> i64",
            "mmap_matvec_q5_k_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], rows: usize, cols: usize) -> i32",
            "mmap_matmul_q5_k_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_matmul_metal_q4_k_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_matmul_metal_q5_k_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_matmul_metal_q6_k_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_matmul_metal_bf16_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_matmul_metal_f16_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_matmul_metal_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_matmul_metal_q8_0_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_matmul_metal_q4_0_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize) -> i32",
            "mmap_matmul_metal_fp8_e4m3_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize, scale: f32) -> i32",
            "mmap_matmul_metal_t2_f32(handle: i64, byte_offset: i64, x: &[f32], out: &mut [f32], batch: usize, rows: usize, cols: usize, scale: f32) -> i32",
            "write_stdout_bytes(data: &[u8]) -> i64",
            "read_stdin_bytes(out: &mut [u8]) -> i64",
            "read_stdin_line(out: &mut [u8]) -> i64",
            "write_stderr_bytes(data: &[u8]) -> i64",
            "stderr_flush() -> ()",
            "cli_arg_count() -> i64",
            "cli_arg_bytes(idx: usize, out: &mut [u8]) -> i64",
            // Native 1.58-bit BitNet & MPO Silicon ML (zero extern \"C\")
            "bitnet_pack_t2(src_i8: &[i8], rows: usize, cols: usize) -> tensor<t2>[rows, cols]",
            "bitnet_gemv_t2_cpu(w: &tensor<t2>[m, k], x: &[f32], y: &mut [f32], scale: f32) -> ()",
            "bitnet_gemm_t2_cpu(w: &tensor<t2>[m, k], x_batch: &[f32], y_batch: &mut [f32], batch: usize, scale: f32) -> i32",
            "mpo_create(d0: usize, d1: usize, d2: usize, d3: usize, chi: usize, seed: u64) -> i64",
            "mpo_forward(handle: i64, x: &[f32], y: &mut [f32], batch: usize) -> i32",
            "mpo_backward_adamw(handle: i64, x: &[f32], dy: &[f32], dx: &mut [f32], batch: usize, lr: f32, weight_decay: f32) -> f64",
            "mpo_verify_fd(handle: i64, x: &[f32], dy: &[f32], batch: usize, samples_per_core: usize) -> f64",
            "mpo_total_params(handle: i64) -> i64",
            "mpo_dim_total(handle: i64) -> i64",
            "mpo_export_f32(handle: i64, out_buf: &mut [f32]) -> i64",
            "mpo_import_f32(handle: i64, in_buf: &[f32]) -> i64",
            "mpo_free(handle: i64) -> i32",
            "mpo_live_allocs() -> i64",
            "mpo_live_bytes() -> i64",
            // Fused NEON CPU Neural Ops
            "tensor_rmsnorm_f32(x: &[f32], weight: &[f32], out: &mut [f32], rows: usize, dim: usize, eps: f32) -> i32",
            "tensor_silu_mul_f32(gate: &[f32], up: &[f32], out: &mut [f32], n: usize) -> i32",
            "tensor_softmax_f32(x: &[f32], out: &mut [f32], rows: usize, cols: usize) -> i32",
            "tensor_rope_f32(q: &mut [f32], k: &mut [f32], n_heads: usize, n_kv_heads: usize, head_dim: usize, pos: usize, theta: f32) -> i32",
            "tensor_kl_div_f32(student_logits: &[f32], teacher_logits: &[f32], grad_student: &mut [f32], rows: usize, vocab: usize, temp: f32) -> f64",
            "tensor_adamw_f32(params: &mut [f32], grads: &[f32], m: &mut [f32], v: &mut [f32], n: usize, lr: f32, beta1: f32, beta2: f32, eps: f32, wd: f32, step: u64) -> i32",
            "tensor_flash_attn_f32(q: &[f32], k: &[f32], v: &[f32], out: &mut [f32], seq_len: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize, causal: i32) -> i32",
            "tensor_fp8_e4m3_quant_f32(src: &[f32], out: &mut [u8], n: usize, scale: f32) -> i32",
            "tensor_fp8_e4m3_dequant_f32(src: &[u8], out: &mut [f32], n: usize, scale: f32) -> i32",
            "tensor_sme2_available() -> i32",
            "tensor_metal_available() -> i32",
            "tensor_metal_batch_begin() -> i32",
            "tensor_metal_batch_commit() -> i32",
            "tensor_metal_batch_barrier() -> i32",
            "tensor_metal_batch_commit_async() -> i32",
            "tensor_metal_batch_wait() -> i32",
            "tensor_kv_write_and_flash_attn_decode_fp8_metal_f32(q: &[f32], k_src: &[f32], v_src: &[f32], k_cache_fp8: &mut [u8], v_cache_fp8: &mut [u8], out: &mut [f32], kv_base: usize, pos: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize, k_scale: f32, v_scale: f32) -> i32",
            "tensor_kv_write_and_flash_attn_prefill_fp8_metal_f32(q: &[f32], k_src: &[f32], v_src: &[f32], k_cache_fp8: &mut [u8], v_cache_fp8: &mut [u8], out: &mut [f32], kv_base: usize, start_pos: usize, seq_len: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize, k_scale: f32, v_scale: f32) -> i32",
            "tensor_argmax_metal_f32(x: &[f32], n: usize) -> i64",
            "tensor_fp8_e4m3_quant_metal_f32(src: &[f32], out: &mut [u8], n: usize, scale: f32) -> i32",
            "tensor_vec_add_metal_f32(a: &mut [f32], b: &[f32], n: usize) -> i32",
            "tensor_kv_cache_write_fp8_metal_f32(k_src: &[f32], v_src: &[f32], k_cache_fp8: &mut [u8], v_cache_fp8: &mut [u8], kv_base: usize, pos: usize, kv_dim: usize, k_scale: f32, v_scale: f32) -> i32",
            "tensor_bias_add_metal_f32(a: &mut [f32], bias: &[f32], bias_offset: usize, rows: usize, dim: usize) -> i32",
            "tensor_bias_gelu_metal_f32(a: &mut [f32], bias: &[f32], bias_offset: usize, rows: usize, dim: usize) -> i32",
            "tensor_rmsnorm_offset_metal_f32(x: &[f32], w: &[f32], w_offset: usize, out: &mut [f32], rows: usize, dim: usize, eps: f32) -> i32",
            "tensor_layernorm_metal_f32(x: &[f32], w: &[f32], w_offset: usize, b: &[f32], b_offset: usize, out: &mut [f32], rows: usize, dim: usize, eps: f32) -> i32",
            "tensor_add_rmsnorm_offset_metal_f32(x: &mut [f32], residual: &[f32], w: &[f32], w_offset: usize, out: &mut [f32], rows: usize, dim: usize, eps: f32) -> i32",
            "tensor_add_layernorm_offset_metal_f32(x: &mut [f32], residual: &[f32], w: &[f32], w_offset: usize, b: &[f32], b_offset: usize, out: &mut [f32], rows: usize, dim: usize, eps: f32) -> i32",
            "tensor_gelu_metal_f32(x: &mut [f32], n: usize) -> i32",
            "tensor_kv_cache_write_f32_metal(k_src: &[f32], v_src: &[f32], k_cache: &mut [f32], v_cache: &mut [f32], kv_base: usize, pos: usize, kv_dim: usize) -> i32",
            "tensor_matmul_f32(a: &[f32], b: &[f32], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_matmul_metal_f32(a: &[f32], b: &[f32], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_matmul_metal_bf16_f32(a: &[f32], w_bf16: &[u16], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_matmul_metal_f16_f32(a: &[f32], w_f16: &[u16], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_flash_attn_metal_f32(q: &[f32], k: &[f32], v: &[f32], out: &mut [f32], seq_len: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize, causal: i32) -> i32",
            "tensor_flash_attn_batched_metal_f32(q: &[f32], k: &[f32], v: &[f32], out: &mut [f32], batch: usize, q_seq: usize, kv_seq: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize, causal: i32) -> i32",
            "tensor_flash_attn_decode_metal_f32(q: &[f32], k_cache: &[f32], v_cache: &[f32], out: &mut [f32], kv_base: usize, seq_len: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize) -> i32",
            "tensor_matmul_metal_fp8_e4m3_f32(a: &[f32], w_fp8: &[u8], out: &mut [f32], m: usize, n: usize, k: usize, scale: f32) -> i32",
            "tensor_rmsnorm_metal_f32(x: &[f32], weight: &[f32], out: &mut [f32], rows: usize, dim: usize, eps: f32) -> i32",
            "tensor_silu_mul_metal_f32(gate: &[f32], up: &[f32], out: &mut [f32], n: usize) -> i32",
            "tensor_softmax_metal_f32(x: &[f32], out: &mut [f32], rows: usize, cols: usize) -> i32",
            "tensor_rope_metal_f32(q: &mut [f32], k: &mut [f32], n_heads: usize, n_kv_heads: usize, head_dim: usize, pos: usize, theta: f32) -> i32",
            "tensor_rope_batched_metal_f32(q: &mut [f32], k: &mut [f32], seq_len: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize, start_pos: usize, theta: f32) -> i32",
            "tensor_rope_interleaved_metal_f32(q: &mut [f32], k: &mut [f32], cos_tab: &[f32], sin_tab: &[f32], n_heads: usize, n_kv_heads: usize, head_dim: usize) -> i32",
            "tensor_rope_interleaved_batched_metal_f32(q: &mut [f32], k: &mut [f32], cos_tab: &[f32], sin_tab: &[f32], seq_len: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize) -> i32",
            "tensor_matmul_metal_t2_f32(a: &[f32], w_t2: &[u8], out: &mut [f32], m: usize, n: usize, k: usize, scale: f32) -> i32",
            "tensor_matmul_metal_q8_0_f32(a: &[f32], w_q8_0: &[u8], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_matmul_metal_q4_0_f32(a: &[f32], w_q4_0: &[u8], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_matmul_metal_q4_k_f32(a: &[f32], w_q4_k: &[u8], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_matmul_metal_q5_k_f32(a: &[f32], w_q5_k: &[u8], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_matmul_metal_q6_k_f32(a: &[f32], w_q6_k: &[u8], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_matmul_fp8_e4m3_f32(a: &[f32], w_fp8: &[u8], out: &mut [f32], m: usize, n: usize, k: usize, scale: f32) -> i32",
            "tensor_matmul_bf16_f32(a: &[f32], w_bf16: &[u16], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_matmul_f16_f32(a: &[f32], w_f16: &[u16], out: &mut [f32], m: usize, n: usize, k: usize) -> i32",
            "tensor_flash_attn_decode_f32(q: &[f32], k_cache: &[f32], v_cache: &[f32], out: &mut [f32], kv_base: usize, seq_len: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize) -> i32",
            "tensor_argmax_f32(x: &[f32], n: usize) -> i64",
            "tensor_flash_attn_decode_fp8_f32(q: &[f32], k_fp8: &[u8], v_fp8: &[u8], out: &mut [f32], kv_base: usize, seq_len: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize, k_scale: f32, v_scale: f32) -> i32",
            "tensor_flash_attn_decode_fp8_metal_f32(q: &[f32], k_fp8: &[u8], v_fp8: &[u8], out: &mut [f32], kv_base: usize, seq_len: usize, n_heads: usize, n_kv_heads: usize, head_dim: usize, k_scale: f32, v_scale: f32) -> i32",
            "tensor_apply_rep_penalty_f32(logits: &mut [f32], vocab_len: usize, recent_tokens: &[i64], n_recent: usize, penalty: f32) -> i32",
            "tensor_sample_top_p_f32(logits: &[f32], vocab_len: usize, temperature: f32, top_k: usize, top_p: f32, u01: f32) -> i64",
            // Native Metal Compute Shader Dispatch (linked ONLY when used)
            "gpu_shader_load(metal_src: &str, kernel_name: &str) -> i64",
            "gpu_dispatch_rgb(shader: i64, uniforms_f32: &[f32], out_rgb: &mut [u8], w: usize, h: usize) -> i32",
            "gpu_shader_free(shader: i64) -> ()",
            "gpu_gfx_live_allocs() -> i64",
        ],
        cli_commands: vec![
            "check",
            "fmt",
            "patch",
            "query",
            "verify",
            "autotune",
            "emit-graph",
            "emit-ir",
            "build",
            "run",
            "qasm",
            "new",
            "test",
            "bindgen",
            "agent-spec",
            "migrate",
            "lift",
            "evolve",
        ],
        gbnf_rules,
        gbnf_lr_cycles,
        gbnf_undefined_refs,
        gbnf_sha256,
        evolution_generation: generation,
        active_capabilities: std::mem::take(&mut active_caps),
    };

    match format {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&spec).expect("serialize AgentSpec")
            );
        }
        OutputFormat::Text => {
            println!("Phase Agent Spec v{}", spec.spec_version);
            println!(
                "  GBNF: {} rules | {} LR cycles | {} undefined refs | sha256={}",
                spec.gbnf_rules,
                spec.gbnf_lr_cycles,
                spec.gbnf_undefined_refs,
                &spec.gbnf_sha256[..16]
            );
            println!(
                "  Evolution: generation={} | active_capabilities={}",
                spec.evolution_generation,
                spec.active_capabilities.len()
            );
            if let Some(dest) = gbnf_out {
                println!("  Wrote GBNF: {}", dest.display());
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{base_agent_spec_attributes, render_compact_agent_spec_json};

    #[test]
    fn compact_agent_spec_json_preserves_rule3c_schema_and_budget() {
        let json = render_compact_agent_spec_json(1241, 0, 0);
        assert!(json.is_ascii(), "compact spec must be pure ASCII");
        assert!(
            json.len() > 500 && json.len() < 3200,
            "compact spec expected in (500, 3200) bytes, got {}",
            json.len()
        );
        let val: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(val["language"], "Phase");
        assert_eq!(val["gbnf_rules"], 1241);
        assert_eq!(val["gbnf_lr_cycles"], 0);
        assert_eq!(val["gbnf_undefined_refs"], 0);
        assert_eq!(val["bison_conflicts"], serde_json::json!([0, 0]));

        // Non-zero cycles / undefined refs must propagate honestly instead of being masked to 0.
        let nonzero = render_compact_agent_spec_json(1241, 2, 3);
        let nval: serde_json::Value = serde_json::from_str(&nonzero).expect("valid JSON");
        assert_eq!(nval["gbnf_lr_cycles"], 2);
        assert_eq!(nval["gbnf_undefined_refs"], 3);
    }

    #[test]
    fn agent_spec_attributes_match_hir_validate_attr_exactly() {
        let spec_names: BTreeSet<String> = base_agent_spec_attributes()
            .into_iter()
            .map(|raw| {
                let no_hash = raw
                    .strip_prefix('#')
                    .expect("agent_spec attribute must start with `#`");
                no_hash
                    .split('(')
                    .next()
                    .expect("attribute name")
                    .to_string()
            })
            .collect();

        let hir_names: BTreeSet<String> = phase_hir::VALID_HIR_ATTRIBUTES
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        assert_eq!(
            spec_names, hir_names,
            "agent_spec attributes drifted from phase_hir::VALID_HIR_ATTRIBUTES"
        );

        // Also verify HIR's validate_attr actually accepts every listed attribute name.
        for name in &spec_names {
            let src = format!("#{name}\nfn dummy() -> i32 {{ 0i32 }}\n");
            let toks = phase_lexer::tokenize(0, &src)
                .unwrap_or_else(|e| panic!("failed to lex `#{name}`: {e:?}"));
            let prog = phase_parser::parse_program(&toks)
                .unwrap_or_else(|e| panic!("failed to parse `#{name}`: {e:?}"));
            if let Err(diags) = phase_hir::check_program(&prog) {
                let bad: Vec<_> = diags
                    .iter()
                    .filter(|d| d.code == "E_INVALID_ATTR")
                    .collect();
                assert!(
                    bad.is_empty(),
                    "HIR rejected documented attribute `#{name}`: {bad:?}"
                );
            }
        }
    }
}
