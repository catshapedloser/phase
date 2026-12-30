//! L2 AI/Edge Tensor Runtime Primitives: IEEE-754 f16, bfloat16, BitNet b1.58 (t2) ternary
//! matvec, numerically stable softmax, and RMSNorm.
//!
//! Designed for zero-dependency execution across native ARM64/x86_64 and WASI-P2 edge targets.

use crate::TensorError;

/// Convert an IEEE-754 binary16 (f16) bit pattern to f32 without platform intrinsics.
#[inline]
pub fn f16_bits_to_f32(bits: u16) -> f32 {
    let sign = ((bits & 0x8000) as u32) << 16;
    let exp = ((bits >> 10) & 0x1f) as u32;
    let mant = (bits & 0x03ff) as u32;

    if exp == 0 {
        if mant == 0 {
            return f32::from_bits(sign);
        }
        // Subnormal f16 -> normalize
        let mut m = mant;
        let mut e: i32 = -14;
        while (m & 0x0400) == 0 {
            m <<= 1;
            e -= 1;
        }
        m &= 0x03ff;
        let f32_exp = ((e + 127) as u32) << 23;
        return f32::from_bits(sign | f32_exp | (m << 13));
    }
    if exp == 0x1f {
        // Inf or NaN
        return f32::from_bits(sign | 0x7f80_0000 | (mant << 13));
    }
    let f32_exp = (exp + 112) << 23;
    f32::from_bits(sign | f32_exp | (mant << 13))
}

/// Convert a bfloat16 (bf16) bit pattern to f32.
#[inline]
pub fn bf16_bits_to_f32(bits: u16) -> f32 {
    f32::from_bits((bits as u32) << 16)
}

/// Decode a slice of IEEE-754 f16 bit patterns into `out`.
pub fn f16_to_f32_slice(src: &[u16], out: &mut [f32]) -> Result<(), TensorError> {
    if src.len() != out.len() {
        return Err(TensorError::new(format!(
            "f16_to_f32_slice length mismatch: src={} out={}",
            src.len(),
            out.len()
        )));
    }
    for (s, d) in src.iter().zip(out.iter_mut()) {
        *d = f16_bits_to_f32(*s);
    }
    Ok(())
}

/// Decode a slice of bfloat16 bit patterns into `out`.
pub fn bf16_to_f32_slice(src: &[u16], out: &mut [f32]) -> Result<(), TensorError> {
    if src.len() != out.len() {
        return Err(TensorError::new(format!(
            "bf16_to_f32_slice length mismatch: src={} out={}",
            src.len(),
            out.len()
        )));
    }
    for (s, d) in src.iter().zip(out.iter_mut()) {
        *d = bf16_bits_to_f32(*s);
    }
    Ok(())
}

/// Pack four ternary weights in {-1, 0, +1} into a single byte (2 bits per weight:
/// 00 -> 0, 01 -> +1, 10 -> -1).
#[inline]
pub fn pack_t2_quad(w0: i8, w1: i8, w2: i8, w3: i8) -> Result<u8, TensorError> {
    let enc = |w: i8| -> Result<u8, TensorError> {
        match w {
            0 => Ok(0b00),
            1 => Ok(0b01),
            -1 => Ok(0b10),
            other => Err(TensorError::new(format!(
                "invalid BitNet t2 weight {other}: expected -1, 0, or +1"
            ))),
        }
    };
    Ok(enc(w0)? | (enc(w1)? << 2) | (enc(w2)? << 4) | (enc(w3)? << 6))
}

/// Zero-multiplier BitNet b1.58 (t2) packed matrix-vector multiply:
/// `out[r] = scale * sum_c (w_t2[r, c] * x[c])` where each byte holds 4 ternary weights.
pub fn bitnet_t2_matvec_f32(
    packed_weights: &[u8],
    x: &[f32],
    out: &mut [f32],
    rows: usize,
    cols: usize,
    scale: f32,
) -> Result<(), TensorError> {
    if rows == 0 || cols == 0 {
        return Err(TensorError::new("bitnet_t2_matvec_f32 requires rows > 0 and cols > 0"));
    }
    if x.len() != cols || out.len() != rows {
        return Err(TensorError::new(format!(
            "bitnet_t2_matvec_f32 shape mismatch: x={} (expected {cols}), out={} (expected {rows})",
            x.len(),
            out.len()
        )));
    }
    let bytes_per_row = cols.div_ceil(4);
    if packed_weights.len() != rows * bytes_per_row {
        return Err(TensorError::new(format!(
            "bitnet_t2_matvec_f32 packed_weights len {} != expected {}",
            packed_weights.len(),
            rows * bytes_per_row
        )));
    }

    for r in 0..rows {
        let row_bytes = &packed_weights[r * bytes_per_row..(r + 1) * bytes_per_row];
        let mut acc: f32 = 0.0;
        let mut c: usize = 0;
        for &byte in row_bytes {
            let mut b = byte;
            for _ in 0..4 {
                if c >= cols {
                    break;
                }
                match b & 0b11 {
                    0b01 => acc += x[c],
                    0b10 => acc -= x[c],
                    _ => {}
                }
                b >>= 2;
                c += 1;
            }
        }
        out[r] = acc * scale;
    }
    Ok(())
}

/// Numerically stable in-place softmax over an f32 slice.
pub fn softmax_f32_inplace(buf: &mut [f32]) -> Result<(), TensorError> {
    if buf.is_empty() {
        return Err(TensorError::new("softmax_f32_inplace requires non-empty slice"));
    }
    let max_val = buf.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let mut sum = 0.0f32;
    for v in buf.iter_mut() {
        *v = (*v - max_val).exp();
        sum += *v;
    }
    let inv = 1.0f32 / sum;
    for v in buf.iter_mut() {
        *v *= inv;
    }
    Ok(())
}

/// Pre-norm RMSNorm: `out[i] = x[i] * weight[i] / sqrt(mean(x^2) + eps)`.
pub fn rmsnorm_f32(
    x: &[f32],
    weight: &[f32],
    out: &mut [f32],
    eps: f32,
) -> Result<(), TensorError> {
    if x.is_empty() || x.len() != weight.len() || x.len() != out.len() {
        return Err(TensorError::new("rmsnorm_f32 requires non-empty equal-length slices"));
    }
    if !(eps > 0.0) {
        return Err(TensorError::new("rmsnorm_f32 requires eps > 0"));
    }
    let mean_sq = x.iter().map(|&v| v * v).sum::<f32>() / (x.len() as f32);
    let inv_rms = 1.0f32 / (mean_sq + eps).sqrt();
    for i in 0..x.len() {
        out[i] = x[i] * inv_rms * weight[i];
    }
    Ok(())
}


/// Convert an OCP FP8 E4M3FN bit pattern (1 sign, 4-bit exponent bias=7, 3-bit mantissa) to f32.
/// E4M3FN has no infinities; 0x7F and 0xFF represent NaN, and max finite magnitude is 448.0.
#[inline]
pub fn fp8_e4m3_bits_to_f32(bits: u8) -> f32 {
    let sign = if (bits & 0x80) != 0 { -1.0f32 } else { 1.0f32 };
    let exp = (bits >> 3) & 0x0f;
    let mant = bits & 0x07;
    if exp == 0x0f && mant == 0x07 {
        return f32::NAN;
    }
    if exp == 0 {
        // Subnormal: (-1)^s * 2^(-6) * (mant / 8) = (-1)^s * mant * 2^(-9)
        return sign * (mant as f32) * (1.0f32 / 512.0f32);
    }
    // Normal: (-1)^s * 2^(exp - 7) * (1 + mant / 8)
    let scale = 2.0f32.powi((exp as i32) - 7);
    sign * scale * (1.0f32 + (mant as f32) * 0.125f32)
}

/// Decode a slice of OCP FP8 E4M3FN bit patterns into `out`.
pub fn fp8_e4m3_to_f32_slice(src: &[u8], out: &mut [f32]) -> Result<(), TensorError> {
    if src.len() != out.len() {
        return Err(TensorError::new(format!(
            "fp8_e4m3_to_f32_slice length mismatch: src={} out={}",
            src.len(),
            out.len()
        )));
    }
    for (s, d) in src.iter().zip(out.iter_mut()) {
        *d = fp8_e4m3_bits_to_f32(*s);
    }
    Ok(())
}

/// Apply norm-preserving Rotary Position Embedding (RoPE) in-place to an even-length head vector.
pub fn rope_apply_f32_inplace(
    vec: &mut [f32],
    pos: usize,
    theta_base: f32,
) -> Result<(), TensorError> {
    let d = vec.len();
    if d == 0 || (d & 1) != 0 {
        return Err(TensorError::new(format!(
            "rope_apply_f32_inplace requires non-empty even head_dim, got {}",
            d
        )));
    }
    if !(theta_base > 0.0 && theta_base.is_finite()) {
        return Err(TensorError::new(format!(
            "rope_apply_f32_inplace requires finite theta_base > 0, got {}",
            theta_base
        )));
    }
    let half = d / 2;
    let pos_f = pos as f32;
    for i in 0..half {
        let freq = theta_base.powf(-((2 * i) as f32) / (d as f32));
        let angle = pos_f * freq;
        let (s, c) = angle.sin_cos();
        let x0 = vec[2 * i];
        let x1 = vec[2 * i + 1];
        vec[2 * i] = x0 * c - x1 * s;
        vec[2 * i + 1] = x0 * s + x1 * c;
    }
    Ok(())
}

/// Fused SwiGLU MLP activation: `out[i] = silu(gate[i]) * up[i]`.
pub fn swiglu_f32(gate: &[f32], up: &[f32], out: &mut [f32]) -> Result<(), TensorError> {
    if gate.len() != up.len() || gate.len() != out.len() {
        return Err(TensorError::new(format!(
            "swiglu_f32 length mismatch: gate={} up={} out={}",
            gate.len(),
            up.len(),
            out.len()
        )));
    }
    for i in 0..gate.len() {
        let g = gate[i];
        let silu = g / (1.0f32 + (-g).exp());
        out[i] = silu * up[i];
    }
    Ok(())
}

/// Numerically stable O(1)-extra-memory online-softmax FlashAttention for a single head.
/// Shapes: `q: [seq_q, head_dim]`, `k: [seq_kv, head_dim]`, `v: [seq_kv, head_dim]`,
/// `out: [seq_q, head_dim]`.
pub fn flash_attn_online_f32(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    out: &mut [f32],
    seq_q: usize,
    seq_kv: usize,
    head_dim: usize,
    causal: bool,
) -> Result<(), TensorError> {
    if seq_q == 0 || seq_kv == 0 || head_dim == 0 {
        return Err(TensorError::new(
            "flash_attn_online_f32 requires non-zero seq_q, seq_kv, head_dim",
        ));
    }
    if q.len() != seq_q * head_dim
        || out.len() != seq_q * head_dim
        || k.len() != seq_kv * head_dim
        || v.len() != seq_kv * head_dim
    {
        return Err(TensorError::new("flash_attn_online_f32 slice length mismatch"));
    }
    let inv_sqrt_d = 1.0f32 / (head_dim as f32).sqrt();
    for qi in 0..seq_q {
        let q_row = &q[qi * head_dim..(qi + 1) * head_dim];
        let out_row = &mut out[qi * head_dim..(qi + 1) * head_dim];
        for x in out_row.iter_mut() {
            *x = 0.0;
        }
        let kv_limit = if causal { (qi + 1).min(seq_kv) } else { seq_kv };
        let mut m = f32::NEG_INFINITY;
        let mut l = 0.0f32;
        for ki in 0..kv_limit {
            let k_row = &k[ki * head_dim..(ki + 1) * head_dim];
            let v_row = &v[ki * head_dim..(ki + 1) * head_dim];
            let mut dot = 0.0f32;
            for d in 0..head_dim {
                dot += q_row[d] * k_row[d];
            }
            let score = dot * inv_sqrt_d;
            let m_new = m.max(score);
            let alpha = if m.is_finite() { (m - m_new).exp() } else { 0.0f32 };
            let p = (score - m_new).exp();
            l = l * alpha + p;
            for d in 0..head_dim {
                out_row[d] = out_row[d] * alpha + p * v_row[d];
            }
            m = m_new;
        }
        let inv_l = if l > 0.0 { 1.0f32 / l } else { 0.0f32 };
        for d in 0..head_dim {
            out_row[d] *= inv_l;
        }
    }
    Ok(())
}

/// Per-token symmetric int8 KV-cache quantization (4x memory compression vs f32).
/// Returns the positive scale factor `max_abs / 127.0` (or `1.0` for all-zero slices).
pub fn kv_quant_i8_symmetric(src: &[f32], out_q: &mut [i8]) -> Result<f32, TensorError> {
    if src.is_empty() {
        return Err(TensorError::new("kv_quant_i8_symmetric: empty input"));
    }
    if src.len() != out_q.len() {
        return Err(TensorError::new("kv_quant_i8_symmetric: length mismatch"));
    }
    let mut max_abs = 0.0f32;
    for &v in src {
        if !v.is_finite() {
            return Err(TensorError::new("kv_quant_i8_symmetric: non-finite value"));
        }
        let a = v.abs();
        if a > max_abs {
            max_abs = a;
        }
    }
    let scale = if max_abs == 0.0 { 1.0f32 } else { max_abs / 127.0f32 };
    let inv_scale = 1.0f32 / scale;
    for (o, &v) in out_q.iter_mut().zip(src.iter()) {
        let q = (v * inv_scale).round().clamp(-127.0, 127.0) as i8;
        *o = q;
    }
    Ok(scale)
}

/// Per-token symmetric int8 KV-cache dequantization back to f32.
pub fn kv_dequant_i8_symmetric(src_q: &[i8], scale: f32, out: &mut [f32]) -> Result<(), TensorError> {
    if src_q.len() != out.len() {
        return Err(TensorError::new("kv_dequant_i8_symmetric: length mismatch"));
    }
    if !scale.is_finite() || scale <= 0.0 {
        return Err(TensorError::new("kv_dequant_i8_symmetric: scale must be finite and > 0"));
    }
    for (o, &q) in out.iter_mut().zip(src_q.iter()) {
        *o = (q as f32) * scale;
    }
    Ok(())
}

/// Batched BitNet b1.58 ternary {-1, 0, +1} GEMM: `out_batch[b] = W_t2 * x_batch[b]`.
pub fn bitnet_t2_gemm_f32(
    w_packed: &[u8],
    x_batch: &[f32],
    out_batch: &mut [f32],
    batch: usize,
    rows: usize,
    cols: usize,
    scale: f32,
) -> Result<(), TensorError> {
    if batch == 0 || rows == 0 || cols == 0 {
        return Err(TensorError::new("bitnet_t2_gemm_f32: zero dimension"));
    }
    if x_batch.len() != batch * cols {
        return Err(TensorError::new("bitnet_t2_gemm_f32: x_batch length mismatch"));
    }
    if out_batch.len() != batch * rows {
        return Err(TensorError::new("bitnet_t2_gemm_f32: out_batch length mismatch"));
    }
    for b in 0..batch {
        let x = &x_batch[b * cols..(b + 1) * cols];
        let out = &mut out_batch[b * rows..(b + 1) * rows];
        bitnet_t2_matvec_f32(w_packed, x, out, rows, cols, scale)?;
    }
    Ok(())
}

/// Overflow-safe Top-2 Mixture-of-Experts (MoE) router returning `(idx0, w0, idx1, w1)`
/// with `w0 + w1 == 1.0` and `w0 >= w1`.
pub fn moe_topk2_route_f32(logits: &[f32]) -> Result<(usize, f32, usize, f32), TensorError> {
    if logits.len() < 2 {
        return Err(TensorError::new("moe_topk2_route_f32: requires at least 2 experts"));
    }
    for &v in logits {
        if !v.is_finite() {
            return Err(TensorError::new("moe_topk2_route_f32: non-finite logit"));
        }
    }
    let mut best0 = 0usize;
    let mut best1 = 1usize;
    if logits[1] > logits[0] {
        best0 = 1;
        best1 = 0;
    }
    for (i, &v) in logits.iter().enumerate().skip(2) {
        if v > logits[best0] {
            best1 = best0;
            best0 = i;
        } else if v > logits[best1] {
            best1 = i;
        }
    }
    let diff = (logits[best1] - logits[best0]).max(-80.0);
    let e1 = diff.exp();
    let inv = 1.0f32 / (1.0f32 + e1);
    let w0 = inv;
    let w1 = e1 * inv;
    Ok((best0, w0, best1, w1))
}

/// Symmetric 4-bit group quantization (Q4_0-style, 2 weights packed per byte).
/// Maps each group of `group_size` f32 values to signed integers in `[-7, 7]`
/// stored as biased unsigned nibbles `[1, 15]` (low nibble = even index, high = odd).
/// Delivers ~7.1x-8.0x memory compression for edge/WASM and mobile LLM weights.
pub fn quant_int4_group_symmetric(
    src: &[f32],
    out_packed: &mut [u8],
    scales: &mut [f32],
    group_size: usize,
) -> Result<(), String> {
    if group_size == 0 || (group_size & 1) != 0 {
        return Err("quant_int4_group_symmetric: group_size must be a positive even integer".into());
    }
    if src.is_empty() || src.len() % group_size != 0 {
        return Err("quant_int4_group_symmetric: src length must be a positive multiple of group_size".into());
    }
    let n_groups = src.len() / group_size;
    if out_packed.len() < src.len() / 2 {
        return Err("quant_int4_group_symmetric: out_packed buffer too short".into());
    }
    if scales.len() < n_groups {
        return Err("quant_int4_group_symmetric: scales buffer too short".into());
    }
    for g in 0..n_groups {
        let base = g * group_size;
        let mut amax = 0.0f32;
        for i in 0..group_size {
            let v = src[base + i];
            if !v.is_finite() {
                return Err("quant_int4_group_symmetric: non-finite input".into());
            }
            let a = v.abs();
            if a > amax {
                amax = a;
            }
        }
        let scale = if amax == 0.0 { 1.0f32 } else { amax / 7.0f32 };
        let inv_scale = 1.0f32 / scale;
        scales[g] = scale;
        let mut i = 0usize;
        while i < group_size {
            let q0 = (src[base + i] * inv_scale).round().clamp(-7.0, 7.0) as i32;
            let q1 = (src[base + i + 1] * inv_scale).round().clamp(-7.0, 7.0) as i32;
            let u0 = (q0 + 8) as u8;
            let u1 = (q1 + 8) as u8;
            out_packed[(base + i) / 2] = (u0 & 0x0F) | ((u1 & 0x0F) << 4);
            i += 2;
        }
    }
    Ok(())
}

/// Dequantize symmetric 4-bit group-quantized weights back into `f32`.
pub fn dequant_int4_group_symmetric(
    packed: &[u8],
    scales: &[f32],
    out: &mut [f32],
    group_size: usize,
) -> Result<(), String> {
    if group_size == 0 || (group_size & 1) != 0 {
        return Err("dequant_int4_group_symmetric: group_size must be a positive even integer".into());
    }
    if out.is_empty() || out.len() % group_size != 0 {
        return Err("dequant_int4_group_symmetric: out length must be a positive multiple of group_size".into());
    }
    let n_groups = out.len() / group_size;
    if packed.len() < out.len() / 2 || scales.len() < n_groups {
        return Err("dequant_int4_group_symmetric: packed or scales buffer too short".into());
    }
    for g in 0..n_groups {
        let scale = scales[g];
        if !scale.is_finite() || scale <= 0.0 {
            return Err("dequant_int4_group_symmetric: scale must be finite and > 0".into());
        }
        let base = g * group_size;
        let mut i = 0usize;
        while i < group_size {
            let byte = packed[(base + i) / 2];
            let q0 = ((byte & 0x0F) as i32) - 8;
            let q1 = (((byte >> 4) & 0x0F) as i32) - 8;
            out[base + i] = (q0 as f32) * scale;
            out[base + i + 1] = (q1 as f32) * scale;
            i += 2;
        }
    }
    Ok(())
}

/// Fused zero-expansion 4-bit group-quantized matrix-vector multiply:
/// `out[r] = sum_{g} scales[r*g_per_row + g] * sum_{k in g} q_w[r, k] * x[k]`.
pub fn int4_group_matvec_f32(
    packed_w: &[u8],
    scales: &[f32],
    x: &[f32],
    out: &mut [f32],
    rows: usize,
    cols: usize,
    group_size: usize,
) -> Result<(), String> {
    if rows == 0 || cols == 0 || group_size == 0 || (group_size & 1) != 0 || cols % group_size != 0 {
        return Err("int4_group_matvec_f32: invalid matrix or group dimensions".into());
    }
    let groups_per_row = cols / group_size;
    let bytes_per_row = cols / 2;
    if packed_w.len() < rows * bytes_per_row
        || scales.len() < rows * groups_per_row
        || x.len() < cols
        || out.len() < rows
    {
        return Err("int4_group_matvec_f32: buffer too short".into());
    }
    for r in 0..rows {
        let mut acc = 0.0f32;
        let row_byte_base = r * bytes_per_row;
        let row_scale_base = r * groups_per_row;
        for g in 0..groups_per_row {
            let scale = scales[row_scale_base + g];
            if !scale.is_finite() {
                return Err("int4_group_matvec_f32: non-finite scale".into());
            }
            let col_base = g * group_size;
            let mut g_acc = 0.0f32;
            let mut i = 0usize;
            while i < group_size {
                let byte = packed_w[row_byte_base + (col_base + i) / 2];
                let q0 = (((byte & 0x0F) as i32) - 8) as f32;
                let q1 = ((((byte >> 4) & 0x0F) as i32) - 8) as f32;
                g_acc += q0 * x[col_base + i] + q1 * x[col_base + i + 1];
                i += 2;
            }
            acc += g_acc * scale;
        }
        out[r] = acc;
    }
    Ok(())
}

/// Overflow-safe Grouped-Query Attention (GQA) scaled dot-product softmax scores.
/// `q`: `[n_heads, head_dim]`, `k_cache`: `[n_kv_heads, seq_len, head_dim]`,
/// `out_probs`: `[n_heads, seq_len]` (each head's row sums to 1.0).
pub fn gqa_attention_scores_f32(
    q: &[f32],
    k_cache: &[f32],
    out_probs: &mut [f32],
    n_heads: usize,
    n_kv_heads: usize,
    seq_len: usize,
    head_dim: usize,
) -> Result<(), String> {
    if n_heads == 0 || n_kv_heads == 0 || seq_len == 0 || head_dim == 0 || n_heads % n_kv_heads != 0 {
        return Err("gqa_attention_scores_f32: invalid GQA dimensions".into());
    }
    if q.len() < n_heads * head_dim
        || k_cache.len() < n_kv_heads * seq_len * head_dim
        || out_probs.len() < n_heads * seq_len
    {
        return Err("gqa_attention_scores_f32: buffer too short".into());
    }
    let group_ratio = n_heads / n_kv_heads;
    let inv_sqrt_d = 1.0f32 / (head_dim as f32).sqrt();
    for h in 0..n_heads {
        let kv_h = h / group_ratio;
        let q_off = h * head_dim;
        let kv_base = kv_h * seq_len * head_dim;
        let out_off = h * seq_len;
        let mut max_score = f32::NEG_INFINITY;
        for t in 0..seq_len {
            let k_off = kv_base + t * head_dim;
            let mut dot = 0.0f32;
            for d in 0..head_dim {
                dot += q[q_off + d] * k_cache[k_off + d];
            }
            let s = dot * inv_sqrt_d;
            if !s.is_finite() {
                return Err("gqa_attention_scores_f32: non-finite attention score".into());
            }
            out_probs[out_off + t] = s;
            if s > max_score {
                max_score = s;
            }
        }
        let mut denom = 0.0f32;
        for t in 0..seq_len {
            let e = (out_probs[out_off + t] - max_score).exp();
            out_probs[out_off + t] = e;
            denom += e;
        }
        let inv_denom = 1.0f32 / denom;
        for t in 0..seq_len {
            out_probs[out_off + t] *= inv_denom;
        }
    }
    Ok(())
}


/// Encode a finite `f32` value into OCP FP8 E4M3FN bits (bias 7, max +/-448.0, no Inf).
#[inline]
pub fn f32_to_fp8_e4m3_bits(val: f32) -> u8 {
    if val.is_nan() {
        return 0x7F;
    }
    let sign: u8 = if val.is_sign_negative() { 0x80 } else { 0x00 };
    let abs_v = val.abs();
    if abs_v == 0.0 {
        return sign;
    }
    if abs_v >= 448.0 {
        return sign | 0x7E;
    }
    let mut best_code: u8 = 0;
    let mut best_err = abs_v;
    for code in 1u8..=0x7Eu8 {
        let cand = fp8_e4m3_bits_to_f32(code);
        let err = (abs_v - cand).abs();
        if err < best_err {
            best_err = err;
            best_code = code;
        }
    }
    sign | best_code
}

/// Block-scaled OCP FP8 E4M3FN group quantization (4x KV/weight compression vs f32).
pub fn quant_fp8_e4m3_group_f32(
    src: &[f32],
    out_codes: &mut [u8],
    out_scales: &mut [f32],
    group_size: usize,
) -> Result<(), TensorError> {
    if group_size == 0 || src.len() % group_size != 0 {
        return Err(TensorError::new("quant_fp8_e4m3_group_f32: src.len() must be a multiple of non-zero group_size"));
    }
    if out_codes.len() != src.len() {
        return Err(TensorError::new("quant_fp8_e4m3_group_f32: out_codes length mismatch"));
    }
    let num_groups = src.len() / group_size;
    if out_scales.len() != num_groups {
        return Err(TensorError::new("quant_fp8_e4m3_group_f32: out_scales length mismatch"));
    }
    for &v in src {
        if !v.is_finite() {
            return Err(TensorError::new("quant_fp8_e4m3_group_f32: non-finite input"));
        }
    }
    for g in 0..num_groups {
        let base = g * group_size;
        let mut max_abs = 0.0f32;
        for i in 0..group_size {
            let a = src[base + i].abs();
            if a > max_abs {
                max_abs = a;
            }
        }
        let scale = if max_abs > 0.0 { max_abs / 448.0 } else { 1.0 };
        out_scales[g] = scale;
        let inv_scale = 1.0 / scale;
        for i in 0..group_size {
            out_codes[base + i] = f32_to_fp8_e4m3_bits(src[base + i] * inv_scale);
        }
    }
    Ok(())
}

/// Block-scaled OCP FP8 E4M3FN group dequantization back to `f32`.
pub fn dequant_fp8_e4m3_group_f32(
    codes: &[u8],
    scales: &[f32],
    out: &mut [f32],
    group_size: usize,
) -> Result<(), TensorError> {
    if group_size == 0 || codes.len() % group_size != 0 {
        return Err(TensorError::new("dequant_fp8_e4m3_group_f32: codes.len() must be a multiple of non-zero group_size"));
    }
    if out.len() != codes.len() {
        return Err(TensorError::new("dequant_fp8_e4m3_group_f32: out length mismatch"));
    }
    let num_groups = codes.len() / group_size;
    if scales.len() != num_groups {
        return Err(TensorError::new("dequant_fp8_e4m3_group_f32: scales length mismatch"));
    }
    for g in 0..num_groups {
        let s = scales[g];
        if !s.is_finite() {
            return Err(TensorError::new("dequant_fp8_e4m3_group_f32: non-finite scale"));
        }
        let base = g * group_size;
        for i in 0..group_size {
            out[base + i] = fp8_e4m3_bits_to_f32(codes[base + i]) * s;
        }
    }
    Ok(())
}

/// Mamba-2 / Hybrid SSM O(1)-state selective linear recurrence scan with residual skip.
/// Layout: `u`, `out`: `[seq_len]`; `decay_a`, `b_proj`, `c_proj`: `[seq_len * d_state]`; `skip_d`: `[1]`.
pub fn ssm_selective_scan_f32(
    u: &[f32],
    decay_a: &[f32],
    b_proj: &[f32],
    c_proj: &[f32],
    skip_d: f32,
    out: &mut [f32],
    seq_len: usize,
    d_state: usize,
) -> Result<(), TensorError> {
    if seq_len == 0 || d_state == 0 {
        return Err(TensorError::new("ssm_selective_scan_f32: seq_len and d_state must be > 0"));
    }
    let expected = seq_len.checked_mul(d_state).ok_or_else(|| TensorError::new("ssm_selective_scan_f32: size overflow"))?;
    if u.len() != seq_len || out.len() != seq_len || decay_a.len() != expected || b_proj.len() != expected || c_proj.len() != expected {
        return Err(TensorError::new("ssm_selective_scan_f32: slice length mismatch"));
    }
    if !skip_d.is_finite() {
        return Err(TensorError::new("ssm_selective_scan_f32: non-finite skip_d"));
    }
    let mut state = vec![0.0f32; d_state];
    for t in 0..seq_len {
        let ut = u[t];
        if !ut.is_finite() {
            return Err(TensorError::new("ssm_selective_scan_f32: non-finite input u"));
        }
        let base = t * d_state;
        let mut yt = skip_d * ut;
        for s in 0..d_state {
            let a = decay_a[base + s];
            let b = b_proj[base + s];
            let c = c_proj[base + s];
            if !a.is_finite() || !b.is_finite() || !c.is_finite() {
                return Err(TensorError::new("ssm_selective_scan_f32: non-finite recurrence parameter"));
            }
            let a_clamped = a.clamp(0.0, 1.0);
            let h_next = a_clamped * state[s] + b * ut;
            state[s] = h_next;
            yt += c * h_next;
        }
        out[t] = yt;
    }
    Ok(())
}

/// DeepSeek-style Multi-Head Latent Attention (MLA) low-rank KV compression projection:
/// `out_c[t, l] = sum_k x[t, k] * w_dkv[l, k]` for `x: [seq_len, d_model]`, `w_dkv: [d_latent, d_model]`.
pub fn mla_compress_kv_f32(
    x: &[f32],
    w_dkv: &[f32],
    out_c: &mut [f32],
    seq_len: usize,
    d_model: usize,
    d_latent: usize,
) -> Result<(), TensorError> {
    if seq_len == 0 || d_model == 0 || d_latent == 0 {
        return Err(TensorError::new("mla_compress_kv_f32: dimensions must be > 0"));
    }
    if x.len() != seq_len * d_model || w_dkv.len() != d_latent * d_model || out_c.len() != seq_len * d_latent {
        return Err(TensorError::new("mla_compress_kv_f32: slice length mismatch"));
    }
    for t in 0..seq_len {
        let x_row = &x[t * d_model..(t + 1) * d_model];
        for l in 0..d_latent {
            let w_row = &w_dkv[l * d_model..(l + 1) * d_model];
            let mut acc = 0.0f32;
            for k in 0..d_model {
                acc += x_row[k] * w_row[k];
            }
            if !acc.is_finite() {
                return Err(TensorError::new("mla_compress_kv_f32: non-finite projection output"));
            }
            out_c[t * d_latent + l] = acc;
        }
    }
    Ok(())
}

/// Multi-Head Latent Attention (MLA) low-rank KV decompression:
/// projects compressed latent `c_kv` (`seq_len x d_latent`) into key and value
/// tensors `out_k` and `out_v` (`seq_len x d_kv`) via `w_uk` and `w_uv`
/// (`d_kv x d_latent` row-major).
pub fn mla_decompress_kv_f32(
    c_kv: &[f32],
    w_uk: &[f32],
    w_uv: &[f32],
    out_k: &mut [f32],
    out_v: &mut [f32],
    seq_len: usize,
    d_latent: usize,
    d_kv: usize,
) -> Result<(), TensorError> {
    if seq_len == 0 || d_latent == 0 || d_kv == 0 {
        return Err(TensorError::new("mla_decompress_kv_f32: dimensions must be > 0"));
    }
    let c_len = seq_len.checked_mul(d_latent).ok_or_else(|| TensorError::new("mla_decompress_kv_f32: overflow"))?;
    let w_len = d_kv.checked_mul(d_latent).ok_or_else(|| TensorError::new("mla_decompress_kv_f32: overflow"))?;
    let o_len = seq_len.checked_mul(d_kv).ok_or_else(|| TensorError::new("mla_decompress_kv_f32: overflow"))?;
    if c_kv.len() != c_len || w_uk.len() != w_len || w_uv.len() != w_len || out_k.len() != o_len || out_v.len() != o_len {
        return Err(TensorError::new("mla_decompress_kv_f32: slice length mismatch"));
    }
    if c_kv.iter().any(|v| !v.is_finite()) || w_uk.iter().any(|v| !v.is_finite()) || w_uv.iter().any(|v| !v.is_finite()) {
        return Err(TensorError::new("mla_decompress_kv_f32: non-finite input"));
    }
    for t in 0..seq_len {
        let c_row = &c_kv[t * d_latent..(t + 1) * d_latent];
        let k_row = &mut out_k[t * d_kv..(t + 1) * d_kv];
        let v_row = &mut out_v[t * d_kv..(t + 1) * d_kv];
        for j in 0..d_kv {
            let wk = &w_uk[j * d_latent..(j + 1) * d_latent];
            let wv = &w_uv[j * d_latent..(j + 1) * d_latent];
            let mut acc_k = 0.0f32;
            let mut acc_v = 0.0f32;
            for l in 0..d_latent {
                let cv = c_row[l];
                acc_k += cv * wk[l];
                acc_v += cv * wv[l];
            }
            k_row[j] = acc_k;
            v_row[j] = acc_v;
        }
    }
    Ok(())
}

/// Fused zero-expansion OCP FP8 E4M3FN group-quantized matrix-vector multiply:
/// computes `out[r] = sum_c dequant(w_codes[r, c], w_scales[r, c / group_size]) * x[c]`
/// without materializing an f32 weight matrix (4x bandwidth savings for edge/WASM).
pub fn fp8_e4m3_group_matvec_f32(
    w_codes: &[u8],
    w_scales: &[f32],
    x: &[f32],
    out: &mut [f32],
    rows: usize,
    cols: usize,
    group_size: usize,
) -> Result<(), TensorError> {
    if rows == 0 || cols == 0 || group_size == 0 || cols % group_size != 0 {
        return Err(TensorError::new("fp8_e4m3_group_matvec_f32: invalid dimensions or group_size"));
    }
    let groups_per_row = cols / group_size;
    let total_w = rows.checked_mul(cols).ok_or_else(|| TensorError::new("fp8_e4m3_group_matvec_f32: overflow"))?;
    let total_s = rows.checked_mul(groups_per_row).ok_or_else(|| TensorError::new("fp8_e4m3_group_matvec_f32: overflow"))?;
    if w_codes.len() != total_w || w_scales.len() != total_s || x.len() != cols || out.len() != rows {
        return Err(TensorError::new("fp8_e4m3_group_matvec_f32: slice length mismatch"));
    }
    if x.iter().any(|v| !v.is_finite()) || w_scales.iter().any(|v| !v.is_finite()) {
        return Err(TensorError::new("fp8_e4m3_group_matvec_f32: non-finite input"));
    }
    for r in 0..rows {
        let mut acc = 0.0f32;
        let row_base = r * cols;
        let scale_base = r * groups_per_row;
        for g in 0..groups_per_row {
            let s = w_scales[scale_base + g];
            let c_start = g * group_size;
            let mut g_acc = 0.0f32;
            for k in 0..group_size {
                let c = c_start + k;
                g_acc += fp8_e4m3_bits_to_f32(w_codes[row_base + c]) * x[c];
            }
            acc += g_acc * s;
        }
        out[r] = acc;
    }
    Ok(())
}

/// Norm-preserving 2D axial Rotary Position Embeddings (RoPE) for vision/UI
/// patch grids (`grid_h x grid_w`, `head_dim % 4 == 0`): rotates the first half
/// of channels by row coordinate `y` and the second half by column coordinate `x`.
pub fn rope_2d_axial_f32_inplace(
    buf: &mut [f32],
    grid_h: usize,
    grid_w: usize,
    head_dim: usize,
    base: f32,
) -> Result<(), TensorError> {
    if grid_h == 0 || grid_w == 0 || head_dim == 0 || head_dim % 4 != 0 || !base.is_finite() || base <= 1.0 {
        return Err(TensorError::new("rope_2d_axial_f32_inplace: invalid grid, head_dim (% 4), or base"));
    }
    let expected = grid_h
        .checked_mul(grid_w)
        .and_then(|n| n.checked_mul(head_dim))
        .ok_or_else(|| TensorError::new("rope_2d_axial_f32_inplace: overflow"))?;
    if buf.len() != expected {
        return Err(TensorError::new("rope_2d_axial_f32_inplace: buffer length mismatch"));
    }
    if buf.iter().any(|v| !v.is_finite()) {
        return Err(TensorError::new("rope_2d_axial_f32_inplace: non-finite input"));
    }
    let half = head_dim / 2;
    let pairs_per_axis = half / 2;
    for y in 0..grid_h {
        for x in 0..grid_w {
            let base_idx = (y * grid_w + x) * head_dim;
            let tok = &mut buf[base_idx..base_idx + head_dim];
            for p in 0..pairs_per_axis {
                let exp = -(2.0 * (p as f32)) / (half as f32);
                let inv_freq = base.powf(exp);
                // Y-axis rotation on [0..half)
                let ay = (y as f32) * inv_freq;
                let (sy, cy) = ay.sin_cos();
                let y0 = tok[2 * p];
                let y1 = tok[2 * p + 1];
                tok[2 * p] = y0 * cy - y1 * sy;
                tok[2 * p + 1] = y0 * sy + y1 * cy;
                // X-axis rotation on [half..head_dim)
                let ax = (x as f32) * inv_freq;
                let (sx, cx) = ax.sin_cos();
                let x0 = tok[half + 2 * p];
                let x1 = tok[half + 2 * p + 1];
                tok[half + 2 * p] = x0 * cx - x1 * sx;
                tok[half + 2 * p + 1] = x0 * sx + x1 * cx;
            }
        }
    }
    Ok(())
}

/// Numerically stable tanh-approximated GELU activation (`0.5 * x * (1 + tanh(sqrt(2/pi) * (x + 0.044715 * x^3)))`).
pub fn gelu_tanh_f32(src: &[f32], out: &mut [f32]) -> Result<(), TensorError> {
    if src.len() != out.len() {
        return Err(TensorError::new("gelu_tanh_f32: slice length mismatch"));
    }
    if src.iter().any(|v| !v.is_finite()) {
        return Err(TensorError::new("gelu_tanh_f32: non-finite input"));
    }
    const SQRT_2_OVER_PI: f32 = 0.7978845608f32;
    for (i, &x) in src.iter().enumerate() {
        let inner = SQRT_2_OVER_PI * (x + 0.044715f32 * x * x * x);
        out[i] = 0.5f32 * x * (1.0f32 + inner.tanh());
    }
    Ok(())
}

/// Exact Leviathan/Chen speculative decoding token acceptance verification.
/// Given `k` drafted token probabilities `draft_probs`, corresponding target model
/// probabilities `target_probs`, and uniform draws `uniforms` in `[0, 1]`, returns the
/// number of consecutively accepted draft tokens in `0..=k`.
pub fn speculative_verify_accept_f32(
    draft_probs: &[f32],
    target_probs: &[f32],
    uniforms: &[f32],
) -> Result<usize, TensorError> {
    let k = draft_probs.len();
    if k == 0 || target_probs.len() != k || uniforms.len() != k {
        return Err(TensorError::new(
            "speculative_verify_accept_f32: non-empty equal-length slices required",
        ));
    }
    for i in 0..k {
        let p = draft_probs[i];
        let q = target_probs[i];
        let u = uniforms[i];
        if !p.is_finite() || !q.is_finite() || !u.is_finite() {
            return Err(TensorError::new("speculative_verify_accept_f32: non-finite input"));
        }
        if p <= 0.0 || q < 0.0 || !(0.0..=1.0).contains(&u) {
            return Err(TensorError::new("speculative_verify_accept_f32: invalid probability or uniform"));
        }
        let accept_prob = (q / p).min(1.0);
        if u > accept_prob {
            return Ok(i);
        }
    }
    Ok(k)
}

/// Fused temperature scaling + numerically stable softmax + top-k & nucleus top-p
/// probability mass truncation and renormalization for edge/web LLM sampling APIs.
/// Returns the number of surviving non-zero probability tokens.
pub fn topk_topp_nucleus_filter_f32(
    logits: &[f32],
    temp: f32,
    top_k: usize,
    top_p: f32,
    out_probs: &mut [f32],
) -> Result<usize, TensorError> {
    let n = logits.len();
    if n == 0 || out_probs.len() != n {
        return Err(TensorError::new("topk_topp_nucleus_filter_f32: empty or mismatched slice"));
    }
    if !temp.is_finite() || temp <= 0.0 || !top_p.is_finite() || top_p <= 0.0 || top_p > 1.0 {
        return Err(TensorError::new("topk_topp_nucleus_filter_f32: invalid temp or top_p"));
    }
    let mut max_v = f32::NEG_INFINITY;
    for &x in logits {
        if !x.is_finite() {
            return Err(TensorError::new("topk_topp_nucleus_filter_f32: non-finite logit"));
        }
        let scaled = x / temp;
        if scaled > max_v {
            max_v = scaled;
        }
    }
    let mut sum = 0.0f64;
    let mut pairs: Vec<(usize, f32)> = Vec::with_capacity(n);
    for (i, &x) in logits.iter().enumerate() {
        let e = ((x / temp - max_v) as f64).exp();
        sum += e;
        pairs.push((i, e as f32));
    }
    let inv_sum = (1.0 / sum) as f32;
    for p in &mut pairs {
        p.1 *= inv_sum;
    }
    pairs.sort_by(|a, b| b.1.total_cmp(&a.1));

    let k_cap = if top_k == 0 || top_k > n { n } else { top_k };
    out_probs.fill(0.0);
    let mut cum = 0.0f64;
    let mut kept = 0usize;
    for &(idx, prob) in pairs.iter().take(k_cap) {
        out_probs[idx] = prob;
        cum += prob as f64;
        kept += 1;
        if cum >= top_p as f64 {
            break;
        }
    }
    let renorm = (1.0 / cum) as f32;
    for v in out_probs.iter_mut() {
        *v *= renorm;
    }
    Ok(kept)
}

/// Mean-centered affine LayerNorm (`y = gamma * (x - mean) / sqrt(var + eps) + beta`).
pub fn layer_norm_affine_f32(
    src: &[f32],
    gamma: &[f32],
    beta: &[f32],
    eps: f32,
    out: &mut [f32],
) -> Result<(), TensorError> {
    let n = src.len();
    if n == 0 || gamma.len() != n || beta.len() != n || out.len() != n {
        return Err(TensorError::new("layer_norm_affine_f32: empty or mismatched slices"));
    }
    if !eps.is_finite() || eps <= 0.0 {
        return Err(TensorError::new("layer_norm_affine_f32: eps must be finite and > 0"));
    }
    let mut mean = 0.0f64;
    for &x in src {
        if !x.is_finite() {
            return Err(TensorError::new("layer_norm_affine_f32: non-finite input"));
        }
        mean += x as f64;
    }
    mean /= n as f64;
    let mut var = 0.0f64;
    for &x in src {
        let d = (x as f64) - mean;
        var += d * d;
    }
    var /= n as f64;
    let inv_std = 1.0 / (var + eps as f64).sqrt();
    for i in 0..n {
        if !gamma[i].is_finite() || !beta[i].is_finite() {
            return Err(TensorError::new("layer_norm_affine_f32: non-finite gamma or beta"));
        }
        let norm = (((src[i] as f64) - mean) * inv_std) as f32;
        out[i] = norm * gamma[i] + beta[i];
    }
    Ok(())
}

/// Batched L2-normalized cosine similarity for edge RAG / vector-search APIs.
/// Zero-norm vectors cleanly yield `0.0` instead of `NaN`.
pub fn cosine_similarity_batch_f32(
    query: &[f32],
    corpus: &[f32],
    n_vecs: usize,
    dim: usize,
    out_scores: &mut [f32],
) -> Result<(), TensorError> {
    if n_vecs == 0 || dim == 0 {
        return Err(TensorError::new("cosine_similarity_batch_f32: n_vecs and dim must be > 0"));
    }
    if query.len() != dim || corpus.len() != n_vecs * dim || out_scores.len() != n_vecs {
        return Err(TensorError::new("cosine_similarity_batch_f32: mismatched slice lengths"));
    }
    let mut q_norm2 = 0.0f64;
    for &qv in query {
        if !qv.is_finite() {
            return Err(TensorError::new("cosine_similarity_batch_f32: non-finite query"));
        }
        q_norm2 += (qv as f64) * (qv as f64);
    }
    let q_norm = q_norm2.sqrt();
    for row in 0..n_vecs {
        let base = row * dim;
        let mut dot = 0.0f64;
        let mut c_norm2 = 0.0f64;
        for d in 0..dim {
            let cv = corpus[base + d];
            if !cv.is_finite() {
                return Err(TensorError::new("cosine_similarity_batch_f32: non-finite corpus"));
            }
            dot += (query[d] as f64) * (cv as f64);
            c_norm2 += (cv as f64) * (cv as f64);
        }
        let denom = q_norm * c_norm2.sqrt();
        out_scores[row] = if denom > 0.0 { (dot / denom) as f32 } else { 0.0 };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_f16_and_bf16_decode_exact() {
        // f16: 0x3C00 = 1.0, 0xC000 = -2.0, 0x3800 = 0.5, 0x0000 = 0.0
        let f16_in = [0x3C00u16, 0xC000u16, 0x3800u16, 0x0000u16];
        let mut out = [0.0f32; 4];
        f16_to_f32_slice(&f16_in, &mut out).unwrap();
        assert_eq!(out, [1.0, -2.0, 0.5, 0.0]);

        // bf16: 0x3F80 = 1.0, 0xC040 = -3.0, 0x40A0 = 5.0
        let bf16_in = [0x3F80u16, 0xC040u16, 0x40A0u16];
        let mut bf_out = [0.0f32; 3];
        bf16_to_f32_slice(&bf16_in, &mut bf_out).unwrap();
        assert_eq!(bf_out, [1.0, -3.0, 5.0]);
    }

    #[test]
    fn test_f16_subnormal_and_inf() {
        // Smallest positive f16 subnormal: 0x0001 = 2^-24
        let tiny = f16_bits_to_f32(0x0001);
        assert!((tiny - 2.0f32.powi(-24)).abs() < 1e-12);
        assert!(f16_bits_to_f32(0x7C00).is_infinite());
        assert!(f16_bits_to_f32(0xFC00).is_infinite() && f16_bits_to_f32(0xFC00).is_sign_negative());
    }

    #[test]
    fn test_bitnet_t2_packed_matvec_exact() {
        // Row 0: [+1, -1, 0, +1], Row 1: [-1, -1, +1, 0]
        let r0 = pack_t2_quad(1, -1, 0, 1).unwrap();
        let r1 = pack_t2_quad(-1, -1, 1, 0).unwrap();
        let x = [2.0f32, 3.0, 5.0, 7.0];
        let mut out = [0.0f32; 2];
        bitnet_t2_matvec_f32(&[r0, r1], &x, &mut out, 2, 4, 0.5).unwrap();
        // Row 0: (2 - 3 + 0 + 7) * 0.5 = 3.0
        // Row 1: (-2 - 3 + 5 + 0) * 0.5 = 0.0
        assert!((out[0] - 3.0).abs() < 1e-6);
        assert!((out[1] - 0.0).abs() < 1e-6);
    }

    #[test]
    fn test_bitnet_t2_rejects_invalid_weight() {
        assert!(pack_t2_quad(2, 0, 0, 0).is_err());
    }

    #[test]
    fn test_softmax_overflow_safe_and_normalized() {
        let mut logits = [1000.0f32, 1001.0, 1002.0];
        softmax_f32_inplace(&mut logits).unwrap();
        let sum: f32 = logits.iter().sum();
        assert!((sum - 1.0).abs() < 1e-6);
        assert!(logits[2] > logits[1] && logits[1] > logits[0]);
    }

    #[test]
    fn test_rmsnorm_unit_energy() {
        let x = [3.0f32, 4.0, 0.0, 0.0];
        let w = [1.0f32; 4];
        let mut out = [0.0f32; 4];
        rmsnorm_f32(&x, &w, &mut out, 1e-6).unwrap();
        let rms_out = (out.iter().map(|v| v * v).sum::<f32>() / 4.0).sqrt();
        assert!((rms_out - 1.0).abs() < 1e-4);
    }

    #[test]
    fn test_fp8_e4m3_normals_subnormals_max_and_nan() {
        // 0x38: sign=0, exp=7 (bias=7 -> 2^0), mant=0 -> 1.0
        assert!((fp8_e4m3_bits_to_f32(0x38) - 1.0).abs() < 1e-6);
        // 0xB8: -1.0
        assert!((fp8_e4m3_bits_to_f32(0xB8) + 1.0).abs() < 1e-6);
        // 0x7E: exp=15, mant=6 -> 2^8 * (1 + 6/8) = 448.0 (max finite E4M3FN)
        assert!((fp8_e4m3_bits_to_f32(0x7E) - 448.0).abs() < 1e-4);
        // 0x01: smallest subnormal = 2^-9
        assert!((fp8_e4m3_bits_to_f32(0x01) - (1.0 / 512.0)).abs() < 1e-8);
        // 0x7F and 0xFF: NaN
        assert!(fp8_e4m3_bits_to_f32(0x7F).is_nan());
        assert!(fp8_e4m3_bits_to_f32(0xFF).is_nan());
        let mut out = [0.0f32; 3];
        fp8_e4m3_to_f32_slice(&[0x38, 0xB8, 0x7E], &mut out).unwrap();
        assert!((out[0] - 1.0).abs() < 1e-6 && (out[1] + 1.0).abs() < 1e-6 && (out[2] - 448.0).abs() < 1e-4);
    }

    #[test]
    fn test_rope_preserves_l2_norm_and_identity_at_pos0() {
        let orig = [1.5f32, -2.0, 0.75, 3.25, -1.25, 0.5];
        let mut v0 = orig;
        rope_apply_f32_inplace(&mut v0, 0, 10000.0).unwrap();
        for i in 0..orig.len() {
            assert!((v0[i] - orig[i]).abs() < 1e-6);
        }
        let mut v7 = orig;
        rope_apply_f32_inplace(&mut v7, 7, 10000.0).unwrap();
        let norm_orig: f32 = orig.iter().map(|x| x * x).sum::<f32>().sqrt();
        let norm_rot: f32 = v7.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm_orig - norm_rot).abs() < 1e-5);
        assert!(rope_apply_f32_inplace(&mut [1.0, 2.0, 3.0], 1, 10000.0).is_err());
    }

    #[test]
    fn test_swiglu_exact_values() {
        let gate = [0.0f32, 2.0, -2.0];
        let up = [5.0f32, 3.0, 4.0];
        let mut out = [0.0f32; 3];
        swiglu_f32(&gate, &up, &mut out).unwrap();
        // silu(0) = 0
        assert!(out[0].abs() < 1e-6);
        let exp_pos = (2.0f32 / (1.0 + (-2.0f32).exp())) * 3.0;
        let exp_neg = (-2.0f32 / (1.0 + (2.0f32).exp())) * 4.0;
        assert!((out[1] - exp_pos).abs() < 1e-6);
        assert!((out[2] - exp_neg).abs() < 1e-6);
    }

    #[test]
    fn test_flash_attn_online_matches_offline_causal() {
        let seq = 4;
        let d = 4;
        let q: Vec<f32> = (0..seq * d).map(|i| ((i as f32) * 0.37).sin()).collect();
        let k: Vec<f32> = (0..seq * d).map(|i| ((i as f32) * 0.53).cos()).collect();
        let v: Vec<f32> = (0..seq * d).map(|i| ((i as f32) * 0.19).sin() + 0.5).collect();
        let mut online_out = vec![0.0f32; seq * d];
        flash_attn_online_f32(&q, &k, &v, &mut online_out, seq, seq, d, true).unwrap();

        // Offline reference softmax attention
        let scale = 1.0f32 / (d as f32).sqrt();
        for qi in 0..seq {
            let mut logits = Vec::new();
            for ki in 0..=qi {
                let mut dot = 0.0f32;
                for j in 0..d {
                    dot += q[qi * d + j] * k[ki * d + j];
                }
                logits.push(dot * scale);
            }
            softmax_f32_inplace(&mut logits).unwrap();
            for j in 0..d {
                let mut ref_val = 0.0f32;
                for ki in 0..=qi {
                    ref_val += logits[ki] * v[ki * d + j];
                }
                assert!(
                    (online_out[qi * d + j] - ref_val).abs() < 1e-5,
                    "mismatch at ({}, {}): online={} ref={}",
                    qi,
                    j,
                    online_out[qi * d + j],
                    ref_val
                );
            }
        }
    }

    #[test]
    fn test_kv_i8_symmetric_roundtrip_accuracy() {
        let src = [-2.5f32, -0.75, 0.0, 0.33, 1.25, 2.5];
        let mut q = [0i8; 6];
        let scale = kv_quant_i8_symmetric(&src, &mut q).unwrap();
        assert!(scale > 0.0);
        let mut recon = [0.0f32; 6];
        kv_dequant_i8_symmetric(&q, scale, &mut recon).unwrap();
        for (a, b) in src.iter().zip(recon.iter()) {
            assert!((a - b).abs() <= scale + 1e-5);
        }
        assert_eq!(q[0], -127);
        assert_eq!(q[5], 127);
    }

    #[test]
    fn test_kv_i8_rejects_non_finite() {
        let mut q = [0i8; 2];
        assert!(kv_quant_i8_symmetric(&[1.0, f32::NAN], &mut q).is_err());
        let mut out = [0.0f32; 2];
        assert!(kv_dequant_i8_symmetric(&[1, 2], 0.0, &mut out).is_err());
    }

    #[test]
    fn test_bitnet_t2_gemm_matches_matvec() {
        // 2 rows x 4 cols, batch = 2
        let w = [pack_t2_quad(1, -1, 0, 1).unwrap(), pack_t2_quad(-1, 0, 1, 1).unwrap()];
        let x_batch = [2.0f32, 3.0, 5.0, 7.0, -1.0, 4.0, 2.0, 6.0];
        let mut out_batch = [0.0f32; 4];
        bitnet_t2_gemm_f32(&w, &x_batch, &mut out_batch, 2, 2, 4, 1.0).unwrap();
        // b0: row0 = 2 - 3 + 0 + 7 = 6; row1 = -2 + 0 + 5 + 7 = 10
        // b1: row0 = -1 - 4 + 0 + 6 = 1; row1 = 1 + 0 + 2 + 6 = 9
        assert!((out_batch[0] - 6.0).abs() < 1e-6);
        assert!((out_batch[1] - 10.0).abs() < 1e-6);
        assert!((out_batch[2] - 1.0).abs() < 1e-6);
        assert!((out_batch[3] - 9.0).abs() < 1e-6);
    }

    #[test]
    fn test_moe_topk2_route_normalized_and_ordered() {
        let logits = [0.5f32, 3.0, -1.0, 2.0, 0.25];
        let (i0, w0, i1, w1) = moe_topk2_route_f32(&logits).unwrap();
        assert_eq!(i0, 1);
        assert_eq!(i1, 3);
        assert!(w0 > w1);
        assert!((w0 + w1 - 1.0).abs() < 1e-6);
        let exp_w0 = 1.0f32 / (1.0 + (-1.0f32).exp());
        assert!((w0 - exp_w0).abs() < 1e-6);
        assert!(moe_topk2_route_f32(&[1.0]).is_err());
    }

    #[test]
    fn test_int4_group_symmetric_roundtrip_and_compression() {
        let src = [-3.5f32, -1.5, 0.0, 2.0, 3.5, -0.5, 1.0, 0.5];
        let mut packed = [0u8; 4];
        let mut scales = [0.0f32; 2];
        quant_int4_group_symmetric(&src, &mut packed, &mut scales, 4).unwrap();
        let mut recon = [0.0f32; 8];
        dequant_int4_group_symmetric(&packed, &scales, &mut recon, 4).unwrap();
        for (i, (&a, &b)) in src.iter().zip(recon.iter()).enumerate() {
            let s = scales[i / 4];
            assert!((a - b).abs() <= s * 0.5 + 1e-5, "idx={} a={} b={} s={}", i, a, b, s);
        }
    }

    #[test]
    fn test_int4_group_matvec_matches_dequant_dot() {
        // 2 rows x 4 cols, group_size = 4
        let w_f32 = [1.0f32, -2.0, 3.0, -4.0, 0.5, 1.5, -0.5, 2.0];
        let mut packed = [0u8; 4];
        let mut scales = [0.0f32; 2];
        quant_int4_group_symmetric(&w_f32, &mut packed, &mut scales, 4).unwrap();
        let mut w_deq = [0.0f32; 8];
        dequant_int4_group_symmetric(&packed, &scales, &mut w_deq, 4).unwrap();
        let x = [0.25f32, -1.0, 0.5, 2.0];
        let mut out = [0.0f32; 2];
        int4_group_matvec_f32(&packed, &scales, &x, &mut out, 2, 4, 4).unwrap();
        let ref0: f32 = (0..4).map(|k| w_deq[k] * x[k]).sum();
        let ref1: f32 = (0..4).map(|k| w_deq[4 + k] * x[k]).sum();
        assert!((out[0] - ref0).abs() < 1e-5);
        assert!((out[1] - ref1).abs() < 1e-5);
    }

    #[test]
    fn test_int4_rejects_bad_group_and_non_finite() {
        let mut packed = [0u8; 2];
        let mut scales = [0.0f32; 1];
        assert!(quant_int4_group_symmetric(&[1.0, 2.0, 3.0], &mut packed, &mut scales, 3).is_err());
        assert!(quant_int4_group_symmetric(&[1.0, f32::NAN, 0.0, 0.0], &mut packed, &mut scales, 4).is_err());
    }

    #[test]
    fn test_gqa_attention_scores_normalized_and_shared_kv() {
        // 4 query heads sharing 2 KV heads, seq_len = 3, head_dim = 2
        let q = [1.0f32, 0.0, 1.0, 0.0, 0.0, 1.0, 0.0, 1.0];
        let k_cache = [
            1.0f32, 0.0, 0.0, 1.0, -1.0, 0.0,
            0.0f32, 1.0, 1.0, 0.0, 0.0, -1.0,
        ];
        let mut probs = [0.0f32; 12];
        gqa_attention_scores_f32(&q, &k_cache, &mut probs, 4, 2, 3, 2).unwrap();
        for h in 0..4 {
            let s: f32 = probs[h * 3..(h + 1) * 3].iter().sum();
            assert!((s - 1.0).abs() < 1e-6);
            assert!(probs[h * 3] > probs[h * 3 + 1] && probs[h * 3 + 1] > probs[h * 3 + 2]);
        }
        // Heads 0 and 1 share KV head 0 with identical Q -> identical probs
        assert!((probs[0] - probs[3]).abs() < 1e-6);
        assert!(gqa_attention_scores_f32(&q, &k_cache, &mut probs, 3, 2, 3, 2).is_err());
    }

    #[test]
    fn test_fp8_e4m3_group_quant_roundtrip_and_bounds() {
        let src = [-12.5f32, -3.25, 0.0, 6.5, 100.0, -50.0, 25.0, 0.0];
        let mut codes = [0u8; 8];
        let mut scales = [0.0f32; 2];
        quant_fp8_e4m3_group_f32(&src, &mut codes, &mut scales, 4).unwrap();
        let mut recon = [0.0f32; 8];
        dequant_fp8_e4m3_group_f32(&codes, &scales, &mut recon, 4).unwrap();
        for (i, (&a, &b)) in src.iter().zip(recon.iter()).enumerate() {
            let tol = a.abs() * 0.08 + 1e-3;
            assert!((a - b).abs() <= tol, "idx={} a={} b={}", i, a, b);
        }
        assert!(quant_fp8_e4m3_group_f32(&[1.0, f32::NAN, 0.0, 0.0], &mut codes[..4], &mut scales[..1], 4).is_err());
    }

    #[test]
    fn test_ssm_selective_scan_exact_recurrence_and_clamping() {
        // seq=3, d_state=2
        let u = [1.0f32, 2.0, -1.0];
        let decay_a = [0.5f32, 0.25, 0.5, 0.25, 1.5, -0.2]; // last step tests [0,1] clamp -> 1.0, 0.0
        let b_proj = [1.0f32, 0.5, 1.0, 0.5, 1.0, 0.5];
        let c_proj = [1.0f32, 1.0, 1.0, 1.0, 1.0, 1.0];
        let mut out = [0.0f32; 3];
        ssm_selective_scan_f32(&u, &decay_a, &b_proj, &c_proj, 0.25, &mut out, 3, 2).unwrap();
        // t=0: h0 = [1.0, 0.5], y0 = 0.25*1 + 1.5 = 1.75
        // t=1: h1 = [0.5*1 + 2.0, 0.25*0.5 + 1.0] = [2.5, 1.125], y1 = 0.5 + 3.625 = 4.125
        // t=2: a clamped [1.0, 0.0] -> h2 = [2.5 - 1.0, 0.0 - 0.5] = [1.5, -0.5], y2 = -0.25 + 1.0 = 0.75
        assert!((out[0] - 1.75).abs() < 1e-6);
        assert!((out[1] - 4.125).abs() < 1e-6);
        assert!((out[2] - 0.75).abs() < 1e-6);
        assert!(ssm_selective_scan_f32(&u, &decay_a, &b_proj, &c_proj, f32::NAN, &mut out, 3, 2).is_err());
    }

    #[test]
    fn test_mla_compress_kv_matches_projection() {
        // seq=2, d_model=4, d_latent=2
        let x = [1.0f32, 2.0, 3.0, 4.0, -1.0, 0.5, 2.0, -0.5];
        let w_dkv = [1.0f32, 0.0, -1.0, 0.5, 0.5, 1.0, 0.0, -1.0];
        let mut out_c = [0.0f32; 4];
        mla_compress_kv_f32(&x, &w_dkv, &mut out_c, 2, 4, 2).unwrap();
        // t=0: l0 = 1 - 3 + 2 = 0; l1 = 0.5 + 2 - 4 = -1.5
        // t=1: l0 = -1 - 2 - 0.25 = -3.25; l1 = -0.5 + 0.5 + 0.5 = 0.5
        assert!((out_c[0] - 0.0).abs() < 1e-6);
        assert!((out_c[1] - (-1.5)).abs() < 1e-6);
        assert!((out_c[2] - (-3.25)).abs() < 1e-6);
        assert!((out_c[3] - 0.5).abs() < 1e-6);
        assert!(mla_compress_kv_f32(&x, &w_dkv, &mut out_c, 2, 4, 0).is_err());
    }

    #[test]
    fn test_fp8_e4m3_encoder_saturation_and_zero() {
        assert_eq!(f32_to_fp8_e4m3_bits(0.0), 0x00);
        assert_eq!(f32_to_fp8_e4m3_bits(-0.0), 0x80);
        assert_eq!(f32_to_fp8_e4m3_bits(9999.0), 0x7E);
        assert_eq!(f32_to_fp8_e4m3_bits(-9999.0), 0xFE);
        assert_eq!(f32_to_fp8_e4m3_bits(f32::NAN), 0x7F);
        assert!((fp8_e4m3_bits_to_f32(f32_to_fp8_e4m3_bits(448.0)) - 448.0).abs() < 1e-6);
    }

    #[test]
    fn test_mla_decompress_kv_exact_and_guard() {
        // seq=2, d_latent=2, d_kv=2
        let c_kv = [1.0f32, -2.0, 0.5, 1.5];
        let w_uk = [2.0f32, 1.0, -1.0, 0.5];
        let w_uv = [0.5f32, -1.0, 1.0, 2.0];
        let mut out_k = [0.0f32; 4];
        let mut out_v = [0.0f32; 4];
        mla_decompress_kv_f32(&c_kv, &w_uk, &w_uv, &mut out_k, &mut out_v, 2, 2, 2).unwrap();
        assert!((out_k[0] - 0.0).abs() < 1e-6);
        assert!((out_k[1] - (-2.0)).abs() < 1e-6);
        assert!((out_v[0] - 2.5).abs() < 1e-6);
        assert!((out_v[1] - (-3.0)).abs() < 1e-6);
        assert!((out_k[2] - 2.5).abs() < 1e-6);
        assert!((out_v[3] - 3.5).abs() < 1e-6);
        assert!(mla_decompress_kv_f32(&[f32::NAN, 0.0, 0.0, 0.0], &w_uk, &w_uv, &mut out_k, &mut out_v, 2, 2, 2).is_err());
    }

    #[test]
    fn test_fp8_e4m3_group_matvec_matches_dequant_dot() {
        // rows=2, cols=8, group_size=4
        let w_f32 = [
            1.0f32, -0.5, 2.0, 0.25, 0.5, -1.5, 0.75, -0.25,
            -2.0, 1.0, 0.5, -0.5, 1.25, 0.25, -0.75, 1.0,
        ];
        let x = [0.5f32, -1.0, 2.0, 0.25, -0.5, 1.5, -0.75, 0.5];
        let mut w_codes = [0u8; 16];
        let mut w_scales = [0.0f32; 4];
        quant_fp8_e4m3_group_f32(&w_f32, &mut w_codes, &mut w_scales, 4).unwrap();
        let mut w_recon = [0.0f32; 16];
        dequant_fp8_e4m3_group_f32(&w_codes, &w_scales, &mut w_recon, 4).unwrap();
        let mut out = [0.0f32; 2];
        fp8_e4m3_group_matvec_f32(&w_codes, &w_scales, &x, &mut out, 2, 8, 4).unwrap();
        for r in 0..2 {
            let expected: f32 = (0..8).map(|c| w_recon[r * 8 + c] * x[c]).sum();
            assert!((out[r] - expected).abs() < 1e-5, "row={} got={} exp={}", r, out[r], expected);
        }
        assert!(fp8_e4m3_group_matvec_f32(&w_codes, &w_scales, &x, &mut out, 2, 8, 3).is_err());
    }

    #[test]
    fn test_rope_2d_axial_preserves_l2_norm() {
        let mut buf = [
            1.0f32, 2.0, -1.0, 0.5,
            0.5, -1.5, 2.0, 1.0,
            -0.25, 0.75, 1.5, -2.0,
            1.25, -0.5, 0.25, 1.75,
        ];
        let before_norms: Vec<f32> = buf.chunks_exact(4).map(|c| c.iter().map(|v| v * v).sum::<f32>()).collect();
        rope_2d_axial_f32_inplace(&mut buf, 2, 2, 4, 10000.0).unwrap();
        let after_norms: Vec<f32> = buf.chunks_exact(4).map(|c| c.iter().map(|v| v * v).sum::<f32>()).collect();
        for (i, (b, a)) in before_norms.iter().zip(after_norms.iter()).enumerate() {
            assert!((b - a).abs() < 1e-5, "tok={} before={} after={}", i, b, a);
        }
        assert!(rope_2d_axial_f32_inplace(&mut buf, 2, 2, 6, 10000.0).is_err());
    }

    #[test]
    fn test_gelu_tanh_values_and_guard() {
        let src = [-3.0f32, 0.0, 1.0, 3.0];
        let mut out = [0.0f32; 4];
        gelu_tanh_f32(&src, &mut out).unwrap();
        assert!(out[0].abs() < 0.01);
        assert_eq!(out[1], 0.0);
        assert!((out[2] - 0.841192).abs() < 1e-4);
        assert!((out[3] - 2.9963627).abs() < 1e-3);
        assert!(gelu_tanh_f32(&[f32::INFINITY], &mut out[..1]).is_err());
    }

    #[test]
    fn test_speculative_verify_accept_and_guards() {
        assert_eq!(
            speculative_verify_accept_f32(&[0.5, 0.5, 0.5, 0.5], &[0.6, 0.4, 0.5, 0.5], &[0.9, 0.79, 0.5, 0.99]).unwrap(),
            4
        );
        assert_eq!(
            speculative_verify_accept_f32(&[0.5, 0.5, 0.5], &[0.6, 0.2, 0.5], &[0.9, 0.5, 0.1]).unwrap(),
            1
        );
        assert!(speculative_verify_accept_f32(&[0.0], &[0.5], &[0.5]).is_err());
        assert!(speculative_verify_accept_f32(&[0.5], &[0.5], &[1.2]).is_err());
    }

    #[test]
    fn test_topk_topp_nucleus_filter_renormalizes() {
        let logits = [4.0f32, 3.0, 1.0, -2.0];
        let mut out = [0.0f32; 4];
        let kept = topk_topp_nucleus_filter_f32(&logits, 1.0, 2, 0.95, &mut out).unwrap();
        assert_eq!(kept, 2);
        assert!(out[0] > out[1] && out[1] > 0.0);
        assert_eq!(out[2], 0.0);
        assert_eq!(out[3], 0.0);
        let sum: f32 = out.iter().sum();
        assert!((sum - 1.0).abs() < 1e-6);
        assert!(topk_topp_nucleus_filter_f32(&logits, 0.0, 2, 0.9, &mut out).is_err());
    }

    #[test]
    fn test_layer_norm_affine_zero_mean_unit_var() {
        let src = [1.0f32, 2.0, 3.0, 4.0];
        let gamma = [1.0f32; 4];
        let beta = [0.5f32; 4];
        let mut out = [0.0f32; 4];
        layer_norm_affine_f32(&src, &gamma, &beta, 1e-5, &mut out).unwrap();
        let mean: f32 = out.iter().sum::<f32>() / 4.0;
        assert!((mean - 0.5).abs() < 1e-5);
        assert!(out[3] > out[2] && out[2] > out[1] && out[1] > out[0]);
        assert!(layer_norm_affine_f32(&[f32::NAN], &[1.0], &[0.0], 1e-5, &mut out[..1]).is_err());
    }

    #[test]
    fn test_cosine_similarity_batch_exact_and_zero_norm() {
        let q = [1.0f32, 0.0, 0.0];
        let corpus = [
            2.0f32, 0.0, 0.0,   // identical direction -> 1.0
            0.0, 3.0, 0.0,      // orthogonal -> 0.0
            -1.0, 0.0, 0.0,     // opposite -> -1.0
            0.0, 0.0, 0.0,      // zero-norm -> 0.0 (no NaN)
        ];
        let mut scores = [0.0f32; 4];
        cosine_similarity_batch_f32(&q, &corpus, 4, 3, &mut scores).unwrap();
        assert!((scores[0] - 1.0).abs() < 1e-6);
        assert!(scores[1].abs() < 1e-6);
        assert!((scores[2] + 1.0).abs() < 1e-6);
        assert_eq!(scores[3], 0.0);
        assert!(cosine_similarity_batch_f32(&q, &corpus[..6], 4, 3, &mut scores).is_err());
    }
}
