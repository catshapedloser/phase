#ifndef PHASE_METAL_BRIDGE_H
#define PHASE_METAL_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct phase_metal_ctx phase_metal_ctx_t;

/* Lifecycle: create/destroy explicit Metal context, or use process-wide lazy context */
phase_metal_ctx_t *phase_metal_create(const char *metallib_path);
void phase_metal_destroy(phase_metal_ctx_t *ctx);

/* Default shared context helpers (cleanly torn down by phase_metal_shutdown) */
int phase_metal_init(const char *metallib_path);
void phase_metal_shutdown(void);
int phase_metal_available(void);

/* 1 = loaded from precompiled .metallib, 2 = compiled from embedded MSL source, 0 = none */
int phase_metal_library_source_kind(const phase_metal_ctx_t *ctx);

/* Page-aligned (16 KiB on Apple Silicon) Unified Memory allocator for zero-copy UMA buffers */
void *phase_metal_alloc(size_t size);
void phase_metal_free(void *ptr);

/* Diagnostics from last Metal dispatch (verifies zero-copy vs fallback copy counts) */
uint64_t phase_metal_last_zero_copy_count(const phase_metal_ctx_t *ctx);
uint64_t phase_metal_last_copy_fallback_count(const phase_metal_ctx_t *ctx);

/* Compute kernels (return 0 on success, non-zero on error). If ctx == NULL, uses default context. */
int phase_metal_sgemm(
    phase_metal_ctx_t *ctx,
    const float *A,
    const float *B,
    float *C,
    size_t M,
    size_t N,
    size_t K
);

int32_t phase_metal_tensor_matmul_f32(
    const float *A,
    size_t a_len,
    const float *B,
    size_t b_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K
);

int32_t phase_metal_tensor_matmul_bf16_f32(
    const float *A,
    size_t a_len,
    const uint16_t *W_bf16,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K
);

int32_t phase_metal_tensor_matmul_f16_f32(
    const float *A,
    size_t a_len,
    const uint16_t *W_f16,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K
);

int32_t phase_metal_tensor_flash_attn_f32(
    const float *Q,
    size_t q_len,
    const float *K,
    size_t k_len,
    const float *V,
    size_t v_len,
    float *O,
    size_t o_len,
    size_t seq_len,
    size_t n_heads,
    size_t n_kv_heads,
    size_t head_dim,
    int32_t causal
);

int32_t phase_metal_tensor_flash_attn_batched_f32(
    const float *Q,
    size_t q_len,
    const float *K,
    size_t k_len,
    const float *V,
    size_t v_len,
    float *O,
    size_t o_len,
    size_t batch,
    size_t q_seq,
    size_t kv_seq,
    size_t n_heads,
    size_t n_kv_heads,
    size_t head_dim,
    int32_t causal
);

int32_t phase_metal_tensor_flash_attn_decode_f32(
    const float *Q,
    size_t q_len,
    const float *K_cache,
    size_t k_len,
    const float *V_cache,
    size_t v_len,
    float *O,
    size_t o_len,
    size_t kv_base,
    size_t seq_len,
    size_t n_heads,
    size_t n_kv_heads,
    size_t head_dim
);

int32_t phase_metal_tensor_flash_attn_decode_fp8_f32(
    const float *Q,
    size_t q_len,
    const uint8_t *K_fp8,
    size_t k_len,
    const uint8_t *V_fp8,
    size_t v_len,
    float *O,
    size_t o_len,
    size_t kv_base,
    size_t seq_len,
    size_t n_heads,
    size_t n_kv_heads,
    size_t head_dim,
    float k_scale,
    float v_scale
);

int32_t phase_metal_tensor_matmul_fp8_e4m3_f32(
    const float *A,
    size_t a_len,
    const uint8_t *W_fp8,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K,
    float scale
);

int32_t phase_metal_tensor_rmsnorm_f32(
    const float *X,
    size_t x_len,
    const float *W,
    size_t w_len,
    float *O,
    size_t o_len,
    size_t rows,
    size_t dim,
    float eps
);

int32_t phase_metal_tensor_silu_mul_f32(
    const float *gate,
    size_t gate_len,
    const float *up,
    size_t up_len,
    float *out,
    size_t out_len,
    size_t n
);

int32_t phase_metal_tensor_softmax_f32(
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols
);

int32_t phase_metal_tensor_rope_f32(
    float *q,
    size_t q_len,
    float *k,
    size_t k_len,
    size_t n_heads,
    size_t n_kv_heads,
    size_t head_dim,
    size_t pos,
    float theta
);

int32_t phase_metal_tensor_rope_batched_f32(
    float *q,
    size_t q_len,
    float *k,
    size_t k_len,
    size_t seq_len,
    size_t n_heads,
    size_t n_kv_heads,
    size_t head_dim,
    size_t start_pos,
    float theta
);

int32_t phase_metal_tensor_rope_interleaved_f32(
    float *q,
    size_t q_len,
    float *k,
    size_t k_len,
    const float *cos_tab,
    size_t cos_len,
    const float *sin_tab,
    size_t sin_len,
    size_t n_heads,
    size_t n_kv_heads,
    size_t head_dim
);

int32_t phase_metal_tensor_rope_interleaved_batched_f32(
    float *q,
    size_t q_len,
    float *k,
    size_t k_len,
    const float *cos_tab,
    size_t cos_len,
    const float *sin_tab,
    size_t sin_len,
    size_t seq_len,
    size_t n_heads,
    size_t n_kv_heads,
    size_t head_dim
);

int32_t phase_metal_tensor_matmul_t2_f32(
    const float *A,
    size_t a_len,
    const uint8_t *W_t2,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K,
    float scale
);

int32_t phase_metal_tensor_matmul_q8_0_f32(
    const float *A,
    size_t a_len,
    const uint8_t *W_q8_0,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K
);

int32_t phase_metal_tensor_matmul_q4_0_f32(
    const float *A,
    size_t a_len,
    const uint8_t *W_q4_0,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K
);

int32_t phase_metal_tensor_matmul_q4_k_f32(
    const float *A,
    size_t a_len,
    const uint8_t *W_q4_k,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K
);

int32_t phase_metal_tensor_matmul_q5_k_f32(
    const float *A,
    size_t a_len,
    const uint8_t *W_q5_k,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K
);

int32_t phase_metal_tensor_matmul_q6_k_f32(
    const float *A,
    size_t a_len,
    const uint8_t *W_q6_k,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K
);

int phase_metal_sgemm_bias_relu(
    phase_metal_ctx_t *ctx,
    const float *A,
    const float *B,
    float *C,
    const float *bias,
    int apply_relu,
    size_t M,
    size_t N,
    size_t K
);

int phase_metal_reduce_sum_f32(
    phase_metal_ctx_t *ctx,
    const float *input,
    size_t count,
    float *out_sum
);

int phase_metal_ecs_step_f32(
    phase_metal_ctx_t *ctx,
    float *px,
    float *py,
    float *pz,
    float *vx,
    float *vy,
    float *vz,
    const float *mass,
    float *energy,
    size_t count,
    float dt,
    float damping,
    float gravity
);


/* Zero-copy Metal GPU mmap matmul: C[batch, rows] = X[batch, cols] * W[rows, cols]^T
 * Binds the mmap file region directly via newBufferWithBytesNoCopy + page-aligned offset.
 * Returns 0 on success, -1 on invalid handle/offset/GPU error, -2 on slice/bounds error, -3 on dim/alignment error. */
int32_t phase_metal_mmap_matmul_q4_k_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
);
int32_t phase_metal_mmap_matmul_q5_k_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
);
int32_t phase_metal_mmap_matmul_q6_k_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
);
int32_t phase_metal_mmap_matmul_bf16_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
);
int32_t phase_metal_mmap_matmul_f16_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
);
int32_t phase_metal_mmap_matmul_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
);
int32_t phase_metal_mmap_matmul_q8_0_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
);
int32_t phase_metal_mmap_matmul_q4_0_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
);
int32_t phase_metal_mmap_matmul_fp8_e4m3_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols,
    float scale
);
int32_t phase_metal_mmap_matmul_t2_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols,
    float scale
);
/* Batched Metal GPU command-buffer submission for zero-copy mmap matmuls.
 * Begin opens one active command buffer + compute encoder; subsequent mmap_matmul_metal_*
 * calls encode into it without stalling; commit submits once, waits once, and runs all writebacks. */
int32_t phase_metal_batch_begin(void);
int32_t phase_metal_batch_commit(void);
int32_t phase_metal_batch_commit_async(void);
int32_t phase_metal_batch_wait(void);
int32_t phase_metal_batch_barrier(void);

/* Metal GPU parallel argmax over f32 slice (deterministic lowest-index tie-break).
 * Returns winning index in [0, n), -1 on empty/GPU error, -2 on slice bounds error. */
int64_t phase_metal_tensor_argmax_f32(const float *x, size_t x_len, size_t n);

/* Metal GPU OCP FP8 E4M3FN quantization (RNE, bit-exact with CPU tensor_fp8_e4m3_quant_f32).
 * Returns 0 on success, -1 on invalid scale/GPU error, -2 on slice bounds error. */
int32_t phase_metal_tensor_fp8_e4m3_quant_f32(
    const float *src,
    size_t src_len,
    uint8_t *out,
    size_t out_len,
    size_t n,
    float scale
);

/* Metal GPU in-place vector residual add: a[i] += b[i] for i in [0, n) (batch-aware).
 * Returns 0 on success, -1 on GPU error, -2 on slice bounds error. */
int32_t phase_metal_tensor_vec_add_f32(
    float *a,
    size_t a_len,
    const float *b,
    size_t b_len,
    size_t n
);

/* Metal GPU fused FP8 E4M3FN KV-cache quantize + scatter-write at kv_base + pos * kv_dim (batch-aware).
 * Returns 0 on success, -1 on invalid scale/GPU error, -2 on slice/bounds error. */
int32_t phase_metal_tensor_kv_cache_write_fp8_f32(
    const float *k_src,
    size_t k_src_len,
    const float *v_src,
    size_t v_src_len,
    uint8_t *k_cache,
    size_t k_cache_len,
    uint8_t *v_cache,
    size_t v_cache_len,
    size_t kv_base,
    size_t pos,
    size_t kv_dim,
    float k_scale,
    float v_scale
);

/* Metal GPU in-place row-broadcast bias add: a[r * dim + c] += bias[bias_offset + c] (batch-aware).
 * Returns 0 on success, -1 on GPU error, -2 on slice/bounds error. */
/* Metal GPU batch-aware fused row-broadcast bias-add + tanh-clamped GELU (SigLIP / Whisper FFN).
 * Updates a[r, d] = gelu(a[r, d] + bias[bias_offset + d]) in a single dispatch with zero barrier stall.
 * Returns 0 on success, -1 on invalid params/GPU error, -2 on slice/bounds error. */
int32_t phase_metal_tensor_bias_gelu_f32(
    float *a,
    size_t a_len,
    const float *bias,
    size_t bias_len,
    size_t bias_offset,
    size_t rows,
    size_t dim
);

int32_t phase_metal_tensor_bias_add_f32(
    float *a,
    size_t a_len,
    const float *bias,
    size_t bias_len,
    size_t bias_offset,
    size_t rows,
    size_t dim
);

/* Metal GPU RMSNorm reading weights from w[w_offset .. w_offset + dim] (batch-aware).
 * Returns 0 on success, -1 on invalid dim/eps/GPU error, -2 on slice/bounds error. */
int32_t phase_metal_tensor_rmsnorm_offset_f32(
    const float *X,
    size_t x_len,
    const float *W,
    size_t w_len,
    size_t w_offset,
    float *O,
    size_t o_len,
    size_t rows,
    size_t dim,
    float eps
);

/* Metal GPU batch-aware LayerNorm with weight/bias offsets (SigLIP / Whisper / ViT).
 * Returns 0 on success, -1 on invalid params/GPU error, -2 on slice/bounds error. */
int32_t phase_metal_tensor_layernorm_f32(
    const float *X,
    size_t x_len,
    const float *W,
    size_t w_len,
    size_t w_offset,
    const float *B,
    size_t b_len,
    size_t b_offset,
    float *O,
    size_t o_len,
    size_t rows,
    size_t dim,
    float eps
);

/* Metal GPU batch-aware in-place tanh-approx GELU activation.
 * Returns 0 on success, -1 on GPU error, -2 on slice/bounds error. */
/* Metal GPU batch-aware fused residual-add + RMSNorm with weight offset (Llama / Qwen 1-CB decode & prefill).
 * Updates X in-place (X += R) and writes normalized output to O in a single dispatch with zero barrier stall.
 * Returns 0 on success, -1 on invalid params/GPU error, -2 on slice/bounds error. */
int32_t phase_metal_tensor_add_rmsnorm_offset_f32(
    float *X,
    size_t x_len,
    const float *R,
    size_t r_len,
    const float *W,
    size_t w_len,
    size_t w_offset,
    float *O,
    size_t o_len,
    size_t rows,
    size_t dim,
    float eps
);

/* Metal GPU batch-aware fused residual-add + LayerNorm with weight/bias offsets (SigLIP / Whisper 1-CB encoder).
 * Updates X in-place (X += R) and writes normalized output to O in a single dispatch with zero barrier stall.
 * Returns 0 on success, -1 on invalid params/GPU error, -2 on slice/bounds error. */
int32_t phase_metal_tensor_add_layernorm_offset_f32(
    float *X,
    size_t x_len,
    const float *R,
    size_t r_len,
    const float *W,
    size_t w_len,
    size_t w_offset,
    const float *B,
    size_t b_len,
    size_t b_offset,
    float *O,
    size_t o_len,
    size_t rows,
    size_t dim,
    float eps
);

int32_t phase_metal_tensor_gelu_f32(
    float *X,
    size_t x_len,
    size_t n
);

/* Metal GPU fused F32 KV-cache scatter-write at kv_base + pos * kv_dim (batch-aware).
 * Returns 0 on success, -1 on GPU error, -2 on slice/bounds error. */
int32_t phase_metal_tensor_kv_cache_write_f32(
    const float *k_src,
    size_t k_src_len,
    const float *v_src,
    size_t v_src_len,
    float *k_cache,
    size_t k_cache_len,
    float *v_cache,
    size_t v_cache_len,
    size_t kv_base,
    size_t pos,
    size_t kv_dim
);

/* Metal GPU fused FP8 E4M3FN KV-cache write + GQA FlashAttention decode in one dispatch
 * (batch-aware, zero-copy persistent slab cache, bit-exact with kv_cache_write_fp8 + flash_attn_decode_fp8).
 * Returns 0 on success, -1 on invalid params/GPU error, -2 on slice/bounds error, -3 on non-finite Q. */
int32_t phase_metal_tensor_kv_write_and_flash_attn_decode_fp8_f32(
    const float *Q,
    size_t q_len,
    const float *k_src,
    size_t k_src_len,
    const float *v_src,
    size_t v_src_len,
    uint8_t *K_fp8,
    size_t k_len,
    uint8_t *V_fp8,
    size_t v_len,
    float *O,
    size_t o_len,
    size_t kv_base,
    size_t pos,
    size_t n_heads,
    size_t n_kv_heads,
    size_t head_dim,
    float k_scale,
    float v_scale
);

/* Attention with 16 bit chat memory: adds `rows` tokens at `pos` and reads them against all of it.
 * kv_base counts values, the two memory lengths count bytes. Head sizes 64 and 128. */
int32_t phase_metal_tensor_kv_attn_f16(
    const float *Q, size_t q_len, const float *k_src, size_t k_src_len, const float *v_src, size_t v_src_len,
    void *k_mem, size_t k_mem_bytes, void *v_mem, size_t v_mem_bytes, float *O, size_t o_len,
    size_t kv_base, size_t pos, size_t rows, size_t n_heads, size_t n_kv_heads, size_t head_dim
);

int32_t phase_metal_tensor_kv_write_and_flash_attn_prefill_fp8_f32(
    const float *Q,
    size_t q_len,
    const float *k_src,
    size_t k_src_len,
    const float *v_src,
    size_t v_src_len,
    uint8_t *K_fp8,
    size_t k_len,
    uint8_t *V_fp8,
    size_t v_len,
    float *O,
    size_t o_len,
    size_t kv_base,
    size_t start_pos,
    size_t seq_len,
    size_t n_heads,
    size_t n_kv_heads,
    size_t head_dim,
    float k_scale,
    float v_scale
);

#ifdef __cplusplus
}
#endif

#endif /* PHASE_METAL_BRIDGE_H */
