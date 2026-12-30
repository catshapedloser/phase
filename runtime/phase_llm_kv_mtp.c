#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#if !defined(__APPLE__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "phase_rt.h"
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "phase_llm_kv_mtp.h"

#include <float.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) || defined(__ARM_NEON)
#include <arm_neon.h>
#define PHASE_KV_USE_NEON 1
#else
#define PHASE_KV_USE_NEON 0
#endif

const char *phase_kv_mtp_isa_name(void) {
#if PHASE_KV_USE_NEON
    return "ARM64-NEON";
#else
    return "SCALAR";
#endif
}

uint64_t phase_kv_fnv1a64(const void *data, size_t nbytes, uint64_t seed) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = (seed == 0u) ? 14695981039346656037ULL : seed;
    for (size_t i = 0; i < nbytes; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static inline float phase_dot_f32(const float *a, const float *b, size_t n) {
#if PHASE_KV_USE_NEON
    size_t i = 0;
    float32x4_t acc0 = vdupq_n_f32(0.0f);
    float32x4_t acc1 = vdupq_n_f32(0.0f);
    float32x4_t acc2 = vdupq_n_f32(0.0f);
    float32x4_t acc3 = vdupq_n_f32(0.0f);
    for (; i + 16 <= n; i += 16) {
        acc0 = vfmaq_f32(acc0, vld1q_f32(a + i),      vld1q_f32(b + i));
        acc1 = vfmaq_f32(acc1, vld1q_f32(a + i + 4),  vld1q_f32(b + i + 4));
        acc2 = vfmaq_f32(acc2, vld1q_f32(a + i + 8),  vld1q_f32(b + i + 8));
        acc3 = vfmaq_f32(acc3, vld1q_f32(a + i + 12), vld1q_f32(b + i + 12));
    }
    acc0 = vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3));
    for (; i + 8 <= n; i += 8) {
        acc0 = vfmaq_f32(acc0, vld1q_f32(a + i),     vld1q_f32(b + i));
        acc0 = vfmaq_f32(acc0, vld1q_f32(a + i + 4), vld1q_f32(b + i + 4));
    }
    for (; i + 4 <= n; i += 4) {
        acc0 = vfmaq_f32(acc0, vld1q_f32(a + i), vld1q_f32(b + i));
    }
    float sum = vaddvq_f32(acc0);
    for (; i < n; i++) {
        sum += a[i] * b[i];
    }
    return sum;
#else
    float sum = 0.0f;
    for (size_t i = 0; i < n; i++) {
        sum += a[i] * b[i];
    }
    return sum;
#endif
}

static inline void phase_axpy_f32(float *dst, const float *src, float alpha, size_t n) {
#if PHASE_KV_USE_NEON
    size_t i = 0;
    float32x4_t va = vdupq_n_f32(alpha);
    for (; i + 4 <= n; i += 4) {
        float32x4_t vd = vld1q_f32(dst + i);
        float32x4_t vs = vld1q_f32(src + i);
        vst1q_f32(dst + i, vfmaq_f32(vd, vs, va));
    }
    for (; i < n; i++) {
        dst[i] += alpha * src[i];
    }
#else
    for (size_t i = 0; i < n; i++) {
        dst[i] += alpha * src[i];
    }
#endif
}

static inline float phase_dot_f32_i8(const float *a, const int8_t *b, size_t n) {
#if PHASE_KV_USE_NEON
    size_t i = 0;
    float32x4_t acc0 = vdupq_n_f32(0.0f);
    float32x4_t acc1 = vdupq_n_f32(0.0f);
    float32x4_t acc2 = vdupq_n_f32(0.0f);
    float32x4_t acc3 = vdupq_n_f32(0.0f);
    for (; i + 16 <= n; i += 16) {
        int8x16_t bq = vld1q_s8(b + i);
        int16x8_t b16_lo = vmovl_s8(vget_low_s8(bq));
        int16x8_t b16_hi = vmovl_s8(vget_high_s8(bq));
        acc0 = vfmaq_f32(acc0, vld1q_f32(a + i),      vcvtq_f32_s32(vmovl_s16(vget_low_s16(b16_lo))));
        acc1 = vfmaq_f32(acc1, vld1q_f32(a + i + 4),  vcvtq_f32_s32(vmovl_s16(vget_high_s16(b16_lo))));
        acc2 = vfmaq_f32(acc2, vld1q_f32(a + i + 8),  vcvtq_f32_s32(vmovl_s16(vget_low_s16(b16_hi))));
        acc3 = vfmaq_f32(acc3, vld1q_f32(a + i + 12), vcvtq_f32_s32(vmovl_s16(vget_high_s16(b16_hi))));
    }
    float32x4_t acc = vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3));
    for (; i + 8 <= n; i += 8) {
        int8x8_t b8 = vld1_s8(b + i);
        int16x8_t b16 = vmovl_s8(b8);
        acc = vfmaq_f32(acc, vld1q_f32(a + i),     vcvtq_f32_s32(vmovl_s16(vget_low_s16(b16))));
        acc = vfmaq_f32(acc, vld1q_f32(a + i + 4), vcvtq_f32_s32(vmovl_s16(vget_high_s16(b16))));
    }
    float sum = vaddvq_f32(acc);
    for (; i < n; i++) {
        sum += a[i] * (float)b[i];
    }
    return sum;
#else
    float sum = 0.0f;
    for (size_t i = 0; i < n; i++) {
        sum += a[i] * (float)b[i];
    }
    return sum;
#endif
}

static inline void phase_axpy_i8_f32(float *dst, const int8_t *src, float alpha, size_t n) {
#if PHASE_KV_USE_NEON
    size_t i = 0;
    float32x4_t va = vdupq_n_f32(alpha);
    for (; i + 8 <= n; i += 8) {
        int8x8_t s8 = vld1_s8(src + i);
        int16x8_t s16 = vmovl_s8(s8);
        float32x4_t sf0 = vcvtq_f32_s32(vmovl_s16(vget_low_s16(s16)));
        float32x4_t sf1 = vcvtq_f32_s32(vmovl_s16(vget_high_s16(s16)));
        vst1q_f32(dst + i, vfmaq_f32(vld1q_f32(dst + i), sf0, va));
        vst1q_f32(dst + i + 4, vfmaq_f32(vld1q_f32(dst + i + 4), sf1, va));
    }
    for (; i < n; i++) {
        dst[i] += alpha * (float)src[i];
    }
#else
    for (size_t i = 0; i < n; i++) {
        dst[i] += alpha * (float)src[i];
    }
#endif
}

/* =========================================================================
 * 1. Paged KV-Cache Block Pool & Prefix Sharing
 * ========================================================================= */

static void kv_hash_remove(PhaseKvPool *pool, uint32_t block_id) {
    if (!pool->meta[block_id].is_cached) {
        return;
    }
    uint32_t bkt = (uint32_t)(pool->meta[block_id].prefix_hash & (PHASE_KV_MAX_PREFIX_BUCKETS - 1u));
    uint32_t *pp = &pool->buckets[bkt];
    while (*pp != PHASE_KV_INVALID_BLOCK) {
        if (*pp == block_id) {
            *pp = pool->meta[block_id].hash_next;
            pool->meta[block_id].hash_next = PHASE_KV_INVALID_BLOCK;
            pool->meta[block_id].is_cached = 0;
            return;
        }
        pp = &pool->meta[*pp].hash_next;
    }
    pool->meta[block_id].is_cached = 0;
}

int phase_kv_pool_init(PhaseKvPool *pool, uint32_t num_blocks, uint32_t page_size, uint32_t d_entry) {
    if (!pool || num_blocks == 0 || page_size == 0 || d_entry == 0) {
        return -1;
    }
    memset(pool, 0, sizeof(*pool));
    size_t slab_elems = (size_t)num_blocks * (size_t)page_size * (size_t)d_entry;
    pool->data = (float *)calloc(slab_elems, sizeof(float));
    pool->meta = (PhaseKvBlockMeta *)calloc(num_blocks, sizeof(PhaseKvBlockMeta));
    pool->freelist = (uint32_t *)malloc((size_t)num_blocks * sizeof(uint32_t));
    if (!pool->data || !pool->meta || !pool->freelist) {
        phase_kv_pool_free(pool);
        return -1;
    }
    pool->num_blocks = num_blocks;
    pool->page_size = page_size;
    pool->d_entry = d_entry;
    pool->freelist_top = num_blocks;
    for (uint32_t i = 0; i < num_blocks; i++) {
        pool->freelist[i] = (num_blocks - 1u) - i;
        pool->meta[i].in_freelist = 1u;
        pool->meta[i].hash_next = PHASE_KV_INVALID_BLOCK;
    }
    for (uint32_t b = 0; b < PHASE_KV_MAX_PREFIX_BUCKETS; b++) {
        pool->buckets[b] = PHASE_KV_INVALID_BLOCK;
    }
    return 0;
}

void phase_kv_pool_free(PhaseKvPool *pool) {
    if (!pool) return;
    free(pool->data);
    free(pool->meta);
    free(pool->freelist);
    memset(pool, 0, sizeof(*pool));
}

size_t phase_kv_pool_bytes_per_token(const PhaseKvPool *pool) {
    if (!pool) return 0;
    return (size_t)pool->d_entry * sizeof(float);
}

static uint32_t kv_evict_lru_cached(PhaseKvPool *pool) {
    uint32_t victim = PHASE_KV_INVALID_BLOCK;
    uint64_t oldest = UINT64_MAX;
    for (uint32_t i = 0; i < pool->num_blocks; i++) {
        if (pool->meta[i].refcount == 0u && pool->meta[i].is_cached) {
            if (pool->meta[i].last_access < oldest) {
                oldest = pool->meta[i].last_access;
                victim = i;
            }
        }
    }
    if (victim != PHASE_KV_INVALID_BLOCK) {
        kv_hash_remove(pool, victim);
        pool->evictions++;
    }
    return victim;
}

uint32_t phase_kv_pool_alloc_block(PhaseKvPool *pool) {
    if (!pool) return PHASE_KV_INVALID_BLOCK;
    uint32_t bid = PHASE_KV_INVALID_BLOCK;
    if (pool->freelist_top > 0u) {
        bid = pool->freelist[--pool->freelist_top];
        pool->meta[bid].in_freelist = 0u;
    } else {
        bid = kv_evict_lru_cached(pool);
        if (bid == PHASE_KV_INVALID_BLOCK) {
            return PHASE_KV_INVALID_BLOCK;
        }
    }
    pool->meta[bid].refcount = 1u;
    pool->meta[bid].filled_tokens = 0u;
    pool->meta[bid].prefix_hash = 0u;
    pool->meta[bid].last_access = ++pool->access_clock;
    pool->active_blocks++;
    if (pool->active_blocks > pool->peak_blocks) {
        pool->peak_blocks = pool->active_blocks;
    }
    pool->alloc_ops++;
    return bid;
}

void phase_kv_pool_release_block(PhaseKvPool *pool, uint32_t block_id) {
    if (!pool || block_id >= pool->num_blocks) return;
    PhaseKvBlockMeta *m = &pool->meta[block_id];
    if (m->refcount == 0u) return;
    m->refcount--;
    if (m->refcount == 0u) {
        pool->active_blocks--;
        m->last_access = ++pool->access_clock;
        if (!m->is_cached && !m->in_freelist) {
            m->filled_tokens = 0u;
            m->prefix_hash = 0u;
            pool->freelist[pool->freelist_top++] = block_id;
            m->in_freelist = 1u;
        }
    }
}

int phase_kv_pool_insert_prefix(PhaseKvPool *pool, uint32_t block_id, uint64_t prefix_hash) {
    if (!pool || block_id >= pool->num_blocks || prefix_hash == 0u) return -1;
    PhaseKvBlockMeta *m = &pool->meta[block_id];
    if (m->filled_tokens != pool->page_size) return -1;
    if (m->is_cached) {
        if (m->prefix_hash == prefix_hash) return 0;
        kv_hash_remove(pool, block_id);
    }
    uint32_t existing = phase_kv_pool_lookup_prefix(pool, prefix_hash);
    if (existing != PHASE_KV_INVALID_BLOCK) {
        return 0;
    }
    uint32_t bkt = (uint32_t)(prefix_hash & (PHASE_KV_MAX_PREFIX_BUCKETS - 1u));
    m->prefix_hash = prefix_hash;
    m->hash_next = pool->buckets[bkt];
    m->is_cached = 1u;
    pool->buckets[bkt] = block_id;
    return 0;
}

uint32_t phase_kv_pool_lookup_prefix(PhaseKvPool *pool, uint64_t prefix_hash) {
    if (!pool || prefix_hash == 0u) return PHASE_KV_INVALID_BLOCK;
    uint32_t bkt = (uint32_t)(prefix_hash & (PHASE_KV_MAX_PREFIX_BUCKETS - 1u));
    uint32_t cur = pool->buckets[bkt];
    while (cur != PHASE_KV_INVALID_BLOCK) {
        if (pool->meta[cur].is_cached && pool->meta[cur].prefix_hash == prefix_hash) {
            pool->meta[cur].last_access = ++pool->access_clock;
            return cur;
        }
        cur = pool->meta[cur].hash_next;
    }
    return PHASE_KV_INVALID_BLOCK;
}

int phase_kv_seq_init(PhaseKvSeq *seq, uint32_t initial_cap_blocks) {
    if (!seq) return -1;
    memset(seq, 0, sizeof(*seq));
    uint32_t cap = (initial_cap_blocks == 0u) ? 8u : initial_cap_blocks;
    seq->block_ids = (uint32_t *)malloc((size_t)cap * sizeof(uint32_t));
    if (!seq->block_ids) return -1;
    seq->cap_blocks = cap;
    seq->rolling_hash = 14695981039346656037ULL;
    return 0;
}

void phase_kv_seq_free(PhaseKvPool *pool, PhaseKvSeq *seq) {
    if (!seq) return;
    if (pool && seq->block_ids) {
        for (uint32_t i = 0; i < seq->num_blocks; i++) {
            phase_kv_pool_release_block(pool, seq->block_ids[i]);
        }
    }
    free(seq->block_ids);
    memset(seq, 0, sizeof(*seq));
}

static int seq_ensure_cap(PhaseKvSeq *seq, uint32_t needed) {
    if (needed <= seq->cap_blocks) return 0;
    uint32_t new_cap = seq->cap_blocks ? seq->cap_blocks * 2u : 8u;
    while (new_cap < needed) new_cap *= 2u;
    uint32_t *nb = (uint32_t *)realloc(seq->block_ids, (size_t)new_cap * sizeof(uint32_t));
    if (!nb) return -1;
    seq->block_ids = nb;
    seq->cap_blocks = new_cap;
    return 0;
}

int phase_kv_seq_append(PhaseKvPool *pool, PhaseKvSeq *seq, const float *token_vec, uint64_t token_id) {
    if (!pool || !seq || !token_vec) return -1;
    uint32_t pos = seq->len_tokens;
    uint32_t log_blk = pos / pool->page_size;
    uint32_t offset = pos % pool->page_size;

    if (log_blk >= seq->num_blocks) {
        if (seq_ensure_cap(seq, log_blk + 1u) != 0) return -1;
        uint32_t bid = phase_kv_pool_alloc_block(pool);
        if (bid == PHASE_KV_INVALID_BLOCK) return -1;
        seq->block_ids[seq->num_blocks++] = bid;
    }

    uint32_t phys = seq->block_ids[log_blk];
    float *dst = pool->data + ((size_t)phys * pool->page_size + offset) * pool->d_entry;
    memcpy(dst, token_vec, (size_t)pool->d_entry * sizeof(float));

    seq->rolling_hash = phase_kv_fnv1a64(&token_id, sizeof(token_id), seq->rolling_hash);
    seq->len_tokens++;
    if (offset + 1u > pool->meta[phys].filled_tokens) {
        pool->meta[phys].filled_tokens = (uint16_t)(offset + 1u);
    }
    pool->meta[phys].last_access = ++pool->access_clock;

    if (offset + 1u == pool->page_size) {
        (void)phase_kv_pool_insert_prefix(pool, phys, seq->rolling_hash);
    }
    return 0;
}

int phase_kv_seq_try_share_prefix(PhaseKvPool *pool, PhaseKvSeq *seq, uint64_t prefix_hash) {
    if (!pool || !seq) return 0;
    if ((seq->len_tokens % pool->page_size) != 0u) return 0;
    uint32_t bid = phase_kv_pool_lookup_prefix(pool, prefix_hash);
    if (bid == PHASE_KV_INVALID_BLOCK) {
        pool->prefix_misses++;
        return 0;
    }
    if (seq_ensure_cap(seq, seq->num_blocks + 1u) != 0) return 0;
    if (pool->meta[bid].refcount == 0u) {
        pool->active_blocks++;
        if (pool->active_blocks > pool->peak_blocks) {
            pool->peak_blocks = pool->active_blocks;
        }
    }
    pool->meta[bid].refcount++;
    pool->meta[bid].last_access = ++pool->access_clock;
    seq->block_ids[seq->num_blocks++] = bid;
    seq->len_tokens += pool->page_size;
    seq->rolling_hash = prefix_hash;
    pool->prefix_hits++;
    return 1;
}

int phase_kv_seq_truncate(PhaseKvPool *pool, PhaseKvSeq *seq, uint32_t new_len_tokens) {
    if (!pool || !seq || new_len_tokens > seq->len_tokens) return -1;
    uint32_t keep_blocks = (new_len_tokens == 0u)
        ? 0u
        : ((new_len_tokens + pool->page_size - 1u) / pool->page_size);
    while (seq->num_blocks > keep_blocks) {
        uint32_t bid = seq->block_ids[--seq->num_blocks];
        phase_kv_pool_release_block(pool, bid);
    }
    seq->len_tokens = new_len_tokens;
    return 0;
}

const float *phase_kv_seq_token_ptr(const PhaseKvPool *pool, const PhaseKvSeq *seq, uint32_t pos) {
    if (!pool || !seq || pos >= seq->len_tokens) return NULL;
    uint32_t log_blk = pos / pool->page_size;
    uint32_t offset = pos % pool->page_size;
    if (log_blk >= seq->num_blocks) return NULL;
    uint32_t phys = seq->block_ids[log_blk];
    return pool->data + ((size_t)phys * pool->page_size + offset) * pool->d_entry;
}

/* =========================================================================
 * 2. Multi-Head Latent Attention (MLA) Compression & Absorbed Decode
 * ========================================================================= */

size_t phase_mla_mha_bytes_per_token(const PhaseMlaConfig *cfg) {
    if (!cfg) return 0;
    return 2u * cfg->num_heads * cfg->head_dim * sizeof(float);
}

size_t phase_mla_f32_bytes_per_token(const PhaseMlaConfig *cfg) {
    if (!cfg) return 0;
    return (cfg->d_latent + cfg->d_rope) * sizeof(float);
}

size_t phase_mla_int8_bytes_per_token(const PhaseMlaConfig *cfg) {
    if (!cfg) return 0;
    return (cfg->d_latent + cfg->d_rope) * sizeof(int8_t) + sizeof(float);
}

void phase_mla_quantize_entry_i8(const float *src, size_t dim, int8_t *dst_q, float *out_scale) {
    float max_abs = 0.0f;
    for (size_t i = 0; i < dim; i++) {
        float a = fabsf(src[i]);
        if (a > max_abs) max_abs = a;
    }
    float scale = (max_abs > 1e-12f) ? (max_abs / 127.0f) : 1.0f;
    float inv_scale = 1.0f / scale;
    for (size_t i = 0; i < dim; i++) {
        float v = src[i] * inv_scale;
        if (v > 127.0f) v = 127.0f;
        if (v < -127.0f) v = -127.0f;
        dst_q[i] = (int8_t)lrintf(v);
    }
    if (out_scale) *out_scale = scale;
}

void phase_mla_dequantize_entry_i8(const int8_t *src_q, float scale, size_t dim, float *dst) {
    for (size_t i = 0; i < dim; i++) {
        dst[i] = (float)src_q[i] * scale;
    }
}

int phase_mla_decode_reference_f32(
    const PhaseMlaConfig *cfg,
    const PhaseKvPool *pool,
    const PhaseKvSeq *seq,
    const float *q_nope,
    const float *q_rope,
    const float *w_uk,
    const float *w_uv,
    float *out,
    float *scratch,
    size_t scratch_len
) {
    if (!cfg || !pool || !seq || !q_nope || !q_rope || !w_uk || !w_uv || !out) return -1;
    if (pool->d_entry != cfg->d_latent + cfg->d_rope) return -1;
    uint32_t T = seq->len_tokens;
    if (T == 0u) return -1;

    size_t H = cfg->num_heads, D = cfg->head_dim, L = cfg->d_latent, R = cfg->d_rope;
    size_t need = (size_t)T + 2u * D;
    int own_scratch = 0;
    float *buf = scratch;
    if (!buf || scratch_len < need) {
        buf = (float *)malloc(need * sizeof(float));
        if (!buf) return -1;
        own_scratch = 1;
    }
    float *scores = buf;
    float *k_tmp = scores + T;
    float *v_tmp = k_tmp + D;
    float inv_sqrt = 1.0f / sqrtf((float)(D + R));

    for (size_t h = 0; h < H; h++) {
        const float *qh_nope = q_nope + h * D;
        const float *qh_rope = q_rope + h * R;
        const float *wk_h = w_uk + h * D * L;
        const float *wv_h = w_uv + h * D * L;

        float max_s = -FLT_MAX;
        for (uint32_t t = 0; t < T; t++) {
            const float *kv_t = phase_kv_seq_token_ptr(pool, seq, t);
            const float *c_kv = kv_t;
            const float *k_rope = kv_t + L;
            for (size_t d = 0; d < D; d++) {
                k_tmp[d] = phase_dot_f32(wk_h + d * L, c_kv, L);
            }
            float s = (phase_dot_f32(qh_nope, k_tmp, D) + phase_dot_f32(qh_rope, k_rope, R)) * inv_sqrt;
            scores[t] = s;
            if (s > max_s) max_s = s;
        }

        float sum_e = 0.0f;
        for (uint32_t t = 0; t < T; t++) {
            scores[t] = expf(scores[t] - max_s);
            sum_e += scores[t];
        }
        float inv_sum = 1.0f / sum_e;
        float *oh = out + h * D;
        memset(oh, 0, D * sizeof(float));

        for (uint32_t t = 0; t < T; t++) {
            const float *c_kv = phase_kv_seq_token_ptr(pool, seq, t);
            for (size_t d = 0; d < D; d++) {
                v_tmp[d] = phase_dot_f32(wv_h + d * L, c_kv, L);
            }
            float p = scores[t] * inv_sum;
            phase_axpy_f32(oh, v_tmp, p, D);
        }
    }

    if (own_scratch) free(buf);
    return 0;
}

int phase_mla_decode_absorbed_f32(
    const PhaseMlaConfig *cfg,
    const PhaseKvPool *pool,
    const PhaseKvSeq *seq,
    const float *q_nope,
    const float *q_rope,
    const float *w_uk,
    const float *w_uv,
    float *out,
    float *scratch,
    size_t scratch_len
) {
    if (!cfg || !pool || !seq || !q_nope || !q_rope || !w_uk || !w_uv || !out) return -1;
    if (pool->d_entry != cfg->d_latent + cfg->d_rope) return -1;
    uint32_t T = seq->len_tokens;
    if (T == 0u) return -1;

    size_t H = cfg->num_heads, D = cfg->head_dim, L = cfg->d_latent, R = cfg->d_rope;
    size_t need = (size_t)T + 2u * L;
    int own_scratch = 0;
    float *buf = scratch;
    if (!buf || scratch_len < need) {
        buf = (float *)malloc(need * sizeof(float));
        if (!buf) return -1;
        own_scratch = 1;
    }
    float *scores = buf;
    float *q_abs = scores + T;
    float *o_lat = q_abs + L;
    float inv_sqrt = 1.0f / sqrtf((float)(D + R));

    for (size_t h = 0; h < H; h++) {
        const float *qh_nope = q_nope + h * D;
        const float *qh_rope = q_rope + h * R;
        const float *wk_h = w_uk + h * D * L;
        const float *wv_h = w_uv + h * D * L;

        /* Absorb W_uk into q_nope ONCE per head (pre-scaled by 1/sqrt(D+R)) */
        memset(q_abs, 0, L * sizeof(float));
        for (size_t d = 0; d < D; d++) {
            phase_axpy_f32(q_abs, wk_h + d * L, qh_nope[d] * inv_sqrt, L);
        }

        /* Single-pass online softmax (FlashDecoding) over paged latent KV cache */
        memset(o_lat, 0, L * sizeof(float));
        float max_s = -FLT_MAX;
        float sum_e = 0.0f;
        uint32_t pos = 0u;
        for (uint32_t bi = 0u; bi < seq->num_blocks && pos < T; bi++) {
            uint32_t phys = seq->block_ids[bi];
            const float *blk_base = pool->data + (size_t)phys * pool->page_size * pool->d_entry;
            uint32_t lim = T - pos;
            if (lim > pool->page_size) lim = pool->page_size;
            for (uint32_t off = 0u; off < lim; off++, pos++) {
                const float *kv_t = blk_base + (size_t)off * pool->d_entry;
                float s = phase_dot_f32(q_abs, kv_t, L) + phase_dot_f32(qh_rope, kv_t + L, R) * inv_sqrt;
                if (s > max_s) {
                    float alpha = (pos == 0u) ? 0.0f : expf(max_s - s);
                    if (pos > 0u) {
                        for (size_t l = 0; l < L; l++) o_lat[l] *= alpha;
                        sum_e *= alpha;
                    }
                    max_s = s;
                    sum_e += 1.0f;
                    phase_axpy_f32(o_lat, kv_t, 1.0f, L);
                } else {
                    float w = expf(s - max_s);
                    sum_e += w;
                    phase_axpy_f32(o_lat, kv_t, w, L);
                }
            }
        }
        float inv_sum = 1.0f / sum_e;
        for (size_t l = 0; l < L; l++) o_lat[l] *= inv_sum;

        /* Project latent output up ONCE per head: out[h] = o_lat @ W_uv^T */
        float *oh = out + h * D;
        for (size_t d = 0; d < D; d++) {
            oh[d] = phase_dot_f32(wv_h + d * L, o_lat, L);
        }
    }

    if (own_scratch) free(buf);
    return 0;
}

int phase_mla_decode_absorbed_i8(
    const PhaseMlaConfig *cfg,
    const int8_t *kv_q,
    const float *kv_scale,
    uint32_t seq_len,
    const float *q_nope,
    const float *q_rope,
    const float *w_uk,
    const float *w_uv,
    float *out,
    float *scratch,
    size_t scratch_len
) {
    if (!cfg || !kv_q || !kv_scale || seq_len == 0u || !q_nope || !q_rope || !w_uk || !w_uv || !out) {
        return -1;
    }
    size_t H = cfg->num_heads, D = cfg->head_dim, L = cfg->d_latent, R = cfg->d_rope;
    size_t stride = L + R;
    /* 1-pass online softmax FlashDecoding + pre-scaled q_abs/q_rope_sc:
     * eliminates scores[seq_len] buffer traffic, 2 extra kv_q passes,
     * and per-token inv_sqrt scaling while keeping exact numerical parity. */
    size_t need = 2u * L + R;
    int own_scratch = 0;
    float *buf = scratch;
    if (!buf || scratch_len < need) {
        buf = (float *)malloc(need * sizeof(float));
        if (!buf) return -1;
        own_scratch = 1;
    }
    float *q_abs = buf;
    float *o_lat = q_abs + L;
    float *q_rope_sc = o_lat + L;
    float inv_sqrt = 1.0f / sqrtf((float)(D + R));

    for (size_t h = 0; h < H; h++) {
        const float *qh_nope = q_nope + h * D;
        const float *qh_rope = q_rope + h * R;
        const float *wk_h = w_uk + h * D * L;
        const float *wv_h = w_uv + h * D * L;

        memset(q_abs, 0, L * sizeof(float));
        for (size_t d = 0; d < D; d++) {
            phase_axpy_f32(q_abs, wk_h + d * L, qh_nope[d] * inv_sqrt, L);
        }
        for (size_t r = 0; r < R; r++) {
            q_rope_sc[r] = qh_rope[r] * inv_sqrt;
        }

        float max_s = -FLT_MAX;
        float sum_e = 0.0f;
        memset(o_lat, 0, L * sizeof(float));
        for (uint32_t t = 0u; t < seq_len; t++) {
            const int8_t *row = kv_q + (size_t)t * stride;
            float sc = kv_scale[t];
            float s = (phase_dot_f32_i8(q_abs, row, L) + phase_dot_f32_i8(q_rope_sc, row + L, R)) * sc;
            if (s > max_s) {
                float alpha = (t == 0u) ? 0.0f : expf(max_s - s);
                max_s = s;
                sum_e = sum_e * alpha + 1.0f;
                for (size_t l = 0; l < L; l++) o_lat[l] *= alpha;
                phase_axpy_i8_f32(o_lat, row, sc, L);
            } else {
                float w = expf(s - max_s);
                sum_e += w;
                phase_axpy_i8_f32(o_lat, row, w * sc, L);
            }
        }
        float inv_sum = 1.0f / sum_e;
        for (size_t l = 0; l < L; l++) o_lat[l] *= inv_sum;

        float *oh = out + h * D;
        for (size_t d = 0; d < D; d++) {
            oh[d] = phase_dot_f32(wv_h + d * L, o_lat, L);
        }
    }

    if (own_scratch) free(buf);
    return 0;
}

/* =========================================================================
 * 3. Multi-Token Prediction (MTP) Speculative Decode Verification
 * ========================================================================= */

static uint32_t argmax_f32(const float *v, size_t n) {
    uint32_t best = 0u;
    float best_val = v[0];
    for (size_t i = 1; i < n; i++) {
        if (v[i] > best_val) {
            best_val = v[i];
            best = (uint32_t)i;
        }
    }
    return best;
}

PhaseMtpVerifyResult phase_mtp_verify_greedy(
    const uint32_t *draft_tokens,
    size_t k_draft,
    const float *target_logits,
    size_t vocab_size,
    uint32_t *out_tokens
) {
    PhaseMtpVerifyResult res;
    res.accepted_draft = 0u;
    res.bonus_token = 0u;
    res.emitted_count = 0u;
    if (!target_logits || vocab_size == 0u || !out_tokens) return res;

    size_t accepted = 0u;
    for (size_t i = 0; i < k_draft; i++) {
        uint32_t tgt = argmax_f32(target_logits + i * vocab_size, vocab_size);
        if (draft_tokens && draft_tokens[i] == tgt) {
            out_tokens[accepted++] = tgt;
        } else {
            out_tokens[accepted] = tgt;
            res.accepted_draft = accepted;
            res.bonus_token = tgt;
            res.emitted_count = (uint32_t)(accepted + 1u);
            return res;
        }
    }

    uint32_t bonus = argmax_f32(target_logits + k_draft * vocab_size, vocab_size);
    out_tokens[accepted] = bonus;
    res.accepted_draft = accepted;
    res.bonus_token = bonus;
    res.emitted_count = (uint32_t)(accepted + 1u);
    return res;
}

static uint32_t sample_categorical(const float *probs, size_t n, float u) {
    float c = 0.0f;
    for (size_t i = 0; i < n; i++) {
        c += probs[i];
        if (u < c) return (uint32_t)i;
    }
    return (uint32_t)(n - 1u);
}

PhaseMtpVerifyResult phase_mtp_verify_sampling(
    const uint32_t *draft_tokens,
    size_t k_draft,
    const float *draft_probs,
    const float *target_probs,
    size_t vocab_size,
    const float *uniform_u,
    float fallback_u,
    uint32_t *out_tokens
) {
    PhaseMtpVerifyResult res;
    res.accepted_draft = 0u;
    res.bonus_token = 0u;
    res.emitted_count = 0u;
    if (!target_probs || vocab_size == 0u || !out_tokens) return res;

    size_t accepted = 0u;
    for (size_t i = 0; i < k_draft; i++) {
        uint32_t d = draft_tokens[i];
        const float *pt = target_probs + i * vocab_size;
        const float *pd = draft_probs + i * vocab_size;
        float pd_val = (d < vocab_size && pd[d] > 1e-12f) ? pd[d] : 1e-12f;
        float pt_val = (d < vocab_size) ? pt[d] : 0.0f;
        float accept_prob = pt_val / pd_val;
        if (accept_prob > 1.0f) accept_prob = 1.0f;

        if (uniform_u[i] <= accept_prob) {
            out_tokens[accepted++] = d;
        } else {
            float z = 0.0f;
            for (size_t v = 0; v < vocab_size; v++) {
                float diff = pt[v] - pd[v];
                if (diff > 0.0f) z += diff;
            }
            uint32_t corr = 0u;
            if (z > 1e-12f) {
                float target = fallback_u * z;
                float c = 0.0f;
                for (size_t v = 0; v < vocab_size; v++) {
                    float diff = pt[v] - pd[v];
                    if (diff > 0.0f) {
                        c += diff;
                        if (target <= c) {
                            corr = (uint32_t)v;
                            break;
                        }
                    }
                }
            } else {
                corr = sample_categorical(pt, vocab_size, fallback_u);
            }
            out_tokens[accepted] = corr;
            res.accepted_draft = accepted;
            res.bonus_token = corr;
            res.emitted_count = (uint32_t)(accepted + 1u);
            return res;
        }
    }

    uint32_t bonus = sample_categorical(target_probs + k_draft * vocab_size, vocab_size, fallback_u);
    out_tokens[accepted] = bonus;
    res.accepted_draft = accepted;
    res.bonus_token = bonus;
    res.emitted_count = (uint32_t)(accepted + 1u);
    return res;
}

/* =========================================================================
 * Packed Symmetric INT4 MLA Latent KV Codec (2 values/byte in [-7, +7])
 * ========================================================================= */
size_t phase_mla_int4_bytes_per_token(const PhaseMlaConfig *cfg) {
    if (!cfg) return 0u;
    size_t dim = cfg->d_latent + cfg->d_rope;
    return ((dim + 1u) / 2u) + sizeof(float);
}

static inline uint8_t phase_mla_pack_i4(int v) {
    if (v > 7) v = 7;
    if (v < -7) v = -7;
    return (uint8_t)(v & 0x0F);
}

static inline int phase_mla_unpack_i4(uint8_t nib) {
    int v = (int)(nib & 0x0F);
    return (v >= 8) ? (v - 16) : v;
}

void phase_mla_quantize_entry_i4(const float *src, size_t dim, uint8_t *dst_packed, float *out_scale) {
    if (!src || !dst_packed || !out_scale || dim == 0u) return;
    float max_abs = 0.0f;
    for (size_t i = 0; i < dim; ++i) {
        float a = fabsf(src[i]);
        if (a > max_abs) max_abs = a;
    }
    if (max_abs < 1e-12f) {
        *out_scale = 0.0f;
        memset(dst_packed, 0, (dim + 1u) / 2u);
        return;
    }
    float scale = max_abs / 7.0f;
    float inv_scale = 1.0f / scale;
    *out_scale = scale;
    size_t nbytes = (dim + 1u) / 2u;
    for (size_t b = 0; b < nbytes; ++b) {
        size_t i0 = b * 2u;
        size_t i1 = i0 + 1u;
        int q0 = (int)lrintf(src[i0] * inv_scale);
        int q1 = (i1 < dim) ? (int)lrintf(src[i1] * inv_scale) : 0;
        dst_packed[b] = (uint8_t)(phase_mla_pack_i4(q0) | (uint8_t)(phase_mla_pack_i4(q1) << 4));
    }
}

void phase_mla_dequantize_entry_i4(const uint8_t *src_packed, float scale, size_t dim, float *dst) {
    if (!src_packed || !dst || dim == 0u) return;
    for (size_t i = 0; i < dim; ++i) {
        uint8_t byte = src_packed[i >> 1];
        uint8_t nib = (i & 1u) ? (uint8_t)(byte >> 4) : (uint8_t)(byte & 0x0Fu);
        dst[i] = (float)phase_mla_unpack_i4(nib) * scale;
    }
}

int phase_mla_decode_absorbed_i4(
    const PhaseMlaConfig *cfg,
    const uint8_t *kv_packed,
    const float *kv_scale,
    uint32_t seq_len,
    const float *q_nope,
    const float *q_rope,
    const float *w_uk,
    const float *w_uv,
    float *out,
    float *scratch,
    size_t scratch_len
) {
    if (!cfg || !kv_packed || !kv_scale || seq_len == 0u || !q_nope || !q_rope || !w_uk || !w_uv || !out) {
        return -1;
    }
    size_t H = cfg->num_heads, D = cfg->head_dim, L = cfg->d_latent, R = cfg->d_rope;
    size_t dim = L + R;
    size_t packed_stride = (dim + 1u) / 2u;
    size_t need = 3u * L + 2u * R;
    int own_scratch = 0;
    float *buf = scratch;
    if (!buf || scratch_len < need) {
        buf = (float *)malloc(need * sizeof(float));
        if (!buf) return -1;
        own_scratch = 1;
    }
    float *q_abs = buf;
    float *o_lat = q_abs + L;
    float *q_rope_sc = o_lat + L;
    float *kv_tmp = q_rope_sc + R; /* dim = L + R */
    float inv_sqrt = 1.0f / sqrtf((float)(D + R));

    for (size_t h = 0; h < H; h++) {
        const float *qh_nope = q_nope + h * D;
        const float *qh_rope = q_rope + h * R;
        const float *wk_h = w_uk + h * D * L;
        const float *wv_h = w_uv + h * D * L;

        memset(q_abs, 0, L * sizeof(float));
        for (size_t d = 0; d < D; d++) {
            phase_axpy_f32(q_abs, wk_h + d * L, qh_nope[d] * inv_sqrt, L);
        }
        for (size_t r = 0; r < R; r++) {
            q_rope_sc[r] = qh_rope[r] * inv_sqrt;
        }

        /* 1-pass online softmax FlashDecoding (branch-skip alpha + fused nibble dot/scale) */
        static const float k_i4_lo[16] = {
            0.f, 1.f, 2.f, 3.f, 4.f, 5.f, 6.f, 7.f,
           -8.f,-7.f,-6.f,-5.f,-4.f,-3.f,-2.f,-1.f
        };
        float m_prev = -1e30f;
        float denom = 0.0f;
        memset(o_lat, 0, L * sizeof(float));
        for (uint32_t t = 0; t < seq_len; t++) {
            const uint8_t *pk = kv_packed + (size_t)t * packed_stride;
            float sc = kv_scale[t];
            float dot_l = 0.0f;
            size_t i = 0u;
            for (; i + 1u < L; i += 2u) {
                uint8_t b = pk[i >> 1];
                float v0 = k_i4_lo[b & 0x0Fu];
                float v1 = k_i4_lo[b >> 4];
                kv_tmp[i] = v0;
                kv_tmp[i + 1u] = v1;
                dot_l += q_abs[i] * v0 + q_abs[i + 1u] * v1;
            }
            if (i < L) {
                uint8_t b = pk[i >> 1];
                float v0 = ((i & 1u) == 0u) ? k_i4_lo[b & 0x0Fu] : k_i4_lo[b >> 4];
                kv_tmp[i] = v0;
                dot_l += q_abs[i] * v0;
            }
            float dot_r = 0.0f;
            for (size_t r = 0u; r < R; r++) {
                size_t idx = L + r;
                uint8_t b = pk[idx >> 1];
                float vr = ((idx & 1u) == 0u) ? k_i4_lo[b & 0x0Fu] : k_i4_lo[b >> 4];
                dot_r += q_rope_sc[r] * vr;
            }
            float score = (dot_l + dot_r) * sc;
            float p;
            if (score > m_prev) {
                float alpha = (t == 0u) ? 0.0f : expf(m_prev - score);
                m_prev = score;
                denom = denom * alpha + 1.0f;
                p = sc;
                if (t == 0u) {
                    for (size_t l = 0; l < L; l++) o_lat[l] = p * kv_tmp[l];
                } else {
                    for (size_t l = 0; l < L; l++) o_lat[l] = o_lat[l] * alpha + p * kv_tmp[l];
                }
            } else {
                p = expf(score - m_prev);
                denom += p;
                float ps = p * sc;
                for (size_t l = 0; l < L; l++) o_lat[l] += ps * kv_tmp[l];
            }
        }
        float inv_denom = (denom > 0.0f) ? (1.0f / denom) : 0.0f;
        for (size_t l = 0; l < L; l++) o_lat[l] *= inv_denom;

        float *out_h = out + h * D;
        for (size_t d = 0; d < D; d++) {
            out_h[d] = phase_dot_f32(o_lat, wv_h + d * L, L);
        }
    }
    if (own_scratch) free(buf);
    return 0;
}

/* -------------------------------------------------------------------------
 * Zero-Copy Read-Only File mmap & Typed Tensor Slice Readers (GGUF/Safetensors)
 * ------------------------------------------------------------------------- */
#define PHASE_MMAP_MAX_HANDLES 256

typedef struct {
    const uint8_t *base;
    size_t size;
    int active;
} phase_mmap_slot_t;

static pthread_mutex_t g_phase_mmap_mu = PTHREAD_MUTEX_INITIALIZER;
static phase_mmap_slot_t g_phase_mmap_slots[PHASE_MMAP_MAX_HANDLES];
static int64_t g_phase_mmap_live = 0;
static phase_mmap_close_hook_t g_phase_mmap_close_hook = NULL;

void phase_mmap_set_close_hook(phase_mmap_close_hook_t hook) {
    pthread_mutex_lock(&g_phase_mmap_mu);
    g_phase_mmap_close_hook = hook;
    pthread_mutex_unlock(&g_phase_mmap_mu);
}

static float phase_f16_bits_to_f32(uint16_t h) {
    uint32_t sign = (uint32_t)(h >> 15) << 31;
    uint32_t exp = (uint32_t)((h >> 10) & 0x1Fu);
    uint32_t mant = (uint32_t)(h & 0x03FFu);
    uint32_t bits = 0u;
    if (exp == 0u) {
        if (mant == 0u) {
            bits = sign;
        } else {
            exp = 1u;
            while ((mant & 0x0400u) == 0u) {
                mant <<= 1;
                exp -= 1u;
            }
            mant &= 0x03FFu;
            bits = sign | ((exp + 112u) << 23) | (mant << 13);
        }
    } else if (exp == 31u) {
        bits = sign | 0x7F800000u | (mant << 13);
    } else {
        bits = sign | ((exp + 112u) << 23) | (mant << 13);
    }
    float out = 0.0f;
    memcpy(&out, &bits, sizeof(out));
    return out;
}

static float phase_bf16_bits_to_f32(uint16_t b) {
    uint32_t bits = ((uint32_t)b) << 16;
    float out = 0.0f;
    memcpy(&out, &bits, sizeof(out));
    return out;
}

int64_t phase_mmap_open(const char *path, size_t path_len) {
    if (path == NULL || path_len == 0u || path_len >= 4096u) {
        return -1;
    }
    for (size_t i = 0u; i < path_len; ++i) {
        if (path[i] == '\0') {
            return -2;
        }
    }
    char path_buf[4096];
    memcpy(path_buf, path, path_len);
    path_buf[path_len] = '\0';

    int fd = open(path_buf, O_RDONLY);
    if (fd < 0) {
        return -3;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        (void)close(fd);
        return -3;
    }
    size_t fsize = (size_t)st.st_size;
    void *mapped = NULL;
    if (fsize > 0u) {
        mapped = mmap(NULL, fsize, PROT_READ, MAP_PRIVATE, fd, 0);
        if (mapped == MAP_FAILED) {
            (void)close(fd);
            return -4;
        }
    }
    (void)close(fd);

    pthread_mutex_lock(&g_phase_mmap_mu);
    int64_t handle = -5;
    for (int i = 0; i < PHASE_MMAP_MAX_HANDLES; ++i) {
        if (!g_phase_mmap_slots[i].active) {
            g_phase_mmap_slots[i].base = (const uint8_t *)mapped;
            g_phase_mmap_slots[i].size = fsize;
            g_phase_mmap_slots[i].active = 1;
            g_phase_mmap_live += 1;
            handle = (int64_t)(i + 1);
            break;
        }
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);

    if (handle < 0 && mapped != NULL && fsize > 0u) {
        (void)munmap(mapped, fsize);
    }
    return handle;
}

int64_t phase_mmap_close(int64_t handle) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES) {
        return -1;
    }
    const uint8_t *base = NULL;
    size_t size = 0u;
    int was_active = 0;
    phase_mmap_close_hook_t close_hook = NULL;

    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (slot->active) {
        base = slot->base;
        size = slot->size;
        slot->base = NULL;
        slot->size = 0u;
        slot->active = 0;
        g_phase_mmap_live -= 1;
        was_active = 1;
        close_hook = g_phase_mmap_close_hook;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);

    if (!was_active) {
        return -1;
    }
    if (close_hook != NULL && base != NULL && size > 0u) {
        close_hook(handle, base, size);
    }
    if (base != NULL && size > 0u) {
        if (munmap((void *)base, size) != 0) {
            return -2;
        }
    }
    return 0;
}

int64_t phase_mmap_size(int64_t handle) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES) {
        return -1;
    }
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t sz = slot->active ? (int64_t)slot->size : -1;
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return sz;
}

int32_t phase_mmap_get_mapping(int64_t handle, const uint8_t **out_base, size_t *out_size) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || out_base == NULL || out_size == NULL) {
        return -1;
    }
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (!slot->active || slot->base == NULL) {
        pthread_mutex_unlock(&g_phase_mmap_mu);
        return -1;
    }
    *out_base = slot->base;
    *out_size = slot->size;
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return 0;
}

int64_t phase_mmap_live_handles(void) {
    pthread_mutex_lock(&g_phase_mmap_mu);
    int64_t live = g_phase_mmap_live;
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return live;
}

int64_t phase_mmap_read_u8(int64_t handle, int64_t offset) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t out = -1;
    if (slot->active && slot->base != NULL && off < slot->size) {
        out = (int64_t)slot->base[off];
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return out;
}

int64_t phase_mmap_read_u32_le(int64_t handle, int64_t offset) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t out = -1;
    if (slot->active && slot->base != NULL && off <= slot->size && (slot->size - off) >= 4u) {
        const uint8_t *p = slot->base + off;
        uint32_t v = ((uint32_t)p[0])
            | (((uint32_t)p[1]) << 8)
            | (((uint32_t)p[2]) << 16)
            | (((uint32_t)p[3]) << 24);
        out = (int64_t)v;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return out;
}

int64_t phase_mmap_read_i64_le(int64_t handle, int64_t offset) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return 0;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t out = 0;
    if (slot->active && slot->base != NULL && off <= slot->size && (slot->size - off) >= 8u) {
        const uint8_t *p = slot->base + off;
        uint64_t v = ((uint64_t)p[0])
            | (((uint64_t)p[1]) << 8)
            | (((uint64_t)p[2]) << 16)
            | (((uint64_t)p[3]) << 24)
            | (((uint64_t)p[4]) << 32)
            | (((uint64_t)p[5]) << 40)
            | (((uint64_t)p[6]) << 48)
            | (((uint64_t)p[7]) << 56);
        memcpy(&out, &v, sizeof(out));
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return out;
}

int64_t phase_mmap_read_slice(
    int64_t handle,
    int64_t offset,
    uint8_t *out,
    size_t out_len
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t copied = -1;
    if (slot->active && off <= slot->size) {
        size_t avail = slot->size - off;
        size_t n = (out_len < avail) ? out_len : avail;
        if (n > 0u && slot->base != NULL) {
            memcpy(out, slot->base + off, n);
        }
        copied = (int64_t)n;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return copied;
}

int64_t phase_mmap_read_f32(
    int64_t handle,
    int64_t offset,
    float *out,
    size_t out_len
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t count = -1;
    if (slot->active && off <= slot->size) {
        size_t avail_elems = (slot->size - off) / 4u;
        size_t n = (out_len < avail_elems) ? out_len : avail_elems;
        if (n > 0u && slot->base != NULL) {
            memcpy(out, slot->base + off, n * sizeof(float));
        }
        count = (int64_t)n;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return count;
}

int64_t phase_mmap_read_f16_to_f32(
    int64_t handle,
    int64_t offset,
    float *out,
    size_t out_len
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t count = -1;
    if (slot->active && off <= slot->size) {
        size_t avail_elems = (slot->size - off) / 2u;
        size_t n = (out_len < avail_elems) ? out_len : avail_elems;
        if (n > 0u && slot->base != NULL) {
            const uint8_t *p = slot->base + off;
            for (size_t i = 0u; i < n; ++i) {
                uint16_t bits = (uint16_t)(((uint16_t)p[2u * i]) | (((uint16_t)p[2u * i + 1u]) << 8));
                out[i] = phase_f16_bits_to_f32(bits);
            }
        }
        count = (int64_t)n;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return count;
}

int64_t phase_mmap_read_bf16_to_f32(
    int64_t handle,
    int64_t offset,
    float *out,
    size_t out_len
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t count = -1;
    if (slot->active && off <= slot->size) {
        size_t avail_elems = (slot->size - off) / 2u;
        size_t n = (out_len < avail_elems) ? out_len : avail_elems;
        if (n > 0u && slot->base != NULL) {
            const uint8_t *p = slot->base + off;
            for (size_t i = 0u; i < n; ++i) {
                uint16_t bits = (uint16_t)(((uint16_t)p[2u * i]) | (((uint16_t)p[2u * i + 1u]) << 8));
                out[i] = phase_bf16_bits_to_f32(bits);
            }
        }
        count = (int64_t)n;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return count;
}


typedef struct {
    const uint8_t *base;
    const float *x;
    float *out;
    size_t rows;
    size_t cols;
    size_t chunk_rows;
} phase_mmap_matvec_ctx_t;

static float phase_dot_bf16_f32_row(const uint8_t *row_bytes, const float *x, size_t cols) {
    size_t j = 0u;
    float sum = 0.0f;
#if defined(__aarch64__) || defined(__ARM_NEON)
    if ((((uintptr_t)row_bytes) & 1u) == 0u) {
        const uint16_t *w16 = (const uint16_t *)row_bytes;
        float32x4_t acc0 = vdupq_n_f32(0.0f);
        float32x4_t acc1 = vdupq_n_f32(0.0f);
        for (; j + 8u <= cols; j += 8u) {
            uint16x8_t w = vld1q_u16(w16 + j);
            uint32x4_t lo = vshlq_n_u32(vmovl_u16(vget_low_u16(w)), 16);
            uint32x4_t hi = vshlq_n_u32(vmovl_u16(vget_high_u16(w)), 16);
            float32x4_t wf0 = vreinterpretq_f32_u32(lo);
            float32x4_t wf1 = vreinterpretq_f32_u32(hi);
            float32x4_t xv0 = vld1q_f32(x + j);
            float32x4_t xv1 = vld1q_f32(x + j + 4u);
            acc0 = vfmaq_f32(acc0, wf0, xv0);
            acc1 = vfmaq_f32(acc1, wf1, xv1);
        }
        sum = vaddvq_f32(vaddq_f32(acc0, acc1));
    }
#endif
    for (; j < cols; ++j) {
        uint16_t bits = (uint16_t)(((uint16_t)row_bytes[2u * j]) | (((uint16_t)row_bytes[2u * j + 1u]) << 8));
        sum += phase_bf16_bits_to_f32(bits) * x[j];
    }
    return sum;
}

static void phase_dot_bf16_f32_pair(
    const uint8_t *r0,
    const uint8_t *r1,
    const float *x,
    size_t cols,
    float *out0,
    float *out1
) {
    size_t j = 0u;
    float s0 = 0.0f;
    float s1 = 0.0f;
#if defined(__aarch64__) || defined(__ARM_NEON)
    if (((((uintptr_t)r0) | ((uintptr_t)r1)) & 1u) == 0u) {
        const uint16_t *w0 = (const uint16_t *)r0;
        const uint16_t *w1 = (const uint16_t *)r1;
        float32x4_t a00 = vdupq_n_f32(0.0f);
        float32x4_t a01 = vdupq_n_f32(0.0f);
        float32x4_t a10 = vdupq_n_f32(0.0f);
        float32x4_t a11 = vdupq_n_f32(0.0f);
        for (; j + 8u <= cols; j += 8u) {
            float32x4_t xv0 = vld1q_f32(x + j);
            float32x4_t xv1 = vld1q_f32(x + j + 4u);

            uint16x8_t bw0 = vld1q_u16(w0 + j);
            float32x4_t f00 = vreinterpretq_f32_u32(vshlq_n_u32(vmovl_u16(vget_low_u16(bw0)), 16));
            float32x4_t f01 = vreinterpretq_f32_u32(vshlq_n_u32(vmovl_u16(vget_high_u16(bw0)), 16));
            a00 = vfmaq_f32(a00, f00, xv0);
            a01 = vfmaq_f32(a01, f01, xv1);

            uint16x8_t bw1 = vld1q_u16(w1 + j);
            float32x4_t f10 = vreinterpretq_f32_u32(vshlq_n_u32(vmovl_u16(vget_low_u16(bw1)), 16));
            float32x4_t f11 = vreinterpretq_f32_u32(vshlq_n_u32(vmovl_u16(vget_high_u16(bw1)), 16));
            a10 = vfmaq_f32(a10, f10, xv0);
            a11 = vfmaq_f32(a11, f11, xv1);
        }
        s0 = vaddvq_f32(vaddq_f32(a00, a01));
        s1 = vaddvq_f32(vaddq_f32(a10, a11));
    }
#endif
    for (; j < cols; ++j) {
        float xv = x[j];
        uint16_t b0 = (uint16_t)(((uint16_t)r0[2u * j]) | (((uint16_t)r0[2u * j + 1u]) << 8));
        uint16_t b1 = (uint16_t)(((uint16_t)r1[2u * j]) | (((uint16_t)r1[2u * j + 1u]) << 8));
        s0 += phase_bf16_bits_to_f32(b0) * xv;
        s1 += phase_bf16_bits_to_f32(b1) * xv;
    }
    *out0 = s0;
    *out1 = s1;
}

static void phase_mmap_matvec_bf16_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matvec_ctx_t *ctx = (const phase_mmap_matvec_ctx_t *)vctx;
    size_t r_start = task_idx * ctx->chunk_rows;
    if (r_start >= ctx->rows) {
        return;
    }
    size_t r_end = r_start + ctx->chunk_rows;
    if (r_end > ctx->rows) {
        r_end = ctx->rows;
    }
    size_t row_stride = ctx->cols * 2u;
    size_t r = r_start;
    for (; r + 2u <= r_end; r += 2u) {
        const uint8_t *p0 = ctx->base + r * row_stride;
        const uint8_t *p1 = p0 + row_stride;
        phase_dot_bf16_f32_pair(p0, p1, ctx->x, ctx->cols, &ctx->out[r], &ctx->out[r + 1u]);
    }
    for (; r < r_end; ++r) {
        ctx->out[r] = phase_dot_bf16_f32_row(ctx->base + r * row_stride, ctx->x, ctx->cols);
    }
}

static float phase_dot_f16_f32_row(const uint8_t *row_bytes, const float *x, size_t cols) {
    size_t j = 0u;
    float sum = 0.0f;
#if defined(__aarch64__) && defined(__ARM_FEATURE_FP16_VECTOR_ARITHMETIC)
    if ((((uintptr_t)row_bytes) & 1u) == 0u) {
        const __fp16 *w16 = (const __fp16 *)row_bytes;
        float32x4_t acc0 = vdupq_n_f32(0.0f);
        float32x4_t acc1 = vdupq_n_f32(0.0f);
        for (; j + 8u <= cols; j += 8u) {
            float16x8_t w = vld1q_f16(w16 + j);
            float32x4_t wf0 = vcvt_f32_f16(vget_low_f16(w));
            float32x4_t wf1 = vcvt_f32_f16(vget_high_f16(w));
            float32x4_t xv0 = vld1q_f32(x + j);
            float32x4_t xv1 = vld1q_f32(x + j + 4u);
            acc0 = vfmaq_f32(acc0, wf0, xv0);
            acc1 = vfmaq_f32(acc1, wf1, xv1);
        }
        sum = vaddvq_f32(vaddq_f32(acc0, acc1));
    }
#endif
    for (; j < cols; ++j) {
        uint16_t bits = (uint16_t)(((uint16_t)row_bytes[2u * j]) | (((uint16_t)row_bytes[2u * j + 1u]) << 8));
        sum += phase_f16_bits_to_f32(bits) * x[j];
    }
    return sum;
}

static void phase_dot_f16_f32_pair(
    const uint8_t *r0,
    const uint8_t *r1,
    const float *x,
    size_t cols,
    float *out0,
    float *out1
) {
    size_t j = 0u;
    float s0 = 0.0f;
    float s1 = 0.0f;
#if defined(__aarch64__) && defined(__ARM_FEATURE_FP16_VECTOR_ARITHMETIC)
    if (((((uintptr_t)r0) | ((uintptr_t)r1)) & 1u) == 0u) {
        const __fp16 *w0 = (const __fp16 *)r0;
        const __fp16 *w1 = (const __fp16 *)r1;
        float32x4_t a00 = vdupq_n_f32(0.0f);
        float32x4_t a01 = vdupq_n_f32(0.0f);
        float32x4_t a10 = vdupq_n_f32(0.0f);
        float32x4_t a11 = vdupq_n_f32(0.0f);
        for (; j + 8u <= cols; j += 8u) {
            float32x4_t xv0 = vld1q_f32(x + j);
            float32x4_t xv1 = vld1q_f32(x + j + 4u);

            float16x8_t hw0 = vld1q_f16(w0 + j);
            a00 = vfmaq_f32(a00, vcvt_f32_f16(vget_low_f16(hw0)), xv0);
            a01 = vfmaq_f32(a01, vcvt_f32_f16(vget_high_f16(hw0)), xv1);

            float16x8_t hw1 = vld1q_f16(w1 + j);
            a10 = vfmaq_f32(a10, vcvt_f32_f16(vget_low_f16(hw1)), xv0);
            a11 = vfmaq_f32(a11, vcvt_f32_f16(vget_high_f16(hw1)), xv1);
        }
        s0 = vaddvq_f32(vaddq_f32(a00, a01));
        s1 = vaddvq_f32(vaddq_f32(a10, a11));
    }
#endif
    for (; j < cols; ++j) {
        float xv = x[j];
        uint16_t b0 = (uint16_t)(((uint16_t)r0[2u * j]) | (((uint16_t)r0[2u * j + 1u]) << 8));
        uint16_t b1 = (uint16_t)(((uint16_t)r1[2u * j]) | (((uint16_t)r1[2u * j + 1u]) << 8));
        s0 += phase_f16_bits_to_f32(b0) * xv;
        s1 += phase_f16_bits_to_f32(b1) * xv;
    }
    *out0 = s0;
    *out1 = s1;
}

static void phase_mmap_matvec_f16_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matvec_ctx_t *ctx = (const phase_mmap_matvec_ctx_t *)vctx;
    size_t r_start = task_idx * ctx->chunk_rows;
    if (r_start >= ctx->rows) {
        return;
    }
    size_t r_end = r_start + ctx->chunk_rows;
    if (r_end > ctx->rows) {
        r_end = ctx->rows;
    }
    size_t row_stride = ctx->cols * 2u;
    size_t r = r_start;
    for (; r + 2u <= r_end; r += 2u) {
        const uint8_t *p0 = ctx->base + r * row_stride;
        const uint8_t *p1 = p0 + row_stride;
        phase_dot_f16_f32_pair(p0, p1, ctx->x, ctx->cols, &ctx->out[r], &ctx->out[r + 1u]);
    }
    for (; r < r_end; ++r) {
        ctx->out[r] = phase_dot_f16_f32_row(ctx->base + r * row_stride, ctx->x, ctx->cols);
    }
}

static int32_t phase_mmap_matvec_common(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols,
    void (*worker)(void *, size_t)
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || byte_offset < 0) {
        return -1;
    }
    if (rows == 0u || cols == 0u) {
        pthread_mutex_lock(&g_phase_mmap_mu);
        phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
        int ok = (slot->active && (size_t)byte_offset <= slot->size);
        pthread_mutex_unlock(&g_phase_mmap_mu);
        return ok ? 0 : -1;
    }
    if (x == NULL || out == NULL || x_len < cols || out_len < rows) {
        return -2;
    }
    if (rows > SIZE_MAX / cols) {
        return -3;
    }
    size_t elems = rows * cols;
    if (elems > SIZE_MAX / 2u) {
        return -3;
    }
    size_t need_bytes = elems * 2u;
    size_t off = (size_t)byte_offset;

    const uint8_t *base = NULL;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (slot->active && slot->base != NULL && off <= slot->size && (slot->size - off) >= need_bytes) {
        base = slot->base + off;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);

    if (base == NULL) {
        return -4;
    }

    phase_mmap_matvec_ctx_t ctx;
    ctx.base = base;
    ctx.x = x;
    ctx.out = out;
    ctx.rows = rows;
    ctx.cols = cols;

    if (elems >= 32768u && rows >= 32u) {
        size_t n_tasks = rows / 16u;
        if (n_tasks > 32u) {
            n_tasks = 32u;
        }
        ctx.chunk_rows = (rows + n_tasks - 1u) / n_tasks;
        size_t actual_tasks = (rows + ctx.chunk_rows - 1u) / ctx.chunk_rows;
        phase_par_for(actual_tasks, &ctx, worker);
    } else {
        ctx.chunk_rows = rows;
        worker(&ctx, 0u);
    }
    return 0;
}

int32_t phase_mmap_matvec_bf16_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols
) {
    return phase_mmap_matvec_common(
        handle, byte_offset, x, x_len, out, out_len, rows, cols,
        phase_mmap_matvec_bf16_worker
    );
}

int32_t phase_mmap_matvec_f16_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols
) {
    return phase_mmap_matvec_common(
        handle, byte_offset, x, x_len, out, out_len, rows, cols,
        phase_mmap_matvec_f16_worker
    );
}

typedef struct {
    const uint8_t *base;
    const float *x;
    float *out;
    size_t batch;
    size_t rows;
    size_t cols;
    size_t chunk_rows;
} phase_mmap_matmul_ctx_t;

static void phase_mmap_matmul_bf16_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matmul_ctx_t *ctx = (const phase_mmap_matmul_ctx_t *)vctx;
    size_t r_start = task_idx * ctx->chunk_rows;
    if (r_start >= ctx->rows) {
        return;
    }
    size_t r_end = r_start + ctx->chunk_rows;
    if (r_end > ctx->rows) {
        r_end = ctx->rows;
    }
    size_t row_stride = ctx->cols * 2u;
    for (size_t r = r_start; r < r_end; ++r) {
        const uint8_t *wrow = ctx->base + r * row_stride;
        for (size_t b = 0u; b < ctx->batch; ++b) {
            ctx->out[b * ctx->rows + r] = phase_dot_bf16_f32_row(wrow, ctx->x + b * ctx->cols, ctx->cols);
        }
    }
}

static void phase_mmap_matmul_f16_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matmul_ctx_t *ctx = (const phase_mmap_matmul_ctx_t *)vctx;
    size_t r_start = task_idx * ctx->chunk_rows;
    if (r_start >= ctx->rows) {
        return;
    }
    size_t r_end = r_start + ctx->chunk_rows;
    if (r_end > ctx->rows) {
        r_end = ctx->rows;
    }
    size_t row_stride = ctx->cols * 2u;
    for (size_t r = r_start; r < r_end; ++r) {
        const uint8_t *wrow = ctx->base + r * row_stride;
        for (size_t b = 0u; b < ctx->batch; ++b) {
            ctx->out[b * ctx->rows + r] = phase_dot_f16_f32_row(wrow, ctx->x + b * ctx->cols, ctx->cols);
        }
    }
}

static int32_t phase_mmap_matmul_common(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols,
    void (*worker)(void *, size_t)
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || byte_offset < 0) {
        return -1;
    }
    if (batch == 0u || rows == 0u || cols == 0u) {
        pthread_mutex_lock(&g_phase_mmap_mu);
        phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
        int ok = (slot->active && (size_t)byte_offset <= slot->size);
        pthread_mutex_unlock(&g_phase_mmap_mu);
        return ok ? 0 : -1;
    }
    if (rows > SIZE_MAX / cols || batch > SIZE_MAX / cols || batch > SIZE_MAX / rows) {
        return -3;
    }
    size_t w_elems = rows * cols;
    size_t x_need = batch * cols;
    size_t out_need = batch * rows;
    if (x == NULL || out == NULL || x_len < x_need || out_len < out_need) {
        return -2;
    }
    if (w_elems > SIZE_MAX / 2u) {
        return -3;
    }
    size_t need_bytes = w_elems * 2u;
    size_t off = (size_t)byte_offset;

    const uint8_t *base = NULL;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (slot->active && slot->base != NULL && off <= slot->size && (slot->size - off) >= need_bytes) {
        base = slot->base + off;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);

    if (base == NULL) {
        return -4;
    }

    phase_mmap_matmul_ctx_t ctx;
    ctx.base = base;
    ctx.x = x;
    ctx.out = out;
    ctx.batch = batch;
    ctx.rows = rows;
    ctx.cols = cols;

    if (w_elems >= 8192u && rows >= 16u) {
        size_t n_tasks = rows / 8u;
        if (n_tasks > 32u) {
            n_tasks = 32u;
        }
        ctx.chunk_rows = (rows + n_tasks - 1u) / n_tasks;
        size_t actual_tasks = (rows + ctx.chunk_rows - 1u) / ctx.chunk_rows;
        phase_par_for(actual_tasks, &ctx, worker);
    } else {
        ctx.chunk_rows = rows;
        worker(&ctx, 0u);
    }
    return 0;
}

int32_t phase_mmap_matmul_bf16_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
) {
    return phase_mmap_matmul_common(
        handle, byte_offset, x, x_len, out, out_len, batch, rows, cols,
        phase_mmap_matmul_bf16_worker
    );
}

int32_t phase_mmap_matmul_f16_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
) {
    return phase_mmap_matmul_common(
        handle, byte_offset, x, x_len, out, out_len, batch, rows, cols,
        phase_mmap_matmul_f16_worker
    );
}

/* =========================================================================
 * GGUF Q4_0 (18B / 32 weights) & Q8_0 (34B / 32 weights) Zero-Copy Mmap Ops
 * ========================================================================= */

int64_t phase_mmap_read_q4_0_to_f32(
    int64_t handle,
    int64_t offset,
    float *out,
    size_t out_len
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t count = -1;
    if (slot->active && off <= slot->size) {
        size_t req_blocks = out_len / 32u;
        size_t avail_blocks = (slot->size - off) / 18u;
        size_t n_blocks = (req_blocks < avail_blocks) ? req_blocks : avail_blocks;
        if (n_blocks > 0u && slot->base != NULL) {
            const uint8_t *p = slot->base + off;
            for (size_t b = 0u; b < n_blocks; ++b) {
                const uint8_t *blk = p + b * 18u;
                uint16_t d_bits = (uint16_t)(((uint16_t)blk[0]) | (((uint16_t)blk[1]) << 8));
                float d = phase_f16_bits_to_f32(d_bits);
                float *dst = out + b * 32u;
                for (size_t j = 0u; j < 16u; ++j) {
                    uint8_t q = blk[2u + j];
                    int lo = (int)(q & 0x0Fu) - 8;
                    int hi = (int)(q >> 4) - 8;
                    dst[j] = (float)lo * d;
                    dst[j + 16u] = (float)hi * d;
                }
            }
        }
        count = (int64_t)(n_blocks * 32u);
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return count;
}

int64_t phase_mmap_read_q8_0_to_f32(
    int64_t handle,
    int64_t offset,
    float *out,
    size_t out_len
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t count = -1;
    if (slot->active && off <= slot->size) {
        size_t req_blocks = out_len / 32u;
        size_t avail_blocks = (slot->size - off) / 34u;
        size_t n_blocks = (req_blocks < avail_blocks) ? req_blocks : avail_blocks;
        if (n_blocks > 0u && slot->base != NULL) {
            const uint8_t *p = slot->base + off;
            for (size_t b = 0u; b < n_blocks; ++b) {
                const uint8_t *blk = p + b * 34u;
                uint16_t d_bits = (uint16_t)(((uint16_t)blk[0]) | (((uint16_t)blk[1]) << 8));
                float d = phase_f16_bits_to_f32(d_bits);
                const int8_t *qs = (const int8_t *)(blk + 2u);
                float *dst = out + b * 32u;
                for (size_t j = 0u; j < 32u; ++j) {
                    dst[j] = (float)qs[j] * d;
                }
            }
        }
        count = (int64_t)(n_blocks * 32u);
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return count;
}

static inline float phase_dot_q4_0_f32_row(const uint8_t *row_bytes, const float *x, size_t n_blocks) {
    float total = 0.0f;
    for (size_t b = 0u; b < n_blocks; ++b) {
        const uint8_t *blk = row_bytes + b * 18u;
        uint16_t d_bits = (uint16_t)(((uint16_t)blk[0]) | (((uint16_t)blk[1]) << 8));
        float d = phase_f16_bits_to_f32(d_bits);
        const float *xb = x + b * 32u;
#if defined(__ARM_NEON)
        uint8x16_t qv = vld1q_u8(blk + 2u);
        uint8x16_t mask = vdupq_n_u8(0x0Fu);
        int8x16_t eight = vdupq_n_s8(8);
        int8x16_t lo_s8 = vsubq_s8(vreinterpretq_s8_u8(vandq_u8(qv, mask)), eight);
        int8x16_t hi_s8 = vsubq_s8(vreinterpretq_s8_u8(vshrq_n_u8(qv, 4)), eight);

        int16x8_t lo0 = vmovl_s8(vget_low_s8(lo_s8));
        int16x8_t lo1 = vmovl_s8(vget_high_s8(lo_s8));
        int16x8_t hi0 = vmovl_s8(vget_low_s8(hi_s8));
        int16x8_t hi1 = vmovl_s8(vget_high_s8(hi_s8));

        float32x4_t acc = vdupq_n_f32(0.0f);
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_low_s16(lo0))),  vld1q_f32(xb + 0u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_high_s16(lo0))), vld1q_f32(xb + 4u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_low_s16(lo1))),  vld1q_f32(xb + 8u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_high_s16(lo1))), vld1q_f32(xb + 12u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_low_s16(hi0))),  vld1q_f32(xb + 16u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_high_s16(hi0))), vld1q_f32(xb + 20u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_low_s16(hi1))),  vld1q_f32(xb + 24u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_high_s16(hi1))), vld1q_f32(xb + 28u));
        total += vaddvq_f32(acc) * d;
#else
        float bsum = 0.0f;
        for (size_t j = 0u; j < 16u; ++j) {
            uint8_t q = blk[2u + j];
            bsum += (float)((int)(q & 0x0Fu) - 8) * xb[j];
            bsum += (float)((int)(q >> 4) - 8) * xb[j + 16u];
        }
        total += bsum * d;
#endif
    }
    return total;
}

static inline float phase_dot_q8_0_f32_row(const uint8_t *row_bytes, const float *x, size_t n_blocks) {
    float total = 0.0f;
    for (size_t b = 0u; b < n_blocks; ++b) {
        const uint8_t *blk = row_bytes + b * 34u;
        uint16_t d_bits = (uint16_t)(((uint16_t)blk[0]) | (((uint16_t)blk[1]) << 8));
        float d = phase_f16_bits_to_f32(d_bits);
        const int8_t *qs = (const int8_t *)(blk + 2u);
        const float *xb = x + b * 32u;
#if defined(__ARM_NEON)
        int8x16_t q0 = vld1q_s8(qs);
        int8x16_t q1 = vld1q_s8(qs + 16u);
        int16x8_t s0 = vmovl_s8(vget_low_s8(q0));
        int16x8_t s1 = vmovl_s8(vget_high_s8(q0));
        int16x8_t s2 = vmovl_s8(vget_low_s8(q1));
        int16x8_t s3 = vmovl_s8(vget_high_s8(q1));

        float32x4_t acc = vdupq_n_f32(0.0f);
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_low_s16(s0))),  vld1q_f32(xb + 0u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_high_s16(s0))), vld1q_f32(xb + 4u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_low_s16(s1))),  vld1q_f32(xb + 8u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_high_s16(s1))), vld1q_f32(xb + 12u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_low_s16(s2))),  vld1q_f32(xb + 16u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_high_s16(s2))), vld1q_f32(xb + 20u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_low_s16(s3))),  vld1q_f32(xb + 24u));
        acc = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_high_s16(s3))), vld1q_f32(xb + 28u));
        total += vaddvq_f32(acc) * d;
#else
        float bsum = 0.0f;
        for (size_t j = 0u; j < 32u; ++j) {
            bsum += (float)qs[j] * xb[j];
        }
        total += bsum * d;
#endif
    }
    return total;
}

static void phase_mmap_matvec_q4_0_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matvec_ctx_t *ctx = (const phase_mmap_matvec_ctx_t *)vctx;
    size_t r_start = task_idx * ctx->chunk_rows;
    if (r_start >= ctx->rows) {
        return;
    }
    size_t r_end = r_start + ctx->chunk_rows;
    if (r_end > ctx->rows) {
        r_end = ctx->rows;
    }
    size_t n_blocks = ctx->cols / 32u;
    size_t row_stride = n_blocks * 18u;
    for (size_t r = r_start; r < r_end; ++r) {
        ctx->out[r] = phase_dot_q4_0_f32_row(ctx->base + r * row_stride, ctx->x, n_blocks);
    }
}

static void phase_mmap_matvec_q8_0_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matvec_ctx_t *ctx = (const phase_mmap_matvec_ctx_t *)vctx;
    size_t r_start = task_idx * ctx->chunk_rows;
    if (r_start >= ctx->rows) {
        return;
    }
    size_t r_end = r_start + ctx->chunk_rows;
    if (r_end > ctx->rows) {
        r_end = ctx->rows;
    }
    size_t n_blocks = ctx->cols / 32u;
    size_t row_stride = n_blocks * 34u;
    for (size_t r = r_start; r < r_end; ++r) {
        ctx->out[r] = phase_dot_q8_0_f32_row(ctx->base + r * row_stride, ctx->x, n_blocks);
    }
}

static int32_t phase_mmap_matvec_quant_common(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols,
    size_t block_bytes,
    void (*worker)(void *, size_t)
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || byte_offset < 0) {
        return -1;
    }
    if (rows == 0u || cols == 0u) {
        pthread_mutex_lock(&g_phase_mmap_mu);
        phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
        int ok = (slot->active && (size_t)byte_offset <= slot->size);
        pthread_mutex_unlock(&g_phase_mmap_mu);
        return ok ? 0 : -1;
    }
    if ((cols % 32u) != 0u) {
        return -3;
    }
    if (x == NULL || out == NULL || x_len < cols || out_len < rows) {
        return -2;
    }
    size_t n_blocks = cols / 32u;
    if (n_blocks > SIZE_MAX / block_bytes) {
        return -3;
    }
    size_t row_stride = n_blocks * block_bytes;
    if (rows > SIZE_MAX / row_stride) {
        return -3;
    }
    size_t need_bytes = rows * row_stride;
    size_t off = (size_t)byte_offset;

    const uint8_t *base = NULL;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (slot->active && slot->base != NULL && off <= slot->size && (slot->size - off) >= need_bytes) {
        base = slot->base + off;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);

    if (base == NULL) {
        return -4;
    }

    phase_mmap_matvec_ctx_t ctx;
    ctx.base = base;
    ctx.x = x;
    ctx.out = out;
    ctx.rows = rows;
    ctx.cols = cols;

    if (need_bytes >= 32768u && rows >= 32u) {
        size_t n_tasks = rows / 16u;
        if (n_tasks > 32u) {
            n_tasks = 32u;
        }
        ctx.chunk_rows = (rows + n_tasks - 1u) / n_tasks;
        size_t actual_tasks = (rows + ctx.chunk_rows - 1u) / ctx.chunk_rows;
        phase_par_for(actual_tasks, &ctx, worker);
    } else {
        ctx.chunk_rows = rows;
        worker(&ctx, 0u);
    }
    return 0;
}

int32_t phase_mmap_matvec_q4_0_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols
) {
    return phase_mmap_matvec_quant_common(
        handle, byte_offset, x, x_len, out, out_len, rows, cols, 18u,
        phase_mmap_matvec_q4_0_worker
    );
}

int32_t phase_mmap_matvec_q8_0_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols
) {
    return phase_mmap_matvec_quant_common(
        handle, byte_offset, x, x_len, out, out_len, rows, cols, 34u,
        phase_mmap_matvec_q8_0_worker
    );
}

/* =========================================================================
 * GGUF Q4_K (k-quant 4-bit super-block: 256 weights / 144 bytes)
 * Layout: fp16 d (2B) + fp16 dmin (2B) + scales[12] (12B) + qs[128] (128B)
 * ========================================================================= */

static inline void phase_q4_k_get_scale_min(
    int j,
    const uint8_t *scales,
    uint8_t *sc,
    uint8_t *mn
) {
    if (j < 4) {
        *sc = (uint8_t)(scales[j] & 63u);
        *mn = (uint8_t)(scales[j + 4] & 63u);
    } else {
        *sc = (uint8_t)((scales[j + 4] & 0x0Fu) | ((scales[j - 4] >> 6) << 4));
        *mn = (uint8_t)((scales[j + 4] >> 4) | ((scales[j] >> 6) << 4));
    }
}

int64_t phase_mmap_read_q4_k_to_f32(
    int64_t handle,
    int64_t offset,
    float *out,
    size_t out_len
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t count = -1;
    if (slot->active && off <= slot->size) {
        size_t req_blocks = out_len / 256u;
        size_t avail_blocks = (slot->size - off) / 144u;
        size_t n_blocks = (req_blocks < avail_blocks) ? req_blocks : avail_blocks;
        if (n_blocks > 0u && slot->base != NULL) {
            const uint8_t *p = slot->base + off;
            for (size_t b = 0u; b < n_blocks; ++b) {
                const uint8_t *blk = p + b * 144u;
                uint16_t d_bits = (uint16_t)(((uint16_t)blk[0]) | (((uint16_t)blk[1]) << 8));
                uint16_t dm_bits = (uint16_t)(((uint16_t)blk[2]) | (((uint16_t)blk[3]) << 8));
                float d = phase_f16_bits_to_f32(d_bits);
                float dmin = phase_f16_bits_to_f32(dm_bits);
                const uint8_t *scales = blk + 4u;
                const uint8_t *qs = blk + 16u;
                float *dst = out + b * 256u;
                for (int g = 0; g < 4; ++g) {
                    uint8_t sc0 = 0u, m0 = 0u, sc1 = 0u, m1 = 0u;
                    phase_q4_k_get_scale_min(2 * g, scales, &sc0, &m0);
                    phase_q4_k_get_scale_min(2 * g + 1, scales, &sc1, &m1);
                    float d1 = d * (float)sc0;
                    float m1_f = dmin * (float)m0;
                    float d2 = d * (float)sc1;
                    float m2_f = dmin * (float)m1;
                    const uint8_t *q = qs + (size_t)g * 32u;
                    float *y = dst + (size_t)g * 64u;
                    for (size_t l = 0u; l < 32u; ++l) {
                        y[l] = d1 * (float)(q[l] & 0x0Fu) - m1_f;
                        y[l + 32u] = d2 * (float)(q[l] >> 4) - m2_f;
                    }
                }
            }
        }
        count = (int64_t)(n_blocks * 256u);
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return count;
}

static float phase_dot_q4_k_f32_row(
    const uint8_t *row_bytes,
    const float *x,
    size_t n_blocks
) {
    float total = 0.0f;
    for (size_t b = 0u; b < n_blocks; ++b) {
        const uint8_t *blk = row_bytes + b * 144u;
        uint16_t d_bits = (uint16_t)(((uint16_t)blk[0]) | (((uint16_t)blk[1]) << 8));
        uint16_t dm_bits = (uint16_t)(((uint16_t)blk[2]) | (((uint16_t)blk[3]) << 8));
        float d = phase_f16_bits_to_f32(d_bits);
        float dmin = phase_f16_bits_to_f32(dm_bits);
        const uint8_t *scales = blk + 4u;
        const uint8_t *qs = blk + 16u;
        const float *xb = x + b * 256u;
        for (int g = 0; g < 4; ++g) {
            uint8_t sc0 = 0u, m0 = 0u, sc1 = 0u, m1 = 0u;
            phase_q4_k_get_scale_min(2 * g, scales, &sc0, &m0);
            phase_q4_k_get_scale_min(2 * g + 1, scales, &sc1, &m1);
            float d1 = d * (float)sc0;
            float m1_f = dmin * (float)m0;
            float d2 = d * (float)sc1;
            float m2_f = dmin * (float)m1;
            const uint8_t *q = qs + (size_t)g * 32u;
            const float *x0 = xb + (size_t)g * 64u;
            const float *x1 = x0 + 32u;
#if defined(__ARM_NEON)
            float32x4_t vq0 = vdupq_n_f32(0.0f);
            float32x4_t vx0 = vdupq_n_f32(0.0f);
            float32x4_t vq1 = vdupq_n_f32(0.0f);
            float32x4_t vx1 = vdupq_n_f32(0.0f);
            for (size_t l = 0u; l < 32u; l += 4u) {
                float lo_arr[4] = {
                    (float)(q[l] & 0x0Fu),
                    (float)(q[l + 1u] & 0x0Fu),
                    (float)(q[l + 2u] & 0x0Fu),
                    (float)(q[l + 3u] & 0x0Fu)
                };
                float hi_arr[4] = {
                    (float)(q[l] >> 4),
                    (float)(q[l + 1u] >> 4),
                    (float)(q[l + 2u] >> 4),
                    (float)(q[l + 3u] >> 4)
                };
                float32x4_t xv0 = vld1q_f32(x0 + l);
                float32x4_t xv1 = vld1q_f32(x1 + l);
                vq0 = vfmaq_f32(vq0, vld1q_f32(lo_arr), xv0);
                vx0 = vaddq_f32(vx0, xv0);
                vq1 = vfmaq_f32(vq1, vld1q_f32(hi_arr), xv1);
                vx1 = vaddq_f32(vx1, xv1);
            }
            float sum_q1 = vaddvq_f32(vq0);
            float sum_x1 = vaddvq_f32(vx0);
            float sum_q2 = vaddvq_f32(vq1);
            float sum_x2 = vaddvq_f32(vx1);
#else
            float sum_q1 = 0.0f, sum_x1 = 0.0f, sum_q2 = 0.0f, sum_x2 = 0.0f;
            for (size_t l = 0u; l < 32u; ++l) {
                sum_q1 += (float)(q[l] & 0x0Fu) * x0[l];
                sum_x1 += x0[l];
                sum_q2 += (float)(q[l] >> 4) * x1[l];
                sum_x2 += x1[l];
            }
#endif
            total += d1 * sum_q1 - m1_f * sum_x1 + d2 * sum_q2 - m2_f * sum_x2;
        }
    }
    return total;
}

static void phase_mmap_matvec_q4_k_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matvec_ctx_t *ctx = (const phase_mmap_matvec_ctx_t *)vctx;
    size_t r_start = task_idx * ctx->chunk_rows;
    if (r_start >= ctx->rows) {
        return;
    }
    size_t r_end = r_start + ctx->chunk_rows;
    if (r_end > ctx->rows) {
        r_end = ctx->rows;
    }
    size_t n_blocks = ctx->cols / 256u;
    size_t row_stride = n_blocks * 144u;
    for (size_t r = r_start; r < r_end; ++r) {
        ctx->out[r] = phase_dot_q4_k_f32_row(ctx->base + r * row_stride, ctx->x, n_blocks);
    }
}

int32_t phase_mmap_matvec_q4_k_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || byte_offset < 0) {
        return -1;
    }
    if (rows == 0u || cols == 0u) {
        pthread_mutex_lock(&g_phase_mmap_mu);
        phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
        int ok = (slot->active && (size_t)byte_offset <= slot->size);
        pthread_mutex_unlock(&g_phase_mmap_mu);
        return ok ? 0 : -1;
    }
    if ((cols % 256u) != 0u) {
        return -3;
    }
    if (x == NULL || out == NULL || x_len < cols || out_len < rows) {
        return -2;
    }
    size_t n_blocks = cols / 256u;
    if (n_blocks > SIZE_MAX / 144u) {
        return -3;
    }
    size_t row_stride = n_blocks * 144u;
    if (rows > SIZE_MAX / row_stride) {
        return -3;
    }
    size_t need_bytes = rows * row_stride;
    size_t off = (size_t)byte_offset;

    const uint8_t *base = NULL;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (slot->active && slot->base != NULL && off <= slot->size && (slot->size - off) >= need_bytes) {
        base = slot->base + off;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);

    if (base == NULL) {
        return -4;
    }

    phase_mmap_matvec_ctx_t ctx;
    ctx.base = base;
    ctx.x = x;
    ctx.out = out;
    ctx.rows = rows;
    ctx.cols = cols;

    if (need_bytes >= 32768u && rows >= 32u) {
        size_t n_tasks = rows / 16u;
        if (n_tasks > 32u) {
            n_tasks = 32u;
        }
        ctx.chunk_rows = (rows + n_tasks - 1u) / n_tasks;
        size_t actual_tasks = (rows + ctx.chunk_rows - 1u) / ctx.chunk_rows;
        phase_par_for(actual_tasks, &ctx, phase_mmap_matvec_q4_k_worker);
    } else {
        ctx.chunk_rows = rows;
        phase_mmap_matvec_q4_k_worker(&ctx, 0u);
    }
    return 0;
}

typedef struct {
    const uint8_t *base;
    const float *x;
    float *out;
    size_t batch;
    size_t rows;
    size_t cols;
    size_t chunk_rows;
} phase_mmap_matmul_q4_k_ctx_t;

static void phase_mmap_matmul_q4_k_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matmul_q4_k_ctx_t *ctx = (const phase_mmap_matmul_q4_k_ctx_t *)vctx;
    size_t r_start = task_idx * ctx->chunk_rows;
    if (r_start >= ctx->rows) {
        return;
    }
    size_t r_end = r_start + ctx->chunk_rows;
    if (r_end > ctx->rows) {
        r_end = ctx->rows;
    }
    size_t n_blocks = ctx->cols / 256u;
    size_t row_stride = n_blocks * 144u;
    for (size_t r = r_start; r < r_end; ++r) {
        const uint8_t *w_row = ctx->base + r * row_stride;
        for (size_t b = 0u; b < ctx->batch; ++b) {
            ctx->out[b * ctx->rows + r] = phase_dot_q4_k_f32_row(w_row, ctx->x + b * ctx->cols, n_blocks);
        }
    }
}

int32_t phase_mmap_matmul_q4_k_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || byte_offset < 0) {
        return -1;
    }
    if (batch == 0u || rows == 0u || cols == 0u) {
        pthread_mutex_lock(&g_phase_mmap_mu);
        phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
        int ok = (slot->active && (size_t)byte_offset <= slot->size);
        pthread_mutex_unlock(&g_phase_mmap_mu);
        return ok ? 0 : -1;
    }
    if ((cols % 256u) != 0u) {
        return -3;
    }
    if (batch > SIZE_MAX / cols || batch > SIZE_MAX / rows) {
        return -3;
    }
    size_t need_x = batch * cols;
    size_t need_out = batch * rows;
    if (x == NULL || out == NULL || x_len < need_x || out_len < need_out) {
        return -2;
    }
    size_t n_blocks = cols / 256u;
    if (n_blocks > SIZE_MAX / 144u) {
        return -3;
    }
    size_t row_stride = n_blocks * 144u;
    if (rows > SIZE_MAX / row_stride) {
        return -3;
    }
    size_t need_bytes = rows * row_stride;
    size_t off = (size_t)byte_offset;

    const uint8_t *base = NULL;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (slot->active && slot->base != NULL && off <= slot->size && (slot->size - off) >= need_bytes) {
        base = slot->base + off;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);

    if (base == NULL) {
        return -4;
    }

    phase_mmap_matmul_q4_k_ctx_t ctx;
    ctx.base = base;
    ctx.x = x;
    ctx.out = out;
    ctx.batch = batch;
    ctx.rows = rows;
    ctx.cols = cols;

    if ((need_bytes >= 32768u || batch >= 2u) && rows >= 16u) {
        size_t n_tasks = rows / 8u;
        if (n_tasks > 32u) {
            n_tasks = 32u;
        }
        ctx.chunk_rows = (rows + n_tasks - 1u) / n_tasks;
        size_t actual_tasks = (rows + ctx.chunk_rows - 1u) / ctx.chunk_rows;
        phase_par_for(actual_tasks, &ctx, phase_mmap_matmul_q4_k_worker);
    } else {
        ctx.chunk_rows = rows;
        phase_mmap_matmul_q4_k_worker(&ctx, 0u);
    }
    return 0;
}

/* =========================================================================
 * GGUF Q6_K (k-quant 6-bit super-block: 256 weights / 210 bytes)
 * Layout: ql[128] (128B) + qh[64] (64B) + scales[16] (16B i8) + fp16 d (2B)
 * ========================================================================= */

int64_t phase_mmap_read_q6_k_to_f32(
    int64_t handle,
    int64_t offset,
    float *out,
    size_t out_len
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t count = -1;
    if (slot->active && off <= slot->size) {
        size_t req_blocks = out_len / 256u;
        size_t avail_blocks = (slot->size - off) / 210u;
        size_t n_blocks = (req_blocks < avail_blocks) ? req_blocks : avail_blocks;
        if (n_blocks > 0u && slot->base != NULL) {
            const uint8_t *p = slot->base + off;
            for (size_t b = 0u; b < n_blocks; ++b) {
                const uint8_t *blk = p + b * 210u;
                uint16_t d_bits = (uint16_t)(((uint16_t)blk[208]) | (((uint16_t)blk[209]) << 8));
                float d = phase_f16_bits_to_f32(d_bits);
                float *dst = out + b * 256u;
                for (size_t h = 0u; h < 2u; ++h) {
                    const uint8_t *ql = blk + h * 64u;
                    const uint8_t *qh = blk + 128u + h * 32u;
                    const int8_t *sc = (const int8_t *)(blk + 192u + h * 8u);
                    float *y = dst + h * 128u;
                    for (size_t l = 0u; l < 32u; ++l) {
                        size_t is = l >> 4;
                        int q1 = (int)((ql[l] & 0x0Fu) | (((qh[l] >> 0) & 3u) << 4)) - 32;
                        int q2 = (int)((ql[l + 32u] & 0x0Fu) | (((qh[l] >> 2) & 3u) << 4)) - 32;
                        int q3 = (int)((ql[l] >> 4) | (((qh[l] >> 4) & 3u) << 4)) - 32;
                        int q4 = (int)((ql[l + 32u] >> 4) | (((qh[l] >> 6) & 3u) << 4)) - 32;
                        y[l + 0u]  = d * (float)sc[is + 0u] * (float)q1;
                        y[l + 32u] = d * (float)sc[is + 2u] * (float)q2;
                        y[l + 64u] = d * (float)sc[is + 4u] * (float)q3;
                        y[l + 96u] = d * (float)sc[is + 6u] * (float)q4;
                    }
                }
            }
        }
        count = (int64_t)(n_blocks * 256u);
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return count;
}

static float phase_dot_q6_k_f32_row(
    const uint8_t *row_bytes,
    const float *x,
    size_t n_blocks
) {
    float total = 0.0f;
    for (size_t b = 0u; b < n_blocks; ++b) {
        const uint8_t *blk = row_bytes + b * 210u;
        uint16_t d_bits = (uint16_t)(((uint16_t)blk[208]) | (((uint16_t)blk[209]) << 8));
        float d = phase_f16_bits_to_f32(d_bits);
        const float *xb = x + b * 256u;
        float blk_sum = 0.0f;
        for (size_t h = 0u; h < 2u; ++h) {
            const uint8_t *ql = blk + h * 64u;
            const uint8_t *qh = blk + 128u + h * 32u;
            const int8_t *sc = (const int8_t *)(blk + 192u + h * 8u);
            const float *xh = xb + h * 128u;
            for (size_t is = 0u; is < 2u; ++is) {
                size_t l0 = is * 16u;
#if defined(__ARM_NEON)
                const uint8x16_t m0f = vdupq_n_u8(0x0Fu), m03 = vdupq_n_u8(0x03u);
                const int8x16_t c32 = vdupq_n_s8(32);
                const uint8x16_t ql0 = vld1q_u8(ql + l0), ql1 = vld1q_u8(ql + l0 + 32u), qh0 = vld1q_u8(qh + l0);
                const int8x16_t q1 = vsubq_s8(vreinterpretq_s8_u8(vorrq_u8(vandq_u8(ql0, m0f), vshlq_n_u8(vandq_u8(qh0, m03), 4))), c32);
                const int8x16_t q2 = vsubq_s8(vreinterpretq_s8_u8(vorrq_u8(vandq_u8(ql1, m0f), vshlq_n_u8(vandq_u8(vshrq_n_u8(qh0, 2), m03), 4))), c32);
                const int8x16_t q3 = vsubq_s8(vreinterpretq_s8_u8(vorrq_u8(vshrq_n_u8(ql0, 4), vshlq_n_u8(vandq_u8(vshrq_n_u8(qh0, 4), m03), 4))), c32);
                const int8x16_t q4 = vsubq_s8(vreinterpretq_s8_u8(vorrq_u8(vshrq_n_u8(ql1, 4), vshlq_n_u8(vshrq_n_u8(qh0, 6), 4))), c32);
                #define PHASE_Q6_DOT16(qv, xp) ({ int16x8_t lo = vmovl_s8(vget_low_s8(qv)), hi = vmovl_s8(vget_high_s8(qv)); \
                    float32x4_t a = vfmaq_f32(vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(lo))), vld1q_f32(xp)), vcvtq_f32_s32(vmovl_s16(vget_high_s16(lo))), vld1q_f32((xp)+4)); \
                    a = vfmaq_f32(a, vcvtq_f32_s32(vmovl_s16(vget_low_s16(hi))), vld1q_f32((xp)+8)); \
                    vaddvq_f32(vfmaq_f32(a, vcvtq_f32_s32(vmovl_s16(vget_high_s16(hi))), vld1q_f32((xp)+12))); })
                blk_sum += (float)sc[is + 0u] * PHASE_Q6_DOT16(q1, xh + l0)
                         + (float)sc[is + 2u] * PHASE_Q6_DOT16(q2, xh + l0 + 32u)
                         + (float)sc[is + 4u] * PHASE_Q6_DOT16(q3, xh + l0 + 64u)
                         + (float)sc[is + 6u] * PHASE_Q6_DOT16(q4, xh + l0 + 96u);
                #undef PHASE_Q6_DOT16
#else
                float s1 = 0.0f, s2 = 0.0f, s3 = 0.0f, s4 = 0.0f;
                for (size_t l = l0; l < l0 + 16u; ++l) {
                    int q1 = (int)((ql[l] & 0x0Fu) | (((qh[l] >> 0) & 3u) << 4)) - 32;
                    int q2 = (int)((ql[l + 32u] & 0x0Fu) | (((qh[l] >> 2) & 3u) << 4)) - 32;
                    int q3 = (int)((ql[l] >> 4) | (((qh[l] >> 4) & 3u) << 4)) - 32;
                    int q4 = (int)((ql[l + 32u] >> 4) | (((qh[l] >> 6) & 3u) << 4)) - 32;
                    s1 += (float)q1 * xh[l + 0u];
                    s2 += (float)q2 * xh[l + 32u];
                    s3 += (float)q3 * xh[l + 64u];
                    s4 += (float)q4 * xh[l + 96u];
                }
                blk_sum += (float)sc[is + 0u] * s1
                         + (float)sc[is + 2u] * s2
                         + (float)sc[is + 4u] * s3
                         + (float)sc[is + 6u] * s4;
#endif
            }
        }
        total += d * blk_sum;
    }
    return total;
}

static void phase_mmap_matvec_q6_k_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matvec_ctx_t *ctx = (const phase_mmap_matvec_ctx_t *)vctx;
    size_t r_start = task_idx * ctx->chunk_rows;
    if (r_start >= ctx->rows) {
        return;
    }
    size_t r_end = r_start + ctx->chunk_rows;
    if (r_end > ctx->rows) {
        r_end = ctx->rows;
    }
    size_t n_blocks = ctx->cols / 256u;
    size_t row_stride = n_blocks * 210u;
    for (size_t r = r_start; r < r_end; ++r) {
        ctx->out[r] = phase_dot_q6_k_f32_row(ctx->base + r * row_stride, ctx->x, n_blocks);
    }
}

int32_t phase_mmap_matvec_q6_k_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || byte_offset < 0) {
        return -1;
    }
    if (rows == 0u || cols == 0u) {
        pthread_mutex_lock(&g_phase_mmap_mu);
        phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
        int ok = (slot->active && (size_t)byte_offset <= slot->size);
        pthread_mutex_unlock(&g_phase_mmap_mu);
        return ok ? 0 : -1;
    }
    if ((cols % 256u) != 0u) {
        return -3;
    }
    if (x == NULL || out == NULL || x_len < cols || out_len < rows) {
        return -2;
    }
    size_t n_blocks = cols / 256u;
    if (n_blocks > SIZE_MAX / 210u) {
        return -3;
    }
    size_t row_stride = n_blocks * 210u;
    if (rows > SIZE_MAX / row_stride) {
        return -3;
    }
    size_t need_bytes = rows * row_stride;
    size_t off = (size_t)byte_offset;

    const uint8_t *base = NULL;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (slot->active && slot->base != NULL && off <= slot->size && (slot->size - off) >= need_bytes) {
        base = slot->base + off;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);

    if (base == NULL) {
        return -4;
    }

    phase_mmap_matvec_ctx_t ctx;
    ctx.base = base;
    ctx.x = x;
    ctx.out = out;
    ctx.rows = rows;
    ctx.cols = cols;

    if (need_bytes >= 32768u && rows >= 32u) {
        size_t n_tasks = rows / 16u;
        if (n_tasks > 32u) {
            n_tasks = 32u;
        }
        ctx.chunk_rows = (rows + n_tasks - 1u) / n_tasks;
        size_t actual_tasks = (rows + ctx.chunk_rows - 1u) / ctx.chunk_rows;
        phase_par_for(actual_tasks, &ctx, phase_mmap_matvec_q6_k_worker);
    } else {
        ctx.chunk_rows = rows;
        phase_mmap_matvec_q6_k_worker(&ctx, 0u);
    }
    return 0;
}

static void phase_mmap_matmul_q6_k_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matmul_q4_k_ctx_t *ctx = (const phase_mmap_matmul_q4_k_ctx_t *)vctx;
    size_t r_start = task_idx * ctx->chunk_rows;
    if (r_start >= ctx->rows) {
        return;
    }
    size_t r_end = r_start + ctx->chunk_rows;
    if (r_end > ctx->rows) {
        r_end = ctx->rows;
    }
    size_t n_blocks = ctx->cols / 256u;
    size_t row_stride = n_blocks * 210u;
    for (size_t r = r_start; r < r_end; ++r) {
        const uint8_t *w_row = ctx->base + r * row_stride;
        for (size_t b = 0u; b < ctx->batch; ++b) {
            ctx->out[b * ctx->rows + r] = phase_dot_q6_k_f32_row(w_row, ctx->x + b * ctx->cols, n_blocks);
        }
    }
}

int32_t phase_mmap_matmul_q6_k_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || byte_offset < 0) {
        return -1;
    }
    if (batch == 0u || rows == 0u || cols == 0u) {
        pthread_mutex_lock(&g_phase_mmap_mu);
        phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
        int ok = (slot->active && (size_t)byte_offset <= slot->size);
        pthread_mutex_unlock(&g_phase_mmap_mu);
        return ok ? 0 : -1;
    }
    if ((cols % 256u) != 0u) {
        return -3;
    }
    if (batch > SIZE_MAX / cols || batch > SIZE_MAX / rows) {
        return -3;
    }
    size_t need_x = batch * cols;
    size_t need_out = batch * rows;
    if (x == NULL || out == NULL || x_len < need_x || out_len < need_out) {
        return -2;
    }
    size_t n_blocks = cols / 256u;
    if (n_blocks > SIZE_MAX / 210u) {
        return -3;
    }
    size_t row_stride = n_blocks * 210u;
    if (rows > SIZE_MAX / row_stride) {
        return -3;
    }
    size_t need_bytes = rows * row_stride;
    size_t off = (size_t)byte_offset;

    const uint8_t *base = NULL;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (slot->active && slot->base != NULL && off <= slot->size && (slot->size - off) >= need_bytes) {
        base = slot->base + off;
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);

    if (base == NULL) {
        return -4;
    }

    phase_mmap_matmul_q4_k_ctx_t ctx;
    ctx.base = base;
    ctx.x = x;
    ctx.out = out;
    ctx.batch = batch;
    ctx.rows = rows;
    ctx.cols = cols;

    if ((need_bytes >= 32768u || batch >= 2u) && rows >= 16u) {
        size_t n_tasks = rows / 8u;
        if (n_tasks > 32u) {
            n_tasks = 32u;
        }
        ctx.chunk_rows = (rows + n_tasks - 1u) / n_tasks;
        size_t actual_tasks = (rows + ctx.chunk_rows - 1u) / ctx.chunk_rows;
        phase_par_for(actual_tasks, &ctx, phase_mmap_matmul_q6_k_worker);
    } else {
        ctx.chunk_rows = rows;
        phase_mmap_matmul_q6_k_worker(&ctx, 0u);
    }
    return 0;
}

/* =========================================================================
 * GGUF Q5_K (k-quant 5-bit super-block: 256 weights / 176 bytes)
 * Layout: fp16 d (2B) + fp16 dmin (2B) + scales[12] (12B) + qh[32] (32B) + qs[128] (128B)
 * ========================================================================= */

int64_t phase_mmap_read_q5_k_to_f32(
    int64_t handle,
    int64_t offset,
    float *out,
    size_t out_len
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || offset < 0) {
        return -1;
    }
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    size_t off = (size_t)offset;
    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    int64_t count = -1;
    if (slot->active && off <= slot->size) {
        size_t req_blocks = out_len / 256u;
        size_t avail_blocks = (slot->size - off) / 176u;
        size_t n_blocks = (req_blocks < avail_blocks) ? req_blocks : avail_blocks;
        if (n_blocks > 0u && slot->base != NULL) {
            const uint8_t *p = slot->base + off;
            for (size_t b = 0u; b < n_blocks; ++b) {
                const uint8_t *blk = p + b * 176u;
                uint16_t d_bits = (uint16_t)(((uint16_t)blk[0]) | (((uint16_t)blk[1]) << 8));
                uint16_t dm_bits = (uint16_t)(((uint16_t)blk[2]) | (((uint16_t)blk[3]) << 8));
                float d = phase_f16_bits_to_f32(d_bits);
                float dmin = phase_f16_bits_to_f32(dm_bits);
                const uint8_t *scales = blk + 4u;
                const uint8_t *qh = blk + 16u;
                const uint8_t *qs = blk + 48u;
                float *dst = out + b * 256u;
                uint8_t u1 = 1u;
                uint8_t u2 = 2u;
                for (int g = 0; g < 4; ++g) {
                    uint8_t sc0 = 0u, m0 = 0u, sc1 = 0u, m1 = 0u;
                    phase_q4_k_get_scale_min(2 * g, scales, &sc0, &m0);
                    phase_q4_k_get_scale_min(2 * g + 1, scales, &sc1, &m1);
                    float d1 = d * (float)sc0;
                    float m1_f = dmin * (float)m0;
                    float d2 = d * (float)sc1;
                    float m2_f = dmin * (float)m1;
                    const uint8_t *q = qs + (size_t)g * 32u;
                    float *y = dst + (size_t)g * 64u;
                    for (size_t l = 0u; l < 32u; ++l) {
                        uint8_t hi0 = (qh[l] & u1) ? 16u : 0u;
                        uint8_t hi1 = (qh[l] & u2) ? 16u : 0u;
                        y[l] = d1 * (float)((q[l] & 0x0Fu) + hi0) - m1_f;
                        y[l + 32u] = d2 * (float)((q[l] >> 4) + hi1) - m2_f;
                    }
                    u1 = (uint8_t)(u1 << 2);
                    u2 = (uint8_t)(u2 << 2);
                }
            }
        }
        count = (int64_t)(n_blocks * 256u);
    }
    pthread_mutex_unlock(&g_phase_mmap_mu);
    return count;
}

static inline float phase_dot_q5_k_f32_row(
    const uint8_t *row_bytes,
    const float *x,
    size_t n_blocks
) {
    float acc = 0.0f;
    for (size_t b = 0u; b < n_blocks; ++b) {
        const uint8_t *blk = row_bytes + b * 176u;
        uint16_t d_bits = (uint16_t)(((uint16_t)blk[0]) | (((uint16_t)blk[1]) << 8));
        uint16_t dm_bits = (uint16_t)(((uint16_t)blk[2]) | (((uint16_t)blk[3]) << 8));
        float d = phase_f16_bits_to_f32(d_bits);
        float dmin = phase_f16_bits_to_f32(dm_bits);
        const uint8_t *scales = blk + 4u;
        const uint8_t *qh = blk + 16u;
        const uint8_t *qs = blk + 48u;
        const float *xb = x + b * 256u;
        uint8_t u1 = 1u;
        uint8_t u2 = 2u;
        for (int g = 0; g < 4; ++g) {
            uint8_t sc0 = 0u, m0 = 0u, sc1 = 0u, m1 = 0u;
            phase_q4_k_get_scale_min(2 * g, scales, &sc0, &m0);
            phase_q4_k_get_scale_min(2 * g + 1, scales, &sc1, &m1);
            float d1 = d * (float)sc0;
            float m1_f = dmin * (float)m0;
            float d2 = d * (float)sc1;
            float m2_f = dmin * (float)m1;
            const uint8_t *q = qs + (size_t)g * 32u;
            const float *x0 = xb + (size_t)g * 64u;
            const float *x1 = x0 + 32u;
#if defined(__ARM_NEON)
            float32x4_t v_q0 = vdupq_n_f32(0.0f);
            float32x4_t v_s0 = vdupq_n_f32(0.0f);
            float32x4_t v_q1 = vdupq_n_f32(0.0f);
            float32x4_t v_s1 = vdupq_n_f32(0.0f);
            uint8x16_t v_mask_lo = vdupq_n_u8(0x0Fu);
            uint8x16_t v_u1 = vdupq_n_u8(u1);
            uint8x16_t v_u2 = vdupq_n_u8(u2);
            uint8x16_t v_16 = vdupq_n_u8(16u);
            for (size_t l = 0u; l < 32u; l += 16u) {
                uint8x16_t qb = vld1q_u8(q + l);
                uint8x16_t hb = vld1q_u8(qh + l);
                uint8x16_t h0 = vandq_u8(vtstq_u8(hb, v_u1), v_16);
                uint8x16_t h1 = vandq_u8(vtstq_u8(hb, v_u2), v_16);
                uint8x16_t lo = vaddq_u8(vandq_u8(qb, v_mask_lo), h0);
                uint8x16_t hi = vaddq_u8(vshrq_n_u8(qb, 4), h1);

                uint16x8_t lo_a = vmovl_u8(vget_low_u8(lo));
                uint16x8_t lo_b = vmovl_u8(vget_high_u8(lo));
                uint16x8_t hi_a = vmovl_u8(vget_low_u8(hi));
                uint16x8_t hi_b = vmovl_u8(vget_high_u8(hi));

                float32x4_t fl0 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(lo_a)));
                float32x4_t fl1 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(lo_a)));
                float32x4_t fl2 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(lo_b)));
                float32x4_t fl3 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(lo_b)));

                float32x4_t xl0 = vld1q_f32(x0 + l);
                float32x4_t xl1 = vld1q_f32(x0 + l + 4u);
                float32x4_t xl2 = vld1q_f32(x0 + l + 8u);
                float32x4_t xl3 = vld1q_f32(x0 + l + 12u);

                v_q0 = vfmaq_f32(v_q0, fl0, xl0);
                v_q0 = vfmaq_f32(v_q0, fl1, xl1);
                v_q0 = vfmaq_f32(v_q0, fl2, xl2);
                v_q0 = vfmaq_f32(v_q0, fl3, xl3);
                v_s0 = vaddq_f32(v_s0, vaddq_f32(vaddq_f32(xl0, xl1), vaddq_f32(xl2, xl3)));

                float32x4_t fh0 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(hi_a)));
                float32x4_t fh1 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(hi_a)));
                float32x4_t fh2 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(hi_b)));
                float32x4_t fh3 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(hi_b)));

                float32x4_t xh0 = vld1q_f32(x1 + l);
                float32x4_t xh1 = vld1q_f32(x1 + l + 4u);
                float32x4_t xh2 = vld1q_f32(x1 + l + 8u);
                float32x4_t xh3 = vld1q_f32(x1 + l + 12u);

                v_q1 = vfmaq_f32(v_q1, fh0, xh0);
                v_q1 = vfmaq_f32(v_q1, fh1, xh1);
                v_q1 = vfmaq_f32(v_q1, fh2, xh2);
                v_q1 = vfmaq_f32(v_q1, fh3, xh3);
                v_s1 = vaddq_f32(v_s1, vaddq_f32(vaddq_f32(xh0, xh1), vaddq_f32(xh2, xh3)));
            }
            acc += d1 * vaddvq_f32(v_q0) - m1_f * vaddvq_f32(v_s0)
                 + d2 * vaddvq_f32(v_q1) - m2_f * vaddvq_f32(v_s1);
#else
            float qsum0 = 0.0f, xsum0 = 0.0f;
            float qsum1 = 0.0f, xsum1 = 0.0f;
            for (size_t l = 0u; l < 32u; ++l) {
                uint8_t hi0 = (qh[l] & u1) ? 16u : 0u;
                uint8_t hi1 = (qh[l] & u2) ? 16u : 0u;
                qsum0 += (float)((q[l] & 0x0Fu) + hi0) * x0[l];
                xsum0 += x0[l];
                qsum1 += (float)((q[l] >> 4) + hi1) * x1[l];
                xsum1 += x1[l];
            }
            acc += d1 * qsum0 - m1_f * xsum0 + d2 * qsum1 - m2_f * xsum1;
#endif
            u1 = (uint8_t)(u1 << 2);
            u2 = (uint8_t)(u2 << 2);
        }
    }
    return acc;
}

typedef struct {
    const uint8_t *w_base;
    const float *x;
    float *out;
    size_t rows;
    size_t n_blocks;
    size_t row_bytes;
    size_t chunk_rows;
} phase_mmap_matvec_q5_k_ctx_t;

static void phase_mmap_matvec_q5_k_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matvec_q5_k_ctx_t *ctx = (const phase_mmap_matvec_q5_k_ctx_t *)vctx;
    size_t r0 = task_idx * ctx->chunk_rows;
    if (r0 >= ctx->rows) {
        return;
    }
    size_t r1 = r0 + ctx->chunk_rows;
    if (r1 > ctx->rows) {
        r1 = ctx->rows;
    }
    for (size_t r = r0; r < r1; ++r) {
        ctx->out[r] = phase_dot_q5_k_f32_row(
            ctx->w_base + r * ctx->row_bytes,
            ctx->x,
            ctx->n_blocks
        );
    }
}

int32_t phase_mmap_matvec_q5_k_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || byte_offset < 0) {
        return -1;
    }
    if (rows == 0u || cols == 0u) {
        return 0;
    }
    if ((cols % 256u) != 0u) {
        return -1;
    }
    if (x == NULL || out == NULL || x_len < cols || out_len < rows) {
        return -2;
    }
    size_t n_blocks = cols / 256u;
    if (n_blocks > SIZE_MAX / 176u) {
        return -3;
    }
    size_t row_bytes = n_blocks * 176u;
    if (rows > SIZE_MAX / row_bytes) {
        return -3;
    }
    size_t need_bytes = rows * row_bytes;
    size_t off = (size_t)byte_offset;

    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (!slot->active || slot->base == NULL || off > slot->size || need_bytes > slot->size - off) {
        pthread_mutex_unlock(&g_phase_mmap_mu);
        return -3;
    }
    const uint8_t *w_base = slot->base + off;
    pthread_mutex_unlock(&g_phase_mmap_mu);

    size_t n_tasks = (rows >= 64u) ? 8u : 1u;
    size_t chunk_rows = (rows + n_tasks - 1u) / n_tasks;
    size_t actual_tasks = (rows + chunk_rows - 1u) / chunk_rows;
    phase_mmap_matvec_q5_k_ctx_t ctx;
    ctx.w_base = w_base;
    ctx.x = x;
    ctx.out = out;
    ctx.rows = rows;
    ctx.n_blocks = n_blocks;
    ctx.row_bytes = row_bytes;
    ctx.chunk_rows = chunk_rows;

    if (actual_tasks > 1u) {
        phase_par_for(actual_tasks, &ctx, phase_mmap_matvec_q5_k_worker);
    } else {
        phase_mmap_matvec_q5_k_worker(&ctx, 0u);
    }
    return 0;
}

typedef struct {
    const uint8_t *w_base;
    const float *x;
    float *out;
    size_t batch;
    size_t rows;
    size_t cols;
    size_t n_blocks;
    size_t row_bytes;
    size_t chunk_rows;
} phase_mmap_matmul_q5_k_ctx_t;

static void phase_mmap_matmul_q5_k_worker(void *vctx, size_t task_idx) {
    const phase_mmap_matmul_q5_k_ctx_t *ctx = (const phase_mmap_matmul_q5_k_ctx_t *)vctx;
    size_t r0 = task_idx * ctx->chunk_rows;
    if (r0 >= ctx->rows) {
        return;
    }
    size_t r1 = r0 + ctx->chunk_rows;
    if (r1 > ctx->rows) {
        r1 = ctx->rows;
    }
    for (size_t r = r0; r < r1; ++r) {
        const uint8_t *row_ptr = ctx->w_base + r * ctx->row_bytes;
        for (size_t t = 0u; t < ctx->batch; ++t) {
            ctx->out[t * ctx->rows + r] = phase_dot_q5_k_f32_row(
                row_ptr,
                ctx->x + t * ctx->cols,
                ctx->n_blocks
            );
        }
    }
}

int32_t phase_mmap_matmul_q5_k_f32(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols
) {
    if (handle < 1 || handle > PHASE_MMAP_MAX_HANDLES || byte_offset < 0) {
        return -1;
    }
    if (batch == 0u || rows == 0u || cols == 0u) {
        return 0;
    }
    if ((cols % 256u) != 0u) {
        return -1;
    }
    if (batch > SIZE_MAX / cols || batch > SIZE_MAX / rows) {
        return -2;
    }
    size_t need_x = batch * cols;
    size_t need_out = batch * rows;
    if (x == NULL || out == NULL || x_len < need_x || out_len < need_out) {
        return -2;
    }
    size_t n_blocks = cols / 256u;
    if (n_blocks > SIZE_MAX / 176u) {
        return -3;
    }
    size_t row_bytes = n_blocks * 176u;
    if (rows > SIZE_MAX / row_bytes) {
        return -3;
    }
    size_t need_bytes = rows * row_bytes;
    size_t off = (size_t)byte_offset;

    pthread_mutex_lock(&g_phase_mmap_mu);
    phase_mmap_slot_t *slot = &g_phase_mmap_slots[handle - 1];
    if (!slot->active || slot->base == NULL || off > slot->size || need_bytes > slot->size - off) {
        pthread_mutex_unlock(&g_phase_mmap_mu);
        return -3;
    }
    const uint8_t *w_base = slot->base + off;
    pthread_mutex_unlock(&g_phase_mmap_mu);

    size_t n_tasks = (rows >= 16u) ? 8u : 1u;
    size_t chunk_rows = (rows + n_tasks - 1u) / n_tasks;
    size_t actual_tasks = (rows + chunk_rows - 1u) / chunk_rows;
    phase_mmap_matmul_q5_k_ctx_t ctx;
    ctx.w_base = w_base;
    ctx.x = x;
    ctx.out = out;
    ctx.batch = batch;
    ctx.rows = rows;
    ctx.cols = cols;
    ctx.n_blocks = n_blocks;
    ctx.row_bytes = row_bytes;
    ctx.chunk_rows = chunk_rows;

    if (actual_tasks > 1u) {
        phase_par_for(actual_tasks, &ctx, phase_mmap_matmul_q5_k_worker);
    } else {
        phase_mmap_matmul_q5_k_worker(&ctx, 0u);
    }
    return 0;
}
