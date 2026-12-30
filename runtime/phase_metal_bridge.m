#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include "phase_metal_bridge.h"
#include "phase_rt.h"

#include <dispatch/dispatch.h>
#include <malloc/malloc.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if !__has_feature(objc_arc)
#error "phase_metal_bridge.m must be compiled with -fobjc-arc"
#endif

typedef struct {
    uint32_t M;
    uint32_t N;
    uint32_t K;
    uint32_t has_bias;
    uint32_t apply_relu;
} PhaseGemmParamsCPU;

typedef struct {
    uint32_t count;
} PhaseReduceParamsCPU;

typedef struct {
    uint32_t count;
    float dt;
    float damping;
    float gravity;
} PhaseEcsParamsCPU;

typedef struct {
    uint32_t M;
    uint32_t N;
    uint32_t K;
} PhaseQ16MatmulParamsCPU;

typedef struct {
    uint32_t count;
} PhaseArgmaxParamsCPU;

typedef struct {
    uint32_t count;
    float inv_scale;
} PhaseFp8QuantParamsCPU;

typedef struct {
    uint32_t count;
} PhaseVecAddParamsCPU;

typedef struct {
    uint64_t dst_off;
    uint32_t count;
    uint32_t _pad;
    float inv_k_scale;
    float inv_v_scale;
} PhaseKvCacheWriteFp8ParamsCPU;

typedef struct {
    uint32_t total;
    uint32_t dim;
} PhaseBiasAddParamsCPU;

typedef struct {
    uint32_t seq_len;
    uint32_t n_heads;
    uint32_t n_kv_heads;
    uint32_t head_dim;
    uint32_t causal;
    float scale;
} PhaseFlashAttnParamsCPU;

typedef struct {
    uint32_t batch;
    uint32_t q_seq;
    uint32_t kv_seq;
    uint32_t n_heads;
    uint32_t n_kv_heads;
    uint32_t head_dim;
    uint32_t causal;
    float scale;
} PhaseFlashAttnBatchedParamsCPU;

typedef struct {
    uint64_t kv_base;
    uint32_t seq_len;
    uint32_t n_heads;
    uint32_t n_kv_heads;
    uint32_t head_dim;
    float qk_scale;
    float v_scale;
} PhaseFlashAttnFp8ParamsCPU;

typedef struct {
    uint64_t kv_base;
    uint32_t pos;
    uint32_t n_heads;
    uint32_t n_kv_heads;
    uint32_t head_dim;
    float qk_scale;
    float v_scale;
    float inv_k_scale;
    float inv_v_scale;
} PhaseKvWriteFlashAttnFp8ParamsCPU;

typedef struct {
    uint32_t seq_len;
    uint32_t n_heads;
    uint32_t head_dim;
    uint32_t half_dim;
    uint32_t start_pos;
} PhaseRopeBatchedParamsCPU;

typedef struct {
    uint64_t kv_base;
    uint32_t start_pos;
    uint32_t seq_len;
    uint32_t n_heads;
    uint32_t n_kv_heads;
    uint32_t head_dim;
    float qk_scale;
    float v_scale;
} PhaseFlashAttnPrefillFp8ParamsCPU;

typedef struct {
    uint64_t kv_base;
    uint32_t pos;
    uint32_t n_heads;
    uint32_t n_kv_heads;
    uint32_t head_dim;
    uint32_t keys_each;
    uint32_t n_parts;
    float qk_scale; uint32_t kept;
} PhaseAttnStepParamsCPU;

typedef struct {
    uint32_t M;
    uint32_t N;
    uint32_t K;
    float scale;
} PhaseFp8MatmulParamsCPU;

typedef struct {
    uint32_t rows;
    uint32_t dim;
    float eps;
} PhaseRmsNormParamsCPU;

typedef struct {
    uint32_t n;
} PhaseSiluMulParamsCPU;

typedef struct {
    uint32_t rows;
    uint32_t cols;
} PhaseSoftmaxParamsCPU;

typedef struct {
    uint32_t n_heads;
    uint32_t head_dim;
    uint32_t half_dim;
} PhaseRopeParamsCPU;

typedef struct {
    uint32_t n_heads;
    uint32_t n_kv_heads;
    uint32_t head_dim;
    uint32_t half_dim;
} PhaseRopeQkParamsCPU;

typedef struct {
    uint32_t M;
    uint32_t N;
    uint32_t K;
    uint32_t row_bytes;
    float scale;
} PhaseT2MatmulParamsCPU;


/* Prompt reading on the GPU's matrix units (Apple M5 and later, macOS 26.2 and later). It is its own
 * library because it needs Metal 4: where that is missing, the kernels below it do the work. */
static NSString *const kPhaseTensorMetalSource = @
"#include <metal_stdlib>\n"
"#include <metal_tensor>\n"
"#include <MetalPerformancePrimitives/MetalPerformancePrimitives.h>\n"
"using namespace metal;\n"
"using namespace mpp::tensor_ops;\n"
"struct PhaseQBlockMatmulParams { uint M; uint N; uint K; uint n_blocks; uint row_bytes; };\n"
"// Prompt rows as 16 bit floats, which is what the matrix units take. A row with a value too big\n"
"// for 16 bits is scaled down by a power of two, and the answer is scaled back up.\n"
"kernel void phase_rows_to_half(\n"
"    device const float *A [[buffer(0)]], device half *H [[buffer(1)]], device float *S [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint row [[threadgroup_position_in_grid]], uint t [[thread_index_in_threadgroup]],\n"
"    uint sg [[simdgroup_index_in_threadgroup]], uint nt [[threads_per_threadgroup]], uint nsg [[simdgroups_per_threadgroup]]) {\n"
"    threadgroup float peak[32];\n"
"    device const float *a = A + ulong(row) * p.K;\n"
"    device half *h = H + ulong(row) * p.K;\n"
"    float top = 0.0f;\n"
"    for (uint k = t; k < p.K; k += nt) top = max(top, fabs(a[k]));\n"
"    peak[sg] = simd_max(top);\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    top = 0.0f;\n"
"    for (uint i = 0u; i < nsg; ++i) top = max(top, peak[i]);\n"
"    int e = 0;\n"
"    if (top > 32768.0f && isfinite(top)) frexp(top / 32768.0f, e);\n"
"    const float down = ldexp(1.0f, -e);\n"
"    for (uint k = t; k < p.K; k += nt) h[k] = half(a[k] * down);\n"
"    if (t == 0u) S[row] = ldexp(1.0f, e);\n"
"}\n"
"// One lane unpacks its 8 weights of a 256 weight block.\n"
"struct PhaseQ4K {\n"
"    static void unpack(device const uchar *blk, uint lane, threadgroup half *w) {\n"
"        const uint g = lane >> 3, j = 2u * g, c = (lane & 7u) * 4u;\n"
"        device const uchar *s = blk + 4;\n"
"        uint2 sc, mn;\n"
"        if (j < 4u) {\n"
"            sc = uint2(s[j], s[j + 1u]) & 63u;\n"
"            mn = uint2(s[j + 4u], s[j + 5u]) & 63u;\n"
"        } else {\n"
"            const uint2 a = uint2(s[j - 4u], s[j - 3u]), b = uint2(s[j], s[j + 1u]), x = uint2(s[j + 4u], s[j + 5u]);\n"
"            sc = (x & 15u) | ((a >> 6) << 4);\n"
"            mn = (x >> 4) | ((b >> 6) << 4);\n"
"        }\n"
"        const float2 dm = float2(*(device const packed_half2 *)blk);\n"
"        const uchar4 q = *(device const packed_uchar4 *)(blk + 16u + lane * 4u);\n"
"        *(threadgroup half4 *)(w + g * 64u + c) = half4(dm.x * float(sc.x) * float4(q & 15) - dm.y * float(mn.x));\n"
"        *(threadgroup half4 *)(w + g * 64u + 32u + c) = half4(dm.x * float(sc.y) * float4(q >> 4) - dm.y * float(mn.y));\n"
"    }\n"
"};\n"
"struct PhaseQ6K {\n"
"    static void unpack(device const uchar *blk, uint lane, threadgroup half *w) {\n"
"        const float d = float(*(device const half *)(blk + 208));\n"
"        for (uint half_ = 0u; half_ < 2u; ++half_) {\n"
"            const uint lo = blk[half_ * 64u + lane], hi = blk[half_ * 64u + 32u + lane], top = blk[128u + half_ * 32u + lane];\n"
"            device const char *s = (device const char *)(blk + 192u + half_ * 8u + (lane >> 4));\n"
"            threadgroup half *o = w + half_ * 128u + lane;\n"
"            o[0] = half(d * float(s[0]) * float(int((lo & 15u) | ((top & 3u) << 4)) - 32));\n"
"            o[32] = half(d * float(s[2]) * float(int((hi & 15u) | (((top >> 2) & 3u) << 4)) - 32));\n"
"            o[64] = half(d * float(s[4]) * float(int((lo >> 4) | (((top >> 4) & 3u) << 4)) - 32));\n"
"            o[96] = half(d * float(s[6]) * float(int((hi >> 4) | ((top >> 6) << 4)) - 32));\n"
"        }\n"
"    }\n"
"};\n"
"// 128 prompt rows by 32 weight rows a threadgroup, four simdgroups, each owning 32 x 32 answers.\n"
"// Weights are unpacked once for all 128 rows; matmul2d runs on the GPU's matrix units.\n"
"template <typename Q, uint BLOCK, uint TILE_M>\n"
"kernel void phase_matmul_tensor(\n"
"    device half *H [[buffer(0)]], device const uchar *W [[buffer(1)]], device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]], device const float *S [[buffer(4)]],\n"
"    uint2 tg [[threadgroup_position_in_grid]], uint sg [[simdgroup_index_in_threadgroup]], uint lane [[thread_index_in_simdgroup]]) {\n"
"    constexpr uint SG_M = TILE_M / 4u;\n"
"    threadgroup half w[32][256];\n"
"    const uint n0 = tg.x * 32u, m0 = tg.y * TILE_M + sg * SG_M;\n"
"    const int rows = clamp(int(p.M) - int(m0), 0, int(SG_M)), cols = min(32, int(p.N) - int(n0));\n"
"    using AFull = tensor<device half, extents<int, 256, int(SG_M)>, tensor_inline>;\n"
"    using APart = tensor<device half, dextents<int, 2>, tensor_inline>;\n"
"    using WTile = tensor<threadgroup half, extents<int, 256, 32>, tensor_inline>;\n"
"    constexpr auto desc = matmul2d_descriptor(int(SG_M), 32, 256, false, true, false, matmul2d_descriptor::mode::multiply_accumulate);\n"
"    matmul2d<desc, execution_simdgroup> op;\n"
"    auto acc = op.template get_destination_cooperative_tensor<AFull, WTile, float>();\n"
"    #pragma clang loop unroll(full)\n"
"    for (ushort i = 0; i < acc.get_capacity(); ++i) if (acc.is_valid_element(i)) acc[i] = 0.0f;\n"
"    WTile wt(&w[0][0], extents<int, 256, 32>());\n"
"    const array<int, 2> step = {1, int(p.K)};\n"
"    for (uint b = 0u; b < p.n_blocks; ++b) {\n"
"        for (uint r = sg; r < 32u; r += 4u) {\n"
"            if (n0 + r < p.N) Q::unpack(W + ulong(n0 + r) * p.row_bytes + b * BLOCK, lane, w[r]);\n"
"            else for (uint i = 0u; i < 8u; ++i) w[r][i * 32u + lane] = 0.0h;\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        device half *a = H + ulong(m0) * p.K + b * 256u;\n"
"        if (rows == int(SG_M)) { AFull at(a, extents<int, 256, int(SG_M)>(), step); op.run(at, wt, acc); }\n"
"        else if (rows > 0) { APart at(a, dextents<int, 2>(256, rows), step); op.run(at, wt, acc); }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (rows <= 0) return;\n"
"    #pragma clang loop unroll(full)\n"
"    for (ushort i = 0; i < acc.get_capacity(); ++i) if (acc.is_valid_element(i)) {\n"
"        const auto at = acc.get_multidimensional_index(i);\n"
"        if (int(at[1]) < rows) acc[i] *= S[m0 + uint(at[1])];\n"
"    }\n"
"    tensor<device float, dextents<int, 2>, tensor_inline> out(C + ulong(m0) * p.N + n0, dextents<int, 2>(cols, rows), array<int, 2>{1, int(p.N)});\n"
"    acc.store(out);\n"
"}\n"
"template [[host_name(\"phase_matmul_q4_k_tensor\")]] kernel void phase_matmul_tensor<PhaseQ4K, 144u, 128u>(device half *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, device const float *, uint2, uint, uint);\n"
"template [[host_name(\"phase_matmul_q6_k_tensor\")]] kernel void phase_matmul_tensor<PhaseQ6K, 210u, 128u>(device half *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, device const float *, uint2, uint, uint);\n"
"template [[host_name(\"phase_matmul_q4_k_tensor_256\")]] kernel void phase_matmul_tensor<PhaseQ4K, 144u, 256u>(device half *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, device const float *, uint2, uint, uint);\n"
"template [[host_name(\"phase_matmul_q6_k_tensor_256\")]] kernel void phase_matmul_tensor<PhaseQ6K, 210u, 256u>(device half *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, device const float *, uint2, uint, uint);\n"
"struct PhaseAttnRowsParams { ulong kv_base; uint start_pos; uint seq_len; uint n_heads; uint n_kv_heads; uint head_dim; float qk_scale; float v_scale; };\n"
"// Attention for 32 prompt rows of one head, over 128 keys at a time, with 16 bit chat memory.\n"
"// Four simdgroups: each scores 32 of the 128 keys, turns 8 of the 32 rows into chances, then sums its\n"
"// own 32 of the D answer columns. Both products run on the matrix units, straight from the chat memory.\n"
"template <uint D>\n"
"kernel void phase_attn_rows_tensor(\n"
"    device const float *Q [[buffer(0)]], device half *K [[buffer(1)]], device half *V [[buffer(2)]],\n"
"    device float *O [[buffer(3)]], constant PhaseAttnRowsParams &p [[buffer(4)]],\n"
"    uint2 tg [[threadgroup_position_in_grid]], uint sg [[simdgroup_index_in_threadgroup]],\n"
"    uint lane [[thread_index_in_simdgroup]], uint tid [[thread_index_in_threadgroup]]) {\n"
"    threadgroup half q[32][D];\n"
"    threadgroup float s[32][128]; // scores, then chances as 16 bit floats in the first half of each row\n"
"    threadgroup float gain[32];\n"
"    const uint h = tg.x, m0 = tg.y * 32u, rows = min(32u, p.seq_len - m0);\n"
"    const ulong stride = ulong(p.n_kv_heads) * D, base = p.kv_base + (h / (p.n_heads / p.n_kv_heads)) * D;\n"
"    const uint first = p.start_pos + m0, k_end = first + rows, my_keys = sg * 32u, my_cols = sg * 32u;\n"
"    const float unit = p.qk_scale * 1.4426950408889634f;\n"
"    for (uint i = tid; i < 32u * D; i += 128u) {\n"
"        const uint t = i / D, d = i % D;\n"
"        q[t][d] = t < rows ? half(Q[(ulong(m0 + t) * p.n_heads + h) * D + d] * unit) : 0.0h;\n"
"    }\n"
"    using QTile = tensor<threadgroup half, extents<int, D, 32>, tensor_inline>;\n"
"    using KFull = tensor<device half, extents<int, D, 32>, tensor_inline>;\n"
"    using PTile = tensor<threadgroup half, extents<int, 128, 32>, tensor_inline>;\n"
"    using VFull = tensor<device half, extents<int, 32, 128>, tensor_inline>;\n"
"    using Part = tensor<device half, dextents<int, 2>, tensor_inline>;\n"
"    using PPart = tensor<threadgroup half, dextents<int, 2>, tensor_inline>;\n"
"    constexpr auto score_desc = matmul2d_descriptor(32, 32, D, false, true, false, matmul2d_descriptor::mode::multiply);\n"
"    constexpr auto sum_desc = matmul2d_descriptor(32, 32, 128, false, false, false, matmul2d_descriptor::mode::multiply_accumulate);\n"
"    matmul2d<score_desc, execution_simdgroup> score_op;\n"
"    matmul2d<sum_desc, execution_simdgroup> sum_op;\n"
"    auto acc = sum_op.template get_destination_cooperative_tensor<PTile, VFull, float>();\n"
"    #pragma clang loop unroll(full)\n"
"    for (ushort i = 0; i < acc.get_capacity(); ++i) if (acc.is_valid_element(i)) acc[i] = 0.0f;\n"
"    QTile qt(&q[0][0], extents<int, D, 32>());\n"
"    threadgroup half *chance = (threadgroup half *)&s[0][0];\n"
"    const array<int, 2> kv_step = {1, int(stride)}, p_step = {1, 256};\n"
"    float top[8], sum[8];\n"
"    for (uint i = 0u; i < 8u; ++i) { top[i] = -1e30f; sum[i] = 0.0f; }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    for (uint k0 = 0u; k0 < k_end; k0 += 128u) {\n"
"        const uint keys = min(128u, k_end - k0);\n"
"        if (keys > my_keys) {\n"
"            auto sc = score_op.template get_destination_cooperative_tensor<QTile, KFull, float>();\n"
"            device half *k = K + base + ulong(k0 + my_keys) * stride;\n"
"            if (keys - my_keys >= 32u) { KFull kt(k, extents<int, D, 32>(), kv_step); score_op.run(qt, kt, sc); }\n"
"            else { Part kt(k, dextents<int, 2>(int(D), int(keys - my_keys)), kv_step); score_op.run(qt, kt, sc); }\n"
"            tensor<threadgroup float, extents<int, 32, 32>, tensor_inline> st(&s[0][my_keys], extents<int, 32, 32>(), array<int, 2>{1, 128});\n"
"            sc.store(st);\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint i = 0u; i < 8u; ++i) {\n"
"            const uint t = sg * 8u + i;\n"
"            const uint4 key = k0 + lane * 4u + uint4(0u, 1u, 2u, 3u);\n"
"            const bool4 seen = key <= uint4(first + t); // a row sees itself and what came before it\n"
"            float4 x = select(float4(-1e30f), *(threadgroup const float4 *)&s[t][lane * 4u], seen);\n"
"            const float was = top[i];\n"
"            top[i] = max(was, simd_max(max(max(x.x, x.y), max(x.z, x.w))));\n"
"            const float keep = exp2(was - top[i]);\n"
"            x = select(float4(0.0f), exp2(x - top[i]), seen);\n"
"            sum[i] = sum[i] * keep + simd_sum(x.x + x.y + x.z + x.w);\n"
"            simdgroup_barrier(mem_flags::mem_threadgroup);\n"
"            *(threadgroup half4 *)(chance + t * 256u + lane * 4u) = half4(x);\n"
"            if (lane == 0u) gain[t] = keep;\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (my_cols < D) {\n"
"            #pragma clang loop unroll(full)\n"
"            for (ushort i = 0; i < acc.get_capacity(); ++i) if (acc.is_valid_element(i)) acc[i] *= gain[acc.get_multidimensional_index(i)[1]];\n"
"            device half *v = V + base + ulong(k0) * stride + my_cols;\n"
"            if (keys == 128u) {\n"
"                PTile pt(chance, extents<int, 128, 32>(), p_step);\n"
"                VFull vt(v, extents<int, 32, 128>(), kv_step);\n"
"                sum_op.run(pt, vt, acc);\n"
"            } else { // never past the last key: what lies beyond was not written yet\n"
"                PPart pt(chance, dextents<int, 2>(int(keys), 32), p_step);\n"
"                Part vt(v, dextents<int, 2>(32, int(keys)), kv_step);\n"
"                sum_op.run(pt, vt, acc);\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (lane < 8u) gain[sg * 8u + lane] = p.v_scale / sum[lane];\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    if (my_cols >= D) return;\n"
"    #pragma clang loop unroll(full)\n"
"    for (ushort i = 0; i < acc.get_capacity(); ++i) if (acc.is_valid_element(i)) acc[i] *= gain[acc.get_multidimensional_index(i)[1]];\n"
"    tensor<device float, dextents<int, 2>, tensor_inline> out(O + (ulong(m0) * p.n_heads + h) * D + my_cols, dextents<int, 2>(32, int(rows)), array<int, 2>{1, int(p.n_heads * D)});\n"
"    acc.store(out);\n"
"}\n"
"template [[host_name(\"phase_attn_rows_128_tensor\")]] kernel void phase_attn_rows_tensor<128u>(device const float *, device half *, device half *, device float *, constant PhaseAttnRowsParams &, uint2, uint, uint, uint);\n"
"template [[host_name(\"phase_attn_rows_64_tensor\")]] kernel void phase_attn_rows_tensor<64u>(device const float *, device half *, device half *, device float *, constant PhaseAttnRowsParams &, uint2, uint, uint, uint);\n";

static NSString *const kPhaseEmbeddedMetalSource = @
"#include <metal_stdlib>\n"
"#include <metal_simdgroup_matrix>\n"
"using namespace metal;\n"
"\n"
"struct PhaseGemmParams {\n"
"    uint32_t M;\n"
"    uint32_t N;\n"
"    uint32_t K;\n"
"    uint32_t has_bias;\n"
"    uint32_t apply_relu;\n"
"};\n"
"\n"
"struct PhaseReduceParams {\n"
"    uint32_t count;\n"
"};\n"
"\n"
"struct PhaseEcsParams {\n"
"    uint32_t count;\n"
"    float dt;\n"
"    float damping;\n"
"    float gravity;\n"
"};\n"
"\n"
"struct PhaseQ16MatmulParams {\n"
"    uint32_t M;\n"
"    uint32_t N;\n"
"    uint32_t K;\n"
"};\n"
"\n"
"struct PhaseFlashAttnParams {\n"
"    uint32_t seq_len;\n"
"    uint32_t n_heads;\n"
"    uint32_t n_kv_heads;\n"
"    uint32_t head_dim;\n"
"    uint32_t causal;\n"
"    float scale;\n"
"};\n"
"struct PhaseFlashAttnBatchedParams {\n"
"    uint32_t batch;\n"
"    uint32_t q_seq;\n"
"    uint32_t kv_seq;\n"
"    uint32_t n_heads;\n"
"    uint32_t n_kv_heads;\n"
"    uint32_t head_dim;\n"
"    uint32_t causal;\n"
"    float scale;\n"
"};\n"
"\n"
"struct PhaseFlashAttnFp8Params {\n"
"    ulong kv_base;\n"
"    uint32_t seq_len;\n"
"    uint32_t n_heads;\n"
"    uint32_t n_kv_heads;\n"
"    uint32_t head_dim;\n"
"    float qk_scale;\n"
"    float v_scale;\n"
"};\n"
"\n"
"struct PhaseKvWriteFlashAttnFp8Params {\n"
"    ulong kv_base;\n"
"    uint32_t pos;\n"
"    uint32_t n_heads;\n"
"    uint32_t n_kv_heads;\n"
"    uint32_t head_dim;\n"
"    float qk_scale;\n"
"    float v_scale;\n"
"    float inv_k_scale;\n"
"    float inv_v_scale;\n"
"};\n"
"struct PhaseRopeBatchedParams {\n"
"    uint32_t seq_len;\n"
"    uint32_t n_heads;\n"
"    uint32_t head_dim;\n"
"    uint32_t half_dim;\n"
"    uint32_t start_pos;\n"
"};\n"
"struct PhaseFlashAttnPrefillFp8Params {\n"
"    ulong kv_base;\n"
"    uint32_t start_pos;\n"
"    uint32_t seq_len;\n"
"    uint32_t n_heads;\n"
"    uint32_t n_kv_heads;\n"
"    uint32_t head_dim;\n"
"    float qk_scale;\n"
"    float v_scale;\n"
"};\n"
"\n"
"struct PhaseFp8MatmulParams {\n"
"    uint32_t M;\n"
"    uint32_t N;\n"
"    uint32_t K;\n"
"    float scale;\n"
"};\n"
"\n"
"struct PhaseRmsNormParams {\n"
"    uint32_t rows;\n"
"    uint32_t dim;\n"
"    float eps;\n"
"};\n"
"\n"
"struct PhaseSiluMulParams {\n"
"    uint32_t n;\n"
"};\n"
"\n"
"struct PhaseSoftmaxParams {\n"
"    uint32_t rows;\n"
"    uint32_t cols;\n"
"};\n"
"\n"
"struct PhaseRopeParams {\n"
"    uint32_t n_heads;\n"
"    uint32_t head_dim;\n"
"    uint32_t half_dim;\n"
"};\n"
"\n"
"struct PhaseRopeQkParams {\n"
"    uint32_t n_heads;\n"
"    uint32_t n_kv_heads;\n"
"    uint32_t head_dim;\n"
"    uint32_t half_dim;\n"
"};\n"
"\n"
"struct PhaseT2MatmulParams {\n"
"    uint32_t M;\n"
"    uint32_t N;\n"
"    uint32_t K;\n"
"    uint32_t row_bytes;\n"
"    float scale;\n"
"};\n"
"\n"
"struct PhaseQBlockMatmulParams {\n"
"    uint32_t M;\n"
"    uint32_t N;\n"
"    uint32_t K;\n"
"    uint32_t n_blocks;\n"
"    uint32_t row_bytes;\n"
"};\n"
"\n"
"constant uint AS_BUF_STRIDE = 32u * 20u;\n"
"\n"
"static inline void db32_load_a(\n"
"    device const float *A,\n"
"    threadgroup float *dst,\n"
"    ulong M,\n"
"    ulong K,\n"
"    ulong row0,\n"
"    ulong k0,\n"
"    uint tid,\n"
"    bool fast_tile\n"
") {\n"
"    const uint a_r = tid >> 2;\n"
"    const uint a_c = (tid & 3u) * 4u;\n"
"    if (fast_tile) {\n"
"        *(threadgroup float4 *)(dst + a_r * 20u + a_c) =\n"
"            *(device const float4 *)(A + (row0 + (ulong)a_r) * K + k0 + (ulong)a_c);\n"
"    } else {\n"
"        const ulong gr = row0 + (ulong)a_r;\n"
"        const ulong gc = k0 + (ulong)a_c;\n"
"        threadgroup float *out = dst + a_r * 20u + a_c;\n"
"        if (gr < M) {\n"
"            device const float *src = A + gr * K + gc;\n"
"            out[0] = (gc + 0ul < K) ? src[0] : 0.0f;\n"
"            out[1] = (gc + 1ul < K) ? src[1] : 0.0f;\n"
"            out[2] = (gc + 2ul < K) ? src[2] : 0.0f;\n"
"            out[3] = (gc + 3ul < K) ? src[3] : 0.0f;\n"
"        } else {\n"
"            out[0] = 0.0f;\n"
"            out[1] = 0.0f;\n"
"            out[2] = 0.0f;\n"
"            out[3] = 0.0f;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"static inline void db32_load_b(\n"
"    device const float *B,\n"
"    threadgroup float *dst,\n"
"    ulong K,\n"
"    ulong N,\n"
"    ulong k0,\n"
"    ulong col0,\n"
"    uint tid,\n"
"    bool fast_tile\n"
") {\n"
"    const uint b_r = tid >> 3;\n"
"    const uint b_c = (tid & 7u) * 4u;\n"
"    if (fast_tile) {\n"
"        *(threadgroup float4 *)(dst + b_r * 36u + b_c) =\n"
"            *(device const float4 *)(B + (k0 + (ulong)b_r) * N + col0 + (ulong)b_c);\n"
"    } else {\n"
"        const ulong gr = k0 + (ulong)b_r;\n"
"        const ulong gc = col0 + (ulong)b_c;\n"
"        threadgroup float *out = dst + b_r * 36u + b_c;\n"
"        if (gr < K) {\n"
"            device const float *src = B + gr * N + gc;\n"
"            out[0] = (gc + 0ul < N) ? src[0] : 0.0f;\n"
"            out[1] = (gc + 1ul < N) ? src[1] : 0.0f;\n"
"            out[2] = (gc + 2ul < N) ? src[2] : 0.0f;\n"
"            out[3] = (gc + 3ul < N) ? src[3] : 0.0f;\n"
"        } else {\n"
"            out[0] = 0.0f;\n"
"            out[1] = 0.0f;\n"
"            out[2] = 0.0f;\n"
"            out[3] = 0.0f;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"static inline void db32_gemm_core(\n"
"    device const float *A,\n"
"    device const float *B,\n"
"    device float *C,\n"
"    device const float *bias,\n"
"    constant PhaseGemmParams &p,\n"
"    threadgroup float *As_flat,\n"
"    threadgroup float (*Bs)[16 * 36],\n"
"    uint2 tgid,\n"
"    uint tid,\n"
"    uint sgid,\n"
"    bool use_epilogue\n"
") {\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    const bool full_row = (row0 + 32ul <= M);\n"
"    const bool full_col = (col0 + 32ul <= N);\n"
"    const bool fast_k16 = full_row && full_col && ((K & 15ul) == 0ul) && ((N & 3ul) == 0ul);\n"
"    if (fast_k16 && K > 0ul) {\n"
"        const uint a_r = tid >> 2;\n"
"        const uint a_c = (tid & 3u) * 4u;\n"
"        const uint b_r = tid >> 3;\n"
"        const uint b_c = (tid & 7u) * 4u;\n"
"        *(threadgroup float4 *)(As_flat + a_r * 20u + a_c) =\n"
"            *(device const float4 *)(A + (row0 + (ulong)a_r) * K + (ulong)a_c);\n"
"        *(threadgroup float4 *)&Bs[0][b_r * 36u + b_c] =\n"
"            *(device const float4 *)(B + (ulong)b_r * N + col0 + (ulong)b_c);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        uint buf = 0u;\n"
"        for (ulong k0 = 0ul; k0 < K; k0 += 16ul) {\n"
"            ulong nk = k0 + 16ul;\n"
"            uint nb = buf ^ 1u;\n"
"            threadgroup float *as_cur = As_flat + buf * AS_BUF_STRIDE;\n"
"            threadgroup float *as_nxt = As_flat + nb * AS_BUF_STRIDE;\n"
"            if (nk < K) {\n"
"                *(threadgroup float4 *)(as_nxt + a_r * 20u + a_c) =\n"
"                    *(device const float4 *)(A + (row0 + (ulong)a_r) * K + nk + (ulong)a_c);\n"
"                *(threadgroup float4 *)&Bs[nb][b_r * 36u + b_c] =\n"
"                    *(device const float4 *)(B + (nk + (ulong)b_r) * N + col0 + (ulong)b_c);\n"
"            }\n"
"            for (uint ks = 0u; ks < 16u; ks += 8u) {\n"
"                simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"                simdgroup_load(ma0, as_cur + (sg_r + 0u) * 20u + ks, 20);\n"
"                simdgroup_load(ma1, as_cur + (sg_r + 8u) * 20u + ks, 20);\n"
"                simdgroup_load(mb0, &Bs[buf][ks * 36u + sg_c + 0u], 36);\n"
"                simdgroup_load(mb1, &Bs[buf][ks * 36u + sg_c + 8u], 36);\n"
"                simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"                simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"                simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"                simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            buf = nb;\n"
"        }\n"
"    } else if (K > 0ul) {\n"
"        const bool aligned_a = full_row && ((K & 3ul) == 0ul);\n"
"        const bool aligned_b = full_col && ((N & 3ul) == 0ul);\n"
"        db32_load_a(A, As_flat, M, K, row0, 0ul, tid, aligned_a && (16ul <= K));\n"
"        db32_load_b(B, &Bs[0][0], K, N, 0ul, col0, tid, aligned_b && (16ul <= K));\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        uint buf = 0u;\n"
"        for (ulong k0 = 0ul; k0 < K; k0 += 16ul) {\n"
"            ulong nk = k0 + 16ul;\n"
"            uint nb = buf ^ 1u;\n"
"            threadgroup float *as_cur = As_flat + buf * AS_BUF_STRIDE;\n"
"            threadgroup float *as_nxt = As_flat + nb * AS_BUF_STRIDE;\n"
"            if (nk < K) {\n"
"                bool full_k = (nk + 16ul <= K);\n"
"                db32_load_a(A, as_nxt, M, K, row0, nk, tid, aligned_a && full_k);\n"
"                db32_load_b(B, &Bs[nb][0], K, N, nk, col0, tid, aligned_b && full_k);\n"
"            }\n"
"            for (uint ks = 0u; ks < 16u; ks += 8u) {\n"
"                simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"                simdgroup_load(ma0, as_cur + (sg_r + 0u) * 20u + ks, 20);\n"
"                simdgroup_load(ma1, as_cur + (sg_r + 8u) * 20u + ks, 20);\n"
"                simdgroup_load(mb0, &Bs[buf][ks * 36u + sg_c + 0u], 36);\n"
"                simdgroup_load(mb1, &Bs[buf][ks * 36u + sg_c + 8u], 36);\n"
"                simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"                simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"                simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"                simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            buf = nb;\n"
"        }\n"
"    }\n"
"    if (full_row && full_col && !use_epilogue) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = As_flat;\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                float v = C_tg[idx];\n"
"                if (use_epilogue) {\n"
"                    if (p.has_bias != 0u) {\n"
"                        v += bias[gc];\n"
"                    }\n"
"                    if (p.apply_relu != 0u && v < 0.0f) {\n"
"                        v = 0.0f;\n"
"                    }\n"
"                }\n"
"                C[gr * N + gc] = v;\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void sgemm_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const float *B [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseGemmParams &params [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint tid [[thread_index_in_threadgroup]],\n"
"    uint sgid [[simdgroup_index_in_threadgroup]]\n"
") {\n"
"    threadgroup float As_flat[2u * AS_BUF_STRIDE];\n"
"    threadgroup float Bs[2][16 * 36];\n"
"    db32_gemm_core(A, B, C, nullptr, params, As_flat, Bs, tgid, tid, sgid, false);\n"
"}\n"
"\n"
"kernel void sgemm_bias_relu_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const float *B [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    device const float *bias [[buffer(3)]],\n"
"    constant PhaseGemmParams &params [[buffer(4)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint tid [[thread_index_in_threadgroup]],\n"
"    uint sgid [[simdgroup_index_in_threadgroup]]\n"
") {\n"
"    threadgroup float As_flat[2u * AS_BUF_STRIDE];\n"
"    threadgroup float Bs[2][16 * 36];\n"
"    const bool use_epi = (params.has_bias != 0u) || (params.apply_relu != 0u);\n"
"    db32_gemm_core(A, B, C, bias, params, As_flat, Bs, tgid, tid, sgid, use_epi);\n"
"}\n"
"\n"
"kernel void reduce_sum_f32(\n"
"    device const float *input [[buffer(0)]],\n"
"    device float *partial_sums [[buffer(1)]],\n"
"    constant PhaseReduceParams &params [[buffer(2)]],\n"
"    uint gid [[thread_position_in_grid]],\n"
"    uint tid [[thread_position_in_threadgroup]],\n"
"    uint tgid [[threadgroup_position_in_grid]],\n"
"    uint grid_size [[threads_per_grid]]\n"
") {\n"
"    threadgroup float sdata[256];\n"
"    const ulong total = (ulong)params.count;\n"
"    const ulong step = (ulong)grid_size;\n"
"    float local_sum = 0.0f;\n"
"    for (ulong idx = (ulong)gid; idx < total; idx += step) {\n"
"        local_sum += input[idx];\n"
"    }\n"
"    sdata[tid] = local_sum;\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    for (uint stride = 128u; stride > 0u; stride >>= 1u) {\n"
"        if (tid < stride) {\n"
"            sdata[tid] += sdata[tid + stride];\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (tid == 0u) {\n"
"        partial_sums[tgid] = sdata[0];\n"
"    }\n"
"}\n"
"\n"
"kernel void ecs_step_f32(\n"
"    device float *px [[buffer(0)]],\n"
"    device float *py [[buffer(1)]],\n"
"    device float *pz [[buffer(2)]],\n"
"    device float *vx [[buffer(3)]],\n"
"    device float *vy [[buffer(4)]],\n"
"    device float *vz [[buffer(5)]],\n"
"    device const float *mass [[buffer(6)]],\n"
"    device float *energy [[buffer(7)]],\n"
"    constant PhaseEcsParams &params [[buffer(8)]],\n"
"    uint gid [[thread_position_in_grid]]\n"
") {\n"
"    const ulong g = (ulong)gid;\n"
"    if (g >= (ulong)params.count) {\n"
"        return;\n"
"    }\n"
"    float nvx = vx[g] * params.damping;\n"
"    float nvy = (vy[g] + params.gravity * params.dt) * params.damping;\n"
"    float nvz = vz[g] * params.damping;\n"
"    vx[g] = nvx;\n"
"    vy[g] = nvy;\n"
"    vz[g] = nvz;\n"
"    px[g] = fma(nvx, params.dt, px[g]);\n"
"    py[g] = fma(nvy, params.dt, py[g]);\n"
"    pz[g] = fma(nvz, params.dt, pz[g]);\n"
"    float v2 = fma(nvx, nvx, fma(nvy, nvy, nvz * nvz));\n"
"    energy[g] = 0.5f * mass[g] * v2;\n"
"}\n"
"\n"
"kernel void matmul_f32_nt_vec(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const float *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQ16MatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sg = tid2.y;\n"
"    const uint m = tgid.y;\n"
"    const uint n0 = (tgid.x * 4u + sg) * 4u;\n"
"    if (m >= p.M || n0 >= p.N) {\n"
"        return;\n"
"    }\n"
"    const uint n1 = min(n0 + 1u, p.N - 1u);\n"
"    const uint n2 = min(n0 + 2u, p.N - 1u);\n"
"    const uint n3 = min(n0 + 3u, p.N - 1u);\n"
"    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"    if ((p.K & 3u) == 0u && (((ulong)W) & 15ul) == 0ul && (((ulong)A) & 15ul) == 0ul) {\n"
"        const uint k4 = p.K >> 2;\n"
"        device const float4 *A4 = (device const float4 *)A;\n"
"        device const float4 *W4 = (device const float4 *)W;\n"
"        const ulong ao = (ulong)m * (ulong)k4;\n"
"        const ulong w0 = (ulong)n0 * (ulong)k4;\n"
"        const ulong w1 = (ulong)n1 * (ulong)k4;\n"
"        const ulong w2 = (ulong)n2 * (ulong)k4;\n"
"        const ulong w3 = (ulong)n3 * (ulong)k4;\n"
"        float4 acc0 = float4(0.0f), acc1 = float4(0.0f), acc2 = float4(0.0f), acc3 = float4(0.0f);\n"
"        for (uint kk = lane; kk < k4; kk += 32u) {\n"
"            float4 a = A4[ao + (ulong)kk];\n"
"            acc0 = fma(a, W4[w0 + (ulong)kk], acc0);\n"
"            acc1 = fma(a, W4[w1 + (ulong)kk], acc1);\n"
"            acc2 = fma(a, W4[w2 + (ulong)kk], acc2);\n"
"            acc3 = fma(a, W4[w3 + (ulong)kk], acc3);\n"
"        }\n"
"        s0 = (acc0.x + acc0.y) + (acc0.z + acc0.w);\n"
"        s1 = (acc1.x + acc1.y) + (acc1.z + acc1.w);\n"
"        s2 = (acc2.x + acc2.y) + (acc2.z + acc2.w);\n"
"        s3 = (acc3.x + acc3.y) + (acc3.z + acc3.w);\n"
"    } else {\n"
"        const ulong ao = (ulong)m * (ulong)p.K;\n"
"        const ulong w0 = (ulong)n0 * (ulong)p.K;\n"
"        const ulong w1 = (ulong)n1 * (ulong)p.K;\n"
"        const ulong w2 = (ulong)n2 * (ulong)p.K;\n"
"        const ulong w3 = (ulong)n3 * (ulong)p.K;\n"
"        for (uint kk = lane; kk < p.K; kk += 32u) {\n"
"            float a = A[ao + (ulong)kk];\n"
"            s0 = fma(a, W[w0 + (ulong)kk], s0);\n"
"            s1 = fma(a, W[w1 + (ulong)kk], s1);\n"
"            s2 = fma(a, W[w2 + (ulong)kk], s2);\n"
"            s3 = fma(a, W[w3 + (ulong)kk], s3);\n"
"        }\n"
"    }\n"
"    float t0 = simd_sum(s0);\n"
"    float t1 = simd_sum(s1);\n"
"    float t2 = simd_sum(s2);\n"
"    float t3 = simd_sum(s3);\n"
"    if (lane == 0u) {\n"
"        const ulong co = (ulong)m * (ulong)p.N;\n"
"        C[co + (ulong)n0] = t0;\n"
"        if (n0 + 1u < p.N) C[co + (ulong)(n0 + 1u)] = t1;\n"
"        if (n0 + 2u < p.N) C[co + (ulong)(n0 + 2u)] = t2;\n"
"        if (n0 + 3u < p.N) C[co + (ulong)(n0 + 3u)] = t3;\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_f32_nt_tiled(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const float *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQ16MatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint tid [[thread_index_in_threadgroup]],\n"
"    uint sgid [[simdgroup_index_in_threadgroup]]\n"
") {\n"
"    threadgroup float As_flat[2u * AS_BUF_STRIDE];\n"
"    threadgroup float Ws_flat[2u * AS_BUF_STRIDE];\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    const bool full_row = (row0 + 32ul <= M);\n"
"    const bool full_col = (col0 + 32ul <= N);\n"
"    const bool aligned_a = full_row && ((K & 3ul) == 0ul);\n"
"    const bool aligned_w = full_col && ((K & 3ul) == 0ul) && ((((ulong)W) & 15ul) == 0ul);\n"
"    if (K > 0ul) {\n"
"        db32_load_a(A, As_flat, M, K, row0, 0ul, tid, aligned_a && (16ul <= K));\n"
"        db32_load_a(W, Ws_flat, N, K, col0, 0ul, tid, aligned_w && (16ul <= K));\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        uint buf = 0u;\n"
"        for (ulong k0 = 0ul; k0 < K; k0 += 16ul) {\n"
"            ulong nk = k0 + 16ul;\n"
"            uint nb = buf ^ 1u;\n"
"            threadgroup float *as_cur = As_flat + buf * AS_BUF_STRIDE;\n"
"            threadgroup float *as_nxt = As_flat + nb * AS_BUF_STRIDE;\n"
"            threadgroup float *ws_cur = Ws_flat + buf * AS_BUF_STRIDE;\n"
"            threadgroup float *ws_nxt = Ws_flat + nb * AS_BUF_STRIDE;\n"
"            if (nk < K) {\n"
"                bool full_k = (nk + 16ul <= K);\n"
"                db32_load_a(A, as_nxt, M, K, row0, nk, tid, aligned_a && full_k);\n"
"                db32_load_a(W, ws_nxt, N, K, col0, nk, tid, aligned_w && full_k);\n"
"            }\n"
"            for (uint ks = 0u; ks < 16u; ks += 8u) {\n"
"                simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"                simdgroup_load(ma0, as_cur + (sg_r + 0u) * 20u + ks, 20);\n"
"                simdgroup_load(ma1, as_cur + (sg_r + 8u) * 20u + ks, 20);\n"
"                simdgroup_load(mb0, ws_cur + (sg_c + 0u) * 20u + ks, 20, ulong2(0), true);\n"
"                simdgroup_load(mb1, ws_cur + (sg_c + 8u) * 20u + ks, 20, ulong2(0), true);\n"
"                simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"                simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"                simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"                simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            buf = nb;\n"
"        }\n"
"    }\n"
"    if (full_row && full_col) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = As_flat;\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                C[gr * N + gc] = C_tg[idx];\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_bf16_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const ushort *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQ16MatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sg = tid2.y;\n"
"    if (p.M >= 2u && p.M <= 8u) {\n"
"        const uint n0 = (tgid.x * 4u + sg) * 2u;\n"
"        if (n0 >= p.N) { return; }\n"
"        const uint n1 = min(n0 + 1u, p.N - 1u);\n"
"        const uint M = p.M;\n"
"        float s0[8];\n"
"        float s1[8];\n"
"        if ((p.K & 3u) == 0u && (((ulong)W) & 7ul) == 0ul && (((ulong)A) & 15ul) == 0ul) {\n"
"            const uint k4 = p.K >> 2;\n"
"            device const float4 *A4 = (device const float4 *)A;\n"
"            device const ushort4 *W4 = (device const ushort4 *)W;\n"
"            const ulong w0 = (ulong)n0 * (ulong)k4;\n"
"            const ulong w1 = (ulong)n1 * (ulong)k4;\n"
"            float4 acc0[8];\n"
"            float4 acc1[8];\n"
"            for (uint r = 0u; r < M; ++r) { acc0[r] = float4(0.0f); acc1[r] = float4(0.0f); }\n"
"            for (uint kk = lane; kk < k4; kk += 32u) {\n"
"                float4 wf0 = as_type<float4>(uint4(W4[w0 + (ulong)kk]) << 16u);\n"
"                float4 wf1 = as_type<float4>(uint4(W4[w1 + (ulong)kk]) << 16u);\n"
"                for (uint r = 0u; r < M; ++r) {\n"
"                    float4 a = A4[(ulong)r * (ulong)k4 + (ulong)kk];\n"
"                    acc0[r] = fma(a, wf0, acc0[r]);\n"
"                    acc1[r] = fma(a, wf1, acc1[r]);\n"
"                }\n"
"            }\n"
"            for (uint r = 0u; r < M; ++r) {\n"
"                s0[r] = (acc0[r].x + acc0[r].y) + (acc0[r].z + acc0[r].w);\n"
"                s1[r] = (acc1[r].x + acc1[r].y) + (acc1[r].z + acc1[r].w);\n"
"            }\n"
"        } else {\n"
"            const ulong w0 = (ulong)n0 * (ulong)p.K;\n"
"            const ulong w1 = (ulong)n1 * (ulong)p.K;\n"
"            for (uint r = 0u; r < M; ++r) { s0[r] = 0.0f; s1[r] = 0.0f; }\n"
"            for (uint kk = lane; kk < p.K; kk += 32u) {\n"
"                float wf0 = as_type<float>((uint)W[w0 + (ulong)kk] << 16u);\n"
"                float wf1 = as_type<float>((uint)W[w1 + (ulong)kk] << 16u);\n"
"                for (uint r = 0u; r < M; ++r) {\n"
"                    float a = A[(ulong)r * (ulong)p.K + (ulong)kk];\n"
"                    s0[r] = fma(a, wf0, s0[r]);\n"
"                    s1[r] = fma(a, wf1, s1[r]);\n"
"                }\n"
"            }\n"
"        }\n"
"        for (uint r = 0u; r < M; ++r) {\n"
"            float t0 = simd_sum(s0[r]);\n"
"            float t1 = simd_sum(s1[r]);\n"
"            if (lane == 0u) {\n"
"                const ulong co = (ulong)r * (ulong)p.N;\n"
"                C[co + (ulong)n0] = t0;\n"
"                if (n0 + 1u < p.N) C[co + (ulong)(n0 + 1u)] = t1;\n"
"            }\n"
"        }\n"
"        return;\n"
"    }\n"
"    const uint m = tgid.y;\n"
"    const uint n0 = (tgid.x * 4u + sg) * 4u;\n"
"    if (m >= p.M || n0 >= p.N) {\n"
"        return;\n"
"    }\n"
"    const uint n1 = min(n0 + 1u, p.N - 1u);\n"
"    const uint n2 = min(n0 + 2u, p.N - 1u);\n"
"    const uint n3 = min(n0 + 3u, p.N - 1u);\n"
"    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"    if ((p.K & 3u) == 0u && (((ulong)W) & 7ul) == 0ul && (((ulong)A) & 15ul) == 0ul) {\n"
"        const uint k4 = p.K >> 2;\n"
"        device const float4 *A4 = (device const float4 *)A;\n"
"        device const ushort4 *W4 = (device const ushort4 *)W;\n"
"        const ulong ao = (ulong)m * (ulong)k4;\n"
"        const ulong w0 = (ulong)n0 * (ulong)k4;\n"
"        const ulong w1 = (ulong)n1 * (ulong)k4;\n"
"        const ulong w2 = (ulong)n2 * (ulong)k4;\n"
"        const ulong w3 = (ulong)n3 * (ulong)k4;\n"
"        float4 acc0 = float4(0.0f), acc1 = float4(0.0f), acc2 = float4(0.0f), acc3 = float4(0.0f);\n"
"        for (uint kk = lane; kk < k4; kk += 32u) {\n"
"            float4 a = A4[ao + (ulong)kk];\n"
"            ushort4 q0 = W4[w0 + (ulong)kk];\n"
"            ushort4 q1 = W4[w1 + (ulong)kk];\n"
"            ushort4 q2 = W4[w2 + (ulong)kk];\n"
"            ushort4 q3 = W4[w3 + (ulong)kk];\n"
"            acc0 = fma(a, as_type<float4>(uint4(q0) << 16u), acc0);\n"
"            acc1 = fma(a, as_type<float4>(uint4(q1) << 16u), acc1);\n"
"            acc2 = fma(a, as_type<float4>(uint4(q2) << 16u), acc2);\n"
"            acc3 = fma(a, as_type<float4>(uint4(q3) << 16u), acc3);\n"
"        }\n"
"        s0 = (acc0.x + acc0.y) + (acc0.z + acc0.w);\n"
"        s1 = (acc1.x + acc1.y) + (acc1.z + acc1.w);\n"
"        s2 = (acc2.x + acc2.y) + (acc2.z + acc2.w);\n"
"        s3 = (acc3.x + acc3.y) + (acc3.z + acc3.w);\n"
"    } else {\n"
"        const ulong ao = (ulong)m * (ulong)p.K;\n"
"        const ulong w0 = (ulong)n0 * (ulong)p.K;\n"
"        const ulong w1 = (ulong)n1 * (ulong)p.K;\n"
"        const ulong w2 = (ulong)n2 * (ulong)p.K;\n"
"        const ulong w3 = (ulong)n3 * (ulong)p.K;\n"
"        for (uint kk = lane; kk < p.K; kk += 32u) {\n"
"            float a = A[ao + (ulong)kk];\n"
"            s0 = fma(a, as_type<float>((uint)W[w0 + (ulong)kk] << 16u), s0);\n"
"            s1 = fma(a, as_type<float>((uint)W[w1 + (ulong)kk] << 16u), s1);\n"
"            s2 = fma(a, as_type<float>((uint)W[w2 + (ulong)kk] << 16u), s2);\n"
"            s3 = fma(a, as_type<float>((uint)W[w3 + (ulong)kk] << 16u), s3);\n"
"        }\n"
"    }\n"
"    float t0 = simd_sum(s0);\n"
"    float t1 = simd_sum(s1);\n"
"    float t2 = simd_sum(s2);\n"
"    float t3 = simd_sum(s3);\n"
"    if (lane == 0u) {\n"
"        const ulong co = (ulong)m * (ulong)p.N;\n"
"        C[co + (ulong)n0] = t0;\n"
"        if (n0 + 1u < p.N) C[co + (ulong)(n0 + 1u)] = t1;\n"
"        if (n0 + 2u < p.N) C[co + (ulong)(n0 + 2u)] = t2;\n"
"        if (n0 + 3u < p.N) C[co + (ulong)(n0 + 3u)] = t3;\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_f16_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const ushort *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQ16MatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sg = tid2.y;\n"
"    const uint m = tgid.y;\n"
"    const uint n0 = (tgid.x * 4u + sg) * 4u;\n"
"    if (m >= p.M || n0 >= p.N) {\n"
"        return;\n"
"    }\n"
"    const uint n1 = min(n0 + 1u, p.N - 1u);\n"
"    const uint n2 = min(n0 + 2u, p.N - 1u);\n"
"    const uint n3 = min(n0 + 3u, p.N - 1u);\n"
"    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"    if ((p.K & 3u) == 0u && (((ulong)W) & 7ul) == 0ul && (((ulong)A) & 15ul) == 0ul) {\n"
"        const uint k4 = p.K >> 2;\n"
"        device const float4 *A4 = (device const float4 *)A;\n"
"        device const half4 *W4 = (device const half4 *)W;\n"
"        const ulong ao = (ulong)m * (ulong)k4;\n"
"        const ulong w0 = (ulong)n0 * (ulong)k4;\n"
"        const ulong w1 = (ulong)n1 * (ulong)k4;\n"
"        const ulong w2 = (ulong)n2 * (ulong)k4;\n"
"        const ulong w3 = (ulong)n3 * (ulong)k4;\n"
"        float4 acc0 = float4(0.0f), acc1 = float4(0.0f), acc2 = float4(0.0f), acc3 = float4(0.0f);\n"
"        for (uint kk = lane; kk < k4; kk += 32u) {\n"
"            float4 a = A4[ao + (ulong)kk];\n"
"            acc0 = fma(a, float4(W4[w0 + (ulong)kk]), acc0);\n"
"            acc1 = fma(a, float4(W4[w1 + (ulong)kk]), acc1);\n"
"            acc2 = fma(a, float4(W4[w2 + (ulong)kk]), acc2);\n"
"            acc3 = fma(a, float4(W4[w3 + (ulong)kk]), acc3);\n"
"        }\n"
"        s0 = (acc0.x + acc0.y) + (acc0.z + acc0.w);\n"
"        s1 = (acc1.x + acc1.y) + (acc1.z + acc1.w);\n"
"        s2 = (acc2.x + acc2.y) + (acc2.z + acc2.w);\n"
"        s3 = (acc3.x + acc3.y) + (acc3.z + acc3.w);\n"
"    } else {\n"
"        const ulong ao = (ulong)m * (ulong)p.K;\n"
"        const ulong w0 = (ulong)n0 * (ulong)p.K;\n"
"        const ulong w1 = (ulong)n1 * (ulong)p.K;\n"
"        const ulong w2 = (ulong)n2 * (ulong)p.K;\n"
"        const ulong w3 = (ulong)n3 * (ulong)p.K;\n"
"        for (uint kk = lane; kk < p.K; kk += 32u) {\n"
"            float a = A[ao + (ulong)kk];\n"
"            s0 = fma(a, float(as_type<half>(W[w0 + (ulong)kk])), s0);\n"
"            s1 = fma(a, float(as_type<half>(W[w1 + (ulong)kk])), s1);\n"
"            s2 = fma(a, float(as_type<half>(W[w2 + (ulong)kk])), s2);\n"
"            s3 = fma(a, float(as_type<half>(W[w3 + (ulong)kk])), s3);\n"
"        }\n"
"    }\n"
"    float t0 = simd_sum(s0);\n"
"    float t1 = simd_sum(s1);\n"
"    float t2 = simd_sum(s2);\n"
"    float t3 = simd_sum(s3);\n"
"    if (lane == 0u) {\n"
"        const ulong co = (ulong)m * (ulong)p.N;\n"
"        C[co + (ulong)n0] = t0;\n"
"        if (n0 + 1u < p.N) C[co + (ulong)(n0 + 1u)] = t1;\n"
"        if (n0 + 2u < p.N) C[co + (ulong)(n0 + 2u)] = t2;\n"
"        if (n0 + 3u < p.N) C[co + (ulong)(n0 + 3u)] = t3;\n"
"    }\n"
"}\n"
"\n"
"static inline void phase_q16_sg32_load_a32(\n"
"    device const float *A,\n"
"    threadgroup float As[32][36],\n"
"    ulong M,\n"
"    ulong K,\n"
"    ulong row0,\n"
"    ulong k0,\n"
"    uint tid,\n"
"    bool fast_vec\n"
") {\n"
"    const uint ar = tid >> 3;\n"
"    const uint ac = (tid & 7u) << 2;\n"
"    for (uint s = 0u; s < 32u; s += 16u) {\n"
"        const uint r = ar + s;\n"
"        const ulong gr = row0 + (ulong)r;\n"
"        if (gr < M) {\n"
"            if (fast_vec) {\n"
"                float4 v = *(device const float4 *)(A + gr * K + k0 + (ulong)ac);\n"
"                As[r][ac + 0u] = v.x;\n"
"                As[r][ac + 1u] = v.y;\n"
"                As[r][ac + 2u] = v.z;\n"
"                As[r][ac + 3u] = v.w;\n"
"            } else {\n"
"                for (uint j = 0u; j < 4u; ++j) {\n"
"                    const ulong gk = k0 + (ulong)(ac + j);\n"
"                    As[r][ac + j] = (gk < K) ? A[gr * K + gk] : 0.0f;\n"
"                }\n"
"            }\n"
"        } else {\n"
"            As[r][ac + 0u] = 0.0f;\n"
"            As[r][ac + 1u] = 0.0f;\n"
"            As[r][ac + 2u] = 0.0f;\n"
"            As[r][ac + 3u] = 0.0f;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_bf16_sg32_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const ushort *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQ16MatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sgid = tid2.y;\n"
"    const uint tid = sgid * 32u + lane;\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    const bool k_mult4 = ((K & 3ul) == 0ul);\n"
"    const bool aligned_a = k_mult4 && ((((ulong)A) & 15ul) == 0ul);\n"
"    const bool aligned_w = k_mult4 && ((((ulong)W) & 7ul) == 0ul);\n"
"    const uint wr_base = tid >> 3;\n"
"    const uint wc = (tid & 7u) << 2;\n"
"    threadgroup float As[32][36];\n"
"    threadgroup float Ws[32][36];\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    for (ulong k0 = 0ul; k0 < K; k0 += 32ul) {\n"
"        const bool full_k = (k0 + 32ul <= K);\n"
"        phase_q16_sg32_load_a32(A, As, M, K, row0, k0, tid, aligned_a && full_k);\n"
"        const bool fast_w = aligned_w && full_k;\n"
"        for (uint s = 0u; s < 32u; s += 16u) {\n"
"            const uint r = wr_base + s;\n"
"            const ulong gn = col0 + (ulong)r;\n"
"            if (gn < N) {\n"
"                if (fast_w) {\n"
"                    ushort4 v = *(device const ushort4 *)(W + gn * K + k0 + (ulong)wc);\n"
"                    Ws[r][wc + 0u] = as_type<float>((uint)v.x << 16u);\n"
"                    Ws[r][wc + 1u] = as_type<float>((uint)v.y << 16u);\n"
"                    Ws[r][wc + 2u] = as_type<float>((uint)v.z << 16u);\n"
"                    Ws[r][wc + 3u] = as_type<float>((uint)v.w << 16u);\n"
"                } else {\n"
"                    for (uint j = 0u; j < 4u; ++j) {\n"
"                        const ulong gk = k0 + (ulong)(wc + j);\n"
"                        Ws[r][wc + j] = (gk < K) ? as_type<float>((uint)W[gn * K + gk] << 16u) : 0.0f;\n"
"                    }\n"
"                }\n"
"            } else {\n"
"                Ws[r][wc + 0u] = 0.0f;\n"
"                Ws[r][wc + 1u] = 0.0f;\n"
"                Ws[r][wc + 2u] = 0.0f;\n"
"                Ws[r][wc + 3u] = 0.0f;\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint ks = 0u; ks < 32u; ks += 8u) {\n"
"            simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"            simdgroup_load(ma0, &As[sg_r + 0u][ks], 36);\n"
"            simdgroup_load(ma1, &As[sg_r + 8u][ks], 36);\n"
"            simdgroup_load(mb0, &Ws[sg_c + 0u][ks], 36, ulong2(0), true);\n"
"            simdgroup_load(mb1, &Ws[sg_c + 8u][ks], 36, ulong2(0), true);\n"
"            simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"            simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"            simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"            simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (row0 + 32ul <= M && col0 + 32ul <= N) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = &As[0][0];\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                C[gr * N + gc] = C_tg[idx];\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_f16_sg32_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const ushort *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQ16MatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sgid = tid2.y;\n"
"    const uint tid = sgid * 32u + lane;\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    const bool k_mult4 = ((K & 3ul) == 0ul);\n"
"    const bool aligned_a = k_mult4 && ((((ulong)A) & 15ul) == 0ul);\n"
"    const bool aligned_w = k_mult4 && ((((ulong)W) & 7ul) == 0ul);\n"
"    const uint wr_base = tid >> 3;\n"
"    const uint wc = (tid & 7u) << 2;\n"
"    threadgroup float As[32][36];\n"
"    threadgroup float Ws[32][36];\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    for (ulong k0 = 0ul; k0 < K; k0 += 32ul) {\n"
"        const bool full_k = (k0 + 32ul <= K);\n"
"        phase_q16_sg32_load_a32(A, As, M, K, row0, k0, tid, aligned_a && full_k);\n"
"        const bool fast_w = aligned_w && full_k;\n"
"        for (uint s = 0u; s < 32u; s += 16u) {\n"
"            const uint r = wr_base + s;\n"
"            const ulong gn = col0 + (ulong)r;\n"
"            if (gn < N) {\n"
"                if (fast_w) {\n"
"                    ushort4 v = *(device const ushort4 *)(W + gn * K + k0 + (ulong)wc);\n"
"                    Ws[r][wc + 0u] = float(as_type<half>(v.x));\n"
"                    Ws[r][wc + 1u] = float(as_type<half>(v.y));\n"
"                    Ws[r][wc + 2u] = float(as_type<half>(v.z));\n"
"                    Ws[r][wc + 3u] = float(as_type<half>(v.w));\n"
"                } else {\n"
"                    for (uint j = 0u; j < 4u; ++j) {\n"
"                        const ulong gk = k0 + (ulong)(wc + j);\n"
"                        Ws[r][wc + j] = (gk < K) ? float(as_type<half>(W[gn * K + gk])) : 0.0f;\n"
"                    }\n"
"                }\n"
"            } else {\n"
"                Ws[r][wc + 0u] = 0.0f;\n"
"                Ws[r][wc + 1u] = 0.0f;\n"
"                Ws[r][wc + 2u] = 0.0f;\n"
"                Ws[r][wc + 3u] = 0.0f;\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint ks = 0u; ks < 32u; ks += 8u) {\n"
"            simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"            simdgroup_load(ma0, &As[sg_r + 0u][ks], 36);\n"
"            simdgroup_load(ma1, &As[sg_r + 8u][ks], 36);\n"
"            simdgroup_load(mb0, &Ws[sg_c + 0u][ks], 36, ulong2(0), true);\n"
"            simdgroup_load(mb1, &Ws[sg_c + 8u][ks], 36, ulong2(0), true);\n"
"            simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"            simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"            simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"            simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (row0 + 32ul <= M && col0 + 32ul <= N) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = &As[0][0];\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                C[gr * N + gc] = C_tg[idx];\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n""kernel void flash_attn_f32(\n"
"    device const float *Q [[buffer(0)]],\n"
"    device const float *K [[buffer(1)]],\n"
"    device const float *V [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    constant PhaseFlashAttnParams &p [[buffer(4)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint lane [[thread_index_in_threadgroup]]\n"
") {\n"
"    const uint h = tgid.x;\n"
"    const uint t = tgid.y;\n"
"    if (h >= p.n_heads || t >= p.seq_len) {\n"
"        return;\n"
"    }\n"
"    const uint group = p.n_heads / p.n_kv_heads;\n"
"    const uint kv_h = h / group;\n"
"    const uint hd = p.head_dim;\n"
"    const uint k_end = (p.causal != 0u) ? (t + 1u) : p.seq_len;\n"
"    const ulong q_off = ((ulong)t * (ulong)p.n_heads + (ulong)h) * (ulong)hd;\n"
"    float acc[8];\n"
"    float q_reg[8];\n"
"    const bool use_reg = (hd <= 256u);\n"
"    if (use_reg) {\n"
"        uint qi = 0u;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            q_reg[qi] = Q[q_off + (ulong)d];\n"
"            acc[qi] = 0.0f;\n"
"            qi++;\n"
"        }\n"
"    } else {\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] = 0.0f;\n"
"        }\n"
"    }\n"
"    float m = -INFINITY;\n"
"    float l = 0.0f;\n"
"    for (uint s = 0u; s < k_end; ++s) {\n"
"        const ulong kv_off = ((ulong)s * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd;\n"
"        float partial = 0.0f;\n"
"        if (use_reg) {\n"
"            uint qi = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                partial = fma(q_reg[qi], K[kv_off + (ulong)d], partial);\n"
"                qi++;\n"
"            }\n"
"        } else {\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                partial = fma(Q[q_off + (ulong)d], K[kv_off + (ulong)d], partial);\n"
"            }\n"
"        }\n"
"        float dot = simd_sum(partial) * p.scale;\n"
"        float m_new = (dot > m) ? dot : m;\n"
"        float alpha = (m == -INFINITY) ? 0.0f : exp(m - m_new);\n"
"        float pv = exp(dot - m_new);\n"
"        l = l * alpha + pv;\n"
"        m = m_new;\n"
"        if (use_reg) {\n"
"            uint idx = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                acc[idx] = fma(pv, V[kv_off + (ulong)d], acc[idx] * alpha);\n"
"                idx++;\n"
"            }\n"
"        } else {\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                O[q_off + (ulong)d] = fma(pv, V[kv_off + (ulong)d], O[q_off + (ulong)d] * alpha);\n"
"            }\n"
"        }\n"
"    }\n"
"    float inv_l = (l > 0.0f) ? (1.0f / l) : 0.0f;\n"
"    if (use_reg) {\n"
"        uint idx = 0u;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] = acc[idx] * inv_l;\n"
"            idx++;\n"
"        }\n"
"    } else {\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] *= inv_l;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void flash_attn_batched_f32(\n"
"    device const float *Q [[buffer(0)]],\n"
"    device const float *K [[buffer(1)]],\n"
"    device const float *V [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    constant PhaseFlashAttnBatchedParams &p [[buffer(4)]],\n"
"    uint3 tgid [[threadgroup_position_in_grid]],\n"
"    uint lane [[thread_index_in_threadgroup]]\n"
") {\n"
"    const uint h = tgid.x;\n"
"    const uint t = tgid.y;\n"
"    const uint b = tgid.z;\n"
"    if (h >= p.n_heads || t >= p.q_seq || b >= p.batch) {\n"
"        return;\n"
"    }\n"
"    const uint group = p.n_heads / p.n_kv_heads;\n"
"    const uint kv_h = h / group;\n"
"    const uint hd = p.head_dim;\n"
"    const uint k_end = (p.causal != 0u) ? ((t + 1u < p.kv_seq) ? (t + 1u) : p.kv_seq) : p.kv_seq;\n"
"    const ulong q_off = (((ulong)b * (ulong)p.q_seq + (ulong)t) * (ulong)p.n_heads + (ulong)h) * (ulong)hd;\n"
"    const ulong kv_batch_base = (ulong)b * (ulong)p.kv_seq;\n"
"    float acc[8];\n"
"    float q_reg[8];\n"
"    const bool use_reg = (hd <= 256u);\n"
"    if (use_reg) {\n"
"        uint qi = 0u;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            q_reg[qi] = Q[q_off + (ulong)d];\n"
"            acc[qi] = 0.0f;\n"
"            qi++;\n"
"        }\n"
"    } else {\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] = 0.0f;\n"
"        }\n"
"    }\n"
"    float m = -INFINITY;\n"
"    float l = 0.0f;\n"
"    for (uint s = 0u; s < k_end; ++s) {\n"
"        const ulong kv_off = ((kv_batch_base + (ulong)s) * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd;\n"
"        float partial = 0.0f;\n"
"        if (use_reg) {\n"
"            uint qi = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                partial = fma(q_reg[qi], K[kv_off + (ulong)d], partial);\n"
"                qi++;\n"
"            }\n"
"        } else {\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                partial = fma(Q[q_off + (ulong)d], K[kv_off + (ulong)d], partial);\n"
"            }\n"
"        }\n"
"        float dot = simd_sum(partial) * p.scale;\n"
"        float m_new = (dot > m) ? dot : m;\n"
"        float alpha = (m == -INFINITY) ? 0.0f : exp(m - m_new);\n"
"        float pv = exp(dot - m_new);\n"
"        l = l * alpha + pv;\n"
"        m = m_new;\n"
"        if (use_reg) {\n"
"            uint idx = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                acc[idx] = fma(pv, V[kv_off + (ulong)d], acc[idx] * alpha);\n"
"                idx++;\n"
"            }\n"
"        } else {\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                O[q_off + (ulong)d] = fma(pv, V[kv_off + (ulong)d], O[q_off + (ulong)d] * alpha);\n"
"            }\n"
"        }\n"
"    }\n"
"    float inv_l = (l > 0.0f) ? (1.0f / l) : 0.0f;\n"
"    if (use_reg) {\n"
"        uint idx = 0u;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] = acc[idx] * inv_l;\n"
"            idx++;\n"
"        }\n"
"    } else {\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] *= inv_l;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void flash_attn_batched_tiled_f32(\n"
"    device const float *Q [[buffer(0)]],\n"
"    device const float *K [[buffer(1)]],\n"
"    device const float *V [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    constant PhaseFlashAttnBatchedParams &p [[buffer(4)]],\n"
"    uint3 tgid [[threadgroup_position_in_grid]],\n"
"    uint lid [[thread_index_in_threadgroup]]\n"
") {\n"
"    const uint h = tgid.x, t_base = tgid.y * 8u, b = tgid.z;\n"
"    if (h >= p.n_heads || b >= p.batch) return;\n"
"    const uint sg = lid >> 5u, lane = lid & 31u, t = t_base + sg;\n"
"    const bool valid_t = (t < p.q_seq);\n"
"    const uint kv_h = h / (p.n_heads / p.n_kv_heads), hd = p.head_dim;\n"
"    const ulong q_off = (((ulong)b * (ulong)p.q_seq + (ulong)t) * (ulong)p.n_heads + (ulong)h) * (ulong)hd;\n"
"    const ulong kv_batch_base = (ulong)b * (ulong)p.kv_seq;\n"
"    const float scale_log2e = p.scale * 1.4426950408889634f;\n"
"    float q_reg[4] = {0.0f, 0.0f, 0.0f, 0.0f}, acc[4] = {0.0f, 0.0f, 0.0f, 0.0f};\n"
"    if (valid_t) { for (uint d = lane, qi = 0u; d < hd; d += 32u, ++qi) q_reg[qi] = Q[q_off + (ulong)d] * scale_log2e; }\n"
"    threadgroup float sk[16u * 128u], sv[16u * 128u];\n"
"    const uint bk = (hd == 64u) ? 32u : 16u;\n"
"    const uint k_block_end = (p.causal != 0u && (t_base + 8u < p.kv_seq)) ? (t_base + 8u) : p.kv_seq;\n"
"    const uint n_chunks = (hd + 31u) >> 5u;\n"
"    const bool fast_hd = (hd == 64u || hd == 72u || hd == 128u);\n"
"    const bool is_tail = (hd == 72u);\n"
"    float m = -INFINITY, l = 0.0f;\n"
"    for (uint s_base = 0u; s_base < k_block_end; s_base += bk) {\n"
"        const uint tile_len = min(k_block_end - s_base, bk);\n"
"        if (hd == 64u || hd == 128u) {\n"
"            const uint sh = (hd == 64u) ? 6u : 7u, mask = hd - 1u;\n"
"            for (uint idx = lid, n = tile_len * hd; idx < n; idx += 256u) {\n"
"                const uint r = idx >> sh, d = idx & mask;\n"
"                const ulong off = ((kv_batch_base + (ulong)(s_base + r)) * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd + (ulong)d;\n"
"                sk[idx] = K[off]; sv[idx] = V[off];\n"
"            }\n"
"        } else if (hd == 72u) {\n"
"            for (uint r = sg; r < tile_len; r += 8u) {\n"
"                const uint ro = r * 72u;\n"
"                const ulong rb = ((kv_batch_base + (ulong)(s_base + r)) * (ulong)p.n_kv_heads + (ulong)kv_h) * 72ul;\n"
"                sk[ro + lane] = K[rb + lane]; sv[ro + lane] = V[rb + lane];\n"
"                sk[ro + lane + 32u] = K[rb + lane + 32u]; sv[ro + lane + 32u] = V[rb + lane + 32u];\n"
"                if (lane < 8u) { sk[ro + lane + 64u] = K[rb + lane + 64u]; sv[ro + lane + 64u] = V[rb + lane + 64u]; }\n"
"            }\n"
"        } else {\n"
"            for (uint idx = lid, n = tile_len * hd; idx < n; idx += 256u) {\n"
"                const uint r = idx / hd, d = idx - r * hd;\n"
"                const ulong off = ((kv_batch_base + (ulong)(s_base + r)) * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd + (ulong)d;\n"
"                sk[idx] = K[off]; sv[idx] = V[off];\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (valid_t) {\n"
"            uint r_lim = tile_len;\n"
"            if (p.causal != 0u) r_lim = (s_base > t) ? 0u : min(r_lim, t + 1u - s_base);\n"
"            uint r = 0u;\n"
"            if (fast_hd) {\n"
"                const bool has_tail = (lane < 8u);\n"
"                for (; r + 3u < r_lim; r += 4u) {\n"
"                    const uint o0 = r * hd, o1 = o0 + hd, o2 = o1 + hd, o3 = o2 + hd;\n"
"                    float s0, s1, s2, s3;\n"
"                    if (hd == 64u) {\n"
"                        s0 = simd_sum(fma(q_reg[0], sk[o0 + lane], q_reg[1] * sk[o0 + lane + 32u]));\n"
"                        s1 = simd_sum(fma(q_reg[0], sk[o1 + lane], q_reg[1] * sk[o1 + lane + 32u]));\n"
"                        s2 = simd_sum(fma(q_reg[0], sk[o2 + lane], q_reg[1] * sk[o2 + lane + 32u]));\n"
"                        s3 = simd_sum(fma(q_reg[0], sk[o3 + lane], q_reg[1] * sk[o3 + lane + 32u]));\n"
"                    } else if (is_tail) {\n"
"                        s0 = simd_sum(fma(q_reg[0], sk[o0 + lane], fma(q_reg[1], sk[o0 + lane + 32u], has_tail ? (q_reg[2] * sk[o0 + lane + 64u]) : 0.0f)));\n"
"                        s1 = simd_sum(fma(q_reg[0], sk[o1 + lane], fma(q_reg[1], sk[o1 + lane + 32u], has_tail ? (q_reg[2] * sk[o1 + lane + 64u]) : 0.0f)));\n"
"                        s2 = simd_sum(fma(q_reg[0], sk[o2 + lane], fma(q_reg[1], sk[o2 + lane + 32u], has_tail ? (q_reg[2] * sk[o2 + lane + 64u]) : 0.0f)));\n"
"                        s3 = simd_sum(fma(q_reg[0], sk[o3 + lane], fma(q_reg[1], sk[o3 + lane + 32u], has_tail ? (q_reg[2] * sk[o3 + lane + 64u]) : 0.0f)));\n"
"                    } else {\n"
"                        s0 = simd_sum(fma(q_reg[0], sk[o0 + lane], fma(q_reg[1], sk[o0 + lane + 32u], fma(q_reg[2], sk[o0 + lane + 64u], q_reg[3] * sk[o0 + lane + 96u]))));\n"
"                        s1 = simd_sum(fma(q_reg[0], sk[o1 + lane], fma(q_reg[1], sk[o1 + lane + 32u], fma(q_reg[2], sk[o1 + lane + 64u], q_reg[3] * sk[o1 + lane + 96u]))));\n"
"                        s2 = simd_sum(fma(q_reg[0], sk[o2 + lane], fma(q_reg[1], sk[o2 + lane + 32u], fma(q_reg[2], sk[o2 + lane + 64u], q_reg[3] * sk[o2 + lane + 96u]))));\n"
"                        s3 = simd_sum(fma(q_reg[0], sk[o3 + lane], fma(q_reg[1], sk[o3 + lane + 32u], fma(q_reg[2], sk[o3 + lane + 64u], q_reg[3] * sk[o3 + lane + 96u]))));\n"
"                    }\n"
"                    const float m_new = fmax(m, fmax(fmax(s0, s1), fmax(s2, s3)));\n"
"                    const float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new);\n"
"                    const float p0 = fast::exp2(s0 - m_new), p1 = fast::exp2(s1 - m_new), p2 = fast::exp2(s2 - m_new), p3 = fast::exp2(s3 - m_new);\n"
"                    l = l * alpha + (p0 + p1 + p2 + p3); m = m_new;\n"
"                    acc[0] = fma(p3, sv[o3 + lane], fma(p2, sv[o2 + lane], fma(p1, sv[o1 + lane], fma(p0, sv[o0 + lane], acc[0] * alpha))));\n"
"                    acc[1] = fma(p3, sv[o3 + lane + 32u], fma(p2, sv[o2 + lane + 32u], fma(p1, sv[o1 + lane + 32u], fma(p0, sv[o0 + lane + 32u], acc[1] * alpha))));\n"
"                    if (is_tail ? has_tail : (hd == 128u)) acc[2] = fma(p3, sv[o3 + lane + 64u], fma(p2, sv[o2 + lane + 64u], fma(p1, sv[o1 + lane + 64u], fma(p0, sv[o0 + lane + 64u], acc[2] * alpha))));\n"
"                    if (hd == 128u) acc[3] = fma(p3, sv[o3 + lane + 96u], fma(p2, sv[o2 + lane + 96u], fma(p1, sv[o1 + lane + 96u], fma(p0, sv[o0 + lane + 96u], acc[3] * alpha))));\n"
"                }\n"
"            }\n"
"            for (; r < r_lim; ++r) {\n"
"                const uint ro = r * hd;\n"
"                float part = 0.0f;\n"
"                for (uint d = lane, qi = 0u; d < hd; d += 32u, ++qi) part = fma(q_reg[qi], sk[ro + d], part);\n"
"                const float dot = simd_sum(part), m_new = fmax(m, dot);\n"
"                const float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new), pv = fast::exp2(dot - m_new);\n"
"                l = l * alpha + pv; m = m_new;\n"
"                for (uint d = lane, vi = 0u; d < hd; d += 32u, ++vi) acc[vi] = fma(pv, sv[ro + d], acc[vi] * alpha);\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (valid_t) {\n"
"        const float inv_l = (l > 0.0f) ? (1.0f / l) : 0.0f;\n"
"        for (uint d = lane, oi = 0u; d < hd; d += 32u, ++oi) O[q_off + (ulong)d] = acc[oi] * inv_l;\n"
"    }\n"
"}\n"
"\n"
"kernel void flash_attn_batched_sg8x8_hd64_f32(\n"
"    device const float *Q [[buffer(0)]],\n"
"    device const float *K [[buffer(1)]],\n"
"    device const float *V [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    constant PhaseFlashAttnBatchedParams &p [[buffer(4)]],\n"
"    uint3 tgid [[threadgroup_position_in_grid]],\n"
"    uint lid [[thread_index_in_threadgroup]]\n"
") {\n"
"    const uint h = tgid.x;\n"
"    const uint t_base = tgid.y * 16u;\n"
"    const uint b = tgid.z;\n"
"    if (h >= p.n_heads || b >= p.batch) {\n"
"        return;\n"
"    }\n"
"    const uint sg = lid >> 5u;\n"
"    const uint lane = lid & 31u;\n"
"    const uint group = p.n_heads / p.n_kv_heads;\n"
"    const uint kv_h = h / group;\n"
"    const ulong q_batch_base = (ulong)b * (ulong)p.q_seq;\n"
"    const ulong kv_batch_base = (ulong)b * (ulong)p.kv_seq;\n"
"    const float scale_log2e = p.scale * 1.4426950408889634f;\n"
"    threadgroup float sk[16u * 64u];\n"
"    threadgroup float sv[16u * 64u];\n"
"    threadgroup float so[16u * 64u];\n"
"    threadgroup float sp[2u * 8u * 16u];\n"
"    threadgroup float sm[16u];\n"
"    threadgroup float sl[16u];\n"
"    threadgroup float sa[16u];\n"
"    if (lid < 16u) {\n"
"        sm[lid] = -INFINITY;\n"
"        sl[lid] = 0.0f;\n"
"        sa[lid] = 0.0f;\n"
"    }\n"
"    for (uint idx = lid; idx < 1024u; idx += 64u) {\n"
"        const uint r = idx >> 6u;\n"
"        const uint d = idx & 63u;\n"
"        const uint t = t_base + r;\n"
"        if (t < p.q_seq) {\n"
"            const ulong q_off = ((q_batch_base + (ulong)t) * (ulong)p.n_heads + (ulong)h) * 64ul + (ulong)d;\n"
"            so[idx] = Q[q_off] * scale_log2e;\n"
"        } else {\n"
"            so[idx] = 0.0f;\n"
"        }\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    simdgroup_float8x8 q_mat[8];\n"
"    simdgroup_float8x8 o_mat[8];\n"
"    threadgroup float *so_sg = so + sg * 512u;\n"
"    for (uint k = 0u; k < 8u; ++k) {\n"
"        simdgroup_load(q_mat[k], so_sg + k * 8u, 64);\n"
"        o_mat[k] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    const uint k_block_end = (p.causal != 0u) ? ((t_base + 16u < p.kv_seq) ? (t_base + 16u) : p.kv_seq) : p.kv_seq;\n"
"    const uint rr = lane >> 2u;\n"
"    const uint cc = (lane & 3u) << 2u;\n"
"    const uint row_idx = sg * 8u + rr;\n"
"    const uint row_abs = t_base + row_idx;\n"
"    const bool row_valid = (row_abs < p.q_seq);\n"
"    const uint kv_lim = (p.causal != 0u) ? ((row_abs + 1u < p.kv_seq) ? (row_abs + 1u) : p.kv_seq) : p.kv_seq;\n"
"    threadgroup float *sp_sg = sp + sg * 128u;\n"
"    for (uint s_base = 0u; s_base < k_block_end; s_base += 16u) {\n"
"        const uint tile_len = ((k_block_end - s_base) < 16u) ? (k_block_end - s_base) : 16u;\n"
"        for (uint idx = lid; idx < 1024u; idx += 64u) {\n"
"            const uint r = idx >> 6u;\n"
"            const uint d = idx & 63u;\n"
"            if (r < tile_len) {\n"
"                const ulong kv_off = ((kv_batch_base + (ulong)(s_base + r)) * (ulong)p.n_kv_heads + (ulong)kv_h) * 64ul + (ulong)d;\n"
"                sk[idx] = K[kv_off];\n"
"                sv[idx] = V[kv_off];\n"
"            } else {\n"
"                sk[idx] = 0.0f;\n"
"                sv[idx] = 0.0f;\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_float8x8 s0 = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"        simdgroup_float8x8 s1 = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"        for (uint k = 0u; k < 8u; ++k) {\n"
"            simdgroup_float8x8 k0, k1;\n"
"            simdgroup_load(k0, sk + k * 8u, 64, ulong2(0, 0), true);\n"
"            simdgroup_load(k1, sk + 512u + k * 8u, 64, ulong2(0, 0), true);\n"
"            simdgroup_multiply_accumulate(s0, q_mat[k], k0, s0);\n"
"            simdgroup_multiply_accumulate(s1, q_mat[k], k1, s1);\n"
"        }\n"
"        simdgroup_store(s0, sp_sg + 0u, 16);\n"
"        simdgroup_store(s1, sp_sg + 8u, 16);\n"
"        simdgroup_barrier(mem_flags::mem_threadgroup);\n"
"        const uint sp_off = rr * 16u + cc;\n"
"        float v0 = (row_valid && (s_base + cc + 0u) < kv_lim) ? sp_sg[sp_off + 0u] : -INFINITY;\n"
"        float v1 = (row_valid && (s_base + cc + 1u) < kv_lim) ? sp_sg[sp_off + 1u] : -INFINITY;\n"
"        float v2 = (row_valid && (s_base + cc + 2u) < kv_lim) ? sp_sg[sp_off + 2u] : -INFINITY;\n"
"        float v3 = (row_valid && (s_base + cc + 3u) < kv_lim) ? sp_sg[sp_off + 3u] : -INFINITY;\n"
"        float mx = fmax(fmax(v0, v1), fmax(v2, v3));\n"
"        mx = fmax(mx, simd_shuffle_xor(mx, 1));\n"
"        mx = fmax(mx, simd_shuffle_xor(mx, 2));\n"
"        const float m_old = sm[row_idx];\n"
"        const float m_new = fmax(m_old, mx);\n"
"        const float alpha = (m_old == -INFINITY) ? 0.0f : ((m_new == m_old) ? 1.0f : fast::exp2(m_old - m_new));\n"
"        const float p0 = (v0 > -INFINITY) ? fast::exp2(v0 - m_new) : 0.0f;\n"
"        const float p1 = (v1 > -INFINITY) ? fast::exp2(v1 - m_new) : 0.0f;\n"
"        const float p2 = (v2 > -INFINITY) ? fast::exp2(v2 - m_new) : 0.0f;\n"
"        const float p3 = (v3 > -INFINITY) ? fast::exp2(v3 - m_new) : 0.0f;\n"
"        sp_sg[sp_off + 0u] = p0;\n"
"        sp_sg[sp_off + 1u] = p1;\n"
"        sp_sg[sp_off + 2u] = p2;\n"
"        sp_sg[sp_off + 3u] = p3;\n"
"        float psum = (p0 + p1) + (p2 + p3);\n"
"        psum += simd_shuffle_xor(psum, 1);\n"
"        psum += simd_shuffle_xor(psum, 2);\n"
"        if ((lane & 3u) == 0u) {\n"
"            sm[row_idx] = m_new;\n"
"            sl[row_idx] = sl[row_idx] * alpha + psum;\n"
"            sa[row_idx] = alpha;\n"
"        }\n"
"        simdgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (s_base > 0u && !simd_all(alpha == 1.0f)) {\n"
"            for (uint c = 0u; c < 8u; ++c) {\n"
"                simdgroup_store(o_mat[c], so_sg + c * 8u, 64);\n"
"            }\n"
"            simdgroup_barrier(mem_flags::mem_threadgroup);\n"
"            const float a_row = sa[row_idx];\n"
"            if (a_row != 1.0f) {\n"
"                const uint base_r = rr * 64u + cc;\n"
"                for (uint c = 0u; c < 64u; c += 16u) {\n"
"                    so_sg[base_r + c + 0u] *= a_row;\n"
"                    so_sg[base_r + c + 1u] *= a_row;\n"
"                    so_sg[base_r + c + 2u] *= a_row;\n"
"                    so_sg[base_r + c + 3u] *= a_row;\n"
"                }\n"
"            }\n"
"            simdgroup_barrier(mem_flags::mem_threadgroup);\n"
"            for (uint c = 0u; c < 8u; ++c) {\n"
"                simdgroup_load(o_mat[c], so_sg + c * 8u, 64);\n"
"            }\n"
"        }\n"
"        simdgroup_float8x8 pm0, pm1;\n"
"        simdgroup_load(pm0, sp_sg + 0u, 16);\n"
"        simdgroup_load(pm1, sp_sg + 8u, 16);\n"
"        for (uint c = 0u; c < 8u; ++c) {\n"
"            simdgroup_float8x8 v0m, v1m;\n"
"            simdgroup_load(v0m, sv + c * 8u, 64);\n"
"            simdgroup_load(v1m, sv + 512u + c * 8u, 64);\n"
"            simdgroup_multiply_accumulate(o_mat[c], pm0, v0m, o_mat[c]);\n"
"            simdgroup_multiply_accumulate(o_mat[c], pm1, v1m, o_mat[c]);\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    for (uint c = 0u; c < 8u; ++c) {\n"
"        simdgroup_store(o_mat[c], so_sg + c * 8u, 64);\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    for (uint idx = lid; idx < 1024u; idx += 64u) {\n"
"        const uint r = idx >> 6u;\n"
"        const uint d = idx & 63u;\n"
"        const uint t = t_base + r;\n"
"        if (t < p.q_seq) {\n"
"            const float lv = sl[r];\n"
"            const float inv_l = (lv > 0.0f) ? (1.0f / lv) : 0.0f;\n"
"            const ulong o_off = ((q_batch_base + (ulong)t) * (ulong)p.n_heads + (ulong)h) * 64ul + (ulong)d;\n"
"            O[o_off] = so[idx] * inv_l;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void flash_attn_decode_f32(\n"
"    device const float *Q [[buffer(0)]],\n"
"    device const float *K [[buffer(1)]],\n"
"    device const float *V [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    constant PhaseFlashAttnParams &p [[buffer(4)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint h = tgid.x;\n"
"    if (h >= p.n_heads) {\n"
"        return;\n"
"    }\n"
"    const uint lane = tid2.x;\n"
"    const uint sg = tid2.y;\n"
"    const uint group = p.n_heads / p.n_kv_heads;\n"
"    const uint kv_h = h / group;\n"
"    const uint hd = p.head_dim;\n"
"    const ulong q_off = (ulong)h * (ulong)hd;\n"
"    threadgroup float tg_m[8];\n"
"    threadgroup float tg_l[8];\n"
"    threadgroup float tg_o[8][256];\n"
"    if (hd <= 256u) {\n"
"        const bool vec4_ok = ((hd & 3u) == 0u) && ((((ulong)Q) & 15ul) == 0ul) && ((((ulong)K) & 15ul) == 0ul) && ((((ulong)V) & 15ul) == 0ul);\n"
"        float m = -INFINITY;\n"
"        float l = 0.0f;\n"
"        if (vec4_ok && hd == 128u) {\n"
"            float4 qv = ((device const float4 *)(Q + q_off))[lane];\n"
"            float4 av = float4(0.0f);\n"
"            for (uint s = sg; s < p.seq_len; s += 8u) {\n"
"                const ulong kv_off = ((ulong)s * (ulong)p.n_kv_heads + (ulong)kv_h) * 128ul;\n"
"                float4 kv = ((device const float4 *)(K + kv_off))[lane];\n"
"                float d_val = simd_sum(dot(qv, kv)) * p.scale;\n"
"                float m_new = (d_val > m) ? d_val : m;\n"
"                float alpha = (m == -INFINITY) ? 0.0f : exp(m - m_new);\n"
"                float pv = exp(d_val - m_new);\n"
"                l = l * alpha + pv;\n"
"                m = m_new;\n"
"                float4 vv = ((device const float4 *)(V + kv_off))[lane];\n"
"                av = fma(pv, vv, av * alpha);\n"
"            }\n"
"            const uint d4 = lane * 4u;\n"
"            tg_o[sg][d4 + 0u] = av.x; tg_o[sg][d4 + 1u] = av.y;\n"
"            tg_o[sg][d4 + 2u] = av.z; tg_o[sg][d4 + 3u] = av.w;\n"
"        } else if (vec4_ok && hd == 64u) {\n"
"            float2 qv = ((device const float2 *)(Q + q_off))[lane] * p.scale;\n"
"            float2 av = float2(0.0f);\n"
"            for (uint s = sg; s < p.seq_len; s += 8u) {\n"
"                const ulong kv_off = ((ulong)s * (ulong)p.n_kv_heads + (ulong)kv_h) * 64ul;\n"
"                float2 kv = ((device const float2 *)(K + kv_off))[lane];\n"
"                float d_val = simd_sum(dot(qv, kv));\n"
"                float m_new = (d_val > m) ? d_val : m;\n"
"                float alpha = (m == -INFINITY) ? 0.0f : fast::exp(m - m_new);\n"
"                float pv = fast::exp(d_val - m_new);\n"
"                l = l * alpha + pv;\n"
"                m = m_new;\n"
"                float2 vv = ((device const float2 *)(V + kv_off))[lane];\n"
"                av = fma(pv, vv, av * alpha);\n"
"            }\n"
"            const uint d2 = lane * 2u;\n"
"            tg_o[sg][d2 + 0u] = av.x; tg_o[sg][d2 + 1u] = av.y;\n"
"        } else {\n"
"            float q_reg[8];\n"
"            float acc[8];\n"
"            uint n_elems = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                q_reg[n_elems] = Q[q_off + (ulong)d];\n"
"                acc[n_elems] = 0.0f;\n"
"                n_elems++;\n"
"            }\n"
"            for (uint s = sg; s < p.seq_len; s += 8u) {\n"
"                const ulong kv_off = ((ulong)s * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd;\n"
"                float partial = 0.0f;\n"
"                uint idx = 0u;\n"
"                for (uint d = lane; d < hd; d += 32u) {\n"
"                    partial = fma(q_reg[idx], K[kv_off + (ulong)d], partial);\n"
"                    idx++;\n"
"                }\n"
"                float d_val = simd_sum(partial) * p.scale;\n"
"                float m_new = (d_val > m) ? d_val : m;\n"
"                float alpha = (m == -INFINITY) ? 0.0f : exp(m - m_new);\n"
"                float pv = exp(d_val - m_new);\n"
"                l = l * alpha + pv;\n"
"                m = m_new;\n"
"                idx = 0u;\n"
"                for (uint d = lane; d < hd; d += 32u) {\n"
"                    acc[idx] = fma(pv, V[kv_off + (ulong)d], acc[idx] * alpha);\n"
"                    idx++;\n"
"                }\n"
"            }\n"
"            uint idx = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                tg_o[sg][d] = acc[idx];\n"
"                idx++;\n"
"            }\n"
"        }\n"
"        if (lane == 0u) {\n"
"            tg_m[sg] = m;\n"
"            tg_l[sg] = l;\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        const uint tid = sg * 32u + lane;\n"
"        if (tid < hd) {\n"
"            float m_all = -INFINITY;\n"
"            for (uint k = 0u; k < 8u; ++k) {\n"
"                if (tg_l[k] > 0.0f && tg_m[k] > m_all) {\n"
"                    m_all = tg_m[k];\n"
"                }\n"
"            }\n"
"            float l_all = 0.0f;\n"
"            float o_all = 0.0f;\n"
"            for (uint k = 0u; k < 8u; ++k) {\n"
"                if (tg_l[k] > 0.0f) {\n"
"                    float sc = exp(tg_m[k] - m_all);\n"
"                    l_all = fma(tg_l[k], sc, l_all);\n"
"                    o_all = fma(tg_o[k][tid], sc, o_all);\n"
"                }\n"
"            }\n"
"            O[q_off + (ulong)tid] = (l_all > 0.0f) ? (o_all / l_all) : 0.0f;\n"
"        }\n"
"        return;\n"
"    }\n"
"    if (sg != 0u) {\n"
"        return;\n"
"    }\n"
"    for (uint d = lane; d < hd; d += 32u) {\n"
"        O[q_off + (ulong)d] = 0.0f;\n"
"    }\n"
"    float m = -INFINITY;\n"
"    float l = 0.0f;\n"
"    for (uint s = 0u; s < p.seq_len; ++s) {\n"
"        const ulong kv_off = ((ulong)s * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd;\n"
"        float partial = 0.0f;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            partial = fma(Q[q_off + (ulong)d], K[kv_off + (ulong)d], partial);\n"
"        }\n"
"        float d_val = simd_sum(partial) * p.scale;\n"
"        float m_new = (d_val > m) ? d_val : m;\n"
"        float alpha = (m == -INFINITY) ? 0.0f : exp(m - m_new);\n"
"        float pv = exp(d_val - m_new);\n"
"        l = l * alpha + pv;\n"
"        m = m_new;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] = fma(pv, V[kv_off + (ulong)d], O[q_off + (ulong)d] * alpha);\n"
"        }\n"
"    }\n"
"    float inv_l = (l > 0.0f) ? (1.0f / l) : 0.0f;\n"
"    for (uint d = lane; d < hd; d += 32u) {\n"
"        O[q_off + (ulong)d] *= inv_l;\n"
"    }\n"
"}\n"
"\n"
"constant uint phase_fp8_e4m3_bits_lut[256] = {\n"
"    0x00000000u, 0x3B000000u, 0x3B800000u, 0x3BC00000u, 0x3C000000u, 0x3C200000u, 0x3C400000u, 0x3C600000u,\n""    0x3C800000u, 0x3C900000u, 0x3CA00000u, 0x3CB00000u, 0x3CC00000u, 0x3CD00000u, 0x3CE00000u, 0x3CF00000u,\n""    0x3D000000u, 0x3D100000u, 0x3D200000u, 0x3D300000u, 0x3D400000u, 0x3D500000u, 0x3D600000u, 0x3D700000u,\n""    0x3D800000u, 0x3D900000u, 0x3DA00000u, 0x3DB00000u, 0x3DC00000u, 0x3DD00000u, 0x3DE00000u, 0x3DF00000u,\n""    0x3E000000u, 0x3E100000u, 0x3E200000u, 0x3E300000u, 0x3E400000u, 0x3E500000u, 0x3E600000u, 0x3E700000u,\n""    0x3E800000u, 0x3E900000u, 0x3EA00000u, 0x3EB00000u, 0x3EC00000u, 0x3ED00000u, 0x3EE00000u, 0x3EF00000u,\n""    0x3F000000u, 0x3F100000u, 0x3F200000u, 0x3F300000u, 0x3F400000u, 0x3F500000u, 0x3F600000u, 0x3F700000u,\n""    0x3F800000u, 0x3F900000u, 0x3FA00000u, 0x3FB00000u, 0x3FC00000u, 0x3FD00000u, 0x3FE00000u, 0x3FF00000u,\n""    0x40000000u, 0x40100000u, 0x40200000u, 0x40300000u, 0x40400000u, 0x40500000u, 0x40600000u, 0x40700000u,\n""    0x40800000u, 0x40900000u, 0x40A00000u, 0x40B00000u, 0x40C00000u, 0x40D00000u, 0x40E00000u, 0x40F00000u,\n""    0x41000000u, 0x41100000u, 0x41200000u, 0x41300000u, 0x41400000u, 0x41500000u, 0x41600000u, 0x41700000u,\n""    0x41800000u, 0x41900000u, 0x41A00000u, 0x41B00000u, 0x41C00000u, 0x41D00000u, 0x41E00000u, 0x41F00000u,\n""    0x42000000u, 0x42100000u, 0x42200000u, 0x42300000u, 0x42400000u, 0x42500000u, 0x42600000u, 0x42700000u,\n""    0x42800000u, 0x42900000u, 0x42A00000u, 0x42B00000u, 0x42C00000u, 0x42D00000u, 0x42E00000u, 0x42F00000u,\n""    0x43000000u, 0x43100000u, 0x43200000u, 0x43300000u, 0x43400000u, 0x43500000u, 0x43600000u, 0x43700000u,\n""    0x43800000u, 0x43900000u, 0x43A00000u, 0x43B00000u, 0x43C00000u, 0x43D00000u, 0x43E00000u, 0x7FC00000u,\n""    0x80000000u, 0xBB000000u, 0xBB800000u, 0xBBC00000u, 0xBC000000u, 0xBC200000u, 0xBC400000u, 0xBC600000u,\n""    0xBC800000u, 0xBC900000u, 0xBCA00000u, 0xBCB00000u, 0xBCC00000u, 0xBCD00000u, 0xBCE00000u, 0xBCF00000u,\n""    0xBD000000u, 0xBD100000u, 0xBD200000u, 0xBD300000u, 0xBD400000u, 0xBD500000u, 0xBD600000u, 0xBD700000u,\n""    0xBD800000u, 0xBD900000u, 0xBDA00000u, 0xBDB00000u, 0xBDC00000u, 0xBDD00000u, 0xBDE00000u, 0xBDF00000u,\n""    0xBE000000u, 0xBE100000u, 0xBE200000u, 0xBE300000u, 0xBE400000u, 0xBE500000u, 0xBE600000u, 0xBE700000u,\n""    0xBE800000u, 0xBE900000u, 0xBEA00000u, 0xBEB00000u, 0xBEC00000u, 0xBED00000u, 0xBEE00000u, 0xBEF00000u,\n""    0xBF000000u, 0xBF100000u, 0xBF200000u, 0xBF300000u, 0xBF400000u, 0xBF500000u, 0xBF600000u, 0xBF700000u,\n""    0xBF800000u, 0xBF900000u, 0xBFA00000u, 0xBFB00000u, 0xBFC00000u, 0xBFD00000u, 0xBFE00000u, 0xBFF00000u,\n""    0xC0000000u, 0xC0100000u, 0xC0200000u, 0xC0300000u, 0xC0400000u, 0xC0500000u, 0xC0600000u, 0xC0700000u,\n""    0xC0800000u, 0xC0900000u, 0xC0A00000u, 0xC0B00000u, 0xC0C00000u, 0xC0D00000u, 0xC0E00000u, 0xC0F00000u,\n""    0xC1000000u, 0xC1100000u, 0xC1200000u, 0xC1300000u, 0xC1400000u, 0xC1500000u, 0xC1600000u, 0xC1700000u,\n""    0xC1800000u, 0xC1900000u, 0xC1A00000u, 0xC1B00000u, 0xC1C00000u, 0xC1D00000u, 0xC1E00000u, 0xC1F00000u,\n""    0xC2000000u, 0xC2100000u, 0xC2200000u, 0xC2300000u, 0xC2400000u, 0xC2500000u, 0xC2600000u, 0xC2700000u,\n""    0xC2800000u, 0xC2900000u, 0xC2A00000u, 0xC2B00000u, 0xC2C00000u, 0xC2D00000u, 0xC2E00000u, 0xC2F00000u,\n""    0xC3000000u, 0xC3100000u, 0xC3200000u, 0xC3300000u, 0xC3400000u, 0xC3500000u, 0xC3600000u, 0xC3700000u,\n""    0xC3800000u, 0xC3900000u, 0xC3A00000u, 0xC3B00000u, 0xC3C00000u, 0xC3D00000u, 0xC3E00000u, 0x7FC00000u,\n""};\n"
"static inline float phase_fp8_e4m3_to_f32(uchar b) {\n"
"    return as_type<float>(phase_fp8_e4m3_bits_lut[b]);\n"
"}\n"
"\n"
"kernel void flash_attn_decode_fp8_f32(\n"
"    device const float *Q [[buffer(0)]],\n"
"    device const uchar *K [[buffer(1)]],\n"
"    device const uchar *V [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    constant PhaseFlashAttnFp8Params &p [[buffer(4)]],\n"
"    uint tgid [[threadgroup_position_in_grid]],\n"
"    uint sg [[simdgroup_index_in_threadgroup]],\n"
"    uint lane [[thread_index_in_simdgroup]]\n"
") {\n"
"    const uint h = tgid;\n"
"    if (h >= p.n_heads) {\n"
"        return;\n"
"    }\n"
"    const uint group = p.n_heads / p.n_kv_heads;\n"
"    const uint kv_h = h / group;\n"
"    const uint hd = p.head_dim;\n"
"    const ulong q_off = (ulong)h * (ulong)hd;\n"
"    const bool use_reg = (hd <= 256u);\n"
"    if (use_reg) {\n"
"        float q_reg[8];\n"
"        float acc[8];\n"
"        uint idx = 0u;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            q_reg[idx] = Q[q_off + (ulong)d];\n"
"            acc[idx] = 0.0f;\n"
"            idx++;\n"
"        }\n"
"        float m = -INFINITY;\n"
"        float l = 0.0f;\n"
"        for (uint s = sg; s < p.seq_len; s += 4u) {\n"
"            const ulong kv_off = p.kv_base + ((ulong)s * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd;\n"
"            float partial = 0.0f;\n"
"            uint i = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                partial = fma(q_reg[i], phase_fp8_e4m3_to_f32(K[kv_off + (ulong)d]), partial);\n"
"                i++;\n"
"            }\n"
"            float dot = simd_sum(partial) * p.qk_scale;\n"
"            float m_new = (dot > m) ? dot : m;\n"
"            float alpha = (m == -INFINITY) ? 0.0f : fast::exp(m - m_new);\n"
"            float pv = fast::exp(dot - m_new);\n"
"            l = l * alpha + pv;\n"
"            m = m_new;\n"
"            i = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                acc[i] = fma(pv, phase_fp8_e4m3_to_f32(V[kv_off + (ulong)d]), acc[i] * alpha);\n"
"                i++;\n"
"            }\n"
"        }\n"
"        threadgroup float tg_m[4];\n"
"        threadgroup float tg_l[4];\n"
"        threadgroup float tg_acc[4][256];\n"
"        if (lane == 0u) {\n"
"            tg_m[sg] = m;\n"
"            tg_l[sg] = l;\n"
"        }\n"
"        uint wi = 0u;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            tg_acc[sg][d] = acc[wi];\n"
"            wi++;\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (sg == 0u) {\n"
"            float m_all = max(max(tg_m[0], tg_m[1]), max(tg_m[2], tg_m[3]));\n"
"            float w0 = (tg_m[0] == -INFINITY) ? 0.0f : fast::exp(tg_m[0] - m_all);\n"
"            float w1 = (tg_m[1] == -INFINITY) ? 0.0f : fast::exp(tg_m[1] - m_all);\n"
"            float w2 = (tg_m[2] == -INFINITY) ? 0.0f : fast::exp(tg_m[2] - m_all);\n"
"            float w3 = (tg_m[3] == -INFINITY) ? 0.0f : fast::exp(tg_m[3] - m_all);\n"
"            float l_all = tg_l[0] * w0 + tg_l[1] * w1 + tg_l[2] * w2 + tg_l[3] * w3;\n"
"            float out_scale = (l_all > 0.0f) ? (p.v_scale / l_all) : 0.0f;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                float v_all = tg_acc[0][d] * w0 + tg_acc[1][d] * w1 + tg_acc[2][d] * w2 + tg_acc[3][d] * w3;\n"
"                O[q_off + (ulong)d] = v_all * out_scale;\n"
"            }\n"
"        }\n"
"        return;\n"
"    }\n"
"    if (sg != 0u) {\n"
"        return;\n"
"    }\n"
"    for (uint d = lane; d < hd; d += 32u) {\n"
"        O[q_off + (ulong)d] = 0.0f;\n"
"    }\n"
"    float m = -INFINITY;\n"
"    float l = 0.0f;\n"
"    for (uint s = 0u; s < p.seq_len; ++s) {\n"
"        const ulong kv_off = p.kv_base + ((ulong)s * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd;\n"
"        float partial = 0.0f;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            partial = fma(Q[q_off + (ulong)d], phase_fp8_e4m3_to_f32(K[kv_off + (ulong)d]), partial);\n"
"        }\n"
"        float dot = simd_sum(partial) * p.qk_scale;\n"
"        float m_new = (dot > m) ? dot : m;\n"
"        float alpha = (m == -INFINITY) ? 0.0f : fast::exp(m - m_new);\n"
"        float pv = fast::exp(dot - m_new);\n"
"        l = l * alpha + pv;\n"
"        m = m_new;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] = fma(pv, phase_fp8_e4m3_to_f32(V[kv_off + (ulong)d]), O[q_off + (ulong)d] * alpha);\n"
"        }\n"
"    }\n"
"    float out_scale = (l > 0.0f) ? (p.v_scale / l) : 0.0f;\n"
"    for (uint d = lane; d < hd; d += 32u) {\n"
"        O[q_off + (ulong)d] *= out_scale;\n"
"    }\n"
"}\n"
"\n"
"static inline float4 phase_fp8_e4m3x4_to_f32(uchar4 v) {\n"
"    return float4(\n"
"        phase_fp8_e4m3_to_f32(v.x),\n"
"        phase_fp8_e4m3_to_f32(v.y),\n"
"        phase_fp8_e4m3_to_f32(v.z),\n"
"        phase_fp8_e4m3_to_f32(v.w)\n"
"    );\n"
"}\n"
"\n"
"kernel void matmul_fp8_e4m3_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseFp8MatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sg = tid2.y;\n"
"    const uint m = tgid.y;\n"
"    const uint n0 = (tgid.x * 4u + sg) * 4u;\n"
"    if (m >= p.M || n0 >= p.N) {\n"
"        return;\n"
"    }\n"
"    const uint n1 = min(n0 + 1u, p.N - 1u);\n"
"    const uint n2 = min(n0 + 2u, p.N - 1u);\n"
"    const uint n3 = min(n0 + 3u, p.N - 1u);\n"
"    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"    if ((p.K & 3u) == 0u && (((ulong)W) & 3ul) == 0ul && (((ulong)A) & 15ul) == 0ul) {\n"
"        const uint k4 = p.K >> 2;\n"
"        device const float4 *A4 = (device const float4 *)A;\n"
"        device const uchar4 *W4 = (device const uchar4 *)W;\n"
"        const ulong ao = (ulong)m * (ulong)k4;\n"
"        const ulong w0 = (ulong)n0 * (ulong)k4;\n"
"        const ulong w1 = (ulong)n1 * (ulong)k4;\n"
"        const ulong w2 = (ulong)n2 * (ulong)k4;\n"
"        const ulong w3 = (ulong)n3 * (ulong)k4;\n"
"        float4 acc0 = float4(0.0f), acc1 = float4(0.0f), acc2 = float4(0.0f), acc3 = float4(0.0f);\n"
"        for (uint kk = lane; kk < k4; kk += 32u) {\n"
"            float4 a = A4[ao + (ulong)kk];\n"
"            acc0 = fma(a, phase_fp8_e4m3x4_to_f32(W4[w0 + (ulong)kk]), acc0);\n"
"            acc1 = fma(a, phase_fp8_e4m3x4_to_f32(W4[w1 + (ulong)kk]), acc1);\n"
"            acc2 = fma(a, phase_fp8_e4m3x4_to_f32(W4[w2 + (ulong)kk]), acc2);\n"
"            acc3 = fma(a, phase_fp8_e4m3x4_to_f32(W4[w3 + (ulong)kk]), acc3);\n"
"        }\n"
"        s0 = (acc0.x + acc0.y) + (acc0.z + acc0.w);\n"
"        s1 = (acc1.x + acc1.y) + (acc1.z + acc1.w);\n"
"        s2 = (acc2.x + acc2.y) + (acc2.z + acc2.w);\n"
"        s3 = (acc3.x + acc3.y) + (acc3.z + acc3.w);\n"
"    } else {\n"
"        const ulong ao = (ulong)m * (ulong)p.K;\n"
"        const ulong w0 = (ulong)n0 * (ulong)p.K;\n"
"        const ulong w1 = (ulong)n1 * (ulong)p.K;\n"
"        const ulong w2 = (ulong)n2 * (ulong)p.K;\n"
"        const ulong w3 = (ulong)n3 * (ulong)p.K;\n"
"        for (uint kk = lane; kk < p.K; kk += 32u) {\n"
"            float a = A[ao + (ulong)kk];\n"
"            s0 = fma(a, phase_fp8_e4m3_to_f32(W[w0 + (ulong)kk]), s0);\n"
"            s1 = fma(a, phase_fp8_e4m3_to_f32(W[w1 + (ulong)kk]), s1);\n"
"            s2 = fma(a, phase_fp8_e4m3_to_f32(W[w2 + (ulong)kk]), s2);\n"
"            s3 = fma(a, phase_fp8_e4m3_to_f32(W[w3 + (ulong)kk]), s3);\n"
"        }\n"
"    }\n"
"    float t0 = simd_sum(s0) * p.scale;\n"
"    float t1 = simd_sum(s1) * p.scale;\n"
"    float t2 = simd_sum(s2) * p.scale;\n"
"    float t3 = simd_sum(s3) * p.scale;\n"
"    if (lane == 0u) {\n"
"        const ulong co = (ulong)m * (ulong)p.N;\n"
"        C[co + (ulong)n0] = t0;\n"
"        if (n0 + 1u < p.N) C[co + (ulong)(n0 + 1u)] = t1;\n"
"        if (n0 + 2u < p.N) C[co + (ulong)(n0 + 2u)] = t2;\n"
"        if (n0 + 3u < p.N) C[co + (ulong)(n0 + 3u)] = t3;\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_fp8_e4m3_sg32_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseFp8MatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sgid = tid2.y;\n"
"    const uint tid = sgid * 32u + lane;\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    const bool k_mult4 = ((K & 3ul) == 0ul);\n"
"    const bool aligned_a = k_mult4 && ((((ulong)A) & 15ul) == 0ul);\n"
"    const bool aligned_w = k_mult4 && ((((ulong)W) & 3ul) == 0ul);\n"
"    const uint wr_base = tid >> 3;\n"
"    const uint wc = (tid & 7u) << 2;\n"
"    const float sc = p.scale;\n"
"    threadgroup float As[32][36];\n"
"    threadgroup float Ws[32][36];\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    for (ulong k0 = 0ul; k0 < K; k0 += 32ul) {\n"
"        const bool full_k = (k0 + 32ul <= K);\n"
"        phase_q16_sg32_load_a32(A, As, M, K, row0, k0, tid, aligned_a && full_k);\n"
"        const bool fast_w = aligned_w && full_k;\n"
"        for (uint s = 0u; s < 32u; s += 16u) {\n"
"            const uint r = wr_base + s;\n"
"            const ulong gn = col0 + (ulong)r;\n"
"            if (gn < N) {\n"
"                if (fast_w) {\n"
"                    uchar4 v = *(device const uchar4 *)(W + gn * K + k0 + (ulong)wc);\n"
"                    float4 wf = phase_fp8_e4m3x4_to_f32(v) * sc;\n"
"                    Ws[r][wc + 0u] = wf.x; Ws[r][wc + 1u] = wf.y;\n"
"                    Ws[r][wc + 2u] = wf.z; Ws[r][wc + 3u] = wf.w;\n"
"                } else {\n"
"                    for (uint j = 0u; j < 4u; ++j) {\n"
"                        const ulong gk = k0 + (ulong)(wc + j);\n"
"                        Ws[r][wc + j] = (gk < K) ? (phase_fp8_e4m3_to_f32(W[gn * K + gk]) * sc) : 0.0f;\n"
"                    }\n"
"                }\n"
"            } else {\n"
"                Ws[r][wc + 0u] = 0.0f; Ws[r][wc + 1u] = 0.0f;\n"
"                Ws[r][wc + 2u] = 0.0f; Ws[r][wc + 3u] = 0.0f;\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint ks = 0u; ks < 32u; ks += 8u) {\n"
"            simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"            simdgroup_load(ma0, &As[sg_r + 0u][ks], 36);\n"
"            simdgroup_load(ma1, &As[sg_r + 8u][ks], 36);\n"
"            simdgroup_load(mb0, &Ws[sg_c + 0u][ks], 36, ulong2(0), true);\n"
"            simdgroup_load(mb1, &Ws[sg_c + 8u][ks], 36, ulong2(0), true);\n"
"            simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"            simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"            simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"            simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (row0 + 32ul <= M && col0 + 32ul <= N) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = &As[0][0];\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                C[gr * N + gc] = C_tg[idx];\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void rmsnorm_f32(\n"
"    device const float *X [[buffer(0)]],\n"
"    device const float *W [[buffer(1)]],\n"
"    device float *O [[buffer(2)]],\n"
"    constant PhaseRmsNormParams &p [[buffer(3)]],\n"
"    uint tgid [[threadgroup_position_in_grid]],\n"
"    uint lane [[thread_index_in_threadgroup]]\n"
") {\n"
"    const uint r = tgid;\n"
"    if (r >= p.rows) {\n"
"        return;\n"
"    }\n"
"    const ulong off = (ulong)r * (ulong)p.dim;\n"
"    if ((p.dim & 3u) == 0u && (((uintptr_t)(X + off) | (uintptr_t)W | (uintptr_t)(O + off)) & 15u) == 0u) {\n"
"        const uint dim4 = p.dim >> 2u;\n"
"        device const float4 *X4 = (device const float4 *)(X + off);\n"
"        device const float4 *W4 = (device const float4 *)W;\n"
"        device float4 *O4 = (device float4 *)(O + off);\n"
"        if (p.dim <= 1024u) {\n"
"            float4 xv_reg[8];\n"
"            float ss = 0.0f;\n"
"            uint k = 0u;\n"
"            for (uint d4 = lane; d4 < dim4; d4 += 32u) {\n"
"                float4 xv = X4[d4];\n"
"                xv_reg[k++] = xv;\n"
"                ss = fma(xv.x, xv.x, ss);\n"
"                ss = fma(xv.y, xv.y, ss);\n"
"                ss = fma(xv.z, xv.z, ss);\n"
"                ss = fma(xv.w, xv.w, ss);\n"
"            }\n"
"            float inv_rms = rsqrt(simd_sum(ss) / (float)p.dim + p.eps);\n"
"            k = 0u;\n"
"            for (uint d4 = lane; d4 < dim4; d4 += 32u) {\n"
"                O4[d4] = (xv_reg[k++] * inv_rms) * W4[d4];\n"
"            }\n"
"            return;\n"
"        }\n"
"        float ss = 0.0f;\n"
"        for (uint d4 = lane; d4 < dim4; d4 += 32u) {\n"
"            float4 xv = X4[d4];\n"
"            ss = fma(xv.x, xv.x, ss);\n"
"            ss = fma(xv.y, xv.y, ss);\n"
"            ss = fma(xv.z, xv.z, ss);\n"
"            ss = fma(xv.w, xv.w, ss);\n"
"        }\n"
"        float inv_rms = rsqrt(simd_sum(ss) / (float)p.dim + p.eps);\n"
"        for (uint d4 = lane; d4 < dim4; d4 += 32u) {\n"
"            O4[d4] = (X4[d4] * inv_rms) * W4[d4];\n"
"        }\n"
"        return;\n"
"    }\n"
"    float ss = 0.0f;\n"
"    for (uint d = lane; d < p.dim; d += 32u) {\n"
"        float xv = X[off + (ulong)d];\n"
"        ss = fma(xv, xv, ss);\n"
"    }\n"
"    float inv_rms = rsqrt(simd_sum(ss) / (float)p.dim + p.eps);\n"
"    for (uint d = lane; d < p.dim; d += 32u) {\n"
"        O[off + (ulong)d] = X[off + (ulong)d] * inv_rms * W[d];\n"
"    }\n"
"}\n"
"\n"
"kernel void layernorm_f32(\n"
"    device const float *X [[buffer(0)]],\n"
"    device const float *W [[buffer(1)]],\n"
"    device const float *B [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    constant PhaseRmsNormParams &p [[buffer(4)]],\n"
"    uint tgid [[threadgroup_position_in_grid]],\n"
"    uint tid [[thread_index_in_threadgroup]],\n"
"    uint sg [[simdgroup_index_in_threadgroup]],\n"
"    uint lane [[thread_index_in_simdgroup]]\n"
") {\n"
"    const uint r = tgid;\n"
"    if (r >= p.rows) {\n"
"        return;\n"
"    }\n"
"    const ulong off = (ulong)r * (ulong)p.dim;\n"
"    threadgroup float tg_sum[8];\n"
"    threadgroup float tg_var[8];\n"
"    threadgroup float tg_mean;\n"
"    threadgroup float tg_inv_std;\n"
"    if ((p.dim & 3u) == 0u && (((uintptr_t)(X + off) | (uintptr_t)W | (uintptr_t)B | (uintptr_t)(O + off)) & 15u) == 0u) {\n"
"        const uint dim4 = p.dim >> 2u;\n"
"        device const float4 *X4 = (device const float4 *)(X + off);\n"
"        device const float4 *W4 = (device const float4 *)W;\n"
"        device const float4 *B4 = (device const float4 *)B;\n"
"        device float4 *O4 = (device float4 *)(O + off);\n"
"        if (dim4 <= 256u) {\n"
"            float4 xv = (tid < dim4) ? X4[tid] : float4(0.0f);\n"
"            float sum = (xv.x + xv.y) + (xv.z + xv.w);\n"
"            float sg_sum = simd_sum(sum);\n"
"            if (lane == 0u) { tg_sum[sg] = sg_sum; }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            if (sg == 0u) {\n"
"                float total_sum = simd_sum((lane < 8u) ? tg_sum[lane] : 0.0f);\n"
"                if (lane == 0u) { tg_mean = total_sum / (float)p.dim; }\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            float mean = tg_mean;\n"
"            float4 diff = xv - mean;\n"
"            float var_acc = (tid < dim4) ? dot(diff, diff) : 0.0f;\n"
"            float sg_var = simd_sum(var_acc);\n"
"            if (lane == 0u) { tg_var[sg] = sg_var; }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            if (sg == 0u) {\n"
"                float total_var = simd_sum((lane < 8u) ? tg_var[lane] : 0.0f);\n"
"                if (lane == 0u) { tg_inv_std = rsqrt(total_var / (float)p.dim + p.eps); }\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            if (tid < dim4) {\n"
"                O4[tid] = fma(diff * tg_inv_std, W4[tid], B4[tid]);\n"
"            }\n"
"            return;\n"
"        }\n"
"        float sum = 0.0f;\n"
"        for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"            float4 xv = X4[d4];\n"
"            sum += (xv.x + xv.y) + (xv.z + xv.w);\n"
"        }\n"
"        float sg_sum = simd_sum(sum);\n"
"        if (lane == 0u) { tg_sum[sg] = sg_sum; }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (sg == 0u) {\n"
"            float total_sum = simd_sum((lane < 8u) ? tg_sum[lane] : 0.0f);\n"
"            if (lane == 0u) { tg_mean = total_sum / (float)p.dim; }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        float mean = tg_mean;\n"
"        float var_acc = 0.0f;\n"
"        for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"            float4 diff = X4[d4] - mean;\n"
"            var_acc += dot(diff, diff);\n"
"        }\n"
"        float sg_var = simd_sum(var_acc);\n"
"        if (lane == 0u) { tg_var[sg] = sg_var; }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (sg == 0u) {\n"
"            float total_var = simd_sum((lane < 8u) ? tg_var[lane] : 0.0f);\n"
"            if (lane == 0u) { tg_inv_std = rsqrt(total_var / (float)p.dim + p.eps); }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        float inv_std = tg_inv_std;\n"
"        for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"            O4[d4] = fma((X4[d4] - mean) * inv_std, W4[d4], B4[d4]);\n"
"        }\n"
"        return;\n"
"    }\n"
"    float sum = 0.0f;\n"
"    for (uint d = tid; d < p.dim; d += 256u) {\n"
"        sum += X[off + (ulong)d];\n"
"    }\n"
"    float sg_sum = simd_sum(sum);\n"
"    if (lane == 0u) {\n"
"        tg_sum[sg] = sg_sum;\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    if (sg == 0u) {\n"
"        float v = (lane < 8u) ? tg_sum[lane] : 0.0f;\n"
"        float total_sum = simd_sum(v);\n"
"        if (lane == 0u) {\n"
"            tg_mean = total_sum / (float)p.dim;\n"
"        }\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    float mean = tg_mean;\n"
"    float var_acc = 0.0f;\n"
"    for (uint d = tid; d < p.dim; d += 256u) {\n"
"        float diff = X[off + (ulong)d] - mean;\n"
"        var_acc = fma(diff, diff, var_acc);\n"
"    }\n"
"    float sg_var = simd_sum(var_acc);\n"
"    if (lane == 0u) {\n"
"        tg_var[sg] = sg_var;\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    if (sg == 0u) {\n"
"        float v = (lane < 8u) ? tg_var[lane] : 0.0f;\n"
"        float total_var = simd_sum(v);\n"
"        if (lane == 0u) {\n"
"            tg_inv_std = rsqrt(total_var / (float)p.dim + p.eps);\n"
"        }\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    float inv_std = tg_inv_std;\n"
"    for (uint d = tid; d < p.dim; d += 256u) {\n"
"        float norm = (X[off + (ulong)d] - mean) * inv_std;\n"
"        O[off + (ulong)d] = fma(norm, W[d], B[d]);\n"
"    }\n"
"}\n"
"\n"
"kernel void add_rmsnorm_f32(\n"
"    device float *X [[buffer(0)]],\n"
"    device const float *R [[buffer(1)]],\n"
"    device const float *W [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    constant PhaseRmsNormParams &p [[buffer(4)]],\n"
"    uint tgid [[threadgroup_position_in_grid]],\n"
"    uint tid [[thread_index_in_threadgroup]],\n"
"    uint sg [[simdgroup_index_in_threadgroup]],\n"
"    uint lane [[thread_index_in_simdgroup]]\n"
") {\n"
"    const uint r = tgid;\n"
"    if (r >= p.rows) {\n"
"        return;\n"
"    }\n"
"    const ulong off = (ulong)r * (ulong)p.dim;\n"
"    threadgroup float tg_sum[8];\n"
"    threadgroup float tg_inv_rms;\n"
"    if ((p.dim & 3u) == 0u && p.dim <= 4096u) {\n"
"        const uint dim4 = p.dim >> 2u;\n"
"        device float4 *X4 = (device float4 *)(X + off);\n"
"        device const float4 *R4 = (device const float4 *)(R + off);\n"
"        device const float4 *W4 = (device const float4 *)W;\n"
"        device float4 *O4 = (device float4 *)(O + off);\n"
"        float4 xv_reg[4];\n"
"        float ss = 0.0f;\n"
"        uint k = 0u;\n"
"        for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"            float4 xv = X4[d4] + R4[d4];\n"
"            X4[d4] = xv;\n"
"            xv_reg[k++] = xv;\n"
"            ss = fma(xv.x, xv.x, ss);\n"
"            ss = fma(xv.y, xv.y, ss);\n"
"            ss = fma(xv.z, xv.z, ss);\n"
"            ss = fma(xv.w, xv.w, ss);\n"
"        }\n"
"        float sg_ss = simd_sum(ss);\n"
"        if (lane == 0u) {\n"
"            tg_sum[sg] = sg_ss;\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (sg == 0u) {\n"
"            float v = (lane < 8u) ? tg_sum[lane] : 0.0f;\n"
"            float total_ss = simd_sum(v);\n"
"            if (lane == 0u) {\n"
"                tg_inv_rms = rsqrt(total_ss / (float)p.dim + p.eps);\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        float inv_rms = tg_inv_rms;\n"
"        k = 0u;\n"
"        for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"            O4[d4] = (xv_reg[k++] * inv_rms) * W4[d4];\n"
"        }\n"
"        return;\n"
"    }\n"
"    float ss = 0.0f;\n"
"    for (uint d = tid; d < p.dim; d += 256u) {\n"
"        float xv = X[off + (ulong)d] + R[off + (ulong)d];\n"
"        X[off + (ulong)d] = xv;\n"
"        ss = fma(xv, xv, ss);\n"
"    }\n"
"    float sg_ss = simd_sum(ss);\n"
"    if (lane == 0u) {\n"
"        tg_sum[sg] = sg_ss;\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    if (sg == 0u) {\n"
"        float v = (lane < 8u) ? tg_sum[lane] : 0.0f;\n"
"        float total_ss = simd_sum(v);\n"
"        if (lane == 0u) {\n"
"            tg_inv_rms = rsqrt(total_ss / (float)p.dim + p.eps);\n"
"        }\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    float inv_rms = tg_inv_rms;\n"
"    for (uint d = tid; d < p.dim; d += 256u) {\n"
"        O[off + (ulong)d] = X[off + (ulong)d] * inv_rms * W[d];\n"
"    }\n"
"}\n"
"\n"
"kernel void add_rmsnorm_half_f32(\n"
"    device float *X [[buffer(0)]],\n"
"    device const float *R [[buffer(1)]],\n"
"    device const float *W [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    device half *H [[buffer(4)]],\n"
"    device float *S [[buffer(5)]],\n"
"    constant PhaseRmsNormParams &p [[buffer(6)]],\n"
"    uint tgid [[threadgroup_position_in_grid]],\n"
"    uint tid [[thread_index_in_threadgroup]],\n"
"    uint sg [[simdgroup_index_in_threadgroup]],\n"
"    uint lane [[thread_index_in_simdgroup]]\n"
") {\n"
"    const uint r = tgid;\n"
"    if (r >= p.rows) {\n"
"        return;\n"
"    }\n"
"    const ulong off = (ulong)r * (ulong)p.dim;\n"
"    const uint dim4 = p.dim >> 2u;\n"
"    threadgroup float tg_sum[8];\n"
"    threadgroup float tg_inv_rms;\n"
"    threadgroup float tg_down;\n"
"    device float4 *X4 = (device float4 *)(X + off);\n"
"    device const float4 *R4 = (device const float4 *)(R + off);\n"
"    device const float4 *W4 = (device const float4 *)W;\n"
"    device float4 *O4 = (device float4 *)(O + off);\n"
"    device half4 *H4 = (device half4 *)(H + off);\n"
"    float4 xv_reg[4];\n"
"    float ss = 0.0f;\n"
"    uint k = 0u;\n"
"    for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"        float4 xv = X4[d4] + R4[d4];\n"
"        X4[d4] = xv;\n"
"        xv_reg[k++] = xv;\n"
"        ss = fma(xv.x, xv.x, ss);\n"
"        ss = fma(xv.y, xv.y, ss);\n"
"        ss = fma(xv.z, xv.z, ss);\n"
"        ss = fma(xv.w, xv.w, ss);\n"
"    }\n"
"    float sg_ss = simd_sum(ss);\n"
"    if (lane == 0u) tg_sum[sg] = sg_ss;\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    if (sg == 0u) {\n"
"        float v = (lane < 8u) ? tg_sum[lane] : 0.0f;\n"
"        float total_ss = simd_sum(v);\n"
"        if (lane == 0u) tg_inv_rms = rsqrt(total_ss / (float)p.dim + p.eps);\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    float inv_rms = tg_inv_rms;\n"
"    float top = 0.0f;\n"
"    k = 0u;\n"
"    for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"        float4 ov = (xv_reg[k] * inv_rms) * W4[d4];\n"
"        O4[d4] = ov;\n"
"        xv_reg[k++] = ov;\n"
"        top = max(top, max(max(fabs(ov.x), fabs(ov.y)), max(fabs(ov.z), fabs(ov.w))));\n"
"    }\n"
"    float sg_top = simd_max(top);\n"
"    if (lane == 0u) tg_sum[sg] = sg_top;\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    if (sg == 0u) {\n"
"        float v = (lane < 8u) ? tg_sum[lane] : 0.0f;\n"
"        float max_v = simd_max(v);\n"
"        if (lane == 0u) {\n"
"            int e = 0;\n"
"            if (max_v > 32768.0f && isfinite(max_v)) frexp(max_v / 32768.0f, e);\n"
"            tg_down = ldexp(1.0f, -e);\n"
"            S[r] = ldexp(1.0f, e);\n"
"        }\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    float down = tg_down;\n"
"    k = 0u;\n"
"    for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"        H4[d4] = half4(xv_reg[k++] * down);\n"
"    }\n"
"}\n"
"\n"
"kernel void add_layernorm_f32(\n"
"    device float *X [[buffer(0)]],\n"
"    device const float *R [[buffer(1)]],\n"
"    device const float *W [[buffer(2)]],\n"
"    device const float *B [[buffer(3)]],\n"
"    device float *O [[buffer(4)]],\n"
"    constant PhaseRmsNormParams &p [[buffer(5)]],\n"
"    uint tgid [[threadgroup_position_in_grid]],\n"
"    uint tid [[thread_index_in_threadgroup]],\n"
"    uint sg [[simdgroup_index_in_threadgroup]],\n"
"    uint lane [[thread_index_in_simdgroup]]\n"
") {\n"
"    const uint r = tgid;\n"
"    if (r >= p.rows) {\n"
"        return;\n"
"    }\n"
"    const ulong off = (ulong)r * (ulong)p.dim;\n"
"    threadgroup float tg_sum[8];\n"
"    threadgroup float tg_var[8];\n"
"    threadgroup float tg_mean;\n"
"    threadgroup float tg_inv_std;\n"
"    if ((p.dim & 3u) == 0u && (((uintptr_t)(X + off) | (uintptr_t)(R + off) | (uintptr_t)W | (uintptr_t)B | (uintptr_t)(O + off)) & 15u) == 0u) {\n"
"        const uint dim4 = p.dim >> 2u;\n"
"        device float4 *X4 = (device float4 *)(X + off);\n"
"        device const float4 *R4 = (device const float4 *)(R + off);\n"
"        device const float4 *W4 = (device const float4 *)W;\n"
"        device const float4 *B4 = (device const float4 *)B;\n"
"        device float4 *O4 = (device float4 *)(O + off);\n"
"        if (dim4 <= 256u) {\n"
"            float4 xv = float4(0.0f);\n"
"            if (tid < dim4) {\n"
"                xv = X4[tid] + R4[tid];\n"
"                X4[tid] = xv;\n"
"            }\n"
"            float sum = (xv.x + xv.y) + (xv.z + xv.w);\n"
"            float sg_sum = simd_sum(sum);\n"
"            if (lane == 0u) { tg_sum[sg] = sg_sum; }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            if (sg == 0u) {\n"
"                float total_sum = simd_sum((lane < 8u) ? tg_sum[lane] : 0.0f);\n"
"                if (lane == 0u) { tg_mean = total_sum / (float)p.dim; }\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            float mean = tg_mean;\n"
"            float4 diff = xv - mean;\n"
"            float var_acc = (tid < dim4) ? dot(diff, diff) : 0.0f;\n"
"            float sg_var = simd_sum(var_acc);\n"
"            if (lane == 0u) { tg_var[sg] = sg_var; }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            if (sg == 0u) {\n"
"                float total_var = simd_sum((lane < 8u) ? tg_var[lane] : 0.0f);\n"
"                if (lane == 0u) { tg_inv_std = rsqrt(total_var / (float)p.dim + p.eps); }\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            if (tid < dim4) {\n"
"                O4[tid] = fma(diff * tg_inv_std, W4[tid], B4[tid]);\n"
"            }\n"
"            return;\n"
"        }\n"
"        float sum = 0.0f;\n"
"        for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"            float4 xv = X4[d4] + R4[d4];\n"
"            X4[d4] = xv;\n"
"            sum += (xv.x + xv.y) + (xv.z + xv.w);\n"
"        }\n"
"        float sg_sum = simd_sum(sum);\n"
"        if (lane == 0u) { tg_sum[sg] = sg_sum; }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (sg == 0u) {\n"
"            float total_sum = simd_sum((lane < 8u) ? tg_sum[lane] : 0.0f);\n"
"            if (lane == 0u) { tg_mean = total_sum / (float)p.dim; }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        float mean = tg_mean;\n"
"        float var_acc = 0.0f;\n"
"        for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"            float4 diff = X4[d4] - mean;\n"
"            var_acc += dot(diff, diff);\n"
"        }\n"
"        float sg_var = simd_sum(var_acc);\n"
"        if (lane == 0u) { tg_var[sg] = sg_var; }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (sg == 0u) {\n"
"            float total_var = simd_sum((lane < 8u) ? tg_var[lane] : 0.0f);\n"
"            if (lane == 0u) { tg_inv_std = rsqrt(total_var / (float)p.dim + p.eps); }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        float inv_std = tg_inv_std;\n"
"        for (uint d4 = tid; d4 < dim4; d4 += 256u) {\n"
"            O4[d4] = fma((X4[d4] - mean) * inv_std, W4[d4], B4[d4]);\n"
"        }\n"
"        return;\n"
"    }\n"
"    float sum = 0.0f;\n"
"    for (uint d = tid; d < p.dim; d += 256u) {\n"
"        float xv = X[off + (ulong)d] + R[off + (ulong)d];\n"
"        X[off + (ulong)d] = xv;\n"
"        sum += xv;\n"
"    }\n"
"    float sg_sum = simd_sum(sum);\n"
"    if (lane == 0u) {\n"
"        tg_sum[sg] = sg_sum;\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    if (sg == 0u) {\n"
"        float v = (lane < 8u) ? tg_sum[lane] : 0.0f;\n"
"        float total_sum = simd_sum(v);\n"
"        if (lane == 0u) {\n"
"            tg_mean = total_sum / (float)p.dim;\n"
"        }\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    float mean = tg_mean;\n"
"    float var_acc = 0.0f;\n"
"    for (uint d = tid; d < p.dim; d += 256u) {\n"
"        float diff = X[off + (ulong)d] - mean;\n"
"        var_acc = fma(diff, diff, var_acc);\n"
"    }\n"
"    float sg_var = simd_sum(var_acc);\n"
"    if (lane == 0u) {\n"
"        tg_var[sg] = sg_var;\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    if (sg == 0u) {\n"
"        float v = (lane < 8u) ? tg_var[lane] : 0.0f;\n"
"        float total_var = simd_sum(v);\n"
"        if (lane == 0u) {\n"
"            tg_inv_std = rsqrt(total_var / (float)p.dim + p.eps);\n"
"        }\n"
"    }\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    float inv_std = tg_inv_std;\n"
"    for (uint d = tid; d < p.dim; d += 256u) {\n"
"        float norm = (X[off + (ulong)d] - mean) * inv_std;\n"
"        O[off + (ulong)d] = fma(norm, W[d], B[d]);\n"
"    }\n"
"}\n"
"\n"
"kernel void gelu_inplace_f32(\n"
"    device float *X [[buffer(0)]],\n"
"    constant PhaseSiluMulParams &p [[buffer(1)]],\n"
"    uint gid [[thread_position_in_grid]]\n"
") {\n"
"    if (gid >= p.n) {\n"
"        return;\n"
"    }\n"
"    float x = X[gid];\n"
"    float inner = 0.7978845608028654f * (x + 0.044715f * x * x * x);\n"
"    X[gid] = 0.5f * x * (1.0f + tanh(clamp(inner, -15.0f, 15.0f)));\n"
"}\n"
"\n"
"kernel void silu_mul_f32(\n"
"    device const float *gate [[buffer(0)]],\n"
"    device const float *up [[buffer(1)]],\n"
"    device float *out [[buffer(2)]],\n"
"    constant PhaseSiluMulParams &p [[buffer(3)]],\n"
"    uint gid [[thread_position_in_grid]]\n"
") {\n"
"    if (gid >= p.n) {\n"
"        return;\n"
"    }\n"
"    float g = gate[gid];\n"
"    float e = fast::exp2(-fabs(g) * 1.4426950408889634f);\n"
"    float inv = 1.0f / (1.0f + e);\n"
"    float s = (g >= 0.0f) ? inv : (e * inv);\n"
"    out[gid] = (g * s) * up[gid];\n"
"}\n"
"\n"
"kernel void softmax_f32(\n"
"    device const float *X [[buffer(0)]],\n"
"    device float *O [[buffer(1)]],\n"
"    constant PhaseSoftmaxParams &p [[buffer(2)]],\n"
"    uint tgid [[threadgroup_position_in_grid]],\n"
"    uint lane [[thread_index_in_threadgroup]]\n"
") {\n"
"    const uint r = tgid;\n"
"    if (r >= p.rows) {\n"
"        return;\n"
"    }\n"
"    const ulong off = (ulong)r * (ulong)p.cols;\n"
"    float local_max = -INFINITY;\n"
"    for (uint c = lane; c < p.cols; c += 32u) {\n"
"        local_max = max(local_max, X[off + (ulong)c]);\n"
"    }\n"
"    float row_max = simd_max(local_max);\n"
"    float local_sum = 0.0f;\n"
"    for (uint c = lane; c < p.cols; c += 32u) {\n"
"        float e = exp(X[off + (ulong)c] - row_max);\n"
"        O[off + (ulong)c] = e;\n"
"        local_sum += e;\n"
"    }\n"
"    float row_sum = simd_sum(local_sum);\n"
"    float inv_sum = (row_sum > 0.0f) ? (1.0f / row_sum) : 0.0f;\n"
"    for (uint c = lane; c < p.cols; c += 32u) {\n"
"        O[off + (ulong)c] *= inv_sum;\n"
"    }\n"
"}\n"
"\n"
"kernel void rope_f32(\n"
"    device float *buf [[buffer(0)]],\n"
"    constant float *cos_tab [[buffer(1)]],\n"
"    constant float *sin_tab [[buffer(2)]],\n"
"    constant PhaseRopeParams &p [[buffer(3)]],\n"
"    uint gid [[thread_position_in_grid]]\n"
") {\n"
"    const uint total = p.n_heads * p.half_dim;\n"
"    if (gid >= total) {\n"
"        return;\n"
"    }\n"
"    const uint h = gid / p.half_dim;\n"
"    const uint i = gid % p.half_dim;\n"
"    const ulong base = (ulong)h * (ulong)p.head_dim;\n"
"    float x0 = buf[base + (ulong)i];\n"
"    float x1 = buf[base + (ulong)p.half_dim + (ulong)i];\n"
"    float c = cos_tab[i];\n"
"    float s = sin_tab[i];\n"
"    buf[base + (ulong)i] = x0 * c - x1 * s;\n"
"    buf[base + (ulong)p.half_dim + (ulong)i] = x0 * s + x1 * c;\n"
"}\n"
"\n"
"kernel void rope_qk_f32(\n"
"    device float *q_buf [[buffer(0)]],\n"
"    device float *k_buf [[buffer(1)]],\n"
"    constant float *cos_tab [[buffer(2)]],\n"
"    constant float *sin_tab [[buffer(3)]],\n"
"    constant PhaseRopeQkParams &p [[buffer(4)]],\n"
"    uint gid [[thread_position_in_grid]]\n"
") {\n"
"    const uint q_total = p.n_heads * p.half_dim;\n"
"    const uint k_total = p.n_kv_heads * p.half_dim;\n"
"    const uint total = q_total + k_total;\n"
"    if (gid >= total) {\n"
"        return;\n"
"    }\n"
"    const bool is_k = (gid >= q_total);\n"
"    const uint local = is_k ? (gid - q_total) : gid;\n"
"    device float *buf = is_k ? k_buf : q_buf;\n"
"    const uint h = local / p.half_dim;\n"
"    const uint i = local - h * p.half_dim;\n"
"    const ulong base = (ulong)h * (ulong)p.head_dim;\n"
"    float x0 = buf[base + (ulong)i];\n"
"    float x1 = buf[base + (ulong)p.half_dim + (ulong)i];\n"
"    float c = cos_tab[i];\n"
"    float s = sin_tab[i];\n"
"    buf[base + (ulong)i] = x0 * c - x1 * s;\n"
"    buf[base + (ulong)p.half_dim + (ulong)i] = x0 * s + x1 * c;\n"
"}\n"
"\n"
"kernel void rope_batched_f32(\n"
"    device float *buf [[buffer(0)]],\n"
"    device const float *inv_freq [[buffer(1)]],\n"
"    constant PhaseRopeBatchedParams &p [[buffer(2)]],\n"
"    uint2 gid [[thread_position_in_grid]]\n"
") {\n"
"    const uint total_x = p.n_heads * p.half_dim;\n"
"    const uint t = gid.y;\n"
"    if (gid.x >= total_x || t >= p.seq_len) {\n"
"        return;\n"
"    }\n"
"    const uint h = gid.x / p.half_dim;\n"
"    const uint i = gid.x - h * p.half_dim;\n"
"    const ulong base = ((ulong)t * (ulong)p.n_heads + (ulong)h) * (ulong)p.head_dim;\n"
"    const float angle = (float)(p.start_pos + t) * inv_freq[i];\n"
"    float c = 0.0f;\n"
"    float s = sincos(angle, c);\n"
"    float x0 = buf[base + (ulong)i];\n"
"    float x1 = buf[base + (ulong)p.half_dim + (ulong)i];\n"
"    buf[base + (ulong)i] = x0 * c - x1 * s;\n"
"    buf[base + (ulong)p.half_dim + (ulong)i] = x0 * s + x1 * c;\n"
"}\n"
"\n"
"kernel void rope_bias_batched_f32(\n"
"    device float *buf [[buffer(0)]],\n"
"    device const float *inv_freq [[buffer(1)]],\n"
"    device const float *bias [[buffer(2)]],\n"
"    constant PhaseRopeBatchedParams &p [[buffer(3)]],\n"
"    uint2 gid [[thread_position_in_grid]]\n"
") {\n"
"    const uint total_x = p.n_heads * p.half_dim;\n"
"    const uint t = gid.y;\n"
"    if (gid.x >= total_x || t >= p.seq_len) {\n"
"        return;\n"
"    }\n"
"    const uint h = gid.x / p.half_dim;\n"
"    const uint i = gid.x - h * p.half_dim;\n"
"    const ulong b_off = (ulong)h * (ulong)p.head_dim;\n"
"    const ulong base = (ulong)t * (ulong)(p.n_heads * p.head_dim) + b_off;\n"
"    const float angle = (float)(p.start_pos + t) * inv_freq[i];\n"
"    float c = 0.0f;\n"
"    float s = sincos(angle, c);\n"
"    float x0 = buf[base + (ulong)i] + bias[b_off + (ulong)i];\n"
"    float x1 = buf[base + (ulong)p.half_dim + (ulong)i] + bias[b_off + (ulong)p.half_dim + (ulong)i];\n"
"    buf[base + (ulong)i] = x0 * c - x1 * s;\n"
"    buf[base + (ulong)p.half_dim + (ulong)i] = x0 * s + x1 * c;\n"
"}\n"
"\n"
"kernel void rope_interleaved_f32(\n"
"    device float *buf [[buffer(0)]],\n"
"    device const float *cos_tab [[buffer(1)]],\n"
"    device const float *sin_tab [[buffer(2)]],\n"
"    constant PhaseRopeParams &p [[buffer(3)]],\n"
"    uint gid [[thread_position_in_grid]]\n"
") {\n"
"    const uint total = p.n_heads * p.half_dim;\n"
"    if (gid >= total) {\n"
"        return;\n"
"    }\n"
"    const uint h = gid / p.half_dim;\n"
"    const uint i = gid % p.half_dim;\n"
"    const ulong base = (ulong)h * (ulong)p.head_dim + (ulong)(2u * i);\n"
"    float x0 = buf[base];\n"
"    float x1 = buf[base + 1ul];\n"
"    float c = cos_tab[i];\n"
"    float s = sin_tab[i];\n"
"    buf[base] = x0 * c - x1 * s;\n"
"    buf[base + 1ul] = x0 * s + x1 * c;\n"
"}\n"
"\n"
"struct PhaseRopeInterleavedBatchedParams { uint seq_len; uint n_heads; uint head_dim; uint half_dim; };\n"
"\n"
"kernel void rope_interleaved_batched_f32(\n"
"    device float *buf [[buffer(0)]],\n"
"    device const float *cos_tab [[buffer(1)]],\n"
"    device const float *sin_tab [[buffer(2)]],\n"
"    constant PhaseRopeInterleavedBatchedParams &p [[buffer(3)]],\n"
"    uint2 gid [[thread_position_in_grid]]\n"
") {\n"
"    const uint t = gid.y;\n"
"    const uint idx = gid.x;\n"
"    const uint per_tok = p.n_heads * p.half_dim;\n"
"    if (t >= p.seq_len || idx >= per_tok) {\n"
"        return;\n"
"    }\n"
"    const uint h = idx / p.half_dim;\n"
"    const uint i = idx % p.half_dim;\n"
"    const ulong base = ((ulong)t * (ulong)p.n_heads + (ulong)h) * (ulong)p.head_dim + (ulong)(2u * i);\n"
"    const ulong cs_idx = (ulong)t * (ulong)p.half_dim + (ulong)i;\n"
"    float x0 = buf[base];\n"
"    float x1 = buf[base + 1ul];\n"
"    float c = cos_tab[cs_idx];\n"
"    float s = sin_tab[cs_idx];\n"
"    buf[base] = x0 * c - x1 * s;\n"
"    buf[base + 1ul] = x0 * s + x1 * c;\n"
"}\n"
"\n"
"static inline float phase_u16_le_to_f32(uchar lo, uchar hi) {\n"
"    ushort bits = (ushort)lo | ((ushort)hi << 8);\n"
"    return float(as_type<half>(bits));\n"
"}\n"
"\n"
"static inline float4 phase_t2_unpack4(uchar packed) {\n"
"    uint c0 = (uint)(packed & 3u);\n"
"    uint c1 = (uint)((packed >> 2) & 3u);\n"
"    uint c2 = (uint)((packed >> 4) & 3u);\n"
"    uint c3 = (uint)((packed >> 6) & 3u);\n"
"    return float4(\n"
"        (c0 == 2u) ? 1.0f : ((c0 == 0u) ? -1.0f : 0.0f),\n"
"        (c1 == 2u) ? 1.0f : ((c1 == 0u) ? -1.0f : 0.0f),\n"
"        (c2 == 2u) ? 1.0f : ((c2 == 0u) ? -1.0f : 0.0f),\n"
"        (c3 == 2u) ? 1.0f : ((c3 == 0u) ? -1.0f : 0.0f)\n"
"    );\n"
"}\n"
"\n"
"kernel void matmul_t2_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseT2MatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sg = tid2.y;\n"
"    const uint m = tgid.y;\n"
"    const uint n0 = (tgid.x * 4u + sg) * 4u;\n"
"    if (m >= p.M || n0 >= p.N) {\n"
"        return;\n"
"    }\n"
"    const uint n1 = min(n0 + 1u, p.N - 1u);\n"
"    const uint n2 = min(n0 + 2u, p.N - 1u);\n"
"    const uint n3 = min(n0 + 3u, p.N - 1u);\n"
"    const ulong a_off = (ulong)m * (ulong)p.K;\n"
"    const ulong w0 = (ulong)n0 * (ulong)p.row_bytes;\n"
"    const ulong w1 = (ulong)n1 * (ulong)p.row_bytes;\n"
"    const ulong w2 = (ulong)n2 * (ulong)p.row_bytes;\n"
"    const ulong w3 = (ulong)n3 * (ulong)p.row_bytes;\n"
"    const uint k4 = p.K >> 2;\n"
"    const bool a_aligned = (((ulong)A) & 15ul) == 0ul && ((p.K & 3u) == 0u);\n"
"    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"    for (uint kb = lane; kb < k4; kb += 32u) {\n"
"        float4 a;\n"
"        if (a_aligned) {\n"
"            a = ((device const float4 *)(A + a_off))[kb];\n"
"        } else {\n"
"            ulong ak = a_off + (ulong)kb * 4ul;\n"
"            a = float4(A[ak], A[ak + 1ul], A[ak + 2ul], A[ak + 3ul]);\n"
"        }\n"
"        s0 += dot(a, phase_t2_unpack4(W[w0 + (ulong)kb]));\n"
"        s1 += dot(a, phase_t2_unpack4(W[w1 + (ulong)kb]));\n"
"        s2 += dot(a, phase_t2_unpack4(W[w2 + (ulong)kb]));\n"
"        s3 += dot(a, phase_t2_unpack4(W[w3 + (ulong)kb]));\n"
"    }\n"
"    const uint k_tail = k4 << 2;\n"
"    for (uint kk = k_tail + lane; kk < p.K; kk += 32u) {\n"
"        float av = A[a_off + (ulong)kk];\n"
"        uint sh = (kk & 3u) * 2u;\n"
"        ulong wb = (ulong)(kk >> 2);\n"
"        uint c0 = (uint)(W[w0 + wb] >> sh) & 3u;\n"
"        uint c1 = (uint)(W[w1 + wb] >> sh) & 3u;\n"
"        uint c2 = (uint)(W[w2 + wb] >> sh) & 3u;\n"
"        uint c3 = (uint)(W[w3 + wb] >> sh) & 3u;\n"
"        s0 = fma(av, (c0 == 2u) ? 1.0f : ((c0 == 0u) ? -1.0f : 0.0f), s0);\n"
"        s1 = fma(av, (c1 == 2u) ? 1.0f : ((c1 == 0u) ? -1.0f : 0.0f), s1);\n"
"        s2 = fma(av, (c2 == 2u) ? 1.0f : ((c2 == 0u) ? -1.0f : 0.0f), s2);\n"
"        s3 = fma(av, (c3 == 2u) ? 1.0f : ((c3 == 0u) ? -1.0f : 0.0f), s3);\n"
"    }\n"
"    float t0 = simd_sum(s0) * p.scale;\n"
"    float t1 = simd_sum(s1) * p.scale;\n"
"    float t2 = simd_sum(s2) * p.scale;\n"
"    float t3 = simd_sum(s3) * p.scale;\n"
"    if (lane == 0u) {\n"
"        const ulong co = (ulong)m * (ulong)p.N;\n"
"        C[co + (ulong)n0] = t0;\n"
"        if (n0 + 1u < p.N) C[co + (ulong)(n0 + 1u)] = t1;\n"
"        if (n0 + 2u < p.N) C[co + (ulong)(n0 + 2u)] = t2;\n"
"        if (n0 + 3u < p.N) C[co + (ulong)(n0 + 3u)] = t3;\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_t2_sg32_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseT2MatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sgid = tid2.y;\n"
"    const uint tid = sgid * 32u + lane;\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row_bytes = (ulong)p.row_bytes;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    const bool aligned_a = ((K & 3ul) == 0ul) && ((((ulong)A) & 15ul) == 0ul);\n"
"    const uint wr_base = tid >> 3;\n"
"    const uint wc = (tid & 7u) << 2;\n"
"    const float sc = p.scale;\n"
"    threadgroup float As[32][36];\n"
"    threadgroup float Ws[32][36];\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    for (ulong k0 = 0ul; k0 < K; k0 += 32ul) {\n"
"        const bool full_k = (k0 + 32ul <= K);\n"
"        phase_q16_sg32_load_a32(A, As, M, K, row0, k0, tid, aligned_a && full_k);\n"
"        const ulong kb = (k0 + (ulong)wc) >> 2;\n"
"        for (uint s = 0u; s < 32u; s += 16u) {\n"
"            const uint r = wr_base + s;\n"
"            const ulong gn = col0 + (ulong)r;\n"
"            if (gn < N && (k0 + (ulong)wc) < K) {\n"
"                float4 wf = phase_t2_unpack4(W[gn * row_bytes + kb]) * sc;\n"
"                if (full_k || (k0 + (ulong)wc + 3ul < K)) {\n"
"                    Ws[r][wc + 0u] = wf.x; Ws[r][wc + 1u] = wf.y;\n"
"                    Ws[r][wc + 2u] = wf.z; Ws[r][wc + 3u] = wf.w;\n"
"                } else {\n"
"                    Ws[r][wc + 0u] = (k0 + (ulong)wc + 0ul < K) ? wf.x : 0.0f;\n"
"                    Ws[r][wc + 1u] = (k0 + (ulong)wc + 1ul < K) ? wf.y : 0.0f;\n"
"                    Ws[r][wc + 2u] = (k0 + (ulong)wc + 2ul < K) ? wf.z : 0.0f;\n"
"                    Ws[r][wc + 3u] = (k0 + (ulong)wc + 3ul < K) ? wf.w : 0.0f;\n"
"                }\n"
"            } else {\n"
"                Ws[r][wc + 0u] = 0.0f; Ws[r][wc + 1u] = 0.0f;\n"
"                Ws[r][wc + 2u] = 0.0f; Ws[r][wc + 3u] = 0.0f;\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint ks = 0u; ks < 32u; ks += 8u) {\n"
"            simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"            simdgroup_load(ma0, &As[sg_r + 0u][ks], 36);\n"
"            simdgroup_load(ma1, &As[sg_r + 8u][ks], 36);\n"
"            simdgroup_load(mb0, &Ws[sg_c + 0u][ks], 36, ulong2(0), true);\n"
"            simdgroup_load(mb1, &Ws[sg_c + 8u][ks], 36, ulong2(0), true);\n"
"            simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"            simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"            simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"            simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (row0 + 32ul <= M && col0 + 32ul <= N) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = &As[0][0];\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                C[gr * N + gc] = C_tg[idx];\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"static inline char4 phase_load_i8x4_2b(device const uchar *p, bool aligned2) {\n"
"    if (aligned2) {\n"
"        ushort u0 = *((device const ushort *)p);\n"
"        ushort u1 = *((device const ushort *)(p + 2ul));\n"
"        return char4(as_type<char>((uchar)(u0 & 0xFFu)), as_type<char>((uchar)(u0 >> 8)), as_type<char>((uchar)(u1 & 0xFFu)), as_type<char>((uchar)(u1 >> 8)));\n"
"    }\n"
"    return char4(as_type<char>(p[0]), as_type<char>(p[1]), as_type<char>(p[2]), as_type<char>(p[3]));\n"
"}\n"
"\n"
"kernel void matmul_q8_0_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sg = tid2.y;\n"
"    const uint m = tgid.y;\n"
"    const uint n0 = (tgid.x * 4u + sg) * 4u;\n"
"    if (m >= p.M || n0 >= p.N) {\n"
"        return;\n"
"    }\n"
"    const uint ib = lane >> 3;\n"
"    const uint ix = lane & 7u;\n"
"    const ulong a_off = (ulong)m * (ulong)p.K;\n"
"    const ulong w0 = (ulong)n0 * (ulong)p.row_bytes;\n"
"    const ulong w1 = (ulong)min(n0 + 1u, p.N - 1u) * (ulong)p.row_bytes;\n"
"    const ulong w2 = (ulong)min(n0 + 2u, p.N - 1u) * (ulong)p.row_bytes;\n"
"    const ulong w3 = (ulong)min(n0 + 3u, p.N - 1u) * (ulong)p.row_bytes;\n"
"    const bool a_aligned = ((((ulong)A) & 15ul) == 0ul);\n"
"    const bool w_aligned2 = ((((ulong)W) & 1ul) == 0ul);\n"
"    const ulong q_off = 2ul + (ulong)ix * 4ul;\n"
"    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"    for (uint b = ib; b < p.n_blocks; b += 4u) {\n"
"        const ulong ab = a_off + (ulong)b * 32ul;\n"
"        float4 a;\n"
"        if (a_aligned) {\n"
"            a = ((device const float4 *)(A + ab))[ix];\n"
"        } else {\n"
"            ulong ak = ab + (ulong)ix * 4ul;\n"
"            a = float4(A[ak], A[ak + 1ul], A[ak + 2ul], A[ak + 3ul]);\n"
"        }\n"
"        const ulong bo = (ulong)b * 34ul;\n"
"        const ulong b0 = w0 + bo;\n"
"        const ulong b1 = w1 + bo;\n"
"        const ulong b2 = w2 + bo;\n"
"        const ulong b3 = w3 + bo;\n"
"        float d0 = w_aligned2 ? float(*((device const half *)(W + b0))) : phase_u16_le_to_f32(W[b0], W[b0 + 1ul]);\n"
"        float d1 = w_aligned2 ? float(*((device const half *)(W + b1))) : phase_u16_le_to_f32(W[b1], W[b1 + 1ul]);\n"
"        float d2 = w_aligned2 ? float(*((device const half *)(W + b2))) : phase_u16_le_to_f32(W[b2], W[b2 + 1ul]);\n"
"        float d3 = w_aligned2 ? float(*((device const half *)(W + b3))) : phase_u16_le_to_f32(W[b3], W[b3 + 1ul]);\n"
"        s0 = fma(d0, dot(a, float4(phase_load_i8x4_2b(W + b0 + q_off, w_aligned2))), s0);\n"
"        s1 = fma(d1, dot(a, float4(phase_load_i8x4_2b(W + b1 + q_off, w_aligned2))), s1);\n"
"        s2 = fma(d2, dot(a, float4(phase_load_i8x4_2b(W + b2 + q_off, w_aligned2))), s2);\n"
"        s3 = fma(d3, dot(a, float4(phase_load_i8x4_2b(W + b3 + q_off, w_aligned2))), s3);\n"
"    }\n"
"    float t0 = simd_sum(s0);\n"
"    float t1 = simd_sum(s1);\n"
"    float t2 = simd_sum(s2);\n"
"    float t3 = simd_sum(s3);\n"
"    if (lane == 0u) {\n"
"        const ulong co = (ulong)m * (ulong)p.N;\n"
"        C[co + (ulong)n0] = t0;\n"
"        if (n0 + 1u < p.N) C[co + (ulong)(n0 + 1u)] = t1;\n"
"        if (n0 + 2u < p.N) C[co + (ulong)(n0 + 2u)] = t2;\n"
"        if (n0 + 3u < p.N) C[co + (ulong)(n0 + 3u)] = t3;\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_q8_0_sg32_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sgid = tid2.y;\n"
"    const uint tid = sgid * 32u + lane;\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row_bytes = (ulong)p.row_bytes;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    const bool aligned_a = ((((ulong)A) & 15ul) == 0ul);\n"
"    const bool aligned_w2 = ((((ulong)W) & 1ul) == 0ul);\n"
"    const uint wr_base = tid >> 3;\n"
"    const uint wc = (tid & 7u) << 2;\n"
"    threadgroup float As[32][36];\n"
"    threadgroup float Ws[32][36];\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    for (uint b = 0u; b < p.n_blocks; ++b) {\n"
"        const ulong k0 = (ulong)b * 32ul;\n"
"        phase_q16_sg32_load_a32(A, As, M, K, row0, k0, tid, aligned_a);\n"
"        const ulong bo = (ulong)b * 34ul;\n"
"        for (uint s = 0u; s < 32u; s += 16u) {\n"
"            const uint r = wr_base + s;\n"
"            const ulong gn = col0 + (ulong)r;\n"
"            if (gn < N) {\n"
"                const ulong blk = gn * row_bytes + bo;\n"
"                float d = aligned_w2 ? float(*((device const half *)(W + blk))) : phase_u16_le_to_f32(W[blk], W[blk + 1ul]);\n"
"                float4 wf = float4(phase_load_i8x4_2b(W + blk + 2ul + (ulong)wc, aligned_w2)) * d;\n"
"                Ws[r][wc + 0u] = wf.x; Ws[r][wc + 1u] = wf.y;\n"
"                Ws[r][wc + 2u] = wf.z; Ws[r][wc + 3u] = wf.w;\n"
"            } else {\n"
"                Ws[r][wc + 0u] = 0.0f; Ws[r][wc + 1u] = 0.0f;\n"
"                Ws[r][wc + 2u] = 0.0f; Ws[r][wc + 3u] = 0.0f;\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint ks = 0u; ks < 32u; ks += 8u) {\n"
"            simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"            simdgroup_load(ma0, &As[sg_r + 0u][ks], 36);\n"
"            simdgroup_load(ma1, &As[sg_r + 8u][ks], 36);\n"
"            simdgroup_load(mb0, &Ws[sg_c + 0u][ks], 36, ulong2(0), true);\n"
"            simdgroup_load(mb1, &Ws[sg_c + 8u][ks], 36, ulong2(0), true);\n"
"            simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"            simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"            simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"            simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (row0 + 32ul <= M && col0 + 32ul <= N) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = &As[0][0];\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                C[gr * N + gc] = C_tg[idx];\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"static inline uchar4 phase_load_u8x4_2b(device const uchar *p, bool aligned2) {\n"
"    if (aligned2) {\n"
"        ushort u0 = *((device const ushort *)p);\n"
"        ushort u1 = *((device const ushort *)(p + 2ul));\n"
"        return uchar4((uchar)(u0 & 0xFFu), (uchar)(u0 >> 8), (uchar)(u1 & 0xFFu), (uchar)(u1 >> 8));\n"
"    }\n"
"    return uchar4(p[0], p[1], p[2], p[3]);\n"
"}\n"
"\n"
"kernel void matmul_q4_0_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sg = tid2.y;\n"
"    const uint m = tgid.y;\n"
"    const uint n0 = (tgid.x * 4u + sg) * 4u;\n"
"    if (m >= p.M || n0 >= p.N) {\n"
"        return;\n"
"    }\n"
"    const uint ib = lane >> 2;\n"
"    const uint ix = lane & 3u;\n"
"    const ulong a_off = (ulong)m * (ulong)p.K;\n"
"    const ulong w0 = (ulong)n0 * (ulong)p.row_bytes;\n"
"    const ulong w1 = (ulong)min(n0 + 1u, p.N - 1u) * (ulong)p.row_bytes;\n"
"    const ulong w2 = (ulong)min(n0 + 2u, p.N - 1u) * (ulong)p.row_bytes;\n"
"    const ulong w3 = (ulong)min(n0 + 3u, p.N - 1u) * (ulong)p.row_bytes;\n"
"    const bool a_aligned = ((((ulong)A) & 15ul) == 0ul);\n"
"    const bool w_aligned2 = ((((ulong)W) & 1ul) == 0ul);\n"
"    const ulong q_off = 2ul + (ulong)ix * 4ul;\n"
"    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"    for (uint b = ib; b < p.n_blocks; b += 8u) {\n"
"        const ulong ab = a_off + (ulong)b * 32ul;\n"
"        float4 alo, ahi;\n"
"        if (a_aligned) {\n"
"            device const float4 *A4 = (device const float4 *)(A + ab);\n"
"            alo = A4[ix];\n"
"            ahi = A4[4u + ix];\n"
"        } else {\n"
"            ulong ak = ab + (ulong)ix * 4ul;\n"
"            alo = float4(A[ak], A[ak + 1ul], A[ak + 2ul], A[ak + 3ul]);\n"
"            ahi = float4(A[ak + 16ul], A[ak + 17ul], A[ak + 18ul], A[ak + 19ul]);\n"
"        }\n"
"        const ulong bo = (ulong)b * 18ul;\n"
"        const ulong b0 = w0 + bo;\n"
"        const ulong b1 = w1 + bo;\n"
"        const ulong b2 = w2 + bo;\n"
"        const ulong b3 = w3 + bo;\n"
"        float d0 = w_aligned2 ? float(*((device const half *)(W + b0))) : phase_u16_le_to_f32(W[b0], W[b0 + 1ul]);\n"
"        float d1 = w_aligned2 ? float(*((device const half *)(W + b1))) : phase_u16_le_to_f32(W[b1], W[b1 + 1ul]);\n"
"        float d2 = w_aligned2 ? float(*((device const half *)(W + b2))) : phase_u16_le_to_f32(W[b2], W[b2 + 1ul]);\n"
"        float d3 = w_aligned2 ? float(*((device const half *)(W + b3))) : phase_u16_le_to_f32(W[b3], W[b3 + 1ul]);\n"
"        uchar4 p0 = phase_load_u8x4_2b(W + b0 + q_off, w_aligned2);\n"
"        uchar4 p1 = phase_load_u8x4_2b(W + b1 + q_off, w_aligned2);\n"
"        uchar4 p2 = phase_load_u8x4_2b(W + b2 + q_off, w_aligned2);\n"
"        uchar4 p3 = phase_load_u8x4_2b(W + b3 + q_off, w_aligned2);\n"
"        s0 = fma(d0, dot(alo, float4(int4(p0 & 0x0Fu) - 8)) + dot(ahi, float4(int4(p0 >> 4) - 8)), s0);\n"
"        s1 = fma(d1, dot(alo, float4(int4(p1 & 0x0Fu) - 8)) + dot(ahi, float4(int4(p1 >> 4) - 8)), s1);\n"
"        s2 = fma(d2, dot(alo, float4(int4(p2 & 0x0Fu) - 8)) + dot(ahi, float4(int4(p2 >> 4) - 8)), s2);\n"
"        s3 = fma(d3, dot(alo, float4(int4(p3 & 0x0Fu) - 8)) + dot(ahi, float4(int4(p3 >> 4) - 8)), s3);\n"
"    }\n"
"    float t0 = simd_sum(s0);\n"
"    float t1 = simd_sum(s1);\n"
"    float t2 = simd_sum(s2);\n"
"    float t3 = simd_sum(s3);\n"
"    if (lane == 0u) {\n"
"        const ulong co = (ulong)m * (ulong)p.N;\n"
"        C[co + (ulong)n0] = t0;\n"
"        if (n0 + 1u < p.N) C[co + (ulong)(n0 + 1u)] = t1;\n"
"        if (n0 + 2u < p.N) C[co + (ulong)(n0 + 2u)] = t2;\n"
"        if (n0 + 3u < p.N) C[co + (ulong)(n0 + 3u)] = t3;\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_q4_0_sg32_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sgid = tid2.y;\n"
"    const uint tid = sgid * 32u + lane;\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row_bytes = (ulong)p.row_bytes;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    const bool aligned_a = ((((ulong)A) & 15ul) == 0ul);\n"
"    const bool aligned_w2 = ((((ulong)W) & 1ul) == 0ul);\n"
"    const uint wr_base = tid >> 3;\n"
"    const uint wc = (tid & 7u) << 2;\n"
"    const bool is_hi = (wc >= 16u);\n"
"    const ulong q_off = 2ul + (ulong)(wc & 15u);\n"
"    threadgroup float As[32][36];\n"
"    threadgroup float Ws[32][36];\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    for (uint b = 0u; b < p.n_blocks; ++b) {\n"
"        const ulong k0 = (ulong)b * 32ul;\n"
"        phase_q16_sg32_load_a32(A, As, M, K, row0, k0, tid, aligned_a);\n"
"        const ulong bo = (ulong)b * 18ul;\n"
"        for (uint s = 0u; s < 32u; s += 16u) {\n"
"            const uint r = wr_base + s;\n"
"            const ulong gn = col0 + (ulong)r;\n"
"            if (gn < N) {\n"
"                const ulong blk = gn * row_bytes + bo;\n"
"                float d = aligned_w2 ? float(*((device const half *)(W + blk))) : phase_u16_le_to_f32(W[blk], W[blk + 1ul]);\n"
"                uchar4 pv = phase_load_u8x4_2b(W + blk + q_off, aligned_w2);\n"
"                int4 qv = is_hi ? (int4(pv >> 4) - 8) : (int4(pv & 0x0Fu) - 8);\n"
"                float4 wf = float4(qv) * d;\n"
"                Ws[r][wc + 0u] = wf.x; Ws[r][wc + 1u] = wf.y;\n"
"                Ws[r][wc + 2u] = wf.z; Ws[r][wc + 3u] = wf.w;\n"
"            } else {\n"
"                Ws[r][wc + 0u] = 0.0f; Ws[r][wc + 1u] = 0.0f;\n"
"                Ws[r][wc + 2u] = 0.0f; Ws[r][wc + 3u] = 0.0f;\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint ks = 0u; ks < 32u; ks += 8u) {\n"
"            simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"            simdgroup_load(ma0, &As[sg_r + 0u][ks], 36);\n"
"            simdgroup_load(ma1, &As[sg_r + 8u][ks], 36);\n"
"            simdgroup_load(mb0, &Ws[sg_c + 0u][ks], 36, ulong2(0), true);\n"
"            simdgroup_load(mb1, &Ws[sg_c + 8u][ks], 36, ulong2(0), true);\n"
"            simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"            simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"            simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"            simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (row0 + 32ul <= M && col0 + 32ul <= N) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = &As[0][0];\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                C[gr * N + gc] = C_tg[idx];\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"static inline void phase_qk_scale_min(uint j, device const uchar *scales, thread uint &sc, thread uint &mn) {\n"
"    if (j < 4u) {\n"
"        sc = (uint)(scales[j] & 63u);\n"
"        mn = (uint)(scales[j + 4u] & 63u);\n"
"    } else {\n"
"        sc = (uint)((scales[j + 4u] & 0x0Fu) | ((scales[j - 4u] >> 6) << 4));\n"
"        mn = (uint)((scales[j + 4u] >> 4) | ((scales[j] >> 6) << 4));\n"
"    }\n"
"}\n"
"\n"
/* The loop below follows llama.cpp's kernel_mul_mv_ext_q4x4_f32: MIT, copyright 2023-2026 The ggml authors. Notice in THIRD-PARTY.md. */
"// Q4_K for R tokens at once, 1 to 8, and NR output rows a lane group. 16 lanes share a block of 256 weights, 16 in a\n"
"// row each. A lane writes its weights out as plain numbers once, then every token takes one dot product with them.\n"
"// The one-token and few-token routines are this same code, so a token gets the same bits however many go together.\n"
"// d * scale * weight and dmin * min are exact in 32 bits, so each weight is rounded once, when the two are subtracted.\n"
"template <uint R, uint NR>\n"
"kernel void phase_q4_k_rows(\n"
"    device const float *A [[buffer(0)]], device const uchar *W [[buffer(1)]], device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]], uint2 tid2 [[thread_position_in_threadgroup]]) {\n"
"    const uint lane = tid2.x & 15u, n0 = ((tgid.x * 2u + tid2.y) * 2u + (tid2.x >> 4)) * NR, m0 = tgid.y * R;\n"
"    if (m0 >= p.M) return;\n"
"    const uint g = lane >> 1, at = (g & 3u) * 8u; // the block's group of 32 weights, and where its scale sits\n"
"    device const float *a = A + (ulong)m0 * p.K + lane * 16u;\n"
"    float sum[R][NR];\n"
"    #pragma clang loop unroll(full)\n"
"    for (uint m = 0u; m < R; ++m) for (uint r = 0u; r < NR; ++r) sum[m][r] = 0.0f;\n"
"    for (uint b = 0u; b < p.n_blocks; ++b, a += 256) {\n"
"        float4x4 u[NR];\n"
"        #pragma clang loop unroll(full)\n"
"        for (uint r = 0u; r < NR; ++r) {\n"
"            device const uchar *k = W + (ulong)min(n0 + r, p.N - 1u) * p.row_bytes + b * 144u;\n"
"            const float2 d = float2(half2(*(device const packed_half2 *)k));\n"
"            const uint3 s = uint3(*(device const packed_uint3 *)(k + 4));\n"
"            const uint sc = g < 4u ? (s.x >> at) & 63u : ((s.z >> at) & 15u) | (((s.x >> (at + 6u)) & 3u) << 4);\n"
"            const uint mn = g < 4u ? (s.y >> at) & 63u : ((s.z >> (at + 4u)) & 15u) | (((s.y >> (at + 6u)) & 3u) << 4);\n"
"            const float scale = d.x * float(sc), least = d.y * float(mn);\n"
"            const uint4 q = (uint4(*(device const packed_uint4 *)(k + 16u + (g >> 1) * 32u + (lane & 1u) * 16u)) >> ((g & 1u) * 4u)) & 0x0F0F0F0Fu;\n"
"            #pragma clang loop unroll(full)\n"
"            for (uint i = 0u; i < 4u; ++i) u[r][i] = fma(float4(as_type<uchar4>(q[i])), scale, -least);\n"
"        }\n"
"        #pragma clang loop unroll(full)\n"
"        for (uint m = 0u; m < R; ++m) {\n"
"            device const packed_float4 *x = (device const packed_float4 *)(a + (ulong)m * p.K);\n"
"            #pragma clang loop unroll(full)\n"
"            for (uint r = 0u; r < NR; ++r) sum[m][r] += (dot(float4(x[0]), u[r][0]) + dot(float4(x[1]), u[r][1])) + (dot(float4(x[2]), u[r][2]) + dot(float4(x[3]), u[r][3]));\n"
"        }\n"
"    }\n"
"    #pragma clang loop unroll(full)\n"
"    for (uint m = 0u; m < R; ++m) for (uint r = 0u; r < NR; ++r) {\n"
"        float t = sum[m][r];\n"
"        t += simd_shuffle_down(t, 8); t += simd_shuffle_down(t, 4); t += simd_shuffle_down(t, 2); t += simd_shuffle_down(t, 1);\n"
"        if (lane == 0u && m0 + m < p.M && n0 + r < p.N) C[(ulong)(m0 + m) * p.N + n0 + r] = t;\n"
"    }\n"
"}\n"
"template <uint R>\n"
"kernel void phase_q6_k_rows(\n"
"    device const float *A [[buffer(0)]], device const uchar *W [[buffer(1)]], device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]], uint2 tid2 [[thread_position_in_threadgroup]]) {\n"
"    const uint lane = tid2.x, n0 = (tgid.x * 2u + tid2.y) * 2u;\n"
"    if (n0 >= p.N) return;\n"
"    const uint side = lane >> 4, row = (lane >> 3) & 1u, c = (lane & 7u) * 4u;\n"
"    const uint low = side * 64u + row * 32u + c, top = 128u + side * 32u + c, sc = 192u + side * 8u + row * 2u + (c >> 4);\n"
"    device const packed_float4 *a = (device const packed_float4 *)(A + side * 128u + row * 32u + c);\n"
"    device const uchar *w = W + (ulong)n0 * p.row_bytes;\n"
"    const uint next = n0 + 1u < p.N ? p.row_bytes : 0u;\n"
"    const uint m0 = tgid.y * R;\n"
"    if (m0 >= p.M) return;\n"
"    a = (device const packed_float4 *)((device const float *)a + (ulong)m0 * p.K);\n"
"    float2 sum[R];\n"
"    #pragma clang loop unroll(full)\n"
"    for (uint m = 0u; m < R; ++m) sum[m] = 0.0f;\n"
"    for (uint b = 0u; b < p.n_blocks; ++b, a += 64, w += 210) {\n"
"        float4 w0[2], w1[2]; float d[2], s0[2], s1[2];\n"
"        #pragma clang loop unroll(full)\n"
"        for (uint r = 0u; r < 2u; ++r) {\n"
"            device const uchar *k = w + r * next;\n"
"            const uint q = as_type<uint>(uchar4(*(device const packed_uchar4 *)(k + low))), t = as_type<uint>(uchar4(*(device const packed_uchar4 *)(k + top))) >> (row * 2u);\n"
"            w0[r] = float4(as_type<uchar4>((q & 0x0F0F0F0Fu) | ((t & 0x03030303u) << 4))) - 32.0f;\n"
"            w1[r] = float4(as_type<uchar4>(((q >> 4) & 0x0F0F0F0Fu) | (t & 0x30303030u))) - 32.0f;\n"
"            d[r] = phase_u16_le_to_f32(k[208], k[209]);\n"
"            s0[r] = float(as_type<char>(k[sc])); s1[r] = float(as_type<char>(k[sc + 4u]));\n"
"        }\n"
"        #pragma clang loop unroll(full)\n"
"        for (uint m = 0u; m < R; ++m) {\n"
"            device const packed_float4 *am = (device const packed_float4 *)((device const float *)a + (ulong)m * p.K);\n"
"            const float4 x0 = float4(am[0]), x1 = float4(am[16]);\n"
"            #pragma clang loop unroll(full)\n"
"            for (uint r = 0u; r < 2u; ++r) sum[m][r] = fma(d[r], fma(s0[r], dot(x0, w0[r]), s1[r] * dot(x1, w1[r])), sum[m][r]);\n"
"        }\n"
"    }\n"
"    #pragma clang loop unroll(full)\n"
"    for (uint m = 0u; m < R; ++m) {\n"
"        const float2 t = simd_sum(sum[m]);\n"
"        if (lane == 0u && m0 + m < p.M) {\n"
"            C[(ulong)(m0 + m) * p.N + n0] = t.x;\n"
"            if (n0 + 1u < p.N) C[(ulong)(m0 + m) * p.N + n0 + 1u] = t.y;\n"
"        }\n"
"    }\n"
"}\n"
"template [[host_name(\"matmul_q4_k_f32\")]] kernel void phase_q4_k_rows<1u, 1u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q4_k_1_nr2\")]] kernel void phase_q4_k_rows<1u, 2u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q4_k_1_nr4\")]] kernel void phase_q4_k_rows<1u, 4u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template <uint NR>\n"
"kernel void phase_q6_k_1_nr(\n"
"    device const float *A [[buffer(0)]], device const uchar *W [[buffer(1)]], device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]], uint2 tid2 [[thread_position_in_threadgroup]]) {\n"
"    const uint lane = tid2.x, n0 = (tgid.x * 2u + tid2.y) * NR;\n"
"    if (n0 >= p.N) return;\n"
"    const uint side = lane >> 4, row = (lane >> 3) & 1u, c = (lane & 7u) * 4u;\n"
"    const uint low = side * 64u + row * 32u + c, top = 128u + side * 32u + c, sc = 192u + side * 8u + row * 2u + (c >> 4);\n"
"    device const packed_float4 *a = (device const packed_float4 *)(A + side * 128u + row * 32u + c);\n"
"    float sum[NR];\n"
"    #pragma clang loop unroll(full)\n"
"    for (uint r = 0u; r < NR; ++r) sum[r] = 0.0f;\n"
"    device const uchar *w[NR];\n"
"    #pragma clang loop unroll(full)\n"
"    for (uint r = 0u; r < NR; ++r) w[r] = W + (ulong)min(n0 + r, p.N - 1u) * p.row_bytes;\n"
"    for (uint b = 0u; b < p.n_blocks; ++b, a += 64) {\n"
"        const float4 x0 = float4(a[0]), x1 = float4(a[16]);\n"
"        #pragma clang loop unroll(full)\n"
"        for (uint r = 0u; r < NR; ++r) {\n"
"            device const uchar *k = w[r] + (ulong)b * 210ul;\n"
"            const uint q = as_type<uint>(uchar4(*(device const packed_uchar4 *)(k + low))), t = as_type<uint>(uchar4(*(device const packed_uchar4 *)(k + top))) >> (row * 2u);\n"
"            const float4 w0 = float4(as_type<uchar4>((q & 0x0F0F0F0Fu) | ((t & 0x03030303u) << 4))) - 32.0f;\n"
"            const float4 w1 = float4(as_type<uchar4>(((q >> 4) & 0x0F0F0F0Fu) | (t & 0x30303030u))) - 32.0f;\n"
"            const float d = phase_u16_le_to_f32(k[208], k[209]);\n"
"            sum[r] += d * (float(as_type<char>(k[sc])) * dot(x0, w0) + float(as_type<char>(k[sc + 4u])) * dot(x1, w1));\n"
"        }\n"
"    }\n"
"    #pragma clang loop unroll(full)\n"
"    for (uint r = 0u; r < NR; ++r) {\n"
"        const float t = simd_sum(sum[r]);\n"
"        if (lane == 0u && n0 + r < p.N) C[n0 + r] = t;\n"
"    }\n"
"}\n"
"template [[host_name(\"phase_q6_k_1_nr4\")]] kernel void phase_q6_k_1_nr<4u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q6_k_1_nr8\")]] kernel void phase_q6_k_1_nr<8u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q4_k_rows_2\")]] kernel void phase_q4_k_rows<2u, 2u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q4_k_rows_3\")]] kernel void phase_q4_k_rows<3u, 2u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q4_k_rows_4\")]] kernel void phase_q4_k_rows<4u, 2u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q4_k_rows_5\")]] kernel void phase_q4_k_rows<5u, 2u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q4_k_rows_6\")]] kernel void phase_q4_k_rows<6u, 2u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q4_k_rows_7\")]] kernel void phase_q4_k_rows<7u, 2u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q4_k_rows_8\")]] kernel void phase_q4_k_rows<8u, 2u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q6_k_rows_2\")]] kernel void phase_q6_k_rows<2u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q6_k_rows_3\")]] kernel void phase_q6_k_rows<3u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q6_k_rows_4\")]] kernel void phase_q6_k_rows<4u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q6_k_rows_5\")]] kernel void phase_q6_k_rows<5u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q6_k_rows_6\")]] kernel void phase_q6_k_rows<6u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q6_k_rows_7\")]] kernel void phase_q6_k_rows<7u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"template [[host_name(\"phase_q6_k_rows_8\")]] kernel void phase_q6_k_rows<8u>(device const float *, device const uchar *, device float *, constant PhaseQBlockMatmulParams &, uint2, uint2);\n"
"\n"
"kernel void matmul_q5_k_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sg = tid2.y;\n"
"    const uint m = tgid.y;\n"
"    const uint n0 = (tgid.x * 2u + sg) * 2u;\n"
"    if (m >= p.M || n0 >= p.N) {\n"
"        return;\n"
"    }\n"
"    const uint ib = lane >> 3;\n"
"    const uint ix = lane & 7u;\n"
"    const ulong a_off = (ulong)m * (ulong)p.K;\n"
"    const ulong w_off0 = (ulong)n0 * (ulong)p.row_bytes;\n"
"    const ulong w_off1 = (ulong)min(n0 + 1u, p.N - 1u) * (ulong)p.row_bytes;\n"
"    float sum0 = 0.0f, sum1 = 0.0f;\n"
"    const bool aligned = ((((ulong)W) & 3ul) == 0ul) && ((((ulong)A) & 15ul) == 0ul);\n"
"    const ulong ix4 = (ulong)ix * 4ul;\n"
"    for (uint b = ib; b < p.n_blocks; b += 4u) {\n"
"        const ulong ab = a_off + (ulong)b * 256ul;\n"
"        float4 a0, a1, a2, a3, a4, a5, a6, a7;\n"
"        if (aligned) {\n"
"            device const float4 *A4 = (device const float4 *)(A + ab);\n"
"            a0 = A4[0u  + ix]; a1 = A4[8u  + ix];\n"
"            a2 = A4[16u + ix]; a3 = A4[24u + ix];\n"
"            a4 = A4[32u + ix]; a5 = A4[40u + ix];\n"
"            a6 = A4[48u + ix]; a7 = A4[56u + ix];\n"
"        } else {\n"
"            a0 = float4(A[ab + 0ul   + ix4], A[ab + 1ul   + ix4], A[ab + 2ul   + ix4], A[ab + 3ul   + ix4]);\n"
"            a1 = float4(A[ab + 32ul  + ix4], A[ab + 33ul  + ix4], A[ab + 34ul  + ix4], A[ab + 35ul  + ix4]);\n"
"            a2 = float4(A[ab + 64ul  + ix4], A[ab + 65ul  + ix4], A[ab + 66ul  + ix4], A[ab + 67ul  + ix4]);\n"
"            a3 = float4(A[ab + 96ul  + ix4], A[ab + 97ul  + ix4], A[ab + 98ul  + ix4], A[ab + 99ul  + ix4]);\n"
"            a4 = float4(A[ab + 128ul + ix4], A[ab + 129ul + ix4], A[ab + 130ul + ix4], A[ab + 131ul + ix4]);\n"
"            a5 = float4(A[ab + 160ul + ix4], A[ab + 161ul + ix4], A[ab + 162ul + ix4], A[ab + 163ul + ix4]);\n"
"            a6 = float4(A[ab + 192ul + ix4], A[ab + 193ul + ix4], A[ab + 194ul + ix4], A[ab + 195ul + ix4]);\n"
"            a7 = float4(A[ab + 224ul + ix4], A[ab + 225ul + ix4], A[ab + 226ul + ix4], A[ab + 227ul + ix4]);\n"
"        }\n"
"        float sa0 = (a0.x + a0.y) + (a0.z + a0.w);\n"
"        float sa1 = (a1.x + a1.y) + (a1.z + a1.w);\n"
"        float sa2 = (a2.x + a2.y) + (a2.z + a2.w);\n"
"        float sa3 = (a3.x + a3.y) + (a3.z + a3.w);\n"
"        float sa4 = (a4.x + a4.y) + (a4.z + a4.w);\n"
"        float sa5 = (a5.x + a5.y) + (a5.z + a5.w);\n"
"        float sa6 = (a6.x + a6.y) + (a6.z + a6.w);\n"
"        float sa7 = (a7.x + a7.y) + (a7.z + a7.w);\n"
"        const ulong b_off = (ulong)b * 176ul;\n"
"        for (uint r = 0u; r < 2u; ++r) {\n"
"            const ulong blk = (r == 0u ? w_off0 : w_off1) + b_off;\n"
"            float d, dmin;\n"
"            uint s0, s1, s2;\n"
"            uchar4 hb, q0, q1, q2, q3;\n"
"            if (aligned) {\n"
"                half2 dd = *((device const half2 *)(W + blk));\n"
"                d = float(dd.x); dmin = float(dd.y);\n"
"                device const uint *scu = (device const uint *)(W + blk + 4ul);\n"
"                s0 = scu[0]; s1 = scu[1]; s2 = scu[2];\n"
"                hb = *((device const uchar4 *)(W + blk + 16ul + ix4));\n"
"                q0 = *((device const uchar4 *)(W + blk + 48ul + ix4));\n"
"                q1 = *((device const uchar4 *)(W + blk + 80ul + ix4));\n"
"                q2 = *((device const uchar4 *)(W + blk + 112ul + ix4));\n"
"                q3 = *((device const uchar4 *)(W + blk + 144ul + ix4));\n"
"            } else {\n"
"                d = phase_u16_le_to_f32(W[blk], W[blk + 1ul]);\n"
"                dmin = phase_u16_le_to_f32(W[blk + 2ul], W[blk + 3ul]);\n"
"                s0 = (uint)W[blk+4ul] | ((uint)W[blk+5ul]<<8) | ((uint)W[blk+6ul]<<16) | ((uint)W[blk+7ul]<<24);\n"
"                s1 = (uint)W[blk+8ul] | ((uint)W[blk+9ul]<<8) | ((uint)W[blk+10ul]<<16) | ((uint)W[blk+11ul]<<24);\n"
"                s2 = (uint)W[blk+12ul] | ((uint)W[blk+13ul]<<8) | ((uint)W[blk+14ul]<<16) | ((uint)W[blk+15ul]<<24);\n"
"                hb = uchar4(W[blk+16ul+ix4], W[blk+17ul+ix4], W[blk+18ul+ix4], W[blk+19ul+ix4]);\n"
"                q0 = uchar4(W[blk+48ul+ix4], W[blk+49ul+ix4], W[blk+50ul+ix4], W[blk+51ul+ix4]);\n"
"                q1 = uchar4(W[blk+80ul+ix4], W[blk+81ul+ix4], W[blk+82ul+ix4], W[blk+83ul+ix4]);\n"
"                q2 = uchar4(W[blk+112ul+ix4], W[blk+113ul+ix4], W[blk+114ul+ix4], W[blk+115ul+ix4]);\n"
"                q3 = uchar4(W[blk+144ul+ix4], W[blk+145ul+ix4], W[blk+146ul+ix4], W[blk+147ul+ix4]);\n"
"            }\n"
"            float acc_d = 0.0f;\n"
"            float acc_m = 0.0f;\n"
"            acc_d = fma(float(s0 & 63u), dot(a0, float4((q0 & 0x0Fu) | ((hb & 1u) << 4))), acc_d);\n"
"            acc_d = fma(float((s0 >> 8) & 63u), dot(a1, float4((q0 >> 4) | ((hb & 2u) << 3))), acc_d);\n"
"            acc_d = fma(float((s0 >> 16) & 63u), dot(a2, float4((q1 & 0x0Fu) | ((hb & 4u) << 2))), acc_d);\n"
"            acc_d = fma(float((s0 >> 24) & 63u), dot(a3, float4((q1 >> 4) | ((hb & 8u) << 1))), acc_d);\n"
"            acc_d = fma(float((s2 & 15u) | (((s0 >> 6) & 3u) << 4)), dot(a4, float4((q2 & 0x0Fu) | (hb & 16u))), acc_d);\n"
"            acc_d = fma(float(((s2 >> 8) & 15u) | (((s0 >> 14) & 3u) << 4)), dot(a5, float4((q2 >> 4) | ((hb & 32u) >> 1))), acc_d);\n"
"            acc_d = fma(float(((s2 >> 16) & 15u) | (((s0 >> 22) & 3u) << 4)), dot(a6, float4((q3 & 0x0Fu) | ((hb & 64u) >> 2))), acc_d);\n"
"            acc_d = fma(float(((s2 >> 24) & 15u) | (((s0 >> 30) & 3u) << 4)), dot(a7, float4((q3 >> 4) | ((hb & 128u) >> 3))), acc_d);\n"
"            acc_m = fma(float(s1 & 63u), sa0, acc_m);\n"
"            acc_m = fma(float((s1 >> 8) & 63u), sa1, acc_m);\n"
"            acc_m = fma(float((s1 >> 16) & 63u), sa2, acc_m);\n"
"            acc_m = fma(float((s1 >> 24) & 63u), sa3, acc_m);\n"
"            acc_m = fma(float(((s2 >> 4) & 15u) | (((s1 >> 6) & 3u) << 4)), sa4, acc_m);\n"
"            acc_m = fma(float(((s2 >> 12) & 15u) | (((s1 >> 14) & 3u) << 4)), sa5, acc_m);\n"
"            acc_m = fma(float(((s2 >> 20) & 15u) | (((s1 >> 22) & 3u) << 4)), sa6, acc_m);\n"
"            acc_m = fma(float(((s2 >> 28) & 15u) | (((s1 >> 30) & 3u) << 4)), sa7, acc_m);\n"
"            if (r == 0u) sum0 = fma(d, acc_d, fma(-dmin, acc_m, sum0));\n"
"            else         sum1 = fma(d, acc_d, fma(-dmin, acc_m, sum1));\n"
"        }\n"
"    }\n"
"    float t0 = simd_sum(sum0);\n"
"    float t1 = simd_sum(sum1);\n"
"    if (lane == 0u) {\n"
"        const ulong co = (ulong)m * (ulong)p.N;\n"
"        C[co + (ulong)n0] = t0;\n"
"        if (n0 + 1u < p.N) C[co + (ulong)(n0 + 1u)] = t1;\n"
"    }\n"
"}\n"
"\n"
"static inline uchar4 phase_load_u4_2b(device const uchar *p, bool aligned2) {\n"
"    if (aligned2) {\n"
"        ushort u0 = *((device const ushort *)p);\n"
"        ushort u1 = *((device const ushort *)(p + 2ul));\n"
"        return uchar4((uchar)(u0 & 0xFFu), (uchar)(u0 >> 8), (uchar)(u1 & 0xFFu), (uchar)(u1 >> 8));\n"
"    }\n"
"    return uchar4(p[0], p[1], p[2], p[3]);\n"
"}\n"
"\n"
"// Two weight rows a simdgroup, one 256 weight block at a time, 8 weights a lane. A block keeps its low four\n"
"// bits as 32 weights with 32 more in the high halves, twice, then the top two bits, four to a byte.\n"
"// Works at any address: checking for odd ones inside the loop cost a quarter of the speed.\n"
"kernel void matmul_q6_k_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint m = tgid.y, n0 = (tgid.x * 2u + tid2.y) * 2u;\n"
"    if (m >= p.M || n0 >= p.N) {\n"
"        return;\n"
"    }\n"
"    const uint side = lane >> 4, row = (lane >> 3) & 1u, c = (lane & 7u) * 4u; // weights c and c + 64 of its row\n"
"    const uint low = side * 64u + row * 32u + c, top = 128u + side * 32u + c, sc = 192u + side * 8u + row * 2u + (c >> 4);\n"
"    device const packed_float4 *a = (device const packed_float4 *)(A + (ulong)m * p.K + side * 128u + row * 32u + c);\n"
"    device const uchar *w = W + (ulong)n0 * p.row_bytes;\n"
"    const uint next = n0 + 1u < p.N ? p.row_bytes : 0u;\n"
"    float2 sum = 0.0f;\n"
"    for (uint b = 0u; b < p.n_blocks; ++b, a += 64, w += 210) {\n"
"        const float4 x0 = float4(a[0]), x1 = float4(a[16]);\n"
"        for (uint r = 0u; r < 2u; ++r) {\n"
"            device const uchar *k = w + r * next;\n"
"            const uint q = as_type<uint>(uchar4(*(device const packed_uchar4 *)(k + low))), t = as_type<uint>(uchar4(*(device const packed_uchar4 *)(k + top))) >> (row * 2u);\n"
"            const float4 w0 = float4(as_type<uchar4>((q & 0x0F0F0F0Fu) | ((t & 0x03030303u) << 4))) - 32.0f;\n"
"            const float4 w1 = float4(as_type<uchar4>(((q >> 4) & 0x0F0F0F0Fu) | (t & 0x30303030u))) - 32.0f;\n"
"            const float d = phase_u16_le_to_f32(k[208], k[209]);\n"
"            sum[r] += d * (float(as_type<char>(k[sc])) * dot(x0, w0) + float(as_type<char>(k[sc + 4u])) * dot(x1, w1));\n"
"        }\n"
"    }\n"
"    sum = simd_sum(sum);\n"
"    if (lane == 0u) {\n"
"        C[(ulong)m * p.N + n0] = sum.x;\n"
"        if (n0 + 1u < p.N) C[(ulong)m * p.N + n0 + 1u] = sum.y;\n"
"    }\n"
"}\n"
"\n""kernel void matmul_q4_k_mtiled_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid.x;\n"
"    const uint sg = tid.y;\n"
"    const uint lin = sg * 32u + lane;\n"
"    const uint n = tgid.x * 8u + sg;\n"
"    const uint m0 = tgid.y * 8u;\n"
"    const uint m_cnt = (m0 < p.M) ? min(8u, p.M - m0) : 0u;\n"
"    const bool valid_n = (n < p.N);\n"
"    const ulong w_off = valid_n ? ((ulong)n * (ulong)p.row_bytes) : 0ul;\n"
"    const ulong K_ul = (ulong)p.K;\n"
"    const ulong N_ul = (ulong)p.N;\n"
"    const uint r0 = lin >> 6;\n"
"    const uint c0 = lin & 63u;\n"
"    const uint r1 = r0 + 4u;\n"
"    const ulong ar0 = (r0 < m_cnt) ? ((ulong)(m0 + r0) * K_ul) : 0ul;\n"
"    const ulong ar1 = (r1 < m_cnt) ? ((ulong)(m0 + r1) * K_ul) : 0ul;\n"
"    threadgroup float A_tile[8][65];\n"
"    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"    float s4 = 0.0f, s5 = 0.0f, s6 = 0.0f, s7 = 0.0f;\n"
"    for (uint b = 0u; b < p.n_blocks; ++b) {\n"
"        const ulong blk = w_off + (ulong)b * 144ul;\n"
"        float d = 0.0f, dmin = 0.0f;\n"
"        device const uchar *scales = W + blk + 4ul;\n"
"        if (valid_n) {\n"
"            d = phase_u16_le_to_f32(W[blk], W[blk + 1ul]);\n"
"            dmin = phase_u16_le_to_f32(W[blk + 2ul], W[blk + 3ul]);\n"
"        }\n"
"        const ulong b_off = (ulong)b * 256ul;\n"
"        for (uint g = 0u; g < 4u; ++g) {\n"
"            const ulong g_off = b_off + (ulong)g * 64ul + (ulong)c0;\n"
"            A_tile[r0][c0] = (r0 < m_cnt) ? A[ar0 + g_off] : 0.0f;\n"
"            A_tile[r1][c0] = (r1 < m_cnt) ? A[ar1 + g_off] : 0.0f;\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            if (valid_n) {\n"
"                uint sc0 = 0u, mn0 = 0u, sc1 = 0u, mn1 = 0u;\n"
"                phase_qk_scale_min(2u * g, scales, sc0, mn0);\n"
"                phase_qk_scale_min(2u * g + 1u, scales, sc1, mn1);\n"
"                float d1 = d * float(sc0);\n"
"                float m1_f = dmin * float(mn0);\n"
"                float d2 = d * float(sc1);\n"
"                float m2_f = dmin * float(mn1);\n"
"                uchar qb = W[blk + 16ul + (ulong)g * 32ul + (ulong)lane];\n"
"                float w0 = d1 * float(qb & 0x0Fu) - m1_f;\n"
"                float w1 = d2 * float(qb >> 4) - m2_f;\n"
"                const uint l1 = lane + 32u;\n"
"                s0 = fma(A_tile[0][lane], w0, s0); s0 = fma(A_tile[0][l1], w1, s0);\n"
"                s1 = fma(A_tile[1][lane], w0, s1); s1 = fma(A_tile[1][l1], w1, s1);\n"
"                s2 = fma(A_tile[2][lane], w0, s2); s2 = fma(A_tile[2][l1], w1, s2);\n"
"                s3 = fma(A_tile[3][lane], w0, s3); s3 = fma(A_tile[3][l1], w1, s3);\n"
"                s4 = fma(A_tile[4][lane], w0, s4); s4 = fma(A_tile[4][l1], w1, s4);\n"
"                s5 = fma(A_tile[5][lane], w0, s5); s5 = fma(A_tile[5][l1], w1, s5);\n"
"                s6 = fma(A_tile[6][lane], w0, s6); s6 = fma(A_tile[6][l1], w1, s6);\n"
"                s7 = fma(A_tile[7][lane], w0, s7); s7 = fma(A_tile[7][l1], w1, s7);\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        }\n"
"    }\n"
"    if (valid_n && m_cnt > 0u) {\n"
"        float t0 = simd_sum(s0), t1 = simd_sum(s1), t2 = simd_sum(s2), t3 = simd_sum(s3);\n"
"        float t4 = simd_sum(s4), t5 = simd_sum(s5), t6 = simd_sum(s6), t7 = simd_sum(s7);\n"
"        if (lane == 0u) {\n"
"            if (m_cnt > 0u) C[(ulong)(m0 + 0u) * N_ul + (ulong)n] = t0;\n"
"            if (m_cnt > 1u) C[(ulong)(m0 + 1u) * N_ul + (ulong)n] = t1;\n"
"            if (m_cnt > 2u) C[(ulong)(m0 + 2u) * N_ul + (ulong)n] = t2;\n"
"            if (m_cnt > 3u) C[(ulong)(m0 + 3u) * N_ul + (ulong)n] = t3;\n"
"            if (m_cnt > 4u) C[(ulong)(m0 + 4u) * N_ul + (ulong)n] = t4;\n"
"            if (m_cnt > 5u) C[(ulong)(m0 + 5u) * N_ul + (ulong)n] = t5;\n"
"            if (m_cnt > 6u) C[(ulong)(m0 + 6u) * N_ul + (ulong)n] = t6;\n"
"            if (m_cnt > 7u) C[(ulong)(m0 + 7u) * N_ul + (ulong)n] = t7;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_q5_k_mtiled_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid.x;\n"
"    const uint sg = tid.y;\n"
"    const uint lin = sg * 32u + lane;\n"
"    const uint n = tgid.x * 8u + sg;\n"
"    const uint m0 = tgid.y * 8u;\n"
"    const uint m_cnt = (m0 < p.M) ? min(8u, p.M - m0) : 0u;\n"
"    const bool valid_n = (n < p.N);\n"
"    const ulong w_off = valid_n ? ((ulong)n * (ulong)p.row_bytes) : 0ul;\n"
"    const ulong K_ul = (ulong)p.K;\n"
"    const ulong N_ul = (ulong)p.N;\n"
"    const uint r0 = lin >> 6;\n"
"    const uint c0 = lin & 63u;\n"
"    const uint r1 = r0 + 4u;\n"
"    const ulong ar0 = (r0 < m_cnt) ? ((ulong)(m0 + r0) * K_ul) : 0ul;\n"
"    const ulong ar1 = (r1 < m_cnt) ? ((ulong)(m0 + r1) * K_ul) : 0ul;\n"
"    threadgroup float A_tile[8][65];\n"
"    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"    float s4 = 0.0f, s5 = 0.0f, s6 = 0.0f, s7 = 0.0f;\n"
"    for (uint b = 0u; b < p.n_blocks; ++b) {\n"
"        const ulong blk = w_off + (ulong)b * 176ul;\n"
"        float d = 0.0f, dmin = 0.0f;\n"
"        uchar hb = 0u;\n"
"        device const uchar *scales = W + blk + 4ul;\n"
"        if (valid_n) {\n"
"            d = phase_u16_le_to_f32(W[blk], W[blk + 1ul]);\n"
"            dmin = phase_u16_le_to_f32(W[blk + 2ul], W[blk + 3ul]);\n"
"            hb = W[blk + 16ul + (ulong)lane];\n"
"        }\n"
"        const ulong b_off = (ulong)b * 256ul;\n"
"        uint u1 = 1u;\n"
"        uint u2 = 2u;\n"
"        for (uint g = 0u; g < 4u; ++g) {\n"
"            const ulong g_off = b_off + (ulong)g * 64ul + (ulong)c0;\n"
"            A_tile[r0][c0] = (r0 < m_cnt) ? A[ar0 + g_off] : 0.0f;\n"
"            A_tile[r1][c0] = (r1 < m_cnt) ? A[ar1 + g_off] : 0.0f;\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            if (valid_n) {\n"
"                uint sc0 = 0u, mn0 = 0u, sc1 = 0u, mn1 = 0u;\n"
"                phase_qk_scale_min(2u * g, scales, sc0, mn0);\n"
"                phase_qk_scale_min(2u * g + 1u, scales, sc1, mn1);\n"
"                float d1 = d * float(sc0);\n"
"                float m1_f = dmin * float(mn0);\n"
"                float d2 = d * float(sc1);\n"
"                float m2_f = dmin * float(mn1);\n"
"                uchar qb = W[blk + 48ul + (ulong)g * 32ul + (ulong)lane];\n"
"                uint hi0 = ((hb & u1) != 0u) ? 16u : 0u;\n"
"                uint hi1 = ((hb & u2) != 0u) ? 16u : 0u;\n"
"                float w0 = d1 * float((uint)(qb & 0x0Fu) + hi0) - m1_f;\n"
"                float w1 = d2 * float((uint)(qb >> 4) + hi1) - m2_f;\n"
"                const uint l1 = lane + 32u;\n"
"                s0 = fma(A_tile[0][lane], w0, s0); s0 = fma(A_tile[0][l1], w1, s0);\n"
"                s1 = fma(A_tile[1][lane], w0, s1); s1 = fma(A_tile[1][l1], w1, s1);\n"
"                s2 = fma(A_tile[2][lane], w0, s2); s2 = fma(A_tile[2][l1], w1, s2);\n"
"                s3 = fma(A_tile[3][lane], w0, s3); s3 = fma(A_tile[3][l1], w1, s3);\n"
"                s4 = fma(A_tile[4][lane], w0, s4); s4 = fma(A_tile[4][l1], w1, s4);\n"
"                s5 = fma(A_tile[5][lane], w0, s5); s5 = fma(A_tile[5][l1], w1, s5);\n"
"                s6 = fma(A_tile[6][lane], w0, s6); s6 = fma(A_tile[6][l1], w1, s6);\n"
"                s7 = fma(A_tile[7][lane], w0, s7); s7 = fma(A_tile[7][l1], w1, s7);\n"
"                u1 <<= 2u;\n"
"                u2 <<= 2u;\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        }\n"
"    }\n"
"    if (valid_n && m_cnt > 0u) {\n"
"        float t0 = simd_sum(s0), t1 = simd_sum(s1), t2 = simd_sum(s2), t3 = simd_sum(s3);\n"
"        float t4 = simd_sum(s4), t5 = simd_sum(s5), t6 = simd_sum(s6), t7 = simd_sum(s7);\n"
"        if (lane == 0u) {\n"
"            if (m_cnt > 0u) C[(ulong)(m0 + 0u) * N_ul + (ulong)n] = t0;\n"
"            if (m_cnt > 1u) C[(ulong)(m0 + 1u) * N_ul + (ulong)n] = t1;\n"
"            if (m_cnt > 2u) C[(ulong)(m0 + 2u) * N_ul + (ulong)n] = t2;\n"
"            if (m_cnt > 3u) C[(ulong)(m0 + 3u) * N_ul + (ulong)n] = t3;\n"
"            if (m_cnt > 4u) C[(ulong)(m0 + 4u) * N_ul + (ulong)n] = t4;\n"
"            if (m_cnt > 5u) C[(ulong)(m0 + 5u) * N_ul + (ulong)n] = t5;\n"
"            if (m_cnt > 6u) C[(ulong)(m0 + 6u) * N_ul + (ulong)n] = t6;\n"
"            if (m_cnt > 7u) C[(ulong)(m0 + 7u) * N_ul + (ulong)n] = t7;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_q6_k_mtiled_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid.x;\n"
"    const uint sg = tid.y;\n"
"    const uint lin = sg * 32u + lane;\n"
"    const uint n = tgid.x * 8u + sg;\n"
"    const uint m0 = tgid.y * 8u;\n"
"    const uint m_cnt = (m0 < p.M) ? min(8u, p.M - m0) : 0u;\n"
"    const bool valid_n = (n < p.N);\n"
"    const ulong w_off = valid_n ? ((ulong)n * (ulong)p.row_bytes) : 0ul;\n"
"    const ulong K_ul = (ulong)p.K;\n"
"    const ulong N_ul = (ulong)p.N;\n"
"    const uint is = lane >> 4;\n"
"    const uint r0 = lin >> 7;\n"
"    const uint c0 = lin & 127u;\n"
"    const uint r1 = r0 + 2u;\n"
"    const uint r2 = r0 + 4u;\n"
"    const uint r3 = r0 + 6u;\n"
"    const ulong ar0 = (r0 < m_cnt) ? ((ulong)(m0 + r0) * K_ul) : 0ul;\n"
"    const ulong ar1 = (r1 < m_cnt) ? ((ulong)(m0 + r1) * K_ul) : 0ul;\n"
"    const ulong ar2 = (r2 < m_cnt) ? ((ulong)(m0 + r2) * K_ul) : 0ul;\n"
"    const ulong ar3 = (r3 < m_cnt) ? ((ulong)(m0 + r3) * K_ul) : 0ul;\n"
"    threadgroup float A_tile[8][129];\n"
"    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"    float s4 = 0.0f, s5 = 0.0f, s6 = 0.0f, s7 = 0.0f;\n"
"    for (uint b = 0u; b < p.n_blocks; ++b) {\n"
"        const ulong blk = w_off + (ulong)b * 210ul;\n"
"        float d = valid_n ? phase_u16_le_to_f32(W[blk + 208ul], W[blk + 209ul]) : 0.0f;\n"
"        const ulong b_off = (ulong)b * 256ul;\n"
"        for (uint h = 0u; h < 2u; ++h) {\n"
"            const ulong h_off = b_off + (ulong)h * 128ul + (ulong)c0;\n"
"            A_tile[r0][c0] = (r0 < m_cnt) ? A[ar0 + h_off] : 0.0f;\n"
"            A_tile[r1][c0] = (r1 < m_cnt) ? A[ar1 + h_off] : 0.0f;\n"
"            A_tile[r2][c0] = (r2 < m_cnt) ? A[ar2 + h_off] : 0.0f;\n"
"            A_tile[r3][c0] = (r3 < m_cnt) ? A[ar3 + h_off] : 0.0f;\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            if (valid_n) {\n"
"                const ulong ql_b = blk + (ulong)h * 64ul;\n"
"                const ulong qh_b = blk + 128ul + (ulong)h * 32ul;\n"
"                const ulong sc_b = blk + 192ul + (ulong)h * 8ul;\n"
"                uchar ql0 = W[ql_b + (ulong)lane];\n"
"                uchar ql1 = W[ql_b + 32ul + (ulong)lane];\n"
"                uchar qhv = W[qh_b + (ulong)lane];\n"
"                int q1 = (int)((uint)(ql0 & 0x0Fu) | ((uint)(qhv & 0x03u) << 4)) - 32;\n"
"                int q2 = (int)((uint)(ql1 & 0x0Fu) | ((uint)((qhv >> 2) & 0x03u) << 4)) - 32;\n"
"                int q3 = (int)((uint)(ql0 >> 4) | ((uint)((qhv >> 4) & 0x03u) << 4)) - 32;\n"
"                int q4 = (int)((uint)(ql1 >> 4) | ((uint)((qhv >> 6) & 0x03u) << 4)) - 32;\n"
"                float w1 = d * (float(as_type<char>(W[sc_b + (ulong)is])) * float(q1));\n"
"                float w2 = d * (float(as_type<char>(W[sc_b + (ulong)(is + 2u)])) * float(q2));\n"
"                float w3 = d * (float(as_type<char>(W[sc_b + (ulong)(is + 4u)])) * float(q3));\n"
"                float w4 = d * (float(as_type<char>(W[sc_b + (ulong)(is + 6u)])) * float(q4));\n"
"                const uint l1 = lane + 32u;\n"
"                const uint l2 = lane + 64u;\n"
"                const uint l3 = lane + 96u;\n"
"                s0 = fma(A_tile[0][lane], w1, s0); s0 = fma(A_tile[0][l1], w2, s0); s0 = fma(A_tile[0][l2], w3, s0); s0 = fma(A_tile[0][l3], w4, s0);\n"
"                s1 = fma(A_tile[1][lane], w1, s1); s1 = fma(A_tile[1][l1], w2, s1); s1 = fma(A_tile[1][l2], w3, s1); s1 = fma(A_tile[1][l3], w4, s1);\n"
"                s2 = fma(A_tile[2][lane], w1, s2); s2 = fma(A_tile[2][l1], w2, s2); s2 = fma(A_tile[2][l2], w3, s2); s2 = fma(A_tile[2][l3], w4, s2);\n"
"                s3 = fma(A_tile[3][lane], w1, s3); s3 = fma(A_tile[3][l1], w2, s3); s3 = fma(A_tile[3][l2], w3, s3); s3 = fma(A_tile[3][l3], w4, s3);\n"
"                s4 = fma(A_tile[4][lane], w1, s4); s4 = fma(A_tile[4][l1], w2, s4); s4 = fma(A_tile[4][l2], w3, s4); s4 = fma(A_tile[4][l3], w4, s4);\n"
"                s5 = fma(A_tile[5][lane], w1, s5); s5 = fma(A_tile[5][l1], w2, s5); s5 = fma(A_tile[5][l2], w3, s5); s5 = fma(A_tile[5][l3], w4, s5);\n"
"                s6 = fma(A_tile[6][lane], w1, s6); s6 = fma(A_tile[6][l1], w2, s6); s6 = fma(A_tile[6][l2], w3, s6); s6 = fma(A_tile[6][l3], w4, s6);\n"
"                s7 = fma(A_tile[7][lane], w1, s7); s7 = fma(A_tile[7][l1], w2, s7); s7 = fma(A_tile[7][l2], w3, s7); s7 = fma(A_tile[7][l3], w4, s7);\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        }\n"
"    }\n"
"    if (valid_n && m_cnt > 0u) {\n"
"        float t0 = simd_sum(s0), t1 = simd_sum(s1), t2 = simd_sum(s2), t3 = simd_sum(s3);\n"
"        float t4 = simd_sum(s4), t5 = simd_sum(s5), t6 = simd_sum(s6), t7 = simd_sum(s7);\n"
"        if (lane == 0u) {\n"
"            if (m_cnt > 0u) C[(ulong)(m0 + 0u) * N_ul + (ulong)n] = t0;\n"
"            if (m_cnt > 1u) C[(ulong)(m0 + 1u) * N_ul + (ulong)n] = t1;\n"
"            if (m_cnt > 2u) C[(ulong)(m0 + 2u) * N_ul + (ulong)n] = t2;\n"
"            if (m_cnt > 3u) C[(ulong)(m0 + 3u) * N_ul + (ulong)n] = t3;\n"
"            if (m_cnt > 4u) C[(ulong)(m0 + 4u) * N_ul + (ulong)n] = t4;\n"
"            if (m_cnt > 5u) C[(ulong)(m0 + 5u) * N_ul + (ulong)n] = t5;\n"
"            if (m_cnt > 6u) C[(ulong)(m0 + 6u) * N_ul + (ulong)n] = t6;\n"
"            if (m_cnt > 7u) C[(ulong)(m0 + 7u) * N_ul + (ulong)n] = t7;\n"
"        }\n"
"    }\n"
"}\n"
"\n""static inline void phase_sg32_load_a64(\n"
"    device const float *A,\n"
"    threadgroup float As[32][68],\n"
"    ulong M,\n"
"    ulong K,\n"
"    ulong row0,\n"
"    ulong k_base,\n"
"    uint tid,\n"
"    bool aligned_a\n"
") {\n"
"    const uint ar = tid >> 4;\n"
"    const uint ac = (tid & 15u) << 2;\n"
"    for (uint s = 0u; s < 32u; s += 8u) {\n"
"        const uint r = ar + s;\n"
"        const ulong gr = row0 + (ulong)r;\n"
"        if (gr < M) {\n"
"            const ulong off = gr * K + k_base + (ulong)ac;\n"
"            if (aligned_a) {\n"
"                float4 v = *(device const float4 *)(A + off);\n"
"                As[r][ac + 0u] = v.x;\n"
"                As[r][ac + 1u] = v.y;\n"
"                As[r][ac + 2u] = v.z;\n"
"                As[r][ac + 3u] = v.w;\n"
"            } else {\n"
"                As[r][ac + 0u] = A[off + 0ul];\n"
"                As[r][ac + 1u] = A[off + 1ul];\n"
"                As[r][ac + 2u] = A[off + 2ul];\n"
"                As[r][ac + 3u] = A[off + 3ul];\n"
"            }\n"
"        } else {\n"
"            As[r][ac + 0u] = 0.0f;\n"
"            As[r][ac + 1u] = 0.0f;\n"
"            As[r][ac + 2u] = 0.0f;\n"
"            As[r][ac + 3u] = 0.0f;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_q4_k_sg32_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sgid = tid2.y;\n"
"    const uint tid = sgid * 32u + lane;\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    const bool aligned_a = ((((ulong)A) & 15ul) == 0ul);\n"
"    threadgroup float As[32][68];\n"
"    threadgroup float Ws[32][68];\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    for (uint b = 0u; b < p.n_blocks; ++b) {\n"
"        float d_arr[8], dmin_arr[8];\n"
"        ulong blk_arr[8];\n"
"        for (uint i = 0u; i < 8u; ++i) {\n"
"            const uint wr = sgid + i * 4u;\n"
"            const ulong gn = col0 + (ulong)wr;\n"
"            if (gn < N) {\n"
"                const ulong blk = gn * (ulong)p.row_bytes + (ulong)b * 144ul;\n"
"                blk_arr[i] = blk;\n"
"                d_arr[i] = phase_u16_le_to_f32(W[blk], W[blk + 1ul]);\n"
"                dmin_arr[i] = phase_u16_le_to_f32(W[blk + 2ul], W[blk + 3ul]);\n"
"            } else {\n"
"                blk_arr[i] = 0ul;\n"
"                d_arr[i] = 0.0f;\n"
"                dmin_arr[i] = 0.0f;\n"
"            }\n"
"        }\n"
"        const ulong b_off = (ulong)b * 256ul;\n"
"        for (uint g = 0u; g < 4u; ++g) {\n"
"            phase_sg32_load_a64(A, As, M, K, row0, b_off + (ulong)g * 64ul, tid, aligned_a);\n"
"            for (uint i = 0u; i < 8u; ++i) {\n"
"                const uint wr = sgid + i * 4u;\n"
"                const ulong gn = col0 + (ulong)wr;\n"
"                if (gn < N) {\n"
"                    const ulong blk = blk_arr[i];\n"
"                    device const uchar *scales = W + blk + 4ul;\n"
"                    uint sc0 = 0u, mn0 = 0u, sc1 = 0u, mn1 = 0u;\n"
"                    phase_qk_scale_min(2u * g, scales, sc0, mn0);\n"
"                    phase_qk_scale_min(2u * g + 1u, scales, sc1, mn1);\n"
"                    float d1 = d_arr[i] * float(sc0);\n"
"                    float m1_f = dmin_arr[i] * float(mn0);\n"
"                    float d2 = d_arr[i] * float(sc1);\n"
"                    float m2_f = dmin_arr[i] * float(mn1);\n"
"                    uchar qb = W[blk + 16ul + (ulong)g * 32ul + (ulong)lane];\n"
"                    Ws[wr][lane] = d1 * float(qb & 0x0Fu) - m1_f;\n"
"                    Ws[wr][lane + 32u] = d2 * float(qb >> 4) - m2_f;\n"
"                } else {\n"
"                    Ws[wr][lane] = 0.0f;\n"
"                    Ws[wr][lane + 32u] = 0.0f;\n"
"                }\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            for (uint ks = 0u; ks < 64u; ks += 8u) {\n"
"                simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"                simdgroup_load(ma0, &As[sg_r + 0u][ks], 68);\n"
"                simdgroup_load(ma1, &As[sg_r + 8u][ks], 68);\n"
"                simdgroup_load(mb0, &Ws[sg_c + 0u][ks], 68, ulong2(0), true);\n"
"                simdgroup_load(mb1, &Ws[sg_c + 8u][ks], 68, ulong2(0), true);\n"
"                simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"                simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"                simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"                simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        }\n"
"    }\n"
"    if (row0 + 32ul <= M && col0 + 32ul <= N) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = &As[0][0];\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                C[gr * N + gc] = C_tg[idx];\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_q5_k_sg32_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sgid = tid2.y;\n"
"    const uint tid = sgid * 32u + lane;\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    const bool aligned_a = ((((ulong)A) & 15ul) == 0ul);\n"
"    threadgroup float As[32][68];\n"
"    threadgroup float Ws[32][68];\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    for (uint b = 0u; b < p.n_blocks; ++b) {\n"
"        float d_arr[8], dmin_arr[8];\n"
"        uchar hb_arr[8];\n"
"        ulong blk_arr[8];\n"
"        for (uint i = 0u; i < 8u; ++i) {\n"
"            const uint wr = sgid + i * 4u;\n"
"            const ulong gn = col0 + (ulong)wr;\n"
"            if (gn < N) {\n"
"                const ulong blk = gn * (ulong)p.row_bytes + (ulong)b * 176ul;\n"
"                blk_arr[i] = blk;\n"
"                d_arr[i] = phase_u16_le_to_f32(W[blk], W[blk + 1ul]);\n"
"                dmin_arr[i] = phase_u16_le_to_f32(W[blk + 2ul], W[blk + 3ul]);\n"
"                hb_arr[i] = W[blk + 16ul + (ulong)lane];\n"
"            } else {\n"
"                blk_arr[i] = 0ul;\n"
"                d_arr[i] = 0.0f;\n"
"                dmin_arr[i] = 0.0f;\n"
"                hb_arr[i] = 0u;\n"
"            }\n"
"        }\n"
"        const ulong b_off = (ulong)b * 256ul;\n"
"        uint u1 = 1u;\n"
"        uint u2 = 2u;\n"
"        for (uint g = 0u; g < 4u; ++g) {\n"
"            phase_sg32_load_a64(A, As, M, K, row0, b_off + (ulong)g * 64ul, tid, aligned_a);\n"
"            for (uint i = 0u; i < 8u; ++i) {\n"
"                const uint wr = sgid + i * 4u;\n"
"                const ulong gn = col0 + (ulong)wr;\n"
"                if (gn < N) {\n"
"                    const ulong blk = blk_arr[i];\n"
"                    device const uchar *scales = W + blk + 4ul;\n"
"                    uint sc0 = 0u, mn0 = 0u, sc1 = 0u, mn1 = 0u;\n"
"                    phase_qk_scale_min(2u * g, scales, sc0, mn0);\n"
"                    phase_qk_scale_min(2u * g + 1u, scales, sc1, mn1);\n"
"                    float d1 = d_arr[i] * float(sc0);\n"
"                    float m1_f = dmin_arr[i] * float(mn0);\n"
"                    float d2 = d_arr[i] * float(sc1);\n"
"                    float m2_f = dmin_arr[i] * float(mn1);\n"
"                    uchar qb = W[blk + 48ul + (ulong)g * 32ul + (ulong)lane];\n"
"                    uchar hb = hb_arr[i];\n"
"                    uint hi0 = ((hb & u1) != 0u) ? 16u : 0u;\n"
"                    uint hi1 = ((hb & u2) != 0u) ? 16u : 0u;\n"
"                    Ws[wr][lane] = d1 * float((uint)(qb & 0x0Fu) + hi0) - m1_f;\n"
"                    Ws[wr][lane + 32u] = d2 * float((uint)(qb >> 4) + hi1) - m2_f;\n"
"                } else {\n"
"                    Ws[wr][lane] = 0.0f;\n"
"                    Ws[wr][lane + 32u] = 0.0f;\n"
"                }\n"
"            }\n"
"            u1 <<= 2u;\n"
"            u2 <<= 2u;\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            for (uint ks = 0u; ks < 64u; ks += 8u) {\n"
"                simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"                simdgroup_load(ma0, &As[sg_r + 0u][ks], 68);\n"
"                simdgroup_load(ma1, &As[sg_r + 8u][ks], 68);\n"
"                simdgroup_load(mb0, &Ws[sg_c + 0u][ks], 68, ulong2(0), true);\n"
"                simdgroup_load(mb1, &Ws[sg_c + 8u][ks], 68, ulong2(0), true);\n"
"                simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"                simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"                simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"                simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"            }\n"
"            threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        }\n"
"    }\n"
"    if (row0 + 32ul <= M && col0 + 32ul <= N) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = &As[0][0];\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                C[gr * N + gc] = C_tg[idx];\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"kernel void matmul_q6_k_sg32_f32(\n"
"    device const float *A [[buffer(0)]],\n"
"    device const uchar *W [[buffer(1)]],\n"
"    device float *C [[buffer(2)]],\n"
"    constant PhaseQBlockMatmulParams &p [[buffer(3)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint2 tid2 [[thread_position_in_threadgroup]]\n"
") {\n"
"    const uint lane = tid2.x;\n"
"    const uint sgid = tid2.y;\n"
"    const uint tid = sgid * 32u + lane;\n"
"    const ulong M = (ulong)p.M;\n"
"    const ulong N = (ulong)p.N;\n"
"    const ulong K = (ulong)p.K;\n"
"    const ulong row0 = (ulong)tgid.y * 32ul;\n"
"    const ulong col0 = (ulong)tgid.x * 32ul;\n"
"    if (row0 >= M || col0 >= N) {\n"
"        return;\n"
"    }\n"
"    const uint sg_r = (sgid >> 1) * 16u;\n"
"    const uint sg_c = (sgid & 1u) * 16u;\n"
"    const uint is = lane >> 4;\n"
"    const bool aligned_a = ((((ulong)A) & 15ul) == 0ul);\n"
"    threadgroup float As[32][68];\n"
"    threadgroup float Ws[32][68];\n"
"    simdgroup_float8x8 acc[2][2];\n"
"    acc[0][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[0][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][0] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    acc[1][1] = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);\n"
"    for (uint b = 0u; b < p.n_blocks; ++b) {\n"
"        float d_arr[8];\n"
"        ulong blk_arr[8];\n"
"        for (uint i = 0u; i < 8u; ++i) {\n"
"            const uint wr = sgid + i * 4u;\n"
"            const ulong gn = col0 + (ulong)wr;\n"
"            if (gn < N) {\n"
"                const ulong blk = gn * (ulong)p.row_bytes + (ulong)b * 210ul;\n"
"                blk_arr[i] = blk;\n"
"                d_arr[i] = phase_u16_le_to_f32(W[blk + 208ul], W[blk + 209ul]);\n"
"            } else {\n"
"                blk_arr[i] = 0ul;\n"
"                d_arr[i] = 0.0f;\n"
"            }\n"
"        }\n"
"        const ulong b_off = (ulong)b * 256ul;\n"
"        for (uint h = 0u; h < 2u; ++h) {\n"
"            const ulong h_base = b_off + (ulong)h * 128ul;\n"
"            for (uint sub = 0u; sub < 2u; ++sub) {\n"
"                phase_sg32_load_a64(A, As, M, K, row0, h_base + (ulong)sub * 64ul, tid, aligned_a);\n"
"                for (uint i = 0u; i < 8u; ++i) {\n"
"                    const uint wr = sgid + i * 4u;\n"
"                    const ulong gn = col0 + (ulong)wr;\n"
"                    if (gn < N) {\n"
"                        const ulong blk = blk_arr[i];\n"
"                        const ulong ql_b = blk + (ulong)h * 64ul;\n"
"                        const ulong qh_b = blk + 128ul + (ulong)h * 32ul;\n"
"                        const ulong sc_b = blk + 192ul + (ulong)h * 8ul;\n"
"                        uchar ql0 = W[ql_b + (ulong)lane];\n"
"                        uchar ql1 = W[ql_b + 32ul + (ulong)lane];\n"
"                        uchar qhv = W[qh_b + (ulong)lane];\n"
"                        float d = d_arr[i];\n"
"                        if (sub == 0u) {\n"
"                            int q1 = (int)((uint)(ql0 & 0x0Fu) | ((uint)(qhv & 0x03u) << 4)) - 32;\n"
"                            int q2 = (int)((uint)(ql1 & 0x0Fu) | ((uint)((qhv >> 2) & 0x03u) << 4)) - 32;\n"
"                            Ws[wr][lane] = d * (float(as_type<char>(W[sc_b + (ulong)is])) * float(q1));\n"
"                            Ws[wr][lane + 32u] = d * (float(as_type<char>(W[sc_b + (ulong)(is + 2u)])) * float(q2));\n"
"                        } else {\n"
"                            int q3 = (int)((uint)(ql0 >> 4) | ((uint)((qhv >> 4) & 0x03u) << 4)) - 32;\n"
"                            int q4 = (int)((uint)(ql1 >> 4) | ((uint)((qhv >> 6) & 0x03u) << 4)) - 32;\n"
"                            Ws[wr][lane] = d * (float(as_type<char>(W[sc_b + (ulong)(is + 4u)])) * float(q3));\n"
"                            Ws[wr][lane + 32u] = d * (float(as_type<char>(W[sc_b + (ulong)(is + 6u)])) * float(q4));\n"
"                        }\n"
"                    } else {\n"
"                        Ws[wr][lane] = 0.0f;\n"
"                        Ws[wr][lane + 32u] = 0.0f;\n"
"                    }\n"
"                }\n"
"                threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"                for (uint ks = 0u; ks < 64u; ks += 8u) {\n"
"                    simdgroup_float8x8 ma0, ma1, mb0, mb1;\n"
"                    simdgroup_load(ma0, &As[sg_r + 0u][ks], 68);\n"
"                    simdgroup_load(ma1, &As[sg_r + 8u][ks], 68);\n"
"                    simdgroup_load(mb0, &Ws[sg_c + 0u][ks], 68, ulong2(0), true);\n"
"                    simdgroup_load(mb1, &Ws[sg_c + 8u][ks], 68, ulong2(0), true);\n"
"                    simdgroup_multiply_accumulate(acc[0][0], ma0, mb0, acc[0][0]);\n"
"                    simdgroup_multiply_accumulate(acc[0][1], ma0, mb1, acc[0][1]);\n"
"                    simdgroup_multiply_accumulate(acc[1][0], ma1, mb0, acc[1][0]);\n"
"                    simdgroup_multiply_accumulate(acc[1][1], ma1, mb1, acc[1][1]);\n"
"                }\n"
"                threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"            }\n"
"        }\n"
"    }\n"
"    if (row0 + 32ul <= M && col0 + 32ul <= N) {\n"
"        simdgroup_store(acc[0][0], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[0][1], C + (row0 + (ulong)sg_r + 0ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"        simdgroup_store(acc[1][0], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 0ul, N);\n"
"        simdgroup_store(acc[1][1], C + (row0 + (ulong)sg_r + 8ul) * N + col0 + (ulong)sg_c + 8ul, N);\n"
"    } else {\n"
"        threadgroup float *C_tg = &As[0][0];\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        simdgroup_store(acc[0][0], C_tg + (sg_r + 0u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[0][1], C_tg + (sg_r + 0u) * 32u + sg_c + 8u, 32);\n"
"        simdgroup_store(acc[1][0], C_tg + (sg_r + 8u) * 32u + sg_c + 0u, 32);\n"
"        simdgroup_store(acc[1][1], C_tg + (sg_r + 8u) * 32u + sg_c + 8u, 32);\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        for (uint idx = tid; idx < 1024u; idx += 128u) {\n"
"            uint r = idx >> 5;\n"
"            uint c = idx & 31u;\n"
"            ulong gr = row0 + (ulong)r;\n"
"            ulong gc = col0 + (ulong)c;\n"
"            if (gr < M && gc < N) {\n"
"                C[gr * N + gc] = C_tg[idx];\n"
"            }\n"
"        }\n"
"    }\n"
"}\n"
"\n""struct PhaseArgmaxParams { uint count; };\n"
"struct PhaseFp8QuantParams { uint count; float inv_scale; };\n"
"\n"
"kernel void argmax_f32(\n"
"    device const float *X [[buffer(0)]],\n"
"    device float *partial_vals [[buffer(1)]],\n"
"    device uint *partial_idxs [[buffer(2)]],\n"
"    constant PhaseArgmaxParams &p [[buffer(3)]],\n"
"    uint tid [[thread_index_in_threadgroup]],\n"
"    uint tgid [[threadgroup_position_in_grid]],\n"
"    uint num_tgs [[threadgroups_per_grid]]\n"
") {\n"
"    threadgroup float s_val[256];\n"
"    threadgroup uint s_idx[256];\n"
"    float best_v = -INFINITY;\n"
"    uint best_i = 0xFFFFFFFFu;\n"
"    uint stride = num_tgs * 256u;\n"
"    for (uint i = tgid * 256u + tid; i < p.count; i += stride) {\n"
"        float v = X[i];\n"
"        if (best_i == 0xFFFFFFFFu || (v > best_v) || (v == best_v && i < best_i)) {\n"
"            if (!isnan(v)) {\n"
"                best_v = v;\n"
"                best_i = i;\n"
"            }\n"
"        }\n"
"    }\n"
"    s_val[tid] = best_v;\n"
"    s_idx[tid] = best_i;\n"
"    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    for (uint off = 128u; off > 0u; off >>= 1u) {\n"
"        if (tid < off) {\n"
"            uint oi = s_idx[tid + off];\n"
"            float ov = s_val[tid + off];\n"
"            uint ci = s_idx[tid];\n"
"            float cv = s_val[tid];\n"
"            if (oi != 0xFFFFFFFFu && (ci == 0xFFFFFFFFu || ov > cv || (ov == cv && oi < ci))) {\n"
"                s_val[tid] = ov;\n"
"                s_idx[tid] = oi;\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (tid == 0u) {\n"
"        partial_vals[tgid] = s_val[0];\n"
"        partial_idxs[tgid] = s_idx[0];\n"
"    }\n"
"}\n"
"\n"
"static inline uchar phase_f32_to_fp8_e4m3_rne(float x) {\n"
"    uint bits = as_type<uint>(x);\n"
"    uchar sign = (uchar)((bits >> 24u) & 0x80u);\n"
"    uint abs_bits = bits & 0x7FFFFFFFu;\n"
"    if (abs_bits > 0x7F800000u) {\n"
"        return (uchar)(sign | 0x7Fu);\n"
"    }\n"
"    float ax = fabs(x);\n"
"    if (ax >= 448.0f) {\n"
"        return (uchar)(sign | 0x7Eu);\n"
"    }\n"
"    if (ax == 0.0f) {\n"
"        return sign;\n"
"    }\n"
"    int exp_unbiased = (int)((abs_bits >> 23u) & 0xFFu) - 127;\n"
"    uint mant23 = abs_bits & 0x7FFFFFu;\n"
"    if (exp_unbiased < -6) {\n"
"        float scaled = ax * 512.0f;\n"
"        uint rounded = (uint)rint(scaled);\n"
"        if (rounded >= 8u) {\n"
"            return (uchar)(sign | 0x08u);\n"
"        }\n"
"        return (uchar)(sign | (uchar)rounded);\n"
"    }\n"
"    int fp8_exp = exp_unbiased + 7;\n"
"    uint top3 = mant23 >> 20u;\n"
"    uint rem20 = mant23 & 0xFFFFFu;\n"
"    if (rem20 > 0x80000u || (rem20 == 0x80000u && (top3 & 1u) != 0u)) {\n"
"        top3 += 1u;\n"
"        if (top3 >= 8u) {\n"
"            top3 = 0u;\n"
"            fp8_exp += 1;\n"
"        }\n"
"    }\n"
"    if (fp8_exp > 15 || (fp8_exp == 15 && top3 >= 7u)) {\n"
"        return (uchar)(sign | 0x7Eu);\n"
"    }\n"
"    return (uchar)(sign | ((uchar)fp8_exp << 3u) | (uchar)top3);\n"
"}\n"
"\n"
"kernel void fp8_e4m3_quant_f32(\n"
"    device const float *src [[buffer(0)]],\n"
"    device uchar *out [[buffer(1)]],\n"
"    constant PhaseFp8QuantParams &p [[buffer(2)]],\n"
"    uint gid [[thread_position_in_grid]]\n"
") {\n"
"    if (gid >= p.count) {\n"
"        return;\n"
"    }\n"
"    out[gid] = phase_f32_to_fp8_e4m3_rne(src[gid] * p.inv_scale);\n"
"}\n"
"\n"
"struct PhaseVecAddParams {\n"
"    uint count;\n"
"};\n"
"\n"
"kernel void vec_add_inplace_f32(\n"
"    device float *a [[buffer(0)]],\n"
"    device const float *b [[buffer(1)]],\n"
"    constant PhaseVecAddParams &p [[buffer(2)]],\n"
"    uint gid [[thread_position_in_grid]]\n"
") {\n"
"    if (gid < p.count) {\n"
"        a[gid] += b[gid];\n"
"    }\n"
"}\n"
"\n"
"struct PhaseKvCacheWriteFp8Params {\n"
"    ulong dst_off;\n"
"    uint count;\n"
"    uint _pad;\n"
"    float inv_k_scale;\n"
"    float inv_v_scale;\n"
"};\n"
"\n"
"static inline float phase_kv_to_f32(uchar b) { return phase_fp8_e4m3_to_f32(b); }\n"
"static inline float phase_kv_to_f32(half b) { return float(b); }\n"
"static inline half phase_kv_to_half(float x) { return half(clamp(x, -65504.0f, 65504.0f)); }\n"
"kernel void kv_cache_write_f16(\n"
"    device const float *k_src [[buffer(0)]], device const float *v_src [[buffer(1)]],\n"
"    device half *k_dst [[buffer(2)]], device half *v_dst [[buffer(3)]], constant ulong &dst_off [[buffer(4)]],\n"
"    uint gid [[thread_position_in_grid]]) {\n"
"    k_dst[dst_off + gid] = phase_kv_to_half(k_src[gid]);\n"
"    v_dst[dst_off + gid] = phase_kv_to_half(v_src[gid]);\n"
"}\n"
"struct PhaseAttnStepParams { ulong kv_base; uint pos; uint n_heads; uint n_kv_heads; uint head_dim; uint keys_each; uint n_parts; float qk_scale; uint kept; };\n"
"// One new token's attention. The chat is cut into runs of keys, and each simdgroup takes one run for up\n"
"// to 4 heads that share the same keys, so the chat memory is read once for all of them. Each run leaves\n"
"// its best score, its sum and its weighted values; phase_attn_step_join adds the runs up.\n"
"template <uint W>\n"
"kernel void phase_attn_step(\n"
"    device const float *Q [[buffer(0)]], device const float *k_src [[buffer(1)]], device const float *v_src [[buffer(2)]],\n"
"    device half *K [[buffer(3)]], device half *V [[buffer(4)]], device float *part [[buffer(5)]],\n"
"    constant PhaseAttnStepParams &p [[buffer(6)]],\n"
"    uint3 tg [[threadgroup_position_in_grid]], uint lane [[thread_index_in_simdgroup]]) {\n"
"    typedef vec<half, W> kv_t;\n"
"    const uint D = W * 32u, group = p.n_heads / p.n_kv_heads, h0 = tg.x * group + tg.y * 4u, heads = min(4u, group - tg.y * 4u);\n"
"    const uint begin = tg.z * p.keys_each, end = min(begin + p.keys_each, p.pos);\n"
"    const ulong stride = ulong(p.n_kv_heads) * D, base = p.kv_base + tg.x * D + lane * W;\n"
"    const float unit = p.qk_scale * 1.4426950408889634f;\n"
"    float4 q[W], acc[W];\n"
"    for (uint d = 0u; d < W; ++d) {\n"
"        q[d] = 0.0f; acc[d] = 0.0f;\n"
"        for (uint j = 0u; j < heads; ++j) q[d][j] = Q[(h0 + j) * D + lane * W + d] * unit;\n"
"    }\n"
"    float4 top = -1e30f, sum = 0.0f;\n"
"    device const half *k = K + base + begin * stride, *v = V + base + begin * stride;\n"
"    uint at = begin;\n"
"    for (; at + 4u <= end; at += 4u, k += 4u * stride, v += 4u * stride) {\n"
"        const kv_t k0 = *(device const kv_t *)k, k1 = *(device const kv_t *)(k + stride), k2 = *(device const kv_t *)(k + 2u * stride), k3 = *(device const kv_t *)(k + 3u * stride);\n"
"        float4 s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;\n"
"        for (uint d = 0u; d < W; ++d) { s0 += q[d] * float(k0[d]); s1 += q[d] * float(k1[d]); s2 += q[d] * float(k2[d]); s3 += q[d] * float(k3[d]); }\n"
"        s0 = simd_sum(s0); s1 = simd_sum(s1); s2 = simd_sum(s2); s3 = simd_sum(s3);\n"
"        const float4 was = top;\n"
"        top = max(top, max(max(s0, s1), max(s2, s3)));\n"
"        const float4 keep = exp2(was - top);\n"
"        s0 = exp2(s0 - top); s1 = exp2(s1 - top); s2 = exp2(s2 - top); s3 = exp2(s3 - top);\n"
"        sum = sum * keep + (s0 + s1 + s2 + s3);\n"
"        const kv_t v0 = *(device const kv_t *)v, v1 = *(device const kv_t *)(v + stride), v2 = *(device const kv_t *)(v + 2u * stride), v3 = *(device const kv_t *)(v + 3u * stride);\n"
"        for (uint d = 0u; d < W; ++d) acc[d] = acc[d] * keep + s0 * float(v0[d]) + s1 * float(v1[d]) + s2 * float(v2[d]) + s3 * float(v3[d]);\n"
"    }\n"
"    const bool newest = tg.z + 1u == p.n_parts;\n"
"    for (; at < end + (newest ? 1u : 0u); ++at, k += stride, v += stride) {\n"
"        kv_t k0, v0;\n"
"        if (at == p.pos) { // the new token's own key and value: kept, and used from here\n"
"            for (uint d = 0u; d < W; ++d) { k0[d] = phase_kv_to_half(k_src[tg.x * D + lane * W + d]); v0[d] = phase_kv_to_half(v_src[tg.x * D + lane * W + d]); }\n"
"            if (tg.y == 0u && p.kept == 0u) { *(device kv_t *)(K + base + at * stride) = k0; *(device kv_t *)(V + base + at * stride) = v0; }\n"
"        } else { k0 = *(device const kv_t *)k; v0 = *(device const kv_t *)v; }\n"
"        float4 s0 = 0.0f;\n"
"        for (uint d = 0u; d < W; ++d) s0 += q[d] * float(k0[d]);\n"
"        s0 = simd_sum(s0);\n"
"        const float4 was = top;\n"
"        top = max(top, s0);\n"
"        const float4 keep = exp2(was - top);\n"
"        s0 = exp2(s0 - top);\n"
"        sum = sum * keep + s0;\n"
"        for (uint d = 0u; d < W; ++d) acc[d] = acc[d] * keep + s0 * float(v0[d]);\n"
"    }\n"
"    if (p.n_parts == 1u) {\n"
"        for (uint j = 0u; j < heads; ++j) {\n"
"            const float inv = sum[j] > 0.0f ? (1.0f / sum[j]) : 0.0f;\n"
"            const uint h = h0 + j;\n"
"            for (uint d = 0u; d < W; ++d) part[h * D + lane * W + d] = acc[d][j] * inv;\n"
"        }\n"
"        return;\n"
"    }\n"
"    device float *ends = part + ulong(p.n_parts) * p.n_heads * D;\n"
"    for (uint j = 0u; j < heads; ++j) {\n"
"        const uint slot = tg.z * p.n_heads + h0 + j;\n"
"        for (uint d = 0u; d < W; ++d) part[slot * D + lane * W + d] = acc[d][j];\n"
"        if (lane == 0u) { ends[slot * 2u] = top[j]; ends[slot * 2u + 1u] = sum[j]; }\n"
"    }\n"
"}\n"
"template [[host_name(\"phase_attn_step_128\")]] kernel void phase_attn_step<4u>(device const float *, device const float *, device const float *, device half *, device half *, device float *, constant PhaseAttnStepParams &, uint3, uint);\n"
"template [[host_name(\"phase_attn_step_64\")]] kernel void phase_attn_step<2u>(device const float *, device const float *, device const float *, device half *, device half *, device float *, constant PhaseAttnStepParams &, uint3, uint);\n"
"kernel void phase_attn_step_join(\n"
"    device const float *part [[buffer(0)]], device float *O [[buffer(1)]], constant PhaseAttnStepParams &p [[buffer(2)]],\n"
"    uint h [[threadgroup_position_in_grid]], uint lane [[thread_index_in_threadgroup]]) {\n"
"    device const float *ends = part + ulong(p.n_parts) * p.n_heads * p.head_dim;\n"
"    float top = -1e30f, sum = 0.0f;\n"
"    for (uint c = 0u; c < p.n_parts; ++c) top = max(top, ends[(c * p.n_heads + h) * 2u]);\n"
"    float4 acc[2] = {0.0f, 0.0f};\n"
"    const uint W = p.head_dim / 32u;\n"
"    for (uint c = 0u; c < p.n_parts; ++c) {\n"
"        const uint slot = c * p.n_heads + h;\n"
"        const float w = exp2(ends[slot * 2u] - top);\n"
"        sum += w * ends[slot * 2u + 1u];\n"
"        for (uint d = 0u; d < W; ++d) acc[d >> 2][d & 3u] += w * part[slot * p.head_dim + lane * W + d];\n"
"    }\n"
"    for (uint d = 0u; d < W; ++d) O[h * p.head_dim + lane * W + d] = acc[d >> 2][d & 3u] / sum;\n"
"}\n"
"kernel void kv_cache_write_fp8_f32(\n"
"    device const float *k_src [[buffer(0)]],\n"
"    device const float *v_src [[buffer(1)]],\n"
"    device uchar *k_dst [[buffer(2)]],\n"
"    device uchar *v_dst [[buffer(3)]],\n"
"    constant PhaseKvCacheWriteFp8Params &p [[buffer(4)]],\n"
"    uint gid [[thread_position_in_grid]]\n"
") {\n"
"    if (gid >= p.count) {\n"
"        return;\n"
"    }\n"
"    const ulong out_i = p.dst_off + (ulong)gid;\n"
"    k_dst[out_i] = phase_f32_to_fp8_e4m3_rne(k_src[gid] * p.inv_k_scale);\n"
"    v_dst[out_i] = phase_f32_to_fp8_e4m3_rne(v_src[gid] * p.inv_v_scale);\n"
"}\n"
"\n"
"template <typename T>\n"
"kernel void phase_attn_rows_tiled(\n"
"    device const float *Q [[buffer(0)]],\n"
"    device const T *K [[buffer(1)]],\n"
"    device const T *V [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    constant PhaseFlashAttnPrefillFp8Params &p [[buffer(4)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint lid [[thread_index_in_threadgroup]]\n"
") {\n"
"    const uint h = tgid.x;\n"
"    const uint t_base = tgid.y * 8u;\n"
"    if (h >= p.n_heads) {\n"
"        return;\n"
"    }\n"
"    const uint sg = lid >> 5u;\n"
"    const uint lane = lid & 31u;\n"
"    const uint t = t_base + sg;\n"
"    const bool valid_t = (t < p.seq_len);\n"
"    const uint group = p.n_heads / p.n_kv_heads;\n"
"    const uint kv_h = h / group;\n"
"    const uint hd = p.head_dim;\n"
"    const ulong q_off = ((ulong)t * (ulong)p.n_heads + (ulong)h) * (ulong)hd;\n"
"    float q_reg[4] = {0.0f, 0.0f, 0.0f, 0.0f};\n"
"    float acc[4] = {0.0f, 0.0f, 0.0f, 0.0f};\n"
"    const float scale_log2e = p.qk_scale * 1.4426950408889634f;\n"
"    if (valid_t) {\n"
"        uint qi = 0u;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            q_reg[qi] = Q[q_off + (ulong)d] * scale_log2e;\n"
"            qi++;\n"
"        }\n"
"    }\n"
"    threadgroup float sk[16u * 128u];\n"
"    threadgroup float sv[16u * 128u];\n"
"    const uint bk = (hd == 64u) ? 32u : 16u;\n"
"    const uint max_t_in_blk = ((t_base + 7u) < (p.seq_len - 1u)) ? (t_base + 7u) : (p.seq_len - 1u);\n"
"    const uint k_block_end = p.start_pos + max_t_in_blk + 1u;\n"
"    const uint abs_t = p.start_pos + t;\n"
"    float m = -INFINITY;\n"
"    float l = 0.0f;\n"
"    for (uint s_base = 0u; s_base < k_block_end; s_base += bk) {\n"
"        const uint tile_len = ((k_block_end - s_base) < bk) ? (k_block_end - s_base) : bk;\n"
"        const uint total_load = tile_len * hd;\n"
"        if (hd == 64u) {\n"
"            for (uint idx = lid; idx < total_load; idx += 256u) {\n"
"                const uint r = idx >> 6u;\n"
"                const uint d = idx & 63u;\n"
"                const ulong kv_off = p.kv_base + ((ulong)(s_base + r) * (ulong)p.n_kv_heads + (ulong)kv_h) * 64ul + (ulong)d;\n"
"                sk[idx] = phase_kv_to_f32(K[kv_off]);\n"
"                sv[idx] = phase_kv_to_f32(V[kv_off]);\n"
"            }\n"
"        } else if (hd == 128u) {\n"
"            for (uint idx = lid; idx < total_load; idx += 256u) {\n"
"                const uint r = idx >> 7u;\n"
"                const uint d = idx & 127u;\n"
"                const ulong kv_off = p.kv_base + ((ulong)(s_base + r) * (ulong)p.n_kv_heads + (ulong)kv_h) * 128ul + (ulong)d;\n"
"                sk[idx] = phase_kv_to_f32(K[kv_off]);\n"
"                sv[idx] = phase_kv_to_f32(V[kv_off]);\n"
"            }\n"
"        } else {\n"
"            for (uint idx = lid; idx < total_load; idx += 256u) {\n"
"                const uint r = idx / hd;\n"
"                const uint d = idx - r * hd;\n"
"                const ulong kv_off = p.kv_base + ((ulong)(s_base + r) * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd + (ulong)d;\n"
"                sk[idx] = phase_kv_to_f32(K[kv_off]);\n"
"                sv[idx] = phase_kv_to_f32(V[kv_off]);\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (valid_t) {\n"
"            uint r_lim = tile_len;\n"
"            if (s_base > abs_t) {\n"
"                r_lim = 0u;\n"
"            } else if (s_base + r_lim > abs_t + 1u) {\n"
"                r_lim = abs_t + 1u - s_base;\n"
"            }\n"
"            if (hd == 64u) {\n"
"                const float q0 = q_reg[0], q1 = q_reg[1];\n"
"                float a0 = acc[0], a1 = acc[1];\n"
"                uint r = 0u;\n"
"                for (; r + 3u < r_lim; r += 4u) {\n"
"                    const uint o0 = (r + 0u) << 6u;\n"
"                    const uint o1 = (r + 1u) << 6u;\n"
"                    const uint o2 = (r + 2u) << 6u;\n"
"                    const uint o3 = (r + 3u) << 6u;\n"
"                    float s0 = simd_sum(fma(q0, sk[o0 + lane], q1 * sk[o0 + lane + 32u]));\n"
"                    float s1 = simd_sum(fma(q0, sk[o1 + lane], q1 * sk[o1 + lane + 32u]));\n"
"                    float s2 = simd_sum(fma(q0, sk[o2 + lane], q1 * sk[o2 + lane + 32u]));\n"
"                    float s3 = simd_sum(fma(q0, sk[o3 + lane], q1 * sk[o3 + lane + 32u]));\n"
"                    float m4 = fmax(fmax(s0, s1), fmax(s2, s3));\n"
"                    float m_new = fmax(m, m4);\n"
"                    float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new);\n"
"                    float p0 = fast::exp2(s0 - m_new);\n"
"                    float p1 = fast::exp2(s1 - m_new);\n"
"                    float p2 = fast::exp2(s2 - m_new);\n"
"                    float p3 = fast::exp2(s3 - m_new);\n"
"                    l = l * alpha + (p0 + p1 + p2 + p3);\n"
"                    m = m_new;\n"
"                    a0 = fma(p3, sv[o3 + lane], fma(p2, sv[o2 + lane], fma(p1, sv[o1 + lane], fma(p0, sv[o0 + lane], a0 * alpha))));\n"
"                    a1 = fma(p3, sv[o3 + lane + 32u], fma(p2, sv[o2 + lane + 32u], fma(p1, sv[o1 + lane + 32u], fma(p0, sv[o0 + lane + 32u], a1 * alpha))));\n"
"                }\n"
"                for (; r < r_lim; ++r) {\n"
"                    const uint row_off = r << 6u;\n"
"                    float dot = simd_sum(fma(q0, sk[row_off + lane], q1 * sk[row_off + lane + 32u]));\n"
"                    float m_new = fmax(m, dot);\n"
"                    float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new);\n"
"                    float pv = fast::exp2(dot - m_new);\n"
"                    l = l * alpha + pv;\n"
"                    m = m_new;\n"
"                    a0 = fma(pv, sv[row_off + lane], a0 * alpha);\n"
"                    a1 = fma(pv, sv[row_off + lane + 32u], a1 * alpha);\n"
"                }\n"
"                acc[0] = a0; acc[1] = a1;\n"
"            } else if (hd == 128u) {\n"
"                const float q0 = q_reg[0], q1 = q_reg[1], q2 = q_reg[2], q3 = q_reg[3];\n"
"                float a0 = acc[0], a1 = acc[1], a2 = acc[2], a3 = acc[3];\n"
"                uint r = 0u;\n"
"                for (; r + 3u < r_lim; r += 4u) {\n"
"                    const uint o0 = (r + 0u) << 7u;\n"
"                    const uint o1 = (r + 1u) << 7u;\n"
"                    const uint o2 = (r + 2u) << 7u;\n"
"                    const uint o3 = (r + 3u) << 7u;\n"
"                    float s0 = simd_sum(fma(q0, sk[o0 + lane], fma(q1, sk[o0 + lane + 32u], fma(q2, sk[o0 + lane + 64u], q3 * sk[o0 + lane + 96u]))));\n"
"                    float s1 = simd_sum(fma(q0, sk[o1 + lane], fma(q1, sk[o1 + lane + 32u], fma(q2, sk[o1 + lane + 64u], q3 * sk[o1 + lane + 96u]))));\n"
"                    float s2 = simd_sum(fma(q0, sk[o2 + lane], fma(q1, sk[o2 + lane + 32u], fma(q2, sk[o2 + lane + 64u], q3 * sk[o2 + lane + 96u]))));\n"
"                    float s3 = simd_sum(fma(q0, sk[o3 + lane], fma(q1, sk[o3 + lane + 32u], fma(q2, sk[o3 + lane + 64u], q3 * sk[o3 + lane + 96u]))));\n"
"                    float m4 = fmax(fmax(s0, s1), fmax(s2, s3));\n"
"                    float m_new = fmax(m, m4);\n"
"                    float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new);\n"
"                    float p0 = fast::exp2(s0 - m_new);\n"
"                    float p1 = fast::exp2(s1 - m_new);\n"
"                    float p2 = fast::exp2(s2 - m_new);\n"
"                    float p3 = fast::exp2(s3 - m_new);\n"
"                    l = l * alpha + (p0 + p1 + p2 + p3);\n"
"                    m = m_new;\n"
"                    a0 = fma(p3, sv[o3 + lane], fma(p2, sv[o2 + lane], fma(p1, sv[o1 + lane], fma(p0, sv[o0 + lane], a0 * alpha))));\n"
"                    a1 = fma(p3, sv[o3 + lane + 32u], fma(p2, sv[o2 + lane + 32u], fma(p1, sv[o1 + lane + 32u], fma(p0, sv[o0 + lane + 32u], a1 * alpha))));\n"
"                    a2 = fma(p3, sv[o3 + lane + 64u], fma(p2, sv[o2 + lane + 64u], fma(p1, sv[o1 + lane + 64u], fma(p0, sv[o0 + lane + 64u], a2 * alpha))));\n"
"                    a3 = fma(p3, sv[o3 + lane + 96u], fma(p2, sv[o2 + lane + 96u], fma(p1, sv[o1 + lane + 96u], fma(p0, sv[o0 + lane + 96u], a3 * alpha))));\n"
"                }\n"
"                for (; r < r_lim; ++r) {\n"
"                    const uint row_off = r << 7u;\n"
"                    float dot = simd_sum(fma(q0, sk[row_off + lane], fma(q1, sk[row_off + lane + 32u], fma(q2, sk[row_off + lane + 64u], q3 * sk[row_off + lane + 96u]))));\n"
"                    float m_new = fmax(m, dot);\n"
"                    float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new);\n"
"                    float pv = fast::exp2(dot - m_new);\n"
"                    l = l * alpha + pv;\n"
"                    m = m_new;\n"
"                    a0 = fma(pv, sv[row_off + lane], a0 * alpha);\n"
"                    a1 = fma(pv, sv[row_off + lane + 32u], a1 * alpha);\n"
"                    a2 = fma(pv, sv[row_off + lane + 64u], a2 * alpha);\n"
"                    a3 = fma(pv, sv[row_off + lane + 96u], a3 * alpha);\n"
"                }\n"
"                acc[0] = a0; acc[1] = a1; acc[2] = a2; acc[3] = a3;\n"
"            } else {\n"
"                for (uint r = 0u; r < r_lim; ++r) {\n"
"                    const uint row_off = r * hd;\n"
"                    float partial = 0.0f;\n"
"                    uint qi = 0u;\n"
"                    for (uint d = lane; d < hd; d += 32u) {\n"
"                        partial = fma(q_reg[qi], sk[row_off + d], partial);\n"
"                        qi++;\n"
"                    }\n"
"                    float dot = simd_sum(partial);\n"
"                    float m_new = fmax(m, dot);\n"
"                    float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new);\n"
"                    float pv = fast::exp2(dot - m_new);\n"
"                    l = l * alpha + pv;\n"
"                    m = m_new;\n"
"                    uint vi = 0u;\n"
"                    for (uint d = lane; d < hd; d += 32u) {\n"
"                        acc[vi] = fma(pv, sv[row_off + d], acc[vi] * alpha);\n"
"                        vi++;\n"
"                    }\n"
"                }\n"
"            }\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"    }\n"
"    if (valid_t) {\n"
"        float inv_l = (l > 0.0f) ? (p.v_scale / l) : 0.0f;\n"
"        uint oi = 0u;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] = acc[oi] * inv_l;\n"
"            oi++;\n"
"        }\n"
"    }\n"
"}\n"
"template [[host_name(\"flash_attn_prefill_fp8_tiled_f32\")]] kernel void phase_attn_rows_tiled<uchar>(device const float *, device const uchar *, device const uchar *, device float *, constant PhaseFlashAttnPrefillFp8Params &, uint2, uint);\n"
"template [[host_name(\"flash_attn_prefill_f16_tiled_f32\")]] kernel void phase_attn_rows_tiled<half>(device const float *, device const half *, device const half *, device float *, constant PhaseFlashAttnPrefillFp8Params &, uint2, uint);\n"
"\n"
"template <typename T>\n"
"kernel void phase_attn_rows_plain(\n"
"    device const float *Q [[buffer(0)]],\n"
"    device const T *K [[buffer(1)]],\n"
"    device const T *V [[buffer(2)]],\n"
"    device float *O [[buffer(3)]],\n"
"    constant PhaseFlashAttnPrefillFp8Params &p [[buffer(4)]],\n"
"    uint2 tgid [[threadgroup_position_in_grid]],\n"
"    uint lane [[thread_index_in_threadgroup]]\n"
") {\n"
"    const uint h = tgid.x;\n"
"    const uint t = tgid.y;\n"
"    if (h >= p.n_heads || t >= p.seq_len) {\n"
"        return;\n"
"    }\n"
"    const uint group = p.n_heads / p.n_kv_heads;\n"
"    const uint kv_h = h / group;\n"
"    const uint hd = p.head_dim;\n"
"    const uint k_end = p.start_pos + t + 1u;\n"
"    const ulong q_off = ((ulong)t * (ulong)p.n_heads + (ulong)h) * (ulong)hd;\n"
"    for (uint d = lane; d < hd; d += 32u) {\n"
"        O[q_off + (ulong)d] = 0.0f;\n"
"    }\n"
"    float m = -INFINITY;\n"
"    float l = 0.0f;\n"
"    for (uint s = 0u; s < k_end; ++s) {\n"
"        const ulong kv_off = p.kv_base + ((ulong)s * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd;\n"
"        float partial = 0.0f;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            partial = fma(Q[q_off + (ulong)d], phase_kv_to_f32(K[kv_off + (ulong)d]), partial);\n"
"        }\n"
"        float dot = simd_sum(partial) * p.qk_scale;\n"
"        float m_new = (dot > m) ? dot : m;\n"
"        float alpha = (m == -INFINITY) ? 0.0f : exp(m - m_new);\n"
"        float pv = exp(dot - m_new);\n"
"        l = l * alpha + pv;\n"
"        m = m_new;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] = fma(pv, phase_kv_to_f32(V[kv_off + (ulong)d]), O[q_off + (ulong)d] * alpha);\n"
"        }\n"
"    }\n"
"    float inv_l = (l > 0.0f) ? (p.v_scale / l) : 0.0f;\n"
"    for (uint d = lane; d < hd; d += 32u) {\n"
"        O[q_off + (ulong)d] *= inv_l;\n"
"    }\n"
"}\n"
"template [[host_name(\"flash_attn_prefill_fp8_f32\")]] kernel void phase_attn_rows_plain<uchar>(device const float *, device const uchar *, device const uchar *, device float *, constant PhaseFlashAttnPrefillFp8Params &, uint2, uint);\n"
"template [[host_name(\"flash_attn_prefill_f16_f32\")]] kernel void phase_attn_rows_plain<half>(device const float *, device const half *, device const half *, device float *, constant PhaseFlashAttnPrefillFp8Params &, uint2, uint);\n"
"\n"
"kernel void kv_write_and_flash_attn_decode_fp8_f32(\n"
"    device const float *Q [[buffer(0)]],\n"
"    device const float *k_src [[buffer(1)]],\n"
"    device const float *v_src [[buffer(2)]],\n"
"    device uchar *K [[buffer(3)]],\n"
"    device uchar *V [[buffer(4)]],\n"
"    device float *O [[buffer(5)]],\n"
"    constant PhaseKvWriteFlashAttnFp8Params &p [[buffer(6)]],\n"
"    uint tgid [[threadgroup_position_in_grid]],\n"
"    uint tid [[thread_index_in_threadgroup]],\n"
"    uint sg [[simdgroup_index_in_threadgroup]],\n"
"    uint lane [[thread_index_in_simdgroup]]\n"
") {\n"
"    const uint h = tgid;\n"
"    if (h >= p.n_heads) {\n"
"        return;\n"
"    }\n"
"    const uint group = p.n_heads / p.n_kv_heads;\n"
"    const uint kv_h = h / group;\n"
"    const uint hd = p.head_dim;\n"
"    const ulong q_off = (ulong)h * (ulong)hd;\n"
"    const ulong kvh_off = (ulong)kv_h * (ulong)hd;\n"
"    const ulong dst_tok_off = p.kv_base + ((ulong)p.pos * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd;\n"
"    if ((h % group) == 0u) {\n"
"        for (uint d = tid; d < hd; d += 128u) {\n"
"            K[dst_tok_off + (ulong)d] = phase_f32_to_fp8_e4m3_rne(k_src[kvh_off + (ulong)d] * p.inv_k_scale);\n"
"            V[dst_tok_off + (ulong)d] = phase_f32_to_fp8_e4m3_rne(v_src[kvh_off + (ulong)d] * p.inv_v_scale);\n"
"        }\n"
"    }\n"
"    if (hd == 128u) {\n"
"        const uint d4 = lane * 4u;\n"
"        const float qk_log2e = p.qk_scale * 1.4426950408889634f;\n"
"        const float4 qv = *(device const float4 *)(Q + q_off + (ulong)d4) * qk_log2e;\n"
"        float4 acc4 = float4(0.0f);\n"
"        float m = -INFINITY;\n"
"        float l = 0.0f;\n"
"        const ulong kv_stride = (ulong)p.n_kv_heads * 128ul;\n"
"        const ulong kv_head_base = p.kv_base + (ulong)kv_h * 128ul + (ulong)d4;\n"
"        for (uint s = sg; s < p.pos; s += 4u) {\n"
"            const ulong kv_off = kv_head_base + (ulong)s * kv_stride;\n"
"            const uchar4 k4 = *(device const uchar4 *)(K + kv_off);\n"
"            float partial = fma(qv.x, phase_fp8_e4m3_to_f32(k4.x), 0.0f);\n"
"            partial = fma(qv.y, phase_fp8_e4m3_to_f32(k4.y), partial);\n"
"            partial = fma(qv.z, phase_fp8_e4m3_to_f32(k4.z), partial);\n"
"            partial = fma(qv.w, phase_fp8_e4m3_to_f32(k4.w), partial);\n"
"            float dot = simd_sum(partial);\n"
"            float m_new = (dot > m) ? dot : m;\n"
"            float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new);\n"
"            float pv = fast::exp2(dot - m_new);\n"
"            l = l * alpha + pv;\n"
"            m = m_new;\n"
"            const uchar4 v4 = *(device const uchar4 *)(V + kv_off);\n"
"            acc4.x = fma(pv, phase_fp8_e4m3_to_f32(v4.x), acc4.x * alpha);\n"
"            acc4.y = fma(pv, phase_fp8_e4m3_to_f32(v4.y), acc4.y * alpha);\n"
"            acc4.z = fma(pv, phase_fp8_e4m3_to_f32(v4.z), acc4.z * alpha);\n"
"            acc4.w = fma(pv, phase_fp8_e4m3_to_f32(v4.w), acc4.w * alpha);\n"
"        }\n"
"        if (sg == (p.pos & 3u)) {\n"
"            const float4 ks = *(device const float4 *)(k_src + kvh_off + (ulong)d4) * p.inv_k_scale;\n"
"            float partial = fma(qv.x, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(ks.x)), 0.0f);\n"
"            partial = fma(qv.y, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(ks.y)), partial);\n"
"            partial = fma(qv.z, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(ks.z)), partial);\n"
"            partial = fma(qv.w, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(ks.w)), partial);\n"
"            float dot = simd_sum(partial);\n"
"            float m_new = (dot > m) ? dot : m;\n"
"            float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new);\n"
"            float pv = fast::exp2(dot - m_new);\n"
"            l = l * alpha + pv;\n"
"            m = m_new;\n"
"            const float4 vs = *(device const float4 *)(v_src + kvh_off + (ulong)d4) * p.inv_v_scale;\n"
"            acc4.x = fma(pv, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(vs.x)), acc4.x * alpha);\n"
"            acc4.y = fma(pv, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(vs.y)), acc4.y * alpha);\n"
"            acc4.z = fma(pv, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(vs.z)), acc4.z * alpha);\n"
"            acc4.w = fma(pv, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(vs.w)), acc4.w * alpha);\n"
"        }\n"
"        threadgroup float tg_m[4];\n"
"        threadgroup float tg_l[4];\n"
"        threadgroup float4 tg_acc4[4][32];\n"
"        if (lane == 0u) {\n"
"            tg_m[sg] = m;\n"
"            tg_l[sg] = l;\n"
"        }\n"
"        tg_acc4[sg][lane] = acc4;\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (sg == 0u) {\n"
"            float m_all = max(max(tg_m[0], tg_m[1]), max(tg_m[2], tg_m[3]));\n"
"            float w0 = (tg_m[0] == -INFINITY) ? 0.0f : fast::exp2(tg_m[0] - m_all);\n"
"            float w1 = (tg_m[1] == -INFINITY) ? 0.0f : fast::exp2(tg_m[1] - m_all);\n"
"            float w2 = (tg_m[2] == -INFINITY) ? 0.0f : fast::exp2(tg_m[2] - m_all);\n"
"            float w3 = (tg_m[3] == -INFINITY) ? 0.0f : fast::exp2(tg_m[3] - m_all);\n"
"            float l_all = tg_l[0] * w0 + tg_l[1] * w1 + tg_l[2] * w2 + tg_l[3] * w3;\n"
"            float out_scale = (l_all > 0.0f) ? (p.v_scale / l_all) : 0.0f;\n"
"            float4 v_all = tg_acc4[0][lane] * w0 + tg_acc4[1][lane] * w1 + tg_acc4[2][lane] * w2 + tg_acc4[3][lane] * w3;\n"
"            *(device float4 *)(O + q_off + (ulong)d4) = v_all * out_scale;\n"
"        }\n"
"        return;\n"
"    }\n"
"    if (hd == 64u) {\n"
"        const uint d2 = lane * 2u;\n"
"        const float qk_log2e = p.qk_scale * 1.4426950408889634f;\n"
"        const float2 qv = *(device const float2 *)(Q + q_off + (ulong)d2) * qk_log2e;\n"
"        float2 acc2 = float2(0.0f);\n"
"        float m = -INFINITY;\n"
"        float l = 0.0f;\n"
"        const ulong kv_stride = (ulong)p.n_kv_heads * 64ul;\n"
"        const ulong kv_head_base = p.kv_base + (ulong)kv_h * 64ul + (ulong)d2;\n"
"        for (uint s = sg; s < p.pos; s += 4u) {\n"
"            const ulong kv_off = kv_head_base + (ulong)s * kv_stride;\n"
"            const uchar2 k2 = *(device const uchar2 *)(K + kv_off);\n"
"            float partial = fma(qv.x, phase_fp8_e4m3_to_f32(k2.x), 0.0f);\n"
"            partial = fma(qv.y, phase_fp8_e4m3_to_f32(k2.y), partial);\n"
"            float dot = simd_sum(partial);\n"
"            float m_new = (dot > m) ? dot : m;\n"
"            float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new);\n"
"            float pv = fast::exp2(dot - m_new);\n"
"            l = l * alpha + pv;\n"
"            m = m_new;\n"
"            const uchar2 v2 = *(device const uchar2 *)(V + kv_off);\n"
"            acc2.x = fma(pv, phase_fp8_e4m3_to_f32(v2.x), acc2.x * alpha);\n"
"            acc2.y = fma(pv, phase_fp8_e4m3_to_f32(v2.y), acc2.y * alpha);\n"
"        }\n"
"        if (sg == (p.pos & 3u)) {\n"
"            const float2 ks = *(device const float2 *)(k_src + kvh_off + (ulong)d2) * p.inv_k_scale;\n"
"            float partial = fma(qv.x, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(ks.x)), 0.0f);\n"
"            partial = fma(qv.y, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(ks.y)), partial);\n"
"            float dot = simd_sum(partial);\n"
"            float m_new = (dot > m) ? dot : m;\n"
"            float alpha = (m == -INFINITY) ? 0.0f : fast::exp2(m - m_new);\n"
"            float pv = fast::exp2(dot - m_new);\n"
"            l = l * alpha + pv;\n"
"            m = m_new;\n"
"            const float2 vs = *(device const float2 *)(v_src + kvh_off + (ulong)d2) * p.inv_v_scale;\n"
"            acc2.x = fma(pv, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(vs.x)), acc2.x * alpha);\n"
"            acc2.y = fma(pv, phase_fp8_e4m3_to_f32(phase_f32_to_fp8_e4m3_rne(vs.y)), acc2.y * alpha);\n"
"        }\n"
"        threadgroup float tg_m[4];\n"
"        threadgroup float tg_l[4];\n"
"        threadgroup float2 tg_acc2[4][32];\n"
"        if (lane == 0u) {\n"
"            tg_m[sg] = m;\n"
"            tg_l[sg] = l;\n"
"        }\n"
"        tg_acc2[sg][lane] = acc2;\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (sg == 0u) {\n"
"            float m_all = max(max(tg_m[0], tg_m[1]), max(tg_m[2], tg_m[3]));\n"
"            float w0 = (tg_m[0] == -INFINITY) ? 0.0f : fast::exp2(tg_m[0] - m_all);\n"
"            float w1 = (tg_m[1] == -INFINITY) ? 0.0f : fast::exp2(tg_m[1] - m_all);\n"
"            float w2 = (tg_m[2] == -INFINITY) ? 0.0f : fast::exp2(tg_m[2] - m_all);\n"
"            float w3 = (tg_m[3] == -INFINITY) ? 0.0f : fast::exp2(tg_m[3] - m_all);\n"
"            float l_all = tg_l[0] * w0 + tg_l[1] * w1 + tg_l[2] * w2 + tg_l[3] * w3;\n"
"            float out_scale = (l_all > 0.0f) ? (p.v_scale / l_all) : 0.0f;\n"
"            float2 v_all = tg_acc2[0][lane] * w0 + tg_acc2[1][lane] * w1 + tg_acc2[2][lane] * w2 + tg_acc2[3][lane] * w3;\n"
"            *(device float2 *)(O + q_off + (ulong)d2) = v_all * out_scale;\n"
"        }\n"
"        return;\n"
"    }\n"
"    const bool use_reg = (hd <= 256u);\n"
"    if (use_reg) {\n"
"        float q_reg[8];\n"
"        float acc[8];\n"
"        uint idx = 0u;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            q_reg[idx] = Q[q_off + (ulong)d];\n"
"            acc[idx] = 0.0f;\n"
"            idx++;\n"
"        }\n"
"        float m = -INFINITY;\n"
"        float l = 0.0f;\n"
"        for (uint s = sg; s < p.pos; s += 4u) {\n"
"            const ulong kv_off = p.kv_base + ((ulong)s * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd;\n"
"            float partial = 0.0f;\n"
"            uint i = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                partial = fma(q_reg[i], phase_fp8_e4m3_to_f32(K[kv_off + (ulong)d]), partial);\n"
"                i++;\n"
"            }\n"
"            float dot = simd_sum(partial) * p.qk_scale;\n"
"            float m_new = (dot > m) ? dot : m;\n"
"            float alpha = (m == -INFINITY) ? 0.0f : fast::exp(m - m_new);\n"
"            float pv = fast::exp(dot - m_new);\n"
"            l = l * alpha + pv;\n"
"            m = m_new;\n"
"            i = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                acc[i] = fma(pv, phase_fp8_e4m3_to_f32(V[kv_off + (ulong)d]), acc[i] * alpha);\n"
"                i++;\n"
"            }\n"
"        }\n"
"        if (sg == (p.pos & 3u)) {\n"
"            float partial = 0.0f;\n"
"            uint i = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                uchar kq = phase_f32_to_fp8_e4m3_rne(k_src[kvh_off + (ulong)d] * p.inv_k_scale);\n"
"                partial = fma(q_reg[i], phase_fp8_e4m3_to_f32(kq), partial);\n"
"                i++;\n"
"            }\n"
"            float dot = simd_sum(partial) * p.qk_scale;\n"
"            float m_new = (dot > m) ? dot : m;\n"
"            float alpha = (m == -INFINITY) ? 0.0f : fast::exp(m - m_new);\n"
"            float pv = fast::exp(dot - m_new);\n"
"            l = l * alpha + pv;\n"
"            m = m_new;\n"
"            i = 0u;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                uchar vq = phase_f32_to_fp8_e4m3_rne(v_src[kvh_off + (ulong)d] * p.inv_v_scale);\n"
"                acc[i] = fma(pv, phase_fp8_e4m3_to_f32(vq), acc[i] * alpha);\n"
"                i++;\n"
"            }\n"
"        }\n"
"        threadgroup float tg_m[4];\n"
"        threadgroup float tg_l[4];\n"
"        threadgroup float tg_acc[4][256];\n"
"        if (lane == 0u) {\n"
"            tg_m[sg] = m;\n"
"            tg_l[sg] = l;\n"
"        }\n"
"        uint wi = 0u;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            tg_acc[sg][d] = acc[wi];\n"
"            wi++;\n"
"        }\n"
"        threadgroup_barrier(mem_flags::mem_threadgroup);\n"
"        if (sg == 0u) {\n"
"            float m_all = max(max(tg_m[0], tg_m[1]), max(tg_m[2], tg_m[3]));\n"
"            float w0 = (tg_m[0] == -INFINITY) ? 0.0f : fast::exp(tg_m[0] - m_all);\n"
"            float w1 = (tg_m[1] == -INFINITY) ? 0.0f : fast::exp(tg_m[1] - m_all);\n"
"            float w2 = (tg_m[2] == -INFINITY) ? 0.0f : fast::exp(tg_m[2] - m_all);\n"
"            float w3 = (tg_m[3] == -INFINITY) ? 0.0f : fast::exp(tg_m[3] - m_all);\n"
"            float l_all = tg_l[0] * w0 + tg_l[1] * w1 + tg_l[2] * w2 + tg_l[3] * w3;\n"
"            float out_scale = (l_all > 0.0f) ? (p.v_scale / l_all) : 0.0f;\n"
"            for (uint d = lane; d < hd; d += 32u) {\n"
"                float v_all = tg_acc[0][d] * w0 + tg_acc[1][d] * w1 + tg_acc[2][d] * w2 + tg_acc[3][d] * w3;\n"
"                O[q_off + (ulong)d] = v_all * out_scale;\n"
"            }\n"
"        }\n"
"        return;\n"
"    }\n"
"    if (sg != 0u) {\n"
"        return;\n"
"    }\n"
"    for (uint d = lane; d < hd; d += 32u) {\n"
"        O[q_off + (ulong)d] = 0.0f;\n"
"    }\n"
"    float m = -INFINITY;\n"
"    float l = 0.0f;\n"
"    for (uint s = 0u; s < p.pos; ++s) {\n"
"        const ulong kv_off = p.kv_base + ((ulong)s * (ulong)p.n_kv_heads + (ulong)kv_h) * (ulong)hd;\n"
"        float partial = 0.0f;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            partial = fma(Q[q_off + (ulong)d], phase_fp8_e4m3_to_f32(K[kv_off + (ulong)d]), partial);\n"
"        }\n"
"        float dot = simd_sum(partial) * p.qk_scale;\n"
"        float m_new = (dot > m) ? dot : m;\n"
"        float alpha = (m == -INFINITY) ? 0.0f : fast::exp(m - m_new);\n"
"        float pv = fast::exp(dot - m_new);\n"
"        l = l * alpha + pv;\n"
"        m = m_new;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            O[q_off + (ulong)d] = fma(pv, phase_fp8_e4m3_to_f32(V[kv_off + (ulong)d]), O[q_off + (ulong)d] * alpha);\n"
"        }\n"
"    }\n"
"    {\n"
"        float partial = 0.0f;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            uchar kq = phase_f32_to_fp8_e4m3_rne(k_src[kvh_off + (ulong)d] * p.inv_k_scale);\n"
"            partial = fma(Q[q_off + (ulong)d], phase_fp8_e4m3_to_f32(kq), partial);\n"
"        }\n"
"        float dot = simd_sum(partial) * p.qk_scale;\n"
"        float m_new = (dot > m) ? dot : m;\n"
"        float alpha = (m == -INFINITY) ? 0.0f : fast::exp(m - m_new);\n"
"        float pv = fast::exp(dot - m_new);\n"
"        l = l * alpha + pv;\n"
"        m = m_new;\n"
"        for (uint d = lane; d < hd; d += 32u) {\n"
"            uchar vq = phase_f32_to_fp8_e4m3_rne(v_src[kvh_off + (ulong)d] * p.inv_v_scale);\n"
"            O[q_off + (ulong)d] = fma(pv, phase_fp8_e4m3_to_f32(vq), O[q_off + (ulong)d] * alpha);\n"
"        }\n"
"    }\n"
"    float out_scale = (l > 0.0f) ? (p.v_scale / l) : 0.0f;\n"
"    for (uint d = lane; d < hd; d += 32u) {\n"
"        O[q_off + (ulong)d] *= out_scale;\n"
"    }\n"
"}\n"
"\n"
"struct PhaseBiasAddParams {\n"
"    uint total;\n"
"    uint dim;\n"
"};\n"
"\n"
"kernel void bias_add_rows_f32(\n"
"    device float *a [[buffer(0)]],\n"
"    device const float *bias [[buffer(1)]],\n"
"    constant PhaseBiasAddParams &p [[buffer(2)]],\n"
"    uint2 gid [[thread_position_in_grid]]\n"
") {\n"
"    uint col4 = gid.x;\n"
"    uint r = gid.y;\n"
"    uint col = col4 * 4u;\n"
"    if (r >= p.total || col >= p.dim) {\n"
"        return;\n"
"    }\n"
"    device float *row = a + (ulong)r * (ulong)p.dim;\n"
"    if (col + 4u <= p.dim && ((((uintptr_t)row | (uintptr_t)bias) & 15u) == 0u)) {\n"
"        ((device float4 *)row)[col4] += ((device const float4 *)bias)[col4];\n"
"        return;\n"
"    }\n"
"    for (uint j = 0u; j < 4u; ++j) {\n"
"        uint c = col + j;\n"
"        if (c >= p.dim) {\n"
"            break;\n"
"        }\n"
"        row[c] += bias[c];\n"
"    }\n"
"}\n"
"\n"
"kernel void bias_gelu_rows_f32(\n"
"    device float *a [[buffer(0)]],\n"
"    device const float *bias [[buffer(1)]],\n"
"    constant PhaseBiasAddParams &p [[buffer(2)]],\n"
"    uint2 gid [[thread_position_in_grid]]\n"
") {\n"
"    uint col4 = gid.x;\n"
"    uint r = gid.y;\n"
"    uint col = col4 * 4u;\n"
"    if (r >= p.total || col >= p.dim) {\n"
"        return;\n"
"    }\n"
"    device float *row = a + (ulong)r * (ulong)p.dim;\n"
"    if (col + 4u <= p.dim && ((((uintptr_t)row | (uintptr_t)bias) & 15u) == 0u)) {\n"
"        float4 x = ((device float4 *)row)[col4] + ((device const float4 *)bias)[col4];\n"
"        float4 inner = 0.7978845608028654f * (x + 0.044715f * x * x * x);\n"
"        ((device float4 *)row)[col4] = 0.5f * x * (1.0f + tanh(clamp(inner, -15.0f, 15.0f)));\n"
"        return;\n"
"    }\n"
"    for (uint j = 0u; j < 4u; ++j) {\n"
"        uint c = col + j;\n"
"        if (c >= p.dim) {\n"
"            break;\n"
"        }\n"
"        float x = row[c] + bias[c];\n"
"        float inner = 0.7978845608028654f * (x + 0.044715f * x * x * x);\n"
"        row[c] = 0.5f * x * (1.0f + tanh(clamp(inner, -15.0f, 15.0f)));\n"
"    }\n"
"}\n"
"\n"
"kernel void kv_cache_write_f32(\n"
"    device const float *k_src [[buffer(0)]],\n"
"    device const float *v_src [[buffer(1)]],\n"
"    device float *k_dst [[buffer(2)]],\n"
"    device float *v_dst [[buffer(3)]],\n"
"    constant PhaseVecAddParams &p [[buffer(4)]],\n"
"    uint gid [[thread_position_in_grid]]\n"
") {\n"
"    if (gid < p.count) {\n"
"        k_dst[gid] = k_src[gid];\n"
"        v_dst[gid] = v_src[gid];\n"
"    }\n"
"}\n";

@interface PhaseMetalState : NSObject {
@public
    _Atomic uint64_t lastZeroCopyCount;
    _Atomic uint64_t lastCopyFallbackCount;
    pthread_mutex_t _psoLock;
    BOOL _tensorKernelsLoaded;
    BOOL _rowsPsoLoaded;
    id<MTLComputePipelineState> _rowsPso4[7];
    id<MTLComputePipelineState> _rowsPso6[7];
    uint8_t _rowsPsoTried4[7];
    uint8_t _rowsPsoTried6[7];
}
@property (nonatomic, strong) id<MTLDevice> device;
@property (nonatomic, strong) id<MTLCommandQueue> queue;
@property (nonatomic, strong) id<MTLLibrary> library;
@property (nonatomic, strong) id<MTLComputePipelineState> psoSgemm;
@property (nonatomic, strong) id<MTLComputePipelineState> psoSgemmBiasRelu;
@property (nonatomic, strong) id<MTLComputePipelineState> psoReduceSum;
@property (nonatomic, strong) id<MTLComputePipelineState> psoEcsStep;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulBf16;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulF16;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulBf16SG32;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulF16SG32;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulF32NtVec;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulF32NtTiled;
@property (nonatomic, strong) id<MTLComputePipelineState> psoFlashAttn;
@property (nonatomic, strong) id<MTLComputePipelineState> psoFlashAttnBatched;
@property (nonatomic, strong) id<MTLComputePipelineState> psoFlashAttnBatchedTiled;
@property (nonatomic, strong) id<MTLComputePipelineState> psoFlashAttnBatchedSg8x8Hd64;
@property (nonatomic, strong) id<MTLComputePipelineState> psoFlashAttnDecode;
@property (nonatomic, strong) id<MTLComputePipelineState> psoFlashAttnDecodeFp8;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulFp8;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulFp8SG32;
@property (nonatomic, strong) id<MTLComputePipelineState> psoRmsNorm;
@property (nonatomic, strong) id<MTLComputePipelineState> psoLayerNorm;
@property (nonatomic, strong) id<MTLComputePipelineState> psoAddRmsNorm;
@property (nonatomic, strong) id<MTLComputePipelineState> psoAddRmsNormHalf;
@property (nonatomic, strong) id<MTLComputePipelineState> psoAddLayerNorm;
@property (nonatomic, strong) id<MTLComputePipelineState> psoGeluInplace;
@property (nonatomic, strong) id<MTLComputePipelineState> psoSiluMul;
@property (nonatomic, strong) id<MTLComputePipelineState> psoSoftmax;
@property (nonatomic, strong) id<MTLComputePipelineState> psoRope;
@property (nonatomic, strong) id<MTLComputePipelineState> psoRopeQk;
@property (nonatomic, strong) id<MTLComputePipelineState> psoRopeInterleaved;
@property (nonatomic, strong) id<MTLComputePipelineState> psoRopeInterleavedBatched;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulT2;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ8_0;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ4_0;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulT2SG32;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ8_0SG32;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ4_0SG32;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ4_K;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ4_K_NR2;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ4_K_NR4;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ5_K;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ6_K;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ6_K_NR4;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ6_K_NR8;
@property (nonatomic, strong) id<MTLComputePipelineState> psoRowsToHalf;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ4_K_Tensor;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ6_K_Tensor;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ4_K_Tensor256;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ6_K_Tensor256;
@property (nonatomic, strong) id<MTLBuffer> halfRows;
/* 16 bit chat memory. The two Rows kernels are nil without the M5's matrix units. */
@property (nonatomic, strong) id<MTLComputePipelineState> psoKvCacheWriteF16;
@property (nonatomic, strong) id<MTLComputePipelineState> psoAttnRows128;
@property (nonatomic, strong) id<MTLComputePipelineState> psoAttnRows64;
@property (nonatomic, strong) id<MTLComputePipelineState> psoAttnRowsF16Tiled;
@property (nonatomic, strong) id<MTLComputePipelineState> psoAttnStep128;
@property (nonatomic, strong) id<MTLComputePipelineState> psoAttnStep64;
@property (nonatomic, strong) id<MTLComputePipelineState> psoAttnStepJoin;
@property (nonatomic, strong) id<MTLBuffer> attnParts;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ4_K_MTiled;
@property (nonatomic, strong) NSArray<id<MTLComputePipelineState>> *psoMatmulQ4_K_Rows; /* 2 to 8 rows at once, by rows - 2 */
@property (nonatomic, strong) NSArray<id<MTLComputePipelineState>> *psoMatmulQ6_K_Rows;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ5_K_MTiled;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ6_K_MTiled;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ4_K_SG32;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ5_K_SG32;
@property (nonatomic, strong) id<MTLComputePipelineState> psoMatmulQ6_K_SG32;
@property (nonatomic, strong) id<MTLComputePipelineState> psoArgmax;
@property (nonatomic, strong) id<MTLComputePipelineState> psoFp8Quant;
@property (nonatomic, strong) id<MTLComputePipelineState> psoVecAdd;
@property (nonatomic, strong) id<MTLComputePipelineState> psoKvCacheWriteFp8;
@property (nonatomic, strong) id<MTLComputePipelineState> psoKvWriteFlashAttnDecodeFp8;
@property (nonatomic, strong) id<MTLComputePipelineState> psoRopeBatched;
@property (nonatomic, strong) id<MTLComputePipelineState> psoRopeBiasBatched;
@property (nonatomic, strong) id<MTLComputePipelineState> psoFlashAttnPrefillFp8Tiled;
@property (nonatomic, strong) id<MTLComputePipelineState> psoFlashAttnPrefillFp8;
@property (nonatomic, strong) id<MTLComputePipelineState> psoBiasAdd;
@property (nonatomic, strong) id<MTLComputePipelineState> psoBiasGelu;
@property (nonatomic, strong) id<MTLComputePipelineState> psoKvCacheWriteF32;
@property (nonatomic, strong) id<MTLBuffer> dummyBuffer;
@property (nonatomic, assign) int sourceKind;
@property (nonatomic, assign) size_t pageSize;
@end

static id<MTLComputePipelineState> build_pso(id<MTLDevice> device, id<MTLLibrary> lib, NSString *name);
static void phase_metal_load_tensor_kernels(PhaseMetalState *st);

#define PHASE_LAZY_PSO(prop, ivar, fnName) \
- (id<MTLComputePipelineState>)prop { \
    id<MTLComputePipelineState> p = ivar; \
    if (p != nil) return p; \
    pthread_mutex_lock(&_psoLock); \
    if (ivar == nil && _library != nil) { \
        ivar = build_pso(_device, _library, fnName); \
    } \
    p = ivar; \
    pthread_mutex_unlock(&_psoLock); \
    return p; \
}

#define PHASE_LAZY_TENSOR_PSO(prop, ivar) \
- (id<MTLComputePipelineState>)prop { \
    if (_tensorKernelsLoaded) return ivar; \
    pthread_mutex_lock(&_psoLock); \
    if (!_tensorKernelsLoaded) { \
        phase_metal_load_tensor_kernels(self); \
        _tensorKernelsLoaded = YES; \
    } \
    id<MTLComputePipelineState> p = ivar; \
    pthread_mutex_unlock(&_psoLock); \
    return p; \
}

@implementation PhaseMetalState
- (instancetype)init {
    self = [super init];
    if (self != nil) {
        pthread_mutex_init(&_psoLock, NULL);
        _tensorKernelsLoaded = NO;
        _rowsPsoLoaded = NO;
    }
    return self;
}
- (void)dealloc {
    pthread_mutex_destroy(&_psoLock);
}
- (void)ensureRowsPsoLocked {
    if (!_rowsPsoLoaded) {
        NSMutableArray<id<MTLComputePipelineState>> *rows4 = [NSMutableArray array];
        NSMutableArray<id<MTLComputePipelineState>> *rows6 = [NSMutableArray array];
        for (int n = 2; n <= 8; ++n) {
            id<MTLComputePipelineState> a = build_pso(_device, _library, [NSString stringWithFormat:@"phase_q4_k_rows_%d", n]);
            id<MTLComputePipelineState> b = build_pso(_device, _library, [NSString stringWithFormat:@"phase_q6_k_rows_%d", n]);
            if (a.threadExecutionWidth == 32u && b.threadExecutionWidth == 32u) {
                [rows4 addObject:a];
                [rows6 addObject:b];
            }
        }
        if (rows4.count == 7u) {
            _psoMatmulQ4_K_Rows = rows4;
            _psoMatmulQ6_K_Rows = rows6;
        }
        _rowsPsoLoaded = YES;
    }
}
- (NSArray<id<MTLComputePipelineState>> *)psoMatmulQ4_K_Rows {
    if (_rowsPsoLoaded) return _psoMatmulQ4_K_Rows;
    pthread_mutex_lock(&_psoLock);
    [self ensureRowsPsoLocked];
    NSArray<id<MTLComputePipelineState>> *res = _psoMatmulQ4_K_Rows;
    pthread_mutex_unlock(&_psoLock);
    return res;
}
- (id<MTLComputePipelineState>)rowsPsoForKind:(int)kind batch:(size_t)batch {
    if ((kind != 4 && kind != 6) || batch < 2u || batch > 8u) return nil;
    size_t idx = batch - 2u;
    id<MTLComputePipelineState> __strong *arr = (kind == 4) ? _rowsPso4 : _rowsPso6;
    uint8_t *tried = (kind == 4) ? _rowsPsoTried4 : _rowsPsoTried6;
    if (tried[idx]) return arr[idx];
    pthread_mutex_lock(&_psoLock);
    if (!tried[idx]) {
        NSString *name = [NSString stringWithFormat:(kind == 4 ? @"phase_q4_k_rows_%zu" : @"phase_q6_k_rows_%zu"), batch];
        id<MTLComputePipelineState> p = build_pso(_device, _library, name);
        if (p != nil && p.threadExecutionWidth == 32u) {
            arr[idx] = p;
        }
        tried[idx] = 1u;
    }
    id<MTLComputePipelineState> res = arr[idx];
    pthread_mutex_unlock(&_psoLock);
    return res;
}
- (NSArray<id<MTLComputePipelineState>> *)psoMatmulQ6_K_Rows {
    if (_rowsPsoLoaded) return _psoMatmulQ6_K_Rows;
    pthread_mutex_lock(&_psoLock);
    [self ensureRowsPsoLocked];
    NSArray<id<MTLComputePipelineState>> *res = _psoMatmulQ6_K_Rows;
    pthread_mutex_unlock(&_psoLock);
    return res;
}
PHASE_LAZY_PSO(psoSgemm, _psoSgemm, @"sgemm_f32")
PHASE_LAZY_PSO(psoSgemmBiasRelu, _psoSgemmBiasRelu, @"sgemm_bias_relu_f32")
PHASE_LAZY_PSO(psoReduceSum, _psoReduceSum, @"reduce_sum_f32")
PHASE_LAZY_PSO(psoEcsStep, _psoEcsStep, @"ecs_step_f32")
PHASE_LAZY_PSO(psoMatmulBf16, _psoMatmulBf16, @"matmul_bf16_f32")
PHASE_LAZY_PSO(psoMatmulF16, _psoMatmulF16, @"matmul_f16_f32")
PHASE_LAZY_PSO(psoMatmulBf16SG32, _psoMatmulBf16SG32, @"matmul_bf16_sg32_f32")
PHASE_LAZY_PSO(psoMatmulF16SG32, _psoMatmulF16SG32, @"matmul_f16_sg32_f32")
PHASE_LAZY_PSO(psoMatmulF32NtVec, _psoMatmulF32NtVec, @"matmul_f32_nt_vec")
PHASE_LAZY_PSO(psoMatmulF32NtTiled, _psoMatmulF32NtTiled, @"matmul_f32_nt_tiled")
PHASE_LAZY_PSO(psoFlashAttn, _psoFlashAttn, @"flash_attn_f32")
PHASE_LAZY_PSO(psoFlashAttnBatched, _psoFlashAttnBatched, @"flash_attn_batched_f32")
PHASE_LAZY_PSO(psoFlashAttnBatchedTiled, _psoFlashAttnBatchedTiled, @"flash_attn_batched_tiled_f32")
PHASE_LAZY_PSO(psoFlashAttnBatchedSg8x8Hd64, _psoFlashAttnBatchedSg8x8Hd64, @"flash_attn_batched_sg8x8_hd64_f32")
PHASE_LAZY_PSO(psoFlashAttnDecode, _psoFlashAttnDecode, @"flash_attn_decode_f32")
PHASE_LAZY_PSO(psoFlashAttnDecodeFp8, _psoFlashAttnDecodeFp8, @"flash_attn_decode_fp8_f32")
PHASE_LAZY_PSO(psoMatmulFp8, _psoMatmulFp8, @"matmul_fp8_e4m3_f32")
PHASE_LAZY_PSO(psoMatmulFp8SG32, _psoMatmulFp8SG32, @"matmul_fp8_e4m3_sg32_f32")
PHASE_LAZY_PSO(psoRmsNorm, _psoRmsNorm, @"rmsnorm_f32")
PHASE_LAZY_PSO(psoLayerNorm, _psoLayerNorm, @"layernorm_f32")
PHASE_LAZY_PSO(psoAddRmsNorm, _psoAddRmsNorm, @"add_rmsnorm_f32")
PHASE_LAZY_PSO(psoAddRmsNormHalf, _psoAddRmsNormHalf, @"add_rmsnorm_half_f32")
PHASE_LAZY_PSO(psoAddLayerNorm, _psoAddLayerNorm, @"add_layernorm_f32")
PHASE_LAZY_PSO(psoGeluInplace, _psoGeluInplace, @"gelu_inplace_f32")
PHASE_LAZY_PSO(psoSiluMul, _psoSiluMul, @"silu_mul_f32")
PHASE_LAZY_PSO(psoSoftmax, _psoSoftmax, @"softmax_f32")
PHASE_LAZY_PSO(psoRope, _psoRope, @"rope_f32")
PHASE_LAZY_PSO(psoRopeQk, _psoRopeQk, @"rope_qk_f32")
PHASE_LAZY_PSO(psoRopeInterleaved, _psoRopeInterleaved, @"rope_interleaved_f32")
PHASE_LAZY_PSO(psoRopeInterleavedBatched, _psoRopeInterleavedBatched, @"rope_interleaved_batched_f32")
PHASE_LAZY_PSO(psoMatmulT2, _psoMatmulT2, @"matmul_t2_f32")
PHASE_LAZY_PSO(psoMatmulQ8_0, _psoMatmulQ8_0, @"matmul_q8_0_f32")
PHASE_LAZY_PSO(psoMatmulQ4_0, _psoMatmulQ4_0, @"matmul_q4_0_f32")
PHASE_LAZY_PSO(psoMatmulT2SG32, _psoMatmulT2SG32, @"matmul_t2_sg32_f32")
PHASE_LAZY_PSO(psoMatmulQ8_0SG32, _psoMatmulQ8_0SG32, @"matmul_q8_0_sg32_f32")
PHASE_LAZY_PSO(psoMatmulQ4_0SG32, _psoMatmulQ4_0SG32, @"matmul_q4_0_sg32_f32")
PHASE_LAZY_PSO(psoMatmulQ4_K, _psoMatmulQ4_K, @"matmul_q4_k_f32")
PHASE_LAZY_PSO(psoMatmulQ4_K_NR2, _psoMatmulQ4_K_NR2, @"phase_q4_k_1_nr2")
PHASE_LAZY_PSO(psoMatmulQ4_K_NR4, _psoMatmulQ4_K_NR4, @"phase_q4_k_1_nr4")
PHASE_LAZY_PSO(psoMatmulQ5_K, _psoMatmulQ5_K, @"matmul_q5_k_f32")
PHASE_LAZY_PSO(psoMatmulQ6_K, _psoMatmulQ6_K, @"matmul_q6_k_f32")
PHASE_LAZY_PSO(psoMatmulQ6_K_NR4, _psoMatmulQ6_K_NR4, @"phase_q6_k_1_nr4")
PHASE_LAZY_PSO(psoMatmulQ6_K_NR8, _psoMatmulQ6_K_NR8, @"phase_q6_k_1_nr8")
PHASE_LAZY_PSO(psoMatmulQ4_K_MTiled, _psoMatmulQ4_K_MTiled, @"matmul_q4_k_mtiled_f32")
PHASE_LAZY_PSO(psoMatmulQ5_K_MTiled, _psoMatmulQ5_K_MTiled, @"matmul_q5_k_mtiled_f32")
PHASE_LAZY_PSO(psoMatmulQ6_K_MTiled, _psoMatmulQ6_K_MTiled, @"matmul_q6_k_mtiled_f32")
PHASE_LAZY_PSO(psoMatmulQ4_K_SG32, _psoMatmulQ4_K_SG32, @"matmul_q4_k_sg32_f32")
PHASE_LAZY_PSO(psoMatmulQ5_K_SG32, _psoMatmulQ5_K_SG32, @"matmul_q5_k_sg32_f32")
PHASE_LAZY_PSO(psoMatmulQ6_K_SG32, _psoMatmulQ6_K_SG32, @"matmul_q6_k_sg32_f32")
PHASE_LAZY_PSO(psoArgmax, _psoArgmax, @"argmax_f32")
PHASE_LAZY_PSO(psoFp8Quant, _psoFp8Quant, @"fp8_e4m3_quant_f32")
PHASE_LAZY_PSO(psoVecAdd, _psoVecAdd, @"vec_add_inplace_f32")
PHASE_LAZY_PSO(psoKvCacheWriteFp8, _psoKvCacheWriteFp8, @"kv_cache_write_fp8_f32")
PHASE_LAZY_PSO(psoKvWriteFlashAttnDecodeFp8, _psoKvWriteFlashAttnDecodeFp8, @"kv_write_and_flash_attn_decode_fp8_f32")
PHASE_LAZY_PSO(psoRopeBatched, _psoRopeBatched, @"rope_batched_f32")
PHASE_LAZY_PSO(psoRopeBiasBatched, _psoRopeBiasBatched, @"rope_bias_batched_f32")
PHASE_LAZY_PSO(psoFlashAttnPrefillFp8Tiled, _psoFlashAttnPrefillFp8Tiled, @"flash_attn_prefill_fp8_tiled_f32")
PHASE_LAZY_PSO(psoFlashAttnPrefillFp8, _psoFlashAttnPrefillFp8, @"flash_attn_prefill_fp8_f32")
PHASE_LAZY_PSO(psoBiasAdd, _psoBiasAdd, @"bias_add_rows_f32")
PHASE_LAZY_PSO(psoBiasGelu, _psoBiasGelu, @"bias_gelu_rows_f32")
PHASE_LAZY_PSO(psoKvCacheWriteF32, _psoKvCacheWriteF32, @"kv_cache_write_f32")
PHASE_LAZY_PSO(psoKvCacheWriteF16, _psoKvCacheWriteF16, @"kv_cache_write_f16")
PHASE_LAZY_PSO(psoAttnRowsF16Tiled, _psoAttnRowsF16Tiled, @"flash_attn_prefill_f16_tiled_f32")
PHASE_LAZY_PSO(psoAttnStep128, _psoAttnStep128, @"phase_attn_step_128")
PHASE_LAZY_PSO(psoAttnStep64, _psoAttnStep64, @"phase_attn_step_64")
PHASE_LAZY_PSO(psoAttnStepJoin, _psoAttnStepJoin, @"phase_attn_step_join")
PHASE_LAZY_TENSOR_PSO(psoRowsToHalf, _psoRowsToHalf)
PHASE_LAZY_TENSOR_PSO(psoMatmulQ4_K_Tensor, _psoMatmulQ4_K_Tensor)
PHASE_LAZY_TENSOR_PSO(psoMatmulQ6_K_Tensor, _psoMatmulQ6_K_Tensor)
PHASE_LAZY_TENSOR_PSO(psoMatmulQ4_K_Tensor256, _psoMatmulQ4_K_Tensor256)
PHASE_LAZY_TENSOR_PSO(psoMatmulQ6_K_Tensor256, _psoMatmulQ6_K_Tensor256)
PHASE_LAZY_TENSOR_PSO(psoAttnRows128, _psoAttnRows128)
PHASE_LAZY_TENSOR_PSO(psoAttnRows64, _psoAttnRows64)
@end

struct phase_metal_ctx {
    void *state; /* retained PhaseMetalState* via CFBridgingRetain */
};

static pthread_mutex_t g_default_ctx_mu = PTHREAD_MUTEX_INITIALIZER;
static phase_metal_ctx_t *g_default_ctx = NULL;
static _Atomic uint64_t g_zero_copy_count = 0u;
static _Atomic uint64_t g_copy_fallback_count = 0u;

static void phase_metal_on_slab_unmap(void *base, size_t total, uint64_t gen);

static PhaseMetalState *retain_state(phase_metal_ctx_t *ctx) {
    if (ctx != NULL) {
        if (ctx->state == NULL) {
            return nil;
        }
        return (__bridge PhaseMetalState *)ctx->state;
    }
    pthread_mutex_lock(&g_default_ctx_mu);
    if (g_default_ctx == NULL) {
        g_default_ctx = phase_metal_create(NULL);
    }
    PhaseMetalState *st = (g_default_ctx != NULL && g_default_ctx->state != NULL)
        ? (__bridge PhaseMetalState *)g_default_ctx->state
        : nil;
    pthread_mutex_unlock(&g_default_ctx_mu);
    return st;
}

static PhaseMetalState *retain_existing_state(const phase_metal_ctx_t *ctx) {
    if (ctx != NULL) {
        if (ctx->state == NULL) {
            return nil;
        }
        return (__bridge PhaseMetalState *)ctx->state;
    }
    pthread_mutex_lock(&g_default_ctx_mu);
    PhaseMetalState *st = (g_default_ctx != NULL && g_default_ctx->state != NULL)
        ? (__bridge PhaseMetalState *)g_default_ctx->state
        : nil;
    pthread_mutex_unlock(&g_default_ctx_mu);
    return st;
}

static id<MTLComputePipelineState> build_pso(
    id<MTLDevice> device,
    id<MTLLibrary> lib,
    NSString *name
) {
    id<MTLFunction> fn = [lib newFunctionWithName:name];
    if (fn == nil) {
        return nil;
    }
    NSError *err = nil;
    id<MTLComputePipelineState> pso = [device newComputePipelineStateWithFunction:fn error:&err];
    if (pso == nil) {
        return nil;
    }
    return pso;
}

typedef struct {
    uint32_t M;
    uint32_t N;
    uint32_t K;
    uint32_t n_blocks;
    uint32_t row_bytes;
} PhaseQBlockMatmulParamsCPU;

/* PHASE_METAL_TENSOR=0 turns the matrix units off, for comparing the two paths. */
static void phase_metal_load_tensor_kernels(PhaseMetalState *st) {
    const char *want = getenv("PHASE_METAL_TENSOR");
    if (want != NULL && want[0] == '0') {
        return;
    }
    if (@available(macOS 26.2, *)) {
        if (![st.device supportsFamily:(MTLGPUFamily)1010]) { /* MTLGPUFamilyApple10: the M5 */
            return;
        }
        MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
        opts.languageVersion = MTLLanguageVersion4_0;
        NSError *err = nil;
        id<MTLLibrary> lib = [st.device newLibraryWithSource:kPhaseTensorMetalSource options:opts error:&err];
        if (lib == nil) {
            return;
        }
        id<MTLComputePipelineState> rows = build_pso(st.device, lib, @"phase_rows_to_half");
        id<MTLComputePipelineState> q4 = build_pso(st.device, lib, @"phase_matmul_q4_k_tensor");
        id<MTLComputePipelineState> q6 = build_pso(st.device, lib, @"phase_matmul_q6_k_tensor");
        if (rows == nil || q4 == nil || q6 == nil || q4.threadExecutionWidth != 32u || q6.threadExecutionWidth != 32u) {
            return;
        }
        st.psoRowsToHalf = rows;
        st.psoMatmulQ4_K_Tensor = q4;
        st.psoMatmulQ6_K_Tensor = q6;
        id<MTLComputePipelineState> q4_256 = build_pso(st.device, lib, @"phase_matmul_q4_k_tensor_256");
        id<MTLComputePipelineState> q6_256 = build_pso(st.device, lib, @"phase_matmul_q6_k_tensor_256");
        st.psoMatmulQ4_K_Tensor256 = (q4_256 != nil && q4_256.threadExecutionWidth == 32u) ? q4_256 : nil;
        st.psoMatmulQ6_K_Tensor256 = (q6_256 != nil && q6_256.threadExecutionWidth == 32u) ? q6_256 : nil;
        id<MTLComputePipelineState> a128 = build_pso(st.device, lib, @"phase_attn_rows_128_tensor");
        id<MTLComputePipelineState> a64 = build_pso(st.device, lib, @"phase_attn_rows_64_tensor");
        st.psoAttnRows128 = a128.threadExecutionWidth == 32u && a128.maxTotalThreadsPerThreadgroup >= 128u ? a128 : nil;
        st.psoAttnRows64 = a64.threadExecutionWidth == 32u && a64.maxTotalThreadsPerThreadgroup >= 128u ? a64 : nil;
    }
}

/* The matrix unit kernel for this many prompt rows, or nil when the older ones should do it. */
static BOOL phase_metal_tensor_use_256(size_t rows) {
    return rows >= 256u && ((rows & 255u) == 0u || (rows & 255u) > 160u);
}

static id<MTLComputePipelineState> phase_metal_tensor_pso(PhaseMetalState *st, int kind, size_t rows) {
    if (rows < 9u) {
        return nil;
    }
    if (phase_metal_tensor_use_256(rows)) {
        id<MTLComputePipelineState> p256 = kind == 4 ? st.psoMatmulQ4_K_Tensor256 : (kind == 6 ? st.psoMatmulQ6_K_Tensor256 : nil);
        if (p256 != nil) return p256;
    }
    return kind == 4 ? st.psoMatmulQ4_K_Tensor : (kind == 6 ? st.psoMatmulQ6_K_Tensor : nil);
}

/* The rows the open batch has already converted. Q, K and V all read the same ones, so they share it.
 * Anything that lets the rows change (a barrier, a new batch) clears it. Guarded by g_metal_batch_mu. */
static struct { const void *buf; NSUInteger off; uint32_t M, K; } g_half_rows_of;
static BOOL g_half_rows_in_flight = NO;
static BOOL g_half_rows_preserve_barrier = NO;

/* Binds a matmul's kernel and buffers. The matrix units read 16 bit rows, so for them this first
 * converts A into a scratch buffer. `keepalive` is the open batch's, or nil outside a batch. */
static int32_t phase_metal_bind_matmul(
    PhaseMetalState *st, id<MTLComputeCommandEncoder> enc, id<MTLComputePipelineState> pso,
    id<MTLBuffer> bufA, NSUInteger offA, id<MTLBuffer> bufW, NSUInteger offW,
    id<MTLBuffer> bufC, NSUInteger offC, const void *params_ptr, size_t params_len, NSMutableArray *keepalive
) {
    if (st->_tensorKernelsLoaded && (pso == st.psoMatmulQ4_K_Tensor || pso == st.psoMatmulQ6_K_Tensor || pso == st.psoMatmulQ4_K_Tensor256 || pso == st.psoMatmulQ6_K_Tensor256)) {
        const PhaseQBlockMatmulParamsCPU *p = (const PhaseQBlockMatmulParamsCPU *)params_ptr;
        const NSUInteger scale_off = ((NSUInteger)p->M * p->K * 2u + 255u) & ~(NSUInteger)255u;
        const NSUInteger need = scale_off + (NSUInteger)p->M * sizeof(float);
        id<MTLBuffer> half_rows = nil;
        @synchronized (st) {
            if (st.halfRows == nil || st.halfRows.length < need) {
                if (keepalive != nil) {
                    g_half_rows_of.buf = NULL;
                }
                st.halfRows = [st.device newBufferWithLength:need options:MTLResourceStorageModePrivate];
            }
            half_rows = st.halfRows;
        }
        if (half_rows == nil) {
            return -1;
        }
        const BOOL have = keepalive != nil && g_half_rows_of.buf == (__bridge const void *)bufA &&
            g_half_rows_of.off == offA && g_half_rows_of.M == p->M && g_half_rows_of.K == p->K;
        if (!have) {
            if (keepalive == nil || g_half_rows_in_flight) {
                [enc memoryBarrierWithScope:MTLBarrierScopeBuffers]; /* an earlier matmul may still read the scratch */
            }
            [enc setComputePipelineState:st.psoRowsToHalf];
            [enc setBuffer:bufA offset:offA atIndex:0];
            [enc setBuffer:half_rows offset:0 atIndex:1];
            [enc setBuffer:half_rows offset:scale_off atIndex:2];
            [enc setBytes:params_ptr length:params_len atIndex:3];
            [enc dispatchThreadgroups:MTLSizeMake(p->M, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(256u, 1u, 1u)];
            [enc memoryBarrierWithScope:MTLBarrierScopeBuffers];
        }
        if (keepalive != nil) {
            [keepalive addObject:half_rows];
            g_half_rows_of.buf = (__bridge const void *)bufA;
            g_half_rows_of.off = offA;
            g_half_rows_of.M = p->M;
            g_half_rows_of.K = p->K;
            g_half_rows_in_flight = YES;
        }
        [enc setBuffer:half_rows offset:scale_off atIndex:4];
        bufA = half_rows;
        offA = 0u;
    }
    [enc setComputePipelineState:pso];
    [enc setBuffer:bufA offset:offA atIndex:0];
    [enc setBuffer:bufW offset:offW atIndex:1];
    [enc setBuffer:bufC offset:offC atIndex:2];
    [enc setBytes:params_ptr length:params_len atIndex:3];
    return 0;
}

phase_metal_ctx_t *phase_metal_create(const char *metallib_path) {
    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (device == nil) {
            return NULL;
        }
        id<MTLCommandQueue> queue = [device newCommandQueue];
        if (queue == nil) {
            return NULL;
        }

        id<MTLLibrary> lib = nil;
        int sourceKind = 0;

        /* 1. Try explicit path, PHASE_METALLIB_PATH, or runtime/phase_metal.metallib */
        const char *candidatePath = metallib_path;
        if (candidatePath == NULL || candidatePath[0] == '\0') {
            const char *envPath = getenv("PHASE_METALLIB_PATH");
            if (envPath != NULL && envPath[0] != '\0') {
                candidatePath = envPath;
            }
        }
        if (candidatePath != NULL && candidatePath[0] != '\0') {
            NSString *nsPath = [NSString stringWithUTF8String:candidatePath];
            if (nsPath != nil && [[NSFileManager defaultManager] fileExistsAtPath:nsPath]) {
                NSURL *url = [NSURL fileURLWithPath:nsPath];
                NSError *err = nil;
                lib = [device newLibraryWithURL:url error:&err];
                if (lib != nil) {
                    sourceKind = 1;
                }
            }
        }
        if (lib == nil && metallib_path == NULL) {
            NSString *defaultPath = @"runtime/phase_metal.metallib";
            if ([[NSFileManager defaultManager] fileExistsAtPath:defaultPath]) {
                NSURL *url = [NSURL fileURLWithPath:defaultPath];
                NSError *err = nil;
                lib = [device newLibraryWithURL:url error:&err];
                if (lib != nil) {
                    sourceKind = 1;
                }
            }
        }

        /* 2. Self-contained embedded MSL source fallback */
        if (lib == nil) {
            MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
            NSError *err = nil;
            lib = [device newLibraryWithSource:kPhaseEmbeddedMetalSource options:opts error:&err];
            if (lib == nil) {
                return NULL;
            }
            sourceKind = 2;
        }

        id<MTLBuffer> dummy = [device newBufferWithLength:64 options:MTLResourceStorageModeShared];
        if (dummy == nil) {
            return NULL;
        }

        PhaseMetalState *st = [[PhaseMetalState alloc] init];
        st.device = device;
        st.queue = queue;
        st.library = lib;
        st.dummyBuffer = dummy;
        st.sourceKind = sourceKind;

        long ps = sysconf(_SC_PAGESIZE);
        st.pageSize = (ps > 0L) ? (size_t)ps : (size_t)16384u;
        atomic_init(&st->lastZeroCopyCount, 0u);
        atomic_init(&st->lastCopyFallbackCount, 0u);
        phase_rt_set_slab_unmap_hook(phase_metal_on_slab_unmap);

        phase_metal_ctx_t *ctx = (phase_metal_ctx_t *)calloc(1u, sizeof(phase_metal_ctx_t));
        if (ctx == NULL) {
            return NULL;
        }
        ctx->state = (void *)CFBridgingRetain(st);
        return ctx;
    }
}

void phase_metal_destroy(phase_metal_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    @autoreleasepool {
        if (ctx->state != NULL) {
            PhaseMetalState *st = (__bridge_transfer PhaseMetalState *)ctx->state;
            (void)st;
            ctx->state = NULL;
        }
        free(ctx);
    }
}

int phase_metal_init(const char *metallib_path) {
    @autoreleasepool {
        phase_metal_ctx_t *next = phase_metal_create(metallib_path);
        pthread_mutex_lock(&g_default_ctx_mu);
        phase_metal_ctx_t *old = g_default_ctx;
        g_default_ctx = next;
        int ok = (g_default_ctx != NULL) ? 0 : -1;
        pthread_mutex_unlock(&g_default_ctx_mu);
        if (old != NULL) {
            phase_metal_destroy(old);
        }
        return ok;
    }
}

void phase_metal_shutdown(void) {
    @autoreleasepool {
        pthread_mutex_lock(&g_default_ctx_mu);
        phase_metal_ctx_t *old = g_default_ctx;
        g_default_ctx = NULL;
        pthread_mutex_unlock(&g_default_ctx_mu);
        if (old != NULL) {
            phase_metal_destroy(old);
        }
    }
}

int phase_metal_available(void) {
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        return dev != nil ? 1 : 0;
    }
}

int phase_metal_library_source_kind(const phase_metal_ctx_t *ctx) {
    @autoreleasepool {
        PhaseMetalState *st = retain_existing_state(ctx);
        return st != nil ? st.sourceKind : 0;
    }
}

void *phase_metal_alloc(size_t size) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_size = (ps > 0L) ? (size_t)ps : (size_t)16384u;
    size_t eff_size = (size == 0u) ? page_size : size;
    if (eff_size > SIZE_MAX - (page_size - 1u)) {
        return NULL;
    }
    size_t rounded = (eff_size + (page_size - 1u)) & ~(page_size - 1u);
    void *ptr = NULL;
    if (posix_memalign(&ptr, page_size, rounded) != 0) {
        return NULL;
    }
    return ptr;
}

void phase_metal_free(void *ptr) {
    free(ptr);
}

uint64_t phase_metal_last_zero_copy_count(const phase_metal_ctx_t *ctx) {
    @autoreleasepool {
        PhaseMetalState *st = retain_existing_state(ctx);
        return st != nil ? atomic_load_explicit(&st->lastZeroCopyCount, memory_order_acquire) : 0u;
    }
}

uint64_t phase_metal_last_copy_fallback_count(const phase_metal_ctx_t *ctx) {
    @autoreleasepool {
        PhaseMetalState *st = retain_existing_state(ctx);
        return st != nil ? atomic_load_explicit(&st->lastCopyFallbackCount, memory_order_acquire) : 0u;
    }
}

typedef struct {
    void *hostPtr;
    size_t byteLen;
    BOOL isWriteBack;
    BOOL isZeroCopy;
} PhaseMetalWriteback;

static id<MTLBuffer> wrap_buffer(
    PhaseMetalState *st,
    void *ptr,
    size_t byte_len,
    BOOL writable,
    PhaseMetalWriteback *wb,
    uint64_t *zc_count,
    uint64_t *fb_count
) {
    wb->hostPtr = ptr;
    wb->byteLen = byte_len;
    wb->isWriteBack = NO;
    wb->isZeroCopy = NO;

    if (ptr == NULL || byte_len == 0u) {
        return st.dummyBuffer;
    }

    size_t ps = st.pageSize;
    if ((((uintptr_t)ptr) & (ps - 1u)) == 0u) {
        size_t nocopy_len = 0u;
        if ((byte_len % ps) == 0u) {
            nocopy_len = byte_len;
        } else {
            size_t aligned_len = (byte_len + ps - 1u) & ~(ps - 1u);
            if (malloc_size(ptr) >= aligned_len) {
                nocopy_len = aligned_len;
            }
        }
        if (nocopy_len > 0u) {
            id<MTLBuffer> zc = [st.device newBufferWithBytesNoCopy:ptr
                                                            length:(NSUInteger)nocopy_len
                                                           options:MTLResourceStorageModeShared
                                                       deallocator:nil];
            if (zc != nil) {
                wb->isZeroCopy = YES;
                (*zc_count)++;
                return zc;
            }
        }
    }

    /* Clean fallback to shared copy when pointer or byte length is not page-aligned */
    id<MTLBuffer> buf = [st.device newBufferWithBytes:ptr
                                               length:(NSUInteger)byte_len
                                              options:MTLResourceStorageModeShared];
    if (buf != nil) {
        wb->isWriteBack = writable;
        (*fb_count)++;
    }
    return buf;
}

static void sync_writeback(id<MTLBuffer> buf, const PhaseMetalWriteback *wb) {
    if (wb->isWriteBack && !wb->isZeroCopy && wb->hostPtr != NULL && wb->byteLen > 0u) {
        memcpy(wb->hostPtr, [buf contents], wb->byteLen);
    }
}

#define PHASE_METAL_SLAB_CACHE_CAP 128u

typedef struct {
    void *base;
    size_t total;
    uint64_t gen;
    __strong id<MTLBuffer> buf;
} PhaseMetalSlabCacheEntry;

static pthread_mutex_t g_metal_slab_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static PhaseMetalSlabCacheEntry g_metal_slab_cache[PHASE_METAL_SLAB_CACHE_CAP];
static size_t g_metal_slab_cache_next = 0u;

#define PHASE_METAL_BATCH_MAX_OPS 4096u
#define PHASE_METAL_ASYNC_MAX_INFLIGHT 64u

typedef struct {
    __strong id<MTLBuffer> bufC;
    PhaseMetalWriteback wbC;
} PhaseMetalBatchWriteback;

typedef struct {
    __strong id<MTLCommandBuffer> cmd;
    __strong PhaseMetalState *state;
    __strong NSMutableArray *keepalive;
    PhaseMetalBatchWriteback *wbs;
    size_t wb_count;
    uint64_t zc;
    uint64_t fb;
} PhaseMetalInflightBatch;

static pthread_mutex_t g_metal_batch_mu = PTHREAD_MUTEX_INITIALIZER;
static BOOL g_metal_batch_active = NO;
static __strong PhaseMetalState *g_metal_batch_state = nil;
static __strong id<MTLCommandBuffer> g_metal_batch_cmd = nil;
static __strong id<MTLComputeCommandEncoder> g_metal_batch_enc = nil;
static __strong NSMutableArray *g_metal_batch_keepalive = nil;
static __unsafe_unretained id<MTLBuffer> g_metal_batch_last_bufW = nil;
static PhaseMetalBatchWriteback g_metal_batch_wbs[PHASE_METAL_BATCH_MAX_OPS];
static size_t g_metal_batch_wb_count = 0u;
static uint64_t g_metal_batch_zc = 0u;
static uint64_t g_metal_batch_fb = 0u;

static PhaseMetalInflightBatch g_metal_async_ring[PHASE_METAL_ASYNC_MAX_INFLIGHT];
static size_t g_metal_async_head = 0u;
static size_t g_metal_async_count = 0u;
static _Atomic uint32_t g_metal_async_inflight_atomic = 0u;

static void phase_metal_on_slab_unmap(void *base, size_t total, uint64_t gen) {
    (void)total;
    if (atomic_load_explicit(&g_metal_async_inflight_atomic, memory_order_acquire) > 0u) {
        (void)phase_metal_batch_wait();
    }
    pthread_mutex_lock(&g_metal_slab_cache_mu);
    for (size_t i = 0u; i < PHASE_METAL_SLAB_CACHE_CAP; ++i) {
        if (g_metal_slab_cache[i].base == base && g_metal_slab_cache[i].gen == gen) {
            g_metal_slab_cache[i].buf = nil;
            g_metal_slab_cache[i].base = NULL;
            g_metal_slab_cache[i].total = 0u;
            g_metal_slab_cache[i].gen = 0u;
            break;
        }
    }
    pthread_mutex_unlock(&g_metal_slab_cache_mu);
}

static id<MTLBuffer> wrap_buffer_suboffset(
    PhaseMetalState *st,
    void *ptr,
    size_t byte_len,
    BOOL writable,
    NSUInteger *out_offset,
    BOOL *out_from_cache,
    PhaseMetalWriteback *wb,
    uint64_t *zc_count,
    uint64_t *fb_count
) {
    *out_offset = 0u;
    if (out_from_cache) {
        *out_from_cache = NO;
    }
    if (ptr == NULL || byte_len == 0u) {
        wb->hostPtr = ptr;
        wb->byteLen = byte_len;
        wb->isWriteBack = NO;
        wb->isZeroCopy = NO;
        return st.dummyBuffer;
    }

    void *slab_base = NULL;
    size_t slab_total = 0u;
    uint64_t slab_gen = 0u;
    if (phase_rt_find_slab(ptr, byte_len, &slab_base, &slab_total, &slab_gen)) {
        size_t ps = st.pageSize;
        if ((((uintptr_t)slab_base) & (ps - 1u)) == 0u &&
            (slab_total % ps) == 0u &&
            slab_total <= (size_t)[st.device maxBufferLength]) {
            id<MTLBuffer> cached = nil;
            pthread_mutex_lock(&g_metal_slab_cache_mu);
            for (size_t i = 0u; i < PHASE_METAL_SLAB_CACHE_CAP; ++i) {
                if (g_metal_slab_cache[i].base == slab_base &&
                    g_metal_slab_cache[i].gen == slab_gen &&
                    g_metal_slab_cache[i].total == slab_total &&
                    g_metal_slab_cache[i].buf != nil) {
                    cached = g_metal_slab_cache[i].buf;
                    break;
                }
            }
            pthread_mutex_unlock(&g_metal_slab_cache_mu);

            if (cached == nil) {
                id<MTLBuffer> fresh = [st.device newBufferWithBytesNoCopy:slab_base
                                                                   length:(NSUInteger)slab_total
                                                                  options:MTLResourceStorageModeShared
                                                              deallocator:nil];
                if (fresh != nil) {
                    pthread_mutex_lock(&g_metal_slab_cache_mu);
                    size_t slot = PHASE_METAL_SLAB_CACHE_CAP;
                    for (size_t i = 0u; i < PHASE_METAL_SLAB_CACHE_CAP; ++i) {
                        if (g_metal_slab_cache[i].buf == nil) {
                            slot = i;
                            break;
                        }
                    }
                    if (slot == PHASE_METAL_SLAB_CACHE_CAP) {
                        slot = g_metal_slab_cache_next % PHASE_METAL_SLAB_CACHE_CAP;
                        g_metal_slab_cache_next = (slot + 1u) % PHASE_METAL_SLAB_CACHE_CAP;
                    }
                    g_metal_slab_cache[slot].base = slab_base;
                    g_metal_slab_cache[slot].total = slab_total;
                    g_metal_slab_cache[slot].gen = slab_gen;
                    g_metal_slab_cache[slot].buf = fresh;
                    cached = fresh;
                    pthread_mutex_unlock(&g_metal_slab_cache_mu);
                }
            }

            if (cached != nil) {
                *out_offset = (NSUInteger)((uintptr_t)ptr - (uintptr_t)slab_base);
                if (out_from_cache) {
                    *out_from_cache = YES;
                }
                wb->hostPtr = ptr;
                wb->byteLen = byte_len;
                wb->isWriteBack = NO;
                wb->isZeroCopy = YES;
                (*zc_count)++;
                return cached;
            }
        }
    }

    return wrap_buffer(st, ptr, byte_len, writable, wb, zc_count, fb_count);
}

static inline void phase_metal_batch_record_wb_locked(id<MTLBuffer> bufC, const PhaseMetalWriteback *wbC) {
    if (wbC != NULL && wbC->isWriteBack && !wbC->isZeroCopy && g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS) {
        g_metal_batch_wbs[g_metal_batch_wb_count].bufC = bufC;
        g_metal_batch_wbs[g_metal_batch_wb_count].wbC = *wbC;
        g_metal_batch_wb_count += 1u;
    }
}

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
) {
    if (M == 0u || N == 0u) {
        return 0;
    }
    if (C == NULL || (K > 0u && (A == NULL || B == NULL))) {
        return -1;
    }
    if (M > UINT32_MAX || N > UINT32_MAX || K > UINT32_MAX) {
        return -1;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(ctx);
        if (st == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbB, wbC, wbBias;
        size_t bytesA = K > 0u ? (M * K * sizeof(float)) : 0u;
        size_t bytesB = K > 0u ? (K * N * sizeof(float)) : 0u;
        size_t bytesC = M * N * sizeof(float);
        size_t bytesBias = (bias != NULL) ? (N * sizeof(float)) : 0u;

        id<MTLBuffer> bufA = wrap_buffer(st, (void *)(uintptr_t)A, bytesA, NO, &wbA, &zc, &fb);
        id<MTLBuffer> bufB = wrap_buffer(st, (void *)(uintptr_t)B, bytesB, NO, &wbB, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer(st, (void *)C, bytesC, YES, &wbC, &zc, &fb);
        id<MTLBuffer> bufBias = wrap_buffer(st, (void *)(uintptr_t)bias, bytesBias, NO, &wbBias, &zc, &fb);
        if (bufA == nil || bufB == nil || bufC == nil || bufBias == nil) {
            return -1;
        }

        PhaseGemmParamsCPU params;
        params.M = (uint32_t)M;
        params.N = (uint32_t)N;
        params.K = (uint32_t)K;
        params.has_bias = (bias != NULL) ? 1u : 0u;
        params.apply_relu = apply_relu ? 1u : 0u;

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        if (bias == NULL && !apply_relu) {
            [enc setComputePipelineState:st.psoSgemm];
            [enc setBuffer:bufA offset:0 atIndex:0];
            [enc setBuffer:bufB offset:0 atIndex:1];
            [enc setBuffer:bufC offset:0 atIndex:2];
            [enc setBytes:&params length:sizeof(params) atIndex:3];
        } else {
            [enc setComputePipelineState:st.psoSgemmBiasRelu];
            [enc setBuffer:bufA offset:0 atIndex:0];
            [enc setBuffer:bufB offset:0 atIndex:1];
            [enc setBuffer:bufC offset:0 atIndex:2];
            [enc setBuffer:bufBias offset:0 atIndex:3];
            [enc setBytes:&params length:sizeof(params) atIndex:4];
        }

        MTLSize tpg = MTLSizeMake(128u, 1u, 1u);
        MTLSize grid = MTLSizeMake((N + 31u) / 32u, (M + 31u) / 32u, 1u);
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufC, &wbC);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

int phase_metal_sgemm(
    phase_metal_ctx_t *ctx,
    const float *A,
    const float *B,
    float *C,
    size_t M,
    size_t N,
    size_t K
) {
    return phase_metal_sgemm_bias_relu(ctx, A, B, C, NULL, 0, M, N, K);
}

int phase_metal_reduce_sum_f32(
    phase_metal_ctx_t *ctx,
    const float *input,
    size_t count,
    float *out_sum
) {
    if (out_sum == NULL) {
        return -1;
    }
    if (count == 0u) {
        *out_sum = 0.0f;
        return 0;
    }
    if (input == NULL || count > UINT32_MAX) {
        return -1;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(ctx);
        if (st == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbIn;
        id<MTLBuffer> bufIn = wrap_buffer(
            st, (void *)(uintptr_t)input, count * sizeof(float), NO, &wbIn, &zc, &fb
        );
        if (bufIn == nil) {
            return -1;
        }

        const uint32_t tgThreads = 256u;
        size_t groups = (count + tgThreads - 1u) / tgThreads;
        if (groups > 256u) {
            groups = 256u;
        }
        if (groups < 1u) {
            groups = 1u;
        }

        id<MTLBuffer> bufPartial = [st.device newBufferWithLength:(NSUInteger)(groups * sizeof(float))
                                                         options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufOut = [st.device newBufferWithLength:sizeof(float)
                                                     options:MTLResourceStorageModeShared];
        if (bufPartial == nil || bufOut == nil) {
            return -1;
        }

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        PhaseReduceParamsCPU p1;
        p1.count = (uint32_t)count;
        [enc setComputePipelineState:st.psoReduceSum];
        [enc setBuffer:bufIn offset:0 atIndex:0];
        [enc setBuffer:bufPartial offset:0 atIndex:1];
        [enc setBytes:&p1 length:sizeof(p1) atIndex:2];
        [enc dispatchThreadgroups:MTLSizeMake(groups, 1u, 1u)
            threadsPerThreadgroup:MTLSizeMake(tgThreads, 1u, 1u)];

        if (groups > 1u) {
            PhaseReduceParamsCPU p2;
            p2.count = (uint32_t)groups;
            [enc setComputePipelineState:st.psoReduceSum];
            [enc setBuffer:bufPartial offset:0 atIndex:0];
            [enc setBuffer:bufOut offset:0 atIndex:1];
            [enc setBytes:&p2 length:sizeof(p2) atIndex:2];
            [enc dispatchThreadgroups:MTLSizeMake(1u, 1u, 1u)
                threadsPerThreadgroup:MTLSizeMake(tgThreads, 1u, 1u)];
        }

        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        if (groups == 1u) {
            *out_sum = ((const float *)[bufPartial contents])[0];
        } else {
            *out_sum = ((const float *)[bufOut contents])[0];
        }
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    if (count == 0u) {
        return 0;
    }
    if (!px || !py || !pz || !vx || !vy || !vz || !mass || !energy || count > UINT32_MAX) {
        return -1;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(ctx);
        if (st == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        size_t bytes = count * sizeof(float);
        PhaseMetalWriteback wb[8];
        id<MTLBuffer> bufs[8];
        bufs[0] = wrap_buffer(st, px, bytes, YES, &wb[0], &zc, &fb);
        bufs[1] = wrap_buffer(st, py, bytes, YES, &wb[1], &zc, &fb);
        bufs[2] = wrap_buffer(st, pz, bytes, YES, &wb[2], &zc, &fb);
        bufs[3] = wrap_buffer(st, vx, bytes, YES, &wb[3], &zc, &fb);
        bufs[4] = wrap_buffer(st, vy, bytes, YES, &wb[4], &zc, &fb);
        bufs[5] = wrap_buffer(st, vz, bytes, YES, &wb[5], &zc, &fb);
        bufs[6] = wrap_buffer(st, (void *)(uintptr_t)mass, bytes, NO, &wb[6], &zc, &fb);
        bufs[7] = wrap_buffer(st, energy, bytes, YES, &wb[7], &zc, &fb);
        for (int i = 0; i < 8; ++i) {
            if (bufs[i] == nil) {
                return -1;
            }
        }

        PhaseEcsParamsCPU params;
        params.count = (uint32_t)count;
        params.dt = dt;
        params.damping = damping;
        params.gravity = gravity;

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        [enc setComputePipelineState:st.psoEcsStep];
        for (NSUInteger i = 0u; i < 8u; ++i) {
            [enc setBuffer:bufs[i] offset:0 atIndex:i];
        }
        [enc setBytes:&params length:sizeof(params) atIndex:8];

        NSUInteger tgSize = 256u;
        NSUInteger numGroups = (count + tgSize - 1u) / tgSize;
        [enc dispatchThreadgroups:MTLSizeMake(numGroups, 1u, 1u)
            threadsPerThreadgroup:MTLSizeMake(tgSize, 1u, 1u)];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        for (int i = 0; i < 8; ++i) {
            sync_writeback(bufs[i], &wb[i]);
        }
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}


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
) {
    if (M == 0u || N == 0u) {
        return 0;
    }
    if ((K != 0u && M > SIZE_MAX / K) ||
        (N != 0u && K > SIZE_MAX / N) ||
        (N != 0u && M > SIZE_MAX / N)) {
        return -2;
    }
    size_t mk = M * K;
    size_t kn = K * N;
    size_t mn = M * N;
    if (!C || c_len < mn) {
        return (!C) ? -1 : -2;
    }
    if (K == 0u) {
        memset(C, 0, mn * sizeof(float));
        return 0;
    }
    if (!A || !B) {
        return -1;
    }
    if (a_len < mk || b_len < kn) {
        return -2;
    }
    return (int32_t)phase_metal_sgemm(NULL, A, B, C, M, N, K);
}

static int32_t phase_metal_tensor_matmul_q16_f32_impl(
    const float *A,
    size_t a_len,
    const uint16_t *W,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K,
    int is_bf16
) {
    if (M == 0u || N == 0u) {
        return 0;
    }
    if ((K != 0u && M > SIZE_MAX / K) ||
        (K != 0u && N > SIZE_MAX / K) ||
        (N != 0u && M > SIZE_MAX / N)) {
        return -2;
    }
    size_t mk = M * K;
    size_t nk = N * K;
    size_t mn = M * N;
    if (!C || c_len < mn) {
        return (!C) ? -1 : -2;
    }
    if (K == 0u) {
        memset(C, 0, mn * sizeof(float));
        return 0;
    }
    if (!A || !W) {
        return -1;
    }
    if (a_len < mk || w_len < nk) {
        return -2;
    }
    if (M > UINT32_MAX || N > UINT32_MAX || K > UINT32_MAX) {
        return -2;
    }
    if (mk > SIZE_MAX / sizeof(float) ||
        nk > SIZE_MAX / sizeof(uint16_t) ||
        mn > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil) {
            return -1;
        }
        BOOL use_bf16_rows = (is_bf16 && M >= 2u && M <= 8u);
        BOOL use_sg32 = is_bf16 ? (M >= 9u) : (M >= 2u);
        id<MTLComputePipelineState> pso = is_bf16
            ? (use_sg32 ? st.psoMatmulBf16SG32 : st.psoMatmulBf16)
            : (use_sg32 ? st.psoMatmulF16SG32 : st.psoMatmulF16);
        if (pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        id<MTLBuffer> bufA = wrap_buffer(st, (void *)(uintptr_t)A, mk * sizeof(float), NO, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_buffer(st, (void *)(uintptr_t)W, nk * sizeof(uint16_t), NO, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer(st, (void *)C, mn * sizeof(float), YES, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseQ16MatmulParamsCPU params;
        params.M = (uint32_t)M;
        params.N = (uint32_t)N;
        params.K = (uint32_t)K;

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        [enc setComputePipelineState:pso];
        [enc setBuffer:bufA offset:0 atIndex:0];
        [enc setBuffer:bufW offset:0 atIndex:1];
        [enc setBuffer:bufC offset:0 atIndex:2];
        [enc setBytes:&params length:sizeof(params) atIndex:3];

        MTLSize tpg = MTLSizeMake(32u, 4u, 1u);
        MTLSize grid = use_sg32 ? MTLSizeMake((N + 31u) / 32u, (M + 31u) / 32u, 1u) : (use_bf16_rows ? MTLSizeMake((N + 7u) / 8u, 1u, 1u) : MTLSizeMake((N + 15u) / 16u, M, 1u));
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufC, &wbC);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    return phase_metal_tensor_matmul_q16_f32_impl(A, a_len, W_bf16, w_len, C, c_len, M, N, K, 1);
}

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
) {
    return phase_metal_tensor_matmul_q16_f32_impl(A, a_len, W_f16, w_len, C, c_len, M, N, K, 0);
}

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
) {
    if (!Q || !K || !V || !O) {
        return -1;
    }
    if (seq_len == 0u || n_heads == 0u || n_kv_heads == 0u || head_dim == 0u) {
        return -1;
    }
    if ((n_heads % n_kv_heads) != 0u) {
        return -1;
    }
    if (seq_len > UINT32_MAX || n_heads > UINT32_MAX ||
        n_kv_heads > UINT32_MAX || head_dim > UINT32_MAX) {
        return -2;
    }
    if (seq_len > SIZE_MAX / n_heads) {
        return -2;
    }
    size_t sh = seq_len * n_heads;
    if (sh > SIZE_MAX / head_dim) {
        return -2;
    }
    size_t q_elems = sh * head_dim;
    size_t sk = seq_len * n_kv_heads;
    if (sk > SIZE_MAX / head_dim) {
        return -2;
    }
    size_t kv_elems = sk * head_dim;
    if (q_len < q_elems || o_len < q_elems || k_len < kv_elems || v_len < kv_elems) {
        return -2;
    }
    if (q_elems > SIZE_MAX / sizeof(float) || kv_elems > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoFlashAttn == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbQ, wbK, wbV, wbO;
        NSUInteger offQ = 0u, offK = 0u, offV = 0u, offO = 0u;
        BOOL cQ = NO, cK = NO, cV = NO, cO = NO;
        id<MTLBuffer> bufQ = wrap_buffer_suboffset(st, (void *)(uintptr_t)Q, q_elems * sizeof(float), NO, &offQ, &cQ, &wbQ, &zc, &fb);
        id<MTLBuffer> bufK = wrap_buffer_suboffset(st, (void *)(uintptr_t)K, kv_elems * sizeof(float), NO, &offK, &cK, &wbK, &zc, &fb);
        id<MTLBuffer> bufV = wrap_buffer_suboffset(st, (void *)(uintptr_t)V, kv_elems * sizeof(float), NO, &offV, &cV, &wbV, &zc, &fb);
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)O, q_elems * sizeof(float), YES, &offO, &cO, &wbO, &zc, &fb);
        if (bufQ == nil || bufK == nil || bufV == nil || bufO == nil) {
            return -1;
        }

        const float attn_scale = 1.0f / sqrtf((float)head_dim);
        BOOL use_sg8x8 = (head_dim == 64u && seq_len >= 16u && st.psoFlashAttnBatchedSg8x8Hd64 != nil);
        BOOL use_tiled = use_sg8x8 || (head_dim <= 128u && st.psoFlashAttnBatchedTiled != nil);

        PhaseFlashAttnParamsCPU params;
        params.seq_len = (uint32_t)seq_len;
        params.n_heads = (uint32_t)n_heads;
        params.n_kv_heads = (uint32_t)n_kv_heads;
        params.head_dim = (uint32_t)head_dim;
        params.causal = (causal != 0) ? 1u : 0u;
        params.scale = attn_scale;

        PhaseFlashAttnBatchedParamsCPU bparams;
        bparams.batch = 1u;
        bparams.q_seq = (uint32_t)seq_len;
        bparams.kv_seq = (uint32_t)seq_len;
        bparams.n_heads = (uint32_t)n_heads;
        bparams.n_kv_heads = (uint32_t)n_kv_heads;
        bparams.head_dim = (uint32_t)head_dim;
        bparams.causal = (causal != 0) ? 1u : 0u;
        bparams.scale = attn_scale;

        id<MTLComputePipelineState> pso = use_sg8x8 ? st.psoFlashAttnBatchedSg8x8Hd64 : (use_tiled ? st.psoFlashAttnBatchedTiled : st.psoFlashAttn);
        MTLSize tpg = use_sg8x8 ? MTLSizeMake(64u, 1u, 1u) : (use_tiled ? MTLSizeMake(256u, 1u, 1u) : MTLSizeMake(32u, 1u, 1u));
        MTLSize grid = use_sg8x8
            ? MTLSizeMake(n_heads, (seq_len + 15u) / 16u, 1u)
            : (use_tiled
                ? MTLSizeMake(n_heads, (seq_len + 7u) / 8u, 1u)
                : MTLSizeMake(n_heads, seq_len, 1u));

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbO.isWriteBack || wbO.isZeroCopy || g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:pso];
            [enc setBuffer:bufQ offset:offQ atIndex:0];
            [enc setBuffer:bufK offset:offK atIndex:1];
            [enc setBuffer:bufV offset:offV atIndex:2];
            [enc setBuffer:bufO offset:offO atIndex:3];
            if (use_tiled) {
                [enc setBytes:&bparams length:sizeof(bparams) atIndex:4];
            } else {
                [enc setBytes:&params length:sizeof(params) atIndex:4];
            }
            [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
            if (!cQ) [g_metal_batch_keepalive addObject:bufQ];
            if (!cK) [g_metal_batch_keepalive addObject:bufK];
            if (!cV) [g_metal_batch_keepalive addObject:bufV];
            if (!cO) [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        for (size_t i = 0u; i < q_elems; ++i) {
            if (!isfinite(Q[i])) {
                return -3;
            }
        }
        for (size_t i = 0u; i < kv_elems; ++i) {
            if (!isfinite(K[i]) || !isfinite(V[i])) {
                return -3;
            }
        }

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        [enc setComputePipelineState:pso];
        [enc setBuffer:bufQ offset:offQ atIndex:0];
        [enc setBuffer:bufK offset:offK atIndex:1];
        [enc setBuffer:bufV offset:offV atIndex:2];
        [enc setBuffer:bufO offset:offO atIndex:3];
        if (use_tiled) {
            [enc setBytes:&bparams length:sizeof(bparams) atIndex:4];
        } else {
            [enc setBytes:&params length:sizeof(params) atIndex:4];
        }
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufO, &wbO);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    if (!Q || !K || !V || !O) {
        return -1;
    }
    if (batch == 0u || q_seq == 0u || kv_seq == 0u || n_heads == 0u || n_kv_heads == 0u || head_dim == 0u) {
        return -1;
    }
    if ((n_heads % n_kv_heads) != 0u) {
        return -1;
    }
    if (batch > UINT32_MAX || q_seq > UINT32_MAX || kv_seq > UINT32_MAX ||
        n_heads > UINT32_MAX || n_kv_heads > UINT32_MAX || head_dim > UINT32_MAX) {
        return -2;
    }
    if (batch > SIZE_MAX / q_seq || batch > SIZE_MAX / kv_seq) {
        return -2;
    }
    size_t bq = batch * q_seq;
    size_t bk = batch * kv_seq;
    if (bq > SIZE_MAX / n_heads || bk > SIZE_MAX / n_kv_heads) {
        return -2;
    }
    size_t bqh = bq * n_heads;
    size_t bkh = bk * n_kv_heads;
    if (bqh > SIZE_MAX / head_dim || bkh > SIZE_MAX / head_dim) {
        return -2;
    }
    size_t q_elems = bqh * head_dim;
    size_t kv_elems = bkh * head_dim;
    if (q_len < q_elems || o_len < q_elems || k_len < kv_elems || v_len < kv_elems) {
        return -2;
    }
    if (q_elems > SIZE_MAX / sizeof(float) || kv_elems > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoFlashAttnBatched == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbQ, wbK, wbV, wbO;
        NSUInteger offQ = 0u, offK = 0u, offV = 0u, offO = 0u;
        BOOL cQ = NO, cK = NO, cV = NO, cO = NO;
        id<MTLBuffer> bufQ = wrap_buffer_suboffset(st, (void *)(uintptr_t)Q, q_elems * sizeof(float), NO, &offQ, &cQ, &wbQ, &zc, &fb);
        id<MTLBuffer> bufK = wrap_buffer_suboffset(st, (void *)(uintptr_t)K, kv_elems * sizeof(float), NO, &offK, &cK, &wbK, &zc, &fb);
        id<MTLBuffer> bufV = wrap_buffer_suboffset(st, (void *)(uintptr_t)V, kv_elems * sizeof(float), NO, &offV, &cV, &wbV, &zc, &fb);
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)O, q_elems * sizeof(float), YES, &offO, &cO, &wbO, &zc, &fb);
        if (bufQ == nil || bufK == nil || bufV == nil || bufO == nil) {
            return -1;
        }

        PhaseFlashAttnBatchedParamsCPU params;
        params.batch = (uint32_t)batch;
        params.q_seq = (uint32_t)q_seq;
        params.kv_seq = (uint32_t)kv_seq;
        params.n_heads = (uint32_t)n_heads;
        params.n_kv_heads = (uint32_t)n_kv_heads;
        params.head_dim = (uint32_t)head_dim;
        params.causal = (causal != 0) ? 1u : 0u;
        params.scale = 1.0f / sqrtf((float)head_dim);

        BOOL use_sg8x8 = (head_dim == 64u && q_seq >= 16u && st.psoFlashAttnBatchedSg8x8Hd64 != nil);
        BOOL use_tiled = use_sg8x8 || (head_dim <= 128u && st.psoFlashAttnBatchedTiled != nil);
        id<MTLComputePipelineState> pso = use_sg8x8 ? st.psoFlashAttnBatchedSg8x8Hd64 : (use_tiled ? st.psoFlashAttnBatchedTiled : st.psoFlashAttnBatched);
        MTLSize tpg = use_sg8x8 ? MTLSizeMake(64u, 1u, 1u) : (use_tiled ? MTLSizeMake(256u, 1u, 1u) : MTLSizeMake(32u, 1u, 1u));
        MTLSize grid = use_sg8x8
            ? MTLSizeMake(n_heads, (q_seq + 15u) / 16u, batch)
            : (use_tiled
                ? MTLSizeMake(n_heads, (q_seq + 7u) / 8u, batch)
                : MTLSizeMake(n_heads, q_seq, batch));

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbO.isWriteBack || wbO.isZeroCopy || g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:pso];
            [enc setBuffer:bufQ offset:offQ atIndex:0];
            [enc setBuffer:bufK offset:offK atIndex:1];
            [enc setBuffer:bufV offset:offV atIndex:2];
            [enc setBuffer:bufO offset:offO atIndex:3];
            [enc setBytes:&params length:sizeof(params) atIndex:4];
            [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
            if (!cQ) [g_metal_batch_keepalive addObject:bufQ];
            if (!cK) [g_metal_batch_keepalive addObject:bufK];
            if (!cV) [g_metal_batch_keepalive addObject:bufV];
            if (!cO) [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }
        [enc setComputePipelineState:pso];
        [enc setBuffer:bufQ offset:offQ atIndex:0];
        [enc setBuffer:bufK offset:offK atIndex:1];
        [enc setBuffer:bufV offset:offV atIndex:2];
        [enc setBuffer:bufO offset:offO atIndex:3];
        [enc setBytes:&params length:sizeof(params) atIndex:4];
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufO, &wbO);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    if (!Q || !K_cache || !V_cache || !O) {
        return -1;
    }
    if (seq_len == 0u || n_heads == 0u || n_kv_heads == 0u || head_dim == 0u) {
        return -1;
    }
    if ((n_heads % n_kv_heads) != 0u) {
        return -1;
    }
    if (seq_len > UINT32_MAX || n_heads > UINT32_MAX ||
        n_kv_heads > UINT32_MAX || head_dim > UINT32_MAX) {
        return -2;
    }
    if (n_heads > SIZE_MAX / head_dim) {
        return -2;
    }
    size_t q_elems = n_heads * head_dim;
    if (seq_len > SIZE_MAX / n_kv_heads) {
        return -2;
    }
    size_t sk = seq_len * n_kv_heads;
    if (sk > SIZE_MAX / head_dim) {
        return -2;
    }
    size_t kv_elems = sk * head_dim;
    if (kv_base > SIZE_MAX - kv_elems) {
        return -2;
    }
    size_t kv_end = kv_base + kv_elems;
    if (q_len < q_elems || o_len < q_elems || k_len < kv_end || v_len < kv_end) {
        return -2;
    }
    if (q_elems > SIZE_MAX / sizeof(float) || kv_elems > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    const float *K = K_cache + kv_base;
    const float *V = V_cache + kv_base;
    pthread_mutex_lock(&g_metal_batch_mu);
    BOOL in_batch_f32 = g_metal_batch_active;
    pthread_mutex_unlock(&g_metal_batch_mu);
    if (!in_batch_f32) {
        for (size_t i = 0u; i < q_elems; ++i) {
            if (!isfinite(Q[i])) {
                return -3;
            }
        }
        for (size_t i = 0u; i < kv_elems; ++i) {
            if (!isfinite(K[i]) || !isfinite(V[i])) {
                return -3;
            }
        }
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoFlashAttnDecode == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbQ, wbK, wbV, wbO;
        NSUInteger offQ = 0u, offK = 0u, offV = 0u, offO = 0u;
        id<MTLBuffer> bufQ = wrap_buffer_suboffset(st, (void *)(uintptr_t)Q, q_elems * sizeof(float), NO, &offQ, NULL, &wbQ, &zc, &fb);
        id<MTLBuffer> bufK = wrap_buffer_suboffset(st, (void *)(uintptr_t)K, kv_elems * sizeof(float), NO, &offK, NULL, &wbK, &zc, &fb);
        id<MTLBuffer> bufV = wrap_buffer_suboffset(st, (void *)(uintptr_t)V, kv_elems * sizeof(float), NO, &offV, NULL, &wbV, &zc, &fb);
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)O, q_elems * sizeof(float), YES, &offO, NULL, &wbO, &zc, &fb);
        if (bufQ == nil || bufK == nil || bufV == nil || bufO == nil) {
            return -1;
        }

        PhaseFlashAttnParamsCPU params;
        params.seq_len = (uint32_t)seq_len;
        params.n_heads = (uint32_t)n_heads;
        params.n_kv_heads = (uint32_t)n_kv_heads;
        params.head_dim = (uint32_t)head_dim;
        params.causal = 0u;
        params.scale = 1.0f / sqrtf((float)head_dim);

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbO.isWriteBack || wbO.isZeroCopy || g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoFlashAttnDecode];
            [enc setBuffer:bufQ offset:offQ atIndex:0];
            [enc setBuffer:bufK offset:offK atIndex:1];
            [enc setBuffer:bufV offset:offV atIndex:2];
            [enc setBuffer:bufO offset:offO atIndex:3];
            [enc setBytes:&params length:sizeof(params) atIndex:4];
            [enc dispatchThreadgroups:MTLSizeMake(n_heads, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(32u, 8u, 1u)];
            [g_metal_batch_keepalive addObject:bufQ];
            [g_metal_batch_keepalive addObject:bufK];
            [g_metal_batch_keepalive addObject:bufV];
            [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        [enc setComputePipelineState:st.psoFlashAttnDecode];
        [enc setBuffer:bufQ offset:offQ atIndex:0];
        [enc setBuffer:bufK offset:offK atIndex:1];
        [enc setBuffer:bufV offset:offV atIndex:2];
        [enc setBuffer:bufO offset:offO atIndex:3];
        [enc setBytes:&params length:sizeof(params) atIndex:4];

        MTLSize tpg = MTLSizeMake(32u, 8u, 1u);
        MTLSize grid = MTLSizeMake(n_heads, 1u, 1u);
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufO, &wbO);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    if (!Q || !K_fp8 || !V_fp8 || !O) {
        return -1;
    }
    if (seq_len == 0u || n_heads == 0u || n_kv_heads == 0u || head_dim == 0u) {
        return -1;
    }
    if ((n_heads % n_kv_heads) != 0u || !isfinite(k_scale) || !isfinite(v_scale)) {
        return -1;
    }
    if (seq_len > UINT32_MAX || n_heads > UINT32_MAX ||
        n_kv_heads > UINT32_MAX || head_dim > UINT32_MAX) {
        return -2;
    }
    if (n_heads > SIZE_MAX / head_dim) {
        return -2;
    }
    size_t q_elems = n_heads * head_dim;
    if (seq_len > SIZE_MAX / n_kv_heads) {
        return -2;
    }
    size_t sk = seq_len * n_kv_heads;
    if (sk > SIZE_MAX / head_dim) {
        return -2;
    }
    size_t kv_elems = sk * head_dim;
    if (kv_base > SIZE_MAX - kv_elems) {
        return -2;
    }
    size_t kv_end = kv_base + kv_elems;
    if (q_len < q_elems || o_len < q_elems || k_len < kv_end || v_len < kv_end) {
        return -2;
    }
    if (q_elems > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    pthread_mutex_lock(&g_metal_batch_mu);
    BOOL in_batch_fp8 = g_metal_batch_active;
    pthread_mutex_unlock(&g_metal_batch_mu);
    if (!in_batch_fp8) {
        for (size_t i = 0u; i < q_elems; ++i) {
            if (!isfinite(Q[i])) {
                return -3;
            }
        }
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoFlashAttnDecodeFp8 == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbQ, wbK, wbV, wbO;
        NSUInteger offQ = 0u, offK = 0u, offV = 0u, offO = 0u;
        BOOL cQ = NO, cK = NO, cV = NO, cO = NO;
        id<MTLBuffer> bufQ = wrap_buffer_suboffset(st, (void *)(uintptr_t)Q, q_elems * sizeof(float), NO, &offQ, &cQ, &wbQ, &zc, &fb);
        id<MTLBuffer> bufK = wrap_buffer_suboffset(st, (void *)(uintptr_t)K_fp8, kv_end, NO, &offK, &cK, &wbK, &zc, &fb);
        id<MTLBuffer> bufV = wrap_buffer_suboffset(st, (void *)(uintptr_t)V_fp8, kv_end, NO, &offV, &cV, &wbV, &zc, &fb);
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)O, q_elems * sizeof(float), YES, &offO, &cO, &wbO, &zc, &fb);
        if (bufQ == nil || bufK == nil || bufV == nil || bufO == nil) {
            return -1;
        }

        PhaseFlashAttnFp8ParamsCPU params;
        params.kv_base = (uint64_t)kv_base;
        params.seq_len = (uint32_t)seq_len;
        params.n_heads = (uint32_t)n_heads;
        params.n_kv_heads = (uint32_t)n_kv_heads;
        params.head_dim = (uint32_t)head_dim;
        params.qk_scale = k_scale / sqrtf((float)head_dim);
        params.v_scale = v_scale;

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbO.isWriteBack || wbO.isZeroCopy || g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoFlashAttnDecodeFp8];
            [enc setBuffer:bufQ offset:offQ atIndex:0];
            [enc setBuffer:bufK offset:offK atIndex:1];
            [enc setBuffer:bufV offset:offV atIndex:2];
            [enc setBuffer:bufO offset:offO atIndex:3];
            [enc setBytes:&params length:sizeof(params) atIndex:4];
            [enc dispatchThreadgroups:MTLSizeMake(n_heads, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(128u, 1u, 1u)];
            if (!cQ) [g_metal_batch_keepalive addObject:bufQ];
            if (!cK) [g_metal_batch_keepalive addObject:bufK];
            if (!cV) [g_metal_batch_keepalive addObject:bufV];
            if (!cO) [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        [enc setComputePipelineState:st.psoFlashAttnDecodeFp8];
        [enc setBuffer:bufQ offset:offQ atIndex:0];
        [enc setBuffer:bufK offset:offK atIndex:1];
        [enc setBuffer:bufV offset:offV atIndex:2];
        [enc setBuffer:bufO offset:offO atIndex:3];
        [enc setBytes:&params length:sizeof(params) atIndex:4];

        MTLSize tpg = MTLSizeMake(128u, 1u, 1u);
        MTLSize grid = MTLSizeMake(n_heads, 1u, 1u);
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufO, &wbO);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    if (!isfinite(scale)) {
        return -1;
    }
    if (M == 0u || N == 0u) {
        return 0;
    }
    if ((K != 0u && M > SIZE_MAX / K) ||
        (K != 0u && N > SIZE_MAX / K) ||
        (N != 0u && M > SIZE_MAX / N)) {
        return -2;
    }
    size_t mk = M * K;
    size_t nk = N * K;
    size_t mn = M * N;
    if (!C || c_len < mn) {
        return (!C) ? -1 : -2;
    }
    if (K == 0u) {
        memset(C, 0, mn * sizeof(float));
        return 0;
    }
    if (!A || !W_fp8) {
        return -1;
    }
    if (a_len < mk || w_len < nk) {
        return -2;
    }
    if (M > UINT32_MAX || N > UINT32_MAX || K > UINT32_MAX) {
        return -2;
    }
    if (mk > SIZE_MAX / sizeof(float) || mn > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        BOOL use_sg32 = (M >= 2u);
        id<MTLComputePipelineState> pso = st != nil ? (use_sg32 ? st.psoMatmulFp8SG32 : st.psoMatmulFp8) : nil;
        if (st == nil || pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        id<MTLBuffer> bufA = wrap_buffer(st, (void *)(uintptr_t)A, mk * sizeof(float), NO, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_buffer(st, (void *)(uintptr_t)W_fp8, nk, NO, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer(st, (void *)C, mn * sizeof(float), YES, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseFp8MatmulParamsCPU params;
        params.M = (uint32_t)M;
        params.N = (uint32_t)N;
        params.K = (uint32_t)K;
        params.scale = scale;

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        [enc setComputePipelineState:pso];
        [enc setBuffer:bufA offset:0 atIndex:0];
        [enc setBuffer:bufW offset:0 atIndex:1];
        [enc setBuffer:bufC offset:0 atIndex:2];
        [enc setBytes:&params length:sizeof(params) atIndex:3];

        MTLSize tpg = MTLSizeMake(32u, 4u, 1u);
        MTLSize grid = use_sg32 ? MTLSizeMake((N + 31u) / 32u, (M + 31u) / 32u, 1u) : MTLSizeMake((N + 15u) / 16u, M, 1u);
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufC, &wbC);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

static int32_t phase_metal_dispatch_norm_f32(
    const float *X, size_t x_len,
    const float *W, size_t w_len, size_t w_offset,
    const float *B, size_t b_len, size_t b_offset,
    float *O, size_t o_len, size_t rows, size_t dim, float eps, BOOL is_layernorm
) {
    if (dim == 0u || !isfinite(eps) || eps < 0.0f) return -1;
    if (rows == 0u) return 0;
    if (rows > UINT32_MAX || dim > UINT32_MAX) return -2;
    if (rows > SIZE_MAX / dim) return is_layernorm ? -2 : -1;
    size_t total = rows * dim;
    if (total > SIZE_MAX / sizeof(float) || dim > SIZE_MAX / sizeof(float)) return -2;
    if (w_offset > SIZE_MAX - dim || (is_layernorm && b_offset > SIZE_MAX - dim)) return -2;
    if (!X || !W || !O || x_len < total || o_len < total || w_len < w_offset + dim ||
        (is_layernorm && (!B || b_len < b_offset + dim))) return -2;

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        id<MTLComputePipelineState> pso = st ? (is_layernorm ? st.psoLayerNorm : st.psoRmsNorm) : nil;
        if (st == nil || pso == nil) return -1;

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbX, wbW, wbB = {0}, wbO;
        NSUInteger offX = 0u, offW = 0u, offB = 0u, offO = 0u;
        BOOL cX = NO, cW = NO, cB = NO, cO = NO;
        id<MTLBuffer> bufX = wrap_buffer_suboffset(st, (void *)(uintptr_t)X, total * sizeof(float), NO, &offX, &cX, &wbX, &zc, &fb);
        id<MTLBuffer> bufW = wrap_buffer_suboffset(st, (void *)(uintptr_t)(W + w_offset), dim * sizeof(float), NO, &offW, &cW, &wbW, &zc, &fb);
        id<MTLBuffer> bufB = is_layernorm ? wrap_buffer_suboffset(st, (void *)(uintptr_t)(B + b_offset), dim * sizeof(float), NO, &offB, &cB, &wbB, &zc, &fb) : nil;
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)O, total * sizeof(float), YES, &offO, &cO, &wbO, &zc, &fb);
        if (bufX == nil || bufW == nil || bufO == nil || (is_layernorm && bufB == nil)) return -1;

        PhaseRmsNormParamsCPU params = { .rows = (uint32_t)rows, .dim = (uint32_t)dim, .eps = eps };
        MTLSize tpg = MTLSizeMake(is_layernorm ? 256u : 32u, 1u, 1u);
        MTLSize grid = MTLSizeMake(rows, 1u, 1u);

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbO.isWriteBack || wbO.isZeroCopy || g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:pso];
            [enc setBuffer:bufX offset:offX atIndex:0];
            [enc setBuffer:bufW offset:offW atIndex:1];
            if (is_layernorm) {
                [enc setBuffer:bufB offset:offB atIndex:2];
                [enc setBuffer:bufO offset:offO atIndex:3];
                [enc setBytes:&params length:sizeof(params) atIndex:4];
            } else {
                [enc setBuffer:bufO offset:offO atIndex:2];
                [enc setBytes:&params length:sizeof(params) atIndex:3];
            }
            [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
            if (!cX) [g_metal_batch_keepalive addObject:bufX];
            if (!cW && bufW != g_metal_batch_last_bufW) { [g_metal_batch_keepalive addObject:bufW]; g_metal_batch_last_bufW = bufW; }
            if (is_layernorm && !cB) [g_metal_batch_keepalive addObject:bufB];
            if (!cO) [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
        if (cmd == nil || enc == nil) return -1;
        [enc setComputePipelineState:pso];
        [enc setBuffer:bufX offset:offX atIndex:0];
        [enc setBuffer:bufW offset:offW atIndex:1];
        if (is_layernorm) {
            [enc setBuffer:bufB offset:offB atIndex:2];
            [enc setBuffer:bufO offset:offO atIndex:3];
            [enc setBytes:&params length:sizeof(params) atIndex:4];
        } else {
            [enc setBuffer:bufO offset:offO atIndex:2];
            [enc setBytes:&params length:sizeof(params) atIndex:3];
        }
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) return -1;
        sync_writeback(bufO, &wbO);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

int32_t phase_metal_tensor_rmsnorm_f32(
    const float *X, size_t x_len, const float *W, size_t w_len,
    float *O, size_t o_len, size_t rows, size_t dim, float eps
) {
    return phase_metal_dispatch_norm_f32(
        X, x_len, W, w_len, 0u, NULL, 0u, 0u, O, o_len, rows, dim, eps, NO);
}

int32_t phase_metal_tensor_silu_mul_f32(
    const float *gate,
    size_t gate_len,
    const float *up,
    size_t up_len,
    float *out,
    size_t out_len,
    size_t n
) {
    if (n == 0u) {
        return 0;
    }
    if (n > UINT32_MAX || n > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    if (!gate || !up || !out || gate_len < n || up_len < n || out_len < n) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoSiluMul == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbG, wbU, wbO;
        size_t bytes = n * sizeof(float);
        NSUInteger offG = 0u, offU = 0u, offO = 0u;
        id<MTLBuffer> bufG = wrap_buffer_suboffset(st, (void *)(uintptr_t)gate, bytes, NO, &offG, NULL, &wbG, &zc, &fb);
        id<MTLBuffer> bufU = wrap_buffer_suboffset(st, (void *)(uintptr_t)up, bytes, NO, &offU, NULL, &wbU, &zc, &fb);
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)out, bytes, YES, &offO, NULL, &wbO, &zc, &fb);
        if (bufG == nil || bufU == nil || bufO == nil) {
            return -1;
        }

        PhaseSiluMulParamsCPU params;
        params.n = (uint32_t)n;

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbO.isWriteBack || wbO.isZeroCopy || g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoSiluMul];
            [enc setBuffer:bufG offset:offG atIndex:0];
            [enc setBuffer:bufU offset:offU atIndex:1];
            [enc setBuffer:bufO offset:offO atIndex:2];
            [enc setBytes:&params length:sizeof(params) atIndex:3];
            [enc dispatchThreadgroups:MTLSizeMake((n + 255u) / 256u, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(256u, 1u, 1u)];
            [g_metal_batch_keepalive addObject:bufG];
            [g_metal_batch_keepalive addObject:bufU];
            [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        [enc setComputePipelineState:st.psoSiluMul];
        [enc setBuffer:bufG offset:offG atIndex:0];
        [enc setBuffer:bufU offset:offU atIndex:1];
        [enc setBuffer:bufO offset:offO atIndex:2];
        [enc setBytes:&params length:sizeof(params) atIndex:3];

        MTLSize tpg = MTLSizeMake(256u, 1u, 1u);
        MTLSize grid = MTLSizeMake((n + 255u) / 256u, 1u, 1u);
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufO, &wbO);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

int32_t phase_metal_tensor_softmax_f32(
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t rows,
    size_t cols
) {
    if (cols == 0u) {
        return -1;
    }
    if (rows == 0u) {
        return 0;
    }
    if (rows > UINT32_MAX || cols > UINT32_MAX) {
        return -2;
    }
    if (rows > SIZE_MAX / cols) {
        return -1;
    }
    size_t total = rows * cols;
    if (!x || !out || x_len < total || out_len < total) {
        return -2;
    }
    if (total > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoSoftmax == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbX, wbO;
        size_t bytes = total * sizeof(float);
        NSUInteger offX = 0u, offO = 0u;
        id<MTLBuffer> bufX = wrap_buffer_suboffset(st, (void *)(uintptr_t)x, bytes, NO, &offX, NULL, &wbX, &zc, &fb);
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)out, bytes, YES, &offO, NULL, &wbO, &zc, &fb);
        if (bufX == nil || bufO == nil) {
            return -1;
        }

        PhaseSoftmaxParamsCPU params;
        params.rows = (uint32_t)rows;
        params.cols = (uint32_t)cols;

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbO.isWriteBack || wbO.isZeroCopy || g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoSoftmax];
            [enc setBuffer:bufX offset:offX atIndex:0];
            [enc setBuffer:bufO offset:offO atIndex:1];
            [enc setBytes:&params length:sizeof(params) atIndex:2];
            [enc dispatchThreadgroups:MTLSizeMake(rows, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(32u, 1u, 1u)];
            [g_metal_batch_keepalive addObject:bufX];
            [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        [enc setComputePipelineState:st.psoSoftmax];
        [enc setBuffer:bufX offset:offX atIndex:0];
        [enc setBuffer:bufO offset:offO atIndex:1];
        [enc setBytes:&params length:sizeof(params) atIndex:2];

        MTLSize tpg = MTLSizeMake(32u, 1u, 1u);
        MTLSize grid = MTLSizeMake(rows, 1u, 1u);
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufO, &wbO);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    if (head_dim == 0u || (head_dim & 1u) != 0u || !isfinite(theta) || theta <= 0.0f) {
        return -1;
    }
    if (n_heads > 0u && n_heads > SIZE_MAX / head_dim) {
        return -1;
    }
    if (n_kv_heads > 0u && n_kv_heads > SIZE_MAX / head_dim) {
        return -1;
    }
    size_t q_need = n_heads * head_dim;
    size_t k_need = n_kv_heads * head_dim;
    if ((q_need > 0u && (!q || q_len < q_need)) ||
        (k_need > 0u && (!k || k_len < k_need))) {
        return -2;
    }
    if (q_need == 0u && k_need == 0u) {
        return 0;
    }
    size_t half = head_dim / 2u;
    if (head_dim > UINT32_MAX || n_heads > UINT32_MAX || n_kv_heads > UINT32_MAX ||
        n_heads > UINT32_MAX / half || n_kv_heads > UINT32_MAX / half ||
        q_need > SIZE_MAX / sizeof(float) || k_need > SIZE_MAX / sizeof(float) ||
        half > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    const BOOL use_inline = (half <= 1024u);
    static _Thread_local size_t t_rope_half = 0u;
    static _Thread_local float t_rope_theta = 0.0f;
    static _Thread_local size_t t_rope_pos = 0u;
    static _Thread_local bool t_rope_freq_ok = false;
    static _Thread_local bool t_rope_trig_ok = false;
    static _Thread_local double t_rope_freq[1024];
    static _Thread_local float t_rope_cos[1024];
    static _Thread_local float t_rope_sin[1024];

    float *cos_tab = NULL;
    float *sin_tab = NULL;
    if (use_inline) {
        cos_tab = t_rope_cos;
        sin_tab = t_rope_sin;
        bool freq_hit = t_rope_freq_ok && (t_rope_half == half) && (t_rope_theta == theta);
        if (!freq_hit) {
            double inv_dim = 1.0 / (double)head_dim;
            double log_theta = log((double)theta);
            if (!isfinite(log_theta)) {
                t_rope_freq_ok = false;
                t_rope_trig_ok = false;
                return -4;
            }
            for (size_t i = 0u; i < half; ++i) {
                t_rope_freq[i] = exp(-((double)(2u * i) * inv_dim) * log_theta);
            }
            t_rope_half = half;
            t_rope_theta = theta;
            t_rope_freq_ok = true;
            t_rope_trig_ok = false;
        }
        bool trig_hit = freq_hit && t_rope_trig_ok && (t_rope_pos == pos);
        if (!trig_hit) {
            bool trig_ok = true;
            for (size_t i = 0u; i < half; ++i) {
                double ang = (double)pos * t_rope_freq[i];
                float cf = (float)cos(ang);
                float sf = (float)sin(ang);
                if (!isfinite(ang) || !isfinite(cf) || !isfinite(sf)) {
                    trig_ok = false;
                    break;
                }
                cos_tab[i] = cf;
                sin_tab[i] = sf;
            }
            if (!trig_ok) {
                t_rope_trig_ok = false;
                return -4;
            }
            t_rope_pos = pos;
            t_rope_trig_ok = true;
        }
    } else {
        cos_tab = (float *)malloc(half * sizeof(float));
        sin_tab = (float *)malloc(half * sizeof(float));
        if (!cos_tab || !sin_tab) {
            free(cos_tab);
            free(sin_tab);
            return -3;
        }
        double inv_dim = 1.0 / (double)head_dim;
        double log_theta = log((double)theta);
        bool trig_ok = isfinite(log_theta);
        for (size_t i = 0u; i < half && trig_ok; ++i) {
            double freq = exp(-((double)(2u * i) * inv_dim) * log_theta);
            double ang = (double)pos * freq;
            float cf = (float)cos(ang);
            float sf = (float)sin(ang);
            if (!isfinite(ang) || !isfinite(cf) || !isfinite(sf)) {
                trig_ok = false;
                break;
            }
            cos_tab[i] = cf;
            sin_tab[i] = sf;
        }
        if (!trig_ok) {
            free(cos_tab);
            free(sin_tab);
            return -4;
        }
    }

    int32_t rc = 0;
    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoRope == nil) {
            rc = -1;
        } else {
            uint64_t zc = 0u, fb = 0u;
            PhaseMetalWriteback wbQ = {0}, wbK = {0};
            NSUInteger offQ = 0u, offK = 0u;
            id<MTLBuffer> bufQ = nil;
            id<MTLBuffer> bufK = nil;
            if (q_need > 0u) {
                bufQ = wrap_buffer_suboffset(st, (void *)q, q_need * sizeof(float), YES, &offQ, NULL, &wbQ, &zc, &fb);
                if (bufQ == nil) rc = -1;
            }
            if (rc == 0 && k_need > 0u) {
                bufK = wrap_buffer_suboffset(st, (void *)k, k_need * sizeof(float), YES, &offK, NULL, &wbK, &zc, &fb);
                if (bufK == nil) rc = -1;
            }
            id<MTLBuffer> bufCos = nil;
            id<MTLBuffer> bufSin = nil;
            if (rc == 0 && !use_inline) {
                bufCos = [st.device newBufferWithBytes:cos_tab
                                                length:half * sizeof(float)
                                               options:MTLResourceStorageModeShared];
                bufSin = [st.device newBufferWithBytes:sin_tab
                                                length:half * sizeof(float)
                                               options:MTLResourceStorageModeShared];
                if (bufCos == nil || bufSin == nil) rc = -1;
            }
            if (rc == 0) {
                size_t need_wbs = ((q_need > 0u && wbQ.isWriteBack && !wbQ.isZeroCopy) ? 1u : 0u) +
                                  ((k_need > 0u && wbK.isWriteBack && !wbK.isZeroCopy) ? 1u : 0u);
                BOOL encoded_in_batch = NO;
                pthread_mutex_lock(&g_metal_batch_mu);
                if (g_metal_batch_active && g_metal_batch_enc != nil &&
                    g_metal_batch_wb_count + need_wbs <= PHASE_METAL_BATCH_MAX_OPS) {
                    id<MTLComputeCommandEncoder> benc = g_metal_batch_enc;
                    MTLSize btpg = MTLSizeMake(256u, 1u, 1u);
                    if (q_need > 0u && k_need > 0u && st.psoRopeQk != nil) {
                        PhaseRopeQkParamsCPU pqk;
                        pqk.n_heads = (uint32_t)n_heads;
                        pqk.n_kv_heads = (uint32_t)n_kv_heads;
                        pqk.head_dim = (uint32_t)head_dim;
                        pqk.half_dim = (uint32_t)half;
                        size_t qk_pairs = (n_heads + n_kv_heads) * half;
                        [benc setComputePipelineState:st.psoRopeQk];
                        [benc setBuffer:bufQ offset:offQ atIndex:0];
                        [benc setBuffer:bufK offset:offK atIndex:1];
                        if (use_inline) {
                            [benc setBytes:cos_tab length:half * sizeof(float) atIndex:2];
                            [benc setBytes:sin_tab length:half * sizeof(float) atIndex:3];
                        } else {
                            [benc setBuffer:bufCos offset:0 atIndex:2];
                            [benc setBuffer:bufSin offset:0 atIndex:3];
                            [g_metal_batch_keepalive addObject:bufCos];
                            [g_metal_batch_keepalive addObject:bufSin];
                        }
                        [benc setBytes:&pqk length:sizeof(pqk) atIndex:4];
                        [benc dispatchThreadgroups:MTLSizeMake((qk_pairs + 255u) / 256u, 1u, 1u) threadsPerThreadgroup:btpg];
                        [g_metal_batch_keepalive addObject:bufQ];
                        [g_metal_batch_keepalive addObject:bufK];
                        phase_metal_batch_record_wb_locked(bufQ, &wbQ);
                        phase_metal_batch_record_wb_locked(bufK, &wbK);
                    } else {
                        [benc setComputePipelineState:st.psoRope];
                        if (use_inline) {
                            [benc setBytes:cos_tab length:half * sizeof(float) atIndex:1];
                            [benc setBytes:sin_tab length:half * sizeof(float) atIndex:2];
                        } else {
                            [benc setBuffer:bufCos offset:0 atIndex:1];
                            [benc setBuffer:bufSin offset:0 atIndex:2];
                            [g_metal_batch_keepalive addObject:bufCos];
                            [g_metal_batch_keepalive addObject:bufSin];
                        }
                        if (q_need > 0u) {
                            PhaseRopeParamsCPU pq;
                            pq.n_heads = (uint32_t)n_heads;
                            pq.head_dim = (uint32_t)head_dim;
                            pq.half_dim = (uint32_t)half;
                            size_t q_pairs = n_heads * half;
                            [benc setBuffer:bufQ offset:offQ atIndex:0];
                            [benc setBytes:&pq length:sizeof(pq) atIndex:3];
                            [benc dispatchThreadgroups:MTLSizeMake((q_pairs + 255u) / 256u, 1u, 1u) threadsPerThreadgroup:btpg];
                            [g_metal_batch_keepalive addObject:bufQ];
                            phase_metal_batch_record_wb_locked(bufQ, &wbQ);
                        }
                        if (k_need > 0u) {
                            PhaseRopeParamsCPU pk;
                            pk.n_heads = (uint32_t)n_kv_heads;
                            pk.head_dim = (uint32_t)head_dim;
                            pk.half_dim = (uint32_t)half;
                            size_t k_pairs = n_kv_heads * half;
                            [benc setBuffer:bufK offset:offK atIndex:0];
                            [benc setBytes:&pk length:sizeof(pk) atIndex:3];
                            [benc dispatchThreadgroups:MTLSizeMake((k_pairs + 255u) / 256u, 1u, 1u) threadsPerThreadgroup:btpg];
                            [g_metal_batch_keepalive addObject:bufK];
                            phase_metal_batch_record_wb_locked(bufK, &wbK);
                        }
                    }
                    g_metal_batch_zc += zc;
                    g_metal_batch_fb += fb;
                    encoded_in_batch = YES;
                }
                pthread_mutex_unlock(&g_metal_batch_mu);
                if (!encoded_in_batch) {
                id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
                id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
                if (cmd == nil || enc == nil) {
                    rc = -1;
                } else {
                    [enc setComputePipelineState:st.psoRope];
                    if (use_inline) {
                        [enc setBytes:cos_tab length:half * sizeof(float) atIndex:1];
                        [enc setBytes:sin_tab length:half * sizeof(float) atIndex:2];
                    } else {
                        [enc setBuffer:bufCos offset:0 atIndex:1];
                        [enc setBuffer:bufSin offset:0 atIndex:2];
                    }
                    MTLSize tpg = MTLSizeMake(256u, 1u, 1u);

                    if (q_need > 0u) {
                        PhaseRopeParamsCPU pq;
                        pq.n_heads = (uint32_t)n_heads;
                        pq.head_dim = (uint32_t)head_dim;
                        pq.half_dim = (uint32_t)half;
                        size_t q_pairs = n_heads * half;
                        [enc setBuffer:bufQ offset:offQ atIndex:0];
                        [enc setBytes:&pq length:sizeof(pq) atIndex:3];
                        MTLSize gridQ = MTLSizeMake((q_pairs + 255u) / 256u, 1u, 1u);
                        [enc dispatchThreadgroups:gridQ threadsPerThreadgroup:tpg];
                    }
                    if (k_need > 0u) {
                        PhaseRopeParamsCPU pk;
                        pk.n_heads = (uint32_t)n_kv_heads;
                        pk.head_dim = (uint32_t)head_dim;
                        pk.half_dim = (uint32_t)half;
                        size_t k_pairs = n_kv_heads * half;
                        [enc setBuffer:bufK offset:offK atIndex:0];
                        [enc setBytes:&pk length:sizeof(pk) atIndex:3];
                        MTLSize gridK = MTLSizeMake((k_pairs + 255u) / 256u, 1u, 1u);
                        [enc dispatchThreadgroups:gridK threadsPerThreadgroup:tpg];
                    }
                    [enc endEncoding];
                    [cmd commit];
                    [cmd waitUntilCompleted];
                    if ([cmd status] != MTLCommandBufferStatusCompleted) {
                        rc = -1;
                    } else {
                        if (q_need > 0u) sync_writeback(bufQ, &wbQ);
                        if (k_need > 0u) sync_writeback(bufK, &wbK);
                        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
                        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
                        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
                        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
                    }
                }
                }
            }
        }
    }

    if (!use_inline) {
        free(cos_tab);
        free(sin_tab);
    }
    return rc;
}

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
) {
    if (head_dim == 0u || (head_dim & 1u) != 0u) {
        return -1;
    }
    if (n_heads > 0u && n_heads > SIZE_MAX / head_dim) {
        return -1;
    }
    if (n_kv_heads > 0u && n_kv_heads > SIZE_MAX / head_dim) {
        return -1;
    }
    size_t q_need = n_heads * head_dim;
    size_t k_need = n_kv_heads * head_dim;
    size_t half = head_dim / 2u;
    if ((q_need > 0u && (!q || q_len < q_need)) ||
        (k_need > 0u && (!k || k_len < k_need)) ||
        !cos_tab || cos_len < half ||
        !sin_tab || sin_len < half) {
        return -2;
    }
    if (q_need == 0u && k_need == 0u) {
        return 0;
    }
    if (head_dim > UINT32_MAX || n_heads > UINT32_MAX || n_kv_heads > UINT32_MAX ||
        n_heads > UINT32_MAX / half || n_kv_heads > UINT32_MAX / half ||
        q_need > SIZE_MAX / sizeof(float) || k_need > SIZE_MAX / sizeof(float) ||
        half > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    int32_t rc = 0;
    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoRopeInterleaved == nil) {
            rc = -1;
        } else {
            uint64_t zc = 0u, fb = 0u;
            PhaseMetalWriteback wbQ = {0}, wbK = {0}, wbCos = {0}, wbSin = {0};
            NSUInteger offQ = 0u, offK = 0u, offCos = 0u, offSin = 0u;
            id<MTLBuffer> bufQ = nil;
            id<MTLBuffer> bufK = nil;
            id<MTLBuffer> bufCos = nil;
            id<MTLBuffer> bufSin = nil;
            if (q_need > 0u) {
                bufQ = wrap_buffer_suboffset(st, (void *)q, q_need * sizeof(float), YES, &offQ, NULL, &wbQ, &zc, &fb);
                if (bufQ == nil) rc = -1;
            }
            if (rc == 0 && k_need > 0u) {
                bufK = wrap_buffer_suboffset(st, (void *)k, k_need * sizeof(float), YES, &offK, NULL, &wbK, &zc, &fb);
                if (bufK == nil) rc = -1;
            }
            if (rc == 0) {
                bufCos = wrap_buffer_suboffset(st, (void *)cos_tab, half * sizeof(float), NO, &offCos, NULL, &wbCos, &zc, &fb);
                bufSin = wrap_buffer_suboffset(st, (void *)sin_tab, half * sizeof(float), NO, &offSin, NULL, &wbSin, &zc, &fb);
                if (bufCos == nil || bufSin == nil) rc = -1;
            }
            if (rc == 0) {
                size_t need_wbs = ((q_need > 0u && wbQ.isWriteBack && !wbQ.isZeroCopy) ? 1u : 0u) +
                                  ((k_need > 0u && wbK.isWriteBack && !wbK.isZeroCopy) ? 1u : 0u);
                BOOL encoded_in_batch = NO;
                pthread_mutex_lock(&g_metal_batch_mu);
                if (g_metal_batch_active && g_metal_batch_enc != nil &&
                    g_metal_batch_wb_count + need_wbs <= PHASE_METAL_BATCH_MAX_OPS) {
                    id<MTLComputeCommandEncoder> benc = g_metal_batch_enc;
                    [benc setComputePipelineState:st.psoRopeInterleaved];
                    [benc setBuffer:bufCos offset:offCos atIndex:1];
                    [benc setBuffer:bufSin offset:offSin atIndex:2];
                    MTLSize btpg = MTLSizeMake(256u, 1u, 1u);
                    [g_metal_batch_keepalive addObject:bufCos];
                    [g_metal_batch_keepalive addObject:bufSin];
                    if (q_need > 0u) {
                        PhaseRopeParamsCPU pq;
                        pq.n_heads = (uint32_t)n_heads;
                        pq.head_dim = (uint32_t)head_dim;
                        pq.half_dim = (uint32_t)half;
                        size_t q_pairs = n_heads * half;
                        [benc setBuffer:bufQ offset:offQ atIndex:0];
                        [benc setBytes:&pq length:sizeof(pq) atIndex:3];
                        [benc dispatchThreadgroups:MTLSizeMake((q_pairs + 255u) / 256u, 1u, 1u) threadsPerThreadgroup:btpg];
                        [g_metal_batch_keepalive addObject:bufQ];
                        phase_metal_batch_record_wb_locked(bufQ, &wbQ);
                    }
                    if (k_need > 0u) {
                        PhaseRopeParamsCPU pk;
                        pk.n_heads = (uint32_t)n_kv_heads;
                        pk.head_dim = (uint32_t)head_dim;
                        pk.half_dim = (uint32_t)half;
                        size_t k_pairs = n_kv_heads * half;
                        [benc setBuffer:bufK offset:offK atIndex:0];
                        [benc setBytes:&pk length:sizeof(pk) atIndex:3];
                        [benc dispatchThreadgroups:MTLSizeMake((k_pairs + 255u) / 256u, 1u, 1u) threadsPerThreadgroup:btpg];
                        [g_metal_batch_keepalive addObject:bufK];
                        phase_metal_batch_record_wb_locked(bufK, &wbK);
                    }
                    g_metal_batch_zc += zc;
                    g_metal_batch_fb += fb;
                    encoded_in_batch = YES;
                }
                pthread_mutex_unlock(&g_metal_batch_mu);
                if (!encoded_in_batch) {
                    id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
                    id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
                    if (cmd == nil || enc == nil) {
                        rc = -1;
                    } else {
                        [enc setComputePipelineState:st.psoRopeInterleaved];
                        [enc setBuffer:bufCos offset:offCos atIndex:1];
                        [enc setBuffer:bufSin offset:offSin atIndex:2];
                        MTLSize tpg = MTLSizeMake(256u, 1u, 1u);
                        if (q_need > 0u) {
                            PhaseRopeParamsCPU pq;
                            pq.n_heads = (uint32_t)n_heads;
                            pq.head_dim = (uint32_t)head_dim;
                            pq.half_dim = (uint32_t)half;
                            size_t q_pairs = n_heads * half;
                            [enc setBuffer:bufQ offset:offQ atIndex:0];
                            [enc setBytes:&pq length:sizeof(pq) atIndex:3];
                            [enc dispatchThreadgroups:MTLSizeMake((q_pairs + 255u) / 256u, 1u, 1u) threadsPerThreadgroup:tpg];
                        }
                        if (k_need > 0u) {
                            PhaseRopeParamsCPU pk;
                            pk.n_heads = (uint32_t)n_kv_heads;
                            pk.head_dim = (uint32_t)head_dim;
                            pk.half_dim = (uint32_t)half;
                            size_t k_pairs = n_kv_heads * half;
                            [enc setBuffer:bufK offset:offK atIndex:0];
                            [enc setBytes:&pk length:sizeof(pk) atIndex:3];
                            [enc dispatchThreadgroups:MTLSizeMake((k_pairs + 255u) / 256u, 1u, 1u) threadsPerThreadgroup:tpg];
                        }
                        [enc endEncoding];
                        [cmd commit];
                        [cmd waitUntilCompleted];
                        if ([cmd status] != MTLCommandBufferStatusCompleted) {
                            rc = -1;
                        } else {
                            if (q_need > 0u) sync_writeback(bufQ, &wbQ);
                            if (k_need > 0u) sync_writeback(bufK, &wbK);
                            atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
                            atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
                            atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
                            atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
                        }
                    }
                }
            }
        }
    }
    return rc;
}


typedef struct {
    uint32_t seq_len;
    uint32_t n_heads;
    uint32_t head_dim;
    uint32_t half_dim;
} PhaseRopeInterleavedBatchedParamsCPU;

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
) {
    if (head_dim == 0u || (head_dim & 1u) != 0u) {
        return -1;
    }
    if (seq_len == 0u) {
        return 0;
    }
    if (n_heads > 0u && (n_heads > SIZE_MAX / head_dim || seq_len > SIZE_MAX / (n_heads * head_dim))) {
        return -1;
    }
    if (n_kv_heads > 0u && (n_kv_heads > SIZE_MAX / head_dim || seq_len > SIZE_MAX / (n_kv_heads * head_dim))) {
        return -1;
    }
    size_t half = head_dim / 2u;
    if (seq_len > SIZE_MAX / half) {
        return -1;
    }
    size_t q_need = seq_len * n_heads * head_dim;
    size_t k_need = seq_len * n_kv_heads * head_dim;
    size_t cs_need = seq_len * half;
    if ((q_need > 0u && (!q || q_len < q_need)) ||
        (k_need > 0u && (!k || k_len < k_need)) ||
        !cos_tab || cos_len < cs_need ||
        !sin_tab || sin_len < cs_need) {
        return -2;
    }
    if (q_need == 0u && k_need == 0u) {
        return 0;
    }
    if (seq_len > UINT32_MAX || head_dim > UINT32_MAX || n_heads > UINT32_MAX || n_kv_heads > UINT32_MAX ||
        n_heads > UINT32_MAX / half || n_kv_heads > UINT32_MAX / half ||
        q_need > SIZE_MAX / sizeof(float) || k_need > SIZE_MAX / sizeof(float) ||
        cs_need > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    int32_t rc = 0;
    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoRopeInterleavedBatched == nil) {
            rc = -1;
        } else {
            uint64_t zc = 0u, fb = 0u;
            PhaseMetalWriteback wbQ = {0}, wbK = {0}, wbCos = {0}, wbSin = {0};
            NSUInteger offQ = 0u, offK = 0u, offCos = 0u, offSin = 0u;
            id<MTLBuffer> bufQ = nil;
            id<MTLBuffer> bufK = nil;
            id<MTLBuffer> bufCos = nil;
            id<MTLBuffer> bufSin = nil;
            if (q_need > 0u) {
                bufQ = wrap_buffer_suboffset(st, (void *)q, q_need * sizeof(float), YES, &offQ, NULL, &wbQ, &zc, &fb);
                if (bufQ == nil) rc = -1;
            }
            if (rc == 0 && k_need > 0u) {
                bufK = wrap_buffer_suboffset(st, (void *)k, k_need * sizeof(float), YES, &offK, NULL, &wbK, &zc, &fb);
                if (bufK == nil) rc = -1;
            }
            if (rc == 0) {
                bufCos = wrap_buffer_suboffset(st, (void *)cos_tab, cs_need * sizeof(float), NO, &offCos, NULL, &wbCos, &zc, &fb);
                bufSin = wrap_buffer_suboffset(st, (void *)sin_tab, cs_need * sizeof(float), NO, &offSin, NULL, &wbSin, &zc, &fb);
                if (bufCos == nil || bufSin == nil) rc = -1;
            }
            if (rc == 0) {
                size_t need_wbs = ((q_need > 0u && wbQ.isWriteBack && !wbQ.isZeroCopy) ? 1u : 0u) +
                                  ((k_need > 0u && wbK.isWriteBack && !wbK.isZeroCopy) ? 1u : 0u);
                BOOL encoded_in_batch = NO;
                pthread_mutex_lock(&g_metal_batch_mu);
                if (g_metal_batch_active && g_metal_batch_enc != nil &&
                    g_metal_batch_wb_count + need_wbs <= PHASE_METAL_BATCH_MAX_OPS) {
                    id<MTLComputeCommandEncoder> benc = g_metal_batch_enc;
                    [benc setComputePipelineState:st.psoRopeInterleavedBatched];
                    [benc setBuffer:bufCos offset:offCos atIndex:1];
                    [benc setBuffer:bufSin offset:offSin atIndex:2];
                    MTLSize btpg = MTLSizeMake(256u, 1u, 1u);
                    [g_metal_batch_keepalive addObject:bufCos];
                    [g_metal_batch_keepalive addObject:bufSin];
                    if (q_need > 0u) {
                        PhaseRopeInterleavedBatchedParamsCPU pq;
                        pq.seq_len = (uint32_t)seq_len;
                        pq.n_heads = (uint32_t)n_heads;
                        pq.head_dim = (uint32_t)head_dim;
                        pq.half_dim = (uint32_t)half;
                        size_t q_pairs = n_heads * half;
                        [benc setBuffer:bufQ offset:offQ atIndex:0];
                        [benc setBytes:&pq length:sizeof(pq) atIndex:3];
                        [benc dispatchThreadgroups:MTLSizeMake((q_pairs + 255u) / 256u, seq_len, 1u) threadsPerThreadgroup:btpg];
                        [g_metal_batch_keepalive addObject:bufQ];
                        phase_metal_batch_record_wb_locked(bufQ, &wbQ);
                    }
                    if (k_need > 0u) {
                        PhaseRopeInterleavedBatchedParamsCPU pk;
                        pk.seq_len = (uint32_t)seq_len;
                        pk.n_heads = (uint32_t)n_kv_heads;
                        pk.head_dim = (uint32_t)head_dim;
                        pk.half_dim = (uint32_t)half;
                        size_t k_pairs = n_kv_heads * half;
                        [benc setBuffer:bufK offset:offK atIndex:0];
                        [benc setBytes:&pk length:sizeof(pk) atIndex:3];
                        [benc dispatchThreadgroups:MTLSizeMake((k_pairs + 255u) / 256u, seq_len, 1u) threadsPerThreadgroup:btpg];
                        [g_metal_batch_keepalive addObject:bufK];
                        phase_metal_batch_record_wb_locked(bufK, &wbK);
                    }
                    g_metal_batch_zc += zc;
                    g_metal_batch_fb += fb;
                    encoded_in_batch = YES;
                }
                pthread_mutex_unlock(&g_metal_batch_mu);
                if (!encoded_in_batch) {
                    id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
                    id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
                    if (cmd == nil || enc == nil) {
                        rc = -1;
                    } else {
                        [enc setComputePipelineState:st.psoRopeInterleavedBatched];
                        [enc setBuffer:bufCos offset:offCos atIndex:1];
                        [enc setBuffer:bufSin offset:offSin atIndex:2];
                        MTLSize tpg = MTLSizeMake(256u, 1u, 1u);
                        if (q_need > 0u) {
                            PhaseRopeInterleavedBatchedParamsCPU pq;
                            pq.seq_len = (uint32_t)seq_len;
                            pq.n_heads = (uint32_t)n_heads;
                            pq.head_dim = (uint32_t)head_dim;
                            pq.half_dim = (uint32_t)half;
                            size_t q_pairs = n_heads * half;
                            [enc setBuffer:bufQ offset:offQ atIndex:0];
                            [enc setBytes:&pq length:sizeof(pq) atIndex:3];
                            [enc dispatchThreadgroups:MTLSizeMake((q_pairs + 255u) / 256u, seq_len, 1u) threadsPerThreadgroup:tpg];
                        }
                        if (k_need > 0u) {
                            PhaseRopeInterleavedBatchedParamsCPU pk;
                            pk.seq_len = (uint32_t)seq_len;
                            pk.n_heads = (uint32_t)n_kv_heads;
                            pk.head_dim = (uint32_t)head_dim;
                            pk.half_dim = (uint32_t)half;
                            size_t k_pairs = n_kv_heads * half;
                            [enc setBuffer:bufK offset:offK atIndex:0];
                            [enc setBytes:&pk length:sizeof(pk) atIndex:3];
                            [enc dispatchThreadgroups:MTLSizeMake((k_pairs + 255u) / 256u, seq_len, 1u) threadsPerThreadgroup:tpg];
                        }
                        [enc endEncoding];
                        [cmd commit];
                        [cmd waitUntilCompleted];
                        if ([cmd status] != MTLCommandBufferStatusCompleted) {
                            rc = -1;
                        } else {
                            if (q_need > 0u) sync_writeback(bufQ, &wbQ);
                            if (k_need > 0u) sync_writeback(bufK, &wbK);
                            atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
                            atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
                            atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
                            atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
                        }
                    }
                }
            }
        }
    }
    return rc;
}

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
) {
    if (!isfinite(scale)) {
        return -1;
    }
    if (M == 0u || N == 0u) {
        return 0;
    }
    if (K == 0u) {
        if (!C || c_len < M * N) {
            return -2;
        }
        memset(C, 0, M * N * sizeof(float));
        return 0;
    }
    if (M > UINT32_MAX || N > UINT32_MAX || K > UINT32_MAX) {
        return -2;
    }
    size_t row_bytes = (K + 3u) / 4u;
    if (M > SIZE_MAX / K || N > SIZE_MAX / row_bytes || M > SIZE_MAX / N) {
        return -1;
    }
    size_t need_a = M * K;
    size_t need_w = N * row_bytes;
    size_t need_c = M * N;
    if (!A || !W_t2 || !C || a_len < need_a || w_len < need_w || c_len < need_c) {
        return -2;
    }
    if (need_a > SIZE_MAX / sizeof(float) || need_c > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        BOOL use_sg32 = (M >= 2u);
        id<MTLComputePipelineState> pso = st != nil ? (use_sg32 ? st.psoMatmulT2SG32 : st.psoMatmulT2) : nil;
        if (st == nil || pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        id<MTLBuffer> bufA = wrap_buffer(st, (void *)(uintptr_t)A, need_a * sizeof(float), NO, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_buffer(st, (void *)(uintptr_t)W_t2, need_w, NO, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer(st, (void *)C, need_c * sizeof(float), YES, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseT2MatmulParamsCPU params;
        params.M = (uint32_t)M;
        params.N = (uint32_t)N;
        params.K = (uint32_t)K;
        params.row_bytes = (uint32_t)row_bytes;
        params.scale = scale;

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        [enc setComputePipelineState:pso];
        [enc setBuffer:bufA offset:0 atIndex:0];
        [enc setBuffer:bufW offset:0 atIndex:1];
        [enc setBuffer:bufC offset:0 atIndex:2];
        [enc setBytes:&params length:sizeof(params) atIndex:3];

        MTLSize tpg = MTLSizeMake(32u, 4u, 1u);
        MTLSize grid = use_sg32 ? MTLSizeMake((N + 31u) / 32u, (M + 31u) / 32u, 1u) : MTLSizeMake((N + 15u) / 16u, M, 1u);
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufC, &wbC);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

static int32_t phase_metal_tensor_matmul_qblock_f32(
    const float *A,
    size_t a_len,
    const uint8_t *W,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K,
    size_t block_bytes,
    BOOL is_q8
) {
    if (M == 0u || N == 0u) {
        return 0;
    }
    if (K == 0u || (K % 32u) != 0u) {
        return -1;
    }
    if (M > UINT32_MAX || N > UINT32_MAX || K > UINT32_MAX) {
        return -2;
    }
    size_t n_blocks = K / 32u;
    if (n_blocks > SIZE_MAX / block_bytes) {
        return -1;
    }
    size_t row_bytes = n_blocks * block_bytes;
    if (row_bytes > UINT32_MAX || M > SIZE_MAX / K || N > SIZE_MAX / row_bytes || M > SIZE_MAX / N) {
        return -1;
    }
    size_t need_a = M * K;
    size_t need_w = N * row_bytes;
    size_t need_c = M * N;
    if (!A || !W || !C || a_len < need_a || w_len < need_w || c_len < need_c) {
        return -2;
    }
    if (need_a > SIZE_MAX / sizeof(float) || need_c > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        BOOL use_sg32 = (M >= 2u);
        id<MTLComputePipelineState> pso = nil;
        if (st != nil) {
            pso = is_q8 ? (use_sg32 ? st.psoMatmulQ8_0SG32 : st.psoMatmulQ8_0)
                        : (use_sg32 ? st.psoMatmulQ4_0SG32 : st.psoMatmulQ4_0);
        }
        if (st == nil || pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        id<MTLBuffer> bufA = wrap_buffer(st, (void *)(uintptr_t)A, need_a * sizeof(float), NO, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_buffer(st, (void *)(uintptr_t)W, need_w, NO, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer(st, (void *)C, need_c * sizeof(float), YES, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseQBlockMatmulParamsCPU params;
        params.M = (uint32_t)M;
        params.N = (uint32_t)N;
        params.K = (uint32_t)K;
        params.n_blocks = (uint32_t)n_blocks;
        params.row_bytes = (uint32_t)row_bytes;

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        [enc setComputePipelineState:pso];
        [enc setBuffer:bufA offset:0 atIndex:0];
        [enc setBuffer:bufW offset:0 atIndex:1];
        [enc setBuffer:bufC offset:0 atIndex:2];
        [enc setBytes:&params length:sizeof(params) atIndex:3];

        MTLSize tpg = MTLSizeMake(32u, 4u, 1u);
        MTLSize grid = use_sg32 ? MTLSizeMake((N + 31u) / 32u, (M + 31u) / 32u, 1u) : MTLSizeMake((N + 15u) / 16u, M, 1u);
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufC, &wbC);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    return phase_metal_tensor_matmul_qblock_f32(A, a_len, W_q8_0, w_len, C, c_len, M, N, K, 34u, YES);
}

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
) {
    return phase_metal_tensor_matmul_qblock_f32(A, a_len, W_q4_0, w_len, C, c_len, M, N, K, 18u, NO);
}


static int32_t phase_metal_tensor_matmul_kquant_f32(
    const float *A,
    size_t a_len,
    const uint8_t *W,
    size_t w_len,
    float *C,
    size_t c_len,
    size_t M,
    size_t N,
    size_t K,
    size_t block_bytes,
    int kind
) {
    if (M == 0u || N == 0u) {
        return 0;
    }
    if (K == 0u || (K % 256u) != 0u) {
        return -1;
    }
    if (M > UINT32_MAX || N > UINT32_MAX || K > UINT32_MAX) {
        return -2;
    }
    size_t n_blocks = K / 256u;
    if (n_blocks > SIZE_MAX / block_bytes) {
        return -1;
    }
    size_t row_bytes = n_blocks * block_bytes;
    if (row_bytes > UINT32_MAX || M > SIZE_MAX / K || N > SIZE_MAX / row_bytes || M > SIZE_MAX / N) {
        return -1;
    }
    size_t need_a = M * K;
    size_t need_w = N * row_bytes;
    size_t need_c = M * N;
    if (!A || !W || !C || a_len < need_a || w_len < need_w || c_len < need_c) {
        return -2;
    }
    if (need_a > SIZE_MAX / sizeof(float) || need_c > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        BOOL use_sg32 = (M >= 9u);
        BOOL use_mtiled = (!use_sg32 && M >= 2u);
        id<MTLComputePipelineState> pso = nil;
        if (st != nil) {
            if (kind == 4) pso = use_sg32 ? st.psoMatmulQ4_K_SG32 : (use_mtiled ? st.psoMatmulQ4_K_MTiled : st.psoMatmulQ4_K);
            else if (kind == 5) pso = use_sg32 ? st.psoMatmulQ5_K_SG32 : (use_mtiled ? st.psoMatmulQ5_K_MTiled : st.psoMatmulQ5_K);
            else if (kind == 6) pso = use_sg32 ? st.psoMatmulQ6_K_SG32 : (use_mtiled ? st.psoMatmulQ6_K_MTiled : st.psoMatmulQ6_K);
        }
        id<MTLComputePipelineState> tensor_pso = st != nil ? phase_metal_tensor_pso(st, kind, M) : nil;
        if (tensor_pso != nil) {
            pso = tensor_pso;
        }
        if (st == nil || pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        id<MTLBuffer> bufA = wrap_buffer(st, (void *)(uintptr_t)A, need_a * sizeof(float), NO, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_buffer(st, (void *)(uintptr_t)W, need_w, NO, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer(st, (void *)C, need_c * sizeof(float), YES, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseQBlockMatmulParamsCPU params;
        params.M = (uint32_t)M;
        params.N = (uint32_t)N;
        params.K = (uint32_t)K;
        params.n_blocks = (uint32_t)n_blocks;
        params.row_bytes = (uint32_t)row_bytes;

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }

        if (phase_metal_bind_matmul(st, enc, pso, bufA, 0u, bufW, 0u, bufC, 0u, &params, sizeof(params), nil) != 0) {
            [enc endEncoding];
            return -1;
        }

        MTLSize tpg = use_sg32 ? MTLSizeMake(32u, 4u, 1u) : (use_mtiled ? MTLSizeMake(32u, 8u, 1u) : MTLSizeMake(32u, 2u, 1u));
        MTLSize grid = use_sg32 ? MTLSizeMake((N + 31u) / 32u, (M + 31u) / 32u, 1u) : (use_mtiled ? MTLSizeMake((N + 7u) / 8u, (M + 7u) / 8u, 1u) : MTLSizeMake((N + 3u) / 4u, M, 1u));
        if (tensor_pso != nil) {
            const size_t tm = (tensor_pso == st.psoMatmulQ4_K_Tensor256 || tensor_pso == st.psoMatmulQ6_K_Tensor256) ? 256u : 128u;
            grid.height = (M + tm - 1u) / tm;
        }
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufC, &wbC);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    return phase_metal_tensor_matmul_kquant_f32(A, a_len, W_q4_k, w_len, C, c_len, M, N, K, 144u, 4);
}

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
) {
    return phase_metal_tensor_matmul_kquant_f32(A, a_len, W_q5_k, w_len, C, c_len, M, N, K, 176u, 5);
}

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
) {
    return phase_metal_tensor_matmul_kquant_f32(A, a_len, W_q6_k, w_len, C, c_len, M, N, K, 210u, 6);
}

typedef void (*phase_mmap_close_hook_t)(int64_t handle, const uint8_t *base, size_t size);
extern int32_t phase_mmap_get_mapping(int64_t handle, const uint8_t **out_base, size_t *out_size);
extern void phase_mmap_set_close_hook(phase_mmap_close_hook_t hook);

#define PHASE_METAL_MMAP_CACHE_SLOTS 64

typedef struct {
    int64_t handle;
    const uint8_t *base;
    size_t map_size;
    size_t aligned_len;
    __strong id<MTLBuffer> buf;
} PhaseMetalMmapCacheEntry;

static pthread_mutex_t g_metal_mmap_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static PhaseMetalMmapCacheEntry g_metal_mmap_cache[PHASE_METAL_MMAP_CACHE_SLOTS];
static pthread_once_t g_metal_mmap_hook_once = PTHREAD_ONCE_INIT;

static void phase_metal_mmap_on_close(int64_t handle, const uint8_t *base, size_t size) {
    (void)base;
    (void)size;
    if (handle < 1 || handle > PHASE_METAL_MMAP_CACHE_SLOTS) {
        return;
    }
    pthread_mutex_lock(&g_metal_mmap_cache_mu);
    PhaseMetalMmapCacheEntry *e = &g_metal_mmap_cache[handle - 1];
    e->handle = 0;
    e->base = NULL;
    e->map_size = 0u;
    e->aligned_len = 0u;
    e->buf = nil;
    pthread_mutex_unlock(&g_metal_mmap_cache_mu);
}

static void phase_metal_mmap_register_hook(void) {
    phase_mmap_set_close_hook(phase_metal_mmap_on_close);
}

static id<MTLBuffer> wrap_mmap_window(
    PhaseMetalState *st,
    int64_t handle,
    const uint8_t *base,
    size_t map_size,
    size_t off,
    size_t need_bytes,
    NSUInteger *out_rel_off,
    PhaseMetalWriteback *wb,
    uint64_t *zc,
    uint64_t *fb
) {
    memset(wb, 0, sizeof(*wb));
    *out_rel_off = 0u;
    pthread_once(&g_metal_mmap_hook_once, phase_metal_mmap_register_hook);

    size_t ps = st.pageSize;
    if (ps >= 4096u && (ps & (ps - 1u)) == 0u) {
        size_t page_mask = ps - 1u;
        uintptr_t base_addr = (uintptr_t)base;
        static NSUInteger g_metal_max_buf_len = 0u;
        NSUInteger max_len = g_metal_max_buf_len;
        if (max_len == 0u) { max_len = [st.device maxBufferLength]; g_metal_max_buf_len = max_len; }

        // Fast path: cache one whole-file zero-copy MTLBuffer per mmap handle so
        // repeated layer projections avoid per-matmul GPU VM pin/unpin syscalls.
        if (handle >= 1 && handle <= PHASE_METAL_MMAP_CACHE_SLOTS &&
            (off & 3u) == 0u &&
            (base_addr & page_mask) == 0u &&
            map_size > 0u &&
            map_size <= SIZE_MAX - page_mask) {
            size_t aligned_map_len = (map_size + page_mask) & ~page_mask;
            if (aligned_map_len > 0u && aligned_map_len <= (size_t)max_len) {
                id<MTLBuffer> cached = nil;
                pthread_mutex_lock(&g_metal_mmap_cache_mu);
                PhaseMetalMmapCacheEntry *e = &g_metal_mmap_cache[handle - 1];
                if (e->handle == handle && e->base == base && e->map_size == map_size && e->buf != nil) {
                    cached = e->buf;
                }
                pthread_mutex_unlock(&g_metal_mmap_cache_mu);

                if (cached == nil) {
                    id<MTLBuffer> fresh = [st.device newBufferWithBytesNoCopy:(void *)base_addr
                                                                       length:aligned_map_len
                                                                      options:(MTLResourceStorageModeShared | MTLResourceHazardTrackingModeUntracked)
                                                                  deallocator:nil];
                    if (fresh != nil) {
                        pthread_mutex_lock(&g_metal_mmap_cache_mu);
                        PhaseMetalMmapCacheEntry *e2 = &g_metal_mmap_cache[handle - 1];
                        e2->handle = handle;
                        e2->base = base;
                        e2->map_size = map_size;
                        e2->aligned_len = aligned_map_len;
                        e2->buf = fresh;
                        cached = fresh;
                        pthread_mutex_unlock(&g_metal_mmap_cache_mu);
                    }
                }
                if (cached != nil) {
                    *out_rel_off = (NSUInteger)off;
                    (*zc)++;
                    return cached;
                }
            }
        }

        // Sub-window zero-copy path for files exceeding maxBufferLength.
        size_t page_start = off & ~page_mask;
        size_t rel_off = off - page_start;
        if ((rel_off & 3u) == 0u && off <= SIZE_MAX - need_bytes) {
            size_t end_byte = off + need_bytes;
            if (end_byte <= SIZE_MAX - page_mask) {
                size_t win_end = (end_byte + page_mask) & ~page_mask;
                size_t win_len = win_end - page_start;
                uintptr_t win_addr = (uintptr_t)(base + page_start);
                if (win_len > 0u &&
                    (win_addr & page_mask) == 0u &&
                    win_len <= (size_t)max_len) {
                    id<MTLBuffer> buf = [st.device newBufferWithBytesNoCopy:(void *)win_addr
                                                                     length:win_len
                                                                    options:MTLResourceStorageModeShared
                                                                deallocator:nil];
                    if (buf != nil) {
                        *out_rel_off = (NSUInteger)rel_off;
                        (*zc)++;
                        return buf;
                    }
                }
            }
        }
    }
    return wrap_buffer(st, (void *)(uintptr_t)(base + off), need_bytes, NO, wb, zc, fb);
}


static int32_t phase_metal_async_drain_one_locked(void) {
    if (g_metal_async_count == 0u) {
        return 0;
    }
    size_t idx = g_metal_async_head;
    PhaseMetalInflightBatch *slot = &g_metal_async_ring[idx];
    id<MTLCommandBuffer> cmd = slot->cmd;
    PhaseMetalState *st = slot->state;
    NSMutableArray *ka = slot->keepalive;
    PhaseMetalBatchWriteback *wbs = slot->wbs;
    size_t wb_count = slot->wb_count;
    uint64_t zc = slot->zc;
    uint64_t fb = slot->fb;

    slot->cmd = nil;
    slot->state = nil;
    slot->keepalive = nil;
    slot->wbs = NULL;
    slot->wb_count = 0u;
    slot->zc = 0u;
    slot->fb = 0u;
    g_metal_async_head = (g_metal_async_head + 1u) % PHASE_METAL_ASYNC_MAX_INFLIGHT;
    g_metal_async_count -= 1u;
    atomic_store_explicit(&g_metal_async_inflight_atomic, (uint32_t)g_metal_async_count, memory_order_release);

    [cmd waitUntilCompleted];
    BOOL ok = ([cmd status] == MTLCommandBufferStatusCompleted);
    if (ok) {
        for (size_t i = 0u; i < wb_count; ++i) {
            sync_writeback(wbs[i].bufC, &wbs[i].wbC);
        }
        if (st != nil) {
            atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
            atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        }
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
    }
    if (wbs != NULL) {
        for (size_t i = 0u; i < wb_count; ++i) {
            wbs[i].bufC = nil;
        }
        free(wbs);
    }
    [ka removeAllObjects];
    return ok ? 0 : -1;
}

typedef struct {
    BOOL active;
    float *a;
    size_t rows;
    size_t dim;
    id<MTLBuffer> bufA;
    NSUInteger offA;
    id<MTLBuffer> bufB;
    NSUInteger offB;
    PhaseMetalWriteback wbA;
    PhaseBiasAddParamsCPU params;
    MTLSize grid;
    MTLSize tpg;
    uint64_t zc;
    uint64_t fb;
} PhasePendingBias;

static PhasePendingBias g_pending_bias[4];
static size_t g_pending_bias_count = 0u;

static void phase_metal_flush_pending_bias_locked(void) {
    if (g_pending_bias_count == 0u) {
        return;
    }
    if (!g_metal_batch_active || g_metal_batch_enc == nil || g_metal_batch_state == nil || g_metal_batch_state.psoBiasAdd == nil) {
        for (size_t i = 0u; i < 4u; ++i) {
            g_pending_bias[i].active = NO;
            g_pending_bias[i].bufA = nil;
            g_pending_bias[i].bufB = nil;
        }
        g_pending_bias_count = 0u;
        return;
    }
    id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
    [enc setComputePipelineState:g_metal_batch_state.psoBiasAdd];
    for (size_t i = 0u; i < 4u; ++i) {
        if (!g_pending_bias[i].active) {
            continue;
        }
        [enc setBuffer:g_pending_bias[i].bufA offset:g_pending_bias[i].offA atIndex:0];
        [enc setBuffer:g_pending_bias[i].bufB offset:g_pending_bias[i].offB atIndex:1];
        [enc setBytes:&g_pending_bias[i].params length:sizeof(g_pending_bias[i].params) atIndex:2];
        [enc dispatchThreadgroups:g_pending_bias[i].grid threadsPerThreadgroup:g_pending_bias[i].tpg];
        [g_metal_batch_keepalive addObject:g_pending_bias[i].bufA];
        [g_metal_batch_keepalive addObject:g_pending_bias[i].bufB];
        phase_metal_batch_record_wb_locked(g_pending_bias[i].bufA, &g_pending_bias[i].wbA);
        g_metal_batch_zc += g_pending_bias[i].zc;
        g_metal_batch_fb += g_pending_bias[i].fb;
        g_pending_bias[i].active = NO;
        g_pending_bias[i].bufA = nil;
        g_pending_bias[i].bufB = nil;
    }
    g_pending_bias_count = 0u;
}

static int32_t phase_metal_batch_commit_locked(void) {
    phase_metal_flush_pending_bias_locked();
    g_half_rows_of.buf = NULL;
    g_half_rows_in_flight = NO;
    g_half_rows_preserve_barrier = NO;
    if (!g_metal_batch_active) {
        return -1;
    }
    PhaseMetalState *st = g_metal_batch_state;
    id<MTLCommandBuffer> cmd = g_metal_batch_cmd;
    id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
    size_t wb_count = g_metal_batch_wb_count;
    uint64_t zc = g_metal_batch_zc;
    uint64_t fb = g_metal_batch_fb;

    [enc endEncoding];
    [cmd commit];

    BOOL prev_ok = YES;
    while (g_metal_async_count > 0u) {
        if (phase_metal_async_drain_one_locked() != 0) {
            prev_ok = NO;
        }
    }

    static int g_gpu_prof = -1;
    if (g_gpu_prof < 0) { const char *e = getenv("PHASE_METAL_GPU_PROFILE"); g_gpu_prof = (e && e[0] == '1') ? 1 : 0; }
    [cmd waitUntilCompleted];
    BOOL ok = prev_ok && ([cmd status] == MTLCommandBufferStatusCompleted);
    if (g_gpu_prof == 1 && ok) {
        double gpu_ms = (cmd.GPUEndTime - cmd.GPUStartTime) * 1000.0;
        double kern_ms = (cmd.kernelEndTime - cmd.kernelStartTime) * 1000.0;
        fprintf(stderr, "GPU_PROF gpu_ms=%.3f kern_ms=%.3f wb=%zu zc=%llu fb=%llu\n", gpu_ms, kern_ms, wb_count, (unsigned long long)zc, (unsigned long long)fb);
    }

    if (ok) {
        for (size_t i = 0u; i < wb_count; ++i) {
            sync_writeback(g_metal_batch_wbs[i].bufC, &g_metal_batch_wbs[i].wbC);
        }
        if (st != nil) {
            atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
            atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        }
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
    }

    for (size_t i = 0u; i < wb_count; ++i) {
        g_metal_batch_wbs[i].bufC = nil;
        memset(&g_metal_batch_wbs[i].wbC, 0, sizeof(g_metal_batch_wbs[i].wbC));
    }
    g_metal_batch_wb_count = 0u;
    g_metal_batch_zc = 0u;
    g_metal_batch_fb = 0u;
    [g_metal_batch_keepalive removeAllObjects];
    g_metal_batch_keepalive = nil;
    g_metal_batch_last_bufW = nil;
    g_metal_batch_enc = nil;
    g_metal_batch_cmd = nil;
    g_metal_batch_state = nil;
    g_metal_batch_active = NO;
    return ok ? 0 : -1;
}

int32_t phase_metal_batch_commit_async(void) {
    @autoreleasepool {
        pthread_mutex_lock(&g_metal_batch_mu);
        if (!g_metal_batch_active) {
            pthread_mutex_unlock(&g_metal_batch_mu);
            return -1;
        }
        int32_t drain_rc = 0;
        if (g_metal_async_count >= PHASE_METAL_ASYNC_MAX_INFLIGHT) {
            drain_rc = phase_metal_async_drain_one_locked();
        }
        PhaseMetalState *st = g_metal_batch_state;
        id<MTLCommandBuffer> cmd = g_metal_batch_cmd;
        id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
        NSMutableArray *ka = g_metal_batch_keepalive;
        size_t wb_count = g_metal_batch_wb_count;
        uint64_t zc = g_metal_batch_zc;
        uint64_t fb = g_metal_batch_fb;

        PhaseMetalBatchWriteback *wbs_copy = NULL;
        if (wb_count > 0u) {
            wbs_copy = (PhaseMetalBatchWriteback *)calloc(wb_count, sizeof(PhaseMetalBatchWriteback));
            if (wbs_copy == NULL) {
                pthread_mutex_unlock(&g_metal_batch_mu);
                return -1;
            }
            for (size_t i = 0u; i < wb_count; ++i) {
                wbs_copy[i].bufC = g_metal_batch_wbs[i].bufC;
                wbs_copy[i].wbC = g_metal_batch_wbs[i].wbC;
                g_metal_batch_wbs[i].bufC = nil;
                memset(&g_metal_batch_wbs[i].wbC, 0, sizeof(g_metal_batch_wbs[i].wbC));
            }
        }

        [enc endEncoding];
        [cmd commit];

        size_t tail = (g_metal_async_head + g_metal_async_count) % PHASE_METAL_ASYNC_MAX_INFLIGHT;
        g_metal_async_ring[tail].cmd = cmd;
        g_metal_async_ring[tail].state = st;
        g_metal_async_ring[tail].keepalive = ka;
        g_metal_async_ring[tail].wbs = wbs_copy;
        g_metal_async_ring[tail].wb_count = wb_count;
        g_metal_async_ring[tail].zc = zc;
        g_metal_async_ring[tail].fb = fb;
        g_metal_async_count += 1u;
        atomic_store_explicit(&g_metal_async_inflight_atomic, (uint32_t)g_metal_async_count, memory_order_release);

        g_metal_batch_wb_count = 0u;
        g_metal_batch_zc = 0u;
        g_metal_batch_fb = 0u;
        g_metal_batch_keepalive = nil;
    g_metal_batch_last_bufW = nil;
        g_metal_batch_enc = nil;
        g_metal_batch_cmd = nil;
        g_metal_batch_state = nil;
        g_metal_batch_active = NO;
        pthread_mutex_unlock(&g_metal_batch_mu);
        return drain_rc;
    }
}

int32_t phase_metal_batch_wait(void) {
    @autoreleasepool {
        pthread_mutex_lock(&g_metal_batch_mu);
        int32_t rc = 0;
        while (g_metal_async_count > 0u) {
            if (phase_metal_async_drain_one_locked() != 0) {
                rc = -1;
            }
        }
        pthread_mutex_unlock(&g_metal_batch_mu);
        return rc;
    }
}

int32_t phase_metal_batch_begin(void) {
    @autoreleasepool {
        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active) {
            pthread_mutex_unlock(&g_metal_batch_mu);
            return -1;
        }
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil) {
            pthread_mutex_unlock(&g_metal_batch_mu);
            return -1;
        }
        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            pthread_mutex_unlock(&g_metal_batch_mu);
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoderWithDispatchType:MTLDispatchTypeConcurrent];
        if (enc == nil) {
            pthread_mutex_unlock(&g_metal_batch_mu);
            return -1;
        }
        g_metal_batch_state = st;
        g_metal_batch_cmd = cmd;
        g_metal_batch_enc = enc;
        g_metal_batch_keepalive = [[NSMutableArray alloc] initWithCapacity:1024];
            g_metal_batch_last_bufW = nil;
        g_metal_batch_wb_count = 0u;
        g_metal_batch_zc = 0u;
        g_metal_batch_fb = 0u;
        g_half_rows_of.buf = NULL;
        g_half_rows_in_flight = NO;
        g_half_rows_preserve_barrier = NO;
        g_metal_batch_active = YES;
        pthread_mutex_unlock(&g_metal_batch_mu);
        return 0;
    }
}

int32_t phase_metal_batch_commit(void) {
    @autoreleasepool {
        pthread_mutex_lock(&g_metal_batch_mu);
        int32_t rc = phase_metal_batch_commit_locked();
        pthread_mutex_unlock(&g_metal_batch_mu);
        return rc;
    }
}

int32_t phase_metal_batch_barrier(void) {
    @autoreleasepool {
        pthread_mutex_lock(&g_metal_batch_mu);
        if (!g_metal_batch_active || g_metal_batch_enc == nil) {
            pthread_mutex_unlock(&g_metal_batch_mu);
            return -1;
        }
        phase_metal_flush_pending_bias_locked();
        BOOL needs_host_sync = NO;
        for (size_t i = 0u; i < g_metal_batch_wb_count; ++i) {
            if (g_metal_batch_wbs[i].wbC.isWriteBack && !g_metal_batch_wbs[i].wbC.isZeroCopy) {
                needs_host_sync = YES;
                break;
            }
        }
        if (needs_host_sync) {
            PhaseMetalState *st = g_metal_batch_state;
            int32_t frc = phase_metal_batch_commit_locked();
            if (frc != 0 || st == nil) {
                pthread_mutex_unlock(&g_metal_batch_mu);
                return -1;
            }
            id<MTLCommandBuffer> ncmd = [st.queue commandBuffer];
            id<MTLComputeCommandEncoder> nenc = ncmd ? [ncmd computeCommandEncoderWithDispatchType:MTLDispatchTypeConcurrent] : nil;
            if (ncmd == nil || nenc == nil) {
                pthread_mutex_unlock(&g_metal_batch_mu);
                return -1;
            }
            g_metal_batch_state = st;
            g_metal_batch_cmd = ncmd;
            g_metal_batch_enc = nenc;
            g_metal_batch_keepalive = [[NSMutableArray alloc] initWithCapacity:1024];
            g_metal_batch_last_bufW = nil;
            g_metal_batch_wb_count = 0u;
            g_metal_batch_zc = 0u;
            g_metal_batch_fb = 0u;
            g_metal_batch_active = YES;
        } else {
            [g_metal_batch_enc memoryBarrierWithScope:MTLBarrierScopeBuffers];
            if (g_half_rows_preserve_barrier) {
                g_half_rows_preserve_barrier = NO;
            } else {
                g_half_rows_of.buf = NULL;
            }
            g_half_rows_in_flight = NO;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);
        return 0;
    }
}

static int32_t phase_metal_dispatch_mmap_matmul_tpg_ex(
    PhaseMetalState *st,
    id<MTLComputePipelineState> pso,
    id<MTLBuffer> bufA,
    NSUInteger offA,
    BOOL cA,
    id<MTLBuffer> bufW,
    NSUInteger rel_off,
    id<MTLBuffer> bufC,
    NSUInteger offC,
    BOOL cC,
    const PhaseMetalWriteback *wbC,
    const void *params_ptr,
    size_t params_len,
    size_t grid_x,
    size_t grid_y,
    NSUInteger tpg_y,
    uint64_t zc,
    uint64_t fb
) {
    pthread_mutex_lock(&g_metal_batch_mu);
    if (g_metal_batch_active) {
        if (wbC->isWriteBack && !wbC->isZeroCopy && g_metal_batch_wb_count >= PHASE_METAL_BATCH_MAX_OPS) {
            int32_t frc = phase_metal_batch_commit_locked();
            if (frc != 0) {
                pthread_mutex_unlock(&g_metal_batch_mu);
                return -1;
            }
            id<MTLCommandBuffer> ncmd = [st.queue commandBuffer];
            id<MTLComputeCommandEncoder> nenc = ncmd ? [ncmd computeCommandEncoder] : nil;
            if (ncmd == nil || nenc == nil) {
                pthread_mutex_unlock(&g_metal_batch_mu);
                return -1;
            }
            g_metal_batch_state = st;
            g_metal_batch_cmd = ncmd;
            g_metal_batch_enc = nenc;
            g_metal_batch_keepalive = [[NSMutableArray alloc] initWithCapacity:1024];
            g_metal_batch_last_bufW = nil;
            g_metal_batch_wb_count = 0u;
            g_metal_batch_zc = 0u;
            g_metal_batch_fb = 0u;
            g_metal_batch_active = YES;
        }
        id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
        if (phase_metal_bind_matmul(st, enc, pso, bufA, offA, bufW, rel_off, bufC, offC, params_ptr, params_len, g_metal_batch_keepalive) != 0) {
            pthread_mutex_unlock(&g_metal_batch_mu);
            return -1;
        }
        MTLSize tpg = MTLSizeMake(32u, tpg_y, 1u);
        MTLSize grid = MTLSizeMake(grid_x, grid_y, 1u);
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];

        if (!cA) [g_metal_batch_keepalive addObject:bufA];
        if (bufW != g_metal_batch_last_bufW) { [g_metal_batch_keepalive addObject:bufW]; g_metal_batch_last_bufW = bufW; }
        if (!cC) [g_metal_batch_keepalive addObject:bufC];
        phase_metal_batch_record_wb_locked(bufC, wbC);
        g_metal_batch_zc += zc;
        g_metal_batch_fb += fb;
        pthread_mutex_unlock(&g_metal_batch_mu);
        return 0;
    }
    pthread_mutex_unlock(&g_metal_batch_mu);

    id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
    if (cmd == nil) {
        return -1;
    }
    id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
    if (enc == nil) {
        return -1;
    }
    if (phase_metal_bind_matmul(st, enc, pso, bufA, offA, bufW, rel_off, bufC, offC, params_ptr, params_len, nil) != 0) {
        [enc endEncoding];
        return -1;
    }

    MTLSize tpg = MTLSizeMake(32u, tpg_y, 1u);
    MTLSize grid = MTLSizeMake(grid_x, grid_y, 1u);
    [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
    [enc endEncoding];

    [cmd commit];
    [cmd waitUntilCompleted];
    if ([cmd status] != MTLCommandBufferStatusCompleted) {
        return -1;
    }

    sync_writeback(bufC, wbC);
    atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
    atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
    atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
    return 0;
}


static int32_t phase_metal_dispatch_mmap_matmul_tpg(
    PhaseMetalState *st,
    id<MTLComputePipelineState> pso,
    id<MTLBuffer> bufA,
    NSUInteger offA,
    id<MTLBuffer> bufW,
    NSUInteger rel_off,
    id<MTLBuffer> bufC,
    NSUInteger offC,
    const PhaseMetalWriteback *wbC,
    const void *params_ptr,
    size_t params_len,
    size_t grid_x,
    size_t grid_y,
    NSUInteger tpg_y,
    uint64_t zc,
    uint64_t fb
) {
    return phase_metal_dispatch_mmap_matmul_tpg_ex(
        st, pso, bufA, offA, NO, bufW, rel_off, bufC, offC, NO, wbC,
        params_ptr, params_len, grid_x, grid_y, tpg_y, zc, fb
    );
}

static int32_t phase_metal_dispatch_mmap_matmul(
    PhaseMetalState *st,
    id<MTLComputePipelineState> pso,
    id<MTLBuffer> bufA,
    NSUInteger offA,
    id<MTLBuffer> bufW,
    NSUInteger rel_off,
    id<MTLBuffer> bufC,
    NSUInteger offC,
    const PhaseMetalWriteback *wbC,
    const void *params_ptr,
    size_t params_len,
    size_t rows,
    size_t batch,
    uint64_t zc,
    uint64_t fb
) {
    return phase_metal_dispatch_mmap_matmul_tpg(
        st, pso, bufA, offA, bufW, rel_off, bufC, offC, wbC, params_ptr, params_len, rows, batch, 1u, zc, fb
    );
}

static int32_t phase_metal_mmap_matmul_kquant_f32_impl(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols,
    size_t block_bytes,
    int kind
) {
    if (handle < 1 || byte_offset < 0) {
        return -1;
    }
    const uint8_t *base = NULL;
    size_t map_size = 0u;
    if (phase_mmap_get_mapping(handle, &base, &map_size) != 0) {
        return -1;
    }
    size_t off = (size_t)byte_offset;
    if (off > map_size) {
        return -1;
    }
    if (batch == 0u || rows == 0u || cols == 0u) {
        return 0;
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
    if (n_blocks > SIZE_MAX / block_bytes) {
        return -3;
    }
    size_t row_bytes = n_blocks * block_bytes;
    if (rows > SIZE_MAX / row_bytes) {
        return -3;
    }
    size_t need_w = rows * row_bytes;
    if (need_w > map_size - off) {
        return -2;
    }
    if (batch > UINT32_MAX || rows > UINT32_MAX || cols > UINT32_MAX ||
        n_blocks > UINT32_MAX || row_bytes > UINT32_MAX) {
        return -3;
    }
    if (need_x > SIZE_MAX / sizeof(float) || need_out > SIZE_MAX / sizeof(float)) {
        return -3;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil) {
            return -1;
        }
        BOOL use_sg32 = (batch >= 9u);
        /* The one and few row Q4_K routines read whole words. Weights at an odd address go to the one that reads bytes. */
        const BOOL odd = kind == 4 && (off & 3u) != 0u;
        BOOL use_mtiled = (!use_sg32 && (batch >= 2u || odd));
        id<MTLComputePipelineState> pso = nil;
        if (kind == 4) {
            pso = use_sg32 ? st.psoMatmulQ4_K_SG32 : (use_mtiled ? st.psoMatmulQ4_K_MTiled : st.psoMatmulQ4_K);
        } else if (kind == 5) {
            pso = use_sg32 ? st.psoMatmulQ5_K_SG32 : (use_mtiled ? st.psoMatmulQ5_K_MTiled : st.psoMatmulQ5_K);
        } else {
            pso = use_sg32 ? st.psoMatmulQ6_K_SG32 : (use_mtiled ? st.psoMatmulQ6_K_MTiled : st.psoMatmulQ6_K);
        }
        id<MTLComputePipelineState> tensor_pso = phase_metal_tensor_pso(st, kind, batch);
        if (tensor_pso != nil) {
            pso = tensor_pso;
        }
        id<MTLComputePipelineState> few_pso = (batch >= 2u && batch <= 8u && !odd) ? [st rowsPsoForKind:kind batch:batch] : nil;
        const BOOL use_few = (few_pso != nil);
        if (use_few) {
            pso = few_pso;
        }
        size_t nr_decode = 1u;
        size_t nr_q6 = 0u;
        if (kind == 4 && batch == 1u && !odd && !use_few && tensor_pso == nil) {
            id<MTLComputePipelineState> dpso = (rows >= 8192u) ? st.psoMatmulQ4_K_NR4 : st.psoMatmulQ4_K_NR2;
            if (dpso != nil) {
                pso = dpso;
                nr_decode = (rows >= 8192u) ? 4u : 2u;
            }
        } else if (kind == 6 && batch == 1u && !use_few && tensor_pso == nil) {
            id<MTLComputePipelineState> dpso = (rows >= 8192u) ? st.psoMatmulQ6_K_NR8 : st.psoMatmulQ6_K_NR4;
            if (dpso != nil) {
                pso = dpso;
                nr_q6 = (rows >= 8192u) ? 8u : 4u;
            }
        }
        if (pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        NSUInteger rel_off = 0u;
        NSUInteger offA = 0u, offC = 0u;
        BOOL cA = NO, cC = NO;
        id<MTLBuffer> bufA = wrap_buffer_suboffset(st, (void *)(uintptr_t)x, need_x * sizeof(float), NO, &offA, &cA, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_mmap_window(st, handle, base, map_size, off, need_w, &rel_off, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer_suboffset(st, (void *)out, need_out * sizeof(float), YES, &offC, &cC, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseQBlockMatmulParamsCPU params;
        params.M = (uint32_t)batch;
        params.N = (uint32_t)rows;
        params.K = (uint32_t)cols;
        params.n_blocks = (uint32_t)n_blocks;
        params.row_bytes = (uint32_t)row_bytes;

        size_t grid_x = use_sg32 ? ((rows + 31u) / 32u) : (use_mtiled ? ((rows + 7u) / 8u) : ((rows + 3u) / 4u));
        size_t grid_y = use_sg32 ? ((batch + 31u) / 32u) : (use_mtiled ? ((batch + 7u) / 8u) : batch);
        NSUInteger tpg_y = use_sg32 ? 4u : (use_mtiled ? 8u : 2u);
        if (tensor_pso != nil) {
            const size_t tm = (tensor_pso == st.psoMatmulQ4_K_Tensor256 || tensor_pso == st.psoMatmulQ6_K_Tensor256) ? 256u : 128u;
            grid_y = (batch + tm - 1u) / tm;
        }
        if (use_few) {
            grid_x = kind == 4 ? (rows + 7u) / 8u : (rows + 3u) / 4u;
            grid_y = 1u;
            tpg_y = 2u;
        } else if (nr_decode > 1u) {
            grid_x = (rows + nr_decode * 4u - 1u) / (nr_decode * 4u);
            grid_y = 1u;
            tpg_y = 2u;
        } else if (nr_q6 > 0u) {
            grid_x = (rows + nr_q6 * 2u - 1u) / (nr_q6 * 2u);
            grid_y = 1u;
            tpg_y = 2u;
        }
        return phase_metal_dispatch_mmap_matmul_tpg_ex(
            st, pso, bufA, offA, cA, bufW, rel_off, bufC, offC, cC, &wbC, &params, sizeof(params), grid_x, grid_y, tpg_y, zc, fb
        );
    }
}

static int32_t phase_metal_mmap_matmul_q16_f32_impl(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols,
    int is_bf16
) {
    if (handle < 1 || byte_offset < 0) {
        return -1;
    }
    const uint8_t *base = NULL;
    size_t map_size = 0u;
    if (phase_mmap_get_mapping(handle, &base, &map_size) != 0) {
        return -1;
    }
    size_t off = (size_t)byte_offset;
    if (off > map_size) {
        return -1;
    }
    if (batch == 0u || rows == 0u || cols == 0u) {
        return 0;
    }
    if (batch > SIZE_MAX / cols || batch > SIZE_MAX / rows || rows > SIZE_MAX / cols) {
        return -3;
    }
    size_t need_x = batch * cols;
    size_t need_out = batch * rows;
    if (x == NULL || out == NULL || x_len < need_x || out_len < need_out) {
        return -2;
    }
    size_t nk = rows * cols;
    if (nk > SIZE_MAX / sizeof(uint16_t)) {
        return -3;
    }
    size_t need_w = nk * sizeof(uint16_t);
    if (need_w > map_size - off) {
        return -2;
    }
    if (batch > UINT32_MAX || rows > UINT32_MAX || cols > UINT32_MAX) {
        return -3;
    }
    if (need_x > SIZE_MAX / sizeof(float) || need_out > SIZE_MAX / sizeof(float)) {
        return -3;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil) {
            return -1;
        }
        BOOL use_bf16_rows = (is_bf16 && batch >= 2u && batch <= 8u);
        BOOL use_sg32 = is_bf16 ? (batch >= 9u) : (batch >= 2u);
        id<MTLComputePipelineState> pso = is_bf16
            ? (use_sg32 ? st.psoMatmulBf16SG32 : st.psoMatmulBf16)
            : (use_sg32 ? st.psoMatmulF16SG32 : st.psoMatmulF16);
        if (pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        NSUInteger rel_off = 0u;
        NSUInteger offA = 0u, offC = 0u;
        BOOL cA = NO, cC = NO;
        id<MTLBuffer> bufA = wrap_buffer_suboffset(st, (void *)(uintptr_t)x, need_x * sizeof(float), NO, &offA, &cA, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_mmap_window(st, handle, base, map_size, off, need_w, &rel_off, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer_suboffset(st, (void *)out, need_out * sizeof(float), YES, &offC, &cC, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseQ16MatmulParamsCPU params;
        params.M = (uint32_t)batch;
        params.N = (uint32_t)rows;
        params.K = (uint32_t)cols;

        size_t grid_x = use_sg32 ? ((rows + 31u) / 32u) : (use_bf16_rows ? ((rows + 7u) / 8u) : ((rows + 15u) / 16u));
        size_t grid_y = use_sg32 ? ((batch + 31u) / 32u) : (use_bf16_rows ? 1u : batch);
        NSUInteger tpg_y = 4u;
        return phase_metal_dispatch_mmap_matmul_tpg_ex(
            st, pso, bufA, offA, cA, bufW, rel_off, bufC, offC, cC, &wbC, &params, sizeof(params), grid_x, grid_y, tpg_y, zc, fb
        );
    }
}

int32_t phase_metal_mmap_matmul_q4_k_f32(
    int64_t handle, int64_t byte_offset,
    const float *x, size_t x_len,
    float *out, size_t out_len,
    size_t batch, size_t rows, size_t cols
) {
    return phase_metal_mmap_matmul_kquant_f32_impl(handle, byte_offset, x, x_len, out, out_len, batch, rows, cols, 144u, 4);
}

int32_t phase_metal_mmap_matmul_q5_k_f32(
    int64_t handle, int64_t byte_offset,
    const float *x, size_t x_len,
    float *out, size_t out_len,
    size_t batch, size_t rows, size_t cols
) {
    return phase_metal_mmap_matmul_kquant_f32_impl(handle, byte_offset, x, x_len, out, out_len, batch, rows, cols, 176u, 5);
}

int32_t phase_metal_mmap_matmul_q6_k_f32(
    int64_t handle, int64_t byte_offset,
    const float *x, size_t x_len,
    float *out, size_t out_len,
    size_t batch, size_t rows, size_t cols
) {
    return phase_metal_mmap_matmul_kquant_f32_impl(handle, byte_offset, x, x_len, out, out_len, batch, rows, cols, 210u, 6);
}

int32_t phase_metal_mmap_matmul_bf16_f32(
    int64_t handle, int64_t byte_offset,
    const float *x, size_t x_len,
    float *out, size_t out_len,
    size_t batch, size_t rows, size_t cols
) {
    return phase_metal_mmap_matmul_q16_f32_impl(handle, byte_offset, x, x_len, out, out_len, batch, rows, cols, 1);
}

int32_t phase_metal_mmap_matmul_f16_f32(
    int64_t handle, int64_t byte_offset,
    const float *x, size_t x_len,
    float *out, size_t out_len,
    size_t batch, size_t rows, size_t cols
) {
    return phase_metal_mmap_matmul_q16_f32_impl(handle, byte_offset, x, x_len, out, out_len, batch, rows, cols, 0);
}

int32_t phase_metal_mmap_matmul_f32(
    int64_t handle, int64_t byte_offset,
    const float *x, size_t x_len,
    float *out, size_t out_len,
    size_t batch, size_t rows, size_t cols
) {
    if (handle < 1 || byte_offset < 0) {
        return -1;
    }
    const uint8_t *base = NULL;
    size_t map_size = 0u;
    if (phase_mmap_get_mapping(handle, &base, &map_size) != 0) {
        return -1;
    }
    size_t off = (size_t)byte_offset;
    if (off > map_size) {
        return -1;
    }
    if (batch == 0u || rows == 0u || cols == 0u) {
        return 0;
    }
    if (batch > SIZE_MAX / cols || batch > SIZE_MAX / rows || rows > SIZE_MAX / cols) {
        return -3;
    }
    size_t need_x = batch * cols;
    size_t need_out = batch * rows;
    if (x == NULL || out == NULL || x_len < need_x || out_len < need_out) {
        return -2;
    }
    size_t nk = rows * cols;
    if (nk > SIZE_MAX / sizeof(float)) {
        return -3;
    }
    size_t need_w = nk * sizeof(float);
    if (need_w > map_size - off) {
        return -2;
    }
    if (batch > UINT32_MAX || rows > UINT32_MAX || cols > UINT32_MAX) {
        return -3;
    }
    if (need_x > SIZE_MAX / sizeof(float) || need_out > SIZE_MAX / sizeof(float)) {
        return -3;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil) {
            return -1;
        }
        BOOL use_tiled = (batch >= 8u && rows >= 8u);
        id<MTLComputePipelineState> pso = use_tiled ? st.psoMatmulF32NtTiled : st.psoMatmulF32NtVec;
        if (pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        NSUInteger rel_off = 0u;
        NSUInteger offA = 0u, offC = 0u;
        id<MTLBuffer> bufA = wrap_buffer_suboffset(st, (void *)(uintptr_t)x, need_x * sizeof(float), NO, &offA, NULL, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_mmap_window(st, handle, base, map_size, off, need_w, &rel_off, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer_suboffset(st, (void *)out, need_out * sizeof(float), YES, &offC, NULL, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseQ16MatmulParamsCPU params;
        params.M = (uint32_t)batch;
        params.N = (uint32_t)rows;
        params.K = (uint32_t)cols;

        if (!use_tiled) {
            return phase_metal_dispatch_mmap_matmul_tpg(
                st, pso, bufA, offA, bufW, rel_off, bufC, offC, &wbC,
                &params, sizeof(params), (rows + 15u) / 16u, batch, 4u, zc, fb
            );
        }

        MTLSize tpg = MTLSizeMake(128u, 1u, 1u);
        MTLSize grid = MTLSizeMake((rows + 31u) / 32u, (batch + 31u) / 32u, 1u);

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active) {
            if (wbC.isWriteBack && !wbC.isZeroCopy && g_metal_batch_wb_count >= PHASE_METAL_BATCH_MAX_OPS) {
                int32_t frc = phase_metal_batch_commit_locked();
                if (frc != 0) {
                    pthread_mutex_unlock(&g_metal_batch_mu);
                    return -1;
                }
                id<MTLCommandBuffer> ncmd = [st.queue commandBuffer];
                id<MTLComputeCommandEncoder> nenc = ncmd ? [ncmd computeCommandEncoder] : nil;
                if (ncmd == nil || nenc == nil) {
                    pthread_mutex_unlock(&g_metal_batch_mu);
                    return -1;
                }
                g_metal_batch_state = st;
                g_metal_batch_cmd = ncmd;
                g_metal_batch_enc = nenc;
                g_metal_batch_keepalive = [[NSMutableArray alloc] initWithCapacity:1024];
            g_metal_batch_last_bufW = nil;
                g_metal_batch_wb_count = 0u;
                g_metal_batch_zc = 0u;
                g_metal_batch_fb = 0u;
                g_metal_batch_active = YES;
            }
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:pso];
            [enc setBuffer:bufA offset:offA atIndex:0];
            [enc setBuffer:bufW offset:rel_off atIndex:1];
            [enc setBuffer:bufC offset:offC atIndex:2];
            [enc setBytes:&params length:sizeof(params) atIndex:3];
            [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];

            [g_metal_batch_keepalive addObject:bufA];
            if (bufW != g_metal_batch_last_bufW) { [g_metal_batch_keepalive addObject:bufW]; g_metal_batch_last_bufW = bufW; }
            [g_metal_batch_keepalive addObject:bufC];
            phase_metal_batch_record_wb_locked(bufC, &wbC);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }
        [enc setComputePipelineState:pso];
        [enc setBuffer:bufA offset:offA atIndex:0];
        [enc setBuffer:bufW offset:rel_off atIndex:1];
        [enc setBuffer:bufC offset:offC atIndex:2];
        [enc setBytes:&params length:sizeof(params) atIndex:3];
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }
        if (wbC.isWriteBack && !wbC.isZeroCopy) {
            memcpy(wbC.hostPtr, [bufC contents], wbC.byteLen);
        }
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

static int32_t phase_metal_mmap_matmul_qblock_f32_impl(
    int64_t handle,
    int64_t byte_offset,
    const float *x,
    size_t x_len,
    float *out,
    size_t out_len,
    size_t batch,
    size_t rows,
    size_t cols,
    size_t block_bytes,
    BOOL is_q8
) {
    if (handle < 1 || byte_offset < 0) {
        return -1;
    }
    const uint8_t *base = NULL;
    size_t map_size = 0u;
    if (phase_mmap_get_mapping(handle, &base, &map_size) != 0) {
        return -1;
    }
    size_t off = (size_t)byte_offset;
    if (off > map_size) {
        return -1;
    }
    if (batch == 0u || rows == 0u || cols == 0u) {
        return 0;
    }
    if ((cols % 32u) != 0u) {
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
    size_t n_blocks = cols / 32u;
    if (n_blocks > SIZE_MAX / block_bytes) {
        return -3;
    }
    size_t row_bytes = n_blocks * block_bytes;
    if (rows > SIZE_MAX / row_bytes) {
        return -3;
    }
    size_t need_w = rows * row_bytes;
    if (need_w > map_size - off) {
        return -2;
    }
    if (batch > UINT32_MAX || rows > UINT32_MAX || cols > UINT32_MAX ||
        n_blocks > UINT32_MAX || row_bytes > UINT32_MAX) {
        return -3;
    }
    if (need_x > SIZE_MAX / sizeof(float) || need_out > SIZE_MAX / sizeof(float)) {
        return -3;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil) {
            return -1;
        }
        BOOL use_sg32 = (batch >= 2u);
        id<MTLComputePipelineState> pso = is_q8
            ? (use_sg32 ? st.psoMatmulQ8_0SG32 : st.psoMatmulQ8_0)
            : (use_sg32 ? st.psoMatmulQ4_0SG32 : st.psoMatmulQ4_0);
        if (pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        NSUInteger rel_off = 0u;
        NSUInteger offA = 0u, offC = 0u;
        id<MTLBuffer> bufA = wrap_buffer_suboffset(st, (void *)(uintptr_t)x, need_x * sizeof(float), NO, &offA, NULL, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_mmap_window(st, handle, base, map_size, off, need_w, &rel_off, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer_suboffset(st, (void *)out, need_out * sizeof(float), YES, &offC, NULL, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseQBlockMatmulParamsCPU params;
        params.M = (uint32_t)batch;
        params.N = (uint32_t)rows;
        params.K = (uint32_t)cols;
        params.n_blocks = (uint32_t)n_blocks;
        params.row_bytes = (uint32_t)row_bytes;

        size_t grid_x = use_sg32 ? ((rows + 31u) / 32u) : ((rows + 15u) / 16u);
        size_t grid_y = use_sg32 ? ((batch + 31u) / 32u) : batch;
        return phase_metal_dispatch_mmap_matmul_tpg(
            st, pso, bufA, offA, bufW, rel_off, bufC, offC, &wbC, &params, sizeof(params), grid_x, grid_y, 4u, zc, fb
        );
    }
}

int32_t phase_metal_mmap_matmul_q8_0_f32(
    int64_t handle, int64_t byte_offset,
    const float *x, size_t x_len,
    float *out, size_t out_len,
    size_t batch, size_t rows, size_t cols
) {
    return phase_metal_mmap_matmul_qblock_f32_impl(handle, byte_offset, x, x_len, out, out_len, batch, rows, cols, 34u, YES);
}

int32_t phase_metal_mmap_matmul_q4_0_f32(
    int64_t handle, int64_t byte_offset,
    const float *x, size_t x_len,
    float *out, size_t out_len,
    size_t batch, size_t rows, size_t cols
) {
    return phase_metal_mmap_matmul_qblock_f32_impl(handle, byte_offset, x, x_len, out, out_len, batch, rows, cols, 18u, NO);
}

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
) {
    if (!isfinite(scale) || handle < 1 || byte_offset < 0) {
        return -1;
    }
    const uint8_t *base = NULL;
    size_t map_size = 0u;
    if (phase_mmap_get_mapping(handle, &base, &map_size) != 0) {
        return -1;
    }
    size_t off = (size_t)byte_offset;
    if (off > map_size) {
        return -1;
    }
    if (batch == 0u || rows == 0u || cols == 0u) {
        return 0;
    }
    if (batch > SIZE_MAX / cols || batch > SIZE_MAX / rows || rows > SIZE_MAX / cols) {
        return -3;
    }
    size_t need_x = batch * cols;
    size_t need_out = batch * rows;
    if (x == NULL || out == NULL || x_len < need_x || out_len < need_out) {
        return -2;
    }
    size_t need_w = rows * cols;
    if (need_w > map_size - off) {
        return -2;
    }
    if (batch > UINT32_MAX || rows > UINT32_MAX || cols > UINT32_MAX) {
        return -3;
    }
    if (need_x > SIZE_MAX / sizeof(float) || need_out > SIZE_MAX / sizeof(float)) {
        return -3;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        BOOL use_sg32 = (batch >= 2u);
        id<MTLComputePipelineState> pso = st != nil ? (use_sg32 ? st.psoMatmulFp8SG32 : st.psoMatmulFp8) : nil;
        if (st == nil || pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        NSUInteger rel_off = 0u;
        NSUInteger offA = 0u, offC = 0u;
        id<MTLBuffer> bufA = wrap_buffer_suboffset(st, (void *)(uintptr_t)x, need_x * sizeof(float), NO, &offA, NULL, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_mmap_window(st, handle, base, map_size, off, need_w, &rel_off, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer_suboffset(st, (void *)out, need_out * sizeof(float), YES, &offC, NULL, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseFp8MatmulParamsCPU params;
        params.M = (uint32_t)batch;
        params.N = (uint32_t)rows;
        params.K = (uint32_t)cols;
        params.scale = scale;

        size_t grid_x = use_sg32 ? ((rows + 31u) / 32u) : ((rows + 15u) / 16u);
        size_t grid_y = use_sg32 ? ((batch + 31u) / 32u) : batch;
        return phase_metal_dispatch_mmap_matmul_tpg(
            st, pso, bufA, offA, bufW, rel_off, bufC, offC, &wbC, &params, sizeof(params), grid_x, grid_y, 4u, zc, fb
        );
    }
}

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
) {
    if (!isfinite(scale) || handle < 1 || byte_offset < 0) {
        return -1;
    }
    const uint8_t *base = NULL;
    size_t map_size = 0u;
    if (phase_mmap_get_mapping(handle, &base, &map_size) != 0) {
        return -1;
    }
    size_t off = (size_t)byte_offset;
    if (off > map_size) {
        return -1;
    }
    if (batch == 0u || rows == 0u || cols == 0u) {
        return 0;
    }
    if (cols > SIZE_MAX - 3u) {
        return -3;
    }
    size_t row_bytes = (cols + 3u) / 4u;
    if (batch > SIZE_MAX / cols || batch > SIZE_MAX / rows || rows > SIZE_MAX / row_bytes) {
        return -3;
    }
    size_t need_x = batch * cols;
    size_t need_out = batch * rows;
    if (x == NULL || out == NULL || x_len < need_x || out_len < need_out) {
        return -2;
    }
    size_t need_w = rows * row_bytes;
    if (need_w > map_size - off) {
        return -2;
    }
    if (batch > UINT32_MAX || rows > UINT32_MAX || cols > UINT32_MAX || row_bytes > UINT32_MAX) {
        return -3;
    }
    if (need_x > SIZE_MAX / sizeof(float) || need_out > SIZE_MAX / sizeof(float)) {
        return -3;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        BOOL use_sg32 = (batch >= 2u);
        id<MTLComputePipelineState> pso = st != nil ? (use_sg32 ? st.psoMatmulT2SG32 : st.psoMatmulT2) : nil;
        if (st == nil || pso == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbW, wbC;
        NSUInteger rel_off = 0u;
        NSUInteger offA = 0u, offC = 0u;
        id<MTLBuffer> bufA = wrap_buffer_suboffset(st, (void *)(uintptr_t)x, need_x * sizeof(float), NO, &offA, NULL, &wbA, &zc, &fb);
        id<MTLBuffer> bufW = wrap_mmap_window(st, handle, base, map_size, off, need_w, &rel_off, &wbW, &zc, &fb);
        id<MTLBuffer> bufC = wrap_buffer_suboffset(st, (void *)out, need_out * sizeof(float), YES, &offC, NULL, &wbC, &zc, &fb);
        if (bufA == nil || bufW == nil || bufC == nil) {
            return -1;
        }

        PhaseT2MatmulParamsCPU params;
        params.M = (uint32_t)batch;
        params.N = (uint32_t)rows;
        params.K = (uint32_t)cols;
        params.row_bytes = (uint32_t)row_bytes;
        params.scale = scale;

        size_t grid_x = use_sg32 ? ((rows + 31u) / 32u) : ((rows + 15u) / 16u);
        size_t grid_y = use_sg32 ? ((batch + 31u) / 32u) : batch;
        return phase_metal_dispatch_mmap_matmul_tpg(
            st, pso, bufA, offA, bufW, rel_off, bufC, offC, &wbC, &params, sizeof(params), grid_x, grid_y, 4u, zc, fb
        );
    }
}

int64_t phase_metal_tensor_argmax_f32(const float *x, size_t x_len, size_t n) {
    if (n == 0u) {
        return -1;
    }
    if (!x || x_len < n) {
        return -2;
    }
    if (n > UINT32_MAX || n > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoArgmax == nil) {
            return -1;
        }
        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbX;
        id<MTLBuffer> bufX = wrap_buffer(st, (void *)(uintptr_t)x, n * sizeof(float), NO, &wbX, &zc, &fb);
        if (bufX == nil) {
            return -1;
        }
        size_t num_tgs = (n + 255u) / 256u;
        if (num_tgs > 256u) {
            num_tgs = 256u;
        }
        id<MTLBuffer> bufVals = [st.device newBufferWithLength:num_tgs * sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufIdxs = [st.device newBufferWithLength:num_tgs * sizeof(uint32_t) options:MTLResourceStorageModeShared];
        if (bufVals == nil || bufIdxs == nil) {
            return -1;
        }
        PhaseArgmaxParamsCPU params;
        params.count = (uint32_t)n;

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
        if (cmd == nil || enc == nil) {
            return -1;
        }
        [enc setComputePipelineState:st.psoArgmax];
        [enc setBuffer:bufX offset:0 atIndex:0];
        [enc setBuffer:bufVals offset:0 atIndex:1];
        [enc setBuffer:bufIdxs offset:0 atIndex:2];
        [enc setBytes:&params length:sizeof(params) atIndex:3];
        [enc dispatchThreadgroups:MTLSizeMake(num_tgs, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(256u, 1u, 1u)];
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        const float *pvals = (const float *)[bufVals contents];
        const uint32_t *pidxs = (const uint32_t *)[bufIdxs contents];
        float best_v = -INFINITY;
        uint32_t best_i = 0xFFFFFFFFu;
        for (size_t i = 0u; i < num_tgs; ++i) {
            uint32_t idx = pidxs[i];
            float v = pvals[i];
            if (idx != 0xFFFFFFFFu && (best_i == 0xFFFFFFFFu || v > best_v || (v == best_v && idx < best_i))) {
                best_v = v;
                best_i = idx;
            }
        }
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return (best_i == 0xFFFFFFFFu) ? 0 : (int64_t)best_i;
    }
}

int32_t phase_metal_tensor_fp8_e4m3_quant_f32(
    const float *src,
    size_t src_len,
    uint8_t *out,
    size_t out_len,
    size_t n,
    float scale
) {
    if (!isfinite(scale) || scale <= 0.0f) {
        return -1;
    }
    if (n == 0u) {
        return 0;
    }
    if (!src || !out || src_len < n || out_len < n) {
        return -2;
    }
    if (n > UINT32_MAX || n > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoFp8Quant == nil) {
            return -1;
        }
        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbS, wbO;
        NSUInteger offS = 0u, offO = 0u;
        id<MTLBuffer> bufS = wrap_buffer_suboffset(st, (void *)(uintptr_t)src, n * sizeof(float), NO, &offS, NULL, &wbS, &zc, &fb);
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)out, n, YES, &offO, NULL, &wbO, &zc, &fb);
        if (bufS == nil || bufO == nil) {
            return -1;
        }
        PhaseFp8QuantParamsCPU params;
        params.count = (uint32_t)n;
        params.inv_scale = 1.0f / scale;

        size_t tpg_w = 256u;
        size_t num_tgs = (n + tpg_w - 1u) / tpg_w;

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbO.isWriteBack || wbO.isZeroCopy || g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoFp8Quant];
            [enc setBuffer:bufS offset:offS atIndex:0];
            [enc setBuffer:bufO offset:offO atIndex:1];
            [enc setBytes:&params length:sizeof(params) atIndex:2];
            [enc dispatchThreadgroups:MTLSizeMake(num_tgs, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(tpg_w, 1u, 1u)];
            [g_metal_batch_keepalive addObject:bufS];
            [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
        if (cmd == nil || enc == nil) {
            return -1;
        }
        [enc setComputePipelineState:st.psoFp8Quant];
        [enc setBuffer:bufS offset:offS atIndex:0];
        [enc setBuffer:bufO offset:offO atIndex:1];
        [enc setBytes:&params length:sizeof(params) atIndex:2];
        [enc dispatchThreadgroups:MTLSizeMake(num_tgs, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(tpg_w, 1u, 1u)];
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }
        sync_writeback(bufO, &wbO);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

int32_t phase_metal_tensor_vec_add_f32(
    float *a,
    size_t a_len,
    const float *b,
    size_t b_len,
    size_t n
) {
    if (n == 0u) {
        return 0;
    }
    if (!a || !b || a_len < n || b_len < n) {
        return -2;
    }
    if (n > UINT32_MAX || n > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoVecAdd == nil) {
            return -1;
        }
        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbB;
        size_t bytes = n * sizeof(float);
        NSUInteger offA = 0u, offB = 0u;
        id<MTLBuffer> bufA = wrap_buffer_suboffset(st, (void *)a, bytes, YES, &offA, NULL, &wbA, &zc, &fb);
        id<MTLBuffer> bufB = wrap_buffer_suboffset(st, (void *)(uintptr_t)b, bytes, NO, &offB, NULL, &wbB, &zc, &fb);
        if (bufA == nil || bufB == nil) {
            return -1;
        }
        PhaseVecAddParamsCPU params;
        params.count = (uint32_t)n;
        size_t tpg_w = 256u;
        size_t num_tgs = (n + tpg_w - 1u) / tpg_w;

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbA.isWriteBack || wbA.isZeroCopy || g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoVecAdd];
            [enc setBuffer:bufA offset:offA atIndex:0];
            [enc setBuffer:bufB offset:offB atIndex:1];
            [enc setBytes:&params length:sizeof(params) atIndex:2];
            [enc dispatchThreadgroups:MTLSizeMake(num_tgs, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(tpg_w, 1u, 1u)];
            [g_metal_batch_keepalive addObject:bufA];
            [g_metal_batch_keepalive addObject:bufB];
            phase_metal_batch_record_wb_locked(bufA, &wbA);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
        if (cmd == nil || enc == nil) {
            return -1;
        }
        [enc setComputePipelineState:st.psoVecAdd];
        [enc setBuffer:bufA offset:offA atIndex:0];
        [enc setBuffer:bufB offset:offB atIndex:1];
        [enc setBytes:&params length:sizeof(params) atIndex:2];
        [enc dispatchThreadgroups:MTLSizeMake(num_tgs, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(tpg_w, 1u, 1u)];
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }
        sync_writeback(bufA, &wbA);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    if (!isfinite(k_scale) || k_scale <= 0.0f || !isfinite(v_scale) || v_scale <= 0.0f) {
        return -1;
    }
    if (kv_dim == 0u) {
        return 0;
    }
    if (kv_dim > UINT32_MAX || kv_dim > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    if (pos > SIZE_MAX / kv_dim) {
        return -2;
    }
    size_t pos_off = pos * kv_dim;
    if (kv_base > SIZE_MAX - pos_off) {
        return -2;
    }
    size_t dst_off = kv_base + pos_off;
    if (dst_off > SIZE_MAX - kv_dim) {
        return -2;
    }
    size_t dst_end = dst_off + kv_dim;
    if (!k_src || !v_src || !k_cache || !v_cache ||
        k_src_len < kv_dim || v_src_len < kv_dim ||
        k_cache_len < dst_end || v_cache_len < dst_end) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoKvCacheWriteFp8 == nil) {
            return -1;
        }
        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbKS, wbVS, wbKD, wbVD;
        NSUInteger offKS = 0u, offVS = 0u, offKD = 0u, offVD = 0u;
        BOOL cKS = NO, cVS = NO, cKD = NO, cVD = NO;
        size_t src_bytes = kv_dim * sizeof(float);
        id<MTLBuffer> bufKS = wrap_buffer_suboffset(st, (void *)(uintptr_t)k_src, src_bytes, NO, &offKS, &cKS, &wbKS, &zc, &fb);
        id<MTLBuffer> bufVS = wrap_buffer_suboffset(st, (void *)(uintptr_t)v_src, src_bytes, NO, &offVS, &cVS, &wbVS, &zc, &fb);
        id<MTLBuffer> bufKD = wrap_buffer_suboffset(st, (void *)k_cache, dst_end, YES, &offKD, &cKD, &wbKD, &zc, &fb);
        id<MTLBuffer> bufVD = wrap_buffer_suboffset(st, (void *)v_cache, dst_end, YES, &offVD, &cVD, &wbVD, &zc, &fb);
        if (bufKS == nil || bufVS == nil || bufKD == nil || bufVD == nil) {
            return -1;
        }
        PhaseKvCacheWriteFp8ParamsCPU params;
        params.dst_off = (uint64_t)dst_off;
        params.count = (uint32_t)kv_dim;
        params._pad = 0u;
        params.inv_k_scale = 1.0f / k_scale;
        params.inv_v_scale = 1.0f / v_scale;

        size_t tpg_w = 256u;
        size_t num_tgs = (kv_dim + tpg_w - 1u) / tpg_w;

        pthread_mutex_lock(&g_metal_batch_mu);
        size_t need_wbs = ((wbKD.isWriteBack && !wbKD.isZeroCopy) ? 1u : 0u) +
                          ((wbVD.isWriteBack && !wbVD.isZeroCopy) ? 1u : 0u);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            g_metal_batch_wb_count + need_wbs <= PHASE_METAL_BATCH_MAX_OPS) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoKvCacheWriteFp8];
            [enc setBuffer:bufKS offset:offKS atIndex:0];
            [enc setBuffer:bufVS offset:offVS atIndex:1];
            [enc setBuffer:bufKD offset:offKD atIndex:2];
            [enc setBuffer:bufVD offset:offVD atIndex:3];
            [enc setBytes:&params length:sizeof(params) atIndex:4];
            [enc dispatchThreadgroups:MTLSizeMake(num_tgs, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(tpg_w, 1u, 1u)];
            if (!cKS) [g_metal_batch_keepalive addObject:bufKS];
            if (!cVS) [g_metal_batch_keepalive addObject:bufVS];
            if (!cKD) [g_metal_batch_keepalive addObject:bufKD];
            if (!cVD) [g_metal_batch_keepalive addObject:bufVD];
            phase_metal_batch_record_wb_locked(bufKD, &wbKD);
            phase_metal_batch_record_wb_locked(bufVD, &wbVD);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
        if (cmd == nil || enc == nil) {
            return -1;
        }
        [enc setComputePipelineState:st.psoKvCacheWriteFp8];
        [enc setBuffer:bufKS offset:offKS atIndex:0];
        [enc setBuffer:bufVS offset:offVS atIndex:1];
        [enc setBuffer:bufKD offset:offKD atIndex:2];
        [enc setBuffer:bufVD offset:offVD atIndex:3];
        [enc setBytes:&params length:sizeof(params) atIndex:4];
        [enc dispatchThreadgroups:MTLSizeMake(num_tgs, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(tpg_w, 1u, 1u)];
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }
        sync_writeback(bufKD, &wbKD);
        sync_writeback(bufVD, &wbVD);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

static int32_t phase_metal_dispatch_bias_rows_f32(
    float *a, size_t a_len, const float *bias, size_t bias_len,
    size_t bias_offset, size_t rows, size_t dim, BOOL is_gelu
) {
    if (rows == 0u || dim == 0u) return 0;
    if (rows > SIZE_MAX / dim) return -2;
    size_t total = rows * dim;
    if (total > UINT32_MAX || dim > UINT32_MAX || total > SIZE_MAX / sizeof(float)) return -2;
    if (bias_offset > SIZE_MAX - dim || !a || !bias || a_len < total || bias_len < bias_offset + dim) return -2;

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        id<MTLComputePipelineState> pso = st ? (is_gelu ? st.psoBiasGelu : st.psoBiasAdd) : nil;
        if (st == nil || pso == nil) return -1;

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbA, wbB;
        NSUInteger offA = 0u, offB = 0u;
        BOOL cA = NO, cB = NO;
        id<MTLBuffer> bufA = wrap_buffer_suboffset(st, (void *)a, total * sizeof(float), YES, &offA, &cA, &wbA, &zc, &fb);
        id<MTLBuffer> bufB = wrap_buffer_suboffset(st, (void *)(uintptr_t)(bias + bias_offset), dim * sizeof(float), NO, &offB, &cB, &wbB, &zc, &fb);
        if (bufA == nil || bufB == nil) return -1;

        PhaseBiasAddParamsCPU params = { .total = (uint32_t)rows, .dim = (uint32_t)dim };
        size_t vec_dim = (dim + 3u) / 4u;
        size_t tpg_w = (vec_dim < 256u) ? ((vec_dim + 31u) & ~(size_t)31u) : 256u;
        if (tpg_w < 32u) tpg_w = 32u;
        MTLSize tpg = MTLSizeMake(tpg_w, 1u, 1u);
        MTLSize grid = MTLSizeMake((vec_dim + tpg_w - 1u) / tpg_w, rows, 1u);

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbA.isWriteBack || wbA.isZeroCopy || g_metal_batch_wb_count + (is_gelu ? 0u : g_pending_bias_count) < PHASE_METAL_BATCH_MAX_OPS)) {
            if (!is_gelu && g_pending_bias_count < 4u && st.psoRopeBiasBatched != nil) {
                for (size_t si = 0u; si < 4u; ++si) {
                    if (!g_pending_bias[si].active) {
                        g_pending_bias[si] = (PhasePendingBias){
                            .active = YES, .a = a, .rows = rows, .dim = dim,
                            .bufA = bufA, .offA = offA, .bufB = bufB, .offB = offB,
                            .wbA = wbA, .params = params, .grid = grid, .tpg = tpg,
                            .zc = zc, .fb = fb
                        };
                        g_pending_bias_count++;
                        pthread_mutex_unlock(&g_metal_batch_mu);
                        return 0;
                    }
                }
            }
            if (is_gelu && g_pending_bias_count > 0u) phase_metal_flush_pending_bias_locked();
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:pso];
            [enc setBuffer:bufA offset:offA atIndex:0];
            [enc setBuffer:bufB offset:offB atIndex:1];
            [enc setBytes:&params length:sizeof(params) atIndex:2];
            [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
            if (!cA) [g_metal_batch_keepalive addObject:bufA];
            if (!cB) [g_metal_batch_keepalive addObject:bufB];
            phase_metal_batch_record_wb_locked(bufA, &wbA);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
        if (cmd == nil || enc == nil) return -1;
        [enc setComputePipelineState:pso];
        [enc setBuffer:bufA offset:offA atIndex:0];
        [enc setBuffer:bufB offset:offB atIndex:1];
        [enc setBytes:&params length:sizeof(params) atIndex:2];
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) return -1;
        sync_writeback(bufA, &wbA);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

int32_t phase_metal_tensor_bias_gelu_f32(
    float *a, size_t a_len, const float *bias, size_t bias_len,
    size_t bias_offset, size_t rows, size_t dim
) {
    return phase_metal_dispatch_bias_rows_f32(a, a_len, bias, bias_len, bias_offset, rows, dim, YES);
}

int32_t phase_metal_tensor_bias_add_f32(
    float *a, size_t a_len, const float *bias, size_t bias_len,
    size_t bias_offset, size_t rows, size_t dim
) {
    return phase_metal_dispatch_bias_rows_f32(a, a_len, bias, bias_len, bias_offset, rows, dim, NO);
}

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
) {
    if (dim == 0u || !isfinite(eps) || eps < 0.0f) {
        return -1;
    }
    if (w_offset > SIZE_MAX - dim || !W || w_len < w_offset + dim) {
        return -2;
    }
    return phase_metal_tensor_rmsnorm_f32(X, x_len, W + w_offset, w_len - w_offset, O, o_len, rows, dim, eps);
}

int32_t phase_metal_tensor_layernorm_f32(
    const float *X, size_t x_len,
    const float *W, size_t w_len, size_t w_offset,
    const float *B, size_t b_len, size_t b_offset,
    float *O, size_t o_len, size_t rows, size_t dim, float eps
) {
    return phase_metal_dispatch_norm_f32(
        X, x_len, W, w_len, w_offset, B, b_len, b_offset, O, o_len, rows, dim, eps, YES);
}

static int32_t phase_metal_dispatch_add_norm_offset_f32(
    float *X, size_t x_len, const float *R, size_t r_len,
    const float *W, size_t w_len, size_t w_offset,
    const float *B, size_t b_len, size_t b_offset,
    float *O, size_t o_len, size_t rows, size_t dim, float eps, BOOL is_layernorm
) {
    if (dim == 0u || !isfinite(eps) || eps < 0.0f) return -1;
    if (rows == 0u) return 0;
    if (rows > UINT32_MAX || dim > UINT32_MAX || rows > SIZE_MAX / dim) return -2;
    size_t total = rows * dim;
    if (total > SIZE_MAX / sizeof(float) || dim > SIZE_MAX / sizeof(float)) return -2;
    if (w_offset > SIZE_MAX - dim || (is_layernorm && b_offset > SIZE_MAX - dim)) return -2;
    if (!X || !R || !W || !O || x_len < total || r_len < total || o_len < total ||
        w_len < w_offset + dim || (is_layernorm && (!B || b_len < b_offset + dim))) return -2;

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        id<MTLComputePipelineState> pso = st ? (is_layernorm ? st.psoAddLayerNorm : st.psoAddRmsNorm) : nil;
        if (st == nil || pso == nil) return -1;

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbX, wbR, wbW, wbB = {0}, wbO;
        NSUInteger offX = 0u, offR = 0u, offW = 0u, offB = 0u, offO = 0u;
        BOOL cX = NO, cR = NO, cW = NO, cB = NO, cO = NO;
        id<MTLBuffer> bufX = wrap_buffer_suboffset(st, (void *)X, total * sizeof(float), YES, &offX, &cX, &wbX, &zc, &fb);
        id<MTLBuffer> bufR = wrap_buffer_suboffset(st, (void *)(uintptr_t)R, total * sizeof(float), NO, &offR, &cR, &wbR, &zc, &fb);
        id<MTLBuffer> bufW = wrap_buffer_suboffset(st, (void *)(uintptr_t)(W + w_offset), dim * sizeof(float), NO, &offW, &cW, &wbW, &zc, &fb);
        id<MTLBuffer> bufB = is_layernorm ? wrap_buffer_suboffset(st, (void *)(uintptr_t)(B + b_offset), dim * sizeof(float), NO, &offB, &cB, &wbB, &zc, &fb) : nil;
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)O, total * sizeof(float), YES, &offO, &cO, &wbO, &zc, &fb);
        if (bufX == nil || bufR == nil || bufW == nil || bufO == nil || (is_layernorm && bufB == nil)) return -1;

        PhaseRmsNormParamsCPU params = { .rows = (uint32_t)rows, .dim = (uint32_t)dim, .eps = eps };
        MTLSize tpg = MTLSizeMake(256u, 1u, 1u);
        MTLSize grid = MTLSizeMake(rows, 1u, 1u);

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (((!wbX.isWriteBack || wbX.isZeroCopy) && (!wbO.isWriteBack || wbO.isZeroCopy)) ||
             g_metal_batch_wb_count + 2u <= PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            BOOL fused_half = NO;
            if (!is_layernorm && rows >= 9u && (dim & 3u) == 0u && dim <= 4096u && !g_half_rows_in_flight &&
                st.psoMatmulQ4_K_Tensor != nil && st.psoAddRmsNormHalf != nil) {
                const NSUInteger scale_off = ((NSUInteger)rows * dim * 2u + 255u) & ~(NSUInteger)255u;
                const NSUInteger need = scale_off + (NSUInteger)rows * sizeof(float);
                id<MTLBuffer> half_rows = nil;
                @synchronized (st) {
                    if (st.halfRows == nil || st.halfRows.length < need) {
                        st.halfRows = [st.device newBufferWithLength:need options:MTLResourceStorageModePrivate];
                    }
                    half_rows = st.halfRows;
                }
                if (half_rows != nil) {
                    [enc setComputePipelineState:st.psoAddRmsNormHalf];
                    [enc setBuffer:bufX offset:offX atIndex:0];
                    [enc setBuffer:bufR offset:offR atIndex:1];
                    [enc setBuffer:bufW offset:offW atIndex:2];
                    [enc setBuffer:bufO offset:offO atIndex:3];
                    [enc setBuffer:half_rows offset:0 atIndex:4];
                    [enc setBuffer:half_rows offset:scale_off atIndex:5];
                    [enc setBytes:&params length:sizeof(params) atIndex:6];
                    [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
                    [g_metal_batch_keepalive addObject:half_rows];
                    g_half_rows_of = (__typeof__(g_half_rows_of)){
                        .buf = (__bridge const void *)bufO, .off = offO, .M = (uint32_t)rows, .K = (uint32_t)dim
                    };
                    g_half_rows_preserve_barrier = YES;
                    fused_half = YES;
                }
            }
            if (!fused_half) {
                if (!is_layernorm) g_half_rows_preserve_barrier = NO;
                [enc setComputePipelineState:pso];
                [enc setBuffer:bufX offset:offX atIndex:0];
                [enc setBuffer:bufR offset:offR atIndex:1];
                [enc setBuffer:bufW offset:offW atIndex:2];
                if (is_layernorm) {
                    [enc setBuffer:bufB offset:offB atIndex:3];
                    [enc setBuffer:bufO offset:offO atIndex:4];
                    [enc setBytes:&params length:sizeof(params) atIndex:5];
                } else {
                    [enc setBuffer:bufO offset:offO atIndex:3];
                    [enc setBytes:&params length:sizeof(params) atIndex:4];
                }
                [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
            }
            if (!cX) [g_metal_batch_keepalive addObject:bufX];
            if (!cR) [g_metal_batch_keepalive addObject:bufR];
            if (!cW && bufW != g_metal_batch_last_bufW) { [g_metal_batch_keepalive addObject:bufW]; g_metal_batch_last_bufW = bufW; }
            if (is_layernorm && !cB) [g_metal_batch_keepalive addObject:bufB];
            if (!cO) [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufX, &wbX);
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
        if (cmd == nil || enc == nil) return -1;
        [enc setComputePipelineState:pso];
        [enc setBuffer:bufX offset:offX atIndex:0];
        [enc setBuffer:bufR offset:offR atIndex:1];
        [enc setBuffer:bufW offset:offW atIndex:2];
        if (is_layernorm) {
            [enc setBuffer:bufB offset:offB atIndex:3];
            [enc setBuffer:bufO offset:offO atIndex:4];
            [enc setBytes:&params length:sizeof(params) atIndex:5];
        } else {
            [enc setBuffer:bufO offset:offO atIndex:3];
            [enc setBytes:&params length:sizeof(params) atIndex:4];
        }
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) return -1;
        sync_writeback(bufX, &wbX);
        sync_writeback(bufO, &wbO);
        return 0;
    }
}

int32_t phase_metal_tensor_add_rmsnorm_offset_f32(
    float *X, size_t x_len, const float *R, size_t r_len,
    const float *W, size_t w_len, size_t w_offset,
    float *O, size_t o_len, size_t rows, size_t dim, float eps
) {
    return phase_metal_dispatch_add_norm_offset_f32(
        X, x_len, R, r_len, W, w_len, w_offset, NULL, 0u, 0u, O, o_len, rows, dim, eps, NO);
}

int32_t phase_metal_tensor_add_layernorm_offset_f32(
    float *X, size_t x_len, const float *R, size_t r_len,
    const float *W, size_t w_len, size_t w_offset,
    const float *B, size_t b_len, size_t b_offset,
    float *O, size_t o_len, size_t rows, size_t dim, float eps
) {
    return phase_metal_dispatch_add_norm_offset_f32(
        X, x_len, R, r_len, W, w_len, w_offset, B, b_len, b_offset, O, o_len, rows, dim, eps, YES);
}

int32_t phase_metal_tensor_gelu_f32(
    float *X,
    size_t x_len,
    size_t n
) {
    if (n == 0u) {
        return 0;
    }
    if (n > UINT32_MAX || n > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    if (!X || x_len < n) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoGeluInplace == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbX;
        NSUInteger offX = 0u;
        BOOL cX = NO;
        id<MTLBuffer> bufX = wrap_buffer_suboffset(st, (void *)X, n * sizeof(float), YES, &offX, &cX, &wbX, &zc, &fb);
        if (bufX == nil) {
            return -1;
        }

        PhaseSiluMulParamsCPU params;
        params.n = (uint32_t)n;

        MTLSize tpg = MTLSizeMake(256u, 1u, 1u);
        MTLSize grid = MTLSizeMake((n + 255u) / 256u, 1u, 1u);

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            (!wbX.isWriteBack || wbX.isZeroCopy || g_metal_batch_wb_count < PHASE_METAL_BATCH_MAX_OPS)) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoGeluInplace];
            [enc setBuffer:bufX offset:offX atIndex:0];
            [enc setBytes:&params length:sizeof(params) atIndex:1];
            [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
            if (!cX) [g_metal_batch_keepalive addObject:bufX];
            phase_metal_batch_record_wb_locked(bufX, &wbX);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }
        [enc setComputePipelineState:st.psoGeluInplace];
        [enc setBuffer:bufX offset:offX atIndex:0];
        [enc setBytes:&params length:sizeof(params) atIndex:1];
        [enc dispatchThreadgroups:grid threadsPerThreadgroup:tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }
        if (wbX.isWriteBack && !wbX.isZeroCopy) {
            memcpy(wbX.hostPtr, [bufX contents], wbX.byteLen);
        }
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    if (kv_dim == 0u) {
        return 0;
    }
    if (kv_dim > UINT32_MAX || kv_dim > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    if (pos > SIZE_MAX / kv_dim) {
        return -2;
    }
    size_t pos_off = pos * kv_dim;
    if (kv_base > SIZE_MAX - pos_off) {
        return -2;
    }
    size_t dst_off = kv_base + pos_off;
    if (dst_off > SIZE_MAX - kv_dim) {
        return -2;
    }
    size_t dst_end = dst_off + kv_dim;
    if (!k_src || !v_src || !k_cache || !v_cache ||
        k_src_len < kv_dim || v_src_len < kv_dim ||
        k_cache_len < dst_end || v_cache_len < dst_end) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoKvCacheWriteF32 == nil) {
            return -1;
        }
        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbKS, wbVS, wbKD, wbVD;
        size_t bytes = kv_dim * sizeof(float);
        NSUInteger offKS = 0u, offVS = 0u, offKD = 0u, offVD = 0u;
        id<MTLBuffer> bufKS = wrap_buffer_suboffset(st, (void *)(uintptr_t)k_src, bytes, NO, &offKS, NULL, &wbKS, &zc, &fb);
        id<MTLBuffer> bufVS = wrap_buffer_suboffset(st, (void *)(uintptr_t)v_src, bytes, NO, &offVS, NULL, &wbVS, &zc, &fb);
        id<MTLBuffer> bufKD = wrap_buffer_suboffset(st, (void *)(k_cache + dst_off), bytes, YES, &offKD, NULL, &wbKD, &zc, &fb);
        id<MTLBuffer> bufVD = wrap_buffer_suboffset(st, (void *)(v_cache + dst_off), bytes, YES, &offVD, NULL, &wbVD, &zc, &fb);
        if (bufKS == nil || bufVS == nil || bufKD == nil || bufVD == nil) {
            return -1;
        }
        PhaseVecAddParamsCPU params;
        params.count = (uint32_t)kv_dim;
        size_t tpg_w = 256u;
        size_t num_tgs = (kv_dim + tpg_w - 1u) / tpg_w;

        pthread_mutex_lock(&g_metal_batch_mu);
        size_t need_wbs = ((wbKD.isWriteBack && !wbKD.isZeroCopy) ? 1u : 0u) +
                          ((wbVD.isWriteBack && !wbVD.isZeroCopy) ? 1u : 0u);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            g_metal_batch_wb_count + need_wbs <= PHASE_METAL_BATCH_MAX_OPS) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoKvCacheWriteF32];
            [enc setBuffer:bufKS offset:offKS atIndex:0];
            [enc setBuffer:bufVS offset:offVS atIndex:1];
            [enc setBuffer:bufKD offset:offKD atIndex:2];
            [enc setBuffer:bufVD offset:offVD atIndex:3];
            [enc setBytes:&params length:sizeof(params) atIndex:4];
            [enc dispatchThreadgroups:MTLSizeMake(num_tgs, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(tpg_w, 1u, 1u)];
            [g_metal_batch_keepalive addObject:bufKS];
            [g_metal_batch_keepalive addObject:bufVS];
            [g_metal_batch_keepalive addObject:bufKD];
            [g_metal_batch_keepalive addObject:bufVD];
            phase_metal_batch_record_wb_locked(bufKD, &wbKD);
            phase_metal_batch_record_wb_locked(bufVD, &wbVD);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
        if (cmd == nil || enc == nil) {
            return -1;
        }
        [enc setComputePipelineState:st.psoKvCacheWriteF32];
        [enc setBuffer:bufKS offset:offKS atIndex:0];
        [enc setBuffer:bufVS offset:offVS atIndex:1];
        [enc setBuffer:bufKD offset:offKD atIndex:2];
        [enc setBuffer:bufVD offset:offVD atIndex:3];
        [enc setBytes:&params length:sizeof(params) atIndex:4];
        [enc dispatchThreadgroups:MTLSizeMake(num_tgs, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(tpg_w, 1u, 1u)];
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }
        sync_writeback(bufKD, &wbKD);
        sync_writeback(bufVD, &wbVD);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

/* Attention with 16 bit chat memory. `rows` tokens at positions `pos`.. are added to the memory and read
 * against all of it; rows is 1 when writing, up to 8 when checking guessed words. The memory holds 16 bit floats, (position, chat head, head_dim), from `kv_base` on;
 * kv_base counts values, the two memory lengths count bytes. Head sizes 64 and 128. */
int32_t phase_metal_tensor_kv_attn_f16(
    const float *Q, size_t q_len, const float *k_src, size_t k_src_len, const float *v_src, size_t v_src_len,
    void *k_mem, size_t k_mem_bytes, void *v_mem, size_t v_mem_bytes, float *O, size_t o_len,
    size_t kv_base, size_t pos, size_t rows, size_t n_heads, size_t n_kv_heads, size_t head_dim
) {
    if (!Q || !k_src || !v_src || !k_mem || !v_mem || !O || rows == 0u || n_heads == 0u || n_kv_heads == 0u ||
        n_heads % n_kv_heads != 0u || (head_dim != 64u && head_dim != 128u)) {
        return -1;
    }
    /* With every count under 2^24 and a head at most 128 wide, nothing below can overflow 64 bits. */
    const size_t most = (size_t)1u << 24;
    if (n_heads > 4096u || rows > most || pos > most || kv_base > SIZE_MAX / 8u) {
        return -2;
    }
    const size_t q_n = rows * n_heads * head_dim, kv_dim = n_kv_heads * head_dim, kv_n = rows * kv_dim;
    const size_t kv_bytes = (kv_base + (pos + rows) * kv_dim) * 2u;
    if (q_len < q_n || o_len < q_n || k_src_len < kv_n || v_src_len < kv_n ||
        k_mem_bytes < kv_bytes || v_mem_bytes < kv_bytes || kv_n > UINT32_MAX) {
        return -2;
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil) {
            return -1;
        }
        id<MTLComputePipelineState> step = head_dim == 128u ? st.psoAttnStep128 : st.psoAttnStep64;
        id<MTLComputePipelineState> by_rows = head_dim == 128u ? st.psoAttnRows128 : st.psoAttnRows64;
        const BOOL matrix = by_rows != nil;
        if (!matrix) {
            by_rows = st.psoAttnRowsF16Tiled;
        }
        if (step == nil || st.psoAttnStepJoin == nil || st.psoKvCacheWriteF16 == nil || by_rows == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        enum { bQ, bKs, bVs, bK, bV, bO, N_BUF };
        void *const ptr[N_BUF] = {(void *)(uintptr_t)Q, (void *)(uintptr_t)k_src, (void *)(uintptr_t)v_src, k_mem, v_mem, O};
        const size_t len[N_BUF] = {q_n * 4u, kv_n * 4u, kv_n * 4u, kv_bytes, kv_bytes, q_n * 4u};
        id<MTLBuffer> buf[N_BUF];
        NSUInteger off[N_BUF] = {0u};
        BOOL cached[N_BUF] = {NO};
        PhaseMetalWriteback wb[N_BUF];
        for (int i = 0; i < N_BUF; ++i) {
            buf[i] = wrap_buffer_suboffset(st, ptr[i], len[i], i >= bK, &off[i], &cached[i], &wb[i], &zc, &fb);
            if (buf[i] == nil) {
                return -1;
            }
        }

        pthread_mutex_lock(&g_metal_batch_mu);
        const BOOL in_batch = g_metal_batch_active && g_metal_batch_enc != nil && g_metal_batch_wb_count + 3u <= PHASE_METAL_BATCH_MAX_OPS;
        id<MTLCommandBuffer> cmd = in_batch ? nil : [st.queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = in_batch ? g_metal_batch_enc : [cmd computeCommandEncoder];
        if (enc == nil) {
            pthread_mutex_unlock(&g_metal_batch_mu);
            return -1;
        }
        const float qk_scale = 1.0f / sqrtf((float)head_dim);
        const uint64_t dst = kv_base + pos * kv_dim;
        if (rows > 1u) {
            [enc setComputePipelineState:st.psoKvCacheWriteF16];
            for (int i = bKs; i <= bV; ++i) {
                [enc setBuffer:buf[i] offset:off[i] atIndex:(NSUInteger)(i - bKs)];
            }
            [enc setBytes:&dst length:sizeof(dst) atIndex:4];
            [enc dispatchThreads:MTLSizeMake(kv_n, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(256u, 1u, 1u)];
            [enc memoryBarrierWithScope:MTLBarrierScopeBuffers];
        }
        if (rows <= 8u) {
            /* Each row runs exactly as it would alone, so checking guessed words gives the same bits as writing them.
             * About 16 runs of keys a row: enough to keep every GPU core busy, few enough that joining them is cheap. */
            PhaseAttnStepParamsCPU p[8];
            size_t at[8], need = 0u;
            BOOL all_single = YES;
            for (size_t r = 0u; r < rows; ++r) {
                const size_t here = pos + r;
                const size_t keys_each = here < 64u ? 64u : (here < 512u ? 32u : (here / 16u + 4u) & ~(size_t)3u);
                const uint32_t np = (uint32_t)(here / keys_each + 1u);
                if (np != 1u) {
                    all_single = NO;
                }
                p[r] = (PhaseAttnStepParamsCPU){kv_base, (uint32_t)here, (uint32_t)n_heads, (uint32_t)n_kv_heads, (uint32_t)head_dim,
                                                (uint32_t)keys_each, np, qk_scale, rows > 1u};
                at[r] = need;
                need += p[r].n_parts * n_heads * (head_dim + 2u) * sizeof(float);
            }
            if (all_single) {
                [enc setComputePipelineState:step];
                [enc setBuffer:buf[bK] offset:off[bK] atIndex:3];
                [enc setBuffer:buf[bV] offset:off[bV] atIndex:4];
                for (size_t r = 0u; r < rows; ++r) {
                    [enc setBuffer:buf[bQ] offset:off[bQ] + r * n_heads * head_dim * 4u atIndex:0];
                    [enc setBuffer:buf[bKs] offset:off[bKs] + r * kv_dim * 4u atIndex:1];
                    [enc setBuffer:buf[bVs] offset:off[bVs] + r * kv_dim * 4u atIndex:2];
                    [enc setBuffer:buf[bO] offset:off[bO] + r * n_heads * head_dim * 4u atIndex:5];
                    [enc setBytes:&p[r] length:sizeof(p[r]) atIndex:6];
                    [enc dispatchThreadgroups:MTLSizeMake(n_kv_heads, (n_heads / n_kv_heads + 3u) / 4u, 1u)
                        threadsPerThreadgroup:MTLSizeMake(32u, 1u, 1u)];
                }
            } else {
                id<MTLBuffer> parts = st.attnParts;
                if (parts == nil || parts.length < need) {
                    parts = [st.device newBufferWithLength:need * 2u options:MTLResourceStorageModePrivate];
                    st.attnParts = parts;
                }
                if (!in_batch || rows > 1u) {
                    [enc memoryBarrierWithScope:MTLBarrierScopeBuffers]; /* the last step may still read the runs */
                }
                [enc setComputePipelineState:step];
                [enc setBuffer:buf[bK] offset:off[bK] atIndex:3];
                [enc setBuffer:buf[bV] offset:off[bV] atIndex:4];
                for (size_t r = 0u; r < rows; ++r) {
                    [enc setBuffer:buf[bQ] offset:off[bQ] + r * n_heads * head_dim * 4u atIndex:0];
                    [enc setBuffer:buf[bKs] offset:off[bKs] + r * kv_dim * 4u atIndex:1];
                    [enc setBuffer:buf[bVs] offset:off[bVs] + r * kv_dim * 4u atIndex:2];
                    if (p[r].n_parts == 1u) {
                        [enc setBuffer:buf[bO] offset:off[bO] + r * n_heads * head_dim * 4u atIndex:5];
                    } else {
                        [enc setBuffer:parts offset:at[r] atIndex:5];
                    }
                    [enc setBytes:&p[r] length:sizeof(p[r]) atIndex:6];
                    [enc dispatchThreadgroups:MTLSizeMake(n_kv_heads, (n_heads / n_kv_heads + 3u) / 4u, p[r].n_parts)
                        threadsPerThreadgroup:MTLSizeMake(32u, 1u, 1u)];
                }
                [enc memoryBarrierWithScope:MTLBarrierScopeBuffers];
                [enc setComputePipelineState:st.psoAttnStepJoin];
                for (size_t r = 0u; r < rows; ++r) {
                    if (p[r].n_parts == 1u) {
                        continue;
                    }
                    [enc setBuffer:parts offset:at[r] atIndex:0];
                    [enc setBuffer:buf[bO] offset:off[bO] + r * n_heads * head_dim * 4u atIndex:1];
                    [enc setBytes:&p[r] length:sizeof(p[r]) atIndex:2];
                    [enc dispatchThreadgroups:MTLSizeMake(n_heads, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(32u, 1u, 1u)];
                }
                if (in_batch) {
                    [g_metal_batch_keepalive addObject:parts];
                }
            }
        } else {
            PhaseFlashAttnPrefillFp8ParamsCPU p = {kv_base, (uint32_t)pos, (uint32_t)rows, (uint32_t)n_heads,
                                                   (uint32_t)n_kv_heads, (uint32_t)head_dim, qk_scale, 1.0f};
            [enc setComputePipelineState:by_rows];
            [enc setBuffer:buf[bQ] offset:off[bQ] atIndex:0];
            [enc setBuffer:buf[bK] offset:off[bK] atIndex:1];
            [enc setBuffer:buf[bV] offset:off[bV] atIndex:2];
            [enc setBuffer:buf[bO] offset:off[bO] atIndex:3];
            [enc setBytes:&p length:sizeof(p) atIndex:4];
            const size_t tile = matrix ? 32u : 8u;
            [enc dispatchThreadgroups:MTLSizeMake(n_heads, (rows + tile - 1u) / tile, 1u)
                threadsPerThreadgroup:MTLSizeMake(matrix ? 128u : 256u, 1u, 1u)];
        }

        if (in_batch) {
            for (int i = 0; i < N_BUF; ++i) {
                if (!cached[i]) {
                    [g_metal_batch_keepalive addObject:buf[i]];
                }
                if (i >= bK) {
                    phase_metal_batch_record_wb_locked(buf[i], &wb[i]);
                }
            }
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }
        for (int i = bK; i < N_BUF; ++i) {
            sync_writeback(buf[i], &wb[i]);
        }
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}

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
) {
    if (k_scale == 0.0f && v_scale == 0.0f) { /* 16 bit memory, until the compiler has a built in for it */
        return phase_metal_tensor_kv_attn_f16(Q, q_len, k_src, k_src_len, v_src, v_src_len, K_fp8, k_len, V_fp8, v_len, O, o_len,
                                       kv_base, pos, 1u, n_heads, n_kv_heads, head_dim);
    }
    if (!Q || !k_src || !v_src || !K_fp8 || !V_fp8 || !O) {
        return -1;
    }
    if (n_heads == 0u || n_kv_heads == 0u || head_dim == 0u || (n_heads % n_kv_heads) != 0u) {
        return -1;
    }
    if (!isfinite(k_scale) || k_scale <= 0.0f || !isfinite(v_scale) || v_scale <= 0.0f) {
        return -1;
    }
    if (pos >= UINT32_MAX || n_heads > UINT32_MAX ||
        n_kv_heads > UINT32_MAX || head_dim > UINT32_MAX) {
        return -2;
    }
    if (n_heads > SIZE_MAX / head_dim || n_kv_heads > SIZE_MAX / head_dim) {
        return -2;
    }
    size_t q_elems = n_heads * head_dim;
    size_t kv_dim = n_kv_heads * head_dim;
    size_t seq_len = pos + 1u;
    if (seq_len > SIZE_MAX / kv_dim) {
        return -2;
    }
    size_t kv_elems = seq_len * kv_dim;
    if (kv_base > SIZE_MAX - kv_elems) {
        return -2;
    }
    size_t kv_end = kv_base + kv_elems;
    if (q_len < q_elems || o_len < q_elems ||
        k_src_len < kv_dim || v_src_len < kv_dim ||
        k_len < kv_end || v_len < kv_end) {
        return -2;
    }
    if (q_elems > SIZE_MAX / sizeof(float) || kv_dim > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    pthread_mutex_lock(&g_metal_batch_mu);
    BOOL in_batch = g_metal_batch_active;
    pthread_mutex_unlock(&g_metal_batch_mu);
    if (!in_batch) {
        for (size_t i = 0u; i < q_elems; ++i) {
            if (!isfinite(Q[i])) {
                return -3;
            }
        }
    }

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoKvWriteFlashAttnDecodeFp8 == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbQ, wbKS, wbVS, wbK, wbV, wbO;
        NSUInteger offQ = 0u, offKS = 0u, offVS = 0u, offK = 0u, offV = 0u, offO = 0u;
        BOOL cQ = NO, cKS = NO, cVS = NO, cK = NO, cV = NO, cO = NO;
        id<MTLBuffer> bufQ = wrap_buffer_suboffset(st, (void *)(uintptr_t)Q, q_elems * sizeof(float), NO, &offQ, &cQ, &wbQ, &zc, &fb);
        id<MTLBuffer> bufKS = wrap_buffer_suboffset(st, (void *)(uintptr_t)k_src, kv_dim * sizeof(float), NO, &offKS, &cKS, &wbKS, &zc, &fb);
        id<MTLBuffer> bufVS = wrap_buffer_suboffset(st, (void *)(uintptr_t)v_src, kv_dim * sizeof(float), NO, &offVS, &cVS, &wbVS, &zc, &fb);
        id<MTLBuffer> bufK = wrap_buffer_suboffset(st, (void *)K_fp8, kv_end, YES, &offK, &cK, &wbK, &zc, &fb);
        id<MTLBuffer> bufV = wrap_buffer_suboffset(st, (void *)V_fp8, kv_end, YES, &offV, &cV, &wbV, &zc, &fb);
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)O, q_elems * sizeof(float), YES, &offO, &cO, &wbO, &zc, &fb);
        if (bufQ == nil || bufKS == nil || bufVS == nil || bufK == nil || bufV == nil || bufO == nil) {
            return -1;
        }

        PhaseKvWriteFlashAttnFp8ParamsCPU params;
        params.kv_base = (uint64_t)kv_base;
        params.pos = (uint32_t)pos;
        params.n_heads = (uint32_t)n_heads;
        params.n_kv_heads = (uint32_t)n_kv_heads;
        params.head_dim = (uint32_t)head_dim;
        params.qk_scale = k_scale / sqrtf((float)head_dim);
        params.v_scale = v_scale;
        params.inv_k_scale = 1.0f / k_scale;
        params.inv_v_scale = 1.0f / v_scale;

        pthread_mutex_lock(&g_metal_batch_mu);
        size_t need_wbs = ((wbK.isWriteBack && !wbK.isZeroCopy) ? 1u : 0u) +
                          ((wbV.isWriteBack && !wbV.isZeroCopy) ? 1u : 0u) +
                          ((wbO.isWriteBack && !wbO.isZeroCopy) ? 1u : 0u);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            g_metal_batch_wb_count + need_wbs <= PHASE_METAL_BATCH_MAX_OPS) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoKvWriteFlashAttnDecodeFp8];
            [enc setBuffer:bufQ offset:offQ atIndex:0];
            [enc setBuffer:bufKS offset:offKS atIndex:1];
            [enc setBuffer:bufVS offset:offVS atIndex:2];
            [enc setBuffer:bufK offset:offK atIndex:3];
            [enc setBuffer:bufV offset:offV atIndex:4];
            [enc setBuffer:bufO offset:offO atIndex:5];
            [enc setBytes:&params length:sizeof(params) atIndex:6];
            [enc dispatchThreadgroups:MTLSizeMake(n_heads, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(128u, 1u, 1u)];
            if (!cQ) [g_metal_batch_keepalive addObject:bufQ];
            if (!cKS) [g_metal_batch_keepalive addObject:bufKS];
            if (!cVS) [g_metal_batch_keepalive addObject:bufVS];
            if (!cK) [g_metal_batch_keepalive addObject:bufK];
            if (!cV) [g_metal_batch_keepalive addObject:bufV];
            if (!cO) [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufK, &wbK);
            phase_metal_batch_record_wb_locked(bufV, &wbV);
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = cmd ? [cmd computeCommandEncoder] : nil;
        if (cmd == nil || enc == nil) {
            return -1;
        }
        [enc setComputePipelineState:st.psoKvWriteFlashAttnDecodeFp8];
        [enc setBuffer:bufQ offset:offQ atIndex:0];
        [enc setBuffer:bufKS offset:offKS atIndex:1];
        [enc setBuffer:bufVS offset:offVS atIndex:2];
        [enc setBuffer:bufK offset:offK atIndex:3];
        [enc setBuffer:bufV offset:offV atIndex:4];
        [enc setBuffer:bufO offset:offO atIndex:5];
        [enc setBytes:&params length:sizeof(params) atIndex:6];
        [enc dispatchThreadgroups:MTLSizeMake(n_heads, 1u, 1u) threadsPerThreadgroup:MTLSizeMake(128u, 1u, 1u)];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }

        sync_writeback(bufK, &wbK);
        sync_writeback(bufV, &wbV);
        sync_writeback(bufO, &wbO);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}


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
) {
    if (head_dim == 0u || (head_dim & 1u) != 0u || !isfinite(theta) || theta <= 0.0f) {
        return -1;
    }
    if (seq_len == 0u) {
        return 0;
    }
    if (seq_len > UINT32_MAX || n_heads > UINT32_MAX || n_kv_heads > UINT32_MAX ||
        head_dim > UINT32_MAX || start_pos > UINT32_MAX ||
        start_pos > (size_t)UINT32_MAX - seq_len) {
        return -2;
    }
    if (n_heads > 0u && (seq_len > SIZE_MAX / n_heads || (seq_len * n_heads) > SIZE_MAX / head_dim)) {
        return -2;
    }
    if (n_kv_heads > 0u && (seq_len > SIZE_MAX / n_kv_heads || (seq_len * n_kv_heads) > SIZE_MAX / head_dim)) {
        return -2;
    }
    size_t q_need = seq_len * n_heads * head_dim;
    size_t k_need = seq_len * n_kv_heads * head_dim;
    if ((q_need > 0u && (!q || q_len < q_need)) ||
        (k_need > 0u && (!k || k_len < k_need))) {
        return -2;
    }
    if (q_need == 0u && k_need == 0u) {
        return 0;
    }
    size_t half = head_dim / 2u;
    if ((n_heads > 0u && n_heads > UINT32_MAX / half) ||
        (n_kv_heads > 0u && n_kv_heads > UINT32_MAX / half) ||
        q_need > SIZE_MAX / sizeof(float) || k_need > SIZE_MAX / sizeof(float) ||
        half > SIZE_MAX / sizeof(float)) {
        return -2;
    }

    float *inv_freq = NULL;
    int32_t rc = 0;
    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoRopeBatched == nil) {
            rc = -1;
            goto rope_batched_done;
        }

        static pthread_mutex_t g_rope_inv_mu = PTHREAD_MUTEX_INITIALIZER;
        static id<MTLDevice> g_rope_inv_dev = nil;
        static size_t g_rope_inv_hd[8] = {0u};
        static float g_rope_inv_theta[8] = {0.0f};
        static id<MTLBuffer> g_rope_inv_buf[8] = {nil};
        static size_t g_rope_inv_count = 0u;
        static size_t g_rope_inv_next = 0u;

        id<MTLBuffer> bufInv = nil;
        pthread_mutex_lock(&g_rope_inv_mu);
        if (g_rope_inv_dev != st.device) {
            for (size_t ci = 0u; ci < 8u; ++ci) {
                g_rope_inv_buf[ci] = nil;
                g_rope_inv_hd[ci] = 0u;
                g_rope_inv_theta[ci] = 0.0f;
            }
            g_rope_inv_dev = st.device;
            g_rope_inv_count = 0u;
            g_rope_inv_next = 0u;
        }
        for (size_t ci = 0u; ci < g_rope_inv_count; ++ci) {
            if (g_rope_inv_hd[ci] == head_dim && g_rope_inv_theta[ci] == theta && g_rope_inv_buf[ci] != nil) {
                bufInv = g_rope_inv_buf[ci];
                break;
            }
        }
        pthread_mutex_unlock(&g_rope_inv_mu);

        if (bufInv == nil) {
            float stack_inv[256];
            float *inv_tmp = stack_inv;
            if (half > 256u) {
                inv_tmp = (float *)malloc(half * sizeof(float));
                if (!inv_tmp) {
                    rc = -1;
                    goto rope_batched_done;
                }
                inv_freq = inv_tmp;
            }
            double hd_d = (double)head_dim;
            double th_d = (double)theta;
            for (size_t i = 0u; i < half; ++i) {
                double exponent = (2.0 * (double)i) / hd_d;
                inv_tmp[i] = (float)(1.0 / pow(th_d, exponent));
            }
            bufInv = [st.device newBufferWithBytes:inv_tmp
                                            length:(NSUInteger)(half * sizeof(float))
                                           options:MTLResourceStorageModeShared];
            if (inv_freq != NULL) {
                free(inv_freq);
                inv_freq = NULL;
            }
            if (bufInv == nil) {
                rc = -1;
                goto rope_batched_done;
            }
            pthread_mutex_lock(&g_rope_inv_mu);
            size_t slot = g_rope_inv_next;
            g_rope_inv_next = (g_rope_inv_next + 1u) & 7u;
            if (g_rope_inv_count < 8u) {
                g_rope_inv_count++;
            }
            g_rope_inv_dev = st.device;
            g_rope_inv_hd[slot] = head_dim;
            g_rope_inv_theta[slot] = theta;
            g_rope_inv_buf[slot] = bufInv;
            pthread_mutex_unlock(&g_rope_inv_mu);
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbQ, wbK;
        memset(&wbQ, 0, sizeof(wbQ));
        memset(&wbK, 0, sizeof(wbK));
        NSUInteger offQ = 0u, offK = 0u;
        BOOL cQ = NO, cK = NO;
        id<MTLBuffer> bufQ = nil;
        id<MTLBuffer> bufK = nil;
        if (q_need > 0u) {
            bufQ = wrap_buffer_suboffset(st, (void *)q, q_need * sizeof(float), YES, &offQ, &cQ, &wbQ, &zc, &fb);
            if (bufQ == nil) {
                rc = -1;
                goto rope_batched_done;
            }
        }
        if (k_need > 0u) {
            bufK = wrap_buffer_suboffset(st, (void *)k, k_need * sizeof(float), YES, &offK, &cK, &wbK, &zc, &fb);
            if (bufK == nil) {
                rc = -1;
                goto rope_batched_done;
            }
        }

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            g_metal_batch_wb_count + 2u + g_pending_bias_count <= PHASE_METAL_BATCH_MAX_OPS) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            id<MTLBuffer> qBiasBuf = nil, kBiasBuf = nil;
            NSUInteger qBiasOff = 0u, kBiasOff = 0u;
            if (st.psoRopeBiasBatched != nil && g_pending_bias_count > 0u) {
                for (size_t si = 0u; si < 4u; ++si) {
                    if (!g_pending_bias[si].active) {
                        continue;
                    }
                    if (bufQ != nil && g_pending_bias[si].a == q && g_pending_bias[si].rows == seq_len && g_pending_bias[si].dim == n_heads * head_dim) {
                        qBiasBuf = g_pending_bias[si].bufB;
                        qBiasOff = g_pending_bias[si].offB;
                        g_metal_batch_zc += g_pending_bias[si].zc;
                        g_metal_batch_fb += g_pending_bias[si].fb;
                        g_pending_bias[si].active = NO;
                        g_pending_bias[si].bufA = nil;
                        g_pending_bias[si].bufB = nil;
                        g_pending_bias_count--;
                    } else if (bufK != nil && g_pending_bias[si].a == k && g_pending_bias[si].rows == seq_len && g_pending_bias[si].dim == n_kv_heads * head_dim) {
                        kBiasBuf = g_pending_bias[si].bufB;
                        kBiasOff = g_pending_bias[si].offB;
                        g_metal_batch_zc += g_pending_bias[si].zc;
                        g_metal_batch_fb += g_pending_bias[si].fb;
                        g_pending_bias[si].active = NO;
                        g_pending_bias[si].bufA = nil;
                        g_pending_bias[si].bufB = nil;
                        g_pending_bias_count--;
                    }
                }
            }
            if (qBiasBuf != nil || kBiasBuf != nil) {
                [enc setComputePipelineState:st.psoRopeBiasBatched];
                [enc setBuffer:bufInv offset:0 atIndex:1];
                if (bufQ != nil && qBiasBuf != nil) {
                    PhaseRopeBatchedParamsCPU pq;
                    pq.seq_len = (uint32_t)seq_len;
                    pq.n_heads = (uint32_t)n_heads;
                    pq.head_dim = (uint32_t)head_dim;
                    pq.half_dim = (uint32_t)half;
                    pq.start_pos = (uint32_t)start_pos;
                    size_t tx = n_heads * half;
                    NSUInteger tgX = (tx < 256u) ? (NSUInteger)tx : 256u;
                    [enc setBuffer:bufQ offset:offQ atIndex:0];
                    [enc setBuffer:qBiasBuf offset:qBiasOff atIndex:2];
                    [enc setBytes:&pq length:sizeof(pq) atIndex:3];
                    [enc dispatchThreads:MTLSizeMake(tx, seq_len, 1u)
                   threadsPerThreadgroup:MTLSizeMake(tgX, 1u, 1u)];
                    if (!cQ) [g_metal_batch_keepalive addObject:bufQ];
                    [g_metal_batch_keepalive addObject:qBiasBuf];
                    phase_metal_batch_record_wb_locked(bufQ, &wbQ);
                }
                if (bufK != nil && kBiasBuf != nil) {
                    PhaseRopeBatchedParamsCPU pk;
                    pk.seq_len = (uint32_t)seq_len;
                    pk.n_heads = (uint32_t)n_kv_heads;
                    pk.head_dim = (uint32_t)head_dim;
                    pk.half_dim = (uint32_t)half;
                    pk.start_pos = (uint32_t)start_pos;
                    size_t tx = n_kv_heads * half;
                    NSUInteger tgX = (tx < 256u) ? (NSUInteger)tx : 256u;
                    [enc setBuffer:bufK offset:offK atIndex:0];
                    [enc setBuffer:kBiasBuf offset:kBiasOff atIndex:2];
                    [enc setBytes:&pk length:sizeof(pk) atIndex:3];
                    [enc dispatchThreads:MTLSizeMake(tx, seq_len, 1u)
                   threadsPerThreadgroup:MTLSizeMake(tgX, 1u, 1u)];
                    if (!cK) [g_metal_batch_keepalive addObject:bufK];
                    [g_metal_batch_keepalive addObject:kBiasBuf];
                    phase_metal_batch_record_wb_locked(bufK, &wbK);
                }
            }
            if ((bufQ != nil && qBiasBuf == nil) || (bufK != nil && kBiasBuf == nil)) {
                [enc setComputePipelineState:st.psoRopeBatched];
                [enc setBuffer:bufInv offset:0 atIndex:1];
                if (bufQ != nil && qBiasBuf == nil) {
                    PhaseRopeBatchedParamsCPU pq;
                    pq.seq_len = (uint32_t)seq_len;
                    pq.n_heads = (uint32_t)n_heads;
                    pq.head_dim = (uint32_t)head_dim;
                    pq.half_dim = (uint32_t)half;
                    pq.start_pos = (uint32_t)start_pos;
                    size_t tx = n_heads * half;
                    NSUInteger tgX = (tx < 256u) ? (NSUInteger)tx : 256u;
                    [enc setBuffer:bufQ offset:offQ atIndex:0];
                    [enc setBytes:&pq length:sizeof(pq) atIndex:2];
                    [enc dispatchThreads:MTLSizeMake(tx, seq_len, 1u)
                   threadsPerThreadgroup:MTLSizeMake(tgX, 1u, 1u)];
                    if (!cQ) [g_metal_batch_keepalive addObject:bufQ];
                    phase_metal_batch_record_wb_locked(bufQ, &wbQ);
                }
                if (bufK != nil && kBiasBuf == nil) {
                    PhaseRopeBatchedParamsCPU pk;
                    pk.seq_len = (uint32_t)seq_len;
                    pk.n_heads = (uint32_t)n_kv_heads;
                    pk.head_dim = (uint32_t)head_dim;
                    pk.half_dim = (uint32_t)half;
                    pk.start_pos = (uint32_t)start_pos;
                    size_t tx = n_kv_heads * half;
                    NSUInteger tgX = (tx < 256u) ? (NSUInteger)tx : 256u;
                    [enc setBuffer:bufK offset:offK atIndex:0];
                    [enc setBytes:&pk length:sizeof(pk) atIndex:2];
                    [enc dispatchThreads:MTLSizeMake(tx, seq_len, 1u)
                   threadsPerThreadgroup:MTLSizeMake(tgX, 1u, 1u)];
                    if (!cK) [g_metal_batch_keepalive addObject:bufK];
                    phase_metal_batch_record_wb_locked(bufK, &wbK);
                }
            }
            phase_metal_flush_pending_bias_locked();
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            rc = 0;
            goto rope_batched_done;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            rc = -1;
            goto rope_batched_done;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            rc = -1;
            goto rope_batched_done;
        }
        [enc setComputePipelineState:st.psoRopeBatched];
        [enc setBuffer:bufInv offset:0 atIndex:1];
        if (bufQ != nil) {
            PhaseRopeBatchedParamsCPU pq;
            pq.seq_len = (uint32_t)seq_len;
            pq.n_heads = (uint32_t)n_heads;
            pq.head_dim = (uint32_t)head_dim;
            pq.half_dim = (uint32_t)half;
            pq.start_pos = (uint32_t)start_pos;
            size_t tx = n_heads * half;
            NSUInteger tgX = (tx < 256u) ? (NSUInteger)tx : 256u;
            [enc setBuffer:bufQ offset:offQ atIndex:0];
            [enc setBytes:&pq length:sizeof(pq) atIndex:2];
            [enc dispatchThreads:MTLSizeMake(tx, seq_len, 1u)
           threadsPerThreadgroup:MTLSizeMake(tgX, 1u, 1u)];
        }
        if (bufK != nil) {
            PhaseRopeBatchedParamsCPU pk;
            pk.seq_len = (uint32_t)seq_len;
            pk.n_heads = (uint32_t)n_kv_heads;
            pk.head_dim = (uint32_t)head_dim;
            pk.half_dim = (uint32_t)half;
            pk.start_pos = (uint32_t)start_pos;
            size_t tx = n_kv_heads * half;
            NSUInteger tgX = (tx < 256u) ? (NSUInteger)tx : 256u;
            [enc setBuffer:bufK offset:offK atIndex:0];
            [enc setBytes:&pk length:sizeof(pk) atIndex:2];
            [enc dispatchThreads:MTLSizeMake(tx, seq_len, 1u)
           threadsPerThreadgroup:MTLSizeMake(tgX, 1u, 1u)];
        }
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            rc = -1;
            goto rope_batched_done;
        }
        if (bufQ != nil) sync_writeback(bufQ, &wbQ);
        if (bufK != nil) sync_writeback(bufK, &wbK);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
    }

rope_batched_done:
    if (inv_freq != NULL) {
        free(inv_freq);
    }
    return rc;
}

int32_t phase_metal_tensor_kv_write_and_flash_attn_prefill_fp8_f32(
    const float *Q,
    size_t q_len,
    const float *k_src,
    size_t k_src_len,
    const float *v_src,
    size_t v_src_len,
    uint8_t *k_cache,
    size_t k_cache_len,
    uint8_t *v_cache,
    size_t v_cache_len,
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
) {
    if (k_scale == 0.0f && v_scale == 0.0f) { /* 16 bit memory, until the compiler has a built in for it */
        return phase_metal_tensor_kv_attn_f16(Q, q_len, k_src, k_src_len, v_src, v_src_len, k_cache, k_cache_len, v_cache, v_cache_len, O, o_len,
                                       kv_base, start_pos, seq_len, n_heads, n_kv_heads, head_dim);
    }
    if (!Q || !k_src || !v_src || !k_cache || !v_cache || !O) {
        return -1;
    }
    if (seq_len == 0u || n_heads == 0u || n_kv_heads == 0u || head_dim == 0u ||
        (n_heads % n_kv_heads) != 0u ||
        !isfinite(k_scale) || !isfinite(v_scale) || k_scale <= 0.0f || v_scale <= 0.0f) {
        return -1;
    }
    if (start_pos > UINT32_MAX || seq_len > UINT32_MAX ||
        start_pos > (size_t)UINT32_MAX - seq_len ||
        n_heads > UINT32_MAX || n_kv_heads > UINT32_MAX || head_dim > UINT32_MAX) {
        return -2;
    }
    if (n_heads > SIZE_MAX / head_dim || n_kv_heads > SIZE_MAX / head_dim) {
        return -2;
    }
    size_t q_dim = n_heads * head_dim;
    size_t kv_dim = n_kv_heads * head_dim;
    if (seq_len > SIZE_MAX / q_dim || seq_len > SIZE_MAX / kv_dim) {
        return -2;
    }
    size_t q_elems = seq_len * q_dim;
    size_t kv_write_elems = seq_len * kv_dim;
    if (kv_write_elems > UINT32_MAX) {
        return -2;
    }
    size_t total_seq = start_pos + seq_len;
    if (total_seq > SIZE_MAX / kv_dim) {
        return -2;
    }
    size_t kv_span = total_seq * kv_dim;
    if (kv_base > SIZE_MAX - kv_span) {
        return -2;
    }
    size_t kv_end = kv_base + kv_span;
    if (q_len < q_elems || o_len < q_elems ||
        k_src_len < kv_write_elems || v_src_len < kv_write_elems ||
        k_cache_len < kv_end || v_cache_len < kv_end) {
        return -2;
    }
    if (q_elems > SIZE_MAX / sizeof(float) || kv_write_elems > SIZE_MAX / sizeof(float)) {
        return -2;
    }
    size_t write_dst_off = kv_base + start_pos * kv_dim;

    @autoreleasepool {
        PhaseMetalState *st = retain_state(NULL);
        if (st == nil || st.psoKvCacheWriteFp8 == nil ||
            st.psoFlashAttnPrefillFp8Tiled == nil || st.psoFlashAttnPrefillFp8 == nil) {
            return -1;
        }

        uint64_t zc = 0u, fb = 0u;
        PhaseMetalWriteback wbQ, wbKs, wbVs, wbKc, wbVc, wbO;
        NSUInteger offQ = 0u, offKs = 0u, offVs = 0u, offKc = 0u, offVc = 0u, offO = 0u;
        BOOL cQ = NO, cKs = NO, cVs = NO, cKc = NO, cVc = NO, cO = NO;
        id<MTLBuffer> bufQ = wrap_buffer_suboffset(st, (void *)(uintptr_t)Q, q_elems * sizeof(float), NO, &offQ, &cQ, &wbQ, &zc, &fb);
        id<MTLBuffer> bufKs = wrap_buffer_suboffset(st, (void *)(uintptr_t)k_src, kv_write_elems * sizeof(float), NO, &offKs, &cKs, &wbKs, &zc, &fb);
        id<MTLBuffer> bufVs = wrap_buffer_suboffset(st, (void *)(uintptr_t)v_src, kv_write_elems * sizeof(float), NO, &offVs, &cVs, &wbVs, &zc, &fb);
        id<MTLBuffer> bufKc = wrap_buffer_suboffset(st, (void *)k_cache, kv_end, YES, &offKc, &cKc, &wbKc, &zc, &fb);
        id<MTLBuffer> bufVc = wrap_buffer_suboffset(st, (void *)v_cache, kv_end, YES, &offVc, &cVc, &wbVc, &zc, &fb);
        id<MTLBuffer> bufO = wrap_buffer_suboffset(st, (void *)O, q_elems * sizeof(float), YES, &offO, &cO, &wbO, &zc, &fb);
        if (bufQ == nil || bufKs == nil || bufVs == nil || bufKc == nil || bufVc == nil || bufO == nil) {
            return -1;
        }

        PhaseKvCacheWriteFp8ParamsCPU wp;
        wp.dst_off = (uint64_t)write_dst_off;
        wp.count = (uint32_t)kv_write_elems;
        wp.inv_k_scale = 1.0f / k_scale;
        wp.inv_v_scale = 1.0f / v_scale;

        PhaseFlashAttnPrefillFp8ParamsCPU ap;
        ap.kv_base = (uint64_t)kv_base;
        ap.start_pos = (uint32_t)start_pos;
        ap.seq_len = (uint32_t)seq_len;
        ap.n_heads = (uint32_t)n_heads;
        ap.n_kv_heads = (uint32_t)n_kv_heads;
        ap.head_dim = (uint32_t)head_dim;
        ap.qk_scale = k_scale / sqrtf((float)head_dim);
        ap.v_scale = v_scale;

        NSUInteger w_tg = (kv_write_elems < 256u) ? (NSUInteger)kv_write_elems : 256u;
        BOOL use_tiled = (head_dim <= 128u);
        id<MTLComputePipelineState> attn_pso = use_tiled ? st.psoFlashAttnPrefillFp8Tiled : st.psoFlashAttnPrefillFp8;
        MTLSize attn_tpg = use_tiled ? MTLSizeMake(256u, 1u, 1u) : MTLSizeMake(32u, 1u, 1u);
        MTLSize attn_grid = use_tiled
            ? MTLSizeMake(n_heads, (seq_len + 7u) / 8u, 1u)
            : MTLSizeMake(n_heads, seq_len, 1u);

        pthread_mutex_lock(&g_metal_batch_mu);
        if (g_metal_batch_active && g_metal_batch_enc != nil &&
            g_metal_batch_wb_count + 3u <= PHASE_METAL_BATCH_MAX_OPS) {
            id<MTLComputeCommandEncoder> enc = g_metal_batch_enc;
            [enc setComputePipelineState:st.psoKvCacheWriteFp8];
            [enc setBuffer:bufKs offset:offKs atIndex:0];
            [enc setBuffer:bufVs offset:offVs atIndex:1];
            [enc setBuffer:bufKc offset:offKc atIndex:2];
            [enc setBuffer:bufVc offset:offVc atIndex:3];
            [enc setBytes:&wp length:sizeof(wp) atIndex:4];
            [enc dispatchThreads:MTLSizeMake(kv_write_elems, 1u, 1u)
           threadsPerThreadgroup:MTLSizeMake(w_tg, 1u, 1u)];
            [enc memoryBarrierWithScope:MTLBarrierScopeBuffers];
            [enc setComputePipelineState:attn_pso];
            [enc setBuffer:bufQ offset:offQ atIndex:0];
            [enc setBuffer:bufKc offset:offKc atIndex:1];
            [enc setBuffer:bufVc offset:offVc atIndex:2];
            [enc setBuffer:bufO offset:offO atIndex:3];
            [enc setBytes:&ap length:sizeof(ap) atIndex:4];
            [enc dispatchThreadgroups:attn_grid threadsPerThreadgroup:attn_tpg];

            if (!cQ) [g_metal_batch_keepalive addObject:bufQ];
            if (!cKs) [g_metal_batch_keepalive addObject:bufKs];
            if (!cVs) [g_metal_batch_keepalive addObject:bufVs];
            if (!cKc) [g_metal_batch_keepalive addObject:bufKc];
            if (!cVc) [g_metal_batch_keepalive addObject:bufVc];
            if (!cO) [g_metal_batch_keepalive addObject:bufO];
            phase_metal_batch_record_wb_locked(bufKc, &wbKc);
            phase_metal_batch_record_wb_locked(bufVc, &wbVc);
            phase_metal_batch_record_wb_locked(bufO, &wbO);
            g_metal_batch_zc += zc;
            g_metal_batch_fb += fb;
            pthread_mutex_unlock(&g_metal_batch_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_metal_batch_mu);

        id<MTLCommandBuffer> cmd = [st.queue commandBuffer];
        if (cmd == nil) {
            return -1;
        }
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) {
            return -1;
        }
        [enc setComputePipelineState:st.psoKvCacheWriteFp8];
        [enc setBuffer:bufKs offset:offKs atIndex:0];
        [enc setBuffer:bufVs offset:offVs atIndex:1];
        [enc setBuffer:bufKc offset:offKc atIndex:2];
        [enc setBuffer:bufVc offset:offVc atIndex:3];
        [enc setBytes:&wp length:sizeof(wp) atIndex:4];
        [enc dispatchThreads:MTLSizeMake(kv_write_elems, 1u, 1u)
       threadsPerThreadgroup:MTLSizeMake(w_tg, 1u, 1u)];
        [enc memoryBarrierWithScope:MTLBarrierScopeBuffers];
        [enc setComputePipelineState:attn_pso];
        [enc setBuffer:bufQ offset:offQ atIndex:0];
        [enc setBuffer:bufKc offset:offKc atIndex:1];
        [enc setBuffer:bufVc offset:offVc atIndex:2];
        [enc setBuffer:bufO offset:offO atIndex:3];
        [enc setBytes:&ap length:sizeof(ap) atIndex:4];
        [enc dispatchThreadgroups:attn_grid threadsPerThreadgroup:attn_tpg];
        [enc endEncoding];

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -1;
        }
        sync_writeback(bufKc, &wbKc);
        sync_writeback(bufVc, &wbVc);
        sync_writeback(bufO, &wbO);
        atomic_store_explicit(&st->lastZeroCopyCount, zc, memory_order_release);
        atomic_store_explicit(&st->lastCopyFallbackCount, fb, memory_order_release);
        atomic_fetch_add_explicit(&g_zero_copy_count, zc, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_copy_fallback_count, fb, memory_order_relaxed);
        return 0;
    }
}
