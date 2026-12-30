/* Portable C11 scalar shim for the subset of ARM NEON intrinsics used by
 * runtime/phase_tensor_rt.c so `phasec` compiles & executes cleanly on
 * Linux x86_64.
 */
#ifndef PHASE_PORTABLE_SIMD_H
#define PHASE_PORTABLE_SIMD_H

#include <math.h>
#include <stdint.h>
#include <string.h>

typedef struct { float v[4]; } float32x4_t;
typedef struct { float v[2]; } float32x2_t;
typedef struct { double v[2]; } float64x2_t;
typedef struct { int32_t v[4]; } int32x4_t;
typedef struct { uint32_t v[4]; } uint32x4_t;
typedef struct { uint16_t v[4]; } uint16x4_t;

static inline float32x4_t vdupq_n_f32(float x) { float32x4_t r = {{x, x, x, x}}; return r; }
static inline float64x2_t vdupq_n_f64(double x) { float64x2_t r = {{x, x}}; return r; }
static inline int32x4_t vdupq_n_s32(int32_t x) { int32x4_t r = {{x, x, x, x}}; return r; }
static inline uint32x4_t vdupq_n_u32(uint32_t x) { uint32x4_t r = {{x, x, x, x}}; return r; }

static inline float32x4_t vld1q_f32(const float *p) { float32x4_t r; memcpy(r.v, p, sizeof(r.v)); return r; }
static inline void vst1q_f32(float *p, float32x4_t a) { memcpy(p, a.v, sizeof(a.v)); }
static inline uint16x4_t vld1_u16(const uint16_t *p) { uint16x4_t r; memcpy(r.v, p, sizeof(r.v)); return r; }
static inline uint32x4_t vmovl_u16(uint16x4_t a) {
    uint32x4_t r = {{(uint32_t)a.v[0], (uint32_t)a.v[1], (uint32_t)a.v[2], (uint32_t)a.v[3]}};
    return r;
}

static inline float32x2_t vget_low_f32(float32x4_t a) { float32x2_t r = {{a.v[0], a.v[1]}}; return r; }
static inline float32x2_t vget_high_f32(float32x4_t a) { float32x2_t r = {{a.v[2], a.v[3]}}; return r; }
static inline float64x2_t vcvt_f64_f32(float32x2_t a) { float64x2_t r = {{(double)a.v[0], (double)a.v[1]}}; return r; }
static inline double vgetq_lane_f64(float64x2_t a, int lane) { return a.v[lane & 1]; }
static inline int32x4_t vcvtq_s32_f32(float32x4_t a) {
    int32x4_t r = {{(int32_t)a.v[0], (int32_t)a.v[1], (int32_t)a.v[2], (int32_t)a.v[3]}};
    return r;
}
static inline float32x4_t vrndnq_f32(float32x4_t a) {
    float32x4_t r = {{rintf(a.v[0]), rintf(a.v[1]), rintf(a.v[2]), rintf(a.v[3])}};
    return r;
}

static inline float32x4_t vreinterpretq_f32_s32(int32x4_t a) { float32x4_t r; memcpy(r.v, a.v, 16); return r; }
static inline float32x4_t vreinterpretq_f32_u32(uint32x4_t a) { float32x4_t r; memcpy(r.v, a.v, 16); return r; }
static inline uint32x4_t vreinterpretq_u32_f32(float32x4_t a) { uint32x4_t r; memcpy(r.v, a.v, 16); return r; }

static inline float32x4_t vabsq_f32(float32x4_t a) {
    float32x4_t r = {{fabsf(a.v[0]), fabsf(a.v[1]), fabsf(a.v[2]), fabsf(a.v[3])}}; return r;
}
static inline float32x4_t vnegq_f32(float32x4_t a) {
    float32x4_t r = {{-a.v[0], -a.v[1], -a.v[2], -a.v[3]}}; return r;
}
static inline float32x4_t vsqrtq_f32(float32x4_t a) {
    float32x4_t r = {{sqrtf(a.v[0]), sqrtf(a.v[1]), sqrtf(a.v[2]), sqrtf(a.v[3])}}; return r;
}
static inline float32x4_t vaddq_f32(float32x4_t a, float32x4_t b) {
    float32x4_t r = {{a.v[0]+b.v[0], a.v[1]+b.v[1], a.v[2]+b.v[2], a.v[3]+b.v[3]}}; return r;
}
static inline float64x2_t vaddq_f64(float64x2_t a, float64x2_t b) {
    float64x2_t r = {{a.v[0]+b.v[0], a.v[1]+b.v[1]}}; return r;
}
static inline float32x4_t vmulq_f32(float32x4_t a, float32x4_t b) {
    float32x4_t r = {{a.v[0]*b.v[0], a.v[1]*b.v[1], a.v[2]*b.v[2], a.v[3]*b.v[3]}}; return r;
}
static inline float32x4_t vdivq_f32(float32x4_t a, float32x4_t b) {
    float32x4_t r = {{a.v[0]/b.v[0], a.v[1]/b.v[1], a.v[2]/b.v[2], a.v[3]/b.v[3]}}; return r;
}
static inline float32x4_t vmaxq_f32(float32x4_t a, float32x4_t b) {
    float32x4_t r = {{a.v[0]>b.v[0]?a.v[0]:b.v[0], a.v[1]>b.v[1]?a.v[1]:b.v[1], a.v[2]>b.v[2]?a.v[2]:b.v[2], a.v[3]>b.v[3]?a.v[3]:b.v[3]}}; return r;
}
static inline float32x4_t vmaxnmq_f32(float32x4_t a, float32x4_t b) {
    float32x4_t r = {{fmaxf(a.v[0], b.v[0]), fmaxf(a.v[1], b.v[1]), fmaxf(a.v[2], b.v[2]), fmaxf(a.v[3], b.v[3])}}; return r;
}
static inline float vmaxnmvq_f32(float32x4_t a) {
    float m01 = fmaxf(a.v[0], a.v[1]);
    float m23 = fmaxf(a.v[2], a.v[3]);
    return fmaxf(m01, m23);
}
static inline float32x4_t vfmaq_f32(float32x4_t c, float32x4_t a, float32x4_t b) {
    float32x4_t r = {{fmaf(a.v[0],b.v[0],c.v[0]), fmaf(a.v[1],b.v[1],c.v[1]), fmaf(a.v[2],b.v[2],c.v[2]), fmaf(a.v[3],b.v[3],c.v[3])}}; return r;
}
static inline float64x2_t vfmaq_f64(float64x2_t c, float64x2_t a, float64x2_t b) {
    float64x2_t r = {{fma(a.v[0],b.v[0],c.v[0]), fma(a.v[1],b.v[1],c.v[1])}}; return r;
}
static inline float32x4_t vfmsq_f32(float32x4_t c, float32x4_t a, float32x4_t b) {
    float32x4_t r = {{fmaf(-a.v[0],b.v[0],c.v[0]), fmaf(-a.v[1],b.v[1],c.v[1]), fmaf(-a.v[2],b.v[2],c.v[2]), fmaf(-a.v[3],b.v[3],c.v[3])}}; return r;
}
static inline float32x4_t vmlaq_f32(float32x4_t c, float32x4_t a, float32x4_t b) { return vfmaq_f32(c, a, b); }
static inline float32x4_t vmlsq_f32(float32x4_t c, float32x4_t a, float32x4_t b) { return vfmsq_f32(c, a, b); }
static inline float vaddvq_f32(float32x4_t a) { return (a.v[0] + a.v[1]) + (a.v[2] + a.v[3]); }

static inline int32x4_t vaddq_s32(int32x4_t a, int32x4_t b) {
    int32x4_t r = {{(int32_t)((uint32_t)a.v[0]+(uint32_t)b.v[0]), (int32_t)((uint32_t)a.v[1]+(uint32_t)b.v[1]),
                    (int32_t)((uint32_t)a.v[2]+(uint32_t)b.v[2]), (int32_t)((uint32_t)a.v[3]+(uint32_t)b.v[3])}}; return r;
}
static inline int32x4_t vsubq_s32(int32x4_t a, int32x4_t b) {
    int32x4_t r = {{(int32_t)((uint32_t)a.v[0]-(uint32_t)b.v[0]), (int32_t)((uint32_t)a.v[1]-(uint32_t)b.v[1]),
                    (int32_t)((uint32_t)a.v[2]-(uint32_t)b.v[2]), (int32_t)((uint32_t)a.v[3]-(uint32_t)b.v[3])}}; return r;
}
static inline int32x4_t vshlq_n_s32(int32x4_t a, int n) {
    int32x4_t r = {{(int32_t)((uint32_t)a.v[0]<<n), (int32_t)((uint32_t)a.v[1]<<n),
                    (int32_t)((uint32_t)a.v[2]<<n), (int32_t)((uint32_t)a.v[3]<<n)}}; return r;
}
static inline int32x4_t vshrq_n_s32(int32x4_t a, int n) {
    int32x4_t r = {{a.v[0]>>n, a.v[1]>>n, a.v[2]>>n, a.v[3]>>n}}; return r;
}
static inline uint32x4_t vshlq_n_u32(uint32x4_t a, int n) {
    uint32x4_t r = {{a.v[0]<<n, a.v[1]<<n, a.v[2]<<n, a.v[3]<<n}}; return r;
}
static inline uint32x4_t vandq_u32(uint32x4_t a, uint32x4_t b) {
    uint32x4_t r = {{a.v[0]&b.v[0], a.v[1]&b.v[1], a.v[2]&b.v[2], a.v[3]&b.v[3]}}; return r;
}
static inline uint32x4_t vcgeq_f32(float32x4_t a, float32x4_t b) {
    uint32x4_t r = {{a.v[0]>=b.v[0]?~0u:0u, a.v[1]>=b.v[1]?~0u:0u, a.v[2]>=b.v[2]?~0u:0u, a.v[3]>=b.v[3]?~0u:0u}}; return r;
}
static inline uint32x4_t vcgtq_f32(float32x4_t a, float32x4_t b) {
    uint32x4_t r = {{a.v[0]>b.v[0]?~0u:0u, a.v[1]>b.v[1]?~0u:0u, a.v[2]>b.v[2]?~0u:0u, a.v[3]>b.v[3]?~0u:0u}}; return r;
}
static inline uint32x4_t vcltq_f32(float32x4_t a, float32x4_t b) {
    uint32x4_t r = {{a.v[0]<b.v[0]?~0u:0u, a.v[1]<b.v[1]?~0u:0u, a.v[2]<b.v[2]?~0u:0u, a.v[3]<b.v[3]?~0u:0u}}; return r;
}
static inline float32x4_t vbslq_f32(uint32x4_t m, float32x4_t a, float32x4_t b) {
    float32x4_t r = {{m.v[0]?a.v[0]:b.v[0], m.v[1]?a.v[1]:b.v[1], m.v[2]?a.v[2]:b.v[2], m.v[3]?a.v[3]:b.v[3]}}; return r;
}
static inline uint32_t vmaxvq_u32(uint32x4_t a) {
    uint32_t m0 = a.v[0] > a.v[1] ? a.v[0] : a.v[1];
    uint32_t m1 = a.v[2] > a.v[3] ? a.v[2] : a.v[3];
    return m0 > m1 ? m0 : m1;
}
static inline uint32_t vminvq_u32(uint32x4_t a) {
    uint32_t m0 = a.v[0] < a.v[1] ? a.v[0] : a.v[1];
    uint32_t m1 = a.v[2] < a.v[3] ? a.v[2] : a.v[3];
    return m0 < m1 ? m0 : m1;
}

#endif
