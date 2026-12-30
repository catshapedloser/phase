// tests/std_soa_test.ph:
// Standalone pure safe Phase proof suite for std/soa.ph (Unified Ultra-Core v2.0 Step 9).
// Verifies:
//   1. Push/pop/swap_remove/get/set/reserve/clear invariants across SoaVec3, SoaParticle, SoaTable4
//   2. Bit-exact AoS vs SoA numeric equivalence on SoaVec3 (2,048 vecs) and SoaTable4 (4,096 rows)
//   3. Fail-closed handling of OOB, empty pop, capacity overflow, length mismatch, invalid args,
//      NaN/Inf rejection, and manually corrupted struct layouts
//   4. 12,288-particle (10k+) multi-step physics integration, energy, momentum, filter_mask,
//      and order-preserving stream compaction with bit-exact AoS vs SoA equivalence

use std::soa;

fn sm64_next(state: &mut u64) -> u64 {
  *state = wrapping_add(*state, 0x9e3779b97f4a7c15u64)
  let mut z = *state
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

fn sm64_signed_f64(state: &mut u64, scale: f64) -> f64 {
  let bits = sm64_next(state) >> 11u64
  let unit = (bits as f64) * (1.0 / 9007199254740992.0)
  (unit * 2.0 - 1.0) * scale
}

fn f64_bit_eq(a: f64, b: f64) -> bool {
  bitcast_f64_u64(a) == bitcast_f64_u64(b)
}

fn abs_f64(x: f64) -> f64 {
  if x < 0.0 { -x } else { x }
}

// ============================================================================
// Test 1: CRUD, reserve growth, swap_remove, pop, and clear invariants
// ============================================================================

#test
pub fn test_soa_crud_and_swap_remove_invariants() -> i32 {
  // 1A. SoaVec3 growth across multiple doublings: 16 -> 32 -> 64 -> 128 -> 256 -> 512
  let mut v = soa_vec3_new(0)
  if soa_vec3_err(&v) != SOA_OK { return 101 }
  if soa_vec3_len(&v) != 0 || !soa_vec3_is_empty(&v) { return 102 }
  if soa_vec3_cap(&v) != SOA_DEFAULT_CAP { return 103 }

  for i in 0..300 {
    let fi = i as f64
    if !soa_vec3_push_xyz(&mut v, fi * 1.5, -fi * 0.25, fi * fi) { return 104 }
  }
  if soa_vec3_len(&v) != 300 || soa_vec3_cap(&v) < 300 { return 105 }

  let mut tmp = vec3_new(0.0, 0.0, 0.0)
  for i in 0..300 {
    if !soa_vec3_get(&v, i, &mut tmp) { return 106 }
    let fi = i as f64
    if !f64_bit_eq(tmp.x, fi * 1.5) || !f64_bit_eq(tmp.y, -fi * 0.25) || !f64_bit_eq(tmp.z, fi * fi) {
      return 107
    }
  }

  // Mutate via set and verify
  if !soa_vec3_set(&mut v, 150, vec3_new(-99.5, 42.25, 7.125)) { return 108 }
  if !soa_vec3_get(&v, 150, &mut tmp) { return 109 }
  if !f64_bit_eq(tmp.x, -99.5) || !f64_bit_eq(tmp.y, 42.25) || !f64_bit_eq(tmp.z, 7.125) { return 110 }

  // swap_remove on front (0), middle (150), and last (len - 1)
  let mut rem = vec3_new(0.0, 0.0, 0.0)
  let mut last_before = vec3_new(0.0, 0.0, 0.0)
  if !soa_vec3_get(&v, 299, &mut last_before) { return 111 }
  if !soa_vec3_swap_remove(&mut v, 0, &mut rem) { return 112 }
  if !f64_bit_eq(rem.x, 0.0) || !f64_bit_eq(rem.y, -0.0) || !f64_bit_eq(rem.z, 0.0) { return 113 }
  if soa_vec3_len(&v) != 299 { return 114 }
  if !soa_vec3_get(&v, 0, &mut tmp) { return 115 }
  if !f64_bit_eq(tmp.x, last_before.x) || !f64_bit_eq(tmp.y, last_before.y) || !f64_bit_eq(tmp.z, last_before.z) {
    return 116
  }

  // swap_remove middle (index 150, our overwritten value)
  if !soa_vec3_get(&v, 298, &mut last_before) { return 117 }
  if !soa_vec3_swap_remove(&mut v, 150, &mut rem) { return 118 }
  if !f64_bit_eq(rem.x, -99.5) || !f64_bit_eq(rem.y, 42.25) || !f64_bit_eq(rem.z, 7.125) { return 119 }
  if soa_vec3_len(&v) != 298 { return 120 }
  if !soa_vec3_get(&v, 150, &mut tmp) { return 121 }
  if !f64_bit_eq(tmp.x, last_before.x) || !f64_bit_eq(tmp.y, last_before.y) || !f64_bit_eq(tmp.z, last_before.z) {
    return 122
  }

  // swap_remove last element (i == last)
  if !soa_vec3_get(&v, 297, &mut last_before) { return 123 }
  if !soa_vec3_swap_remove(&mut v, 297, &mut rem) { return 124 }
  if !f64_bit_eq(rem.x, last_before.x) || soa_vec3_len(&v) != 297 { return 125 }

  // clear retains capacity and permits fresh push/pop down to single-element swap_remove
  let cap_before_clear = soa_vec3_cap(&v)
  soa_vec3_clear(&mut v)
  if !soa_vec3_is_empty(&v) || soa_vec3_cap(&v) != cap_before_clear { return 126 }
  if !soa_vec3_push(&mut v, vec3_new(1.0, 2.0, 3.0)) { return 127 }
  if !soa_vec3_swap_remove(&mut v, 0, &mut rem) { return 128 }
  if !f64_bit_eq(rem.x, 1.0) || !f64_bit_eq(rem.y, 2.0) || !f64_bit_eq(rem.z, 3.0) { return 129 }
  if !soa_vec3_is_empty(&v) { return 130 }

  // 1B. SoaTable4 exact multiset invariant across mixed swap_remove and pop
  let mut t = soa_table4_new(8)
  let mut expected_sum0: i64 = 0
  let mut expected_xor3: i64 = 0
  for i in 0..80 {
    let ii = i as i64
    let r = row4_new(ii * 7 - 20, ii * 3, ii * ii, (ii * 131) ^ 0x5a5a)
    if !soa_table4_push(&mut t, r) { return 131 }
    expected_sum0 = expected_sum0 + r.c0
    expected_xor3 = expected_xor3 ^ r.c3
  }
  let mut rrem = row4_new(0, 0, 0, 0)
  for k in 0..35 {
    let idx = (k * 7) % soa_table4_len(&t)
    if !soa_table4_swap_remove(&mut t, idx, &mut rrem) { return 132 }
    expected_sum0 = expected_sum0 - rrem.c0
    expected_xor3 = expected_xor3 ^ rrem.c3
  }
  for pop_k in 0..10 {
    if !soa_table4_pop(&mut t, &mut rrem) { return 133 }
    expected_sum0 = expected_sum0 - rrem.c0
    expected_xor3 = expected_xor3 ^ rrem.c3
  }
  if soa_table4_len(&t) != 35 { return 134 }
  let mut got_sum0: i64 = 0
  if !soa_table4_sum_col(&t, 0, &mut got_sum0) { return 135 }
  if got_sum0 != expected_sum0 { return 136 }
  let mut got_xor3: i64 = 0
  let mut row_cur = row4_new(0, 0, 0, 0)
  for i in 0..soa_table4_len(&t) {
    if !soa_table4_get(&t, i, &mut row_cur) { return 137 }
    got_xor3 = got_xor3 ^ row_cur.c3
  }
  if got_xor3 != expected_xor3 { return 138 }

  // 1C. SoaParticle CRUD + swap_remove + LIFO pop check
  let mut ps = soa_particle_new(4)
  for i in 0..40 {
    let fi = i as f64
    let act: u8 = if i % 3 == 0 { 0 } else { 1 }
    let p = particle_new(fi, fi + 1.0, fi + 2.0, -fi, 0.5 * fi, 0.25 * fi, 1.0 + fi * 0.1, act)
    if !soa_particle_push(&mut ps, p) { return 139 }
  }
  let mut p_out = particle_new(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0)
  if !soa_particle_swap_remove(&mut ps, 5, &mut p_out) { return 140 }
  if !f64_bit_eq(p_out.px, 5.0) || !f64_bit_eq(p_out.mass, 1.5) { return 141 }
  if !soa_particle_get(&ps, 5, &mut p_out) { return 142 }
  if !f64_bit_eq(p_out.px, 39.0) || !f64_bit_eq(p_out.pz, 41.0) { return 143 }
  if !soa_particle_pop(&mut ps, &mut p_out) { return 144 }
  if !f64_bit_eq(p_out.px, 38.0) || soa_particle_len(&ps) != 38 { return 145 }

  0
}

// ============================================================================
// Test 2: AoS vs SoA exact numeric equivalence on SoaVec3 and SoaTable4
// ============================================================================

#test
pub fn test_soa_vs_aos_vec3_and_table4_equivalence() -> i32 {
  let mut rng: u64 = 0x123456789abcdef0u64

  // 2A. SoaVec3 vs packed AoS f64 array (N = 2048)
  let nv: usize = 2048
  let mut sa = soa_vec3_new(nv)
  let mut sb = soa_vec3_new(nv)
  let mut aos_a = tensor<f64>[nv * 3](0.0)
  let mut aos_b = tensor<f64>[nv * 3](0.0)
  let mut aa = aos_a.as_flat_mut()
  let mut ab = aos_b.as_flat_mut()

  for i in 0..nv {
    let ax = sm64_signed_f64(&mut rng, 10.0)
    let ay = sm64_signed_f64(&mut rng, 10.0)
    let az = sm64_signed_f64(&mut rng, 10.0)
    let bx = sm64_signed_f64(&mut rng, 10.0)
    let by = sm64_signed_f64(&mut rng, 10.0)
    let bz = sm64_signed_f64(&mut rng, 10.0)
    if !soa_vec3_push_xyz(&mut sa, ax, ay, az) { return 201 }
    if !soa_vec3_push_xyz(&mut sb, bx, by, bz) { return 202 }
    let base = i * 3
    if base + 2 < aa.len && base + 2 < ab.len {
      aa[base] = ax
      aa[base + 1] = ay
      aa[base + 2] = az
      ab[base] = bx
      ab[base + 1] = by
      ab[base + 2] = bz
    }
  }

  // dot_sum bit-exact equivalence
  let mut soa_dot: f64 = 0.0
  if !soa_vec3_dot_sum(&sa, &sb, &mut soa_dot) { return 203 }
  let mut aos_dot: f64 = 0.0
  for i in 0..nv {
    let base = i * 3
    if base + 2 < aa.len && base + 2 < ab.len {
      aos_dot = aos_dot + aa[base] * ab[base] + aa[base + 1] * ab[base + 1] + aa[base + 2] * ab[base + 2]
    }
  }
  if !f64_bit_eq(soa_dot, aos_dot) { return 204 }

  // axpy + scale bit-exact equivalence
  let alpha = 0.375
  let factor = 1.25
  if !soa_vec3_axpy(&mut sa, &sb, alpha) { return 205 }
  if !soa_vec3_scale(&mut sa, factor) { return 206 }
  for i in 0..nv {
    let base = i * 3
    if base + 2 < aa.len && base + 2 < ab.len {
      aa[base] = (aa[base] + alpha * ab[base]) * factor
      aa[base + 1] = (aa[base + 1] + alpha * ab[base + 1]) * factor
      aa[base + 2] = (aa[base + 2] + alpha * ab[base + 2]) * factor
    }
  }

  let mut soa_nsq: f64 = 0.0
  if !soa_vec3_norm_sq_sum(&sa, &mut soa_nsq) { return 207 }
  let mut aos_nsq: f64 = 0.0
  let mut vcur = vec3_new(0.0, 0.0, 0.0)
  for i in 0..nv {
    if !soa_vec3_get(&sa, i, &mut vcur) { return 208 }
    let base = i * 3
    if base + 2 < aa.len {
      if !f64_bit_eq(vcur.x, aa[base]) || !f64_bit_eq(vcur.y, aa[base + 1]) || !f64_bit_eq(vcur.z, aa[base + 2]) {
        return 209
      }
      aos_nsq = aos_nsq + aa[base] * aa[base] + aa[base + 1] * aa[base + 1] + aa[base + 2] * aa[base + 2]
    }
  }
  if !f64_bit_eq(soa_nsq, aos_nsq) { return 210 }

  // filter_radius_mask + compact_by_mask bit-exact equivalence
  let max_r2 = 160.0
  let mut mask_buf = tensor<u8>[nv](0)
  let mut kept_soa: usize = 0
  if !soa_vec3_filter_radius_mask(&sa, max_r2, mask_buf.as_flat_mut(), &mut kept_soa) { return 211 }
  let mut kept_aos: usize = 0
  let mf = mask_buf.as_flat()
  for i in 0..nv {
    let base = i * 3
    if base + 2 < aa.len && i < mf.len {
      let r2 = aa[base] * aa[base] + aa[base + 1] * aa[base + 1] + aa[base + 2] * aa[base + 2]
      let exp_m: u8 = if r2 <= max_r2 { 1 } else { 0 }
      if mf[i] != exp_m { return 212 }
      if exp_m != 0 { kept_aos += 1 }
    }
  }
  if kept_soa != kept_aos || kept_soa == 0 || kept_soa == nv { return 213 }

  if !soa_vec3_compact_by_mask(&mut sa, mf) { return 214 }
  if soa_vec3_len(&sa) != kept_aos { return 215 }
  let mut w: usize = 0
  for i in 0..nv {
    let base = i * 3
    if i < mf.len && mf[i] != 0 && base + 2 < aa.len {
      if !soa_vec3_get(&sa, w, &mut vcur) { return 216 }
      if !f64_bit_eq(vcur.x, aa[base]) || !f64_bit_eq(vcur.y, aa[base + 1]) || !f64_bit_eq(vcur.z, aa[base + 2]) {
        return 217
      }
      w += 1
    }
  }

  // 2B. SoaTable4 vs packed AoS i64 array (N = 4096)
  let nt: usize = 4096
  let mut tbl = soa_table4_new(nt)
  let mut aos_t = tensor<i64>[nt * 4](0)
  let mut at = aos_t.as_flat_mut()

  for i in 0..nt {
    let c0 = ((sm64_next(&mut rng) % 2001u64) as i64) - 1000
    let c1 = ((sm64_next(&mut rng) % 501u64) as i64) - 250
    let c2 = ((sm64_next(&mut rng) % 97u64) as i64) - 48
    let c3 = (i as i64) * 5 - 10000
    if !soa_table4_push_row(&mut tbl, c0, c1, c2, c3) { return 218 }
    let base = i * 4
    if base + 3 < at.len {
      at[base] = c0
      at[base + 1] = c1
      at[base + 2] = c2
      at[base + 3] = c3
    }
  }

  // Verify all 4 column sums + dot(c0, c1) + dot(c2, c3)
  for col in 0..4 {
    let mut s_soa: i64 = 0
    if !soa_table4_sum_col(&tbl, col, &mut s_soa) { return 219 }
    let mut s_aos: i64 = 0
    for i in 0..nt {
      let idx = i * 4 + col
      if idx < at.len { s_aos = s_aos + at[idx] }
    }
    if s_soa != s_aos { return 220 }
  }

  let mut dot01_soa: i64 = 0
  if !soa_table4_dot_cols(&tbl, 0, 1, &mut dot01_soa) { return 221 }
  let mut dot01_aos: i64 = 0
  for i in 0..nt {
    let base = i * 4
    if base + 1 < at.len { dot01_aos = dot01_aos + at[base] * at[base + 1] }
  }
  if dot01_soa != dot01_aos { return 222 }

  // Same-column self-dot (c2 . c2) check
  let mut dot22_soa: i64 = 0
  if !soa_table4_dot_cols(&tbl, 2, 2, &mut dot22_soa) { return 230 }
  let mut dot22_aos: i64 = 0
  for i in 0..nt {
    let base = i * 4
    if base + 2 < at.len { dot22_aos = dot22_aos + at[base + 2] * at[base + 2] }
  }
  if dot22_soa != dot22_aos { return 231 }

  // Direct column slice axpy (Odin/Zig direct slice pattern): c3[i] += 3 * c1[i]
  if nt <= tbl.c3.as_flat().len && nt <= tbl.c1.as_flat().len {
    soa_col_axpy_i64(nt, tbl.c3.as_flat_mut(), tbl.c1.as_flat(), 3)
  }
  for i in 0..nt {
    let base = i * 4
    if base + 3 < at.len { at[base + 3] = at[base + 3] + 3 * at[base + 1] }
  }

  // filter_range_mask on c0 in [-200, 400] + sum_col_masked on c3 + compact_by_mask
  let mut tmask = tensor<u8>[nt](0)
  let mut tkept: usize = 0
  if !soa_table4_filter_range_mask(&tbl, 0, -200, 400, tmask.as_flat_mut(), &mut tkept) { return 223 }
  let mut masked_sum_soa: i64 = 0
  if !soa_table4_sum_col_masked(&tbl, 3, tmask.as_flat(), &mut masked_sum_soa) { return 224 }

  let mut masked_sum_aos: i64 = 0
  let mut tkept_aos: usize = 0
  for i in 0..nt {
    let base = i * 4
    if base + 3 < at.len {
      if at[base] >= -200 && at[base] <= 400 {
        masked_sum_aos = masked_sum_aos + at[base + 3]
        tkept_aos += 1
      }
    }
  }
  if tkept != tkept_aos || masked_sum_soa != masked_sum_aos { return 225 }

  if !soa_table4_compact_by_mask(&mut tbl, tmask.as_flat()) { return 226 }
  if soa_table4_len(&tbl) != tkept_aos { return 227 }
  let mut post_sum3: i64 = 0
  if !soa_table4_sum_col(&tbl, 3, &mut post_sum3) { return 228 }
  if post_sum3 != masked_sum_aos { return 229 }

  0
}

// ============================================================================
// Test 3: Fail-closed bounds, empty-pop, overflow, invalid args, corrupt layout
// ============================================================================

#test
pub fn test_soa_fail_closed_safety_and_overflow() -> i32 {
  let nan_val = 0.0 / 0.0
  let inf_val = 1.0 / 0.0
  let umax: usize = 18446744073709551615

  // 3A. Capacity overflow on constructors (zero allocation, fail-closed)
  let v_over = soa_vec3_new(SOA_MAX_CAP + 1)
  if soa_vec3_err(&v_over) != SOA_ERR_CAP_OVERFLOW || soa_vec3_cap(&v_over) != 0 { return 301 }
  let p_over = soa_particle_new(SOA_MAX_CAP + 1)
  if soa_particle_err(&p_over) != SOA_ERR_CAP_OVERFLOW || soa_particle_cap(&p_over) != 0 { return 302 }
  let t_over = soa_table4_new(umax)
  if soa_table4_err(&t_over) != SOA_ERR_CAP_OVERFLOW || soa_table4_cap(&t_over) != 0 { return 303 }

  // 3B. Empty pop + OOB get/set/swap_remove leave outputs untouched
  let mut v = soa_vec3_new(4)
  let mut vout = vec3_new(7.0, 8.0, 9.0)
  if soa_vec3_pop(&mut v, &mut vout) || soa_vec3_err(&v) != SOA_ERR_EMPTY { return 304 }
  if !f64_bit_eq(vout.x, 7.0) || !f64_bit_eq(vout.z, 9.0) { return 305 }
  if soa_vec3_get(&v, 0, &mut vout) { return 306 }
  if soa_vec3_set(&mut v, 0, vec3_new(1.0, 2.0, 3.0)) || soa_vec3_err(&v) != SOA_ERR_OOB { return 307 }
  if soa_vec3_swap_remove(&mut v, 0, &mut vout) || soa_vec3_err(&v) != SOA_ERR_OOB { return 308 }

  if !soa_vec3_push_xyz(&mut v, 1.0, 2.0, 3.0) { return 309 }
  if !soa_vec3_push_xyz(&mut v, 4.0, 5.0, 6.0) { return 310 }
  if soa_vec3_get(&v, 2, &mut vout) || soa_vec3_get(&v, umax, &mut vout) { return 311 }
  if soa_vec3_set(&mut v, 2, vec3_new(0.0, 0.0, 0.0)) || soa_vec3_err(&v) != SOA_ERR_OOB { return 312 }
  if soa_vec3_swap_remove(&mut v, 2, &mut vout) || soa_vec3_err(&v) != SOA_ERR_OOB { return 313 }

  // Overflow reserve on populated container leaves data and cap intact
  let cap_snap = soa_vec3_cap(&v)
  if soa_vec3_reserve(&mut v, SOA_MAX_CAP + 1) || soa_vec3_err(&v) != SOA_ERR_CAP_OVERFLOW { return 314 }
  if soa_vec3_reserve(&mut v, umax) || soa_vec3_err(&v) != SOA_ERR_CAP_OVERFLOW { return 315 }
  if soa_vec3_len(&v) != 2 || soa_vec3_cap(&v) != cap_snap { return 316 }
  if !soa_vec3_get(&v, 1, &mut vout) || !f64_bit_eq(vout.y, 5.0) { return 317 }

  // Length mismatch and invalid args on SoaVec3 kernels
  let mut v2 = soa_vec3_new(4)
  if !soa_vec3_push_xyz(&mut v2, 1.0, 1.0, 1.0) { return 318 }
  let mut dot_out: f64 = 123.0
  if soa_vec3_dot_sum(&v, &v2, &mut dot_out) || !f64_bit_eq(dot_out, 123.0) { return 319 }
  if soa_vec3_axpy(&mut v, &v2, 1.0) || soa_vec3_err(&v) != SOA_ERR_LEN_MISMATCH { return 320 }
  if soa_vec3_axpy(&mut v, &v2, nan_val) || soa_vec3_err(&v) != SOA_ERR_INVALID_ARG { return 321 }
  if soa_vec3_scale(&mut v, inf_val) || soa_vec3_err(&v) != SOA_ERR_INVALID_ARG { return 322 }
  let mut tiny_mask = tensor<u8>[1](0)
  let mut cnt_out: usize = 99
  if soa_vec3_filter_radius_mask(&v, 10.0, tiny_mask.as_flat_mut(), &mut cnt_out) { return 323 }
  if soa_vec3_filter_radius_mask(&v, -1.0, tiny_mask.as_flat_mut(), &mut cnt_out) { return 324 }
  if soa_vec3_compact_by_mask(&mut v, tiny_mask.as_flat()) || soa_vec3_err(&v) != SOA_ERR_LEN_MISMATCH { return 325 }

  // 3C. SoaParticle invalid mass / active / dt / drag / NaN / empty pop
  let mut ps = soa_particle_new(4)
  let mut pout = particle_new(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0)
  if soa_particle_pop(&mut ps, &mut pout) || soa_particle_err(&ps) != SOA_ERR_EMPTY { return 326 }
  if soa_particle_push(&mut ps, particle_new(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, -0.5, 1)) || soa_particle_err(&ps) != SOA_ERR_INVALID_ARG { return 327 }
  if soa_particle_push(&mut ps, particle_new(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, nan_val, 1)) || soa_particle_err(&ps) != SOA_ERR_INVALID_ARG { return 328 }
  if soa_particle_push(&mut ps, particle_new(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, inf_val, 1)) || soa_particle_err(&ps) != SOA_ERR_INVALID_ARG { return 329 }
  if soa_particle_push(&mut ps, particle_new(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 2)) || soa_particle_err(&ps) != SOA_ERR_INVALID_ARG { return 330 }
  if soa_particle_len(&ps) != 0 { return 331 }

  if !soa_particle_push(&mut ps, particle_new(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 2.0, 1)) { return 332 }
  if soa_particle_integrate(&mut ps, 0.0, -9.8, 0.0, 1.0, -0.01) || soa_particle_err(&ps) != SOA_ERR_INVALID_ARG { return 333 }
  if soa_particle_integrate(&mut ps, 0.0, -9.8, 0.0, -0.5, 0.01) || soa_particle_err(&ps) != SOA_ERR_INVALID_ARG { return 334 }
  if soa_particle_integrate(&mut ps, nan_val, -9.8, 0.0, 1.0, 0.01) || soa_particle_err(&ps) != SOA_ERR_INVALID_ARG { return 335 }
  if !soa_particle_get(&ps, 0, &mut pout) || !f64_bit_eq(pout.px, 1.0) || !f64_bit_eq(pout.vx, 4.0) { return 336 }
  if soa_particle_filter_mask(&ps, 0.0, -5.0, tiny_mask.as_flat_mut(), &mut cnt_out) { return 337 }
  if soa_particle_filter_mask(&ps, nan_val, 10.0, tiny_mask.as_flat_mut(), &mut cnt_out) { return 338 }

  // 3D. SoaTable4 invalid column indices, inverted range, empty pop, short mask
  let mut t = soa_table4_new(4)
  let mut rout = row4_new(0, 0, 0, 0)
  if soa_table4_pop(&mut t, &mut rout) || soa_table4_err(&t) != SOA_ERR_EMPTY { return 339 }
  if !soa_table4_push_row(&mut t, 10, 20, 30, 40) { return 340 }
  if !soa_table4_push_row(&mut t, 50, 60, 70, 80) { return 341 }
  let mut iout: i64 = 777
  if soa_table4_sum_col(&t, 4, &mut iout) || iout != 777 { return 342 }
  if soa_table4_dot_cols(&t, 0, 4, &mut iout) || soa_table4_dot_cols(&t, 9, 1, &mut iout) { return 343 }
  if soa_table4_filter_gt_mask(&t, 4, 0, tiny_mask.as_flat_mut(), &mut cnt_out) { return 344 }
  if soa_table4_filter_gt_mask(&t, 0, 0, tiny_mask.as_flat_mut(), &mut cnt_out) { return 345 }
  let mut ok_mask = tensor<u8>[2](0)
  if soa_table4_filter_range_mask(&t, 0, 50, 10, ok_mask.as_flat_mut(), &mut cnt_out) { return 346 }
  if soa_table4_sum_col_masked(&t, 4, ok_mask.as_flat(), &mut iout) { return 347 }
  if soa_table4_compact_by_mask(&mut t, tiny_mask.as_flat()) || soa_table4_err(&t) != SOA_ERR_LEN_MISMATCH { return 348 }

  // 3E. Defensive fail-closed check against manually corrupted struct metadata (no trap/crash!)
  let mut bad = soa_vec3_new(4)
  bad.n = 999
  if soa_vec3_get(&bad, 500, &mut vout) { return 349 }
  if soa_vec3_set(&mut bad, 500, vec3_new(1.0, 2.0, 3.0)) || soa_vec3_err(&bad) != SOA_ERR_CORRUPT_LAYOUT { return 350 }
  if soa_vec3_pop(&mut bad, &mut vout) || soa_vec3_err(&bad) != SOA_ERR_CORRUPT_LAYOUT { return 351 }
  if soa_vec3_reserve(&mut bad, 1000) || soa_vec3_err(&bad) != SOA_ERR_CORRUPT_LAYOUT { return 352 }
  if soa_vec3_scale(&mut bad, 2.0) || soa_vec3_err(&bad) != SOA_ERR_CORRUPT_LAYOUT { return 353 }

  let mut bad_p = soa_particle_new(4)
  bad_p.n = 999
  if soa_particle_integrate(&mut bad_p, 0.0, -9.8, 0.0, 1.0, 0.01) || soa_particle_err(&bad_p) != SOA_ERR_CORRUPT_LAYOUT { return 354 }
  let mut bad_t = soa_table4_new(4)
  bad_t.n = 999
  if soa_table4_sum_col(&bad_t, 0, &mut iout) { return 355 }

  // 3F. Edge-case stream compaction: all-ones (no-op copy) and all-zeros (empty)
  let mut all_ones = tensor<u8>[2](1)
  let mut all_zeros = tensor<u8>[2](0)
  if !soa_table4_compact_by_mask(&mut t, all_ones.as_flat()) || soa_table4_len(&t) != 2 { return 356 }
  if !soa_table4_get(&t, 1, &mut rout) || rout.c0 != 50 || rout.c3 != 80 { return 357 }
  if !soa_table4_compact_by_mask(&mut t, all_zeros.as_flat()) || !soa_table4_is_empty(&t) { return 358 }

  0
}

// ============================================================================
// Test 4: 12,288-particle (10k+) multi-step physics + filter + compact AoS=SoA
// ============================================================================

#test
pub fn test_soa_12k_particle_batch_equivalence() -> i32 {
  let n: usize = 12288
  let steps: usize = 25
  let gx = 0.15
  let gy = -9.81
  let gz = -0.05
  let drag = 0.995
  let dt = 0.016

  let mut rng: u64 = 0xfeedfacecafe1234u64
  let mut ps = soa_particle_new(16)

  // Flat AoS reference layout: 7 f64 fields per particle (px,py,pz,vx,vy,vz,mass) + active u8
  let mut aos_f = tensor<f64>[n * 7](0.0)
  let mut aos_a = tensor<u8>[n](0)
  let mut af = aos_f.as_flat_mut()
  let mut aa = aos_a.as_flat_mut()

  for i in 0..n {
    let px = sm64_signed_f64(&mut rng, 25.0)
    let py = sm64_signed_f64(&mut rng, 25.0) + 10.0
    let pz = sm64_signed_f64(&mut rng, 25.0)
    let vx = sm64_signed_f64(&mut rng, 5.0)
    let vy = sm64_signed_f64(&mut rng, 5.0)
    let vz = sm64_signed_f64(&mut rng, 5.0)
    let mass = 0.25 + ((sm64_next(&mut rng) % 40u64) as f64) * 0.125
    let active: u8 = if (sm64_next(&mut rng) % 5u64) == 0u64 { 0 } else { 1 }
    if !soa_particle_push(&mut ps, particle_new(px, py, pz, vx, vy, vz, mass, active)) {
      return 401
    }
    let base = i * 7
    if base + 6 < af.len && i < aa.len {
      af[base] = px
      af[base + 1] = py
      af[base + 2] = pz
      af[base + 3] = vx
      af[base + 4] = vy
      af[base + 5] = vz
      af[base + 6] = mass
      aa[i] = active
    }
  }
  if soa_particle_len(&ps) != n { return 402 }

  // Run 25 symplectic Euler steps on both SoA and AoS
  let gxdt = gx * dt
  let gydt = gy * dt
  let gzdt = gz * dt
  for step in 0..steps {
    if !soa_particle_integrate(&mut ps, gx, gy, gz, drag, dt) { return 403 }
    for i in 0..n {
      let base = i * 7
      if i < aa.len && base + 6 < af.len {
        if aa[i] != 0 {
          let nvx = (af[base + 3] + gxdt) * drag
          let nvy = (af[base + 4] + gydt) * drag
          let nvz = (af[base + 5] + gzdt) * drag
          af[base + 3] = nvx
          af[base + 4] = nvy
          af[base + 5] = nvz
          af[base] = af[base] + nvx * dt
          af[base + 1] = af[base + 1] + nvy * dt
          af[base + 2] = af[base + 2] + nvz * dt
        }
      }
    }
  }

  // Verify EVERY particle (all 12,288 x 8 fields) matches bit-exactly!
  let mut pcur = particle_new(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0)
  let mut aos_energy: f64 = 0.0
  let mut aos_mx: f64 = 0.0
  let mut aos_my: f64 = 0.0
  let mut aos_mz: f64 = 0.0
  let mut aos_active_count: usize = 0
  for i in 0..n {
    if !soa_particle_get(&ps, i, &mut pcur) { return 404 }
    let base = i * 7
    if base + 6 < af.len && i < aa.len {
      if !f64_bit_eq(pcur.px, af[base]) { return 405 }
      if !f64_bit_eq(pcur.py, af[base + 1]) { return 406 }
      if !f64_bit_eq(pcur.pz, af[base + 2]) { return 407 }
      if !f64_bit_eq(pcur.vx, af[base + 3]) { return 408 }
      if !f64_bit_eq(pcur.vy, af[base + 4]) { return 409 }
      if !f64_bit_eq(pcur.vz, af[base + 5]) { return 410 }
      if !f64_bit_eq(pcur.mass, af[base + 6]) { return 411 }
      if pcur.active != aa[i] { return 412 }
      if aa[i] != 0 {
        aos_active_count += 1
        let vx = af[base + 3]
        let vy = af[base + 4]
        let vz = af[base + 5]
        let m = af[base + 6]
        aos_energy = aos_energy + 0.5 * m * (vx * vx + vy * vy + vz * vz)
        aos_mx = aos_mx + m * vx
        aos_my = aos_my + m * vy
        aos_mz = aos_mz + m * vz
      }
    }
  }

  let mut soa_energy: f64 = 0.0
  let mut soa_mom = vec3_new(0.0, 0.0, 0.0)
  let mut soa_active_count: usize = 0
  if !soa_particle_reduce_energy(&ps, &mut soa_energy) { return 413 }
  if !soa_particle_momentum(&ps, &mut soa_mom) { return 414 }
  if !soa_particle_count_active(&ps, &mut soa_active_count) { return 415 }

  if soa_active_count != aos_active_count { return 416 }
  if !f64_bit_eq(soa_energy, aos_energy) { return 417 }
  if !f64_bit_eq(soa_mom.x, aos_mx) || !f64_bit_eq(soa_mom.y, aos_my) || !f64_bit_eq(soa_mom.z, aos_mz) {
    return 418
  }
  if abs_f64(soa_energy - aos_energy) > 0.000000000001 { return 419 }

  // Filter active particles with py >= -5.0 and r^2 <= 900.0, then compact in-place
  let min_y = -5.0
  let max_r2 = 900.0
  let mut mask = tensor<u8>[n](0)
  let mut kept_soa: usize = 0
  if !soa_particle_filter_mask(&ps, min_y, max_r2, mask.as_flat_mut(), &mut kept_soa) { return 420 }
  if !soa_particle_compact_by_mask(&mut ps, mask.as_flat()) { return 421 }
  if soa_particle_len(&ps) != kept_soa { return 422 }
  if kept_soa == 0 || kept_soa >= n { return 423 }

  // Verify every surviving compacted particle matches AoS reference in exact order
  let mut w: usize = 0
  let mut exp_comp_energy: f64 = 0.0
  for i in 0..n {
    let base = i * 7
    if base + 6 < af.len && i < aa.len {
      let xi = af[base]
      let yi = af[base + 1]
      let zi = af[base + 2]
      let r2 = xi * xi + yi * yi + zi * zi
      if aa[i] != 0 && yi >= min_y && r2 <= max_r2 {
        if !soa_particle_get(&ps, w, &mut pcur) { return 424 }
        if !f64_bit_eq(pcur.px, xi) || !f64_bit_eq(pcur.py, yi) || !f64_bit_eq(pcur.pz, zi) { return 425 }
        if !f64_bit_eq(pcur.vx, af[base + 3]) || !f64_bit_eq(pcur.vy, af[base + 4]) || !f64_bit_eq(pcur.vz, af[base + 5]) { return 426 }
        if !f64_bit_eq(pcur.mass, af[base + 6]) || pcur.active != 1 { return 427 }
        exp_comp_energy = exp_comp_energy + 0.5 * pcur.mass * (pcur.vx * pcur.vx + pcur.vy * pcur.vy + pcur.vz * pcur.vz)
        w += 1
      }
    }
  }
  if w != kept_soa { return 428 }
  let mut post_energy: f64 = 0.0
  if !soa_particle_reduce_energy(&ps, &mut post_energy) { return 429 }
  if !f64_bit_eq(post_energy, exp_comp_energy) { return 430 }

  0
}

pub fn main() -> i32 {
  let r1 = test_soa_crud_and_swap_remove_invariants()
  if r1 != 0 {
    println("FAIL test_soa_crud_and_swap_remove_invariants: code={r1}")
    return r1
  }
  println("PASS test_soa_crud_and_swap_remove_invariants")

  let r2 = test_soa_vs_aos_vec3_and_table4_equivalence()
  if r2 != 0 {
    println("FAIL test_soa_vs_aos_vec3_and_table4_equivalence: code={r2}")
    return r2
  }
  println("PASS test_soa_vs_aos_vec3_and_table4_equivalence")

  let r3 = test_soa_fail_closed_safety_and_overflow()
  if r3 != 0 {
    println("FAIL test_soa_fail_closed_safety_and_overflow: code={r3}")
    return r3
  }
  println("PASS test_soa_fail_closed_safety_and_overflow")

  let r4 = test_soa_12k_particle_batch_equivalence()
  if r4 != 0 {
    println("FAIL test_soa_12k_particle_batch_equivalence: code={r4}")
    return r4
  }
  println("PASS test_soa_12k_particle_batch_equivalence (12,288 particles x 25 steps, bit-exact AoS=SoA)")

  println("ALL STD/SOA TESTS PASSED")
  0
}
