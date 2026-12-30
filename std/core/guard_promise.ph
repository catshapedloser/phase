// std/core/guard_promise.ph: Call-site `requires` verifier on Micro-MIR text.
// Uses interval ranges `[lo..=hi]`, dominating `if`/loop branch guards, array/slice lengths,
// and linear value tracking (`x + k`, `x - k`, `x * k`) to classify every call to a
// `requires`-bearing function as PROVEN, E_BROKEN_REQUIRES (with counterexample), or NOT_PROVEN.
// Zero unsafe, zero extern "C", zero raw pointers.

use std::core::guard::{
  FC_BROKEN_REQUIRES, FC_NOT_PROVEN, FC_PROVEN,
  G_MAX_BLOCKS, G_MAX_VALS,
  g_is_ws, g_is_digit, g_skip_ws, g_trim_end, g_starts_with, g_eq_str, g_eq_range,
  g_find_byte, g_find_str, g_contains_str, g_word_end,
  g_parse_uint_at, g_parse_signed_at, g_parse_src_line, g_parse_src_name, g_parse_fact,
  g_collect_vals, g_collect_blocks, g_emit_finding_bytes
}

const OP_NONE: i32 = 0i32
const OP_LT: i32 = 1i32
const OP_LE: i32 = 2i32
const OP_GT: i32 = 3i32
const OP_GE: i32 = 4i32
const OP_EQ: i32 = 5i32
const OP_NE: i32 = 6i32

// Operand kinds inside a callee `requires` predicate.
const RK_CONST: i32 = 0i32
const RK_PARAM: i32 = 1i32
const RK_LEN: i32 = 2i32

const GP_MAX_FNS: usize = 256usize
const GP_MAX_REQS: usize = 512usize
const GP_MAX_REQS_PER_FN: usize = 4usize

const GP_RES_NONE: i32 = 0i32
const GP_RES_PROVEN: i32 = 1i32
const GP_RES_BROKEN: i32 = 2i32
const GP_RES_UNKNOWN: i32 = 3i32

const INF_NEG: i64 = -4000000000000000000i64
const INF_POS: i64 = 4000000000000000000i64

fn gp_neg_op(op: i32) -> i32 {
  if op == OP_LT { return OP_GE }
  if op == OP_LE { return OP_GT }
  if op == OP_GT { return OP_LE }
  if op == OP_GE { return OP_LT }
  if op == OP_EQ { return OP_NE }
  if op == OP_NE { return OP_EQ }
  OP_NONE
}

fn gp_parse_cmp_op(src: &[u8], s: usize, e: usize) -> i32 {
  if g_starts_with(src, s, e, "binop lt ") { return OP_LT }
  if g_starts_with(src, s, e, "binop le ") { return OP_LE }
  if g_starts_with(src, s, e, "binop gt ") { return OP_GT }
  if g_starts_with(src, s, e, "binop ge ") { return OP_GE }
  if g_starts_with(src, s, e, "binop eq ") { return OP_EQ }
  if g_starts_with(src, s, e, "binop ne ") { return OP_NE }
  OP_NONE
}

fn gp_op_str(op: i32) -> str {
  if op == OP_LT { return "<" }
  if op == OP_LE { return "<=" }
  if op == OP_GT { return ">" }
  if op == OP_GE { return ">=" }
  if op == OP_EQ { return "==" }
  if op == OP_NE { return "!=" }
  "?"
}

fn gp_push_byte(buf: &mut [u8], pos: &mut [usize], b: u8) {
  let p: usize = pos[0usize]
  if p < buf.len {
    buf[p] = b
    pos[0usize] = p + 1usize
  }
}

fn gp_push_str(buf: &mut [u8], pos: &mut [usize], s: str) {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    gp_push_byte(buf, pos, str_byte(s, i))
    i = i + 1usize
  }
}

fn gp_push_range(buf: &mut [u8], pos: &mut [usize], src: &[u8], a: usize, b: usize) {
  let mut p: usize = a
  while p < b {
    gp_push_byte(buf, pos, src[p])
    p = p + 1usize
  }
}

fn gp_push_i64(buf: &mut [u8], pos: &mut [usize], v: i64) {
  let mut x: i64 = v
  if x < 0i64 {
    gp_push_byte(buf, pos, 45u8)
    x = 0i64 - x
  }
  let mut tmp: [u8; 24] = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
  let mut k: usize = 0usize
  if x == 0i64 { tmp[0usize] = 48u8; k = 1usize }
  while x > 0i64 && k < 24usize {
    tmp[k] = (48i64 + (x % 10i64)) as u8
    x = x / 10i64
    k = k + 1usize
  }
  while k > 0usize {
    k = k - 1usize
    gp_push_byte(buf, pos, tmp[k])
  }
}

fn gp_find_fn(
  src: &[u8], fn_no: &[usize], fn_nl: &[usize], fn_cnt: usize,
  q_off: usize, q_end: usize
) -> i32 {
  let mut k: usize = 0usize
  while k < fn_cnt {
    if g_eq_range(src, q_off, q_end, fn_no[k], fn_no[k] + fn_nl[k]) {
      return k as i32
    }
    k = k + 1usize
  }
  -1i32
}

// Evaluate relation `a <op> b` over intervals [a_lo..a_hi] and [b_lo..b_hi].
// Returns: GP_RES_PROVEN, GP_RES_BROKEN, or GP_RES_UNKNOWN.
fn gp_eval_interval(
  op: i32,
  a_lo: i64, a_hi: i64, b_lo: i64, b_hi: i64
) -> i32 {
  let a_lo_k: bool = a_lo > INF_NEG
  let a_hi_k: bool = a_hi < INF_POS
  let b_lo_k: bool = b_lo > INF_NEG
  let b_hi_k: bool = b_hi < INF_POS
  if op == OP_LT {
    if a_hi_k && b_lo_k && a_hi < b_lo { return GP_RES_PROVEN }
    if a_hi_k && b_lo_k && a_hi >= b_lo { return GP_RES_BROKEN }
    if a_lo_k && b_hi_k && a_lo >= b_hi { return GP_RES_BROKEN }
    return GP_RES_UNKNOWN
  }
  if op == OP_LE {
    if a_hi_k && b_lo_k && a_hi <= b_lo { return GP_RES_PROVEN }
    if a_hi_k && b_lo_k && a_hi > b_lo { return GP_RES_BROKEN }
    if a_lo_k && b_hi_k && a_lo > b_hi { return GP_RES_BROKEN }
    return GP_RES_UNKNOWN
  }
  if op == OP_GT {
    if a_lo_k && b_hi_k && a_lo > b_hi { return GP_RES_PROVEN }
    if a_lo_k && b_hi_k && a_lo <= b_hi { return GP_RES_BROKEN }
    if a_hi_k && b_lo_k && a_hi <= b_lo { return GP_RES_BROKEN }
    return GP_RES_UNKNOWN
  }
  if op == OP_GE {
    if a_lo_k && b_hi_k && a_lo >= b_hi { return GP_RES_PROVEN }
    if a_lo_k && b_hi_k && a_lo < b_hi { return GP_RES_BROKEN }
    if a_hi_k && b_lo_k && a_hi < b_lo { return GP_RES_BROKEN }
    return GP_RES_UNKNOWN
  }
  if op == OP_EQ {
    if a_lo_k && a_hi_k && b_lo_k && b_hi_k && a_lo == a_hi && b_lo == b_hi && a_lo == b_lo {
      return GP_RES_PROVEN
    }
    if a_hi_k && b_lo_k && a_hi < b_lo { return GP_RES_BROKEN }
    if b_hi_k && a_lo_k && b_hi < a_lo { return GP_RES_BROKEN }
    return GP_RES_UNKNOWN
  }
  if op == OP_NE {
    if a_hi_k && b_lo_k && a_hi < b_lo { return GP_RES_PROVEN }
    if b_hi_k && a_lo_k && b_hi < a_lo { return GP_RES_PROVEN }
    if a_lo_k && a_hi_k && b_lo_k && b_hi_k && a_lo == a_hi && b_lo == b_hi && a_lo == b_lo {
      return GP_RES_BROKEN
    }
    return GP_RES_UNKNOWN
  }
  GP_RES_UNKNOWN
}

fn gp_pick_counterexample(op: i32, a_lo: i64, a_hi: i64, b_lo: i64, b_hi: i64) -> i64 {
  let a_lo_k: bool = a_lo > INF_NEG
  let a_hi_k: bool = a_hi < INF_POS
  let b_lo_k: bool = b_lo > INF_NEG
  if op == OP_LT || op == OP_LE {
    if a_hi_k { return a_hi }
    if b_lo_k { return if op == OP_LT { b_lo } else { b_lo + 1i64 } }
  }
  if op == OP_GT || op == OP_GE {
    if a_lo_k { return a_lo }
    if b_lo_k { return if op == OP_GT { b_lo } else { b_lo - 1i64 } }
  }
  if a_lo_k { return a_lo }
  if a_hi_k { return a_hi }
  0i64
}

// Record a symbolic guard fact `a <op> b` on block entry.
fn gp_add_sym_guard(
  g_bb: &mut [i64], g_op: &mut [i32], g_a: &mut [i64], g_b: &mut [i64], g_cnt: &mut [usize],
  bb_id: i64, op: i32, a: i64, b: i64
) {
  let c: usize = g_cnt[0usize]
  if c >= 2048usize || bb_id < 0i64 || op == OP_NONE { return }
  g_bb[c] = bb_id
  g_op[c] = op
  g_a[c] = a
  g_b[c] = b
  g_cnt[0usize] = c + 1usize
}

// Check whether a symbolic guard `a <op> b` is implied by known guards active in `cur_bb`
// (also follows simple copies/casts via `sym_root`).
fn gp_sym_proves(
  g_bb: &[i64], g_op: &[i32], g_a: &[i64], g_b: &[i64], g_cnt: usize,
  sym_root: &[i64], cur_bb: i64, want_op: i32, raw_a: i64, raw_b: i64
) -> bool {
  if raw_a < 0i64 || raw_b < 0i64 || (raw_a as usize) >= G_MAX_VALS || (raw_b as usize) >= G_MAX_VALS {
    return false
  }
  let ra: i64 = sym_root[raw_a as usize]
  let rb: i64 = sym_root[raw_b as usize]
  let mut i: usize = 0usize
  while i < g_cnt {
    if g_bb[i] == cur_bb {
      let ga_raw: i64 = g_a[i]
      let gb_raw: i64 = g_b[i]
      if ga_raw >= 0i64 && gb_raw >= 0i64 && (ga_raw as usize) < G_MAX_VALS && (gb_raw as usize) < G_MAX_VALS {
        let ga: i64 = sym_root[ga_raw as usize]
        let gb: i64 = sym_root[gb_raw as usize]
        let op: i32 = g_op[i]
        if ga == ra && gb == rb {
          if op == want_op { return true }
          if want_op == OP_LE && op == OP_LT { return true }
          if want_op == OP_GE && op == OP_GT { return true }
          if want_op == OP_NE && (op == OP_LT || op == OP_GT) { return true }
        }
        if ga == rb && gb == ra {
          if want_op == OP_LT && op == OP_GT { return true }
          if want_op == OP_LE && (op == OP_GT || op == OP_GE) { return true }
          if want_op == OP_GT && op == OP_LT { return true }
          if want_op == OP_GE && (op == OP_LT || op == OP_LE) { return true }
        }
      }
    }
    i = i + 1usize
  }
  false
}

// Check if a symbolic guard explicitly says `raw_a >= raw_b` (or `raw_a > raw_b`) when we need `raw_a < raw_b`.
fn gp_sym_refutes(
  g_bb: &[i64], g_op: &[i32], g_a: &[i64], g_b: &[i64], g_cnt: usize,
  sym_root: &[i64], cur_bb: i64, want_op: i32, raw_a: i64, raw_b: i64
) -> bool {
  if raw_a < 0i64 || raw_b < 0i64 || (raw_a as usize) >= G_MAX_VALS || (raw_b as usize) >= G_MAX_VALS {
    return false
  }
  let ra: i64 = sym_root[raw_a as usize]
  let rb: i64 = sym_root[raw_b as usize]
  let mut i: usize = 0usize
  while i < g_cnt {
    if g_bb[i] == cur_bb {
      let ga_raw: i64 = g_a[i]
      let gb_raw: i64 = g_b[i]
      if ga_raw >= 0i64 && gb_raw >= 0i64 && (ga_raw as usize) < G_MAX_VALS && (gb_raw as usize) < G_MAX_VALS {
        let ga: i64 = sym_root[ga_raw as usize]
        let gb: i64 = sym_root[gb_raw as usize]
        let op: i32 = g_op[i]
        if ga == ra && gb == rb {
          if want_op == OP_LT && (op == OP_LE || op == OP_GE || op == OP_GT || op == OP_EQ) { return true }
          if want_op == OP_LE && (op == OP_GT) { return true }
          if want_op == OP_GT && (op == OP_LE || op == OP_LT || op == OP_EQ) { return true }
        }
      }
    }
    i = i + 1usize
  }
  false
}

fn gp_tighten(
  lo: &mut [i64], hi: &mut [i64],
  op: i32, a: i64, b: i64
) {
  if a < 0i64 || b < 0i64 || (a as usize) >= G_MAX_VALS || (b as usize) >= G_MAX_VALS { return }
  let au: usize = a as usize
  let bu: usize = b as usize
  if op == OP_LT {
    if hi[bu] < INF_POS && hi[bu] - 1i64 < hi[au] { hi[au] = hi[bu] - 1i64 }
    if lo[au] > INF_NEG && lo[au] + 1i64 > lo[bu] { lo[bu] = lo[au] + 1i64 }
  } else if op == OP_LE {
    if hi[bu] < INF_POS && hi[bu] < hi[au] { hi[au] = hi[bu] }
    if lo[au] > INF_NEG && lo[au] > lo[bu] { lo[bu] = lo[au] }
  } else if op == OP_GT {
    if lo[bu] > INF_NEG && lo[bu] + 1i64 > lo[au] { lo[au] = lo[bu] + 1i64 }
    if hi[au] < INF_POS && hi[au] - 1i64 < hi[bu] { hi[bu] = hi[au] - 1i64 }
  } else if op == OP_GE {
    if lo[bu] > INF_NEG && lo[bu] > lo[au] { lo[au] = lo[bu] }
    if hi[au] < INF_POS && hi[au] < hi[bu] { hi[bu] = hi[au] }
  } else if op == OP_EQ {
    if lo[bu] > lo[au] { lo[au] = lo[bu] }
    if hi[bu] < hi[au] { hi[au] = hi[bu] }
    if lo[au] > lo[bu] { lo[bu] = lo[au] }
    if hi[au] < hi[bu] { hi[bu] = hi[au] }
  }
}

// Parse callee `requires` predicates and verify every call site in the module.
// When `emit_mode` is true, emits JSONL findings for E_BROKEN_REQUIRES, NOT_PROVEN, and PROVEN.
// Always writes proven call-site source lines into `proven_lines[0..proven_cnt]` so `guard_doors.ph`
// knows which `requires`-only calls cannot stop at a given line!
pub fn guard_promise_check(
  src: &[u8],
  line_off: &[usize], line_end: &[usize], n_lines: usize,
  emit_findings: bool,
  emit_proven: bool,
  out_proven: &mut [usize],
  out_broken: &mut [usize],
  out_unknown: &mut [usize],
  proven_call_lines: &mut [usize],
  proven_call_cnt: &mut [usize]
) -> usize {
  region r {
    let mut fn_no: &mut [usize] = alloc<usize>(GP_MAX_FNS) in r
    let mut fn_nl: &mut [usize] = alloc<usize>(GP_MAX_FNS) in r
    let mut fn_req_s: &mut [usize] = alloc<usize>(GP_MAX_FNS) in r
    let mut fn_req_n: &mut [usize] = alloc<usize>(GP_MAX_FNS) in r
    let mut fn_cnt: usize = 0usize

    // Flat predicate table.
    let mut r_op: &mut [i32] = alloc<i32>(GP_MAX_REQS) in r
    let mut r_lk: &mut [i32] = alloc<i32>(GP_MAX_REQS) in r
    let mut r_lv: &mut [i64] = alloc<i64>(GP_MAX_REQS) in r
    let mut r_rk: &mut [i32] = alloc<i32>(GP_MAX_REQS) in r
    let mut r_rv: &mut [i64] = alloc<i64>(GP_MAX_REQS) in r
    let mut r_txt_o: &mut [usize] = alloc<usize>(GP_MAX_REQS) in r
    let mut r_txt_e: &mut [usize] = alloc<usize>(GP_MAX_REQS) in r
    let mut r_cnt: usize = 0usize

    // Temp arrays for Pass 1 callee extraction.
    let mut p_val_map: &mut [i32] = alloc<i32>(G_MAX_VALS) in r
    let mut v_kind: &mut [i32] = alloc<i32>(G_MAX_VALS) in r
    let mut v_val: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut v_cmp_op: &mut [i32] = alloc<i32>(G_MAX_VALS) in r
    let mut v_cmp_a: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut v_cmp_b: &mut [i64] = alloc<i64>(G_MAX_VALS) in r

    // Pass 1: parse every function's `requires` contracts from its `assert requires %cond` steps.
    let mut li: usize = 0usize
    while li < n_lines && fn_cnt < GP_MAX_FNS {
      let s0: usize = g_skip_ws(src, line_off[li], line_end[li])
      let e0: usize = g_trim_end(src, s0, line_end[li])
      if !g_starts_with(src, s0, e0, "fn ") { li = li + 1usize; continue }
      let lp: usize = g_find_byte(src, s0 + 3usize, e0, 40u8)
      let rp: usize = g_find_str(src, lp, e0, ") ->")
      if lp >= e0 || rp >= e0 { li = li + 1usize; continue }

      let fi: usize = fn_cnt
      fn_no[fi] = s0 + 3usize
      fn_nl[fi] = lp - (s0 + 3usize)
      fn_req_s[fi] = r_cnt
      fn_req_n[fi] = 0usize

      let mut z: usize = 0usize
      while z < G_MAX_VALS {
        p_val_map[z] = -1i32
        v_kind[z] = -1i32
        v_val[z] = 0i64
        v_cmp_op[z] = OP_NONE
        v_cmp_a[z] = -1i64
        v_cmp_b[z] = -1i64
        z = z + 1usize
      }

      // Map parameter MIR value IDs -> param indices.
      let mut p_idx: i32 = 0i32
      let mut pp: usize = lp + 1usize
      while pp < rp && p_idx < 16i32 {
        pp = g_skip_ws(src, pp, rp)
        if pp >= rp { break }
        let mut pe: usize = g_find_byte(src, pp, rp, 44u8)
        if pe > rp { pe = rp }
        let pct: usize = g_find_byte(src, pp, pe, 37u8)
        if pct < pe {
          let pid: i64 = g_parse_uint_at(src, pct + 1usize, pe)
          if pid >= 0i64 && (pid as usize) < G_MAX_VALS {
            let pu: usize = pid as usize
            p_val_map[pu] = p_idx
            v_kind[pu] = RK_PARAM
            v_val[pu] = p_idx as i64
          }
        }
        p_idx = p_idx + 1i32
        pp = if pe < rp { pe + 1usize } else { rp }
      }

      // Capture header `requires "..."` text if present.
      let mut hdr_txt_o: usize = 0usize
      let mut hdr_txt_e: usize = 0usize
      let mut k: usize = li + 1usize
      while k < n_lines {
        let ls: usize = g_skip_ws(src, line_off[k], line_end[k])
        let le: usize = g_trim_end(src, ls, line_end[k])
        if g_eq_str(src, ls, le, "{") { k = k + 1usize; break }
        if g_starts_with(src, ls, le, "requires ") {
          let q0: usize = g_find_byte(src, ls, le, 34u8)
          let q1: usize = if q0 < le { g_find_byte(src, q0 + 1usize, le, 34u8) } else { le }
          if q0 < q1 && q1 < le {
            hdr_txt_o = q0 + 1usize
            hdr_txt_e = q1
          }
        }
        k = k + 1usize
      }

      // Scan function body for `assert requires %cond`.
      while k < n_lines {
        let ind: usize = g_skip_ws(src, line_off[k], line_end[k]) - line_off[k]
        let ls: usize = g_skip_ws(src, line_off[k], line_end[k])
        let le: usize = g_trim_end(src, ls, line_end[k])
        if ind <= 2usize && g_eq_str(src, ls, le, "}") { break }
        let eq: usize = g_find_str(src, ls, le, " = ")
        if ls < le && src[ls] == 37u8 && eq < le {
          let dst_id: i64 = g_parse_uint_at(src, ls + 1usize, eq)
          let bs: usize = g_skip_ws(src, eq + 3usize, le)
          if dst_id >= 0i64 && (dst_id as usize) < G_MAX_VALS {
            let du: usize = dst_id as usize
            let mut ops: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
            let nops: usize = g_collect_vals(src, bs, le, &mut ops)
            if g_starts_with(src, bs, le, "const int ") {
              v_kind[du] = RK_CONST
              v_val[du] = g_parse_signed_at(src, bs + 10usize, le)
            } else if g_starts_with(src, bs, le, "const uint ") {
              v_kind[du] = RK_CONST
              v_val[du] = g_parse_signed_at(src, bs + 11usize, le)
            } else if g_starts_with(src, bs, le, "field_get ") && g_contains_str(src, bs, le, "\"len\"") && nops >= 1usize {
              let b0: i64 = ops[0usize]
              if b0 >= 0i64 && (b0 as usize) < G_MAX_VALS && v_kind[b0 as usize] == RK_PARAM {
                v_kind[du] = RK_LEN
                v_val[du] = v_val[b0 as usize]
              }
            } else if (g_starts_with(src, bs, le, "cast ") || g_starts_with(src, bs, le, "copy ")) && nops >= 1usize {
              let b0: i64 = ops[0usize]
              if b0 >= 0i64 && (b0 as usize) < G_MAX_VALS {
                v_kind[du] = v_kind[b0 as usize]
                v_val[du] = v_val[b0 as usize]
              }
            } else {
              let cop: i32 = gp_parse_cmp_op(src, bs, le)
              if cop != OP_NONE && nops >= 2usize {
                v_cmp_op[du] = cop
                v_cmp_a[du] = ops[0usize]
                v_cmp_b[du] = ops[1usize]
              }
            }
          }
        } else if g_starts_with(src, ls, le, "assert requires ") {
          let mut rops: [i64; 2] = [-1i64, -1i64]
          if g_collect_vals(src, ls, le, &mut rops) >= 1usize && rops[0usize] >= 0i64 && (rops[0usize] as usize) < G_MAX_VALS {
            let cu: usize = rops[0usize] as usize
            let cop: i32 = v_cmp_op[cu]
            let ca: i64 = v_cmp_a[cu]
            let cb: i64 = v_cmp_b[cu]
            if cop != OP_NONE && ca >= 0i64 && cb >= 0i64 && (ca as usize) < G_MAX_VALS && (cb as usize) < G_MAX_VALS {
              let kau: usize = ca as usize
              let kbu: usize = cb as usize
              if v_kind[kau] >= 0i32 && v_kind[kbu] >= 0i32 && r_cnt < GP_MAX_REQS && fn_req_n[fi] < GP_MAX_REQS_PER_FN {
                r_op[r_cnt] = cop
                r_lk[r_cnt] = v_kind[kau]
                r_lv[r_cnt] = v_val[kau]
                r_rk[r_cnt] = v_kind[kbu]
                r_rv[r_cnt] = v_val[kbu]
                r_txt_o[r_cnt] = hdr_txt_o
                r_txt_e[r_cnt] = hdr_txt_e
                r_cnt = r_cnt + 1usize
                fn_req_n[fi] = fn_req_n[fi] + 1usize
              }
            }
          }
        }
        k = k + 1usize
      }

      fn_cnt = fn_cnt + 1usize
      li = k + 1usize
    }

    // Pass 2: walk every caller function with interval + length + symbolic guard propagation.
    let mut proven_total: usize = 0usize
    let mut broken_total: usize = 0usize
    let mut unknown_total: usize = 0usize

    let mut lo: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut hi: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut slen_lo: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut slen_hi: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut sym_root: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut cmp_op: &mut [i32] = alloc<i32>(G_MAX_VALS) in r
    let mut cmp_a: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut cmp_b: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut slot_lo: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut slot_hi: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut slot_root: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut len_of_arg: &mut [i64] = alloc<i64>(G_MAX_VALS) in r

    // Edge-derived facts targeting a block ID (saved per-block so tightening NEVER leaks to else/join!).
    let mut bb_pred_n: &mut [usize] = alloc<usize>(G_MAX_BLOCKS) in r
    let mut bb_lo_set: &mut [i64] = alloc<i64>(G_MAX_BLOCKS * 8usize) in r
    let mut bb_hi_set: &mut [i64] = alloc<i64>(G_MAX_BLOCKS * 8usize) in r
    let mut bb_v_set: &mut [i64] = alloc<i64>(G_MAX_BLOCKS * 8usize) in r
    let mut bb_set_n: &mut [usize] = alloc<usize>(G_MAX_BLOCKS) in r
    let mut tight_v: &mut [i64] = alloc<i64>(64usize) in r
    let mut tight_lo: &mut [i64] = alloc<i64>(64usize) in r
    let mut tight_hi: &mut [i64] = alloc<i64>(64usize) in r
    let mut tight_cnt: usize = 0usize
    let mut slot_store_cnt: &mut [usize] = alloc<usize>(G_MAX_VALS) in r
    let mut load_slot: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut g_bb: &mut [i64] = alloc<i64>(2048usize) in r
    let mut g_op: &mut [i32] = alloc<i32>(2048usize) in r
    let mut g_a: &mut [i64] = alloc<i64>(2048usize) in r
    let mut g_b: &mut [i64] = alloc<i64>(2048usize) in r
    let mut g_b_is_c: &mut [u8] = alloc<u8>(2048usize) in r
    let mut g_b_cval: &mut [i64] = alloc<i64>(2048usize) in r
    let mut g_cnt: &mut [usize] = alloc<usize>(1usize) in r

    let mut fix_buf: &mut [u8] = alloc<u8>(512usize) in r
    let mut fix_pos: &mut [usize] = alloc<usize>(1usize) in r

    let mut li2: usize = 0usize
    while li2 < n_lines {
      let f_s: usize = g_skip_ws(src, line_off[li2], line_end[li2])
      let f_e: usize = g_trim_end(src, f_s, line_end[li2])
      if !g_starts_with(src, f_s, f_e, "fn ") { li2 = li2 + 1usize; continue }
      let first: usize = li2
      let lp_f: usize = g_find_byte(src, f_s + 3usize, f_e, 40u8)
      let fn_name_o: usize = f_s + 3usize
      let fn_name_e: usize = if lp_f < f_e { lp_f } else { f_e }

      let mut last_ln: usize = first + 1usize
      while last_ln < n_lines {
        let ind: usize = g_skip_ws(src, line_off[last_ln], line_end[last_ln]) - line_off[last_ln]
        let ts: usize = g_skip_ws(src, line_off[last_ln], line_end[last_ln])
        let te: usize = g_trim_end(src, ts, line_end[last_ln])
        if ind <= 2usize && g_eq_str(src, ts, te, "}") { break }
        last_ln = last_ln + 1usize
      }
      let f_len: usize = last_ln - first

      let mut z: usize = 0usize
      while z < G_MAX_VALS {
        lo[z] = INF_NEG
        hi[z] = INF_POS
        slen_lo[z] = INF_NEG
        slen_hi[z] = INF_POS
        sym_root[z] = z as i64
        cmp_op[z] = OP_NONE
        cmp_a[z] = -1i64
        cmp_b[z] = -1i64
        slot_lo[z] = INF_NEG
        slot_hi[z] = INF_POS
        slot_root[z] = -1i64
        slot_store_cnt[z] = 0usize
        load_slot[z] = -1i64
        len_of_arg[z] = -1i64
        z = z + 1usize
      }
      z = 0usize
      while z < G_MAX_BLOCKS { bb_pred_n[z] = 0usize; bb_set_n[z] = 0usize; z = z + 1usize }
      g_cnt[0usize] = 0usize
      tight_cnt = 0usize

      // Seed parameter interval facts from function signature.
      let rp_f: usize = g_find_str(src, lp_f, f_e, ") ->")
      if lp_f < rp_f {
        let mut pp: usize = lp_f + 1usize
        while pp < rp_f {
          pp = g_skip_ws(src, pp, rp_f)
          if pp >= rp_f { break }
          let mut pe: usize = g_find_byte(src, pp, rp_f, 44u8)
          if pe > rp_f { pe = rp_f }
          let pct: usize = g_find_byte(src, pp, pe, 37u8)
          if pct < pe {
            let pid: i64 = g_parse_uint_at(src, pct + 1usize, pe)
            if pid >= 0i64 && (pid as usize) < G_MAX_VALS {
              let mut flo: [i64; 1] = [-1i64]
              let mut fhi: [i64; 1] = [-1i64]
              if g_parse_fact(src, pct, pe, &mut flo, &mut fhi) {
                if flo[0usize] >= 0i64 { lo[pid as usize] = flo[0usize] }
                if fhi[0usize] >= 0i64 { hi[pid as usize] = fhi[0usize] }
              }
            }
          }
          pp = if pe < rp_f { pe + 1usize } else { rp_f }
        }
      }

      // Pre-count predecessors per block AND stores per slot (so multi-store loop slots widen soundly!).
      let mut pj: usize = 1usize
      while pj < f_len {
        let pls: usize = g_skip_ws(src, line_off[first + pj], line_end[first + pj])
        let ple: usize = g_trim_end(src, pls, line_end[first + pj])
        if g_starts_with(src, pls, ple, "goto ") || g_starts_with(src, pls, ple, "branch ") {
          let mut bbs: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
          let nb: usize = g_collect_blocks(src, pls, ple, &mut bbs)
          let mut bi: usize = 0usize
          while bi < nb {
            let tid: i64 = bbs[bi]
            if tid >= 0i64 && (tid as usize) < G_MAX_BLOCKS {
              bb_pred_n[tid as usize] = bb_pred_n[tid as usize] + 1usize
            }
            bi = bi + 1usize
          }
        } else if g_starts_with(src, pls, ple, "store ") {
          let mut sops: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
          if g_collect_vals(src, pls, ple, &mut sops) >= 1usize && sops[0usize] >= 0i64 && (sops[0usize] as usize) < G_MAX_VALS {
            slot_store_cnt[sops[0usize] as usize] = slot_store_cnt[sops[0usize] as usize] + 1usize
          }
        }
        pj = pj + 1usize
      }

      // Walk body forward, applying dominating branch guards and checking every call site.
      let mut cur_bb: i64 = 0i64
      let mut j: usize = 1usize
      while j < f_len {
        let ls: usize = g_skip_ws(src, line_off[first + j], line_end[first + j])
        let le: usize = g_trim_end(src, ls, line_end[first + j])
        if ls >= le { j = j + 1usize; continue }
        let mir_ln: usize = first + j + 1usize

        if g_starts_with(src, ls, le, "bb") && le > ls + 2usize && src[le - 1usize] == 58u8 {
          // Restore any branch-tightened intervals from the previous block so `if` guards NEVER leak to `else`/join!
          while tight_cnt > 0usize {
            tight_cnt = tight_cnt - 1usize
            let rv: i64 = tight_v[tight_cnt]
            if rv >= 0i64 && (rv as usize) < G_MAX_VALS {
              lo[rv as usize] = tight_lo[tight_cnt]
              hi[rv as usize] = tight_hi[tight_cnt]
            }
          }
          let bid: i64 = g_parse_uint_at(src, ls + 2usize, le - 1usize)
          if bid >= 0i64 && (bid as usize) < G_MAX_BLOCKS {
            cur_bb = bid
            let bu: usize = cur_bb as usize
            if bb_pred_n[bu] == 1usize {
              let sn: usize = bb_set_n[bu]
              let mut sk: usize = 0usize
              while sk < sn && sk < 8usize {
                let tv: i64 = bb_v_set[bu * 8usize + sk]
                if tv >= 0i64 && (tv as usize) < G_MAX_VALS {
                  if tight_cnt < 64usize {
                    tight_v[tight_cnt] = tv
                    tight_lo[tight_cnt] = lo[tv as usize]
                    tight_hi[tight_cnt] = hi[tv as usize]
                    tight_cnt = tight_cnt + 1usize
                  }
                  let nlo: i64 = bb_lo_set[bu * 8usize + sk]
                  let nhi: i64 = bb_hi_set[bu * 8usize + sk]
                  if nlo > lo[tv as usize] { lo[tv as usize] = nlo }
                  if nhi < hi[tv as usize] { hi[tv as usize] = nhi }
                }
                sk = sk + 1usize
              }
            }
          }
          j = j + 1usize
          continue
        }

        if g_starts_with(src, ls, le, "branch ") {
          let mut bops: [i64; 2] = [-1i64, -1i64]
          let mut bbs: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
          if g_collect_vals(src, ls, le, &mut bops) >= 1usize && g_collect_blocks(src, ls, le, &mut bbs) >= 2usize {
            let cv: i64 = bops[0usize]
            let t_bb: i64 = bbs[0usize]
            let f_bb: i64 = bbs[1usize]
            if cv >= 0i64 && (cv as usize) < G_MAX_VALS {
              let cop: i32 = cmp_op[cv as usize]
              let ca: i64 = cmp_a[cv as usize]
              let cb: i64 = cmp_b[cv as usize]
              if cop != OP_NONE && ca >= 0i64 && cb >= 0i64 && (ca as usize) < G_MAX_VALS && (cb as usize) < G_MAX_VALS {
                let au: usize = ca as usize
                let bu: usize = cb as usize
                if t_bb >= 0i64 && (t_bb as usize) < G_MAX_BLOCKS && bb_pred_n[t_bb as usize] == 1usize {
                  let gc0: usize = g_cnt[0usize]
                  gp_add_sym_guard(g_bb, g_op, g_a, g_b, g_cnt, t_bb, cop, ca, cb)
                  if gc0 < 2048usize {
                    if lo[bu] == hi[bu] && lo[bu] > INF_NEG && lo[bu] < INF_POS { g_b_is_c[gc0] = 1u8; g_b_cval[gc0] = lo[bu] }
                    else { g_b_is_c[gc0] = 0u8; g_b_cval[gc0] = 0i64 }
                  }
                  let mut tlo_a: i64 = lo[au]
                  let mut thi_a: i64 = hi[au]
                  let mut tlo_b: i64 = lo[bu]
                  let mut thi_b: i64 = hi[bu]
                  if cop == OP_LT {
                    if hi[bu] < INF_POS && hi[bu] - 1i64 < thi_a { thi_a = hi[bu] - 1i64 }
                    if lo[au] > INF_NEG && lo[au] + 1i64 > tlo_b { tlo_b = lo[au] + 1i64 }
                  } else if cop == OP_LE {
                    if hi[bu] < INF_POS && hi[bu] < thi_a { thi_a = hi[bu] }
                    if lo[au] > INF_NEG && lo[au] > tlo_b { tlo_b = lo[au] }
                  } else if cop == OP_GT {
                    if lo[bu] > INF_NEG && lo[bu] + 1i64 > tlo_a { tlo_a = lo[bu] + 1i64 }
                    if hi[au] < INF_POS && hi[au] - 1i64 < thi_b { thi_b = hi[au] - 1i64 }
                  } else if cop == OP_GE {
                    if lo[bu] > INF_NEG && lo[bu] > tlo_a { tlo_a = lo[bu] }
                    if hi[au] < INF_POS && hi[au] < thi_b { thi_b = hi[au] }
                  } else if cop == OP_EQ {
                    if lo[bu] > tlo_a { tlo_a = lo[bu] }
                    if hi[bu] < thi_a { thi_a = hi[bu] }
                  }
                  let tbu: usize = t_bb as usize
                  let sn0: usize = bb_set_n[tbu]
                  if sn0 < 8usize {
                    bb_v_set[tbu * 8usize + sn0] = ca
                    bb_lo_set[tbu * 8usize + sn0] = tlo_a
                    bb_hi_set[tbu * 8usize + sn0] = thi_a
                    bb_set_n[tbu] = sn0 + 1usize
                  }
                  // If `ca` came from `load %slot`, also tighten `%slot` inside `t_bb` (fixes `while i <= xs.len()` / `while i < xs.len()` reloads!).
                  if load_slot[au] >= 0i64 && bb_set_n[tbu] < 8usize {
                    let snc: usize = bb_set_n[tbu]
                    bb_v_set[tbu * 8usize + snc] = load_slot[au]
                    bb_lo_set[tbu * 8usize + snc] = tlo_a
                    bb_hi_set[tbu * 8usize + snc] = thi_a
                    bb_set_n[tbu] = snc + 1usize
                  }
                  let sn1: usize = bb_set_n[tbu]
                  if sn1 < 8usize {
                    bb_v_set[tbu * 8usize + sn1] = cb
                    bb_lo_set[tbu * 8usize + sn1] = tlo_b
                    bb_hi_set[tbu * 8usize + sn1] = thi_b
                    bb_set_n[tbu] = sn1 + 1usize
                  }
                }
                if f_bb >= 0i64 && (f_bb as usize) < G_MAX_BLOCKS && bb_pred_n[f_bb as usize] == 1usize {
                  let ncop: i32 = gp_neg_op(cop)
                  let gc1: usize = g_cnt[0usize]
                  gp_add_sym_guard(g_bb, g_op, g_a, g_b, g_cnt, f_bb, ncop, ca, cb)
                  if gc1 < 2048usize {
                    if lo[bu] == hi[bu] && lo[bu] > INF_NEG && lo[bu] < INF_POS { g_b_is_c[gc1] = 1u8; g_b_cval[gc1] = lo[bu] }
                    else { g_b_is_c[gc1] = 0u8; g_b_cval[gc1] = 0i64 }
                  }
                  let mut flo_a: i64 = lo[au]
                  let mut fhi_a: i64 = hi[au]
                  if ncop == OP_LT && hi[bu] < INF_POS && hi[bu] - 1i64 < fhi_a { fhi_a = hi[bu] - 1i64 }
                  else if ncop == OP_LE && hi[bu] < INF_POS && hi[bu] < fhi_a { fhi_a = hi[bu] }
                  else if ncop == OP_GT && lo[bu] > INF_NEG && lo[bu] + 1i64 > flo_a { flo_a = lo[bu] + 1i64 }
                  else if ncop == OP_GE && lo[bu] > INF_NEG && lo[bu] > flo_a { flo_a = lo[bu] }
                  let fbu: usize = f_bb as usize
                  let fsn: usize = bb_set_n[fbu]
                  if fsn < 8usize {
                    bb_v_set[fbu * 8usize + fsn] = ca
                    bb_lo_set[fbu * 8usize + fsn] = flo_a
                    bb_hi_set[fbu * 8usize + fsn] = fhi_a
                    bb_set_n[fbu] = fsn + 1usize
                  }
                }
              }
            }
          }
          j = j + 1usize
          continue
        }

        let eq: usize = g_find_str(src, ls, le, " = ")
        let has_d: bool = src[ls] == 37u8 && eq < le
        let d_id: i64 = if has_d { g_parse_uint_at(src, ls + 1usize, eq) } else { -1i64 }
        let d_u: usize = if d_id >= 0i64 && (d_id as usize) < G_MAX_VALS { d_id as usize } else { G_MAX_VALS - 1usize }
        let body_s: usize = if has_d { g_skip_ws(src, eq + 3usize, le) } else { ls }
        let we: usize = g_word_end(src, body_s, le)
        let mut ops: [i64; 16] = [-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64]
        let n_ops: usize = g_collect_vals(src, body_s, le, &mut ops)

        if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS {
          let mut flo: [i64; 1] = [-1i64]
          let mut fhi: [i64; 1] = [-1i64]
          if g_parse_fact(src, body_s, le, &mut flo, &mut fhi) {
            if flo[0usize] >= 0i64 { lo[d_u] = flo[0usize] }
            if fhi[0usize] >= 0i64 { hi[d_u] = fhi[0usize] }
          }
        }

        if g_starts_with(src, body_s, le, "const int ") && has_d {
          let v0: i64 = g_parse_signed_at(src, body_s + 10usize, le)
          lo[d_u] = v0
          hi[d_u] = v0
        } else if g_starts_with(src, body_s, le, "const uint ") && has_d {
          let v0: i64 = g_parse_signed_at(src, body_s + 11usize, le)
          lo[d_u] = v0
          hi[d_u] = v0
        } else if g_eq_str(src, body_s, we, "make_agg") && has_d && g_starts_with(src, body_s, le, "make_agg array(") {
          let n_el: i64 = n_ops as i64
          slen_lo[d_u] = n_el
          slen_hi[d_u] = n_el
        } else if g_eq_str(src, body_s, we, "region_alloc") && has_d && n_ops >= 1usize {
          let szv: i64 = ops[0usize]
          if szv >= 0i64 && (szv as usize) < G_MAX_VALS {
            slen_lo[d_u] = if lo[szv as usize] > 0i64 { lo[szv as usize] } else { 0i64 }
            slen_hi[d_u] = hi[szv as usize]
          }
        } else if g_eq_str(src, body_s, we, "store") && n_ops >= 2usize {
          let sp: i64 = ops[0usize]
          let sv: i64 = ops[1usize]
          if sp >= 0i64 && sv >= 0i64 && (sp as usize) < G_MAX_VALS && (sv as usize) < G_MAX_VALS {
            let spu: usize = sp as usize
            let svu: usize = sv as usize
            slen_lo[spu] = slen_lo[svu]
            slen_hi[spu] = slen_hi[svu]
            if slot_lo[spu] == INF_NEG && lo[svu] > INF_NEG { slot_lo[spu] = lo[svu] }
            else if lo[svu] < slot_lo[spu] { slot_lo[spu] = lo[svu] }
            if slot_hi[spu] == INF_POS && hi[svu] < INF_POS { slot_hi[spu] = hi[svu] }
            else if hi[svu] > slot_hi[spu] { slot_hi[spu] = hi[svu] }
            if slot_root[spu] < 0i64 { slot_root[spu] = sym_root[svu] }
          }
        } else if (g_eq_str(src, body_s, we, "load") || g_eq_str(src, body_s, we, "copy") || g_eq_str(src, body_s, we, "cast") || g_eq_str(src, body_s, we, "slice_view")) && has_d && n_ops >= 1usize {
          let b0: i64 = ops[0usize]
          if b0 >= 0i64 && (b0 as usize) < G_MAX_VALS {
            let bu: usize = b0 as usize
            slen_lo[d_u] = slen_lo[bu]
            slen_hi[d_u] = slen_hi[bu]
            if len_of_arg[bu] >= 0i64 { len_of_arg[d_u] = len_of_arg[bu] }
            if g_eq_str(src, body_s, we, "load") {
              load_slot[d_u] = b0
              // For multi-store slots (loop counters), prefer branch-tightened interval `lo[bu]/hi[bu]` over initial store!
              if slot_store_cnt[bu] <= 1usize {
                if slot_lo[bu] > lo[d_u] { lo[d_u] = slot_lo[bu] }
                if slot_hi[bu] < hi[d_u] { hi[d_u] = slot_hi[bu] }
              } else {
                if lo[bu] > lo[d_u] { lo[d_u] = lo[bu] }
                if hi[bu] < hi[d_u] { hi[d_u] = hi[bu] }
              }
              if slot_root[bu] >= 0i64 { sym_root[d_u] = slot_root[bu] }
            } else {
              if lo[bu] > lo[d_u] { lo[d_u] = lo[bu] }
              if hi[bu] < hi[d_u] { hi[d_u] = hi[bu] }
              sym_root[d_u] = sym_root[bu]
            }
          }
        } else if g_eq_str(src, body_s, we, "field_get") && has_d && g_contains_str(src, body_s, le, "\"len\"") && n_ops >= 1usize {
          let b0: i64 = ops[0usize]
          if b0 >= 0i64 && (b0 as usize) < G_MAX_VALS {
            let bu: usize = b0 as usize
            if slen_lo[bu] >= 0i64 { lo[d_u] = slen_lo[bu] }
            if slen_hi[bu] < INF_POS { hi[d_u] = slen_hi[bu] }
            len_of_arg[bu] = d_id
          }
        } else if g_eq_str(src, body_s, we, "phi") && has_d && n_ops >= 1usize {
          let mut plo: i64 = lo[d_u]
          let mut phi_hi: i64 = hi[d_u]
          let mut p_init: bool = false
          let mut pk: usize = 0usize
          while pk < n_ops {
            let pv: i64 = ops[pk]
            if pv >= 0i64 && (pv as usize) < G_MAX_VALS {
              let pvu: usize = pv as usize
              if lo[pvu] > INF_NEG {
                if !p_init { plo = if lo[d_u] > lo[pvu] { lo[d_u] } else { lo[pvu] }; p_init = true }
                else if lo[pvu] < plo { plo = lo[pvu] }
              }
              if hi[pvu] < INF_POS {
                if hi[pvu] > phi_hi && phi_hi < INF_POS { phi_hi = hi[pvu] }
              }
            }
            pk = pk + 1usize
          }
          if plo > lo[d_u] { lo[d_u] = plo }
        } else if g_eq_str(src, body_s, we, "unop") && has_d && n_ops >= 1usize {
          let a0: i64 = ops[0usize]
          if g_starts_with(src, body_s, le, "unop neg ") && a0 >= 0i64 && (a0 as usize) < G_MAX_VALS {
            let au: usize = a0 as usize
            if hi[au] < INF_POS { lo[d_u] = 0i64 - hi[au] }
            if lo[au] > INF_NEG { hi[d_u] = 0i64 - lo[au] }
          }
        } else if g_eq_str(src, body_s, we, "binop") && has_d && n_ops >= 2usize {
          let cop: i32 = gp_parse_cmp_op(src, body_s, le)
          let a0: i64 = ops[0usize]
          let a1: i64 = ops[1usize]
          if cop != OP_NONE {
            cmp_op[d_u] = cop
            cmp_a[d_u] = a0
            cmp_b[d_u] = a1
          } else if a0 >= 0i64 && a1 >= 0i64 && (a0 as usize) < G_MAX_VALS && (a1 as usize) < G_MAX_VALS {
            let au: usize = a0 as usize
            let bu: usize = a1 as usize
            if g_starts_with(src, body_s, le, "binop add ") {
              if lo[au] > INF_NEG && lo[bu] > INF_NEG { lo[d_u] = lo[au] + lo[bu] }
              if hi[au] < INF_POS && hi[bu] < INF_POS { hi[d_u] = hi[au] + hi[bu] }
            } else if g_starts_with(src, body_s, le, "binop sub ") {
              if lo[au] > INF_NEG && hi[bu] < INF_POS { lo[d_u] = lo[au] - hi[bu] }
              if hi[au] < INF_POS && lo[bu] > INF_NEG { hi[d_u] = hi[au] - lo[bu] }
            } else if g_starts_with(src, body_s, le, "binop mul ") {
              if lo[au] >= 0i64 && lo[bu] >= 0i64 && lo[au] < 1000000000i64 && lo[bu] < 1000000000i64 {
                lo[d_u] = lo[au] * lo[bu]
              }
              if lo[au] >= 0i64 && lo[bu] >= 0i64 && hi[au] < 1000000000i64 && hi[bu] < 1000000000i64 {
                hi[d_u] = hi[au] * hi[bu]
              }
            }
          }
        } else if g_eq_str(src, body_s, we, "call") {
          let lp_c: usize = g_find_byte(src, body_s + 5usize, le, 40u8)
          let cfid: i32 = if lp_c < le { gw_find_local(src, fn_no, fn_nl, fn_cnt, body_s + 5usize, lp_c) } else { -1i32 }
          if cfid >= 0i32 && fn_req_n[cfid as usize] > 0usize {
            let rs: usize = fn_req_s[cfid as usize]
            let rn: usize = fn_req_n[cfid as usize]
            let src_ln: usize = g_parse_src_line(src, ls, le, mir_ln)
            let mut nb: [usize; 2] = [0usize, 0usize]
            let has_nb: bool = g_parse_src_name(src, ls, le, &mut nb)
            let nm_o: usize = if has_nb { nb[0usize] } else { body_s + 5usize }
            let nm_e: usize = if has_nb { nb[1usize] } else { lp_c }

            let mut all_proven: bool = true
            let mut rk: usize = 0usize
            while rk < rn {
              let ri: usize = rs + rk
              let op: i32 = r_op[ri]
              let mut alo: i64 = INF_NEG
              let mut ahi: i64 = INF_POS
              let mut blo: i64 = INF_NEG
              let mut bhi: i64 = INF_POS
              let mut aval_id: i64 = -1i64
              let mut bval_id: i64 = -1i64

              if r_lk[ri] == RK_CONST { alo = r_lv[ri]; ahi = r_lv[ri] }
              else if r_lk[ri] == RK_PARAM && (r_lv[ri] as usize) < n_ops {
                let av: i64 = ops[r_lv[ri] as usize]
                aval_id = av
                if av >= 0i64 && (av as usize) < G_MAX_VALS { alo = lo[av as usize]; ahi = hi[av as usize] }
              } else if r_lk[ri] == RK_LEN && (r_lv[ri] as usize) < n_ops {
                let av: i64 = ops[r_lv[ri] as usize]
                if av >= 0i64 && (av as usize) < G_MAX_VALS {
                  alo = slen_lo[av as usize]
                  ahi = slen_hi[av as usize]
                  aval_id = len_of_arg[av as usize]
                }
              }

              if r_rk[ri] == RK_CONST { blo = r_rv[ri]; bhi = r_rv[ri] }
              else if r_rk[ri] == RK_PARAM && (r_rv[ri] as usize) < n_ops {
                let bv: i64 = ops[r_rv[ri] as usize]
                bval_id = bv
                if bv >= 0i64 && (bv as usize) < G_MAX_VALS { blo = lo[bv as usize]; bhi = hi[bv as usize] }
              } else if r_rk[ri] == RK_LEN && (r_rv[ri] as usize) < n_ops {
                let bv: i64 = ops[r_rv[ri] as usize]
                if bv >= 0i64 && (bv as usize) < G_MAX_VALS {
                  blo = slen_lo[bv as usize]
                  bhi = slen_hi[bv as usize]
                  bval_id = len_of_arg[bv as usize]
                }
              }

              let mut res: i32 = gp_eval_interval(op, alo, ahi, blo, bhi)
              if res == GP_RES_UNKNOWN && gp_sym_proves(g_bb, g_op, g_a, g_b, g_cnt[0usize], sym_root, cur_bb, op, aval_id, bval_id) {
                res = GP_RES_PROVEN
              } else if res == GP_RES_UNKNOWN && r_rk[ri] == RK_CONST && aval_id >= 0i64 && (aval_id as usize) < G_MAX_VALS {
                let ra_c: i64 = sym_root[aval_id as usize]
                let mut gk: usize = 0usize
                while gk < g_cnt[0usize] {
                  if g_bb[gk] == cur_bb && g_b_is_c[gk] == 1u8 && g_b_cval[gk] == r_rv[ri] && g_a[gk] >= 0i64 && (g_a[gk] as usize) < G_MAX_VALS && sym_root[g_a[gk] as usize] == ra_c && g_op[gk] == op {
                    res = GP_RES_PROVEN
                    break
                  }
                  gk = gk + 1usize
                }
              } else if res == GP_RES_UNKNOWN && gp_sym_refutes(g_bb, g_op, g_a, g_b, g_cnt[0usize], sym_root, cur_bb, op, aval_id, bval_id) {
                res = GP_RES_BROKEN
              }

              if res == GP_RES_PROVEN {
                proven_total = proven_total + 1usize
                if emit_findings && emit_proven {
                  fix_pos[0usize] = 0usize
                  gp_push_str(fix_buf, fix_pos, "requires always holds; check can be elided")
                  g_emit_finding_bytes(FC_PROVEN, src_ln, src, nm_o, nm_e, 0i32, fix_buf, fix_pos[0usize])
                }
              } else if res == GP_RES_BROKEN {
                all_proven = false
                broken_total = broken_total + 1usize
                if emit_findings {
                  let cex: i64 = gp_pick_counterexample(op, alo, ahi, blo, bhi)
                  fix_pos[0usize] = 0usize
                  gp_push_str(fix_buf, fix_pos, "argument can be ")
                  gp_push_i64(fix_buf, fix_pos, cex)
                  gp_push_str(fix_buf, fix_pos, ", breaking requires ")
                  if r_txt_o[ri] < r_txt_e[ri] {
                    gp_push_range(fix_buf, fix_pos, src, r_txt_o[ri], r_txt_e[ri])
                  } else {
                    gp_push_str(fix_buf, fix_pos, gp_op_str(op))
                  }
                  g_emit_finding_bytes(FC_BROKEN_REQUIRES, src_ln, src, nm_o, nm_e, 1i32, fix_buf, fix_pos[0usize])
                }
              } else {
                all_proven = false
                unknown_total = unknown_total + 1usize
                if emit_findings {
                  fix_pos[0usize] = 0usize
                  gp_push_str(fix_buf, fix_pos, "add `if ")
                  if r_txt_o[ri] < r_txt_e[ri] {
                    gp_push_range(fix_buf, fix_pos, src, r_txt_o[ri], r_txt_e[ri])
                  } else {
                    gp_push_str(fix_buf, fix_pos, "condition holds")
                  }
                  gp_push_str(fix_buf, fix_pos, "` before this call")
                  g_emit_finding_bytes(FC_NOT_PROVEN, src_ln, src, nm_o, nm_e, 0i32, fix_buf, fix_pos[0usize])
                }
              }
              rk = rk + 1usize
            }

            if all_proven {
              let pc: usize = proven_call_cnt[0usize]
              if pc < proven_call_lines.len {
                proven_call_lines[pc] = mir_ln
                proven_call_cnt[0usize] = pc + 1usize
              }
            }
          }
        }
        j = j + 1usize
      }
      li2 = last_ln + 1usize
    }

    out_proven[0usize] = proven_total
    out_broken[0usize] = broken_total
    out_unknown[0usize] = unknown_total
    broken_total
  }
}

fn gw_find_local(
  src: &[u8], fn_no: &[usize], fn_nl: &[usize], fn_cnt: usize,
  q_off: usize, q_end: usize
) -> i32 {
  gp_find_fn(src, fn_no, fn_nl, fn_cnt, q_off, q_end)
}
