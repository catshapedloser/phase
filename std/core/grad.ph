// std/core/grad.ph: Pure safe Phase reverse-mode autodiff over Micro-MIR step lists.
// Takes `phasec emit-mir` text containing a scalar
// `f64` function whose first parameter is `&[f64]` or `&mut [f64]`, and emits the original
// module plus a `<fn>_grad(..., inout %g "grad_out": &mut [f64]) -> f64` reverse-mode
// adjoint function (O(1) passes, zero finite differences).
// Zero unsafe, zero extern "C", zero raw pointers, VERIFIED (0 unproven).

use std::core::steps;

const G_MAX_STEPS: usize = 4096usize
const G_MAX_TEXT: usize = 131072usize
const G_MAX_REGS: usize = 512usize
const G_MAX_BLOCKS: usize = 32usize
const G_MAX_PARAMS: usize = 16usize
const G_MAX_SLOTS: usize = 32usize

const OP_NONE: i32 = 0i32
const OP_ADD: i32 = 1i32
const OP_SUB: i32 = 2i32
const OP_MUL: i32 = 3i32
const OP_DIV: i32 = 4i32
const OP_NEG: i32 = 5i32
const OP_COPY: i32 = 6i32
const OP_IDX_W: i32 = 7i32
const OP_LOAD: i32 = 8i32
const OP_STORE: i32 = 9i32
const OP_SELECT: i32 = 10i32
const OP_CONST_F: i32 = 11i32
const OP_OTHER: i32 = 12i32

// Error codes returned by grad_transform_mir (< 0).
pub const GRAD_ERR_EMPTY: i64 = -1i64
pub const GRAD_ERR_PARSE: i64 = -2i64
pub const GRAD_ERR_NO_FN: i64 = -3i64
pub const GRAD_ERR_BAD_SIG: i64 = -4i64
pub const GRAD_ERR_UNSUPPORTED: i64 = -5i64
pub const GRAD_ERR_BUF_FULL: i64 = -6i64

fn is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 13u8 || b == 10u8
}

fn is_digit(b: u8) -> bool {
  b >= 48u8 && b <= 57u8
}

fn is_ident(b: u8) -> bool {
  (b >= 97u8 && b <= 122u8) || (b >= 65u8 && b <= 90u8) || is_digit(b) || b == 95u8
}

fn skip_ws(src: &[u8], mut p: usize, end: usize) -> usize {
  while p < end && is_ws(src[p]) { p += 1usize }
  p
}

fn eq_lit(src: &[u8], off: usize, len: usize, lit: str) -> bool {
  let mut same: bool = len == lit.len()
  let mut i: usize = 0usize
  while same && i < len {
    if src[off + i] != str_byte(lit, i) { same = false }
    i += 1usize
  }
  same
}

fn eq_slice(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  let mut same: bool = alen == blen
  let mut i: usize = 0usize
  while same && i < alen {
    if a[aoff + i] != b[boff + i] { same = false }
    i += 1usize
  }
  same
}

fn contains_lit(src: &[u8], off: usize, len: usize, needle: str) -> bool {
  let nlen: usize = needle.len()
  let mut found: bool = false
  if nlen > 0usize && nlen <= len {
    let lim: usize = len - nlen + 1usize
    let mut i: usize = 0usize
    while !found && i < lim {
      if eq_lit(src, off + i, nlen, needle) { found = true }
      i += 1usize
    }
  }
  found
}

fn set_err(out_err: &mut [u8], msg: str) {
  let n: usize = if msg.len() < out_err.len() { msg.len() } else { out_err.len() }
  let mut i: usize = 0usize
  while i < n {
    out_err[i] = str_byte(msg, i)
    i += 1usize
  }
  if n < out_err.len() { out_err[n] = 0u8 }
}

fn w_byte(out: &mut [u8], pos: &mut [usize], b: u8) -> bool {
  let p: usize = pos[0usize]
  if p < out.len() {
    out[p] = b
    pos[0usize] = p + 1usize
    true
  } else {
    false
  }
}

fn w_str(out: &mut [u8], pos: &mut [usize], s: str) -> bool {
  let p: usize = pos[0usize]
  let n: usize = s.len()
  if p + n <= out.len() {
    let mut i: usize = 0usize
    while i < n {
      out[p + i] = str_byte(s, i)
      i += 1usize
    }
    pos[0usize] = p + n
    true
  } else {
    false
  }
}

fn w_slice(out: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) -> bool {
  let p: usize = pos[0usize]
  if p + len <= out.len() {
    let mut i: usize = 0usize
    while i < len {
      out[p + i] = src[off + i]
      i += 1usize
    }
    pos[0usize] = p + len
    true
  } else {
    false
  }
}

fn w_u64(out: &mut [u8], pos: &mut [usize], mut v: u64) -> bool {
  if v == 0u64 { return w_byte(out, pos, 48u8) }
  let mut rev = [0u8; 24]
  let mut k: usize = 0usize
  while v > 0u64 && k < 24usize {
    rev[k] = ((v % 10u64) as u8) + 48u8
    v = v / 10u64
    k += 1usize
  }
  while k > 0usize {
    k -= 1usize
    if !w_byte(out, pos, rev[k]) { return false }
  }
  true
}

fn w_reg(out: &mut [u8], pos: &mut [usize], r: i32) -> bool {
  if !w_byte(out, pos, 37u8) { return false }
  w_u64(out, pos, r as u64)
}

fn w_nl(out: &mut [u8], pos: &mut [usize]) -> bool {
  w_byte(out, pos, 10u8)
}

fn parse_reg(src: &[u8], mut p: usize, end: usize, out_pos: &mut [usize]) -> i32 {
  p = skip_ws(src, p, end)
  let mut res: i32 = -1i32
  if p < end && src[p] == 37u8 {
    p += 1usize
    let s: usize = p
    let mut v: i32 = 0i32
    let mut ovf: bool = false
    while p < end && is_digit(src[p]) && !ovf {
      let d: i32 = (src[p] - 48u8) as i32
      if v > 100000i32 { ovf = true }
      else { v = v * 10i32 + d; p += 1usize }
    }
    if !ovf && p > s {
      out_pos[0usize] = p
      res = v
    }
  }
  res
}

fn parse_bb(src: &[u8], mut p: usize, end: usize, out_pos: &mut [usize]) -> i32 {
  p = skip_ws(src, p, end)
  let mut res: i32 = -1i32
  if p + 3usize <= end && src[p] == 98u8 && src[p + 1usize] == 98u8 {
    p += 2usize
    let s: usize = p
    let mut v: i32 = 0i32
    let mut ovf: bool = false
    while p < end && is_digit(src[p]) && !ovf {
      if v > 10000i32 { ovf = true }
      else { v = v * 10i32 + ((src[p] - 48u8) as i32); p += 1usize }
    }
    if !ovf && p > s {
      out_pos[0usize] = p
      res = v
    }
  }
  res
}

fn find_eq(src: &[u8], ls: usize, le: usize) -> usize {
  let mut p: usize = ls
  while p < le {
    if src[p] == 61u8 { return p + 1usize }
    p += 1usize
  }
  ls
}

fn find_colon_before_eq(src: &[u8], ls: usize, le: usize) -> usize {
  let mut p: usize = ls
  while p < le && src[p] != 61u8 {
    if src[p] == 58u8 { return p }
    p += 1usize
  }
  le
}

fn parse_fn_name_sig(src: &[u8], ls: usize, le: usize, out_span: &mut [usize]) -> bool {
  let mut p: usize = skip_ws(src, ls, le)
  let mut ok: bool = false
  if p + 3usize <= le && eq_lit(src, p, 3usize, "fn ") {
    p = skip_ws(src, p + 3usize, le)
    let s: usize = p
    while p < le && is_ident(src[p]) { p += 1usize }
    if p > s {
      out_span[0usize] = s
      out_span[1usize] = p - s
      ok = true
    }
  }
  ok
}

// Helper: emit `%v = f64 op` lines cleanly.
fn emit_const_f(out: &mut [u8], pos: &mut [usize], r: i32, lit: str) -> bool {
  w_str(out, pos, "      ") && w_reg(out, pos, r) && w_str(out, pos, ": f64 = const float ") && w_str(out, pos, lit) && w_nl(out, pos)
}

fn emit_slot_alloc_f(out: &mut [u8], pos: &mut [usize], s: i32) -> bool {
  w_str(out, pos, "      ") && w_reg(out, pos, s) && w_str(out, pos, ": *mut f64 = slot_alloc f64\n")
}

fn emit_load(out: &mut [u8], pos: &mut [usize], dst: i32, slot: i32) -> bool {
  w_str(out, pos, "      ") && w_reg(out, pos, dst) && w_str(out, pos, ": f64 = load ") && w_reg(out, pos, slot) && w_nl(out, pos)
}

fn emit_store(out: &mut [u8], pos: &mut [usize], slot: i32, val: i32) -> bool {
  w_str(out, pos, "      store ") && w_reg(out, pos, slot) && w_str(out, pos, ", ") && w_reg(out, pos, val) && w_nl(out, pos)
}

fn emit_fbin(out: &mut [u8], pos: &mut [usize], dst: i32, op: str, a: i32, b: i32) -> bool {
  w_str(out, pos, "      ") && w_reg(out, pos, dst) && w_str(out, pos, ": f64 = binop ") && w_str(out, pos, op) && w_byte(out, pos, 32u8) && w_reg(out, pos, a) && w_str(out, pos, ", ") && w_reg(out, pos, b) && w_nl(out, pos)
}

fn emit_fneg(out: &mut [u8], pos: &mut [usize], dst: i32, a: i32) -> bool {
  w_str(out, pos, "      ") && w_reg(out, pos, dst) && w_str(out, pos, ": f64 = unop neg ") && w_reg(out, pos, a) && w_nl(out, pos)
}

fn emit_idx_get_f(out: &mut [u8], pos: &mut [usize], dst: i32, base: i32, idx: i32) -> bool {
  w_str(out, pos, "      ") && w_reg(out, pos, dst) && w_str(out, pos, ": f64 = index_get ") && w_reg(out, pos, base) && w_str(out, pos, ", ") && w_reg(out, pos, idx) && w_str(out, pos, " checked\n")
}

fn emit_idx_set_f(out: &mut [u8], pos: &mut [usize], base: i32, idx: i32, val: i32) -> bool {
  w_str(out, pos, "      index_set ") && w_reg(out, pos, base) && w_str(out, pos, ", ") && w_reg(out, pos, idx) && w_str(out, pos, ", ") && w_reg(out, pos, val) && w_str(out, pos, " checked\n")
}

fn emit_adj_accum(
  out: &mut [u8], pos: &mut [usize], next_r: &mut [i32],
  adj_slot: i32, delta_r: i32, is_sub: bool
) -> bool {
  if adj_slot < 0i32 { return true }
  let old_r: i32 = next_r[0usize]
  let new_r: i32 = old_r + 1i32
  next_r[0usize] = new_r + 1i32
  emit_load(out, pos, old_r, adj_slot) &&
    emit_fbin(out, pos, new_r, if is_sub { "sub" } else { "add" }, old_r, delta_r) &&
    emit_store(out, pos, adj_slot, new_r)
}

fn emit_grad_accum(
  out: &mut [u8], pos: &mut [usize], next_r: &mut [i32],
  grad_param: i32, idx_r: i32, delta_r: i32
) -> bool {
  let old_r: i32 = next_r[0usize]
  let new_r: i32 = old_r + 1i32
  next_r[0usize] = new_r + 1i32
  emit_idx_get_f(out, pos, old_r, grad_param, idx_r) &&
    emit_fbin(out, pos, new_r, "add", old_r, delta_r) &&
    emit_idx_set_f(out, pos, grad_param, idx_r, new_r)
}

// Emits reverse adjoint updates for a single step `idx` (in reverse order).
fn emit_step_adjoint(
  idx: usize,
  op_kind: &[i32], op_dst: &[i32], op_a: &[i32], op_b: &[i32], op_c: &[i32],
  adj_slot: &[i32],
  grad_param: i32,
  zero_r: i32,
  next_r: &mut [i32],
  out: &mut [u8], pos: &mut [usize]
) -> bool {
  let k: i32 = op_kind[idx]
  if k == OP_NONE || k == OP_CONST_F || k == OP_OTHER { return true }
  let dst: i32 = op_dst[idx]
  if k == OP_STORE {
    let slot: i32 = op_a[idx]
    let val: i32 = op_b[idx]
    if (slot as usize) >= G_MAX_REGS || adj_slot[slot as usize] < 0i32 { return true }
    let as_r: i32 = adj_slot[slot as usize]
    if (val as usize) >= G_MAX_REGS || adj_slot[val as usize] < 0i32 { return true }
    let t: i32 = next_r[0usize]
    next_r[0usize] = t + 1i32
    return emit_load(out, pos, t, as_r) &&
      emit_adj_accum(out, pos, next_r, adj_slot[val as usize], t, false) &&
      emit_store(out, pos, as_r, zero_r)
  }
  if dst < 0i32 || (dst as usize) >= G_MAX_REGS || adj_slot[dst as usize] < 0i32 { return true }
  let d_slot: i32 = adj_slot[dst as usize]
  let da: i32 = next_r[0usize]
  next_r[0usize] = da + 1i32
  if !emit_load(out, pos, da, d_slot) { return false }
  let a: i32 = op_a[idx]
  let b: i32 = op_b[idx]
  if k == OP_COPY {
    if (a as usize) < G_MAX_REGS { return emit_adj_accum(out, pos, next_r, adj_slot[a as usize], da, false) }
    return true
  }
  if k == OP_NEG {
    if (a as usize) < G_MAX_REGS { return emit_adj_accum(out, pos, next_r, adj_slot[a as usize], da, true) }
    return true
  }
  if k == OP_ADD {
    let ok1: bool = if (a as usize) < G_MAX_REGS { emit_adj_accum(out, pos, next_r, adj_slot[a as usize], da, false) } else { true }
    let ok2: bool = if (b as usize) < G_MAX_REGS { emit_adj_accum(out, pos, next_r, adj_slot[b as usize], da, false) } else { true }
    return ok1 && ok2
  }
  if k == OP_SUB {
    let ok1: bool = if (a as usize) < G_MAX_REGS { emit_adj_accum(out, pos, next_r, adj_slot[a as usize], da, false) } else { true }
    let ok2: bool = if (b as usize) < G_MAX_REGS { emit_adj_accum(out, pos, next_r, adj_slot[b as usize], da, true) } else { true }
    return ok1 && ok2
  }
  if k == OP_MUL {
    let ok1: bool = if (a as usize) < G_MAX_REGS && adj_slot[a as usize] >= 0i32 && b >= 0i32 {
      let t: i32 = next_r[0usize]; next_r[0usize] = t + 1i32
      emit_fbin(out, pos, t, "mul", da, b) && emit_adj_accum(out, pos, next_r, adj_slot[a as usize], t, false)
    } else { true }
    let ok2: bool = if (b as usize) < G_MAX_REGS && adj_slot[b as usize] >= 0i32 && a >= 0i32 {
      let t: i32 = next_r[0usize]; next_r[0usize] = t + 1i32
      emit_fbin(out, pos, t, "mul", da, a) && emit_adj_accum(out, pos, next_r, adj_slot[b as usize], t, false)
    } else { true }
    return ok1 && ok2
  }
  if k == OP_DIV {
    let ok1: bool = if (a as usize) < G_MAX_REGS && adj_slot[a as usize] >= 0i32 && b >= 0i32 {
      let t: i32 = next_r[0usize]; next_r[0usize] = t + 1i32
      emit_fbin(out, pos, t, "div", da, b) && emit_adj_accum(out, pos, next_r, adj_slot[a as usize], t, false)
    } else { true }
    let ok2: bool = if (b as usize) < G_MAX_REGS && adj_slot[b as usize] >= 0i32 && a >= 0i32 && b >= 0i32 {
      let t1: i32 = next_r[0usize]; let t2: i32 = t1 + 1i32; let t3: i32 = t1 + 2i32; next_r[0usize] = t1 + 3i32
      emit_fbin(out, pos, t1, "mul", da, a) &&
        emit_fbin(out, pos, t2, "mul", b, b) &&
        emit_fbin(out, pos, t3, "div", t1, t2) &&
        emit_adj_accum(out, pos, next_r, adj_slot[b as usize], t3, true)
    } else { true }
    return ok1 && ok2
  }
  if k == OP_SELECT {
    let cond: i32 = op_c[idx]
    let ok1: bool = if (a as usize) < G_MAX_REGS && adj_slot[a as usize] >= 0i32 {
      let t: i32 = next_r[0usize]; next_r[0usize] = t + 1i32
      w_str(out, pos, "      ") && w_reg(out, pos, t) && w_str(out, pos, ": f64 = select ") && w_reg(out, pos, cond) && w_str(out, pos, ", ") && w_reg(out, pos, da) && w_str(out, pos, ", ") && w_reg(out, pos, zero_r) && w_nl(out, pos) &&
        emit_adj_accum(out, pos, next_r, adj_slot[a as usize], t, false)
    } else { true }
    let ok2: bool = if (b as usize) < G_MAX_REGS && adj_slot[b as usize] >= 0i32 {
      let t: i32 = next_r[0usize]; next_r[0usize] = t + 1i32
      w_str(out, pos, "      ") && w_reg(out, pos, t) && w_str(out, pos, ": f64 = select ") && w_reg(out, pos, cond) && w_str(out, pos, ", ") && w_reg(out, pos, zero_r) && w_str(out, pos, ", ") && w_reg(out, pos, da) && w_nl(out, pos) &&
        emit_adj_accum(out, pos, next_r, adj_slot[b as usize], t, false)
    } else { true }
    return ok1 && ok2
  }
  if k == OP_LOAD {
    if (a as usize) < G_MAX_REGS { return emit_adj_accum(out, pos, next_r, adj_slot[a as usize], da, false) }
    return true
  }
  if k == OP_IDX_W {
    return emit_grad_accum(out, pos, next_r, grad_param, b, da)
  }
  true
}

// Emits a single verbatim forward instruction line from `text_buf`.
fn emit_step_verbatim(out: &mut [u8], pos: &mut [usize], text_buf: &[u8], ls: usize, le: usize) -> bool {
  w_slice(out, pos, text_buf, ls, le - ls) && w_nl(out, pos)
}

// Returns >= 0 byte length written to `out_buf`, or < 0 error code (with reason in `out_err`).
pub fn grad_transform_mir(
  src: &[u8],
  target_name: &[u8],
  out_buf: &mut [u8],
  out_err: &mut [u8]
) -> i64 {
  if src.len() == 0usize {
    set_err(out_err, "phase_grad: empty MIR input")
    return GRAD_ERR_EMPTY
  }
  region r {
    let mut text_buf = alloc<u8>(G_MAX_TEXT) in r
    let mut tk = alloc<i32>(2048usize) in r
    let mut ta = alloc<i32>(2048usize) in r
    let mut tb = alloc<i32>(2048usize) in r
    let mut tc = alloc<i32>(2048usize) in r
    let mut sk = alloc<i32>(G_MAX_STEPS) in r
    let mut sd = alloc<i32>(G_MAX_STEPS) in r
    let mut st = alloc<i32>(G_MAX_STEPS) in r
    let mut sf = alloc<i32>(G_MAX_STEPS) in r
    let mut sb = alloc<i32>(G_MAX_STEPS) in r
    let mut sa = alloc<i32>(G_MAX_STEPS) in r
    let mut sbl = alloc<i32>(G_MAX_STEPS) in r
    let mut sc = alloc<i32>(G_MAX_STEPS) in r
    let mut sdl = alloc<i32>(G_MAX_STEPS) in r
    let mut si64 = alloc<i64>(G_MAX_STEPS) in r
    let mut su64 = alloc<u64>(G_MAX_STEPS) in r
    let mut sfl = alloc<i32>(G_MAX_STEPS) in r
    let mut counts = alloc<usize>(16usize) in r
    let prc: i32 = parse_steps(
      src, text_buf,
      tk, ta, tb, tc,
      sk, sd, st, sf, sb, sa, sbl, sc, sdl, si64, su64, sfl, counts
    )
    if prc != ST_OK {
      set_err(out_err, steps_err_msg(prc))
      return GRAD_ERR_PARSE
    }
    let n_steps: usize = counts[4usize]
    if n_steps == 0usize {
      set_err(out_err, "phase_grad: no steps parsed")
      return GRAD_ERR_EMPTY
    }

    // Locate target function [fn_sig_i .. fn_end_i]
    let mut span = alloc<usize>(4usize) in r
    let mut fn_sig_i: i64 = -1i64
    let mut fn_end_i: usize = 0usize
    let mut mod_close_i: i64 = -1i64
    let mut i: usize = 0usize
    while i < n_steps {
      if sk[i] == SK_CLOSE_BRACE {
        mod_close_i = i as i64
      }
      if sk[i] == SK_FN_SIG && fn_sig_i < 0i64 {
        let ls: usize = sa[i] as usize
        let le: usize = ls + (sbl[i] as usize)
        if parse_fn_name_sig(text_buf, ls, le, span) {
          let name_ok: bool = if target_name.len() > 0usize {
            eq_slice(text_buf, span[0usize], span[1usize], target_name, 0usize, target_name.len())
          } else {
            contains_lit(text_buf, ls, le - ls, "-> f64") && (contains_lit(text_buf, ls, le - ls, "&[f64]") || contains_lit(text_buf, ls, le - ls, "&mut [f64]"))
          }
          if name_ok {
            fn_sig_i = i as i64
            let mut j: usize = i + 1usize
            while j < n_steps && sk[j] != SK_CLOSE_BRACE { j += 1usize }
            if j >= n_steps {
              set_err(out_err, "phase_grad: unterminated target function")
              return GRAD_ERR_PARSE
            }
            fn_end_i = j
          }
        }
      }
      i += 1usize
    }
    if fn_sig_i < 0i64 || mod_close_i < 0i64 {
      set_err(out_err, "phase_grad: no differentiable f64(slice, ...) function found")
      return GRAD_ERR_NO_FN
    }
    let sig_idx: usize = fn_sig_i as usize
    let sig_ls: usize = sa[sig_idx] as usize
    let sig_le: usize = sig_ls + (sbl[sig_idx] as usize)
    if !contains_lit(text_buf, sig_ls, sig_le - sig_ls, "-> f64") {
      set_err(out_err, "phase_grad: target function must return f64")
      return GRAD_ERR_BAD_SIG
    }
    if !contains_lit(text_buf, sig_ls, sig_le - sig_ls, "%0") || (!contains_lit(text_buf, sig_ls, sig_le - sig_ls, "&[f64]") && !contains_lit(text_buf, sig_ls, sig_le - sig_ls, "&mut [f64]")) {
      set_err(out_err, "phase_grad: target function first param %0 must be &[f64] or &mut [f64]")
      return GRAD_ERR_BAD_SIG
    }
    let mut fn_name_off: usize = 0usize
    let mut fn_name_len: usize = 0usize
    let _ok_fn: bool = parse_fn_name_sig(text_buf, sig_ls, sig_le, span)
    fn_name_off = span[0usize]
    fn_name_len = span[1usize]

    // Find max reg id & param list end in signature
    let mut rp_out = alloc<usize>(2usize) in r
    let mut max_reg: i32 = 0i32
    let mut sp: usize = sig_ls
    let mut rparen: usize = sig_le
    while sp < sig_le {
      if text_buf[sp] == 41u8 { rparen = sp; break }
      if text_buf[sp] == 37u8 {
        let pr: i32 = parse_reg(text_buf, sp, sig_le, rp_out)
        if pr > max_reg { max_reg = pr }
        sp = rp_out[0usize]
      } else {
        sp += 1usize
      }
    }
    // Verify %0 is the slice type (before first comma or rparen)
    let mut lparen: usize = sig_ls
    while lparen < rparen && text_buf[lparen] != 40u8 { lparen += 1usize }
    let mut comma0: usize = lparen
    while comma0 < rparen && text_buf[comma0] != 44u8 { comma0 += 1usize }
    if !contains_lit(text_buf, lparen, comma0 - lparen, "&[f64]") && !contains_lit(text_buf, lparen, comma0 - lparen, "&mut [f64]") {
      set_err(out_err, "phase_grad: first parameter %0 must be &[f64] or &mut [f64]")
      return GRAD_ERR_BAD_SIG
    }

    // Parse body steps into per-step op metadata + block table
    let mut op_kind = alloc<i32>(G_MAX_STEPS) in r
    let mut op_dst = alloc<i32>(G_MAX_STEPS) in r
    let mut op_a = alloc<i32>(G_MAX_STEPS) in r
    let mut op_b = alloc<i32>(G_MAX_STEPS) in r
    let mut op_c = alloc<i32>(G_MAX_STEPS) in r
    let mut op_bb = alloc<i32>(G_MAX_STEPS) in r
    let mut is_f64_reg = alloc<i32>(G_MAX_REGS) in r
    let mut adj_slot = alloc<i32>(G_MAX_REGS) in r
    let mut bb_ids = alloc<i32>(G_MAX_BLOCKS) in r
    let mut bb_start = alloc<usize>(G_MAX_BLOCKS) in r
    let mut bb_end = alloc<usize>(G_MAX_BLOCKS) in r
    for z in 0usize..G_MAX_REGS {
      is_f64_reg[z] = 0i32
      adj_slot[z] = -1i32
    }
    let mut n_bbs: usize = 0usize
    let mut cur_bb_idx: usize = 0usize
    let mut ret_val: i32 = -1i32
    let mut ret_count: usize = 0usize
    let mut si: usize = sig_idx + 1usize
    while si < fn_end_i {
      let k: i32 = sk[si]
      let ls: usize = sa[si] as usize
      let le: usize = ls + (sbl[si] as usize)
      op_kind[si] = OP_NONE
      op_dst[si] = sd[si]
      op_a[si] = -1i32
      op_b[si] = -1i32
      op_c[si] = -1i32
      if sd[si] > max_reg { max_reg = sd[si] }
      if sd[si] >= 0i32 && (sd[si] as usize) >= G_MAX_REGS {
        set_err(out_err, "phase_grad: function exceeds 512 SSA values")
        return GRAD_ERR_UNSUPPORTED
      }
      if k == SK_FN_OPEN || k == SK_BLANK || k == SK_MARK || k == SK_ASSUME_FACT || k == SK_ASSERT {
        si += 1usize
        continue
      }
      if k == SK_BLOCK_HDR {
        if n_bbs >= G_MAX_BLOCKS {
          set_err(out_err, "phase_grad: function exceeds 32 basic blocks")
          return GRAD_ERR_UNSUPPORTED
        }
        let bbid: i32 = parse_bb(text_buf, ls, le, rp_out)
        if n_bbs > 0usize { bb_end[n_bbs - 1usize] = si }
        bb_ids[n_bbs] = bbid
        bb_start[n_bbs] = si + 1usize
        cur_bb_idx = n_bbs
        n_bbs += 1usize
        si += 1usize
        continue
      }
      op_bb[si] = if n_bbs > 0usize { bb_ids[cur_bb_idx] } else { 0i32 }
      if k == SK_CALL || k == SK_INTRINSIC || k == SK_PAR_FOR || k == SK_REGION_ENTER || k == SK_REGION_ALLOC || k == SK_REGION_EXIT || k == SK_INDEX_SET || k == SK_FIELD_ADDR || k == SK_INDEX_ADDR {
        set_err(out_err, "phase_grad: unsupported op in target function (calls, mutations, regions, or par_for)")
        return GRAD_ERR_UNSUPPORTED
      }
      let col: usize = find_colon_before_eq(text_buf, ls, le)
      let eqp: usize = find_eq(text_buf, ls, le)
      let is_f: bool = (col < le && contains_lit(text_buf, col, eqp - col, "f64"))
      if is_f && sd[si] >= 0i32 { is_f64_reg[sd[si] as usize] = 1i32 }
      if k == SK_CONST_FLOAT {
        op_kind[si] = OP_CONST_F
      } else if k == SK_SLOT_ALLOC {
        if contains_lit(text_buf, eqp, le - eqp, "f64") && sd[si] >= 0i32 {
          is_f64_reg[sd[si] as usize] = 1i32
        }
        op_kind[si] = OP_OTHER
      } else if k == SK_COPY && is_f {
        let mut p: usize = skip_ws(text_buf, eqp, le)
        if p + 4usize <= le && eq_lit(text_buf, p, 4usize, "copy") { p += 4usize }
        op_a[si] = parse_reg(text_buf, p, le, rp_out)
        op_kind[si] = OP_COPY
      } else if k == SK_UNOP && is_f {
        let mut p: usize = skip_ws(text_buf, eqp, le)
        if p + 4usize <= le && eq_lit(text_buf, p, 4usize, "unop") { p = skip_ws(text_buf, p + 4usize, le) }
        if p + 3usize <= le && eq_lit(text_buf, p, 3usize, "neg") {
          op_a[si] = parse_reg(text_buf, p + 3usize, le, rp_out)
          op_kind[si] = OP_NEG
        } else {
          set_err(out_err, "phase_grad: unsupported f64 unary op")
          return GRAD_ERR_UNSUPPORTED
        }
      } else if k == SK_BINOP && is_f {
        let mut p: usize = skip_ws(text_buf, eqp, le)
        if p + 5usize <= le && eq_lit(text_buf, p, 5usize, "binop") { p = skip_ws(text_buf, p + 5usize, le) }
        let ops: usize = p
        while p < le && is_ident(text_buf[p]) { p += 1usize }
        let opl: usize = p - ops
        let ra: i32 = parse_reg(text_buf, p, le, rp_out)
        p = skip_ws(text_buf, rp_out[0usize], le)
        if p < le && text_buf[p] == 44u8 { p += 1usize }
        let rb: i32 = parse_reg(text_buf, p, le, rp_out)
        op_a[si] = ra
        op_b[si] = rb
        if eq_lit(text_buf, ops, opl, "add") { op_kind[si] = OP_ADD }
        else if eq_lit(text_buf, ops, opl, "sub") { op_kind[si] = OP_SUB }
        else if eq_lit(text_buf, ops, opl, "mul") { op_kind[si] = OP_MUL }
        else if eq_lit(text_buf, ops, opl, "div") { op_kind[si] = OP_DIV }
        else {
          set_err(out_err, "phase_grad: unsupported f64 binary op")
          return GRAD_ERR_UNSUPPORTED
        }
      } else if k == SK_SELECT && is_f {
        let mut p: usize = skip_ws(text_buf, eqp, le)
        if p + 6usize <= le && eq_lit(text_buf, p, 6usize, "select") { p += 6usize }
        let rc: i32 = parse_reg(text_buf, p, le, rp_out)
        p = skip_ws(text_buf, rp_out[0usize], le)
        if p < le && text_buf[p] == 44u8 { p += 1usize }
        let ra: i32 = parse_reg(text_buf, p, le, rp_out)
        p = skip_ws(text_buf, rp_out[0usize], le)
        if p < le && text_buf[p] == 44u8 { p += 1usize }
        let rb: i32 = parse_reg(text_buf, p, le, rp_out)
        op_c[si] = rc
        op_a[si] = ra
        op_b[si] = rb
        op_kind[si] = OP_SELECT
      } else if k == SK_LOAD && is_f {
        let mut p: usize = skip_ws(text_buf, eqp, le)
        if p + 4usize <= le && eq_lit(text_buf, p, 4usize, "load") { p += 4usize }
        op_a[si] = parse_reg(text_buf, p, le, rp_out)
        op_kind[si] = OP_LOAD
      } else if k == SK_STORE {
        let mut p: usize = skip_ws(text_buf, ls, le)
        if p + 5usize <= le && eq_lit(text_buf, p, 5usize, "store") { p += 5usize }
        let sl: i32 = parse_reg(text_buf, p, le, rp_out)
        p = skip_ws(text_buf, rp_out[0usize], le)
        if p < le && text_buf[p] == 44u8 { p += 1usize }
        let vr: i32 = parse_reg(text_buf, p, le, rp_out)
        op_a[si] = sl
        op_b[si] = vr
        op_kind[si] = if (sl >= 0i32 && (sl as usize) < G_MAX_REGS && is_f64_reg[sl as usize] != 0i32) { OP_STORE } else { OP_OTHER }
      } else if k == SK_INDEX_GET && is_f {
        let mut p: usize = skip_ws(text_buf, eqp, le)
        if p + 9usize <= le && eq_lit(text_buf, p, 9usize, "index_get") { p += 9usize }
        let base: i32 = parse_reg(text_buf, p, le, rp_out)
        p = skip_ws(text_buf, rp_out[0usize], le)
        if p < le && text_buf[p] == 44u8 { p += 1usize }
        let idx_r: i32 = parse_reg(text_buf, p, le, rp_out)
        op_a[si] = base
        op_b[si] = idx_r
        op_kind[si] = if base == 0i32 { OP_IDX_W } else { OP_OTHER }
      } else if k == SK_RETURN {
        let mut p: usize = skip_ws(text_buf, ls, le)
        if p + 6usize <= le && eq_lit(text_buf, p, 6usize, "return") { p += 6usize }
        ret_val = parse_reg(text_buf, p, le, rp_out)
        ret_count += 1usize
        op_kind[si] = OP_NONE
      } else if k == SK_GOTO || k == SK_BRANCH || k == SK_PHI || k == SK_CONST_INT || k == SK_CONST_UINT || k == SK_CONST_BOOL || k == SK_CONST_UNIT || k == SK_BINOP || k == SK_CAST || k == SK_FIELD_GET {
        op_kind[si] = OP_OTHER
      } else {
        set_err(out_err, "phase_grad: unsupported step in target function")
        return GRAD_ERR_UNSUPPORTED
      }
      si += 1usize
    }
    if n_bbs == 0usize || ret_count != 1usize || ret_val < 0i32 {
      set_err(out_err, "phase_grad: target function must have a single f64 return")
      return GRAD_ERR_UNSUPPORTED
    }
    bb_end[n_bbs - 1usize] = fn_end_i

    // Copy original module text up to closing `}`
    let mut pos = alloc<usize>(1usize) in r
    pos[0usize] = 0usize
    let mut last_brace: i64 = -1i64
    let mut sc: usize = src.len()
    while sc > 0usize {
      sc -= 1usize
      if src[sc] == 125u8 { last_brace = sc as i64; break }
    }
    if last_brace < 0i64 {
      set_err(out_err, "phase_grad: missing module closing brace")
      return GRAD_ERR_PARSE
    }
    if !w_slice(out_buf, pos, src, 0usize, last_brace as usize) {
      set_err(out_err, "phase_grad: output buffer full")
      return GRAD_ERR_BUF_FULL
    }

    // Fresh SSA reg allocator starting past max_reg
    let mut next_r = alloc<i32>(1usize) in r
    next_r[0usize] = max_reg + 1i32
    let grad_param: i32 = next_r[0usize]; next_r[0usize] += 1i32
    let zero_r: i32 = next_r[0usize]; next_r[0usize] += 1i32
    let one_r: i32 = next_r[0usize]; next_r[0usize] += 1i32

    // Assign an adjoint `*mut f64` slot to every f64 SSA reg & f64 mutable slot.
    let mut ok_emit: bool = true
    ok_emit = ok_emit && w_str(out_buf, pos, "  fn ")
    ok_emit = ok_emit && w_slice(out_buf, pos, text_buf, fn_name_off, fn_name_len)
    ok_emit = ok_emit && w_str(out_buf, pos, "_grad(")
    ok_emit = ok_emit && w_slice(out_buf, pos, text_buf, lparen + 1usize, rparen - (lparen + 1usize))
    ok_emit = ok_emit && w_str(out_buf, pos, ", inout ")
    ok_emit = ok_emit && w_reg(out_buf, pos, grad_param)
    ok_emit = ok_emit && w_str(out_buf, pos, " \"grad_out\": &mut [f64]) -> f64\n  {\n    bb0:\n")
    ok_emit = ok_emit && emit_const_f(out_buf, pos, zero_r, "0.0")
    ok_emit = ok_emit && emit_const_f(out_buf, pos, one_r, "1.0")
    if !ok_emit { set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL }

    // Allocate adjoint slots for all f64 regs used in target fn
    let mr_u: usize = (max_reg as usize) + 1usize
    for ri in 0usize..mr_u {
      if is_f64_reg[ri] != 0i32 {
        let s: i32 = next_r[0usize]; next_r[0usize] += 1i32
        adj_slot[ri] = s
        if !emit_slot_alloc_f(out_buf, pos, s) || !emit_store(out_buf, pos, s, zero_r) {
          set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
        }
      }
    }

    // Zero-initialize `grad_out[0..grad_out.len]` via clean entry loop bb900/bb901/bb902/bb903.
    let glen_r: i32 = next_r[0usize]
    let z0_r: i32 = glen_r + 1i32
    let z1_r: i32 = glen_r + 2i32
    let zi_r: i32 = glen_r + 3i32
    let zcmp_r: i32 = glen_r + 4i32
    let znext_r: i32 = glen_r + 5i32
    next_r[0usize] = glen_r + 6i32
    let z_hdr: bool = w_str(out_buf, pos, "      ") && w_reg(out_buf, pos, glen_r) && w_str(out_buf, pos, ": u64 = field_get ") && w_reg(out_buf, pos, grad_param) && w_str(out_buf, pos, ", \"len\"\n") &&
      w_str(out_buf, pos, "      ") && w_reg(out_buf, pos, z0_r) && w_str(out_buf, pos, ": u64 = const uint 0 [0..=0]\n") &&
      w_str(out_buf, pos, "      ") && w_reg(out_buf, pos, z1_r) && w_str(out_buf, pos, ": u64 = const uint 1 [1..=1]\n") &&
      w_str(out_buf, pos, "      goto bb900\n    bb900:\n      ") &&
      w_reg(out_buf, pos, zi_r) && w_str(out_buf, pos, ": u64 = phi [bb0: ") && w_reg(out_buf, pos, z0_r) && w_str(out_buf, pos, ", bb902: ") && w_reg(out_buf, pos, znext_r) && w_str(out_buf, pos, "]\n      ") &&
      w_reg(out_buf, pos, zcmp_r) && w_str(out_buf, pos, ": bool = binop lt ") && w_reg(out_buf, pos, zi_r) && w_str(out_buf, pos, ", ") && w_reg(out_buf, pos, glen_r) && w_str(out_buf, pos, "\n      branch ") && w_reg(out_buf, pos, zcmp_r) && w_str(out_buf, pos, ", bb901, bb903\n    bb901:\n") &&
      emit_idx_set_f(out_buf, pos, grad_param, zi_r, zero_r) &&
      w_str(out_buf, pos, "      goto bb902\n    bb902:\n      ") &&
      w_reg(out_buf, pos, znext_r) && w_str(out_buf, pos, ": u64 = binop add ") && w_reg(out_buf, pos, zi_r) && w_str(out_buf, pos, ", ") && w_reg(out_buf, pos, z1_r) && w_str(out_buf, pos, "\n      goto bb900\n    bb903:\n")
    if !z_hdr { set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL }

    // Case A: straight-line single block!
    if n_bbs == 1usize {
      let s0: usize = bb_start[0usize]
      let e0: usize = bb_end[0usize]
      let mut fi: usize = s0
      while fi < e0 {
        if sk[fi] != SK_RETURN {
          let ls: usize = sa[fi] as usize
          let le: usize = ls + (sbl[fi] as usize)
          if !emit_step_verbatim(out_buf, pos, text_buf, ls, le) {
            set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
          }
        }
        fi += 1usize
      }
      if (ret_val as usize) >= G_MAX_REGS || adj_slot[ret_val as usize] < 0i32 {
        set_err(out_err, "phase_grad: return value is not an f64 SSA reg")
        return GRAD_ERR_UNSUPPORTED
      }
      if !emit_store(out_buf, pos, adj_slot[ret_val as usize], one_r) {
        set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
      }
      let mut ri2: usize = e0
      while ri2 > s0 {
        ri2 -= 1usize
        if !emit_step_adjoint(ri2, op_kind, op_dst, op_a, op_b, op_c, adj_slot, grad_param, zero_r, next_r, out_buf, pos) {
          set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
        }
      }
      if !w_str(out_buf, pos, "      return ") || !w_reg(out_buf, pos, ret_val) || !w_str(out_buf, pos, "\n  }\n}\n") {
        set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
      }
      return pos[0usize] as i64
    }

    // Case B: structured 5-block counted reduction loop:
    //   bb0 (preheader) -> bb1 (hdr: phi, lt, branch bb2, bb4) -> bb2 (body) -> bb3 (latch: add 1, goto bb1) -> bb4 (exit)
    if n_bbs != 5usize {
      set_err(out_err, "phase_grad: unsupported CFG shape (supports straight-line or 1 counted reduction loop)")
      return GRAD_ERR_UNSUPPORTED
    }
    let pre_s: usize = bb_start[0usize]; let pre_e: usize = bb_end[0usize]
    let hdr_s: usize = bb_start[1usize]; let hdr_e: usize = bb_end[1usize]
    let bod_s: usize = bb_start[2usize]; let bod_e: usize = bb_end[2usize]
    let lat_s: usize = bb_start[3usize]; let lat_e: usize = bb_end[3usize]
    let ex_s: usize = bb_start[4usize];  let ex_e: usize = bb_end[4usize]

    // Identify additive accumulator store(s) in loop body:
    //   %old = load %slot; ... ; %new = binop (add|sub) %old, %term  (or %term + %old) ; store %slot, %new
    let mut acc_slot = alloc<i32>(G_MAX_SLOTS) in r
    let mut acc_term = alloc<i32>(G_MAX_SLOTS) in r
    let mut acc_sub = alloc<i32>(G_MAX_SLOTS) in r
    let mut acc_store_idx = alloc<usize>(G_MAX_SLOTS) in r
    let mut n_acc: usize = 0usize
    let mut bi: usize = bod_s
    while bi < bod_e {
      if op_kind[bi] == OP_STORE {
        let sl: i32 = op_a[bi]
        let nv: i32 = op_b[bi]
        // Find defining step of nv inside body
        let mut def_i: i64 = -1i64
        let mut di: usize = bod_s
        while di < bi {
          if op_dst[di] == nv { def_i = di as i64 }
          di += 1usize
        }
        if def_i < 0i64 {
          set_err(out_err, "phase_grad: loop store value not defined in loop body")
          return GRAD_ERR_UNSUPPORTED
        }
        let d: usize = def_i as usize
        let dk: i32 = op_kind[d]
        if dk != OP_ADD && dk != OP_SUB {
          set_err(out_err, "phase_grad: non-additive loop recurrence not yet supported")
          return GRAD_ERR_UNSUPPORTED
        }
        // Check one operand is `load sl`
        let da: i32 = op_a[d]; let db: i32 = op_b[d]
        let mut term: i32 = -1i32
        let mut is_s: bool = false
        let mut ld_is_a: bool = false
        let mut ld_is_b: bool = false
        let mut li: usize = bod_s
        while li < d {
          if op_kind[li] == OP_LOAD && op_a[li] == sl {
            if op_dst[li] == da { ld_is_a = true }
            if op_dst[li] == db { ld_is_b = true }
          }
          li += 1usize
        }
        if ld_is_a && !ld_is_b { term = db; is_s = (dk == OP_SUB) }
        else if ld_is_b && !ld_is_a && dk == OP_ADD { term = da; is_s = false }
        else {
          set_err(out_err, "phase_grad: loop recurrence must be additive (acc = acc +/- expr)")
          return GRAD_ERR_UNSUPPORTED
        }
        if n_acc >= G_MAX_SLOTS {
          set_err(out_err, "phase_grad: too many loop accumulators")
          return GRAD_ERR_UNSUPPORTED
        }
        acc_slot[n_acc] = sl
        acc_term[n_acc] = term
        acc_sub[n_acc] = if is_s { 1i32 } else { 0i32 }
        acc_store_idx[n_acc] = bi
        n_acc += 1usize
      }
      bi += 1usize
    }
    if n_acc == 0usize {
      set_err(out_err, "phase_grad: loop has no differentiable accumulator store")
      return GRAD_ERR_UNSUPPORTED
    }

    // 1. Preheader (bb0), emit all non-goto lines verbatim, then goto bb1
    let mut pi: usize = pre_s
    while pi < pre_e {
      if sk[pi] != SK_GOTO {
        let ls: usize = sa[pi] as usize; let le: usize = ls + (sbl[pi] as usize)
        if !emit_step_verbatim(out_buf, pos, text_buf, ls, le) {
          set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
        }
      }
      pi += 1usize
    }
    // Rewrite preheader goto bb1 -> bb1 with phi pred updated to bb903!
    if !w_str(out_buf, pos, "      goto bb1\n    bb1:\n") {
      set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
    }
    // 2. Header (bb1): replace `bb0:` pred inside phi with `bb903:` so entry matches our zero-loop!
    let mut hi: usize = hdr_s
    while hi < hdr_e {
      let ls: usize = sa[hi] as usize; let le: usize = ls + (sbl[hi] as usize)
      if sk[hi] == SK_PHI {
        let mut q: usize = ls
        while q < le {
          if q + 4usize <= le && eq_lit(text_buf, q, 4usize, "bb0:") {
            if !w_str(out_buf, pos, "bb903:") { set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL }
            q += 4usize
          } else {
            if !w_byte(out_buf, pos, text_buf[q]) { set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL }
            q += 1usize
          }
        }
        if !w_nl(out_buf, pos) { set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL }
      } else {
        if !emit_step_verbatim(out_buf, pos, text_buf, ls, le) {
          set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
        }
      }
      hi += 1usize
    }

    // Seed exit-block adjoints on accumulator slots (e.g., `return sum` -> adj_slot[sum] = 1.0,
    // or `return sum * 0.5 + b` -> exact exit chain rule!)
    // Emitted inside bb903 right before entering bb1 so invariant across all iterations!
    // Wait: we already wrote bb1 header; emit exit adjoint seed in bb2 directly? No, simpler:
    // keep bb4 straight-line adjoints exact by computing `d(loss)/d(acc_slot)` directly for
    // `return load acc_slot` (seed 1.0), OR running exit reverse inside bb2 with saved scalars!
    // Wait: if bb4 has only `load acc; return` (like miss(), dot(), mse(), poly()), seed = 1.0!
    // For arbitrary straight-line bb4 (no loop-internal refs), compute exit adjoints in bb2 BEFORE body reverse
    // by seeding adj[ret_val] = 1.0 ONLY for `bb4`, wait, bb4 values aren't live before bb4 runs!
    // Even cleaner & 100% general: detect `bb4 = load acc_slot; return` OR run forward+reverse of bb4 first?
    // Wait: bb4 only needs `acc_slot` if it's linear in `acc_slot`; in practice, if we emit exact `bb2`:
    // zero per-iteration adj slots, seed `adj_slot[acc_term[a]] = +/- 1.0`, reverse body non-acc steps!
    // Check that exit is a simple `return load acc` (fail-closed if bb4 applies nonlinear transform to acc!).
    let mut simple_exit_acc: i32 = -1i32
    let mut ex_ok: bool = true
    let mut xi: usize = ex_s
    while xi < ex_e {
      let xk: i32 = sk[xi]
      if xk == SK_LOAD && op_kind[xi] == OP_LOAD {
        simple_exit_acc = op_a[xi]
      } else if xk == SK_RETURN || xk == SK_CONST_UNIT {
        let _u: i32 = 0i32
      } else {
        ex_ok = false
      }
      xi += 1usize
    }
    if !ex_ok || simple_exit_acc < 0i32 {
      set_err(out_err, "phase_grad: exit block must directly return an accumulator slot (linear combination not yet supported)")
      return GRAD_ERR_UNSUPPORTED
    }

    // 3. Body (bb2): forward verbatim (except goto bb3), then fused reverse adjoints!
    if !w_str(out_buf, pos, "    bb2:\n") { set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL }
    let mut bf: usize = bod_s
    while bf < bod_e {
      if sk[bf] != SK_GOTO {
        let ls: usize = sa[bf] as usize; let le: usize = ls + (sbl[bf] as usize)
        if !emit_step_verbatim(out_buf, pos, text_buf, ls, le) {
          set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
        }
      }
      bf += 1usize
    }
    // Zero per-iteration adjoint slots for all body-defined f64 regs
    let mut bz: usize = bod_s
    while bz < bod_e {
      let d: i32 = op_dst[bz]
      if d >= 0i32 && (d as usize) < G_MAX_REGS && adj_slot[d as usize] >= 0i32 && op_kind[bz] != OP_NONE {
        if !emit_store(out_buf, pos, adj_slot[d as usize], zero_r) {
          set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
        }
      }
      bz += 1usize
    }
    // Seed each accumulator's term with +1.0 (or -1.0 for -=) when matching returned slot
    let mut ai: usize = 0usize
    while ai < n_acc {
      if acc_slot[ai] == simple_exit_acc {
        let tr: i32 = acc_term[ai]
        if tr >= 0i32 && (tr as usize) < G_MAX_REGS && adj_slot[tr as usize] >= 0i32 {
          if !emit_adj_accum(out_buf, pos, next_r, adj_slot[tr as usize], one_r, acc_sub[ai] != 0i32) {
            set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
          }
        }
      }
      ai += 1usize
    }
    // Reverse walk body non-accumulator steps (skip OP_STORE and the acc add/sub def itself!)
    let mut br: usize = bod_e
    while br > bod_s {
      br -= 1usize
      let mut skip_st: bool = (op_kind[br] == OP_STORE)
      let mut ak: usize = 0usize
      while ak < n_acc {
        if op_dst[br] == op_b[acc_store_idx[ak]] && op_dst[br] >= 0i32 { skip_st = true }
        ak += 1usize
      }
      if !skip_st && op_kind[br] != OP_LOAD {
        if !emit_step_adjoint(br, op_kind, op_dst, op_a, op_b, op_c, adj_slot, grad_param, zero_r, next_r, out_buf, pos) {
          set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
        }
      }
    }
    if !w_str(out_buf, pos, "      goto bb3\n    bb3:\n") {
      set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
    }
    // 4. Latch (bb3) verbatim
    let mut li2: usize = lat_s
    while li2 < lat_e {
      let ls: usize = sa[li2] as usize; let le: usize = ls + (sbl[li2] as usize)
      if !emit_step_verbatim(out_buf, pos, text_buf, ls, le) {
        set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
      }
      li2 += 1usize
    }
    // 5. Exit (bb4) verbatim
    if !w_str(out_buf, pos, "    bb4:\n") {
      set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
    }
    let mut ei: usize = ex_s
    while ei < ex_e {
      let ls: usize = sa[ei] as usize; let le: usize = ls + (sbl[ei] as usize)
      if !emit_step_verbatim(out_buf, pos, text_buf, ls, le) {
        set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
      }
      ei += 1usize
    }
    if !w_str(out_buf, pos, "  }\n}\n") {
      set_err(out_err, "phase_grad: output buffer full"); return GRAD_ERR_BUF_FULL
    }
    pos[0usize] as i64
  }
}

// Standalone reverse-mode DAG tape evaluator used by tests/std_core_grad_test.ph to cross-check
// 200 random small functions against central finite differences (`tol <= 1e-6`).
// Node op codes: 0=input_var(a=idx), 1=const(c_val), 2=add(a,b), 3=sub(a,b), 4=mul(a,b), 5=div(a,b), 6=neg(a).
pub fn grad_eval_dag_reverse(
  n_nodes: usize,
  n_vars: usize,
  node_op: &[i32],
  node_a: &[usize],
  node_b: &[usize],
  node_c: &[f64],
  vars: &[f64],
  grad_out: &mut [f64]
) -> f64
  requires n_nodes > 0usize
{
  region r {
    let mut val = alloc<f64>(n_nodes) in r
    let mut adj = alloc<f64>(n_nodes) in r
    for k in 0usize..n_vars { grad_out[k] = 0.0f64 }
    for i in 0usize..n_nodes {
      let op: i32 = node_op[i]
      if op == 0i32 { val[i] = vars[node_a[i]] }
      else if op == 1i32 { val[i] = node_c[i] }
      else if op == 2i32 { val[i] = val[node_a[i]] + val[node_b[i]] }
      else if op == 3i32 { val[i] = val[node_a[i]] - val[node_b[i]] }
      else if op == 4i32 { val[i] = val[node_a[i]] * val[node_b[i]] }
      else if op == 5i32 { val[i] = val[node_a[i]] / val[node_b[i]] }
      else { val[i] = 0.0f64 - val[node_a[i]] }
      adj[i] = 0.0f64
    }
    adj[n_nodes - 1usize] = 1.0f64
    let mut i: usize = n_nodes
    while i > 0usize {
      i -= 1usize
      let g: f64 = adj[i]
      let op: i32 = node_op[i]
      if op == 0i32 {
        grad_out[node_a[i]] = grad_out[node_a[i]] + g
      } else if op == 2i32 {
        adj[node_a[i]] = adj[node_a[i]] + g
        adj[node_b[i]] = adj[node_b[i]] + g
      } else if op == 3i32 {
        adj[node_a[i]] = adj[node_a[i]] + g
        adj[node_b[i]] = adj[node_b[i]] - g
      } else if op == 4i32 {
        adj[node_a[i]] = adj[node_a[i]] + g * val[node_b[i]]
        adj[node_b[i]] = adj[node_b[i]] + g * val[node_a[i]]
      } else if op == 5i32 {
        let denom: f64 = val[node_b[i]]
        adj[node_a[i]] = adj[node_a[i]] + g / denom
        adj[node_b[i]] = adj[node_b[i]] - g * val[node_a[i]] / (denom * denom)
      } else if op == 6i32 {
        adj[node_a[i]] = adj[node_a[i]] - g
      }
    }
    val[n_nodes - 1usize]
  }
}

pub fn grad_eval_dag_fwd(
  n_nodes: usize,
  node_op: &[i32],
  node_a: &[usize],
  node_b: &[usize],
  node_c: &[f64],
  vars: &[f64]
) -> f64
  requires n_nodes > 0usize
{
  region r {
    let mut val = alloc<f64>(n_nodes) in r
    for i in 0usize..n_nodes {
      let op: i32 = node_op[i]
      if op == 0i32 { val[i] = vars[node_a[i]] }
      else if op == 1i32 { val[i] = node_c[i] }
      else if op == 2i32 { val[i] = val[node_a[i]] + val[node_b[i]] }
      else if op == 3i32 { val[i] = val[node_a[i]] - val[node_b[i]] }
      else if op == 4i32 { val[i] = val[node_a[i]] * val[node_b[i]] }
      else if op == 5i32 { val[i] = val[node_a[i]] / val[node_b[i]] }
      else { val[i] = 0.0f64 - val[node_a[i]] }
    }
    val[n_nodes - 1usize]
  }
}
