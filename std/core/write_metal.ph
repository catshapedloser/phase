// std/core/write_metal.ph: Pure safe Phase MIR -> Metal Shading Language (.metal)
// and shared MIR -> shader dialect lowering (0 = MSL, 1 = WGSL).
// Zero unsafe, zero extern "C", zero raw pointers, zero kernel-specific hacks.
// Built directly on std::core::steps::parse_steps.
//
// Intentional target-lowering special cases (3 total):
//   1. `field_get %p, "len"` maps to the dispatched kernel bound `_len`.
//   2. WGSL shift right-hand operands (`shl`/`shr`) wrap in `u32(...)` per WGSL spec.
//   3. Direct `#gpu` single `for i in 0..len` loops lower to thread-grid `_gid`
//      alongside standard `par_for %lo..%hi callee(...)` kernels.

use std::core::steps::{
  ST_OK, steps_err_msg, parse_steps,
  SK_FN_ATTR, SK_FN_SIG, SK_CLOSE_BRACE, SK_BLOCK_HDR,
  SK_CONST_UNIT, SK_CONST_BOOL, SK_CONST_INT, SK_CONST_UINT, SK_CONST_FLOAT,
  SK_CONST_CHAR, SK_CONST_STR, SK_COPY, SK_PHI, SK_SELECT,
  SK_BINOP, SK_UNOP, SK_CAST, SK_FIELD_GET, SK_INDEX_GET, SK_INDEX_SET,
  SK_CALL, SK_PAR_FOR, SK_GOTO, SK_BRANCH, SK_RETURN,
  SK_SLOT_ALLOC, SK_LOAD, SK_STORE, SK_MAKE_AGG, SK_REGION_ENTER,
  SK_REGION_EXIT, SK_REGION_ALLOC, SK_TRAP, SK_UNREACHABLE, SK_INTRINSIC
};

const CW_MAX_TEXT: usize = 1048576usize
const CW_MAX_TYPES: usize = 16384usize
const CW_MAX_STEPS: usize = 32768usize
const CW_MAX_FNS: usize = 512usize
const CW_MAX_PARAMS: usize = 16usize
const CW_MAX_HELPERS: usize = 32usize
const CW_MAX_VARS: usize = 1024usize
const CW_MAX_PHIS: usize = 256usize

const CW_DL_MSL: i32 = 0i32
const CW_DL_WGSL: i32 = 1i32

// Scalar / buffer type tags
const CT_ERR: i32 = 0i32
const CT_UNIT: i32 = 1i32
const CT_BOOL: i32 = 2i32
const CT_I32: i32 = 3i32
const CT_U32: i32 = 4i32
const CT_I64: i32 = 5i32
const CT_U64: i32 = 6i32
const CT_F16: i32 = 7i32
const CT_F32: i32 = 8i32
const CT_F64: i32 = 9i32
const CT_SLICE_IMM: i32 = 10i32
const CT_SLICE_MUT: i32 = 11i32

fn cw_is_digit(b: u8) -> bool { b >= 48u8 && b <= 57u8 }
fn cw_is_ws(b: u8) -> bool { b == 32u8 || b == 9u8 }
fn cw_is_ident(b: u8) -> bool {
  (b >= 97u8 && b <= 122u8) || (b >= 65u8 && b <= 90u8) || cw_is_digit(b) || b == 95u8
}

fn cw_skip_ws(s: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && cw_is_ws(s[p]) { p += 1usize }
  p
}

fn cw_match_lit(s: &[u8], off: usize, end: usize, lit: str) -> bool {
  let n: usize = lit.len()
  if off + n > end { return false }
  let mut i: usize = 0usize
  while i < n {
    if s[off + i] != str_byte(lit, i) { return false }
    i += 1usize
  }
  true
}

fn cw_contains_lit(s: &[u8], off: usize, end: usize, lit: str) -> bool {
  let n: usize = lit.len()
  if n == 0usize || off + n > end { return false }
  let mut p: usize = off
  while p + n <= end {
    if cw_match_lit(s, p, end, lit) { return true }
    p += 1usize
  }
  false
}

fn cw_eq_lit(s: &[u8], off: usize, end: usize, lit: str) -> bool {
  end - off == lit.len() && cw_match_lit(s, off, end, lit)
}

fn cw_eq_slice(a: &[u8], a0: usize, a1: usize, b: &[u8], b0: usize, b1: usize) -> bool {
  let n: usize = a1 - a0
  if n != b1 - b0 { return false }
  let mut i: usize = 0usize
  while i < n {
    if a[a0 + i] != b[b0 + i] { return false }
    i += 1usize
  }
  true
}

// pos[0] = write cursor, pos[1] = overflow flag (1 if any write truncated)
fn cw_put_byte(out: &mut [u8], pos: &mut [usize], b: u8) -> bool {
  let p: usize = pos[0usize]
  if p >= out.len {
    pos[1usize] = 1usize
    return false
  }
  out[p] = b
  pos[0usize] = p + 1usize
  true
}

fn cw_put_str(out: &mut [u8], pos: &mut [usize], lit: str) -> bool {
  let n: usize = lit.len()
  let p: usize = pos[0usize]
  if p + n > out.len {
    pos[1usize] = 1usize
    return false
  }
  let mut i: usize = 0usize
  while i < n {
    out[p + i] = str_byte(lit, i)
    i += 1usize
  }
  pos[0usize] = p + n
  true
}

fn cw_put_range(out: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, end: usize) -> bool {
  let n: usize = end - off
  let p: usize = pos[0usize]
  if p + n > out.len {
    pos[1usize] = 1usize
    return false
  }
  let mut i: usize = 0usize
  while i < n {
    out[p + i] = src[off + i]
    i += 1usize
  }
  pos[0usize] = p + n
  true
}

fn cw_put_i64(out: &mut [u8], pos: &mut [usize], v: i64) -> bool {
  if v == 0i64 { return cw_put_byte(out, pos, 48u8) }
  let mut n: u64 = 0u64
  if v < 0i64 {
    if !cw_put_byte(out, pos, 45u8) { return false }
    if v == (-9223372036854775807i64 - 1i64) {
      n = 9223372036854775808u64
    } else {
      n = (0i64 - v) as u64
    }
  } else {
    n = v as u64
  }
  let mut tmp: [u8; 24] = [0u8; 24]
  let mut k: usize = 0usize
  while n > 0u64 {
    tmp[k] = (48u64 + (n % 10u64)) as u8
    n = n / 10u64
    k += 1usize
  }
  while k > 0usize {
    k -= 1usize
    if !cw_put_byte(out, pos, tmp[k]) { return false }
  }
  true
}

fn cw_set_err(err_buf: &mut [u8], msg: str) -> i64 {
  let mut ep: [usize; 2] = [0usize; 2]
  let _ = cw_put_str(err_buf, &mut ep, msg)
  -1i64
}

fn cw_set_err_line(err_buf: &mut [u8], msg: str, line_no: i64) -> i64 {
  let mut ep: [usize; 2] = [0usize; 2]
  let _ = cw_put_str(err_buf, &mut ep, msg)
  let _ = cw_put_str(err_buf, &mut ep, " (step line ")
  let _ = cw_put_i64(err_buf, &mut ep, line_no)
  let _ = cw_put_str(err_buf, &mut ep, ")")
  -1i64
}

fn cw_parse_uint(s: &[u8], off: usize, end: usize) -> i32 {
  if off >= end { return -1i32 }
  let mut p: usize = off
  let mut acc: i64 = 0i64
  while p < end && cw_is_digit(s[p]) {
    let d: i64 = (s[p] - 48u8) as i64
    if acc > 200000000i64 { return -1i32 }
    acc = acc * 10i64 + d
    p += 1usize
  }
  if p == off { return -1i32 }
  acc as i32
}

fn cw_is_scalar_ty(tag: i32) -> bool {
  tag >= CT_BOOL && tag <= CT_F64
}

fn cw_parse_type(s: &[u8], off: usize, end: usize, elem_out: &mut [i32]) -> i32 {
  let a: usize = cw_skip_ws(s, off, end)
  let mut b: usize = end
  while b > a && cw_is_ws(s[b - 1usize]) { b -= 1usize }
  if a >= b { return CT_ERR }
  elem_out[0usize] = CT_ERR
  if cw_match_lit(s, a, b, "&mut [") && s[b - 1usize] == 93u8 {
    let e: i32 = cw_parse_type(s, a + 6usize, b - 1usize, elem_out)
    if e == CT_ERR || e >= CT_SLICE_IMM { return CT_ERR }
    elem_out[0usize] = e
    return CT_SLICE_MUT
  }
  if cw_match_lit(s, a, b, "&[") && s[b - 1usize] == 93u8 {
    let e: i32 = cw_parse_type(s, a + 2usize, b - 1usize, elem_out)
    if e == CT_ERR || e >= CT_SLICE_IMM { return CT_ERR }
    elem_out[0usize] = e
    return CT_SLICE_IMM
  }
  if cw_eq_lit(s, a, b, "()") { return CT_UNIT }
  if cw_eq_lit(s, a, b, "bool") { return CT_BOOL }
  if cw_eq_lit(s, a, b, "i32") { return CT_I32 }
  if cw_eq_lit(s, a, b, "u32") { return CT_U32 }
  if cw_eq_lit(s, a, b, "i64") { return CT_I64 }
  if cw_eq_lit(s, a, b, "u64") { return CT_U64 }
  if cw_eq_lit(s, a, b, "f16") { return CT_F16 }
  if cw_eq_lit(s, a, b, "f32") { return CT_F32 }
  if cw_eq_lit(s, a, b, "f64") { return CT_F64 }
  CT_ERR
}

fn cw_wgsl_type_ok(tag: i32, elem: i32, is_buf: bool) -> bool {
  let t: i32 = if is_buf { elem } else { tag }
  if t == CT_F64 { return false }
  if is_buf && (t == CT_I64 || t == CT_U64) { return false }
  t != CT_ERR
}

fn cw_put_type(out: &mut [u8], pos: &mut [usize], tag: i32, dialect: i32) -> bool {
  if dialect == CW_DL_MSL {
    if tag == CT_UNIT { return cw_put_str(out, pos, "void") }
    if tag == CT_BOOL { return cw_put_str(out, pos, "bool") }
    if tag == CT_I32 { return cw_put_str(out, pos, "int") }
    if tag == CT_U32 { return cw_put_str(out, pos, "uint") }
    if tag == CT_I64 { return cw_put_str(out, pos, "long") }
    if tag == CT_U64 { return cw_put_str(out, pos, "ulong") }
    if tag == CT_F16 { return cw_put_str(out, pos, "half") }
    if tag == CT_F32 { return cw_put_str(out, pos, "float") }
    return false
  }
  if tag == CT_BOOL { return cw_put_str(out, pos, "bool") }
  if tag == CT_I32 { return cw_put_str(out, pos, "i32") }
  if tag == CT_U32 { return cw_put_str(out, pos, "u32") }
  if tag == CT_I64 { return cw_put_str(out, pos, "i32") }
  if tag == CT_U64 { return cw_put_str(out, pos, "u32") }
  if tag == CT_F16 { return cw_put_str(out, pos, "f16") }
  if tag == CT_F32 { return cw_put_str(out, pos, "f32") }
  false
}

fn cw_put_zero(out: &mut [u8], pos: &mut [usize], tag: i32, dialect: i32) -> bool {
  if tag == CT_BOOL { return cw_put_str(out, pos, "false") }
  if tag == CT_F16 { return cw_put_str(out, pos, if dialect == CW_DL_MSL { "half(0.0)" } else { "f16(0.0)" }) }
  if tag == CT_F32 { return cw_put_str(out, pos, "0.0f") }
  if tag == CT_I32 || tag == CT_I64 { return cw_put_str(out, pos, "0") }
  if tag == CT_U32 || tag == CT_U64 { return cw_put_str(out, pos, "0u") }
  false
}

fn cw_put_val(
  out: &mut [u8], pos: &mut [usize],
  id: i32,
  var_is_gid: &[i32],
  var_is_param: &[i32],
  param_name_off: &[i32], param_name_len: &[i32],
  text_buf: &[u8]
) -> bool {
  if id >= 0i32 && (id as usize) < var_is_gid.len && var_is_gid[id as usize] != 0i32 {
    return cw_put_str(out, pos, "_gid")
  }
  if id >= 0i32 && (id as usize) < var_is_param.len && var_is_param[id as usize] >= 0i32 {
    let pi: usize = var_is_param[id as usize] as usize
    let no: usize = param_name_off[pi] as usize
    let nl: usize = param_name_len[pi] as usize
    return cw_put_range(out, pos, text_buf, no, no + nl)
  }
  cw_put_byte(out, pos, 118u8) && cw_put_i64(out, pos, id as i64)
}

fn cw_find_after_eq(s: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && s[p] != 61u8 { p += 1usize }
  if p >= end { return end }
  cw_skip_ws(s, p + 1usize, end)
}

fn cw_strip_note(s: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end {
    if s[p] == 64u8 {
      let mut q: usize = p
      while q > off && cw_is_ws(s[q - 1usize]) { q -= 1usize }
      return q
    }
    p += 1usize
  }
  let mut b: usize = end
  while b > off && cw_is_ws(s[b - 1usize]) { b -= 1usize }
  b
}

// Parse `fn NAME(let %0 "p": T, ...) -> RET` from raw step line bytes.
fn cw_parse_fn_sig(
  text_buf: &[u8], off: usize, end: usize,
  name_range: &mut [usize],
  ret_out: &mut [i32],
  p_id: &mut [i32], p_name_off: &mut [i32], p_name_len: &mut [i32],
  p_ty: &mut [i32], p_elem: &mut [i32],
  p_cnt_out: &mut [usize]
) -> bool {
  let s: usize = cw_skip_ws(text_buf, off, end)
  if !cw_match_lit(text_buf, s, end, "fn ") { return false }
  let ns: usize = cw_skip_ws(text_buf, s + 3usize, end)
  let mut ne: usize = ns
  while ne < end && cw_is_ident(text_buf[ne]) { ne += 1usize }
  if ne == ns || ne >= end || text_buf[ne] != 40u8 { return false }
  name_range[0usize] = ns
  name_range[1usize] = ne

  let mut pe: usize = ne + 1usize
  while pe < end && text_buf[pe] != 41u8 { pe += 1usize }
  if pe >= end { return false }

  let mut pc: usize = 0usize
  let mut p: usize = cw_skip_ws(text_buf, ne + 1usize, pe)
  while p < pe {
    let mut item_end: usize = p
    while item_end < pe && text_buf[item_end] != 44u8 { item_end += 1usize }
    if pc >= CW_MAX_PARAMS { return false }
    let mut q: usize = cw_skip_ws(text_buf, p, item_end)
    if cw_match_lit(text_buf, q, item_end, "inout ") { q = cw_skip_ws(text_buf, q + 6usize, item_end) }
    else if cw_match_lit(text_buf, q, item_end, "let ") { q = cw_skip_ws(text_buf, q + 4usize, item_end) }
    else if cw_match_lit(text_buf, q, item_end, "sink ") { q = cw_skip_ws(text_buf, q + 5usize, item_end) }
    if q >= item_end || text_buf[q] != 37u8 { return false }
    let id_v: i32 = cw_parse_uint(text_buf, q + 1usize, item_end)
    if id_v < 0i32 { return false }
    q += 1usize
    while q < item_end && cw_is_digit(text_buf[q]) { q += 1usize }
    q = cw_skip_ws(text_buf, q, item_end)
    let mut nm0: usize = 0usize
    let mut nm1: usize = 0usize
    if q < item_end && text_buf[q] == 34u8 {
      nm0 = q + 1usize
      let mut qe: usize = nm0
      while qe < item_end && text_buf[qe] != 34u8 { qe += 1usize }
      if qe >= item_end { return false }
      nm1 = qe
      q = cw_skip_ws(text_buf, qe + 1usize, item_end)
    }
    if q >= item_end || text_buf[q] != 58u8 { return false }
    let mut elem_tmp: [i32; 1] = [CT_ERR]
    let ty: i32 = cw_parse_type(text_buf, q + 1usize, item_end, &mut elem_tmp)
    if ty == CT_ERR { return false }
    p_id[pc] = id_v
    p_name_off[pc] = nm0 as i32
    p_name_len[pc] = (nm1 - nm0) as i32
    p_ty[pc] = ty
    p_elem[pc] = elem_tmp[0usize]
    pc += 1usize
    if item_end >= pe { break }
    p = cw_skip_ws(text_buf, item_end + 1usize, pe)
  }
  p_cnt_out[0usize] = pc

  let mut ap: usize = cw_skip_ws(text_buf, pe + 1usize, end)
  if !cw_match_lit(text_buf, ap, end, "->") { return false }
  ap = cw_skip_ws(text_buf, ap + 2usize, end)
  let mut re_tmp: [i32; 1] = [CT_ERR]
  let rt: i32 = cw_parse_type(text_buf, ap, end, &mut re_tmp)
  if rt == CT_ERR { return false }
  ret_out[0usize] = rt
  true
}

fn cw_find_fn_idx(
  text_buf: &[u8],
  fn_name_off: &[i32], fn_name_len: &[i32], fn_cnt: usize,
  q: &[u8], q0: usize, q1: usize
) -> i32 {
  let mut i: usize = 0usize
  while i < fn_cnt {
    let no: usize = fn_name_off[i] as usize
    let nl: usize = fn_name_len[i] as usize
    if cw_eq_slice(text_buf, no, no + nl, q, q0, q1) { return i as i32 }
    i += 1usize
  }
  -1i32
}

fn cw_map_binop(s: &[u8], off: usize, end: usize, out_op: &mut [u8], op_len: &mut [usize]) -> bool {
  let mut ep: [usize; 2] = [0usize; 2]
  let ok: bool =
    if cw_eq_lit(s, off, end, "add") { cw_put_str(out_op, &mut ep, "+") }
    else if cw_eq_lit(s, off, end, "sub") { cw_put_str(out_op, &mut ep, "-") }
    else if cw_eq_lit(s, off, end, "mul") { cw_put_str(out_op, &mut ep, "*") }
    else if cw_eq_lit(s, off, end, "div") { cw_put_str(out_op, &mut ep, "/") }
    else if cw_eq_lit(s, off, end, "rem") { cw_put_str(out_op, &mut ep, "%") }
    else if cw_eq_lit(s, off, end, "bitand") { cw_put_str(out_op, &mut ep, "&") }
    else if cw_eq_lit(s, off, end, "bitor") { cw_put_str(out_op, &mut ep, "|") }
    else if cw_eq_lit(s, off, end, "bitxor") { cw_put_str(out_op, &mut ep, "^") }
    else if cw_eq_lit(s, off, end, "shl") { cw_put_str(out_op, &mut ep, "<<") }
    else if cw_eq_lit(s, off, end, "shr") { cw_put_str(out_op, &mut ep, ">>") }
    else if cw_eq_lit(s, off, end, "eq") { cw_put_str(out_op, &mut ep, "==") }
    else if cw_eq_lit(s, off, end, "ne") { cw_put_str(out_op, &mut ep, "!=") }
    else if cw_eq_lit(s, off, end, "lt") { cw_put_str(out_op, &mut ep, "<") }
    else if cw_eq_lit(s, off, end, "le") { cw_put_str(out_op, &mut ep, "<=") }
    else if cw_eq_lit(s, off, end, "gt") { cw_put_str(out_op, &mut ep, ">") }
    else if cw_eq_lit(s, off, end, "ge") { cw_put_str(out_op, &mut ep, ">=") }
    else if cw_eq_lit(s, off, end, "and") { cw_put_str(out_op, &mut ep, "&&") }
    else if cw_eq_lit(s, off, end, "or") { cw_put_str(out_op, &mut ep, "||") }
    else { false }
  op_len[0usize] = ep[0usize]
  ok
}

fn cw_parse_uint_const_zero(text_buf: &[u8], ls: usize, lb: usize, target: i64) -> bool {
  let rhs: usize = cw_find_after_eq(text_buf, ls, lb)
  if !cw_match_lit(text_buf, rhs, lb, "const uint ") { return false }
  let np: usize = cw_skip_ws(text_buf, rhs + 10usize, lb)
  let v: i32 = cw_parse_uint(text_buf, np, lb)
  (v as i64) == target
}

fn cw_is_field_len(text_buf: &[u8], ls: usize, lb: usize) -> bool {
  let rhs: usize = cw_find_after_eq(text_buf, ls, lb)
  if !cw_match_lit(text_buf, rhs, lb, "field_get ") { return false }
  cw_contains_lit(text_buf, rhs + 10usize, lb, "\"len\"")
}

// Detect canonical single `for i in 0..len` loop inside a direct `#gpu` function.
// Writes info into loop_info[0..7]:
//   0: entry_bb, 1: hdr_bb, 2: body_bb, 3: step_bb, 4: exit_bb,
//   5: iv_id, 6: len_id (field_get "len" dest, or -1 if invalid)
// Returns true iff matched cleanly.
fn cw_detect_grid_loop(
  fi: usize,
  text_buf: &[u8],
  step_kind: &[i32], step_dest: &[i32], step_a: &[i32], step_b: &[i32],
  fn_start: &[usize], fn_end: &[usize],
  loop_info: &mut [i32]
) -> bool {
  let mut bb_entry: i32 = -1i32
  let mut bb_hdr: i32 = -1i32
  let mut bb_body: i32 = -1i32
  let mut bb_step: i32 = -1i32
  let mut bb_exit: i32 = -1i32
  let mut lo_id: i32 = -1i32
  let mut len_id: i32 = -1i32
  let mut iv_id: i32 = -1i32
  let mut cond_id: i32 = -1i32
  let mut next_id: i32 = -1i32
  let mut one_id: i32 = -1i32
  let mut entry_ok: bool = false
  let mut hdr_ok: bool = false
  let mut step_ok: bool = false
  let mut exit_ok: bool = false
  let mut hdr_phi_cnt: i32 = 0i32
  let mut cur_bb: i32 = -1i32
  let mut bb_stmt_cnt: i32 = 0i32
  let mut entry_goto: i32 = -1i32
  let mut entry_bad: bool = false

  // First pass: inspect entry block (first bb)
  let mut si: usize = fn_start[fi] + 1usize
  while si < fn_end[fi] {
    let sk: i32 = step_kind[si]
    let la: usize = step_a[si] as usize
    let lb: usize = cw_strip_note(text_buf, la, la + (step_b[si] as usize))
    let ls: usize = cw_skip_ws(text_buf, la, lb)
    if sk == SK_BLOCK_HDR {
      let bbi: i32 = cw_parse_uint(text_buf, ls + 2usize, lb)
      if bb_entry < 0i32 { bb_entry = bbi }
      else { break }
      cur_bb = bbi
    } else if cur_bb >= 0i32 && cur_bb == bb_entry {
      if sk == SK_CONST_UINT && cw_parse_uint_const_zero(text_buf, ls, lb, 0i64) {
        lo_id = step_dest[si]
      } else if sk == SK_FIELD_GET && cw_is_field_len(text_buf, ls, lb) {
        len_id = step_dest[si]
      } else if sk == SK_GOTO {
        entry_goto = cw_parse_uint(text_buf, cw_skip_ws(text_buf, ls + 7usize, lb), lb)
        entry_ok = (lo_id >= 0i32 && len_id >= 0i32 && entry_goto >= 0i32 && !entry_bad)
      } else if sk != SK_CLOSE_BRACE {
        entry_bad = true
      }
    }
    si += 1usize
  }
  if !entry_ok { return false }
  bb_hdr = entry_goto

  // Second pass: inspect header block
  cur_bb = -1i32
  si = fn_start[fi] + 1usize
  let mut hdr_bad: bool = false
  let mut hdr_branch: bool = false
  while si < fn_end[fi] {
    let sk: i32 = step_kind[si]
    let la: usize = step_a[si] as usize
    let lb: usize = cw_strip_note(text_buf, la, la + (step_b[si] as usize))
    let ls: usize = cw_skip_ws(text_buf, la, lb)
    if sk == SK_BLOCK_HDR {
      cur_bb = cw_parse_uint(text_buf, ls + 2usize, lb)
    } else if cur_bb == bb_hdr {
      if sk == SK_PHI {
        hdr_phi_cnt += 1i32
        iv_id = step_dest[si]
        let rhs: usize = cw_find_after_eq(text_buf, ls, lb)
        let mut p: usize = rhs
        while p < lb && text_buf[p] != 91u8 { p += 1usize }
        if p < lb { p += 1usize }
        let mut found_lo: bool = false
        let mut found_step: bool = false
        while p < lb && text_buf[p] != 93u8 {
          p = cw_skip_ws(text_buf, p, lb)
          if cw_match_lit(text_buf, p, lb, "bb") {
            let fbb: i32 = cw_parse_uint(text_buf, p + 2usize, lb)
            while p < lb && text_buf[p] != 37u8 && text_buf[p] != 93u8 { p += 1usize }
            if p < lb && text_buf[p] == 37u8 {
              let sid: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
              if fbb == bb_entry && sid == lo_id { found_lo = true }
              else if fbb != bb_entry { bb_step = fbb; next_id = sid; found_step = true }
            }
          }
          while p < lb && text_buf[p] != 44u8 && text_buf[p] != 93u8 { p += 1usize }
          if p < lb && text_buf[p] == 44u8 { p += 1usize }
        }
        if !found_lo || !found_step { hdr_bad = true }
      } else if sk == SK_BINOP {
        let rhs: usize = cw_find_after_eq(text_buf, ls, lb)
        let op0: usize = cw_skip_ws(text_buf, rhs + 5usize, lb)
        let mut op1: usize = op0
        while op1 < lb && !cw_is_ws(text_buf[op1]) { op1 += 1usize }
        if !cw_eq_lit(text_buf, op0, op1, "lt") { hdr_bad = true }
        let mut p: usize = cw_skip_ws(text_buf, op1, lb)
        let a_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = cw_skip_ws(text_buf, p + 1usize, lb)
        let b_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        if a_id == iv_id && b_id == len_id { cond_id = step_dest[si] }
        else { hdr_bad = true }
      } else if sk == SK_BRANCH {
        let mut p: usize = cw_skip_ws(text_buf, ls + 7usize, lb)
        let cid: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = cw_skip_ws(text_buf, p + 1usize, lb)
        bb_body = cw_parse_uint(text_buf, p + 2usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = cw_skip_ws(text_buf, p + 1usize, lb)
        bb_exit = cw_parse_uint(text_buf, p + 2usize, lb)
        if cid == cond_id { hdr_branch = true }
        else { hdr_bad = true }
      } else if sk != SK_CLOSE_BRACE {
        hdr_bad = true
      }
    }
    si += 1usize
  }
  hdr_ok = (hdr_phi_cnt == 1i32 && hdr_branch && !hdr_bad && bb_step >= 0i32 && bb_body >= 0i32 && bb_exit >= 0i32)
  if !hdr_ok { return false }

  // Third pass: verify step block increments iv by 1 and jumps back to header,
  // and exit block simply returns.
  cur_bb = -1i32
  si = fn_start[fi] + 1usize
  let mut step_bad: bool = false
  let mut step_goto: i32 = -1i32
  let mut step_add_ok: bool = false
  let mut exit_bad: bool = false
  let mut exit_ret: bool = false
  while si < fn_end[fi] {
    let sk: i32 = step_kind[si]
    let la: usize = step_a[si] as usize
    let lb: usize = cw_strip_note(text_buf, la, la + (step_b[si] as usize))
    let ls: usize = cw_skip_ws(text_buf, la, lb)
    if sk == SK_BLOCK_HDR {
      cur_bb = cw_parse_uint(text_buf, ls + 2usize, lb)
      bb_stmt_cnt = 0i32
    } else if cur_bb == bb_step {
      bb_stmt_cnt += 1i32
      if sk == SK_CONST_UINT && cw_parse_uint_const_zero(text_buf, ls, lb, 1i64) {
        one_id = step_dest[si]
      } else if sk == SK_BINOP && step_dest[si] == next_id {
        let rhs: usize = cw_find_after_eq(text_buf, ls, lb)
        let op0: usize = cw_skip_ws(text_buf, rhs + 5usize, lb)
        let mut op1: usize = op0
        while op1 < lb && !cw_is_ws(text_buf[op1]) { op1 += 1usize }
        let mut p: usize = cw_skip_ws(text_buf, op1, lb)
        let a_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = cw_skip_ws(text_buf, p + 1usize, lb)
        let b_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        if cw_eq_lit(text_buf, op0, op1, "add") && a_id == iv_id && b_id == one_id {
          step_add_ok = true
        } else { step_bad = true }
      } else if sk == SK_GOTO {
        step_goto = cw_parse_uint(text_buf, cw_skip_ws(text_buf, ls + 7usize, lb), lb)
      } else if sk != SK_CLOSE_BRACE {
        step_bad = true
      }
    } else if cur_bb == bb_exit {
      if sk == SK_RETURN {
        let rp: usize = cw_skip_ws(text_buf, ls + 6usize, lb)
        if rp >= lb { exit_ret = true } else { exit_bad = true }
      } else if sk != SK_CONST_UNIT && sk != SK_CLOSE_BRACE {
        exit_bad = true
      }
    }
    si += 1usize
  }
  step_ok = (step_add_ok && step_goto == bb_hdr && !step_bad)
  exit_ok = (exit_ret && !exit_bad)
  if !step_ok || !exit_ok { return false }

  loop_info[0usize] = bb_entry
  loop_info[1usize] = bb_hdr
  loop_info[2usize] = bb_body
  loop_info[3usize] = bb_step
  loop_info[4usize] = bb_exit
  loop_info[5usize] = iv_id
  loop_info[6usize] = len_id
  true
}

fn cw_emit_fn(
  fi: usize, is_kernel: bool, grid_loop: bool, dialect: i32,
  text_buf: &[u8],
  step_kind: &[i32], step_dest: &[i32], step_a: &[i32], step_b: &[i32],
  fn_start: &[usize], fn_end: &[usize],
  fn_name_off: &[i32], fn_name_len: &[i32],
  kernel_alias_off: usize, kernel_alias_len: usize,
  out_buf: &mut [u8], pos: &mut [usize],
  err_buf: &mut [u8]
) -> i64 {
  region rf {
    let sig_si: usize = fn_start[fi]
    let sig_a: usize = step_a[sig_si] as usize
    let sig_b: usize = cw_strip_note(text_buf, sig_a, sig_a + (step_b[sig_si] as usize))
    let mut nm_r: [usize; 2] = [0usize; 2]
    let mut ret_arr: [i32; 1] = [CT_ERR]
    let mut p_id: [i32; 16] = [0i32; 16]
    let mut p_no: [i32; 16] = [0i32; 16]
    let mut p_nl: [i32; 16] = [0i32; 16]
    let mut p_ty: [i32; 16] = [0i32; 16]
    let mut p_el: [i32; 16] = [0i32; 16]
    let mut pc_arr: [usize; 1] = [0usize]

    if !cw_parse_fn_sig(text_buf, sig_a, sig_b, &mut nm_r, &mut ret_arr, &mut p_id, &mut p_no, &mut p_nl, &mut p_ty, &mut p_el, &mut pc_arr) {
      return cw_set_err(err_buf, "unsupported function signature for GPU target")
    }
    let pc: usize = pc_arr[0usize]
    let ret_ty: i32 = ret_arr[0usize]
    if dialect == CW_DL_WGSL && !cw_wgsl_type_ok(ret_ty, CT_ERR, false) {
      return cw_set_err(err_buf, "WGSL does not support f64 return type")
    }

    let mut loop_info: [i32; 7] = [-1i32; 7]
    if grid_loop {
      if !cw_detect_grid_loop(fi, text_buf, step_kind, step_dest, step_a, step_b, fn_start, fn_end, &mut loop_info) {
        return cw_set_err(err_buf, "#gpu function must use a canonical `for i in 0..src.len()` loop or `par for`")
      }
    }
    let gl_entry: i32 = loop_info[0usize]
    let gl_hdr: i32 = loop_info[1usize]
    let gl_body: i32 = loop_info[2usize]
    let gl_step: i32 = loop_info[3usize]
    let gl_exit: i32 = loop_info[4usize]
    let gl_iv: i32 = loop_info[5usize]

    let mut var_is_param = alloc<i32>(CW_MAX_VARS) in rf
    let mut var_is_gid = alloc<i32>(CW_MAX_VARS) in rf
    let mut var_is_slot = alloc<i32>(CW_MAX_VARS) in rf
    let mut var_ty = alloc<i32>(CW_MAX_VARS) in rf
    let mut slot_ty = alloc<i32>(CW_MAX_VARS) in rf
    let mut vi0: usize = 0usize
    while vi0 < CW_MAX_VARS {
      var_is_param[vi0] = -1i32
      var_is_gid[vi0] = 0i32
      var_is_slot[vi0] = 0i32
      var_ty[vi0] = CT_ERR
      slot_ty[vi0] = CT_ERR
      vi0 += 1usize
    }

    let mut pi: usize = 0usize
    while pi < pc {
      let is_buf: bool = p_ty[pi] == CT_SLICE_IMM || p_ty[pi] == CT_SLICE_MUT
      if dialect == CW_DL_WGSL && !cw_wgsl_type_ok(p_ty[pi], p_el[pi], is_buf) {
        return cw_set_err(err_buf, "WGSL does not support 64-bit buffer elements")
      }
      if !is_kernel && is_buf {
        return cw_set_err(err_buf, "helper functions may not take slice buffer parameters")
      }
      if p_id[pi] >= 0i32 && (p_id[pi] as usize) < CW_MAX_VARS {
        var_is_param[p_id[pi] as usize] = pi as i32
        var_ty[p_id[pi] as usize] = p_ty[pi]
        if is_kernel && !grid_loop && pi == 0usize {
          var_is_gid[p_id[pi] as usize] = 1i32
        }
      }
      pi += 1usize
    }
    if grid_loop && gl_iv >= 0i32 && (gl_iv as usize) < CW_MAX_VARS {
      var_is_gid[gl_iv as usize] = 1i32
    }

    // Scan blocks, variable types, scalar slots, and phi assignments
    let mut phi_from = alloc<i32>(CW_MAX_PHIS) in rf
    let mut phi_to = alloc<i32>(CW_MAX_PHIS) in rf
    let mut phi_dst = alloc<i32>(CW_MAX_PHIS) in rf
    let mut phi_src = alloc<i32>(CW_MAX_PHIS) in rf
    let mut phi_cnt: usize = 0usize
    let mut bb_cnt: usize = 0usize
    let mut cur_bb: i32 = -1i32
    let mut skip_bb: bool = false
    let mut si: usize = sig_si + 1usize
    while si < fn_end[fi] {
      let sk: i32 = step_kind[si]
      let la: usize = step_a[si] as usize
      let lb: usize = cw_strip_note(text_buf, la, la + (step_b[si] as usize))
      let ls: usize = cw_skip_ws(text_buf, la, lb)
      if sk == SK_BLOCK_HDR {
        cur_bb = cw_parse_uint(text_buf, ls + 2usize, lb)
        skip_bb = grid_loop && (cur_bb == gl_entry || cur_bb == gl_hdr || cur_bb == gl_step || cur_bb == gl_exit)
        if !skip_bb { bb_cnt += 1usize }
      } else if skip_bb {
        // Skipped canonical loop scaffolding
      } else if sk == SK_REGION_ENTER || sk == SK_REGION_EXIT || sk == SK_REGION_ALLOC ||
                sk == SK_MAKE_AGG || sk == SK_TRAP || sk == SK_CONST_STR ||
                sk == SK_CONST_CHAR || sk == SK_PAR_FOR || sk == SK_INTRINSIC {
        return cw_set_err_line(err_buf, "unsupported MIR op in GPU kernel", (si + 1usize) as i64)
      } else if sk == SK_SLOT_ALLOC {
        let d: i32 = step_dest[si]
        if d < 0i32 || (d as usize) >= CW_MAX_VARS {
          return cw_set_err_line(err_buf, "slot variable id out of bounds", (si + 1usize) as i64)
        }
        let rhs: usize = cw_find_after_eq(text_buf, ls, lb)
        let mut el_s: [i32; 1] = [CT_ERR]
        let st: i32 = cw_parse_type(text_buf, rhs + 10usize, lb, &mut el_s)
        if !cw_is_scalar_ty(st) {
          return cw_set_err_line(err_buf, "unsupported non-scalar slot_alloc in GPU kernel", (si + 1usize) as i64)
        }
        if dialect == CW_DL_WGSL && st == CT_F64 {
          return cw_set_err_line(err_buf, "WGSL does not support f64", (si + 1usize) as i64)
        }
        var_is_slot[d as usize] = 1i32
        slot_ty[d as usize] = st
      } else if sk == SK_LOAD {
        let d: i32 = step_dest[si]
        let rhs: usize = cw_find_after_eq(text_buf, ls, lb)
        let sp: usize = cw_skip_ws(text_buf, rhs + 4usize, lb)
        if sp >= lb || text_buf[sp] != 37u8 {
          return cw_set_err_line(err_buf, "malformed load in GPU kernel", (si + 1usize) as i64)
        }
        let src_id: i32 = cw_parse_uint(text_buf, sp + 1usize, lb)
        if src_id < 0i32 || (src_id as usize) >= CW_MAX_VARS || var_is_slot[src_id as usize] == 0i32 {
          return cw_set_err_line(err_buf, "load from non-slot pointer in GPU kernel", (si + 1usize) as i64)
        }
        if d >= 0i32 && (d as usize) < CW_MAX_VARS {
          var_ty[d as usize] = slot_ty[src_id as usize]
        }
      } else if sk == SK_STORE {
        let mut sp: usize = cw_skip_ws(text_buf, ls + 5usize, lb)
        if sp >= lb || text_buf[sp] != 37u8 {
          return cw_set_err_line(err_buf, "malformed store in GPU kernel", (si + 1usize) as i64)
        }
        let dst_slot: i32 = cw_parse_uint(text_buf, sp + 1usize, lb)
        if dst_slot < 0i32 || (dst_slot as usize) >= CW_MAX_VARS || var_is_slot[dst_slot as usize] == 0i32 {
          return cw_set_err_line(err_buf, "store to non-slot pointer in GPU kernel", (si + 1usize) as i64)
        }
      } else {
        let d: i32 = step_dest[si]
        if d >= 0i32 && (d as usize) < CW_MAX_VARS {
          let mut cp: usize = ls
          while cp < lb && text_buf[cp] != 58u8 { cp += 1usize }
          let mut eqp: usize = cp + 1usize
          while eqp < lb && text_buf[eqp] != 61u8 { eqp += 1usize }
          let mut el_t: [i32; 1] = [CT_ERR]
          let dt: i32 = cw_parse_type(text_buf, cp + 1usize, eqp, &mut el_t)
          if dt == CT_ERR { return cw_set_err_line(err_buf, "unsupported GPU value type", (si + 1usize) as i64) }
          if dialect == CW_DL_WGSL && dt == CT_F64 {
            return cw_set_err_line(err_buf, "WGSL does not support f64", (si + 1usize) as i64)
          }
          var_ty[d as usize] = dt
        }
        if sk == SK_FIELD_GET {
          if !cw_is_field_len(text_buf, ls, lb) {
            return cw_set_err_line(err_buf, "only .len field_get is supported in GPU kernels", (si + 1usize) as i64)
          }
        }
        if sk == SK_PHI {
          let rhs: usize = cw_find_after_eq(text_buf, ls, lb)
          let mut p: usize = rhs
          while p < lb && text_buf[p] != 91u8 { p += 1usize }
          if p < lb { p += 1usize }
          while p < lb && text_buf[p] != 93u8 {
            p = cw_skip_ws(text_buf, p, lb)
            if cw_match_lit(text_buf, p, lb, "bb") {
              let from_bb: i32 = cw_parse_uint(text_buf, p + 2usize, lb)
              while p < lb && text_buf[p] != 37u8 && text_buf[p] != 93u8 { p += 1usize }
              if p < lb && text_buf[p] == 37u8 {
                let src_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
                if phi_cnt >= CW_MAX_PHIS { return cw_set_err(err_buf, "too many phi nodes") }
                phi_from[phi_cnt] = from_bb
                phi_to[phi_cnt] = cur_bb
                phi_dst[phi_cnt] = d
                phi_src[phi_cnt] = src_id
                phi_cnt += 1usize
              }
            }
            while p < lb && text_buf[p] != 44u8 && text_buf[p] != 93u8 { p += 1usize }
            if p < lb && text_buf[p] == 44u8 { p += 1usize }
          }
        }
      }
      si += 1usize
    }

    let kn_off: usize = if is_kernel { kernel_alias_off } else { fn_name_off[fi] as usize }
    let kn_len: usize = if is_kernel { kernel_alias_len } else { fn_name_len[fi] as usize }
    let first_param: usize = if is_kernel && !grid_loop { 1usize } else { 0usize }

    // Emit function header
    if is_kernel {
      if dialect == CW_DL_MSL {
        let _ = cw_put_str(out_buf, pos, "kernel void ")
        let _ = cw_put_range(out_buf, pos, text_buf, kn_off, kn_off + kn_len)
        let _ = cw_put_str(out_buf, pos, "(\n")
        let mut bind_idx: i64 = 0i64
        pi = first_param
        while pi < pc {
          let no: usize = p_no[pi] as usize
          let nl: usize = p_nl[pi] as usize
          if p_ty[pi] == CT_SLICE_IMM {
            let _ = cw_put_str(out_buf, pos, "    device const ")
            let _ = cw_put_type(out_buf, pos, p_el[pi], dialect)
            let _ = cw_put_str(out_buf, pos, "* ")
          } else if p_ty[pi] == CT_SLICE_MUT {
            let _ = cw_put_str(out_buf, pos, "    device ")
            let _ = cw_put_type(out_buf, pos, p_el[pi], dialect)
            let _ = cw_put_str(out_buf, pos, "* ")
          } else {
            let _ = cw_put_str(out_buf, pos, "    constant ")
            let _ = cw_put_type(out_buf, pos, p_ty[pi], dialect)
            let _ = cw_put_str(out_buf, pos, "& ")
          }
          let _ = cw_put_range(out_buf, pos, text_buf, no, no + nl)
          let _ = cw_put_str(out_buf, pos, " [[buffer(")
          let _ = cw_put_i64(out_buf, pos, bind_idx)
          let _ = cw_put_str(out_buf, pos, ")]],\n")
          bind_idx += 1i64
          pi += 1usize
        }
        let _ = cw_put_str(out_buf, pos, "    constant uint& _len [[buffer(")
        let _ = cw_put_i64(out_buf, pos, bind_idx)
        let _ = cw_put_str(out_buf, pos, ")]],\n    uint _gid [[thread_position_in_grid]]) {\n")
        let _ = cw_put_str(out_buf, pos, "  if (_gid >= _len) { return; }\n")
      } else {
        let mut bind_idx: i64 = 0i64
        pi = first_param
        while pi < pc {
          let no: usize = p_no[pi] as usize
          let nl: usize = p_nl[pi] as usize
          let _ = cw_put_str(out_buf, pos, "@group(0) @binding(")
          let _ = cw_put_i64(out_buf, pos, bind_idx)
          if p_ty[pi] == CT_SLICE_IMM {
            let _ = cw_put_str(out_buf, pos, ") var<storage, read> ")
            let _ = cw_put_range(out_buf, pos, text_buf, no, no + nl)
            let _ = cw_put_str(out_buf, pos, ": array<")
            let _ = cw_put_type(out_buf, pos, p_el[pi], dialect)
            let _ = cw_put_str(out_buf, pos, ">;\n")
          } else if p_ty[pi] == CT_SLICE_MUT {
            let _ = cw_put_str(out_buf, pos, ") var<storage, read_write> ")
            let _ = cw_put_range(out_buf, pos, text_buf, no, no + nl)
            let _ = cw_put_str(out_buf, pos, ": array<")
            let _ = cw_put_type(out_buf, pos, p_el[pi], dialect)
            let _ = cw_put_str(out_buf, pos, ">;\n")
          } else {
            let _ = cw_put_str(out_buf, pos, ") var<uniform> ")
            let _ = cw_put_range(out_buf, pos, text_buf, no, no + nl)
            let _ = cw_put_str(out_buf, pos, ": ")
            let _ = cw_put_type(out_buf, pos, p_ty[pi], dialect)
            let _ = cw_put_str(out_buf, pos, ";\n")
          }
          bind_idx += 1i64
          pi += 1usize
        }
        let _ = cw_put_str(out_buf, pos, "@group(0) @binding(")
        let _ = cw_put_i64(out_buf, pos, bind_idx)
        let _ = cw_put_str(out_buf, pos, ") var<uniform> _len: u32;\n\n@compute @workgroup_size(64)\nfn ")
        let _ = cw_put_range(out_buf, pos, text_buf, kn_off, kn_off + kn_len)
        let _ = cw_put_str(out_buf, pos, "(@builtin(global_invocation_id) _gid_vec: vec3<u32>) {\n")
        let _ = cw_put_str(out_buf, pos, "  let _gid: u32 = _gid_vec.x;\n  if (_gid >= _len) { return; }\n")
      }
    } else {
      if dialect == CW_DL_MSL {
        let _ = cw_put_str(out_buf, pos, "static inline ")
        let _ = cw_put_type(out_buf, pos, ret_ty, dialect)
        let _ = cw_put_byte(out_buf, pos, 32u8)
        let _ = cw_put_range(out_buf, pos, text_buf, kn_off, kn_off + kn_len)
        let _ = cw_put_byte(out_buf, pos, 40u8)
        pi = 0usize
        while pi < pc {
          if pi > 0usize { let _ = cw_put_str(out_buf, pos, ", ") }
          let _ = cw_put_type(out_buf, pos, p_ty[pi], dialect)
          let _ = cw_put_byte(out_buf, pos, 32u8)
          let no: usize = p_no[pi] as usize
          let nl: usize = p_nl[pi] as usize
          let _ = cw_put_range(out_buf, pos, text_buf, no, no + nl)
          pi += 1usize
        }
        let _ = cw_put_str(out_buf, pos, ") {\n")
      } else {
        let _ = cw_put_str(out_buf, pos, "fn ")
        let _ = cw_put_range(out_buf, pos, text_buf, kn_off, kn_off + kn_len)
        let _ = cw_put_byte(out_buf, pos, 40u8)
        pi = 0usize
        while pi < pc {
          if pi > 0usize { let _ = cw_put_str(out_buf, pos, ", ") }
          let no: usize = p_no[pi] as usize
          let nl: usize = p_nl[pi] as usize
          let _ = cw_put_range(out_buf, pos, text_buf, no, no + nl)
          let _ = cw_put_str(out_buf, pos, ": ")
          let _ = cw_put_type(out_buf, pos, p_ty[pi], dialect)
          pi += 1usize
        }
        let _ = cw_put_str(out_buf, pos, ") -> ")
        let _ = cw_put_type(out_buf, pos, ret_ty, dialect)
        let _ = cw_put_str(out_buf, pos, " {\n")
      }
    }

    let multi_bb: bool = bb_cnt > 1usize
    // Pre-declare mutable slots (always) and SSA locals (when multi_bb)
    let mut vi: usize = 0usize
    while vi < CW_MAX_VARS {
      if var_is_slot[vi] != 0i32 {
        if dialect == CW_DL_MSL {
          let _ = cw_put_str(out_buf, pos, "  ")
          let _ = cw_put_type(out_buf, pos, slot_ty[vi], dialect)
          let _ = cw_put_str(out_buf, pos, " v")
          let _ = cw_put_i64(out_buf, pos, vi as i64)
          let _ = cw_put_str(out_buf, pos, " = ")
          let _ = cw_put_zero(out_buf, pos, slot_ty[vi], dialect)
          let _ = cw_put_str(out_buf, pos, ";\n")
        } else {
          let _ = cw_put_str(out_buf, pos, "  var v")
          let _ = cw_put_i64(out_buf, pos, vi as i64)
          let _ = cw_put_str(out_buf, pos, ": ")
          let _ = cw_put_type(out_buf, pos, slot_ty[vi], dialect)
          let _ = cw_put_str(out_buf, pos, " = ")
          let _ = cw_put_zero(out_buf, pos, slot_ty[vi], dialect)
          let _ = cw_put_str(out_buf, pos, ";\n")
        }
      } else if multi_bb && var_ty[vi] != CT_ERR && var_ty[vi] != CT_UNIT && var_is_param[vi] < 0i32 && var_is_gid[vi] == 0i32 {
        if dialect == CW_DL_MSL {
          let _ = cw_put_str(out_buf, pos, "  ")
          let _ = cw_put_type(out_buf, pos, var_ty[vi], dialect)
          let _ = cw_put_str(out_buf, pos, " v")
          let _ = cw_put_i64(out_buf, pos, vi as i64)
          let _ = cw_put_str(out_buf, pos, " = ")
          let _ = cw_put_zero(out_buf, pos, var_ty[vi], dialect)
          let _ = cw_put_str(out_buf, pos, ";\n")
        } else {
          let _ = cw_put_str(out_buf, pos, "  var v")
          let _ = cw_put_i64(out_buf, pos, vi as i64)
          let _ = cw_put_str(out_buf, pos, ": ")
          let _ = cw_put_type(out_buf, pos, var_ty[vi], dialect)
          let _ = cw_put_str(out_buf, pos, " = ")
          let _ = cw_put_zero(out_buf, pos, var_ty[vi], dialect)
          let _ = cw_put_str(out_buf, pos, ";\n")
        }
      }
      vi += 1usize
    }

    if multi_bb {
      let start_bb: i32 = if grid_loop { gl_body } else { 0i32 }
      if dialect == CW_DL_MSL {
        let _ = cw_put_str(out_buf, pos, "  uint _bb = ")
        let _ = cw_put_i64(out_buf, pos, start_bb as i64)
        let _ = cw_put_str(out_buf, pos, "u;\n  while (true) {\n    switch (_bb) {\n")
      } else {
        let _ = cw_put_str(out_buf, pos, "  var _bb: u32 = ")
        let _ = cw_put_i64(out_buf, pos, start_bb as i64)
        let _ = cw_put_str(out_buf, pos, "u;\n  loop {\n    switch (_bb) {\n")
      }
    }

    let mut in_case: bool = false
    cur_bb = 0i32
    skip_bb = false
    si = sig_si + 1usize
    while si < fn_end[fi] {
      let sk: i32 = step_kind[si]
      let la: usize = step_a[si] as usize
      let lb: usize = cw_strip_note(text_buf, la, la + (step_b[si] as usize))
      let ls: usize = cw_skip_ws(text_buf, la, lb)
      let indent: str = if multi_bb { "        " } else { "  " }

      if sk == SK_BLOCK_HDR {
        let bb_id: i32 = cw_parse_uint(text_buf, ls + 2usize, lb)
        cur_bb = bb_id
        skip_bb = grid_loop && (bb_id == gl_entry || bb_id == gl_hdr || bb_id == gl_step || bb_id == gl_exit)
        if !skip_bb && multi_bb {
          if in_case { let _ = cw_put_str(out_buf, pos, "      }\n") }
          let _ = cw_put_str(out_buf, pos, "      case ")
          let _ = cw_put_i64(out_buf, pos, bb_id as i64)
          let _ = cw_put_str(out_buf, pos, "u: {\n")
          in_case = true
        }
      } else if skip_bb || sk == SK_PHI || sk == SK_CONST_UNIT || sk == SK_CLOSE_BRACE || sk == SK_SLOT_ALLOC {
        // Handled structurally / pre-declared / edge copies
      } else if sk == SK_GOTO {
        let tgt: i32 = cw_parse_uint(text_buf, cw_skip_ws(text_buf, ls + 7usize, lb), lb)
        if grid_loop && tgt == gl_step {
          let _ = cw_put_str(out_buf, pos, indent)
          let _ = cw_put_str(out_buf, pos, "return;\n")
        } else {
          let mut k: usize = 0usize
          while k < phi_cnt {
            if phi_from[k] == cur_bb && phi_to[k] == tgt {
              let _ = cw_put_str(out_buf, pos, indent)
              let _ = cw_put_byte(out_buf, pos, 118u8)
              let _ = cw_put_i64(out_buf, pos, phi_dst[k] as i64)
              let _ = cw_put_str(out_buf, pos, " = ")
              let _ = cw_put_val(out_buf, pos, phi_src[k], var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
              let _ = cw_put_str(out_buf, pos, ";\n")
            }
            k += 1usize
          }
          let _ = cw_put_str(out_buf, pos, indent)
          let _ = cw_put_str(out_buf, pos, "_bb = ")
          let _ = cw_put_i64(out_buf, pos, tgt as i64)
          let _ = cw_put_str(out_buf, pos, "u;\n")
          if dialect == CW_DL_MSL {
            let _ = cw_put_str(out_buf, pos, indent)
            let _ = cw_put_str(out_buf, pos, "break;\n")
          }
        }
      } else if sk == SK_BRANCH {
        let mut p: usize = cw_skip_ws(text_buf, ls + 7usize, lb)
        if p >= lb || text_buf[p] != 37u8 { return cw_set_err_line(err_buf, "malformed branch condition", (si + 1usize) as i64) }
        let cond_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = cw_skip_ws(text_buf, p + 1usize, lb)
        let t_bb: i32 = cw_parse_uint(text_buf, p + 2usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = cw_skip_ws(text_buf, p + 1usize, lb)
        let f_bb: i32 = cw_parse_uint(text_buf, p + 2usize, lb)
        let _ = cw_put_str(out_buf, pos, indent)
        let _ = cw_put_str(out_buf, pos, "if (")
        let _ = cw_put_val(out_buf, pos, cond_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
        let _ = cw_put_str(out_buf, pos, ") {\n")
        if grid_loop && t_bb == gl_step {
          let _ = cw_put_str(out_buf, pos, indent)
          let _ = cw_put_str(out_buf, pos, "  return;\n")
        } else {
          let mut k: usize = 0usize
          while k < phi_cnt {
            if phi_from[k] == cur_bb && phi_to[k] == t_bb {
              let _ = cw_put_str(out_buf, pos, indent)
              let _ = cw_put_str(out_buf, pos, "  v")
              let _ = cw_put_i64(out_buf, pos, phi_dst[k] as i64)
              let _ = cw_put_str(out_buf, pos, " = ")
              let _ = cw_put_val(out_buf, pos, phi_src[k], var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
              let _ = cw_put_str(out_buf, pos, ";\n")
            }
            k += 1usize
          }
          let _ = cw_put_str(out_buf, pos, indent)
          let _ = cw_put_str(out_buf, pos, "  _bb = ")
          let _ = cw_put_i64(out_buf, pos, t_bb as i64)
          let _ = cw_put_str(out_buf, pos, "u;\n")
        }
        let _ = cw_put_str(out_buf, pos, indent)
        let _ = cw_put_str(out_buf, pos, "} else {\n")
        if grid_loop && f_bb == gl_step {
          let _ = cw_put_str(out_buf, pos, indent)
          let _ = cw_put_str(out_buf, pos, "  return;\n")
        } else {
          let mut k2: usize = 0usize
          while k2 < phi_cnt {
            if phi_from[k2] == cur_bb && phi_to[k2] == f_bb {
              let _ = cw_put_str(out_buf, pos, indent)
              let _ = cw_put_str(out_buf, pos, "  v")
              let _ = cw_put_i64(out_buf, pos, phi_dst[k2] as i64)
              let _ = cw_put_str(out_buf, pos, " = ")
              let _ = cw_put_val(out_buf, pos, phi_src[k2], var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
              let _ = cw_put_str(out_buf, pos, ";\n")
            }
            k2 += 1usize
          }
          let _ = cw_put_str(out_buf, pos, indent)
          let _ = cw_put_str(out_buf, pos, "  _bb = ")
          let _ = cw_put_i64(out_buf, pos, f_bb as i64)
          let _ = cw_put_str(out_buf, pos, "u;\n")
        }
        let _ = cw_put_str(out_buf, pos, indent)
        let _ = cw_put_str(out_buf, pos, "}\n")
        if dialect == CW_DL_MSL {
          let _ = cw_put_str(out_buf, pos, indent)
          let _ = cw_put_str(out_buf, pos, "break;\n")
        }
      } else if sk == SK_RETURN {
        let rp: usize = cw_skip_ws(text_buf, ls + 6usize, lb)
        let _ = cw_put_str(out_buf, pos, indent)
        if rp < lb && text_buf[rp] == 37u8 {
          let rv: i32 = cw_parse_uint(text_buf, rp + 1usize, lb)
          let _ = cw_put_str(out_buf, pos, "return ")
          let _ = cw_put_val(out_buf, pos, rv, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
          let _ = cw_put_str(out_buf, pos, ";\n")
        } else {
          let _ = cw_put_str(out_buf, pos, "return;\n")
        }
      } else if sk == SK_UNREACHABLE {
        let _ = cw_put_str(out_buf, pos, indent)
        if ret_ty == CT_UNIT {
          let _ = cw_put_str(out_buf, pos, "return;\n")
        } else {
          let _ = cw_put_str(out_buf, pos, "return ")
          let _ = cw_put_zero(out_buf, pos, ret_ty, dialect)
          let _ = cw_put_str(out_buf, pos, ";\n")
        }
      } else if sk == SK_STORE {
        let mut p: usize = cw_skip_ws(text_buf, ls + 5usize, lb)
        let slot_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = cw_skip_ws(text_buf, p + 1usize, lb)
        let val_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        let _ = cw_put_str(out_buf, pos, indent)
        let _ = cw_put_byte(out_buf, pos, 118u8)
        let _ = cw_put_i64(out_buf, pos, slot_id as i64)
        let _ = cw_put_str(out_buf, pos, " = ")
        let _ = cw_put_val(out_buf, pos, val_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
        let _ = cw_put_str(out_buf, pos, ";\n")
      } else if sk == SK_INDEX_SET {
        let mut p: usize = cw_skip_ws(text_buf, ls + 9usize, lb)
        let bp: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = cw_skip_ws(text_buf, p + 1usize, lb)
        let ix: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = cw_skip_ws(text_buf, p + 1usize, lb)
        let vl: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
        let _ = cw_put_str(out_buf, pos, indent)
        let _ = cw_put_val(out_buf, pos, bp, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
        let _ = cw_put_byte(out_buf, pos, 91u8)
        let _ = cw_put_val(out_buf, pos, ix, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
        let _ = cw_put_str(out_buf, pos, "] = ")
        let _ = cw_put_val(out_buf, pos, vl, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
        let _ = cw_put_str(out_buf, pos, ";\n")
      } else if step_dest[si] >= 0i32 {
        let dst: i32 = step_dest[si]
        let dty: i32 = var_ty[dst as usize]
        let rhs: usize = cw_find_after_eq(text_buf, ls, lb)
        let _ = cw_put_str(out_buf, pos, indent)
        if !multi_bb {
          if dialect == CW_DL_MSL {
            let _ = cw_put_type(out_buf, pos, dty, dialect)
            let _ = cw_put_str(out_buf, pos, " v")
            let _ = cw_put_i64(out_buf, pos, dst as i64)
            let _ = cw_put_str(out_buf, pos, " = ")
          } else {
            let _ = cw_put_str(out_buf, pos, "let v")
            let _ = cw_put_i64(out_buf, pos, dst as i64)
            let _ = cw_put_str(out_buf, pos, ": ")
            let _ = cw_put_type(out_buf, pos, dty, dialect)
            let _ = cw_put_str(out_buf, pos, " = ")
          }
        } else {
          let _ = cw_put_byte(out_buf, pos, 118u8)
          let _ = cw_put_i64(out_buf, pos, dst as i64)
          let _ = cw_put_str(out_buf, pos, " = ")
        }

        if sk == SK_CONST_FLOAT {
          let np: usize = cw_skip_ws(text_buf, rhs + 11usize, lb)
          let mut ne: usize = np
          while ne < lb && !cw_is_ws(text_buf[ne]) { ne += 1usize }
          let _ = cw_put_range(out_buf, pos, text_buf, np, ne)
          if dty == CT_F32 { let _ = cw_put_byte(out_buf, pos, 102u8) }
          else if dty == CT_F16 { let _ = cw_put_byte(out_buf, pos, 104u8) }
        } else if sk == SK_CONST_INT {
          let np: usize = cw_skip_ws(text_buf, rhs + 9usize, lb)
          let mut ne: usize = np
          while ne < lb && !cw_is_ws(text_buf[ne]) && text_buf[ne] != 91u8 { ne += 1usize }
          let _ = cw_put_range(out_buf, pos, text_buf, np, ne)
        } else if sk == SK_CONST_UINT {
          let np: usize = cw_skip_ws(text_buf, rhs + 10usize, lb)
          let mut ne: usize = np
          while ne < lb && !cw_is_ws(text_buf[ne]) && text_buf[ne] != 91u8 { ne += 1usize }
          let _ = cw_put_range(out_buf, pos, text_buf, np, ne)
          let _ = cw_put_str(out_buf, pos, if dialect == CW_DL_MSL && dty == CT_U64 { "ul" } else { "u" })
        } else if sk == SK_CONST_BOOL {
          let np: usize = cw_skip_ws(text_buf, rhs + 10usize, lb)
          let mut ne: usize = np
          while ne < lb && !cw_is_ws(text_buf[ne]) { ne += 1usize }
          let _ = cw_put_range(out_buf, pos, text_buf, np, ne)
        } else if sk == SK_COPY {
          let np: usize = cw_skip_ws(text_buf, rhs + 4usize, lb)
          let src_id: i32 = cw_parse_uint(text_buf, np + 1usize, lb)
          let _ = cw_put_val(out_buf, pos, src_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
        } else if sk == SK_LOAD {
          let np: usize = cw_skip_ws(text_buf, rhs + 4usize, lb)
          let src_id: i32 = cw_parse_uint(text_buf, np + 1usize, lb)
          let _ = cw_put_byte(out_buf, pos, 118u8)
          let _ = cw_put_i64(out_buf, pos, src_id as i64)
        } else if sk == SK_INDEX_GET {
          let mut p: usize = cw_skip_ws(text_buf, rhs + 9usize, lb)
          let bp: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
          while p < lb && text_buf[p] != 44u8 { p += 1usize }
          p = cw_skip_ws(text_buf, p + 1usize, lb)
          let ix: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
          let _ = cw_put_val(out_buf, pos, bp, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
          let _ = cw_put_byte(out_buf, pos, 91u8)
          let _ = cw_put_val(out_buf, pos, ix, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
          let _ = cw_put_byte(out_buf, pos, 93u8)
        } else if sk == SK_FIELD_GET {
          let _ = cw_put_str(out_buf, pos, "_len")
        } else if sk == SK_CAST {
          let np: usize = cw_skip_ws(text_buf, rhs + 4usize, lb)
          let src_id: i32 = cw_parse_uint(text_buf, np + 1usize, lb)
          let _ = cw_put_type(out_buf, pos, dty, dialect)
          let _ = cw_put_byte(out_buf, pos, 40u8)
          let _ = cw_put_val(out_buf, pos, src_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
          let _ = cw_put_byte(out_buf, pos, 41u8)
        } else if sk == SK_UNOP {
          let op0: usize = cw_skip_ws(text_buf, rhs + 4usize, lb)
          let mut op1: usize = op0
          while op1 < lb && !cw_is_ws(text_buf[op1]) { op1 += 1usize }
          let vp: usize = cw_skip_ws(text_buf, op1, lb)
          let src_id: i32 = cw_parse_uint(text_buf, vp + 1usize, lb)
          let _ = cw_put_byte(out_buf, pos, 40u8)
          if cw_eq_lit(text_buf, op0, op1, "neg") { let _ = cw_put_byte(out_buf, pos, 45u8) }
          else if cw_eq_lit(text_buf, op0, op1, "not") { let _ = cw_put_byte(out_buf, pos, 33u8) }
          else if cw_eq_lit(text_buf, op0, op1, "bitnot") { let _ = cw_put_byte(out_buf, pos, 126u8) }
          else { return cw_set_err_line(err_buf, "unsupported unop in GPU kernel", (si + 1usize) as i64) }
          let _ = cw_put_val(out_buf, pos, src_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
          let _ = cw_put_byte(out_buf, pos, 41u8)
        } else if sk == SK_BINOP {
          let op0: usize = cw_skip_ws(text_buf, rhs + 5usize, lb)
          let mut op1: usize = op0
          while op1 < lb && !cw_is_ws(text_buf[op1]) { op1 += 1usize }
          let mut op_b: [u8; 8] = [0u8; 8]
          let mut op_l: [usize; 1] = [0usize]
          if !cw_map_binop(text_buf, op0, op1, &mut op_b, &mut op_l) {
            return cw_set_err_line(err_buf, "unsupported binop in GPU kernel", (si + 1usize) as i64)
          }
          let is_shift_wgsl: bool = dialect == CW_DL_WGSL && (cw_eq_lit(text_buf, op0, op1, "shl") || cw_eq_lit(text_buf, op0, op1, "shr"))
          let mut p: usize = cw_skip_ws(text_buf, op1, lb)
          let a_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
          while p < lb && text_buf[p] != 44u8 { p += 1usize }
          p = cw_skip_ws(text_buf, p + 1usize, lb)
          let b_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
          let _ = cw_put_byte(out_buf, pos, 40u8)
          let _ = cw_put_val(out_buf, pos, a_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
          let _ = cw_put_byte(out_buf, pos, 32u8)
          let _ = cw_put_range(out_buf, pos, &op_b, 0usize, op_l[0usize])
          let _ = cw_put_byte(out_buf, pos, 32u8)
          if is_shift_wgsl {
            let _ = cw_put_str(out_buf, pos, "u32(")
            let _ = cw_put_val(out_buf, pos, b_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
            let _ = cw_put_byte(out_buf, pos, 41u8)
          } else {
            let _ = cw_put_val(out_buf, pos, b_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
          }
          let _ = cw_put_byte(out_buf, pos, 41u8)
        } else if sk == SK_SELECT {
          let mut p: usize = cw_skip_ws(text_buf, rhs + 6usize, lb)
          let c_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
          while p < lb && text_buf[p] != 44u8 { p += 1usize }
          p = cw_skip_ws(text_buf, p + 1usize, lb)
          let t_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
          while p < lb && text_buf[p] != 44u8 { p += 1usize }
          p = cw_skip_ws(text_buf, p + 1usize, lb)
          let f_id: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
          if dialect == CW_DL_MSL {
            let _ = cw_put_byte(out_buf, pos, 40u8)
            let _ = cw_put_val(out_buf, pos, c_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
            let _ = cw_put_str(out_buf, pos, " ? ")
            let _ = cw_put_val(out_buf, pos, t_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
            let _ = cw_put_str(out_buf, pos, " : ")
            let _ = cw_put_val(out_buf, pos, f_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
            let _ = cw_put_byte(out_buf, pos, 41u8)
          } else {
            let _ = cw_put_str(out_buf, pos, "select(")
            let _ = cw_put_val(out_buf, pos, f_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
            let _ = cw_put_str(out_buf, pos, ", ")
            let _ = cw_put_val(out_buf, pos, t_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
            let _ = cw_put_str(out_buf, pos, ", ")
            let _ = cw_put_val(out_buf, pos, c_id, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
            let _ = cw_put_byte(out_buf, pos, 41u8)
          }
        } else if sk == SK_CALL {
          let cn0: usize = cw_skip_ws(text_buf, rhs + 4usize, lb)
          let mut cn1: usize = cn0
          while cn1 < lb && cw_is_ident(text_buf[cn1]) { cn1 += 1usize }
          if cn1 >= lb || text_buf[cn1] != 40u8 {
            return cw_set_err_line(err_buf, "malformed call in GPU kernel", (si + 1usize) as i64)
          }
          let _ = cw_put_range(out_buf, pos, text_buf, cn0, cn1)
          let _ = cw_put_byte(out_buf, pos, 40u8)
          let mut p: usize = cw_skip_ws(text_buf, cn1 + 1usize, lb)
          let mut ai: usize = 0usize
          while p < lb && text_buf[p] != 41u8 {
            if text_buf[p] == 37u8 {
              if ai > 0usize { let _ = cw_put_str(out_buf, pos, ", ") }
              let aid: i32 = cw_parse_uint(text_buf, p + 1usize, lb)
              let _ = cw_put_val(out_buf, pos, aid, var_is_gid, var_is_param, &p_no, &p_nl, text_buf)
              ai += 1usize
            }
            while p < lb && text_buf[p] != 44u8 && text_buf[p] != 41u8 { p += 1usize }
            if p < lb && text_buf[p] == 44u8 { p = cw_skip_ws(text_buf, p + 1usize, lb) }
          }
          let _ = cw_put_byte(out_buf, pos, 41u8)
        } else {
          return cw_set_err_line(err_buf, "unsupported MIR expression in GPU kernel", (si + 1usize) as i64)
        }
        let _ = cw_put_str(out_buf, pos, ";\n")
      }
      si += 1usize
    }

    if multi_bb {
      if in_case { let _ = cw_put_str(out_buf, pos, "      }\n") }
      let _ = cw_put_str(out_buf, pos, "      default: { ")
      if ret_ty == CT_UNIT {
        let _ = cw_put_str(out_buf, pos, "return; }\n    }\n  }\n")
      } else {
        let _ = cw_put_str(out_buf, pos, "return ")
        let _ = cw_put_zero(out_buf, pos, ret_ty, dialect)
        let _ = cw_put_str(out_buf, pos, "; }\n    }\n  }\n")
      }
    }
    let _ = cw_put_str(out_buf, pos, "}\n")
    if pos[1usize] != 0usize { return cw_set_err(err_buf, "output buffer full") }
    0i64
  }
}

pub fn chip_emit_from_mir(
  mir_src: &[u8],
  fn_filter: &[u8],
  dialect: i32,
  out_buf: &mut [u8],
  err_buf: &mut [u8]
) -> i64 {
  if mir_src.len == 0usize { return cw_set_err(err_buf, "empty MIR input") }
  region r {
    let mut text_buf = alloc<u8>(CW_MAX_TEXT) in r
    let mut type_kind = alloc<i32>(CW_MAX_TYPES) in r
    let mut type_a = alloc<i32>(CW_MAX_TYPES) in r
    let mut type_b = alloc<i32>(CW_MAX_TYPES) in r
    let mut type_c = alloc<i32>(CW_MAX_TYPES) in r
    let mut step_kind = alloc<i32>(CW_MAX_STEPS) in r
    let mut step_dest = alloc<i32>(CW_MAX_STEPS) in r
    let mut step_type = alloc<i32>(CW_MAX_STEPS) in r
    let mut step_fn = alloc<i32>(CW_MAX_STEPS) in r
    let mut step_block = alloc<i32>(CW_MAX_STEPS) in r
    let mut step_a = alloc<i32>(CW_MAX_STEPS) in r
    let mut step_b = alloc<i32>(CW_MAX_STEPS) in r
    let mut step_c = alloc<i32>(CW_MAX_STEPS) in r
    let mut step_d = alloc<i32>(CW_MAX_STEPS) in r
    let mut step_i64 = alloc<i64>(CW_MAX_STEPS) in r
    let mut step_u64 = alloc<u64>(CW_MAX_STEPS) in r
    let mut step_flags = alloc<i32>(CW_MAX_STEPS) in r
    let mut counts = alloc<usize>(16usize) in r

    let rc: i32 = parse_steps(
      mir_src, text_buf,
      type_kind, type_a, type_b, type_c,
      step_kind, step_dest, step_type, step_fn, step_block,
      step_a, step_b, step_c, step_d, step_i64, step_u64, step_flags,
      counts
    )
    if rc != ST_OK {
      return cw_set_err_line(err_buf, steps_err_msg(rc), counts[7usize] as i64)
    }

    let n_steps: usize = counts[4usize]
    let mut fn_start = alloc<usize>(CW_MAX_FNS) in r
    let mut fn_end = alloc<usize>(CW_MAX_FNS) in r
    let mut fn_name_off = alloc<i32>(CW_MAX_FNS) in r
    let mut fn_name_len = alloc<i32>(CW_MAX_FNS) in r
    let mut fn_par_callee_off = alloc<i32>(CW_MAX_FNS) in r
    let mut fn_par_callee_len = alloc<i32>(CW_MAX_FNS) in r
    let mut fn_is_gpu = alloc<i32>(CW_MAX_FNS) in r
    let mut fi0: usize = 0usize
    while fi0 < CW_MAX_FNS {
      fn_start[fi0] = 0usize
      fn_end[fi0] = 0usize
      fn_name_off[fi0] = 0i32
      fn_name_len[fi0] = 0i32
      fn_par_callee_off[fi0] = -1i32
      fn_par_callee_len[fi0] = 0i32
      fn_is_gpu[fi0] = 0i32
      fi0 += 1usize
    }

    let mut fn_cnt: usize = 0usize
    let mut pending_gpu: i32 = 0i32
    let mut si: usize = 0usize
    while si < n_steps {
      if step_kind[si] == SK_FN_ATTR {
        let aa: usize = step_a[si] as usize
        let ab: usize = aa + (step_b[si] as usize)
        if cw_contains_lit(text_buf, aa, ab, "#gpu") {
          pending_gpu = 1i32
        }
      } else if step_kind[si] == SK_FN_SIG && fn_cnt < CW_MAX_FNS {
        let la: usize = step_a[si] as usize
        let lb: usize = la + (step_b[si] as usize)
        let ns: usize = cw_skip_ws(text_buf, cw_skip_ws(text_buf, la, lb) + 3usize, lb)
        let mut ne: usize = ns
        while ne < lb && cw_is_ident(text_buf[ne]) { ne += 1usize }
        fn_start[fn_cnt] = si
        fn_name_off[fn_cnt] = ns as i32
        fn_name_len[fn_cnt] = (ne - ns) as i32
        fn_is_gpu[fn_cnt] = pending_gpu
        pending_gpu = 0i32
        let mut j: usize = si + 1usize
        while j < n_steps {
          if step_kind[j] == SK_PAR_FOR {
            let pa: usize = step_a[j] as usize
            let pb: usize = pa + (step_b[j] as usize)
            let mut p: usize = cw_skip_ws(text_buf, pa, pb)
            while p < pb && !cw_is_ws(text_buf[p]) { p += 1usize }
            p = cw_skip_ws(text_buf, p, pb)
            while p < pb && !cw_is_ws(text_buf[p]) { p += 1usize }
            p = cw_skip_ws(text_buf, p, pb)
            let mut ce: usize = p
            while ce < pb && cw_is_ident(text_buf[ce]) { ce += 1usize }
            fn_par_callee_off[fn_cnt] = p as i32
            fn_par_callee_len[fn_cnt] = (ce - p) as i32
          }
          if step_kind[j] == SK_CLOSE_BRACE {
            fn_end[fn_cnt] = j + 1usize
            break
          }
          j += 1usize
        }
        if fn_end[fn_cnt] == 0usize { fn_end[fn_cnt] = n_steps }
        fn_cnt += 1usize
        si = j
      } else if step_kind[si] == SK_CLOSE_BRACE {
        pending_gpu = 0i32
      }
      si += 1usize
    }

    // Choose kernel wrapper (par_for preferred; otherwise direct #gpu grid loop)
    let mut wrap_idx: i32 = -1i32
    let mut fi: usize = 0usize
    while fi < fn_cnt {
      let no: usize = fn_name_off[fi] as usize
      let nl: usize = fn_name_len[fi] as usize
      if fn_filter.len > 0usize {
        if cw_eq_slice(text_buf, no, no + nl, fn_filter, 0usize, fn_filter.len) {
          wrap_idx = fi as i32
          break
        }
      } else if fn_par_callee_off[fi] >= 0i32 {
        wrap_idx = fi as i32
        break
      }
      fi += 1usize
    }
    if wrap_idx < 0i32 && fn_filter.len == 0usize {
      fi = 0usize
      while fi < fn_cnt {
        if fn_is_gpu[fi] != 0i32 {
          wrap_idx = fi as i32
          break
        }
        fi += 1usize
      }
    }
    if wrap_idx < 0i32 {
      return cw_set_err(err_buf, if fn_filter.len > 0usize { "kernel function not found" } else { "no par_for or #gpu kernel found in MIR" })
    }
    let wi: usize = wrap_idx as usize
    let use_grid_loop: bool = fn_par_callee_off[wi] < 0i32
    let mut body_idx: i32 = wrap_idx
    if !use_grid_loop {
      let co: usize = fn_par_callee_off[wi] as usize
      let cl: usize = fn_par_callee_len[wi] as usize
      body_idx = cw_find_fn_idx(text_buf, fn_name_off, fn_name_len, fn_cnt, text_buf, co, co + cl)
      if body_idx < 0i32 {
        return cw_set_err(err_buf, "par_for body function not found in MIR")
      }
    } else if fn_is_gpu[wi] == 0i32 {
      return cw_set_err(err_buf, "selected function has no par_for body and is not #gpu")
    }

    // Collect transitive helper callees (callees-first emit order)
    let mut queue: [i32; 32] = [0i32; 32]
    let mut q_len: usize = 1usize
    queue[0usize] = body_idx
    let mut q_at: usize = 0usize
    while q_at < q_len {
      let cur_f: usize = queue[q_at] as usize
      let mut s_i: usize = fn_start[cur_f] + 1usize
      while s_i < fn_end[cur_f] {
        if step_kind[s_i] == SK_CALL {
          let la: usize = step_a[s_i] as usize
          let lb: usize = cw_strip_note(text_buf, la, la + (step_b[s_i] as usize))
          let rhs: usize = cw_find_after_eq(text_buf, cw_skip_ws(text_buf, la, lb), lb)
          let cn0: usize = cw_skip_ws(text_buf, rhs + 4usize, lb)
          let mut cn1: usize = cn0
          while cn1 < lb && cw_is_ident(text_buf[cn1]) { cn1 += 1usize }
          let tgt: i32 = cw_find_fn_idx(text_buf, fn_name_off, fn_name_len, fn_cnt, text_buf, cn0, cn1)
          if tgt < 0i32 {
            return cw_set_err_line(err_buf, "unknown helper call in GPU kernel", (s_i + 1usize) as i64)
          }
          if tgt == body_idx || tgt == cur_f as i32 {
            return cw_set_err_line(err_buf, "recursion is not supported in GPU kernels", (s_i + 1usize) as i64)
          }
          let mut seen: bool = false
          let mut qi: usize = 0usize
          while qi < q_len {
            if queue[qi] == tgt { seen = true; break }
            qi += 1usize
          }
          if !seen {
            if q_len >= CW_MAX_HELPERS { return cw_set_err(err_buf, "too many GPU helper functions") }
            queue[q_len] = tgt
            q_len += 1usize
          }
        }
        s_i += 1usize
      }
      q_at += 1usize
    }

    let mut pos: [usize; 2] = [0usize; 2]
    if dialect == CW_DL_MSL {
      let _ = cw_put_str(out_buf, &mut pos, "#include <metal_stdlib>\nusing namespace metal;\n\n")
    } else {
      let _ = cw_put_str(out_buf, &mut pos, "// Generated by phase_chip (pure-Phase MIR -> WGSL)\n\n")
    }

    let mut hi: usize = q_len
    while hi > 1usize {
      hi -= 1usize
      let hr: i64 = cw_emit_fn(
        queue[hi] as usize, false, false, dialect,
        text_buf, step_kind, step_dest, step_a, step_b,
        fn_start, fn_end, fn_name_off, fn_name_len,
        0usize, 0usize, out_buf, &mut pos, err_buf
      )
      if hr < 0i64 { return hr }
      let _ = cw_put_byte(out_buf, &mut pos, 10u8)
    }

    let kr: i64 = cw_emit_fn(
      body_idx as usize, true, use_grid_loop, dialect,
      text_buf, step_kind, step_dest, step_a, step_b,
      fn_start, fn_end, fn_name_off, fn_name_len,
      fn_name_off[wi] as usize, fn_name_len[wi] as usize,
      out_buf, &mut pos, err_buf
    )
    if kr < 0i64 { return kr }
    if pos[1usize] != 0usize { return cw_set_err(err_buf, "output buffer full") }
    pos[0usize] as i64
  }
}

pub fn emit_metal_from_mir(
  mir_src: &[u8],
  fn_filter: &[u8],
  out_buf: &mut [u8],
  err_buf: &mut [u8]
) -> i64 {
  chip_emit_from_mir(mir_src, fn_filter, CW_DL_MSL, out_buf, err_buf)
}
