// std/core/write_wasm.ph: Pure safe Phase WebAssembly (.wasm) binary writer.
// Lowers `phasec emit-mir` step lists (parsed via std/core/steps.ph) directly into
// standalone, zero-import WebAssembly 1.0 binaries without clang or wasm-ld.
//
// Zero unsafe blocks, zero extern "C", zero raw pointers, zero unproven contracts.
// Supports:
//   - Types: (), bool, char, i8/u8/i16/u16/i32/u32, i64/u64, f32, f64,
//            structs, fixed arrays [T; N], slices &[T]/&mut [T], pointers *T/*mut T
//   - Constants: unit, bool, int, uint, float (f32/f64 exact IEEE-754 parse), char
//   - Ops: copy, binop (add/sub/mul/div/rem/bitand/bitor/bitxor/shl/shr/eq/ne/lt/le/gt/ge),
//          unop (neg/not/bitnot), cast (scalars + ptr-to-ptr), select
//   - Memory: slot_alloc (scalar locals or linear-memory frames), load, store,
//             make_agg (struct/array), field_get, field_addr, index_get, index_set,
//             index_addr (with runtime bounds traps), slice_view, region_enter/exit/alloc
//   - Control flow: single-block fast path + general br_table dispatcher loop handling
//                   arbitrary CFGs, loops, recursion, and parallel-copy-safe phi nodes
//   - Calls, return, assert (trap on false), trap, unreachable, drop, mark, assume_fact
//   - Emits Memory(5), Global(6), and "memory" export ONLY when module uses linear memory
//     (pure scalar modules remain compact zero-import binaries with no memory overhead).
//   - Unsupported ops (extern fn imports, strings, tensors, tuples, par_for) fail closed.
//   - Fail-closed negative error codes with plain message written to out_err.

use std::core::steps::{
  ST_OK,
  TY_UNIT,
  TY_BOOL,
  TY_INT,
  TY_UINT,
  TY_FLOAT,
  TY_CHAR,
  TY_PTR,
  TY_MUT_PTR,
  TY_NEVER,
  SK_STRUCT_OPEN,
  SK_STRUCT_FIELD,
  SK_FN_SIG,
  SK_FN_OPEN,
  SK_BLOCK_HDR,
  SK_CLOSE_BRACE,
  SK_CONST_UNIT,
  SK_CONST_BOOL,
  SK_CONST_INT,
  SK_CONST_UINT,
  SK_CONST_FLOAT,
  SK_CONST_CHAR,
  SK_COPY,
  SK_PHI,
  SK_SELECT,
  SK_BINOP,
  SK_UNOP,
  SK_CAST,
  SK_SLOT_ALLOC,
  SK_LOAD,
  SK_STORE,
  SK_MAKE_AGG,
  SK_FIELD_GET,
  SK_FIELD_ADDR,
  SK_INDEX_GET,
  SK_INDEX_SET,
  SK_INDEX_ADDR,
  SK_SLICE_VIEW,
  SK_REGION_ENTER,
  SK_REGION_EXIT,
  SK_REGION_ALLOC,
  SK_CALL,
  SK_ASSERT,
  SK_ASSUME_FACT,
  SK_DROP,
  SK_MARK,
  SK_GOTO,
  SK_BRANCH,
  SK_RETURN,
  SK_TRAP,
  SK_UNREACHABLE,
  SK_BLANK,
  SK_MODULE_OPEN,
  SK_FN_ATTR,
  SK_FN_CONTRACT,
  parse_steps,
  steps_err_msg
};

// Return codes (negative on error; >= 0 is output .wasm byte length)
pub const WW_ERR_PARSE: i64 = -1i64
pub const WW_ERR_CAPACITY: i64 = -2i64
pub const WW_ERR_SYNTAX: i64 = -3i64
pub const WW_ERR_UNSUPPORTED_OP: i64 = -4i64
pub const WW_ERR_UNSUPPORTED_TYPE: i64 = -5i64
pub const WW_ERR_UNKNOWN_FN: i64 = -6i64
pub const WW_ERR_UNKNOWN_VAR: i64 = -7i64
pub const WW_ERR_UNKNOWN_BLOCK: i64 = -8i64
pub const WW_ERR_NO_FUNCTIONS: i64 = -9i64
pub const WW_ERR_OUT_FULL: i64 = -10i64

// Wasm value type codes
const WT_VOID: u8 = 0x40u8
const WT_I32: u8 = 0x7Fu8
const WT_I64: u8 = 0x7Eu8
const WT_F32: u8 = 0x7Du8
const WT_F64: u8 = 0x7Cu8

// Numeric table limits (explicit bounded arenas, fail-closed on overflow)
const MAX_STEPS: usize = 4096usize
const MAX_TYPES: usize = 4096usize
const MAX_FNS: usize = 64usize
const MAX_PARAMS: usize = 16usize
const MAX_BLOCKS: usize = 256usize
const MAX_VARS: usize = 512usize
const MAX_PHIS: usize = 256usize
const MAX_PHI_EDGES: usize = 8usize
const MAX_TEXT: usize = 196608usize
const MAX_SEC: usize = 65536usize
const MAX_BODY: usize = 65536usize
const MAX_STRUCTS: usize = 32usize
const MAX_FIELDS: usize = 256usize
const MAX_ARR_TYS: usize = 64usize
const MAX_SLICE_TYS: usize = 64usize
const MAX_PTR_TYS: usize = 128usize

// Tagged composite type ID ranges (all represented as WT_I32 addresses in Wasm locals):
//   0..12     : void / scalar primitives
//   1000+si   : struct index `si`
//   2000+ai   : fixed array `[T; N]` index `ai`
//   3000+ei   : slice header `&[T]` / `&mut [T]` index `ei` ({ ptr: i32 @ +0, len: u64 @ +8 }, 16 B)
//   4000+pi   : pointer `*T` / `*mut T` index `pi`
const TY_STRUCT_BASE: i32 = 1000i32
const TY_ARR_BASE: i32 = 2000i32
const TY_SLICE_BASE: i32 = 3000i32
const TY_PTR_BASE: i32 = 4000i32

fn ww_is_struct_ty(ty: i32) -> bool { ty >= TY_STRUCT_BASE && ty < TY_ARR_BASE }
fn ww_is_arr_ty(ty: i32) -> bool { ty >= TY_ARR_BASE && ty < TY_SLICE_BASE }
fn ww_is_slice_ty(ty: i32) -> bool { ty >= TY_SLICE_BASE && ty < TY_PTR_BASE }
fn ww_is_ptr_ty(ty: i32) -> bool { ty >= TY_PTR_BASE }
fn ww_is_agg_ty(ty: i32) -> bool { ty >= TY_STRUCT_BASE && ty < TY_PTR_BASE }
fn ww_is_mem_ty(ty: i32) -> bool { ty >= TY_STRUCT_BASE }

fn ww_align_up(v: usize, align: usize) -> usize {
  if align <= 1usize { return v }
  let rem: usize = v % align
  if rem == 0usize { v } else { v + (align - rem) }
}

fn ww_type_size(
  ty: i32,
  st_size: &[usize],
  arr_elem_ty: &[i32], arr_len: &[usize]
) -> usize {
  if ty == 0i32 { return 0usize }
  if ty == 1i32 || ty == 2i32 || ty == 11i32 { return 1usize }
  if ty == 3i32 || ty == 4i32 { return 2usize }
  if ty == 5i32 || ty == 6i32 || ty == 9i32 || ty == 12i32 { return 4usize }
  if ty == 7i32 || ty == 8i32 || ty == 10i32 { return 8usize }
  if ww_is_struct_ty(ty) { return st_size[(ty - TY_STRUCT_BASE) as usize] }
  if ww_is_arr_ty(ty) {
    let ai: usize = (ty - TY_ARR_BASE) as usize
    let esz: usize = ww_type_size(arr_elem_ty[ai], st_size, arr_elem_ty, arr_len)
    return esz * arr_len[ai]
  }
  if ww_is_slice_ty(ty) { return 16usize } // { ptr: i32 @ +0, len: u64 @ +8 }
  if ww_is_ptr_ty(ty) { return 4usize }
  0usize
}

fn ww_type_align(
  ty: i32,
  st_align: &[usize],
  arr_elem_ty: &[i32]
) -> usize {
  if ty == 0i32 || ty == 1i32 || ty == 2i32 || ty == 11i32 { return 1usize }
  if ty == 3i32 || ty == 4i32 { return 2usize }
  if ty == 5i32 || ty == 6i32 || ty == 9i32 || ty == 12i32 { return 4usize }
  if ty == 7i32 || ty == 8i32 || ty == 10i32 { return 8usize }
  if ww_is_struct_ty(ty) { return st_align[(ty - TY_STRUCT_BASE) as usize] }
  if ww_is_arr_ty(ty) { return ww_type_align(arr_elem_ty[(ty - TY_ARR_BASE) as usize], st_align, arr_elem_ty) }
  if ww_is_slice_ty(ty) { return 8usize }
  if ww_is_ptr_ty(ty) { return 4usize }
  1usize
}

fn ww_find_struct(
  text_buf: &[u8], st_name_off: &[usize], st_name_len: &[usize], st_cnt: usize,
  name_buf: &[u8], off: usize, end: usize
) -> i32 {
  let n: usize = end - off
  let mut i: usize = 0usize
  while i < st_cnt {
    if st_name_len[i] == n {
      let mut eq: bool = true
      let fo: usize = st_name_off[i]
      let mut j: usize = 0usize
      while j < n {
        if text_buf[fo + j] != name_buf[off + j] {
          eq = false
          break
        }
        j += 1usize
      }
      if eq { return i as i32 }
    }
    i += 1usize
  }
  -1i32
}

fn ww_find_struct_field(
  text_buf: &[u8],
  st_fld_start: &[usize], st_fld_cnt: &[usize],
  fld_name_off: &[usize], fld_name_len: &[usize],
  si: usize, name_buf: &[u8], off: usize, end: usize
) -> i32 {
  let base: usize = st_fld_start[si]
  let cnt: usize = st_fld_cnt[si]
  let n: usize = end - off
  let mut i: usize = 0usize
  while i < cnt {
    let fi: usize = base + i
    if fld_name_len[fi] == n {
      let mut eq: bool = true
      let fo: usize = fld_name_off[fi]
      let mut j: usize = 0usize
      while j < n {
        if text_buf[fo + j] != name_buf[off + j] {
          eq = false
          break
        }
        j += 1usize
      }
      if eq { return fi as i32 }
    }
    i += 1usize
  }
  -1i32
}

fn ww_intern_arr_ty(
  elem_ty: i32, alen: usize,
  arr_elem_ty: &mut [i32], arr_len: &mut [usize], arr_cnt: &mut [usize]
) -> i32 {
  let cnt: usize = arr_cnt[0usize]
  let mut i: usize = 0usize
  while i < cnt {
    if arr_elem_ty[i] == elem_ty && arr_len[i] == alen {
      return TY_ARR_BASE + (i as i32)
    }
    i += 1usize
  }
  if cnt >= MAX_ARR_TYS { return -1i32 }
  arr_elem_ty[cnt] = elem_ty
  arr_len[cnt] = alen
  arr_cnt[0usize] = cnt + 1usize
  TY_ARR_BASE + (cnt as i32)
}

fn ww_intern_slice_ty(
  elem_ty: i32,
  sl_elem_ty: &mut [i32], sl_cnt: &mut [usize]
) -> i32 {
  let cnt: usize = sl_cnt[0usize]
  let mut i: usize = 0usize
  while i < cnt {
    if sl_elem_ty[i] == elem_ty {
      return TY_SLICE_BASE + (i as i32)
    }
    i += 1usize
  }
  if cnt >= MAX_SLICE_TYS { return -1i32 }
  sl_elem_ty[cnt] = elem_ty
  sl_cnt[0usize] = cnt + 1usize
  TY_SLICE_BASE + (cnt as i32)
}

fn ww_intern_ptr_ty(
  pointee_ty: i32,
  pt_elem_ty: &mut [i32], pt_cnt: &mut [usize]
) -> i32 {
  let cnt: usize = pt_cnt[0usize]
  let mut i: usize = 0usize
  while i < cnt {
    if pt_elem_ty[i] == pointee_ty {
      return TY_PTR_BASE + (i as i32)
    }
    i += 1usize
  }
  if cnt >= MAX_PTR_TYS { return -1i32 }
  pt_elem_ty[cnt] = pointee_ty
  pt_cnt[0usize] = cnt + 1usize
  TY_PTR_BASE + (cnt as i32)
}

// Parse full MIR type text including structs, [T; N], &[T], &mut [T], *T, *mut T.
fn ww_parse_type_ext(
  buf: &[u8], off_in: usize, end_in: usize,
  text_buf: &[u8],
  st_name_off: &[usize], st_name_len: &[usize], st_cnt: usize,
  arr_elem_ty: &mut [i32], arr_len: &mut [usize], arr_cnt: &mut [usize],
  sl_elem_ty: &mut [i32], sl_cnt: &mut [usize],
  pt_elem_ty: &mut [i32], pt_cnt: &mut [usize],
  depth: i32
) -> i32 {
  if depth > 6i32 { return -1i32 }
  let off: usize = ww_skip_ws(buf, off_in, end_in)
  let mut end: usize = end_in
  while end > off && ww_is_ws(buf[end - 1usize]) { end -= 1usize }
  if off >= end { return -1i32 }
  let prim: i32 = ww_parse_type_text(buf, off, end)
  if prim >= 0i32 { return prim }
  if ww_starts_str(buf, off, end, "struct ") {
    let ns: usize = ww_skip_ws(buf, off + 7usize, end)
    let mut ne: usize = ns
    while ne < end && ww_is_ident(buf[ne]) { ne += 1usize }
    if ne == ns { return -1i32 }
    let si: i32 = ww_find_struct(text_buf, st_name_off, st_name_len, st_cnt, buf, ns, ne)
    if si < 0i32 { return -1i32 }
    return TY_STRUCT_BASE + si
  }
  if ww_starts_str(buf, off, end, "*mut ") {
    let inner: i32 = ww_parse_type_ext(
      buf, off + 5usize, end, text_buf, st_name_off, st_name_len, st_cnt,
      arr_elem_ty, arr_len, arr_cnt, sl_elem_ty, sl_cnt, pt_elem_ty, pt_cnt, depth + 1i32
    )
    if inner < 0i32 { return -1i32 }
    return ww_intern_ptr_ty(inner, pt_elem_ty, pt_cnt)
  }
  if buf[off] == 42u8 {
    let inner: i32 = ww_parse_type_ext(
      buf, off + 1usize, end, text_buf, st_name_off, st_name_len, st_cnt,
      arr_elem_ty, arr_len, arr_cnt, sl_elem_ty, sl_cnt, pt_elem_ty, pt_cnt, depth + 1i32
    )
    if inner < 0i32 { return -1i32 }
    return ww_intern_ptr_ty(inner, pt_elem_ty, pt_cnt)
  }
  if ww_starts_str(buf, off, end, "&mut [") && buf[end - 1usize] == 93u8 {
    let inner: i32 = ww_parse_type_ext(
      buf, off + 6usize, end - 1usize, text_buf, st_name_off, st_name_len, st_cnt,
      arr_elem_ty, arr_len, arr_cnt, sl_elem_ty, sl_cnt, pt_elem_ty, pt_cnt, depth + 1i32
    )
    if inner < 0i32 { return -1i32 }
    return ww_intern_slice_ty(inner, sl_elem_ty, sl_cnt)
  }
  if ww_starts_str(buf, off, end, "&[") && buf[end - 1usize] == 93u8 {
    let inner: i32 = ww_parse_type_ext(
      buf, off + 2usize, end - 1usize, text_buf, st_name_off, st_name_len, st_cnt,
      arr_elem_ty, arr_len, arr_cnt, sl_elem_ty, sl_cnt, pt_elem_ty, pt_cnt, depth + 1i32
    )
    if inner < 0i32 { return -1i32 }
    return ww_intern_slice_ty(inner, sl_elem_ty, sl_cnt)
  }
  if buf[off] == 91u8 && buf[end - 1usize] == 93u8 {
    // `[T; N]` - find matching top-level `;`
    let mut semi: usize = end
    let mut br: i32 = 0i32
    let mut p: usize = off + 1usize
    while p < end - 1usize {
      let c: u8 = buf[p]
      if c == 91u8 { br += 1i32 }
      else if c == 93u8 { br -= 1i32 }
      else if c == 59u8 && br == 0i32 { semi = p; break }
      p += 1usize
    }
    if semi >= end { return -1i32 }
    let elem: i32 = ww_parse_type_ext(
      buf, off + 1usize, semi, text_buf, st_name_off, st_name_len, st_cnt,
      arr_elem_ty, arr_len, arr_cnt, sl_elem_ty, sl_cnt, pt_elem_ty, pt_cnt, depth + 1i32
    )
    if elem < 0i32 { return -1i32 }
    let ns: usize = ww_skip_ws(buf, semi + 1usize, end - 1usize)
    let mut ne: usize = end - 1usize
    while ne > ns && ww_is_ws(buf[ne - 1usize]) { ne -= 1usize }
    let mut alen_u: [u64; 1] = [0u64]
    if !ww_parse_u64(buf, ns, ne, &mut alen_u) { return -1i32 }
    return ww_intern_arr_ty(elem, alen_u[0usize] as usize, arr_elem_ty, arr_len, arr_cnt)
  }
  -1i32
}

// Parse quoted identifier like `"x"` starting at buf[off] (skipping ws).
fn ww_parse_quoted_ident(buf: &[u8], off: usize, end: usize, out_span: &mut [usize]) -> usize {
  let p: usize = ww_skip_ws(buf, off, end)
  if p >= end || buf[p] != 34u8 { return end + 1usize }
  let ns: usize = p + 1usize
  let mut q: usize = ns
  while q < end && buf[q] != 34u8 { q += 1usize }
  if q >= end { return end + 1usize }
  out_span[0usize] = ns
  out_span[1usize] = q
  q + 1usize
}

fn ww_emit_memarg(code: &mut [u8], pos: &mut [usize], align_pow: u64, offset: u64) -> bool {
  if !ww_emit_uleb(code, pos, align_pow) { return false }
  ww_emit_uleb(code, pos, offset)
}

fn ww_emit_mem_load(code: &mut [u8], pos: &mut [usize], ty: i32, offset: u64) -> bool {
  if ty == 1i32 { // i8
    return ww_emit_byte(code, pos, 0x2Cu8) && ww_emit_memarg(code, pos, 0u64, offset)
  }
  if ty == 2i32 || ty == 11i32 { // u8 / bool
    return ww_emit_byte(code, pos, 0x2Du8) && ww_emit_memarg(code, pos, 0u64, offset)
  }
  if ty == 3i32 { // i16
    return ww_emit_byte(code, pos, 0x2Eu8) && ww_emit_memarg(code, pos, 1u64, offset)
  }
  if ty == 4i32 { // u16
    return ww_emit_byte(code, pos, 0x2Fu8) && ww_emit_memarg(code, pos, 1u64, offset)
  }
  if ty == 7i32 || ty == 8i32 { // i64 / u64
    return ww_emit_byte(code, pos, 0x29u8) && ww_emit_memarg(code, pos, 3u64, offset)
  }
  if ty == 9i32 { // f32
    return ww_emit_byte(code, pos, 0x2Au8) && ww_emit_memarg(code, pos, 2u64, offset)
  }
  if ty == 10i32 { // f64
    return ww_emit_byte(code, pos, 0x2Bu8) && ww_emit_memarg(code, pos, 3u64, offset)
  }
  // i32 / u32 / char / ptr / addr
  ww_emit_byte(code, pos, 0x28u8) && ww_emit_memarg(code, pos, 2u64, offset)
}

fn ww_emit_mem_store(code: &mut [u8], pos: &mut [usize], ty: i32, offset: u64) -> bool {
  if ty == 1i32 || ty == 2i32 || ty == 11i32 { // i8 / u8 / bool
    return ww_emit_byte(code, pos, 0x3Au8) && ww_emit_memarg(code, pos, 0u64, offset)
  }
  if ty == 3i32 || ty == 4i32 { // i16 / u16
    return ww_emit_byte(code, pos, 0x3Bu8) && ww_emit_memarg(code, pos, 1u64, offset)
  }
  if ty == 7i32 || ty == 8i32 { // i64 / u64
    return ww_emit_byte(code, pos, 0x37u8) && ww_emit_memarg(code, pos, 3u64, offset)
  }
  if ty == 9i32 { // f32
    return ww_emit_byte(code, pos, 0x38u8) && ww_emit_memarg(code, pos, 2u64, offset)
  }
  if ty == 10i32 { // f64
    return ww_emit_byte(code, pos, 0x39u8) && ww_emit_memarg(code, pos, 3u64, offset)
  }
  ww_emit_byte(code, pos, 0x36u8) && ww_emit_memarg(code, pos, 2u64, offset)
}

// Emit internal `$__ww_alloc(size: i32) -> i32` body (8-byte aligned bump allocator with grow & trap).
fn ww_emit_helper_alloc(sec_code: &mut [u8], sec_code_pos: &mut [usize]) -> bool {
  let mut b = tensor<u8>[128usize](0u8)
  let mut p: [usize; 1] = [0usize]
  // locals: 1 run of 4 i32 locals (1=aligned, 2=old_sp, 3=new_sp, 4=cur_bytes)
  let ok: bool =
    ww_emit_uleb(b.as_flat_mut(), &mut p, 1u64) &&
    ww_emit_uleb(b.as_flat_mut(), &mut p, 4u64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, WT_I32) &&
    // aligned = (size + 7) & -8
    ww_emit_local_get(b.as_flat_mut(), &mut p, 0usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x41u8) && ww_emit_sleb_i64(b.as_flat_mut(), &mut p, 7i64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x6Au8) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x41u8) && ww_emit_sleb_i64(b.as_flat_mut(), &mut p, -8i64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x71u8) &&
    ww_emit_local_set(b.as_flat_mut(), &mut p, 1usize) &&
    // old_sp = global.get 0; new_sp = old_sp + aligned
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x23u8) && ww_emit_uleb(b.as_flat_mut(), &mut p, 0u64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x22u8) && ww_emit_uleb(b.as_flat_mut(), &mut p, 2u64) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 1usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x6Au8) &&
    ww_emit_local_set(b.as_flat_mut(), &mut p, 3usize) &&
    // if new_sp < old_sp || new_sp > 33554432 (512 pages * 65536, prevents u32 wrap in grow calc) { unreachable }
    ww_emit_local_get(b.as_flat_mut(), &mut p, 3usize) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 2usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x49u8) && // i32.lt_u
    ww_emit_local_get(b.as_flat_mut(), &mut p, 3usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x41u8) && ww_emit_sleb_i64(b.as_flat_mut(), &mut p, 33554432i64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x4Bu8) && // i32.gt_u
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x72u8) && // i32.or
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x04u8) && ww_emit_byte(b.as_flat_mut(), &mut p, WT_VOID) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x00u8) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x0Bu8) &&
    // cur_bytes = memory.size 0 << 16
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x3Fu8) && ww_emit_byte(b.as_flat_mut(), &mut p, 0x00u8) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x41u8) && ww_emit_sleb_i64(b.as_flat_mut(), &mut p, 16i64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x74u8) &&
    ww_emit_local_set(b.as_flat_mut(), &mut p, 4usize) &&
    // if new_sp > cur_bytes { grow; trap on -1 }
    ww_emit_local_get(b.as_flat_mut(), &mut p, 3usize) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 4usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x4Bu8) && // i32.gt_u
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x04u8) && ww_emit_byte(b.as_flat_mut(), &mut p, WT_VOID) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 3usize) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 4usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x6Bu8) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x41u8) && ww_emit_sleb_i64(b.as_flat_mut(), &mut p, 65535i64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x6Au8) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x41u8) && ww_emit_sleb_i64(b.as_flat_mut(), &mut p, 16i64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x76u8) && // i32.shr_u
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x40u8) && ww_emit_byte(b.as_flat_mut(), &mut p, 0x00u8) && // memory.grow 0
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x41u8) && ww_emit_sleb_i64(b.as_flat_mut(), &mut p, -1i64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x46u8) && // i32.eq
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x04u8) && ww_emit_byte(b.as_flat_mut(), &mut p, WT_VOID) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x00u8) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x0Bu8) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x0Bu8) &&
    // global.set 0, new_sp; return old_sp
    ww_emit_local_get(b.as_flat_mut(), &mut p, 3usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x24u8) && ww_emit_uleb(b.as_flat_mut(), &mut p, 0u64) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 2usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x0Bu8)
  if !ok { return false }
  if !ww_emit_uleb(sec_code, sec_code_pos, p[0usize] as u64) { return false }
  let cp: usize = sec_code_pos[0usize]
  if p[0usize] > sec_code.len() || cp > sec_code.len() - p[0usize] { return false }
  let mut k: usize = 0usize
  while k < p[0usize] {
    sec_code[cp + k] = b[k]
    k += 1usize
  }
  sec_code_pos[0usize] = cp + p[0usize]
  true
}

// Emit internal `$__ww_memcpy(dst: i32, src: i32, len: i32) -> ()` body.
fn ww_emit_helper_memcpy(sec_code: &mut [u8], sec_code_pos: &mut [usize]) -> bool {
  let mut b = tensor<u8>[96usize](0u8)
  let mut p: [usize; 1] = [0usize]
  // locals: 1 i32 local (3=i)
  let ok: bool =
    ww_emit_uleb(b.as_flat_mut(), &mut p, 1u64) &&
    ww_emit_uleb(b.as_flat_mut(), &mut p, 1u64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, WT_I32) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x02u8) && ww_emit_byte(b.as_flat_mut(), &mut p, WT_VOID) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x03u8) && ww_emit_byte(b.as_flat_mut(), &mut p, WT_VOID) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 3usize) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 2usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x4Fu8) && // i32.ge_u
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x0Du8) && ww_emit_uleb(b.as_flat_mut(), &mut p, 1u64) && // br_if 1
    ww_emit_local_get(b.as_flat_mut(), &mut p, 0usize) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 3usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x6Au8) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 1usize) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 3usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x6Au8) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x2Du8) && ww_emit_memarg(b.as_flat_mut(), &mut p, 0u64, 0u64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x3Au8) && ww_emit_memarg(b.as_flat_mut(), &mut p, 0u64, 0u64) &&
    ww_emit_local_get(b.as_flat_mut(), &mut p, 3usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x41u8) && ww_emit_sleb_i64(b.as_flat_mut(), &mut p, 1i64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x6Au8) &&
    ww_emit_local_set(b.as_flat_mut(), &mut p, 3usize) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x0Cu8) && ww_emit_uleb(b.as_flat_mut(), &mut p, 0u64) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x0Bu8) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x0Bu8) &&
    ww_emit_byte(b.as_flat_mut(), &mut p, 0x0Bu8)
  if !ok { return false }
  if !ww_emit_uleb(sec_code, sec_code_pos, p[0usize] as u64) { return false }
  let cp: usize = sec_code_pos[0usize]
  if p[0usize] > sec_code.len() || cp > sec_code.len() - p[0usize] { return false }
  let mut k: usize = 0usize
  while k < p[0usize] {
    sec_code[cp + k] = b[k]
    k += 1usize
  }
  sec_code_pos[0usize] = cp + p[0usize]
  true
}

fn ww_emit_alloc_call(code: &mut [u8], pos: &mut [usize], alloc_fn_idx: usize, bytes: usize) -> bool {
  ww_emit_byte(code, pos, 0x41u8) &&
  ww_emit_sleb_i64(code, pos, bytes as i64) &&
  ww_emit_byte(code, pos, 0x10u8) &&
  ww_emit_uleb(code, pos, alloc_fn_idx as u64)
}

fn ww_emit_memcpy_call(code: &mut [u8], pos: &mut [usize], memcpy_fn_idx: usize, dst_loc: usize, src_loc: usize, bytes: usize) -> bool {
  ww_emit_local_get(code, pos, dst_loc) &&
  ww_emit_local_get(code, pos, src_loc) &&
  ww_emit_byte(code, pos, 0x41u8) &&
  ww_emit_sleb_i64(code, pos, bytes as i64) &&
  ww_emit_byte(code, pos, 0x10u8) &&
  ww_emit_uleb(code, pos, memcpy_fn_idx as u64)
}

// Push `i64` index value (extending `i32`/`u32` indices cleanly), trap if `idx >= len` (unsigned).
fn ww_emit_bounds_check_static(code: &mut [u8], pos: &mut [usize], idx_loc: usize, idx_ty: i32, arr_len: usize) -> bool {
  if !ww_emit_local_get(code, pos, idx_loc) { return false }
  if ww_wasm_valtype(idx_ty) == WT_I32 {
    if !ww_emit_byte(code, pos, if ww_is_unsigned(idx_ty) { 0xADu8 } else { 0xACu8 }) { return false }
  }
  ww_emit_byte(code, pos, 0x42u8) &&
  ww_emit_sleb_i64(code, pos, arr_len as i64) &&
  ww_emit_byte(code, pos, 0x5Au8) && // i64.ge_u
  ww_emit_byte(code, pos, 0x04u8) && ww_emit_byte(code, pos, WT_VOID) &&
  ww_emit_byte(code, pos, 0x00u8) &&
  ww_emit_byte(code, pos, 0x0Bu8)
}

fn ww_emit_bounds_check_slice(code: &mut [u8], pos: &mut [usize], slice_loc: usize, idx_loc: usize, idx_ty: i32) -> bool {
  if !ww_emit_local_get(code, pos, idx_loc) { return false }
  if ww_wasm_valtype(idx_ty) == WT_I32 {
    if !ww_emit_byte(code, pos, if ww_is_unsigned(idx_ty) { 0xADu8 } else { 0xACu8 }) { return false }
  }
  ww_emit_local_get(code, pos, slice_loc) &&
  ww_emit_byte(code, pos, 0x29u8) && ww_emit_memarg(code, pos, 3u64, 8u64) && // i64.load offset=8 (len)
  ww_emit_byte(code, pos, 0x5Au8) && // i64.ge_u
  ww_emit_byte(code, pos, 0x04u8) && ww_emit_byte(code, pos, WT_VOID) &&
  ww_emit_byte(code, pos, 0x00u8) &&
  ww_emit_byte(code, pos, 0x0Bu8)
}

// Compute effective element address `base_ptr + idx * elem_size` on Wasm stack.
fn ww_emit_elem_addr(code: &mut [u8], pos: &mut [usize], base_loc: usize, is_slice: bool, idx_loc: usize, idx_ty: i32, elem_size: usize) -> bool {
  if !ww_emit_local_get(code, pos, base_loc) { return false }
  if is_slice {
    if !ww_emit_byte(code, pos, 0x28u8) || !ww_emit_memarg(code, pos, 2u64, 0u64) { return false } // i32.load offset=0 (ptr)
  }
  if !ww_emit_local_get(code, pos, idx_loc) { return false }
  if ww_wasm_valtype(idx_ty) == WT_I64 {
    if !ww_emit_byte(code, pos, 0xA7u8) { return false } // i32.wrap_i64
  }
  if elem_size != 1usize {
    if !ww_emit_byte(code, pos, 0x41u8) || !ww_emit_sleb_i64(code, pos, elem_size as i64) || !ww_emit_byte(code, pos, 0x6Cu8) {
      return false
    }
  }
  ww_emit_byte(code, pos, 0x6Au8) // i32.add
}

fn ww_err(out_err: &mut [u8], msg: str, code: i64) -> i64 {
  let n: usize = msg.len()
  let mut k: usize = n
  if k > out_err.len() {
    k = out_err.len()
  }
  let mut i: usize = 0usize
  while i < k {
    out_err[i] = str_byte(msg, i)
    i += 1usize
  }
  code
}

fn ww_emit_byte(buf: &mut [u8], pos: &mut [usize], b: u8) -> bool {
  let p: usize = pos[0usize]
  if p >= buf.len() {
    return false
  }
  buf[p] = b
  pos[0usize] = p + 1usize
  true
}

fn ww_emit_u32_le(buf: &mut [u8], pos: &mut [usize], v: u32) -> bool {
  if !ww_emit_byte(buf, pos, (v & 0xFFu32) as u8) { return false }
  if !ww_emit_byte(buf, pos, ((v >> 8u32) & 0xFFu32) as u8) { return false }
  if !ww_emit_byte(buf, pos, ((v >> 16u32) & 0xFFu32) as u8) { return false }
  ww_emit_byte(buf, pos, ((v >> 24u32) & 0xFFu32) as u8)
}

fn ww_emit_u64_le(buf: &mut [u8], pos: &mut [usize], v: u64) -> bool {
  let lo: u32 = (v & 0xFFFFFFFFu64) as u32
  let hi: u32 = ((v >> 32u64) & 0xFFFFFFFFu64) as u32
  if !ww_emit_u32_le(buf, pos, lo) { return false }
  ww_emit_u32_le(buf, pos, hi)
}

fn ww_emit_uleb(buf: &mut [u8], pos: &mut [usize], val_in: u64) -> bool {
  let mut val: u64 = val_in
  while true {
    let mut byte: u8 = (val & 0x7Fu64) as u8
    val = val >> 7u64
    if val != 0u64 {
      byte = byte | 0x80u8
    }
    if !ww_emit_byte(buf, pos, byte) { return false }
    if val == 0u64 { break }
  }
  true
}

fn ww_emit_sleb_i64(buf: &mut [u8], pos: &mut [usize], val_in: i64) -> bool {
  let mut val: i64 = val_in
  while true {
    let mut byte: u8 = (val & 0x7Fi64) as u8
    val = val >> 7i64
    let sign_set: bool = (byte & 0x40u8) != 0u8
    let done: bool = (val == 0i64 && !sign_set) || (val == -1i64 && sign_set)
    if !done {
      byte = byte | 0x80u8
    }
    if !ww_emit_byte(buf, pos, byte) { return false }
    if done { break }
  }
  true
}

fn ww_emit_section(out: &mut [u8], out_pos: &mut [usize], sec_id: u8, payload: &[u8], plen: usize) -> bool {
  if !ww_emit_byte(out, out_pos, sec_id) { return false }
  if !ww_emit_uleb(out, out_pos, plen as u64) { return false }
  let p: usize = out_pos[0usize]
  if plen > out.len() || p > out.len() - plen {
    return false
  }
  let mut i: usize = 0usize
  while i < plen {
    out[p + i] = payload[i]
    i += 1usize
  }
  out_pos[0usize] = p + plen
  true
}

fn ww_emit_name(buf: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) -> bool {
  if !ww_emit_uleb(buf, pos, len as u64) { return false }
  let p: usize = pos[0usize]
  if len > buf.len() || p > buf.len() - len {
    return false
  }
  let mut i: usize = 0usize
  while i < len {
    buf[p + i] = src[off + i]
    i += 1usize
  }
  pos[0usize] = p + len
  true
}

fn ww_is_ws(b: u8) -> bool { b == 32u8 || b == 9u8 }
fn ww_is_digit(b: u8) -> bool { b >= 48u8 && b <= 57u8 }
fn ww_is_ident(b: u8) -> bool {
  (b >= 97u8 && b <= 122u8) || (b >= 65u8 && b <= 90u8) || ww_is_digit(b) || b == 95u8
}

fn ww_skip_ws(buf: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && ww_is_ws(buf[p]) { p += 1usize }
  p
}

fn ww_eq_str(buf: &[u8], off: usize, end: usize, s: str) -> bool {
  let n: usize = s.len()
  if end < off || end - off != n { return false }
  let mut i: usize = 0usize
  while i < n {
    if buf[off + i] != str_byte(s, i) { return false }
    i += 1usize
  }
  true
}

fn ww_starts_str(buf: &[u8], off: usize, end: usize, s: str) -> bool {
  let n: usize = s.len()
  if end < off || end - off < n { return false }
  let mut i: usize = 0usize
  while i < n {
    if buf[off + i] != str_byte(s, i) { return false }
    i += 1usize
  }
  true
}

fn ww_parse_u64(buf: &[u8], off: usize, end: usize, out_v: &mut [u64]) -> bool {
  if off >= end { return false }
  let mut p: usize = off
  let mut acc: u64 = 0u64
  while p < end {
    let b: u8 = buf[p]
    if !ww_is_digit(b) { return false }
    let d: u64 = (b - 48u8) as u64
    if acc > (18446744073709551615u64 - d) / 10u64 { return false }
    acc = acc * 10u64 + d
    p += 1usize
  }
  out_v[0usize] = acc
  true
}

// Parse `%id` starting at buf[p] == '%'; returns new cursor or end+1 on error.
fn ww_parse_vreg(buf: &[u8], off: usize, end: usize, out_id: &mut [i32]) -> usize {
  let p: usize = ww_skip_ws(buf, off, end)
  if p >= end || buf[p] != 37u8 { return end + 1usize }
  let mut q: usize = p + 1usize
  while q < end && ww_is_digit(buf[q]) { q += 1usize }
  if q == p + 1usize { return end + 1usize }
  let mut u: [u64; 1] = [0u64]
  if !ww_parse_u64(buf, p + 1usize, q, &mut u) { return end + 1usize }
  out_id[0usize] = u[0usize] as i32
  q
}

// Parse `bb<N>` starting at buf[p]; returns new cursor or end+1 on error.
fn ww_parse_bb_num(buf: &[u8], off: usize, end: usize, out_bb: &mut [i32]) -> usize {
  let p: usize = ww_skip_ws(buf, off, end)
  if !ww_starts_str(buf, p, end, "bb") { return end + 1usize }
  let mut q: usize = p + 2usize
  while q < end && ww_is_digit(buf[q]) { q += 1usize }
  if q == p + 2usize { return end + 1usize }
  let mut u: [u64; 1] = [0u64]
  if !ww_parse_u64(buf, p + 2usize, q, &mut u) { return end + 1usize }
  out_bb[0usize] = u[0usize] as i32
  q
}

// Parse ASCII decimal float string into f64 (handles sign, integer, fraction, exponent).
fn ww_parse_f64(buf: &[u8], off: usize, end: usize, out_v: &mut [f64]) -> bool {
  let mut p: usize = ww_skip_ws(buf, off, end)
  if p >= end { return false }
  let mut neg: bool = false
  if buf[p] == 45u8 { neg = true; p += 1usize }
  else if buf[p] == 43u8 { p += 1usize }
  if p >= end { return false }
  let mut val: f64 = 0.0
  let mut saw: bool = false
  while p < end && ww_is_digit(buf[p]) {
    val = val * 10.0 + (((buf[p] - 48u8) as i32) as f64)
    saw = true
    p += 1usize
  }
  let mut frac_scale: f64 = 1.0
  if p < end && buf[p] == 46u8 {
    p += 1usize
    while p < end && ww_is_digit(buf[p]) {
      val = val * 10.0 + (((buf[p] - 48u8) as i32) as f64)
      frac_scale = frac_scale * 10.0
      saw = true
      p += 1usize
    }
  }
  if frac_scale > 1.0 {
    val = val / frac_scale
  }
  if !saw { return false }
  if p < end && (buf[p] == 101u8 || buf[p] == 69u8) {
    p += 1usize
    let mut eneg: bool = false
    if p < end && buf[p] == 45u8 { eneg = true; p += 1usize }
    else if p < end && buf[p] == 43u8 { p += 1usize }
    let mut exp_v: i32 = 0i32
    let mut esaw: bool = false
    while p < end && ww_is_digit(buf[p]) {
      if exp_v < 1000i32 { exp_v = exp_v * 10i32 + ((buf[p] - 48u8) as i32) }
      esaw = true
      p += 1usize
    }
    if !esaw { return false }
    let mut k: i32 = 0i32
    while k < exp_v {
      if eneg { val = val / 10.0 } else { val = val * 10.0 }
      k += 1i32
    }
  }
  if neg { val = -val }
  out_v[0usize] = val
  true
}

// Software IEEE-754 f64 -> u64 bits (pure safe Phase, zero bitcast/unsafe needed!).
fn ww_f64_to_bits(x: f64) -> u64 {
  if x == 0.0 {
    if (1.0 / x) < 0.0 { return 0x8000000000000000u64 }
    return 0u64
  }
  if x != x {
    return 0x7FF8000000000000u64
  }
  let mut sign: u64 = 0u64
  let mut v: f64 = x
  if v < 0.0 {
    sign = 0x8000000000000000u64
    v = -v
  }
  if v > 1.7976931348623157e308 {
    return sign | 0x7FF0000000000000u64
  }
  let mut exp: i32 = 1023i32
  while v >= 2.0 && exp < 2047i32 {
    v = v * 0.5
    exp += 1i32
  }
  while v < 1.0 && exp > 0i32 {
    v = v * 2.0
    exp -= 1i32
  }
  if exp == 0i32 {
    let mut sub: f64 = v * 2251799813685248.0 // 2^51 for subnormal shift
    let mut sm: u64 = sub as u64
    if sm > 0x000FFFFFFFFFFFFFu64 { sm = 0x000FFFFFFFFFFFFFu64 }
    return sign | sm
  }
  let frac: f64 = (v - 1.0) * 4503599627370496.0 // 2^52
  let mut mant: u64 = frac as u64
  let rem: f64 = frac - (mant as f64)
  if rem > 0.5 || (rem == 0.5 && (mant & 1u64) != 0u64) {
    mant = mant + 1u64
    if mant >= 4503599627370496u64 {
      mant = 0u64
      exp += 1i32
    }
  }
  if exp >= 2047i32 {
    return sign | 0x7FF0000000000000u64
  }
  sign | ((exp as u64) << 52u64) | (mant & 0x000FFFFFFFFFFFFFu64)
}

// Software IEEE-754 f32 -> u32 bits (pure safe Phase, zero bitcast/unsafe needed!).
fn ww_f32_to_bits(x: f64) -> u32 {
  if x == 0.0 {
    if (1.0 / x) < 0.0 { return 0x80000000u32 }
    return 0u32
  }
  if x != x {
    return 0x7FC00000u32
  }
  let mut sign: u32 = 0u32
  let mut v: f64 = x
  if v < 0.0 {
    sign = 0x80000000u32
    v = -v
  }
  if v > 3.4028234663852886e38 {
    return sign | 0x7F800000u32
  }
  let mut exp: i32 = 127i32
  while v >= 2.0 && exp < 255i32 {
    v = v * 0.5
    exp += 1i32
  }
  while v < 1.0 && exp > 0i32 {
    v = v * 2.0
    exp -= 1i32
  }
  if exp == 0i32 {
    let sub: f64 = v * 4194304.0 // 2^22
    let mut sm: u32 = sub as u32
    if sm > 0x007FFFFFu32 { sm = 0x007FFFFFu32 }
    return sign | sm
  }
  let frac: f64 = (v - 1.0) * 8388608.0 // 2^23
  let mut mant: u32 = frac as u32
  let rem: f64 = frac - (mant as f64)
  if rem > 0.5 || (rem == 0.5 && (mant & 1u32) != 0u32) {
    mant = mant + 1u32
    if mant >= 8388608u32 {
      mant = 0u32
      exp += 1i32
    }
  }
  if exp >= 255i32 {
    return sign | 0x7F800000u32
  }
  sign | ((exp as u32) << 23u32) | (mant & 0x007FFFFFu32)
}

// Map MIR type text slice to internal code:
//   0=void, 1=i8, 2=u8, 3=i16, 4=u16, 5=i32, 6=u32, 7=i64, 8=u64, 9=f32, 10=f64, 11=bool, 12=char, -1=unsupported
fn ww_parse_type_text(buf: &[u8], off_in: usize, end_in: usize) -> i32 {
  let off: usize = ww_skip_ws(buf, off_in, end_in)
  let mut end: usize = end_in
  // Strip optional trailing interval refinement bracket (e.g. `i64 [0..=_]`).
  let mut br: usize = off
  while br < end && buf[br] != 91u8 { br += 1usize }
  if br > off && br < end { end = br }
  while end > off && ww_is_ws(buf[end - 1usize]) { end -= 1usize }
  if ww_eq_str(buf, off, end, "()") { return 0i32 }
  if ww_eq_str(buf, off, end, "i8") { return 1i32 }
  if ww_eq_str(buf, off, end, "u8") { return 2i32 }
  if ww_eq_str(buf, off, end, "i16") { return 3i32 }
  if ww_eq_str(buf, off, end, "u16") { return 4i32 }
  if ww_eq_str(buf, off, end, "i32") { return 5i32 }
  if ww_eq_str(buf, off, end, "u32") { return 6i32 }
  if ww_eq_str(buf, off, end, "i64") { return 7i32 }
  if ww_eq_str(buf, off, end, "u64") { return 8i32 }
  if ww_eq_str(buf, off, end, "f32") { return 9i32 }
  if ww_eq_str(buf, off, end, "f64") { return 10i32 }
  if ww_eq_str(buf, off, end, "bool") { return 11i32 }
  if ww_eq_str(buf, off, end, "char") { return 12i32 }
  if ww_eq_str(buf, off, end, "usize") { return 6i32 }
  if ww_eq_str(buf, off, end, "isize") { return 5i32 }
  -1i32
}

fn ww_type_from_steps(tk: i32, bits: i32, text_buf: &[u8], toff: usize, tlen: usize) -> i32 {
  if tk == TY_UNIT || tk == TY_NEVER { return 0i32 }
  if tk == TY_BOOL { return 11i32 }
  if tk == TY_CHAR { return 12i32 }
  if tk == TY_INT {
    if bits == 8i32 { return 1i32 }
    if bits == 16i32 { return 3i32 }
    if bits == 32i32 { return 5i32 }
    if bits == 64i32 { return 7i32 }
    return -1i32
  }
  if tk == TY_UINT {
    if bits == 8i32 { return 2i32 }
    if bits == 16i32 { return 4i32 }
    if bits == 32i32 { return 6i32 }
    if bits == 64i32 { return 8i32 }
    return -1i32
  }
  if tk == TY_FLOAT {
    if bits == 32i32 { return 9i32 }
    if bits == 64i32 { return 10i32 }
    return -1i32
  }
  if tk == TY_PTR || tk == TY_MUT_PTR {
    return 100i32 // slot pointer sentinel
  }
  ww_parse_type_text(text_buf, toff, toff + tlen)
}

fn ww_wasm_valtype(ty: i32) -> u8 {
  if ty == 0i32 { return WT_VOID }
  if ty == 7i32 || ty == 8i32 { return WT_I64 }
  if ty == 9i32 { return WT_F32 }
  if ty == 10i32 { return WT_F64 }
  WT_I32
}

fn ww_is_unsigned(ty: i32) -> bool {
  ty == 2i32 || ty == 4i32 || ty == 6i32 || ty == 8i32 || ty == 11i32 || ty == 12i32
}

fn ww_is_float(ty: i32) -> bool {
  ty == 9i32 || ty == 10i32
}

fn ww_is_64(ty: i32) -> bool {
  ty == 7i32 || ty == 8i32 || ty == 10i32
}

// Find RHS start after `=` on a `%v: T = <rhs>` line.
fn ww_find_rhs(buf: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && buf[p] != 61u8 { p += 1usize }
  if p >= end { return end }
  ww_skip_ws(buf, p + 1usize, end)
}

// Strip optional trailing `@line:col [name]` or legacy `:line tag` note (outside quotes).
fn ww_strip_note(buf: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  let mut last: usize = end
  let mut in_q: bool = false
  let mut qc: u8 = 0u8
  while p < end {
    let c: u8 = buf[p]
    if in_q {
      if c == 92u8 { p += 1usize }
      else if c == qc { in_q = false }
    } else if c == 34u8 || c == 39u8 {
      in_q = true
      qc = c
    } else if c == 64u8 && p > off && buf[p - 1usize] == 32u8 && p + 1usize < end && ww_is_digit(buf[p + 1usize]) {
      let mut q: usize = p + 1usize
      while q < end && ww_is_digit(buf[q]) { q += 1usize }
      if q < end && buf[q] == 58u8 && q + 1usize < end && ww_is_digit(buf[q + 1usize]) {
        q += 1usize
        while q < end && ww_is_digit(buf[q]) { q += 1usize }
        if q == end || buf[q] == 32u8 {
          last = p
        }
      }
    } else if c == 58u8 && p > off && buf[p - 1usize] == 32u8 && p + 1usize < end && ww_is_digit(buf[p + 1usize]) {
      let mut q: usize = p + 1usize
      while q < end && ww_is_digit(buf[q]) { q += 1usize }
      if q == end || buf[q] == 32u8 {
        last = p
      }
    }
    p += 1usize
  }
  while last > off && ww_is_ws(buf[last - 1usize]) { last -= 1usize }
  last
}

// Emit narrowing/masking for sub-32-bit integer arithmetic/casts when needed.
fn ww_emit_subword_norm(code: &mut [u8], pos: &mut [usize], ty: i32) -> bool {
  if ty == 2i32 { // u8
    if !ww_emit_byte(code, pos, 0x41u8) { return false } // i32.const 0xff
    if !ww_emit_sleb_i64(code, pos, 255i64) { return false }
    return ww_emit_byte(code, pos, 0x71u8) // i32.and
  }
  if ty == 4i32 { // u16
    if !ww_emit_byte(code, pos, 0x41u8) { return false }
    if !ww_emit_sleb_i64(code, pos, 65535i64) { return false }
    return ww_emit_byte(code, pos, 0x71u8)
  }
  if ty == 1i32 { // i8 sign-extend
    if !ww_emit_byte(code, pos, 0x41u8) { return false }
    if !ww_emit_sleb_i64(code, pos, 24i64) { return false }
    if !ww_emit_byte(code, pos, 0x74u8) { return false } // i32.shl
    if !ww_emit_byte(code, pos, 0x41u8) { return false }
    if !ww_emit_sleb_i64(code, pos, 24i64) { return false }
    return ww_emit_byte(code, pos, 0x75u8) // i32.shr_s
  }
  if ty == 3i32 { // i16 sign-extend
    if !ww_emit_byte(code, pos, 0x41u8) { return false }
    if !ww_emit_sleb_i64(code, pos, 16i64) { return false }
    if !ww_emit_byte(code, pos, 0x74u8) { return false }
    if !ww_emit_byte(code, pos, 0x41u8) { return false }
    if !ww_emit_sleb_i64(code, pos, 16i64) { return false }
    return ww_emit_byte(code, pos, 0x75u8)
  }
  true
}

fn ww_emit_local_get(code: &mut [u8], pos: &mut [usize], idx: usize) -> bool {
  if !ww_emit_byte(code, pos, 0x20u8) { return false }
  ww_emit_uleb(code, pos, idx as u64)
}

fn ww_emit_local_set(code: &mut [u8], pos: &mut [usize], idx: usize) -> bool {
  if !ww_emit_byte(code, pos, 0x21u8) { return false }
  ww_emit_uleb(code, pos, idx as u64)
}

fn ww_find_var_slot(
  var_id: &[i32], var_cnt: usize, id: i32
) -> i32 {
  let mut i: usize = 0usize
  while i < var_cnt {
    if var_id[i] == id {
      return i as i32
    }
    i += 1usize
  }
  -1i32
}

fn ww_find_fn(
  text_buf: &[u8], fn_name_off: &[usize], fn_name_len: &[usize], fn_cnt: usize,
  name_buf: &[u8], off: usize, end: usize
) -> i32 {
  let n: usize = end - off
  let mut i: usize = 0usize
  while i < fn_cnt {
    if fn_name_len[i] == n {
      let mut eq: bool = true
      let fo: usize = fn_name_off[i]
      let mut j: usize = 0usize
      while j < n {
        if text_buf[fo + j] != name_buf[off + j] {
          eq = false
          break
        }
        j += 1usize
      }
      if eq { return i as i32 }
    }
    i += 1usize
  }
  -1i32
}

fn ww_find_bb(bb_nums: &[i32], bb_cnt: usize, target_bb: i32) -> i32 {
  let mut i: usize = 0usize
  while i < bb_cnt {
    if bb_nums[i] == target_bb { return i as i32 }
    i += 1usize
  }
  -1i32
}

fn ww_emit_binop_opcode(code: &mut [u8], pos: &mut [usize], op_buf: &[u8], os: usize, oe: usize, ty: i32) -> i32 {
  let wt: u8 = ww_wasm_valtype(ty)
  let uns: bool = ww_is_unsigned(ty)
  if wt == WT_F64 {
    if ww_eq_str(op_buf, os, oe, "add") { return if ww_emit_byte(code, pos, 0xA0u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "sub") { return if ww_emit_byte(code, pos, 0xA1u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "mul") { return if ww_emit_byte(code, pos, 0xA2u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "div") { return if ww_emit_byte(code, pos, 0xA3u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "eq") { return if ww_emit_byte(code, pos, 0x61u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "ne") { return if ww_emit_byte(code, pos, 0x62u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "lt") { return if ww_emit_byte(code, pos, 0x63u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "gt") { return if ww_emit_byte(code, pos, 0x64u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "le") { return if ww_emit_byte(code, pos, 0x65u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "ge") { return if ww_emit_byte(code, pos, 0x66u8) { 0i32 } else { -1i32 } }
    return -2i32
  }
  if wt == WT_F32 {
    if ww_eq_str(op_buf, os, oe, "add") { return if ww_emit_byte(code, pos, 0x92u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "sub") { return if ww_emit_byte(code, pos, 0x93u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "mul") { return if ww_emit_byte(code, pos, 0x94u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "div") { return if ww_emit_byte(code, pos, 0x95u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "eq") { return if ww_emit_byte(code, pos, 0x5Bu8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "ne") { return if ww_emit_byte(code, pos, 0x5Cu8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "lt") { return if ww_emit_byte(code, pos, 0x5Du8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "gt") { return if ww_emit_byte(code, pos, 0x5Eu8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "le") { return if ww_emit_byte(code, pos, 0x5Fu8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "ge") { return if ww_emit_byte(code, pos, 0x60u8) { 0i32 } else { -1i32 } }
    return -2i32
  }
  if wt == WT_I64 {
    if ww_eq_str(op_buf, os, oe, "add") { return if ww_emit_byte(code, pos, 0x7Cu8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "sub") { return if ww_emit_byte(code, pos, 0x7Du8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "mul") { return if ww_emit_byte(code, pos, 0x7Eu8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "div") { return if ww_emit_byte(code, pos, if uns { 0x80u8 } else { 0x7Fu8 }) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "rem") { return if ww_emit_byte(code, pos, if uns { 0x82u8 } else { 0x81u8 }) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "bitand") || ww_eq_str(op_buf, os, oe, "and") { return if ww_emit_byte(code, pos, 0x83u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "bitor") || ww_eq_str(op_buf, os, oe, "or") { return if ww_emit_byte(code, pos, 0x84u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "bitxor") || ww_eq_str(op_buf, os, oe, "xor") { return if ww_emit_byte(code, pos, 0x85u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "shl") { return if ww_emit_byte(code, pos, 0x86u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "shr") { return if ww_emit_byte(code, pos, if uns { 0x88u8 } else { 0x87u8 }) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "eq") { return if ww_emit_byte(code, pos, 0x51u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "ne") { return if ww_emit_byte(code, pos, 0x52u8) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "lt") { return if ww_emit_byte(code, pos, if uns { 0x54u8 } else { 0x53u8 }) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "gt") { return if ww_emit_byte(code, pos, if uns { 0x56u8 } else { 0x55u8 }) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "le") { return if ww_emit_byte(code, pos, if uns { 0x58u8 } else { 0x57u8 }) { 0i32 } else { -1i32 } }
    if ww_eq_str(op_buf, os, oe, "ge") { return if ww_emit_byte(code, pos, if uns { 0x5Au8 } else { 0x59u8 }) { 0i32 } else { -1i32 } }
    return -2i32
  }
  // i32 / sub-32 / bool / char
  if ww_eq_str(op_buf, os, oe, "add") { return if ww_emit_byte(code, pos, 0x6Au8) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "sub") { return if ww_emit_byte(code, pos, 0x6Bu8) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "mul") { return if ww_emit_byte(code, pos, 0x6Cu8) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "div") { return if ww_emit_byte(code, pos, if uns { 0x6Eu8 } else { 0x6Du8 }) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "rem") { return if ww_emit_byte(code, pos, if uns { 0x70u8 } else { 0x6Fu8 }) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "bitand") || ww_eq_str(op_buf, os, oe, "and") { return if ww_emit_byte(code, pos, 0x71u8) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "bitor") || ww_eq_str(op_buf, os, oe, "or") { return if ww_emit_byte(code, pos, 0x72u8) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "bitxor") || ww_eq_str(op_buf, os, oe, "xor") { return if ww_emit_byte(code, pos, 0x73u8) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "shl") { return if ww_emit_byte(code, pos, 0x74u8) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "shr") { return if ww_emit_byte(code, pos, if uns { 0x76u8 } else { 0x75u8 }) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "eq") { return if ww_emit_byte(code, pos, 0x46u8) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "ne") { return if ww_emit_byte(code, pos, 0x47u8) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "lt") { return if ww_emit_byte(code, pos, if uns { 0x49u8 } else { 0x48u8 }) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "gt") { return if ww_emit_byte(code, pos, if uns { 0x4Bu8 } else { 0x4Au8 }) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "le") { return if ww_emit_byte(code, pos, if uns { 0x4Du8 } else { 0x4Cu8 }) { 0i32 } else { -1i32 } }
  if ww_eq_str(op_buf, os, oe, "ge") { return if ww_emit_byte(code, pos, if uns { 0x4Fu8 } else { 0x4Eu8 }) { 0i32 } else { -1i32 } }
  -2i32
}

fn ww_emit_cast_op(code: &mut [u8], pos: &mut [usize], from_ty: i32, to_ty: i32) -> bool {
  let fw: u8 = ww_wasm_valtype(from_ty)
  let tw: u8 = ww_wasm_valtype(to_ty)
  if fw == tw {
    return ww_emit_subword_norm(code, pos, to_ty)
  }
  if fw == WT_I64 && tw == WT_I32 {
    if !ww_emit_byte(code, pos, 0xA7u8) { return false } // i32.wrap_i64
    return ww_emit_subword_norm(code, pos, to_ty)
  }
  if fw == WT_I32 && tw == WT_I64 {
    let op: u8 = if ww_is_unsigned(from_ty) { 0xADu8 } else { 0xACu8 } // extend_u / extend_s
    return ww_emit_byte(code, pos, op)
  }
  if fw == WT_F64 && tw == WT_F32 {
    return ww_emit_byte(code, pos, 0xB6u8) // f32.demote_f64
  }
  if fw == WT_F32 && tw == WT_F64 {
    return ww_emit_byte(code, pos, 0xBBu8) // f64.promote_f32
  }
  if fw == WT_F64 && tw == WT_I32 {
    let op: u8 = if ww_is_unsigned(to_ty) { 0xABu8 } else { 0xAAu8 } // i32.trunc_f64_{u,s}
    if !ww_emit_byte(code, pos, op) { return false }
    return ww_emit_subword_norm(code, pos, to_ty)
  }
  if fw == WT_F32 && tw == WT_I32 {
    let op: u8 = if ww_is_unsigned(to_ty) { 0xA9u8 } else { 0xA8u8 } // i32.trunc_f32_{u,s}
    if !ww_emit_byte(code, pos, op) { return false }
    return ww_emit_subword_norm(code, pos, to_ty)
  }
  if fw == WT_F64 && tw == WT_I64 {
    return ww_emit_byte(code, pos, if ww_is_unsigned(to_ty) { 0xB1u8 } else { 0xB0u8 })
  }
  if fw == WT_F32 && tw == WT_I64 {
    return ww_emit_byte(code, pos, if ww_is_unsigned(to_ty) { 0xAFu8 } else { 0xAEu8 })
  }
  if fw == WT_I32 && tw == WT_F64 {
    return ww_emit_byte(code, pos, if ww_is_unsigned(from_ty) { 0xB8u8 } else { 0xB7u8 })
  }
  if fw == WT_I32 && tw == WT_F32 {
    return ww_emit_byte(code, pos, if ww_is_unsigned(from_ty) { 0xB3u8 } else { 0xB2u8 })
  }
  if fw == WT_I64 && tw == WT_F64 {
    return ww_emit_byte(code, pos, if ww_is_unsigned(from_ty) { 0xBAu8 } else { 0xB9u8 })
  }
  if fw == WT_I64 && tw == WT_F32 {
    return ww_emit_byte(code, pos, if ww_is_unsigned(from_ty) { 0xB5u8 } else { 0xB4u8 })
  }
  false
}

// Emit phi edge assignments for transition `from_bb_idx -> target_bb_idx` using parallel-copy temps.
fn ww_emit_phi_edge(
  code: &mut [u8], pos: &mut [usize],
  phi_cnt: usize, phi_bb: &[i32], phi_dest_loc: &[usize], phi_tmp_loc: &[usize],
  phi_edge_cnt: &[usize], phi_edge_from: &[i32], phi_edge_src_loc: &[usize],
  from_bb_num: i32, target_bb_idx: i32
) -> bool {
  let mut matched: usize = 0usize
  let mut i: usize = 0usize
  while i < phi_cnt {
    if phi_bb[i] == target_bb_idx {
      let ec: usize = phi_edge_cnt[i]
      let base: usize = i * MAX_PHI_EDGES
      let mut j: usize = 0usize
      while j < ec {
        if phi_edge_from[base + j] == from_bb_num {
          if !ww_emit_local_get(code, pos, phi_edge_src_loc[base + j]) { return false }
          if !ww_emit_local_set(code, pos, phi_tmp_loc[i]) { return false }
          matched += 1usize
        }
        j += 1usize
      }
    }
    i += 1usize
  }
  if matched == 0usize { return true }
  i = 0usize
  while i < phi_cnt {
    if phi_bb[i] == target_bb_idx {
      let ec: usize = phi_edge_cnt[i]
      let base: usize = i * MAX_PHI_EDGES
      let mut j: usize = 0usize
      while j < ec {
        if phi_edge_from[base + j] == from_bb_num {
          if !ww_emit_local_get(code, pos, phi_tmp_loc[i]) { return false }
          if !ww_emit_local_set(code, pos, phi_dest_loc[i]) { return false }
        }
        j += 1usize
      }
    }
    i += 1usize
  }
  true
}

// Parse one `fn <name>(params...) -> <ret>` line into fn tables (supports composite & pointer types).
fn ww_parse_fn_sig(
  text_buf: &[u8], off: usize, end: usize,
  fn_idx: usize,
  fn_name_off: &mut [usize], fn_name_len: &mut [usize],
  fn_ret_ty: &mut [i32],
  fn_param_cnt: &mut [usize],
  fn_param_ids: &mut [i32],
  fn_param_tys: &mut [i32],
  st_name_off: &[usize], st_name_len: &[usize], st_cnt: usize,
  arr_elem_ty: &mut [i32], arr_len: &mut [usize], arr_cnt: &mut [usize],
  sl_elem_ty: &mut [i32], sl_cnt: &mut [usize],
  pt_elem_ty: &mut [i32], pt_cnt: &mut [usize]
) -> bool {
  let mut p: usize = ww_skip_ws(text_buf, off, end)
  if !ww_starts_str(text_buf, p, end, "fn ") { return false }
  p = ww_skip_ws(text_buf, p + 3usize, end)
  let ns: usize = p
  while p < end && ww_is_ident(text_buf[p]) { p += 1usize }
  if p == ns { return false }
  fn_name_off[fn_idx] = ns
  fn_name_len[fn_idx] = p - ns
  p = ww_skip_ws(text_buf, p, end)
  if p >= end || text_buf[p] != 40u8 { return false }
  p += 1usize
  let base: usize = fn_idx * MAX_PARAMS
  let mut pc: usize = 0usize
  let mut vid: [i32; 1] = [0i32]
  while p < end {
    p = ww_skip_ws(text_buf, p, end)
    if p < end && text_buf[p] == 41u8 {
      p += 1usize
      break
    }
    // Optional `let` / `inout` / `sink` qualifier before `%id`
    if ww_starts_str(text_buf, p, end, "let ") { p = ww_skip_ws(text_buf, p + 4usize, end) }
    else if ww_starts_str(text_buf, p, end, "inout ") { p = ww_skip_ws(text_buf, p + 6usize, end) }
    else if ww_starts_str(text_buf, p, end, "sink ") { p = ww_skip_ws(text_buf, p + 5usize, end) }
    let np: usize = ww_parse_vreg(text_buf, p, end, &mut vid)
    if np > end { return false }
    p = ww_skip_ws(text_buf, np, end)
    // Optional `"name"` label
    if p < end && text_buf[p] == 34u8 {
      p += 1usize
      while p < end && text_buf[p] != 34u8 { p += 1usize }
      if p >= end { return false }
      p = ww_skip_ws(text_buf, p + 1usize, end)
    }
    if p >= end || text_buf[p] != 58u8 { return false }
    p = ww_skip_ws(text_buf, p + 1usize, end)
    let ts: usize = p
    while p < end && text_buf[p] != 44u8 && text_buf[p] != 41u8 { p += 1usize }
    let pty: i32 = ww_parse_type_ext(
      text_buf, ts, p, text_buf, st_name_off, st_name_len, st_cnt,
      arr_elem_ty, arr_len, arr_cnt, sl_elem_ty, sl_cnt, pt_elem_ty, pt_cnt, 0i32
    )
    if pty < 0i32 || pc >= MAX_PARAMS { return false }
    fn_param_ids[base + pc] = vid[0usize]
    fn_param_tys[base + pc] = pty
    pc += 1usize
    if p < end && text_buf[p] == 44u8 { p += 1usize }
  }
  fn_param_cnt[fn_idx] = pc
  p = ww_skip_ws(text_buf, p, end)
  if !ww_starts_str(text_buf, p, end, "->") {
    fn_ret_ty[fn_idx] = 0i32
    return true
  }
  let rty: i32 = ww_parse_type_ext(
    text_buf, p + 2usize, end, text_buf, st_name_off, st_name_len, st_cnt,
    arr_elem_ty, arr_len, arr_cnt, sl_elem_ty, sl_cnt, pt_elem_ty, pt_cnt, 0i32
  )
  if rty < 0i32 { return false }
  fn_ret_ty[fn_idx] = rty
  true
}

// Public entry point: lowers `mir_src` text into a standalone zero-import .wasm binary in `out_wasm`.
// Returns generated byte count (> 0) on success, or negative WW_ERR_* code with reason in `out_err`.
pub fn compile_mir_to_wasm(
  mir_src: &[u8],
  out_wasm: &mut [u8],
  out_err: &mut [u8]
) -> i64 {
  let mut text_buf = tensor<u8>[196608usize](0u8)
  let mut type_kind = tensor<i32>[4096usize](0i32)
  let mut type_a = tensor<i32>[4096usize](0i32)
  let mut type_b = tensor<i32>[4096usize](0i32)
  let mut type_c = tensor<i32>[4096usize](0i32)
  let mut step_kind = tensor<i32>[4096usize](0i32)
  let mut step_dest = tensor<i32>[4096usize](0i32)
  let mut step_type = tensor<i32>[4096usize](0i32)
  let mut step_fn = tensor<i32>[4096usize](0i32)
  let mut step_block = tensor<i32>[4096usize](0i32)
  let mut step_a = tensor<i32>[4096usize](0i32)
  let mut step_b = tensor<i32>[4096usize](0i32)
  let mut step_c = tensor<i32>[4096usize](0i32)
  let mut step_d = tensor<i32>[4096usize](0i32)
  let mut step_i64 = tensor<i64>[4096usize](0i64)
  let mut step_u64 = tensor<u64>[4096usize](0u64)
  let mut step_flags = tensor<i32>[4096usize](0i32)
  let mut counts = tensor<usize>[16usize](0usize)

  let prc: i32 = parse_steps(
    mir_src,
    text_buf.as_flat_mut(),
    type_kind.as_flat_mut(), type_a.as_flat_mut(), type_b.as_flat_mut(), type_c.as_flat_mut(),
    step_kind.as_flat_mut(), step_dest.as_flat_mut(), step_type.as_flat_mut(),
    step_fn.as_flat_mut(), step_block.as_flat_mut(),
    step_a.as_flat_mut(), step_b.as_flat_mut(),
    step_c.as_flat_mut(), step_d.as_flat_mut(),
    step_i64.as_flat_mut(), step_u64.as_flat_mut(),
    step_flags.as_flat_mut(),
    counts.as_flat_mut()
  )
  if prc != ST_OK {
    return ww_err(out_err, steps_err_msg(prc), WW_ERR_PARSE)
  }
  let step_cnt: usize = counts[4usize]
  let fn_total: usize = counts[2usize]
  if fn_total == 0usize {
    return ww_err(out_err, "no functions in MIR module", WW_ERR_NO_FUNCTIONS)
  }
  if fn_total > MAX_FNS {
    return ww_err(out_err, "too many functions for wasm writer table", WW_ERR_CAPACITY)
  }

  // Composite type tables (structs, arrays, slices, pointers)
  let mut st_name_off = tensor<usize>[32usize](0usize)
  let mut st_name_len = tensor<usize>[32usize](0usize)
  let mut st_fld_start = tensor<usize>[32usize](0usize)
  let mut st_fld_cnt = tensor<usize>[32usize](0usize)
  let mut st_size = tensor<usize>[32usize](0usize)
  let mut st_align = tensor<usize>[32usize](1usize)
  let mut st_cnt: usize = 0usize
  let mut fld_name_off = tensor<usize>[256usize](0usize)
  let mut fld_name_len = tensor<usize>[256usize](0usize)
  let mut fld_ty = tensor<i32>[256usize](0i32)
  let mut fld_off = tensor<usize>[256usize](0usize)
  let mut fld_cnt: usize = 0usize
  let mut arr_elem_ty = tensor<i32>[64usize](0i32)
  let mut arr_len = tensor<usize>[64usize](0usize)
  let mut arr_cnt: [usize; 1] = [0usize]
  let mut sl_elem_ty = tensor<i32>[64usize](0i32)
  let mut sl_cnt: [usize; 1] = [0usize]
  let mut pt_elem_ty = tensor<i32>[128usize](0i32)
  let mut pt_cnt: [usize; 1] = [0usize]
  let mut uses_mem: bool = false

  // Pass 0a: register all struct names (allows pointer forward/self references)
  let mut si: usize = 0usize
  while si < step_cnt {
    if step_kind[si] == SK_STRUCT_OPEN {
      if st_cnt >= MAX_STRUCTS {
        return ww_err(out_err, "too many structs for wasm writer", WW_ERR_CAPACITY)
      }
      let lo: usize = step_a[si] as usize
      let le: usize = lo + (step_b[si] as usize)
      let main_end: usize = ww_strip_note(text_buf.as_flat(), lo, le)
      let mut p: usize = ww_skip_ws(text_buf.as_flat(), lo, main_end)
      if !ww_starts_str(text_buf.as_flat(), p, main_end, "struct ") {
        return ww_err(out_err, "malformed struct header", WW_ERR_SYNTAX)
      }
      let ns: usize = ww_skip_ws(text_buf.as_flat(), p + 7usize, main_end)
      let mut ne: usize = ns
      while ne < main_end && ww_is_ident(text_buf[ne]) { ne += 1usize }
      if ne == ns { return ww_err(out_err, "missing struct name", WW_ERR_SYNTAX) }
      st_name_off[st_cnt] = ns
      st_name_len[st_cnt] = ne - ns
      st_fld_start[st_cnt] = 0usize
      st_fld_cnt[st_cnt] = 0usize
      st_size[st_cnt] = 0usize
      st_align[st_cnt] = 1usize
      st_cnt += 1usize
      uses_mem = true
    }
    si += 1usize
  }

  // Pass 0b: parse struct fields (nested by-value structs resolved in order)
  let mut cur_st: i32 = -1i32
  let mut st_seen: usize = 0usize
  si = 0usize
  while si < step_cnt {
    let sk: i32 = step_kind[si]
    if sk == SK_STRUCT_OPEN {
      cur_st = st_seen as i32
      st_fld_start[st_seen] = fld_cnt
      st_fld_cnt[st_seen] = 0usize
      st_seen += 1usize
    } else if sk == SK_CLOSE_BRACE && cur_st >= 0i32 {
      let csi: usize = cur_st as usize
      let base: usize = st_fld_start[csi]
      let cnt: usize = st_fld_cnt[csi]
      let mut off_acc: usize = 0usize
      let mut max_al: usize = 1usize
      let mut f_i: usize = 0usize
      while f_i < cnt {
        let fty: i32 = fld_ty[base + f_i]
        let fal: usize = ww_type_align(fty, st_align.as_flat(), arr_elem_ty.as_flat())
        let fsz: usize = ww_type_size(fty, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
        off_acc = ww_align_up(off_acc, fal)
        fld_off[base + f_i] = off_acc
        off_acc += fsz
        if fal > max_al { max_al = fal }
        f_i += 1usize
      }
      st_align[csi] = max_al
      st_size[csi] = ww_align_up(off_acc, max_al)
      cur_st = -1i32
    } else if sk == SK_STRUCT_FIELD && cur_st >= 0i32 {
      if fld_cnt >= MAX_FIELDS {
        return ww_err(out_err, "too many struct fields", WW_ERR_CAPACITY)
      }
      let lo: usize = step_a[si] as usize
      let le: usize = lo + (step_b[si] as usize)
      let main_end: usize = ww_strip_note(text_buf.as_flat(), lo, le)
      let mut p: usize = ww_skip_ws(text_buf.as_flat(), lo, main_end)
      let ns: usize = p
      while p < main_end && ww_is_ident(text_buf[p]) { p += 1usize }
      if p == ns { return ww_err(out_err, "missing struct field name", WW_ERR_SYNTAX) }
      let nlen: usize = p - ns
      p = ww_skip_ws(text_buf.as_flat(), p, main_end)
      if p >= main_end || text_buf[p] != 58u8 {
        return ww_err(out_err, "expected ':' in struct field", WW_ERR_SYNTAX)
      }
      let ts: usize = ww_skip_ws(text_buf.as_flat(), p + 1usize, main_end)
      let mut te: usize = main_end
      while te > ts && (ww_is_ws(text_buf[te - 1usize]) || text_buf[te - 1usize] == 44u8) {
        te -= 1usize
      }
      let fty: i32 = ww_parse_type_ext(
        text_buf.as_flat(), ts, te, text_buf.as_flat(),
        st_name_off.as_flat(), st_name_len.as_flat(), st_cnt,
        arr_elem_ty.as_flat_mut(), arr_len.as_flat_mut(), &mut arr_cnt,
        sl_elem_ty.as_flat_mut(), &mut sl_cnt,
        pt_elem_ty.as_flat_mut(), &mut pt_cnt, 0i32
      )
      if fty < 0i32 || fty == 0i32 {
        return ww_err(out_err, "unsupported struct field type", WW_ERR_UNSUPPORTED_TYPE)
      }
      fld_name_off[fld_cnt] = ns
      fld_name_len[fld_cnt] = nlen
      fld_ty[fld_cnt] = fty
      fld_off[fld_cnt] = 0usize
      fld_cnt += 1usize
      st_fld_cnt[cur_st as usize] = st_fld_cnt[cur_st as usize] + 1usize
    }
    si += 1usize
  }

  // Pass 1: collect all function signatures + validate opcodes + detect linear-memory usage
  let mut fn_name_off = tensor<usize>[64usize](0usize)
  let mut fn_name_len = tensor<usize>[64usize](0usize)
  let mut fn_ret_ty = tensor<i32>[64usize](0i32)
  let mut fn_param_cnt = tensor<usize>[64usize](0usize)
  let mut fn_param_ids = tensor<i32>[1024usize](0i32)
  let mut fn_param_tys = tensor<i32>[1024usize](0i32)

  let mut fi_seen: usize = 0usize
  si = 0usize
  while si < step_cnt {
    let sk: i32 = step_kind[si]
    if sk == SK_FN_SIG {
      let lo: usize = step_a[si] as usize
      let le: usize = lo + (step_b[si] as usize)
      let main_end: usize = ww_strip_note(text_buf.as_flat(), lo, le)
      if !ww_parse_fn_sig(
        text_buf.as_flat(), lo, main_end, fi_seen,
        fn_name_off.as_flat_mut(), fn_name_len.as_flat_mut(),
        fn_ret_ty.as_flat_mut(), fn_param_cnt.as_flat_mut(),
        fn_param_ids.as_flat_mut(), fn_param_tys.as_flat_mut(),
        st_name_off.as_flat(), st_name_len.as_flat(), st_cnt,
        arr_elem_ty.as_flat_mut(), arr_len.as_flat_mut(), &mut arr_cnt,
        sl_elem_ty.as_flat_mut(), &mut sl_cnt,
        pt_elem_ty.as_flat_mut(), &mut pt_cnt
      ) {
        return ww_err(out_err, "unsupported or malformed fn signature", WW_ERR_UNSUPPORTED_TYPE)
      }
      if ww_is_mem_ty(fn_ret_ty[fi_seen]) { uses_mem = true }
      let mut pi: usize = 0usize
      let pbase: usize = fi_seen * MAX_PARAMS
      while pi < fn_param_cnt[fi_seen] {
        if ww_is_mem_ty(fn_param_tys[pbase + pi]) { uses_mem = true }
        pi += 1usize
      }
      fi_seen += 1usize
    } else if sk == SK_MAKE_AGG || sk == SK_FIELD_GET || sk == SK_FIELD_ADDR ||
              sk == SK_INDEX_GET || sk == SK_INDEX_SET || sk == SK_INDEX_ADDR ||
              sk == SK_SLICE_VIEW || sk == SK_REGION_ENTER || sk == SK_REGION_EXIT ||
              sk == SK_REGION_ALLOC {
      uses_mem = true
    } else if sk == SK_SLOT_ALLOC {
      let lo: usize = step_a[si] as usize
      let le: usize = lo + (step_b[si] as usize)
      let main_end: usize = ww_strip_note(text_buf.as_flat(), lo, le)
      let rhs: usize = ww_find_rhs(text_buf.as_flat(), lo, main_end)
      let sty: i32 = ww_parse_type_ext(
        text_buf.as_flat(), rhs + 10usize, main_end, text_buf.as_flat(),
        st_name_off.as_flat(), st_name_len.as_flat(), st_cnt,
        arr_elem_ty.as_flat_mut(), arr_len.as_flat_mut(), &mut arr_cnt,
        sl_elem_ty.as_flat_mut(), &mut sl_cnt,
        pt_elem_ty.as_flat_mut(), &mut pt_cnt, 0i32
      )
      if sty >= 0i32 && ww_is_agg_ty(sty) {
        uses_mem = true
      }
    } else if sk != SK_MODULE_OPEN && sk != SK_STRUCT_OPEN && sk != SK_STRUCT_FIELD &&
              sk != SK_FN_OPEN && sk != SK_BLOCK_HDR &&
              sk != SK_CLOSE_BRACE && sk != SK_BLANK && sk != SK_FN_ATTR && sk != SK_FN_CONTRACT &&
              sk != SK_CONST_UNIT && sk != SK_CONST_BOOL && sk != SK_CONST_INT &&
              sk != SK_CONST_UINT && sk != SK_CONST_FLOAT && sk != SK_CONST_CHAR &&
              sk != SK_COPY && sk != SK_PHI && sk != SK_SELECT && sk != SK_BINOP &&
              sk != SK_UNOP && sk != SK_CAST && sk != SK_LOAD &&
              sk != SK_STORE && sk != SK_CALL && sk != SK_ASSERT && sk != SK_ASSUME_FACT &&
              sk != SK_DROP && sk != SK_MARK && sk != SK_GOTO && sk != SK_BRANCH &&
              sk != SK_RETURN && sk != SK_TRAP && sk != SK_UNREACHABLE {
      return ww_err(out_err, "unsupported MIR step opcode for zero-import wasm writer", WW_ERR_UNSUPPORTED_OP)
    }
    si += 1usize
  }
  if fi_seen != fn_total {
    return ww_err(out_err, "function signature count mismatch", WW_ERR_SYNTAX)
  }

  let alloc_fn_idx: usize = fn_total
  let memcpy_fn_idx: usize = fn_total + 1usize
  let total_wasm_fns: usize = if uses_mem { fn_total + 2usize } else { fn_total }
  let total_exports: usize = if uses_mem { fn_total + 1usize } else { fn_total }

  // Build Type (1), Function (3), Memory (5, optional), Global (6, optional), Export (7), and Code (10)
  let mut sec_type = tensor<u8>[65536usize](0u8)
  let mut sec_type_pos: [usize; 1] = [0usize]
  let mut sec_fn = tensor<u8>[65536usize](0u8)
  let mut sec_fn_pos: [usize; 1] = [0usize]
  let mut sec_mem = tensor<u8>[64usize](0u8)
  let mut sec_mem_pos: [usize; 1] = [0usize]
  let mut sec_glob = tensor<u8>[64usize](0u8)
  let mut sec_glob_pos: [usize; 1] = [0usize]
  let mut sec_exp = tensor<u8>[65536usize](0u8)
  let mut sec_exp_pos: [usize; 1] = [0usize]
  let mut sec_code = tensor<u8>[65536usize](0u8)
  let mut sec_code_pos: [usize; 1] = [0usize]

  if !ww_emit_uleb(sec_type.as_flat_mut(), &mut sec_type_pos, total_wasm_fns as u64) ||
     !ww_emit_uleb(sec_fn.as_flat_mut(), &mut sec_fn_pos, total_wasm_fns as u64) ||
     !ww_emit_uleb(sec_exp.as_flat_mut(), &mut sec_exp_pos, total_exports as u64) ||
     !ww_emit_uleb(sec_code.as_flat_mut(), &mut sec_code_pos, total_wasm_fns as u64) {
    return ww_err(out_err, "section header capacity exceeded", WW_ERR_CAPACITY)
  }

  let mut fi: usize = 0usize
  while fi < fn_total {
    let pc: usize = fn_param_cnt[fi]
    let pbase: usize = fi * MAX_PARAMS
    if !ww_emit_byte(sec_type.as_flat_mut(), &mut sec_type_pos, 0x60u8) ||
       !ww_emit_uleb(sec_type.as_flat_mut(), &mut sec_type_pos, pc as u64) {
      return ww_err(out_err, "type section capacity exceeded", WW_ERR_CAPACITY)
    }
    let mut pi: usize = 0usize
    while pi < pc {
      if !ww_emit_byte(sec_type.as_flat_mut(), &mut sec_type_pos, ww_wasm_valtype(fn_param_tys[pbase + pi])) {
        return ww_err(out_err, "type section capacity exceeded", WW_ERR_CAPACITY)
      }
      pi += 1usize
    }
    let rty: i32 = fn_ret_ty[fi]
    if rty == 0i32 {
      if !ww_emit_uleb(sec_type.as_flat_mut(), &mut sec_type_pos, 0u64) {
        return ww_err(out_err, "type section capacity exceeded", WW_ERR_CAPACITY)
      }
    } else {
      if !ww_emit_uleb(sec_type.as_flat_mut(), &mut sec_type_pos, 1u64) ||
         !ww_emit_byte(sec_type.as_flat_mut(), &mut sec_type_pos, ww_wasm_valtype(rty)) {
        return ww_err(out_err, "type section capacity exceeded", WW_ERR_CAPACITY)
      }
    }
    if !ww_emit_uleb(sec_fn.as_flat_mut(), &mut sec_fn_pos, fi as u64) {
      return ww_err(out_err, "function section capacity exceeded", WW_ERR_CAPACITY)
    }
    if !ww_emit_name(sec_exp.as_flat_mut(), &mut sec_exp_pos, text_buf.as_flat(), fn_name_off[fi], fn_name_len[fi]) ||
       !ww_emit_byte(sec_exp.as_flat_mut(), &mut sec_exp_pos, 0x00u8) ||
       !ww_emit_uleb(sec_exp.as_flat_mut(), &mut sec_exp_pos, fi as u64) {
      return ww_err(out_err, "export section capacity exceeded", WW_ERR_CAPACITY)
    }
    fi += 1usize
  }

  if uses_mem {
    // Helper type #1: $__ww_alloc(i32) -> i32
    if !ww_emit_byte(sec_type.as_flat_mut(), &mut sec_type_pos, 0x60u8) ||
       !ww_emit_uleb(sec_type.as_flat_mut(), &mut sec_type_pos, 1u64) ||
       !ww_emit_byte(sec_type.as_flat_mut(), &mut sec_type_pos, WT_I32) ||
       !ww_emit_uleb(sec_type.as_flat_mut(), &mut sec_type_pos, 1u64) ||
       !ww_emit_byte(sec_type.as_flat_mut(), &mut sec_type_pos, WT_I32) ||
       !ww_emit_uleb(sec_fn.as_flat_mut(), &mut sec_fn_pos, alloc_fn_idx as u64) {
      return ww_err(out_err, "helper alloc type capacity exceeded", WW_ERR_CAPACITY)
    }
    // Helper type #2: $__ww_memcpy(i32, i32, i32) -> ()
    if !ww_emit_byte(sec_type.as_flat_mut(), &mut sec_type_pos, 0x60u8) ||
       !ww_emit_uleb(sec_type.as_flat_mut(), &mut sec_type_pos, 3u64) ||
       !ww_emit_byte(sec_type.as_flat_mut(), &mut sec_type_pos, WT_I32) ||
       !ww_emit_byte(sec_type.as_flat_mut(), &mut sec_type_pos, WT_I32) ||
       !ww_emit_byte(sec_type.as_flat_mut(), &mut sec_type_pos, WT_I32) ||
       !ww_emit_uleb(sec_type.as_flat_mut(), &mut sec_type_pos, 0u64) ||
       !ww_emit_uleb(sec_fn.as_flat_mut(), &mut sec_fn_pos, memcpy_fn_idx as u64) {
      return ww_err(out_err, "helper memcpy type capacity exceeded", WW_ERR_CAPACITY)
    }
    // Memory section: 1 memory, limits min=1 page (64 KiB), max=512 pages (32 MiB)
    if !ww_emit_uleb(sec_mem.as_flat_mut(), &mut sec_mem_pos, 1u64) ||
       !ww_emit_byte(sec_mem.as_flat_mut(), &mut sec_mem_pos, 0x01u8) ||
       !ww_emit_uleb(sec_mem.as_flat_mut(), &mut sec_mem_pos, 1u64) ||
       !ww_emit_uleb(sec_mem.as_flat_mut(), &mut sec_mem_pos, 512u64) {
      return ww_err(out_err, "memory section capacity exceeded", WW_ERR_CAPACITY)
    }
    // Global section: global 0 = mutable i32 $sp initialized to 16 (leaves 0..15 null guard)
    if !ww_emit_uleb(sec_glob.as_flat_mut(), &mut sec_glob_pos, 1u64) ||
       !ww_emit_byte(sec_glob.as_flat_mut(), &mut sec_glob_pos, WT_I32) ||
       !ww_emit_byte(sec_glob.as_flat_mut(), &mut sec_glob_pos, 0x01u8) ||
       !ww_emit_byte(sec_glob.as_flat_mut(), &mut sec_glob_pos, 0x41u8) ||
       !ww_emit_sleb_i64(sec_glob.as_flat_mut(), &mut sec_glob_pos, 16i64) ||
       !ww_emit_byte(sec_glob.as_flat_mut(), &mut sec_glob_pos, 0x0Bu8) {
      return ww_err(out_err, "global section capacity exceeded", WW_ERR_CAPACITY)
    }
    // Export "memory" (kind 0x02, index 0)
    let mut mem_name: [u8; 6] = [109u8, 101u8, 109u8, 111u8, 114u8, 121u8]
    if !ww_emit_name(sec_exp.as_flat_mut(), &mut sec_exp_pos, &mem_name, 0usize, 6usize) ||
       !ww_emit_byte(sec_exp.as_flat_mut(), &mut sec_exp_pos, 0x02u8) ||
       !ww_emit_uleb(sec_exp.as_flat_mut(), &mut sec_exp_pos, 0u64) {
      return ww_err(out_err, "export section capacity exceeded", WW_ERR_CAPACITY)
    }
  }

  // Reusable per-function codegen tables
  let mut var_id = tensor<i32>[512usize](0i32)
  let mut var_ty = tensor<i32>[512usize](0i32)
  let mut var_is_slot = tensor<u8>[512usize](0u8)
  let mut var_slot_ty = tensor<i32>[512usize](0i32)
  let mut var_is_mem_ptr = tensor<u8>[512usize](0u8)
  let mut bb_nums = tensor<i32>[256usize](0i32)
  let mut bb_step_start = tensor<usize>[256usize](0usize)
  let mut bb_step_end = tensor<usize>[256usize](0usize)
  let mut phi_bb = tensor<i32>[256usize](0i32)
  let mut phi_dest_loc = tensor<usize>[256usize](0usize)
  let mut phi_tmp_loc = tensor<usize>[256usize](0usize)
  let mut phi_edge_cnt = tensor<usize>[256usize](0usize)
  let mut phi_edge_from = tensor<i32>[2048usize](0i32)
  let mut phi_edge_src_loc = tensor<usize>[2048usize](0usize)
  let mut body = tensor<u8>[65536usize](0u8)
  let mut full_fn = tensor<u8>[65536usize](0u8)
  let mut vid_a: [i32; 1] = [0i32]
  let mut vid_b: [i32; 1] = [0i32]
  let mut vid_c: [i32; 1] = [0i32]
  let mut bb_t1: [i32; 1] = [0i32]
  let mut bb_t2: [i32; 1] = [0i32]
  let mut flt_tmp: [f64; 1] = [0.0]

  fi = 0usize
  while fi < fn_total {
    let pc: usize = fn_param_cnt[fi]
    let pbase: usize = fi * MAX_PARAMS
    let rty: i32 = fn_ret_ty[fi]
    let mut var_cnt: usize = 0usize
    let mut pi: usize = 0usize
    while pi < pc {
      var_id[var_cnt] = fn_param_ids[pbase + pi]
      var_ty[var_cnt] = fn_param_tys[pbase + pi]
      var_is_slot[var_cnt] = 0u8
      var_slot_ty[var_cnt] = 0i32
      var_is_mem_ptr[var_cnt] = 0u8
      var_cnt += 1usize
      pi += 1usize
    }

    // Collect basic blocks for function fi
    let mut bb_cnt: usize = 0usize
    si = 0usize
    while si < step_cnt {
      if step_fn[si] == (fi as i32) {
        let sk: i32 = step_kind[si]
        if sk == SK_BLOCK_HDR {
          if bb_cnt >= MAX_BLOCKS {
            return ww_err(out_err, "too many basic blocks in function", WW_ERR_CAPACITY)
          }
          let lo: usize = step_a[si] as usize
          let le: usize = lo + (step_b[si] as usize)
          let np: usize = ww_parse_bb_num(text_buf.as_flat(), lo, le, &mut bb_t1)
          if np > le { return ww_err(out_err, "invalid block header", WW_ERR_SYNTAX) }
          bb_nums[bb_cnt] = bb_t1[0usize]
          bb_step_start[bb_cnt] = si + 1usize
          bb_step_end[bb_cnt] = si + 1usize
          bb_cnt += 1usize
        } else if bb_cnt > 0usize && sk != SK_CLOSE_BRACE {
          bb_step_end[bb_cnt - 1usize] = si + 1usize
        }
      }
      si += 1usize
    }
    if bb_cnt == 0usize {
      return ww_err(out_err, "function has no basic blocks", WW_ERR_SYNTAX)
    }

    // Collect all locals (%dests) in function fi and detect jumps (for self-loop single-block CFGs)
    let mut has_cfg_jump: bool = false
    let mut bi: usize = 0usize
    while bi < bb_cnt {
      let mut s: usize = bb_step_start[bi]
      let send: usize = bb_step_end[bi]
      while s < send {
        let dest: i32 = step_dest[s]
        let sk: i32 = step_kind[s]
        if sk == SK_GOTO || sk == SK_BRANCH {
          has_cfg_jump = true
        }
        if dest >= 0i32 && sk != SK_MARK && sk != SK_DROP && sk != SK_ASSUME_FACT && sk != SK_ASSERT {
          if step_type[s] < 0i32 || (step_type[s] as usize) >= counts[1usize] {
            return ww_err(out_err, "invalid step type index", WW_ERR_UNSUPPORTED_TYPE)
          }
          let tidx: usize = step_type[s] as usize
          let lo: usize = step_a[s] as usize
          let le: usize = lo + (step_b[s] as usize)
          let main_end: usize = ww_strip_note(text_buf.as_flat(), lo, le)
          let rhs: usize = ww_find_rhs(text_buf.as_flat(), lo, main_end)
          if ww_find_var_slot(var_id.as_flat(), var_cnt, dest) >= 0i32 {
            return ww_err(out_err, "duplicate SSA register definition", WW_ERR_SYNTAX)
          }
          if sk == SK_SLOT_ALLOC {
            // `slot_alloc <T>` -> scalar local (if primitive) or linear-memory frame slot (if aggregate)
            let sty: i32 = ww_parse_type_ext(
              text_buf.as_flat(), rhs + 10usize, main_end, text_buf.as_flat(),
              st_name_off.as_flat(), st_name_len.as_flat(), st_cnt,
              arr_elem_ty.as_flat_mut(), arr_len.as_flat_mut(), &mut arr_cnt,
              sl_elem_ty.as_flat_mut(), &mut sl_cnt,
              pt_elem_ty.as_flat_mut(), &mut pt_cnt, 0i32
            )
            if sty < 0i32 || sty == 0i32 {
              return ww_err(out_err, "unsupported slot_alloc type for wasm writer", WW_ERR_UNSUPPORTED_TYPE)
            }
            if var_cnt >= MAX_VARS { return ww_err(out_err, "too many locals", WW_ERR_CAPACITY) }
            let is_mem_slot: u8 = if ww_is_agg_ty(sty) { 1u8 } else { 0u8 }
            if is_mem_slot == 1u8 { uses_mem = true }
            var_id[var_cnt] = dest
            var_ty[var_cnt] = if is_mem_slot == 1u8 {
              ww_intern_ptr_ty(sty, pt_elem_ty.as_flat_mut(), &mut pt_cnt)
            } else {
              sty
            }
            if var_ty[var_cnt] < 0i32 { return ww_err(out_err, "pointer type table full", WW_ERR_CAPACITY) }
            var_is_slot[var_cnt] = 1u8
            var_slot_ty[var_cnt] = sty
            var_is_mem_ptr[var_cnt] = is_mem_slot
            var_cnt += 1usize
          } else {
            let ty_off: usize = (type_b[tidx] as usize)
            let ty_len: usize = (type_c[tidx] as usize)
            let ty: i32 = ww_parse_type_ext(
              text_buf.as_flat(), ty_off, ty_off + ty_len, text_buf.as_flat(),
              st_name_off.as_flat(), st_name_len.as_flat(), st_cnt,
              arr_elem_ty.as_flat_mut(), arr_len.as_flat_mut(), &mut arr_cnt,
              sl_elem_ty.as_flat_mut(), &mut sl_cnt,
              pt_elem_ty.as_flat_mut(), &mut pt_cnt, 0i32
            )
            if ty < 0i32 {
              return ww_err(out_err, "unsupported local type for wasm writer", WW_ERR_UNSUPPORTED_TYPE)
            }
            if ty != 0i32 {
              if var_cnt >= MAX_VARS { return ww_err(out_err, "too many locals", WW_ERR_CAPACITY) }
              var_id[var_cnt] = dest
              var_ty[var_cnt] = ty
              let is_ptr_slot: bool = (sk == SK_FIELD_ADDR || sk == SK_INDEX_ADDR) && ww_is_ptr_ty(ty)
              var_is_slot[var_cnt] = if is_ptr_slot { 1u8 } else { 0u8 }
              var_slot_ty[var_cnt] = if is_ptr_slot { pt_elem_ty[(ty - TY_PTR_BASE) as usize] } else { 0i32 }
              var_is_mem_ptr[var_cnt] = if is_ptr_slot { 1u8 } else { 0u8 }
              var_cnt += 1usize
            }
          }
        }
        s += 1usize
      }
      bi += 1usize
    }

    // Reserve optional `$saved_sp`:
    //   - Scalar/void returns restore `$sp = $saved_sp` (zero frame leak!)
    //   - Aggregate returns compact `ret` down to `$saved_sp` and set `$sp = $saved_sp + align8(sz)`!
    let use_saved_sp: bool = uses_mem && !ww_is_ptr_ty(rty)
    let compact_ret_agg: bool = uses_mem && ww_is_agg_ty(rty)
    let use_dispatch: bool = bb_cnt > 1usize || has_cfg_jump
    let mut bb_loc: usize = 0usize
    let mut saved_sp_loc: usize = 0usize
    let mut next_loc: usize = var_cnt
    if use_dispatch {
      bb_loc = next_loc
      next_loc += 1usize
    }
    if use_saved_sp {
      saved_sp_loc = next_loc
      next_loc += 1usize
    }
    let mut phi_cnt: usize = 0usize
    bi = 0usize
    while bi < bb_cnt {
      let mut s: usize = bb_step_start[bi]
      let send: usize = bb_step_end[bi]
      while s < send {
        if step_kind[s] == SK_PHI {
          if phi_cnt >= MAX_PHIS { return ww_err(out_err, "too many phi nodes", WW_ERR_CAPACITY) }
          let dslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, step_dest[s])
          if dslot < 0i32 { return ww_err(out_err, "phi dest missing", WW_ERR_UNKNOWN_VAR) }
          let lo: usize = step_a[s] as usize
          let raw_end: usize = lo + (step_b[s] as usize)
          let main_end: usize = ww_strip_note(text_buf.as_flat(), lo, raw_end)
          let rhs: usize = ww_find_rhs(text_buf.as_flat(), lo, main_end)
          let mut p: usize = ww_skip_ws(text_buf.as_flat(), rhs + 3usize, main_end)
          if p >= main_end || text_buf[p] != 91u8 { return ww_err(out_err, "malformed phi", WW_ERR_SYNTAX) }
          p += 1usize
          let base: usize = phi_cnt * MAX_PHI_EDGES
          let mut ec: usize = 0usize
          while p < main_end {
            p = ww_skip_ws(text_buf.as_flat(), p, main_end)
            if p < main_end && text_buf[p] == 93u8 { break }
            let np: usize = ww_parse_bb_num(text_buf.as_flat(), p, main_end, &mut bb_t1)
            if np > main_end { return ww_err(out_err, "malformed phi predecessor", WW_ERR_SYNTAX) }
            p = ww_skip_ws(text_buf.as_flat(), np, main_end)
            if p >= main_end || text_buf[p] != 58u8 { return ww_err(out_err, "expected ':' in phi", WW_ERR_SYNTAX) }
            let nv: usize = ww_parse_vreg(text_buf.as_flat(), p + 1usize, main_end, &mut vid_a)
            if nv > main_end { return ww_err(out_err, "expected %v in phi", WW_ERR_SYNTAX) }
            let sslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
            if sslot < 0i32 { return ww_err(out_err, "unknown phi source var", WW_ERR_UNKNOWN_VAR) }
            if ec >= MAX_PHI_EDGES { return ww_err(out_err, "too many phi edges", WW_ERR_CAPACITY) }
            phi_edge_from[base + ec] = bb_t1[0usize]
            phi_edge_src_loc[base + ec] = sslot as usize
            ec += 1usize
            p = ww_skip_ws(text_buf.as_flat(), nv, main_end)
            if p < main_end && text_buf[p] == 44u8 { p += 1usize }
          }
          phi_bb[phi_cnt] = bi as i32
          phi_dest_loc[phi_cnt] = dslot as usize
          phi_tmp_loc[phi_cnt] = next_loc
          phi_edge_cnt[phi_cnt] = ec
          next_loc += 1usize
          phi_cnt += 1usize
        }
        s += 1usize
      }
      bi += 1usize
    }

    // Emit function body into `body`
    let mut bpos: [usize; 1] = [0usize]
    if use_saved_sp {
      if !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x23u8) ||
         !ww_emit_uleb(body.as_flat_mut(), &mut bpos, 0u64) ||
         !ww_emit_local_set(body.as_flat_mut(), &mut bpos, saved_sp_loc) {
        return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
      }
    }
    if use_dispatch {
      // (loop $dispatch (block $b_{N-1} ... (block $b_0 (local.get $bb) (br_table 0..N-1 0))
      if !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x03u8) ||
         !ww_emit_byte(body.as_flat_mut(), &mut bpos, WT_VOID) {
        return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
      }
      let mut blk: usize = 0usize
      while blk < bb_cnt {
        if !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x02u8) ||
           !ww_emit_byte(body.as_flat_mut(), &mut bpos, WT_VOID) {
          return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
        }
        blk += 1usize
      }
      if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, bb_loc) ||
         !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x0Eu8) ||
         !ww_emit_uleb(body.as_flat_mut(), &mut bpos, bb_cnt as u64) {
        return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
      }
      let mut t: usize = 0usize
      while t < bb_cnt {
        if !ww_emit_uleb(body.as_flat_mut(), &mut bpos, t as u64) {
          return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
        }
        t += 1usize
      }
      if !ww_emit_uleb(body.as_flat_mut(), &mut bpos, 0u64) {
        return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
      }
    }

    // Emit each basic block's instructions
    bi = 0usize
    while bi < bb_cnt {
      if use_dispatch {
        let _be = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x0Bu8) // end block $b_bi
      }
      let cur_bb_num: i32 = bb_nums[bi]
      let mut s: usize = bb_step_start[bi]
      let send: usize = bb_step_end[bi]
      let mut terminated: bool = false
      while s < send {
        if bpos[0usize] + 64usize >= MAX_BODY {
          return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
        }
        let sk: i32 = step_kind[s]
        let lo: usize = step_a[s] as usize
        let raw_end: usize = lo + (step_b[s] as usize)
        let main_end: usize = ww_strip_note(text_buf.as_flat(), lo, raw_end)
        let rhs: usize = ww_find_rhs(text_buf.as_flat(), lo, main_end)
        let dest: i32 = step_dest[s]
        let dslot_i: i32 = if dest >= 0i32 { ww_find_var_slot(var_id.as_flat(), var_cnt, dest) } else { -1i32 }

        if sk == SK_BLANK || sk == SK_CONST_UNIT || sk == SK_PHI ||
           sk == SK_DROP || sk == SK_MARK || sk == SK_ASSUME_FACT {
          // Handled above / no runtime instruction needed
        } else if sk == SK_SLOT_ALLOC {
          if dslot_i >= 0i32 && var_is_mem_ptr[dslot_i as usize] == 1u8 {
            let sz: usize = ww_type_size(var_slot_ty[dslot_i as usize], st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
            let alloc_sz: usize = if sz == 0usize { 8usize } else { sz }
            if !ww_emit_alloc_call(body.as_flat_mut(), &mut bpos, alloc_fn_idx, alloc_sz) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          }
        } else if sk == SK_REGION_ENTER {
          if dslot_i >= 0i32 {
            if !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x23u8) ||
               !ww_emit_uleb(body.as_flat_mut(), &mut bpos, 0u64) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          }
        } else if sk == SK_REGION_EXIT {
          let ts: usize = ww_skip_ws(text_buf.as_flat(), lo, main_end)
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), ts + 11usize, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid region_exit operand", WW_ERR_SYNTAX) }
          let rs: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if rs < 0i32 { return ww_err(out_err, "unknown region_exit var", WW_ERR_UNKNOWN_VAR) }
          if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, rs as usize) ||
             !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x24u8) ||
             !ww_emit_uleb(body.as_flat_mut(), &mut bpos, 0u64) {
            return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
          }
        } else if sk == SK_REGION_ALLOC {
          if dslot_i >= 0i32 {
            let p_ty: i32 = var_ty[dslot_i as usize]
            let elem_t: i32 = if ww_is_ptr_ty(p_ty) { pt_elem_ty[(p_ty - TY_PTR_BASE) as usize] } else { p_ty }
            let sz: usize = ww_type_size(elem_t, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
            let alloc_sz: usize = if sz == 0usize { 8usize } else { sz }
            if !ww_emit_alloc_call(body.as_flat_mut(), &mut bpos, alloc_fn_idx, alloc_sz) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          }
        } else if sk == SK_CONST_INT {
          if dslot_i >= 0i32 {
            let dty: i32 = var_ty[dslot_i as usize]
            if ww_is_64(dty) {
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x42u8)
            } else {
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8)
            }
            let _v = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, step_i64[s])
            let _st = ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize)
          }
        } else if sk == SK_CONST_UINT {
          if dslot_i >= 0i32 {
            let dty: i32 = var_ty[dslot_i as usize]
            if ww_is_64(dty) {
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x42u8)
              let _v = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, step_u64[s] as i64)
            } else {
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8)
              let _v = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, (step_u64[s] as u32) as i32 as i64)
            }
            let _st = ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize)
          }
        } else if sk == SK_CONST_BOOL {
          if dslot_i >= 0i32 {
            let bp: usize = ww_skip_ws(text_buf.as_flat(), rhs + 5usize, main_end)
            let bv: i64 = if ww_starts_str(text_buf.as_flat(), bp, main_end, "true") { 1i64 } else { 0i64 }
            let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8)
            let _v = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, bv)
            let _st = ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize)
          }
        } else if sk == SK_CONST_CHAR {
          if dslot_i >= 0i32 {
            let cp: usize = ww_skip_ws(text_buf.as_flat(), rhs + 10usize, main_end)
            let mut cv: i64 = 0i64
            if cp < main_end && text_buf[cp] == 39u8 {
              if cp + 3usize < main_end && text_buf[cp + 1usize] == 92u8 {
                let esc: u8 = text_buf[cp + 2usize]
                if esc == 110u8 { cv = 10i64 }
                else if esc == 114u8 { cv = 13i64 }
                else if esc == 116u8 { cv = 9i64 }
                else if esc == 92u8 { cv = 92i64 }
                else if esc == 39u8 { cv = 39i64 }
                else if esc == 48u8 { cv = 0i64 }
                else { return ww_err(out_err, "unsupported char escape in MIR", WW_ERR_SYNTAX) }
              } else if cp + 2usize < main_end {
                cv = text_buf[cp + 1usize] as i64
              } else {
                return ww_err(out_err, "malformed char constant in MIR", WW_ERR_SYNTAX)
              }
            } else {
              let mut cu: [u64; 1] = [0u64]
              if !ww_parse_u64(text_buf.as_flat(), cp, main_end, &mut cu) {
                return ww_err(out_err, "invalid char constant in MIR", WW_ERR_SYNTAX)
              }
              cv = cu[0usize] as i64
            }
            if !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
               !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, cv) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          }
        } else if sk == SK_CONST_FLOAT {
          if dslot_i >= 0i32 {
            let dty: i32 = var_ty[dslot_i as usize]
            let fp: usize = ww_skip_ws(text_buf.as_flat(), rhs + 11usize, main_end)
            if !ww_parse_f64(text_buf.as_flat(), fp, main_end, &mut flt_tmp) {
              return ww_err(out_err, "invalid float constant in MIR", WW_ERR_SYNTAX)
            }
            if dty == 9i32 {
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x43u8) // f32.const
              let _v = ww_emit_u32_le(body.as_flat_mut(), &mut bpos, ww_f32_to_bits(flt_tmp[0usize]))
            } else {
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x44u8) // f64.const
              let _v = ww_emit_u64_le(body.as_flat_mut(), &mut bpos, ww_f64_to_bits(flt_tmp[0usize]))
            }
            let _st = ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize)
          }
        } else if sk == SK_COPY {
          if dslot_i >= 0i32 {
            let np: usize = ww_parse_vreg(text_buf.as_flat(), rhs + 4usize, main_end, &mut vid_a)
            if np > main_end { return ww_err(out_err, "invalid copy operand", WW_ERR_SYNTAX) }
            let sslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
            if sslot < 0i32 { return ww_err(out_err, "unknown copy var", WW_ERR_UNKNOWN_VAR) }
            if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, sslot as usize) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          }
        } else if sk == SK_LOAD {
          if dslot_i >= 0i32 {
            let np: usize = ww_parse_vreg(text_buf.as_flat(), rhs + 4usize, main_end, &mut vid_a)
            if np > main_end { return ww_err(out_err, "invalid load operand", WW_ERR_SYNTAX) }
            let sslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
            if sslot < 0i32 { return ww_err(out_err, "unknown load var", WW_ERR_UNKNOWN_VAR) }
            if var_is_mem_ptr[sslot as usize] == 1u8 {
              let pty: i32 = var_slot_ty[sslot as usize]
              if ww_is_agg_ty(pty) {
                let sz: usize = ww_type_size(pty, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
                let alloc_sz: usize = if sz == 0usize { 8usize } else { sz }
                if !ww_emit_alloc_call(body.as_flat_mut(), &mut bpos, alloc_fn_idx, alloc_sz) ||
                   !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
                   !ww_emit_memcpy_call(body.as_flat_mut(), &mut bpos, memcpy_fn_idx, dslot_i as usize, sslot as usize, sz) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              } else {
                if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, sslot as usize) ||
                   !ww_emit_mem_load(body.as_flat_mut(), &mut bpos, pty, 0u64) ||
                   !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              }
            } else {
              if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, sslot as usize) ||
                 !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
                return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
              }
            }
          }
        } else if sk == SK_STORE {
          let ts: usize = ww_skip_ws(text_buf.as_flat(), lo, main_end)
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), ts + 5usize, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid store target", WW_ERR_SYNTAX) }
          let p2: usize = ww_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return ww_err(out_err, "expected ',' in store", WW_ERR_SYNTAX) }
          let p3: usize = ww_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_b)
          if p3 > main_end { return ww_err(out_err, "invalid store value", WW_ERR_SYNTAX) }
          let tslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let vslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          if tslot < 0i32 || vslot < 0i32 { return ww_err(out_err, "unknown store var", WW_ERR_UNKNOWN_VAR) }
          if var_is_slot[tslot as usize] != 1u8 { return ww_err(out_err, "store target is not a slot_alloc local", WW_ERR_SYNTAX) }
          if var_is_mem_ptr[tslot as usize] == 1u8 {
            let pty: i32 = var_slot_ty[tslot as usize]
            if ww_is_agg_ty(pty) {
              let sz: usize = ww_type_size(pty, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
              if !ww_emit_memcpy_call(body.as_flat_mut(), &mut bpos, memcpy_fn_idx, tslot as usize, vslot as usize, sz) {
                return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
              }
            } else {
              if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, tslot as usize) ||
                 !ww_emit_local_get(body.as_flat_mut(), &mut bpos, vslot as usize) ||
                 !ww_emit_mem_store(body.as_flat_mut(), &mut bpos, pty, 0u64) {
                return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
              }
            }
          } else {
            if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, vslot as usize) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, tslot as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          }
        } else if sk == SK_MAKE_AGG {
          if dslot_i < 0i32 { return ww_err(out_err, "invalid make_agg dest", WW_ERR_SYNTAX) }
          let dty: i32 = var_ty[dslot_i as usize]
          let mut p: usize = ww_skip_ws(text_buf.as_flat(), rhs + 8usize, main_end)
          while p < main_end && text_buf[p] != 40u8 { p += 1usize }
          if p >= main_end { return ww_err(out_err, "expected '(' in make_agg", WW_ERR_SYNTAX) }
          p += 1usize
          let sz: usize = ww_type_size(dty, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
          let alloc_sz: usize = if sz == 0usize { 8usize } else { sz }
          if !ww_emit_alloc_call(body.as_flat_mut(), &mut bpos, alloc_fn_idx, alloc_sz) ||
             !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
            return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
          }
          if ww_is_struct_ty(dty) {
            let si_: usize = (dty - TY_STRUCT_BASE) as usize
            let fbase: usize = st_fld_start[si_]
            let fcnt: usize = st_fld_cnt[si_]
            let mut fi_: usize = 0usize
            while p < main_end {
              p = ww_skip_ws(text_buf.as_flat(), p, main_end)
              if p < main_end && text_buf[p] == 41u8 { break }
              let np: usize = ww_parse_vreg(text_buf.as_flat(), p, main_end, &mut vid_a)
              if np > main_end || fi_ >= fcnt { return ww_err(out_err, "malformed struct make_agg field", WW_ERR_SYNTAX) }
              let vslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
              if vslot < 0i32 { return ww_err(out_err, "unknown make_agg field var", WW_ERR_UNKNOWN_VAR) }
              let fty: i32 = fld_ty[fbase + fi_]
              let foff: usize = fld_off[fbase + fi_]
              if ww_is_agg_ty(fty) {
                let fsz: usize = ww_type_size(fty, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
                if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
                   !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, foff as i64) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x6Au8) ||
                   !ww_emit_local_get(body.as_flat_mut(), &mut bpos, vslot as usize) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
                   !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, fsz as i64) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x10u8) ||
                   !ww_emit_uleb(body.as_flat_mut(), &mut bpos, memcpy_fn_idx as u64) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              } else {
                if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
                   !ww_emit_local_get(body.as_flat_mut(), &mut bpos, vslot as usize) ||
                   !ww_emit_mem_store(body.as_flat_mut(), &mut bpos, fty, foff as u64) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              }
              fi_ += 1usize
              p = ww_skip_ws(text_buf.as_flat(), np, main_end)
              if p < main_end && text_buf[p] == 44u8 { p += 1usize }
            }
            if fi_ != fcnt { return ww_err(out_err, "struct make_agg field count mismatch", WW_ERR_SYNTAX) }
          } else if ww_is_arr_ty(dty) {
            let ai_: usize = (dty - TY_ARR_BASE) as usize
            let ety: i32 = arr_elem_ty[ai_]
            let elen: usize = arr_len[ai_]
            let esz: usize = ww_type_size(ety, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
            let mut ei_: usize = 0usize
            while p < main_end {
              p = ww_skip_ws(text_buf.as_flat(), p, main_end)
              if p < main_end && text_buf[p] == 41u8 { break }
              let np: usize = ww_parse_vreg(text_buf.as_flat(), p, main_end, &mut vid_a)
              if np > main_end || ei_ >= elen { return ww_err(out_err, "malformed array make_agg element", WW_ERR_SYNTAX) }
              let vslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
              if vslot < 0i32 { return ww_err(out_err, "unknown make_agg element var", WW_ERR_UNKNOWN_VAR) }
              let eoff: usize = ei_ * esz
              if ww_is_agg_ty(ety) {
                if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
                   !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, eoff as i64) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x6Au8) ||
                   !ww_emit_local_get(body.as_flat_mut(), &mut bpos, vslot as usize) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
                   !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, esz as i64) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x10u8) ||
                   !ww_emit_uleb(body.as_flat_mut(), &mut bpos, memcpy_fn_idx as u64) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              } else {
                if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
                   !ww_emit_local_get(body.as_flat_mut(), &mut bpos, vslot as usize) ||
                   !ww_emit_mem_store(body.as_flat_mut(), &mut bpos, ety, eoff as u64) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              }
              ei_ += 1usize
              p = ww_skip_ws(text_buf.as_flat(), np, main_end)
              if p < main_end && text_buf[p] == 44u8 { p += 1usize }
            }
            if ei_ != elen { return ww_err(out_err, "array make_agg element count mismatch", WW_ERR_SYNTAX) }
          } else {
            return ww_err(out_err, "unsupported make_agg type", WW_ERR_UNSUPPORTED_TYPE)
          }
        } else if sk == SK_FIELD_GET || sk == SK_FIELD_ADDR {
          if dslot_i < 0i32 { return ww_err(out_err, "invalid field op dest", WW_ERR_SYNTAX) }
          let skip_kw: usize = if sk == SK_FIELD_GET { 9usize } else { 10usize }
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), rhs + skip_kw, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid field op base", WW_ERR_SYNTAX) }
          let p2: usize = ww_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return ww_err(out_err, "expected ',' in field op", WW_ERR_SYNTAX) }
          let mut fspan: [usize; 2] = [0usize, 0usize]
          let p3: usize = ww_parse_quoted_ident(text_buf.as_flat(), p2 + 1usize, main_end, &mut fspan)
          if p3 > main_end { return ww_err(out_err, "expected quoted field name", WW_ERR_SYNTAX) }
          let bslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if bslot < 0i32 { return ww_err(out_err, "unknown field op base var", WW_ERR_UNKNOWN_VAR) }
          let raw_bty: i32 = var_ty[bslot as usize]
          let bty: i32 = if ww_is_ptr_ty(raw_bty) { pt_elem_ty[(raw_bty - TY_PTR_BASE) as usize] } else { raw_bty }
          if ww_is_slice_ty(bty) {
            if ww_eq_str(text_buf.as_flat(), fspan[0usize], fspan[1usize], "len") {
              if sk == SK_FIELD_GET {
                if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, bslot as usize) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x29u8) ||
                   !ww_emit_memarg(body.as_flat_mut(), &mut bpos, 3u64, 8u64) ||
                   !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              } else {
                if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, bslot as usize) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
                   !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, 8i64) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x6Au8) ||
                   !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              }
            } else if ww_eq_str(text_buf.as_flat(), fspan[0usize], fspan[1usize], "ptr") {
              if sk == SK_FIELD_GET {
                if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, bslot as usize) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x28u8) ||
                   !ww_emit_memarg(body.as_flat_mut(), &mut bpos, 2u64, 0u64) ||
                   !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              } else {
                if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, bslot as usize) ||
                   !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              }
            } else {
              return ww_err(out_err, "unknown slice field", WW_ERR_SYNTAX)
            }
          } else if ww_is_struct_ty(bty) {
            let si_: usize = (bty - TY_STRUCT_BASE) as usize
            let fi_idx: i32 = ww_find_struct_field(
              text_buf.as_flat(), st_fld_start.as_flat(), st_fld_cnt.as_flat(),
              fld_name_off.as_flat(), fld_name_len.as_flat(),
              si_, text_buf.as_flat(), fspan[0usize], fspan[1usize]
            )
            if fi_idx < 0i32 { return ww_err(out_err, "unknown struct field", WW_ERR_SYNTAX) }
            let fty: i32 = fld_ty[fi_idx as usize]
            let foff: usize = fld_off[fi_idx as usize]
            if sk == SK_FIELD_ADDR {
              if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, bslot as usize) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
                 !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, foff as i64) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x6Au8) ||
                 !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
                return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
              }
            } else if ww_is_agg_ty(fty) {
              let fsz: usize = ww_type_size(fty, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
              let alloc_sz: usize = if fsz == 0usize { 8usize } else { fsz }
              if !ww_emit_alloc_call(body.as_flat_mut(), &mut bpos, alloc_fn_idx, alloc_sz) ||
                 !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
                 !ww_emit_local_get(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
                 !ww_emit_local_get(body.as_flat_mut(), &mut bpos, bslot as usize) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
                 !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, foff as i64) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x6Au8) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
                 !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, fsz as i64) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x10u8) ||
                 !ww_emit_uleb(body.as_flat_mut(), &mut bpos, memcpy_fn_idx as u64) {
                return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
              }
            } else {
              if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, bslot as usize) ||
                 !ww_emit_mem_load(body.as_flat_mut(), &mut bpos, fty, foff as u64) ||
                 !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
                return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
              }
            }
          } else {
            return ww_err(out_err, "field op on non-struct/non-slice type", WW_ERR_UNSUPPORTED_TYPE)
          }
        } else if sk == SK_INDEX_GET || sk == SK_INDEX_ADDR {
          if dslot_i < 0i32 { return ww_err(out_err, "invalid index op dest", WW_ERR_SYNTAX) }
          let skip_kw: usize = if sk == SK_INDEX_GET { 9usize } else { 10usize }
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), rhs + skip_kw, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid index base", WW_ERR_SYNTAX) }
          let p2: usize = ww_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return ww_err(out_err, "expected ',' in index op", WW_ERR_SYNTAX) }
          let p3: usize = ww_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_b)
          if p3 > main_end { return ww_err(out_err, "invalid index operand", WW_ERR_SYNTAX) }
          let bslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let islot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          if bslot < 0i32 || islot < 0i32 { return ww_err(out_err, "unknown index var", WW_ERR_UNKNOWN_VAR) }
          let raw_bty: i32 = var_ty[bslot as usize]
          let bty: i32 = if ww_is_ptr_ty(raw_bty) { pt_elem_ty[(raw_bty - TY_PTR_BASE) as usize] } else { raw_bty }
          let mut ety: i32 = 0i32
          let mut is_sl: bool = false
          if ww_is_arr_ty(bty) {
            let ai_: usize = (bty - TY_ARR_BASE) as usize
            ety = arr_elem_ty[ai_]
            if !ww_emit_bounds_check_static(body.as_flat_mut(), &mut bpos, islot as usize, var_ty[islot as usize], arr_len[ai_]) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else if ww_is_slice_ty(bty) {
            let ei_: usize = (bty - TY_SLICE_BASE) as usize
            ety = sl_elem_ty[ei_]
            is_sl = true
            if !ww_emit_bounds_check_slice(body.as_flat_mut(), &mut bpos, bslot as usize, islot as usize, var_ty[islot as usize]) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else {
            return ww_err(out_err, "index op on non-array/non-slice type", WW_ERR_UNSUPPORTED_TYPE)
          }
          let esz: usize = ww_type_size(ety, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
          if sk == SK_INDEX_ADDR {
            if !ww_emit_elem_addr(body.as_flat_mut(), &mut bpos, bslot as usize, is_sl, islot as usize, var_ty[islot as usize], esz) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else if ww_is_agg_ty(ety) {
            let alloc_sz: usize = if esz == 0usize { 8usize } else { esz }
            if !ww_emit_alloc_call(body.as_flat_mut(), &mut bpos, alloc_fn_idx, alloc_sz) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
               !ww_emit_local_get(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
               !ww_emit_elem_addr(body.as_flat_mut(), &mut bpos, bslot as usize, is_sl, islot as usize, var_ty[islot as usize], esz) ||
               !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
               !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, esz as i64) ||
               !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x10u8) ||
               !ww_emit_uleb(body.as_flat_mut(), &mut bpos, memcpy_fn_idx as u64) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else {
            if !ww_emit_elem_addr(body.as_flat_mut(), &mut bpos, bslot as usize, is_sl, islot as usize, var_ty[islot as usize], esz) ||
               !ww_emit_mem_load(body.as_flat_mut(), &mut bpos, ety, 0u64) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          }
        } else if sk == SK_INDEX_SET {
          let ts: usize = ww_skip_ws(text_buf.as_flat(), lo, main_end)
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), ts + 9usize, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid index_set base", WW_ERR_SYNTAX) }
          let p2: usize = ww_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return ww_err(out_err, "expected ',' in index_set", WW_ERR_SYNTAX) }
          let p3: usize = ww_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_b)
          let p4: usize = ww_skip_ws(text_buf.as_flat(), p3, main_end)
          if p4 >= main_end || text_buf[p4] != 44u8 { return ww_err(out_err, "expected second ',' in index_set", WW_ERR_SYNTAX) }
          let p5: usize = ww_parse_vreg(text_buf.as_flat(), p4 + 1usize, main_end, &mut vid_c)
          if p5 > main_end { return ww_err(out_err, "invalid index_set value", WW_ERR_SYNTAX) }
          let bslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let islot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          let vslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_c[0usize])
          if bslot < 0i32 || islot < 0i32 || vslot < 0i32 { return ww_err(out_err, "unknown index_set var", WW_ERR_UNKNOWN_VAR) }
          let raw_bty: i32 = var_ty[bslot as usize]
          let bty: i32 = if ww_is_ptr_ty(raw_bty) { pt_elem_ty[(raw_bty - TY_PTR_BASE) as usize] } else { raw_bty }
          let mut ety: i32 = 0i32
          let mut is_sl: bool = false
          if ww_is_arr_ty(bty) {
            let ai_: usize = (bty - TY_ARR_BASE) as usize
            ety = arr_elem_ty[ai_]
            if !ww_emit_bounds_check_static(body.as_flat_mut(), &mut bpos, islot as usize, var_ty[islot as usize], arr_len[ai_]) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else if ww_is_slice_ty(bty) {
            let ei_: usize = (bty - TY_SLICE_BASE) as usize
            ety = sl_elem_ty[ei_]
            is_sl = true
            if !ww_emit_bounds_check_slice(body.as_flat_mut(), &mut bpos, bslot as usize, islot as usize, var_ty[islot as usize]) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else {
            return ww_err(out_err, "index_set on non-array/non-slice type", WW_ERR_UNSUPPORTED_TYPE)
          }
          let esz: usize = ww_type_size(ety, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
          if ww_is_agg_ty(ety) {
            if !ww_emit_elem_addr(body.as_flat_mut(), &mut bpos, bslot as usize, is_sl, islot as usize, var_ty[islot as usize], esz) ||
               !ww_emit_local_get(body.as_flat_mut(), &mut bpos, vslot as usize) ||
               !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
               !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, esz as i64) ||
               !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x10u8) ||
               !ww_emit_uleb(body.as_flat_mut(), &mut bpos, memcpy_fn_idx as u64) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else {
            if !ww_emit_elem_addr(body.as_flat_mut(), &mut bpos, bslot as usize, is_sl, islot as usize, var_ty[islot as usize], esz) ||
               !ww_emit_local_get(body.as_flat_mut(), &mut bpos, vslot as usize) ||
               !ww_emit_mem_store(body.as_flat_mut(), &mut bpos, ety, 0u64) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          }
        } else if sk == SK_SLICE_VIEW {
          if dslot_i < 0i32 { return ww_err(out_err, "invalid slice_view dest", WW_ERR_SYNTAX) }
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), rhs + 10usize, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid slice_view source", WW_ERR_SYNTAX) }
          let sslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if sslot < 0i32 { return ww_err(out_err, "unknown slice_view var", WW_ERR_UNKNOWN_VAR) }
          let raw_sty: i32 = var_ty[sslot as usize]
          let sty: i32 = if ww_is_ptr_ty(raw_sty) { pt_elem_ty[(raw_sty - TY_PTR_BASE) as usize] } else { raw_sty }
          if ww_is_slice_ty(sty) {
            if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, sslot as usize) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else if ww_is_arr_ty(sty) {
            let ai_: usize = (sty - TY_ARR_BASE) as usize
            let alen_v: usize = arr_len[ai_]
            if !ww_emit_alloc_call(body.as_flat_mut(), &mut bpos, alloc_fn_idx, 16usize) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
               !ww_emit_local_get(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
               !ww_emit_local_get(body.as_flat_mut(), &mut bpos, sslot as usize) ||
               !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x36u8) ||
               !ww_emit_memarg(body.as_flat_mut(), &mut bpos, 2u64, 0u64) ||
               !ww_emit_local_get(body.as_flat_mut(), &mut bpos, dslot_i as usize) ||
               !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x42u8) ||
               !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, alen_v as i64) ||
               !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x37u8) ||
               !ww_emit_memarg(body.as_flat_mut(), &mut bpos, 3u64, 8u64) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else {
            return ww_err(out_err, "unsupported slice_view source type", WW_ERR_UNSUPPORTED_TYPE)
          }
        } else if sk == SK_BINOP {
          let os: usize = ww_skip_ws(text_buf.as_flat(), rhs + 5usize, main_end)
          let mut oe: usize = os
          while oe < main_end && ww_is_ident(text_buf[oe]) { oe += 1usize }
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), oe, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid binop lhs", WW_ERR_SYNTAX) }
          let p2: usize = ww_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return ww_err(out_err, "expected ',' in binop", WW_ERR_SYNTAX) }
          let p3: usize = ww_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_b)
          if p3 > main_end { return ww_err(out_err, "invalid binop rhs", WW_ERR_SYNTAX) }
          let sa: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let sb: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          if sa < 0i32 || sb < 0i32 || dslot_i < 0i32 { return ww_err(out_err, "unknown binop var", WW_ERR_UNKNOWN_VAR) }
          let _ga = ww_emit_local_get(body.as_flat_mut(), &mut bpos, sa as usize)
          let _gb = ww_emit_local_get(body.as_flat_mut(), &mut bpos, sb as usize)
          let op_ty: i32 = var_ty[sa as usize]
          let brc: i32 = ww_emit_binop_opcode(body.as_flat_mut(), &mut bpos, text_buf.as_flat(), os, oe, op_ty)
          if brc != 0i32 { return ww_err(out_err, "unsupported binop in wasm writer", WW_ERR_UNSUPPORTED_OP) }
          let dty: i32 = var_ty[dslot_i as usize]
          if !ww_is_float(dty) && dty != 11i32 {
            let _n = ww_emit_subword_norm(body.as_flat_mut(), &mut bpos, dty)
          }
          let _st = ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize)
        } else if sk == SK_UNOP {
          let os: usize = ww_skip_ws(text_buf.as_flat(), rhs + 4usize, main_end)
          let mut oe: usize = os
          while oe < main_end && ww_is_ident(text_buf[oe]) { oe += 1usize }
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), oe, main_end, &mut vid_a)
          if p1 > main_end || dslot_i < 0i32 { return ww_err(out_err, "invalid unop", WW_ERR_SYNTAX) }
          let sa: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if sa < 0i32 { return ww_err(out_err, "unknown unop var", WW_ERR_UNKNOWN_VAR) }
          let ty: i32 = var_ty[sa as usize]
          let wt: u8 = ww_wasm_valtype(ty)
          if ww_eq_str(text_buf.as_flat(), os, oe, "neg") {
            if wt == WT_F64 {
              let _g = ww_emit_local_get(body.as_flat_mut(), &mut bpos, sa as usize)
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x9Au8) // f64.neg
            } else if wt == WT_F32 {
              let _g = ww_emit_local_get(body.as_flat_mut(), &mut bpos, sa as usize)
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x8Cu8) // f32.neg
            } else if wt == WT_I64 {
              let _z = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x42u8)
              let _zv = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, 0i64)
              let _g = ww_emit_local_get(body.as_flat_mut(), &mut bpos, sa as usize)
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x7Du8) // i64.sub
            } else {
              let _z = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8)
              let _zv = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, 0i64)
              let _g = ww_emit_local_get(body.as_flat_mut(), &mut bpos, sa as usize)
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x6Bu8) // i32.sub
            }
          } else if ww_eq_str(text_buf.as_flat(), os, oe, "not") {
            let _g = ww_emit_local_get(body.as_flat_mut(), &mut bpos, sa as usize)
            if ty == 11i32 {
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x45u8) // i32.eqz
            } else if wt == WT_I64 {
              let _m = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x42u8)
              let _mv = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, -1i64)
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x85u8) // i64.xor
            } else {
              let _m = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8)
              let _mv = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, -1i64)
              let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x73u8) // i32.xor
              if !ww_emit_subword_norm(body.as_flat_mut(), &mut bpos, var_ty[dslot_i as usize]) {
                return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
              }
            }
          } else {
            return ww_err(out_err, "unsupported unop in wasm writer", WW_ERR_UNSUPPORTED_OP)
          }
          if !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
            return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
          }
        } else if sk == SK_CAST {
          if dslot_i < 0i32 { return ww_err(out_err, "invalid cast dest", WW_ERR_SYNTAX) }
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), rhs + 4usize, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid cast source", WW_ERR_SYNTAX) }
          let sa: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if sa < 0i32 { return ww_err(out_err, "unknown cast var", WW_ERR_UNKNOWN_VAR) }
          let _g = ww_emit_local_get(body.as_flat_mut(), &mut bpos, sa as usize)
          if !ww_emit_cast_op(body.as_flat_mut(), &mut bpos, var_ty[sa as usize], var_ty[dslot_i as usize]) {
            return ww_err(out_err, "unsupported cast in wasm writer", WW_ERR_UNSUPPORTED_OP)
          }
          let _st = ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize)
        } else if sk == SK_SELECT {
          if dslot_i < 0i32 { return ww_err(out_err, "invalid select dest", WW_ERR_SYNTAX) }
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), rhs + 6usize, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid select cond", WW_ERR_SYNTAX) }
          let p2: usize = ww_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return ww_err(out_err, "malformed select", WW_ERR_SYNTAX) }
          let p3: usize = ww_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_b)
          let p4: usize = ww_skip_ws(text_buf.as_flat(), p3, main_end)
          if p4 >= main_end || text_buf[p4] != 44u8 { return ww_err(out_err, "malformed select", WW_ERR_SYNTAX) }
          let p5: usize = ww_parse_vreg(text_buf.as_flat(), p4 + 1usize, main_end, &mut vid_c)
          if p5 > main_end { return ww_err(out_err, "invalid select false arm", WW_ERR_SYNTAX) }
          let sc: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let st_: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          let sf: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_c[0usize])
          if sc < 0i32 || st_ < 0i32 || sf < 0i32 { return ww_err(out_err, "unknown select var", WW_ERR_UNKNOWN_VAR) }
          let _gt = ww_emit_local_get(body.as_flat_mut(), &mut bpos, st_ as usize)
          let _gf = ww_emit_local_get(body.as_flat_mut(), &mut bpos, sf as usize)
          let _gc = ww_emit_local_get(body.as_flat_mut(), &mut bpos, sc as usize)
          let _op = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x1Bu8) // select
          let _st = ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize)
        } else if sk == SK_CALL {
          let cs_base: usize = if dest >= 0i32 { rhs } else { ww_skip_ws(text_buf.as_flat(), lo, main_end) }
          let ns: usize = ww_skip_ws(text_buf.as_flat(), cs_base + 4usize, main_end)
          let mut ne: usize = ns
          while ne < main_end && ww_is_ident(text_buf[ne]) { ne += 1usize }
          let cal_idx: i32 = ww_find_fn(
            text_buf.as_flat(), fn_name_off.as_flat(), fn_name_len.as_flat(), fn_total,
            text_buf.as_flat(), ns, ne
          )
          let is_sqrt: bool = cal_idx < 0i32 && ww_eq_str(text_buf.as_flat(), ns, ne, "sqrt")
          let is_wmul: bool = cal_idx < 0i32 && ww_eq_str(text_buf.as_flat(), ns, ne, "wrapping_mul")
          if cal_idx < 0i32 && !is_sqrt && !is_wmul {
            return ww_err(out_err, "call to unknown function in wasm writer", WW_ERR_UNKNOWN_FN)
          }
          let mut ap: usize = ww_skip_ws(text_buf.as_flat(), ne, main_end)
          if ap >= main_end || text_buf[ap] != 40u8 { return ww_err(out_err, "expected '(' in call", WW_ERR_SYNTAX) }
          ap += 1usize
          let mut arg_cnt: usize = 0usize
          let mut first_arg_ty: i32 = 0i32
          while ap < main_end {
            ap = ww_skip_ws(text_buf.as_flat(), ap, main_end)
            if ap < main_end && text_buf[ap] == 41u8 { break }
            let nap: usize = ww_parse_vreg(text_buf.as_flat(), ap, main_end, &mut vid_a)
            if nap > main_end { return ww_err(out_err, "expected %v arg in call", WW_ERR_SYNTAX) }
            let aslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
            if aslot < 0i32 { return ww_err(out_err, "unknown call arg var", WW_ERR_UNKNOWN_VAR) }
            if arg_cnt == 0usize { first_arg_ty = var_ty[aslot as usize] }
            if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, aslot as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
            arg_cnt += 1usize
            ap = ww_skip_ws(text_buf.as_flat(), nap, main_end)
            if ap < main_end && text_buf[ap] == 44u8 { ap += 1usize }
          }
          if is_sqrt {
            if arg_cnt != 1usize || dslot_i < 0i32 {
              return ww_err(out_err, "invalid sqrt call arity", WW_ERR_SYNTAX)
            }
            let sop: u8 = if ww_wasm_valtype(first_arg_ty) == WT_F64 { 0x9Fu8 } else { 0x91u8 }
            if !ww_emit_byte(body.as_flat_mut(), &mut bpos, sop) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else if is_wmul {
            if arg_cnt != 2usize || dslot_i < 0i32 {
              return ww_err(out_err, "invalid wrapping_mul call arity", WW_ERR_SYNTAX)
            }
            let mop: u8 = if ww_wasm_valtype(first_arg_ty) == WT_I64 { 0x7Eu8 } else { 0x6Cu8 }
            if !ww_emit_byte(body.as_flat_mut(), &mut bpos, mop) ||
               !ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          } else {
            if arg_cnt != fn_param_cnt[cal_idx as usize] {
              return ww_err(out_err, "call argument count mismatch", WW_ERR_SYNTAX)
            }
            let _co = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x10u8) // call
            let _ci = ww_emit_uleb(body.as_flat_mut(), &mut bpos, cal_idx as u64)
            if fn_ret_ty[cal_idx as usize] != 0i32 {
              if dslot_i >= 0i32 {
                let _st = ww_emit_local_set(body.as_flat_mut(), &mut bpos, dslot_i as usize)
              } else {
                let _dr = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x1Au8) // drop
              }
            }
          }
        } else if sk == SK_ASSERT {
          let ts: usize = ww_skip_ws(text_buf.as_flat(), lo, main_end)
          let mut ap: usize = ww_skip_ws(text_buf.as_flat(), ts + 6usize, main_end)
          while ap < main_end && text_buf[ap] != 37u8 { ap += 1usize }
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), ap, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid assert condition", WW_ERR_SYNTAX) }
          let cs: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if cs < 0i32 { return ww_err(out_err, "unknown assert var", WW_ERR_UNKNOWN_VAR) }
          if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, cs as usize) ||
             !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x45u8) ||
             !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x04u8) ||
             !ww_emit_byte(body.as_flat_mut(), &mut bpos, WT_VOID) ||
             !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x00u8) ||
             !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x0Bu8) {
            return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
          }
        } else if sk == SK_GOTO {
          let ts: usize = ww_skip_ws(text_buf.as_flat(), lo, main_end)
          let np: usize = ww_parse_bb_num(text_buf.as_flat(), ts + 4usize, main_end, &mut bb_t1)
          if np > main_end { return ww_err(out_err, "invalid goto target", WW_ERR_SYNTAX) }
          let tgt_idx: i32 = ww_find_bb(bb_nums.as_flat(), bb_cnt, bb_t1[0usize])
          if tgt_idx < 0i32 { return ww_err(out_err, "unknown goto block", WW_ERR_UNKNOWN_BLOCK) }
          if !ww_emit_phi_edge(
            body.as_flat_mut(), &mut bpos,
            phi_cnt, phi_bb.as_flat(), phi_dest_loc.as_flat(), phi_tmp_loc.as_flat(),
            phi_edge_cnt.as_flat(), phi_edge_from.as_flat(), phi_edge_src_loc.as_flat(),
            cur_bb_num, tgt_idx
          ) { return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY) }
          if use_dispatch {
            let _k = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8)
            let _kv = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, tgt_idx as i64)
            let _bs = ww_emit_local_set(body.as_flat_mut(), &mut bpos, bb_loc)
            let _br = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x0Cu8) // br $dispatch
            let _bd = ww_emit_uleb(body.as_flat_mut(), &mut bpos, (bb_cnt - 1usize - bi) as u64)
          }
          terminated = true
        } else if sk == SK_BRANCH {
          let ts: usize = ww_skip_ws(text_buf.as_flat(), lo, main_end)
          let p1: usize = ww_parse_vreg(text_buf.as_flat(), ts + 6usize, main_end, &mut vid_a)
          if p1 > main_end { return ww_err(out_err, "invalid branch cond", WW_ERR_SYNTAX) }
          let p2: usize = ww_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return ww_err(out_err, "malformed branch", WW_ERR_SYNTAX) }
          let p3: usize = ww_parse_bb_num(text_buf.as_flat(), p2 + 1usize, main_end, &mut bb_t1)
          let p4: usize = ww_skip_ws(text_buf.as_flat(), p3, main_end)
          if p4 >= main_end || text_buf[p4] != 44u8 { return ww_err(out_err, "malformed branch", WW_ERR_SYNTAX) }
          let p5: usize = ww_parse_bb_num(text_buf.as_flat(), p4 + 1usize, main_end, &mut bb_t2)
          if p5 > main_end { return ww_err(out_err, "invalid branch targets", WW_ERR_SYNTAX) }
          let cslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let ti: i32 = ww_find_bb(bb_nums.as_flat(), bb_cnt, bb_t1[0usize])
          let fi_bb: i32 = ww_find_bb(bb_nums.as_flat(), bb_cnt, bb_t2[0usize])
          if cslot < 0i32 || ti < 0i32 || fi_bb < 0i32 {
            return ww_err(out_err, "unknown branch var or block", WW_ERR_UNKNOWN_BLOCK)
          }
          let _gc = ww_emit_local_get(body.as_flat_mut(), &mut bpos, cslot as usize)
          let _if = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x04u8)
          let _iv = ww_emit_byte(body.as_flat_mut(), &mut bpos, WT_VOID)
          if !ww_emit_phi_edge(
            body.as_flat_mut(), &mut bpos,
            phi_cnt, phi_bb.as_flat(), phi_dest_loc.as_flat(), phi_tmp_loc.as_flat(),
            phi_edge_cnt.as_flat(), phi_edge_from.as_flat(), phi_edge_src_loc.as_flat(),
            cur_bb_num, ti
          ) { return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY) }
          let _kt = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8)
          let _ktv = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, ti as i64)
          let _bts = ww_emit_local_set(body.as_flat_mut(), &mut bpos, bb_loc)
          let _el = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x05u8) // else
          if !ww_emit_phi_edge(
            body.as_flat_mut(), &mut bpos,
            phi_cnt, phi_bb.as_flat(), phi_dest_loc.as_flat(), phi_tmp_loc.as_flat(),
            phi_edge_cnt.as_flat(), phi_edge_from.as_flat(), phi_edge_src_loc.as_flat(),
            cur_bb_num, fi_bb
          ) { return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY) }
          let _kf = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8)
          let _kfv = ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, fi_bb as i64)
          let _bfs = ww_emit_local_set(body.as_flat_mut(), &mut bpos, bb_loc)
          let _en = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x0Bu8) // end if
          let _br = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x0Cu8) // br $dispatch
          let _bd = ww_emit_uleb(body.as_flat_mut(), &mut bpos, (bb_cnt - 1usize - bi) as u64)
          terminated = true
        } else if sk == SK_RETURN {
          if rty != 0i32 {
            let ts: usize = ww_skip_ws(text_buf.as_flat(), lo, main_end)
            let p1: usize = ww_parse_vreg(text_buf.as_flat(), ts + 6usize, main_end, &mut vid_a)
            if p1 > main_end { return ww_err(out_err, "invalid return operand", WW_ERR_SYNTAX) }
            let rslot: i32 = ww_find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
            if rslot < 0i32 { return ww_err(out_err, "unknown return var", WW_ERR_UNKNOWN_VAR) }
            if compact_ret_agg {
              let rsz: usize = ww_type_size(rty, st_size.as_flat(), arr_elem_ty.as_flat(), arr_len.as_flat())
              let rsz_al: usize = ww_align_up(rsz, 8usize)
              // If ret >= saved_sp: overlap-safe memcpy down to saved_sp, set sp = saved_sp + rsz_al, return saved_sp
              // Else (returned caller pointer): set sp = saved_sp, return ret
              if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, rslot as usize) ||
                 !ww_emit_local_get(body.as_flat_mut(), &mut bpos, saved_sp_loc) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x4Fu8) || // i32.ge_u
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x04u8) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, WT_I32) ||
                 !ww_emit_memcpy_call(body.as_flat_mut(), &mut bpos, memcpy_fn_idx, saved_sp_loc, rslot as usize, rsz) ||
                 !ww_emit_local_get(body.as_flat_mut(), &mut bpos, saved_sp_loc) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x41u8) ||
                 !ww_emit_sleb_i64(body.as_flat_mut(), &mut bpos, rsz_al as i64) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x6Au8) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x24u8) ||
                 !ww_emit_uleb(body.as_flat_mut(), &mut bpos, 0u64) ||
                 !ww_emit_local_get(body.as_flat_mut(), &mut bpos, saved_sp_loc) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x05u8) || // else
                 !ww_emit_local_get(body.as_flat_mut(), &mut bpos, saved_sp_loc) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x24u8) ||
                 !ww_emit_uleb(body.as_flat_mut(), &mut bpos, 0u64) ||
                 !ww_emit_local_get(body.as_flat_mut(), &mut bpos, rslot as usize) ||
                 !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x0Bu8) {
                return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
              }
            } else {
              if use_saved_sp {
                if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, saved_sp_loc) ||
                   !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x24u8) ||
                   !ww_emit_uleb(body.as_flat_mut(), &mut bpos, 0u64) {
                  return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
                }
              }
              let _gr = ww_emit_local_get(body.as_flat_mut(), &mut bpos, rslot as usize)
            }
          } else if use_saved_sp {
            if !ww_emit_local_get(body.as_flat_mut(), &mut bpos, saved_sp_loc) ||
               !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x24u8) ||
               !ww_emit_uleb(body.as_flat_mut(), &mut bpos, 0u64) {
              return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
            }
          }
          let _rt = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x0Fu8) // return
          terminated = true
        } else if sk == SK_TRAP || sk == SK_UNREACHABLE {
          let _tr = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x00u8) // unreachable
          terminated = true
        }
        s += 1usize
      }
      if !terminated {
        let _tr = ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x00u8)
      }
      bi += 1usize
    }

    if use_dispatch {
      if !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x0Bu8) ||
         !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x00u8) {
        return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
      }
    }
    if !ww_emit_byte(body.as_flat_mut(), &mut bpos, 0x0Bu8) {
      return ww_err(out_err, "body capacity exceeded", WW_ERR_CAPACITY)
    }

    // Assemble run-length-encoded function locals + body into `full_fn`
    let mut fpos: [usize; 1] = [0usize]
    let mut rle_cnt: usize = 0usize
    let mut rle_run_cnt = tensor<u32>[1024usize](0u32)
    let mut rle_run_ty = tensor<u8>[1024usize](0u8)
    let mut li: usize = pc
    while li < var_cnt {
      let wt: u8 = ww_wasm_valtype(var_ty[li])
      if rle_cnt > 0usize && rle_run_ty[rle_cnt - 1usize] == wt {
        rle_run_cnt[rle_cnt - 1usize] = rle_run_cnt[rle_cnt - 1usize] + 1u32
      } else {
        if rle_cnt >= 1024usize { return ww_err(out_err, "too many local runs", WW_ERR_CAPACITY) }
        rle_run_cnt[rle_cnt] = 1u32
        rle_run_ty[rle_cnt] = wt
        rle_cnt += 1usize
      }
      li += 1usize
    }
    if use_dispatch {
      if rle_cnt > 0usize && rle_run_ty[rle_cnt - 1usize] == WT_I32 {
        rle_run_cnt[rle_cnt - 1usize] = rle_run_cnt[rle_cnt - 1usize] + 1u32
      } else {
        if rle_cnt >= 1024usize { return ww_err(out_err, "too many local runs", WW_ERR_CAPACITY) }
        rle_run_cnt[rle_cnt] = 1u32
        rle_run_ty[rle_cnt] = WT_I32
        rle_cnt += 1usize
      }
    }
    if use_saved_sp {
      if rle_cnt > 0usize && rle_run_ty[rle_cnt - 1usize] == WT_I32 {
        rle_run_cnt[rle_cnt - 1usize] = rle_run_cnt[rle_cnt - 1usize] + 1u32
      } else {
        if rle_cnt >= 1024usize { return ww_err(out_err, "too many local runs", WW_ERR_CAPACITY) }
        rle_run_cnt[rle_cnt] = 1u32
        rle_run_ty[rle_cnt] = WT_I32
        rle_cnt += 1usize
      }
    }
    let mut p_i: usize = 0usize
    while p_i < phi_cnt {
      let wt: u8 = ww_wasm_valtype(var_ty[phi_dest_loc[p_i]])
      if rle_cnt > 0usize && rle_run_ty[rle_cnt - 1usize] == wt {
        rle_run_cnt[rle_cnt - 1usize] = rle_run_cnt[rle_cnt - 1usize] + 1u32
      } else {
        if rle_cnt >= 1024usize { return ww_err(out_err, "too many local runs", WW_ERR_CAPACITY) }
        rle_run_cnt[rle_cnt] = 1u32
        rle_run_ty[rle_cnt] = wt
        rle_cnt += 1usize
      }
      p_i += 1usize
    }
    if !ww_emit_uleb(full_fn.as_flat_mut(), &mut fpos, rle_cnt as u64) {
      return ww_err(out_err, "function body exceeds buffer capacity", WW_ERR_CAPACITY)
    }
    let mut ri: usize = 0usize
    while ri < rle_cnt {
      if !ww_emit_uleb(full_fn.as_flat_mut(), &mut fpos, rle_run_cnt[ri] as u64) ||
         !ww_emit_byte(full_fn.as_flat_mut(), &mut fpos, rle_run_ty[ri]) {
        return ww_err(out_err, "function body exceeds buffer capacity", WW_ERR_CAPACITY)
      }
      ri += 1usize
    }
    let body_len: usize = bpos[0usize]
    if fpos[0usize] + body_len > full_fn.len() {
      return ww_err(out_err, "function body exceeds buffer capacity", WW_ERR_CAPACITY)
    }
    let mut k: usize = 0usize
    while k < body_len {
      full_fn[fpos[0usize] + k] = body[k]
      k += 1usize
    }
    fpos[0usize] = fpos[0usize] + body_len
    if !ww_emit_uleb(sec_code.as_flat_mut(), &mut sec_code_pos, fpos[0usize] as u64) {
      return ww_err(out_err, "code section capacity exceeded", WW_ERR_CAPACITY)
    }
    let cp: usize = sec_code_pos[0usize]
    if fpos[0usize] > sec_code.len() || cp > sec_code.len() - fpos[0usize] {
      return ww_err(out_err, "code section capacity exceeded", WW_ERR_CAPACITY)
    }
    k = 0usize
    while k < fpos[0usize] {
      sec_code[cp + k] = full_fn[k]
      k += 1usize
    }
    sec_code_pos[0usize] = cp + fpos[0usize]
    fi += 1usize
  }

  if uses_mem {
    if !ww_emit_helper_alloc(sec_code.as_flat_mut(), &mut sec_code_pos) ||
       !ww_emit_helper_memcpy(sec_code.as_flat_mut(), &mut sec_code_pos) {
      return ww_err(out_err, "helper code section capacity exceeded", WW_ERR_CAPACITY)
    }
  }

  // Final Wasm module assembly: magic + version + Type(1) + Func(3) [+ Mem(5) + Global(6)] + Export(7) + Code(10)
  let mut out_pos: [usize; 1] = [0usize]
  if !ww_emit_byte(out_wasm, &mut out_pos, 0x00u8) ||
     !ww_emit_byte(out_wasm, &mut out_pos, 0x61u8) ||
     !ww_emit_byte(out_wasm, &mut out_pos, 0x73u8) ||
     !ww_emit_byte(out_wasm, &mut out_pos, 0x6Du8) ||
     !ww_emit_byte(out_wasm, &mut out_pos, 0x01u8) ||
     !ww_emit_byte(out_wasm, &mut out_pos, 0x00u8) ||
     !ww_emit_byte(out_wasm, &mut out_pos, 0x00u8) ||
     !ww_emit_byte(out_wasm, &mut out_pos, 0x00u8) {
    return ww_err(out_err, "output buffer too small for wasm header", WW_ERR_OUT_FULL)
  }
  if !ww_emit_section(out_wasm, &mut out_pos, 1u8, sec_type.as_flat(), sec_type_pos[0usize]) {
    return ww_err(out_err, "output buffer too small for type section", WW_ERR_OUT_FULL)
  }
  if !ww_emit_section(out_wasm, &mut out_pos, 3u8, sec_fn.as_flat(), sec_fn_pos[0usize]) {
    return ww_err(out_err, "output buffer too small for function section", WW_ERR_OUT_FULL)
  }
  if uses_mem {
    if !ww_emit_section(out_wasm, &mut out_pos, 5u8, sec_mem.as_flat(), sec_mem_pos[0usize]) {
      return ww_err(out_err, "output buffer too small for memory section", WW_ERR_OUT_FULL)
    }
    if !ww_emit_section(out_wasm, &mut out_pos, 6u8, sec_glob.as_flat(), sec_glob_pos[0usize]) {
      return ww_err(out_err, "output buffer too small for global section", WW_ERR_OUT_FULL)
    }
  }
  if !ww_emit_section(out_wasm, &mut out_pos, 7u8, sec_exp.as_flat(), sec_exp_pos[0usize]) {
    return ww_err(out_err, "output buffer too small for export section", WW_ERR_OUT_FULL)
  }
  if !ww_emit_section(out_wasm, &mut out_pos, 10u8, sec_code.as_flat(), sec_code_pos[0usize]) {
    return ww_err(out_err, "output buffer too small for code section", WW_ERR_OUT_FULL)
  }
  out_pos[0usize] as i64
}
