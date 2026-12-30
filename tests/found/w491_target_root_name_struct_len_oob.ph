// Reproducer for w491 soundness audit:
// crates/phase-codegen/src/emit.rs:10912-10919 (`target_root_name`) collapses
// ANY `s.field[i]` (field != "len") to root owner `s` without checking
// `resolve_soa_col_alias(target).is_some()`.
//
// If `s` is a regular struct with a `len` field (or `fn len(&self) -> usize`),
// bounds facts recorded for `s.len` / `s.len()` are stored under key `"s"` and
// then falsely elide the bounds check on unrelated slice field `s.buf[i]`.

struct Holder {
  len: usize,
  buf: &[u8],
}

struct HolderMut {
  len: usize,
  buf: &mut [u8],
}

struct DualSlice {
  a: &[u8],
  b: &[u8],
}

pub fn oob_if_struct_len_field(s: Holder, i: usize) -> u8 {
  if i < s.len {
    return s.buf[i]
  }
  return 0u8
}

pub fn oob_requires_struct_len_const(s: Holder) -> u8
  requires s.len >= 16usize
{
  return s.buf[15usize]
}

pub fn oob_for_struct_len_field(s: Holder) -> u8 {
  let mut acc: u8 = 0u8
  for i in 0usize..s.len {
    acc = acc ^ s.buf[i]
  }
  return acc
}

pub fn oob_write_if_struct_len_field(s: HolderMut, i: usize, v: u8) {
  if i < s.len {
    s.buf[i] = v
  }
}

pub fn oob_mod_struct_len(s: Holder, x: usize) -> u8 {
  return s.buf[x % s.len]
}

pub fn dual_slice_control(s: DualSlice, i: usize) -> u8 {
  if i < s.a.len() {
    return s.b[i]
  }
  return 0u8
}

pub fn main() -> i32 {
  let empty: [u8; 1] = [77u8]
  let h = Holder { len: 100usize, buf: &empty[0usize..1usize] }
  let r = oob_if_struct_len_field(h, 15usize)
  let r2 = oob_requires_struct_len_const(h)
  print("{r} {r2}\n")
  return 0i32
}
