// Reproducer for w491 soundness audit:
// crates/phase-codegen/src/emit/wuffs_bce.rs:352 (`tighten_slice_min_len`)
// does not call `propagate_lower_bound_from`, so slice-to-slice lower-bound
// propagation is order-dependent:
//   - `requires s1.len() <= s2.len(); requires s1.len() >= 16usize` misses `s2[15]`
//   - `requires s1.len() >= 16usize; requires s1.len() <= s2.len()` proves `s2[15]`

pub fn slice_le_then_min(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() <= s2.len()
  requires s1.len() >= 16usize
{
  return s2[15usize]
}

pub fn min_then_slice_le(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() >= 16usize
  requires s1.len() <= s2.len()
{
  return s2[15usize]
}

pub fn slice_le_then_eq(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() <= s2.len()
  requires s1.len() == 16usize
{
  return s2[15usize]
}

pub fn eq_then_slice_le(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() == 16usize
  requires s1.len() <= s2.len()
{
  return s2[15usize]
}

pub fn neg_slice_le_off_by_one(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() <= s2.len()
  requires s1.len() >= 16usize
{
  return s2[16usize]
}

pub fn neg_slice_ge_wrong_dir(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() >= s2.len()
  requires s1.len() >= 16usize
{
  return s2[0usize]
}

pub fn main() -> i32 {
  let a: [u8; 16] = [
    1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8,
    9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8, 16u8
  ]
  let b: [u8; 16] = [
    10u8, 20u8, 30u8, 40u8, 50u8, 60u8, 70u8, 80u8,
    90u8, 100u8, 110u8, 120u8, 130u8, 140u8, 150u8, 160u8
  ]
  let x1 = slice_le_then_min(&a[0usize..16usize], &b[0usize..16usize])
  let x2 = min_then_slice_le(&a[0usize..16usize], &b[0usize..16usize])
  let x3 = slice_le_then_eq(&a[0usize..16usize], &b[0usize..16usize])
  let x4 = eq_then_slice_le(&a[0usize..16usize], &b[0usize..16usize])
  print("{x1} {x2} {x3} {x4}\n")
  return 0i32
}
