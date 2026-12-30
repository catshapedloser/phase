// Minimal reproducer: phasec verify reports `digits[n]` and `digits[i]` as
// elided on a fixed-size local array `[u8; 24]` guarded by `n < digits.len()`
// and `p < out.len() && i < digits.len()`, yet phase-codegen emits `bb.idx_oob`
// ("index out of bounds") because fixed-array indexing only queries
// `wuffs_prove_const_window` instead of slice-len difference facts.
//
// Found in w484 audit (`apps/phase_tsort/phase_tsort.ph`, `b_push_u64` lines 97 & 110).
// Pure ASCII LF, 0 unsafe.

pub fn push_u64_arr(out: &mut [u8], pos: usize, val_in: u64) -> usize {
  let mut digits: [u8; 24] = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut n: usize = 0usize
  let mut v: u64 = val_in
  while v > 0u64 {
    if n < digits.len() {
      digits[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    } else {
      break
    }
  }
  let mut p: usize = pos
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if p < out.len() && i < digits.len() {
      out[p] = digits[i]
      p = p + 1usize
    } else {
      break
    }
  }
  return p
}

pub fn main() -> i32 {
  region r {
    let mut o = alloc<u8>(32usize) in r
    let p: usize = push_u64_arr(o, 0usize, 12345u64)
    return if p == 5usize { 0i32 } else { 1i32 }
  }
}
