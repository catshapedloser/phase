// Minimal reproducer: phasec verify reports `buf[0usize]` as elided when
// `requires cap <= buf.len()` precedes `requires cap >= 16usize`, yet
// phase-codegen emits `bb.idx_oob` ("index out of bounds") because
// wuffs_bce does not propagate `slice_min_len` across the transitive diff edge.
//
// Found in w484 audit (`apps/phase_strings/phase_strings.ph`, lines 625 & 847).
// Pure ASCII LF, 0 unsafe.

pub fn read_first_byte(buf: &mut [u8], cap: usize) -> u8
  requires cap <= buf.len()
  requires cap >= 16usize
{
  let mut i: usize = 0usize
  while i < 1usize {
    buf[0usize] = 65u8
    i = i + 1usize
  }
  return buf[0usize]
}

pub fn main() -> i32 {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let v: u8 = read_first_byte(b, 16usize)
    return (v - 65u8) as i32
  }
}
