// Parity test for pure safe Phase Group 3 helpers in std/core/bitnet.ph:
//   bitnet_round128, bitnet_checked_mul_ok, bitnet_checked_mul,
//   bitnet_splitmix64, bitnet_draw_trit5_unbiased, bitnet_decode_trit5.
// Verifies 5,000 fresh inputs (1,000 per function) against runtime/phase_bitnet.c.

use std::core::bitnet;

extern "C" {
  fn write(fd: i32, buf: *u8, nbyte: usize) -> i64;
}

fn next_rng(s: u64) -> u64 {
  wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
}

fn write_str(s: str) {
  let mut buf: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let mut i = 0usize
  while i < s.len && i < 64 {
    buf[i] = str_byte(s, i)
    i = i + 1
  }
  unsafe {
    let _ = write(1i32, &buf[0] as *u8, i)
  }
}

fn write_u64(val: u64) {
  let mut digits: [u8; 24] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let mut nd = 0usize
  let mut v = val
  if v == 0u64 {
    digits[0] = 48u8
    nd = 1
  } else {
    while v > 0u64 && nd < 24 {
      digits[nd] = ((v % 10u64) + 48u64) as u8
      v = v / 10u64
      nd = nd + 1
    }
  }
  let mut out: [u8; 24] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let mut pos = 0usize
  while nd > 0 {
    nd = nd - 1
    out[pos] = digits[nd]
    pos = pos + 1
  }
  unsafe {
    let _ = write(1i32, &out[0] as *u8, pos)
  }
}

fn write_i8(val: i8) {
  if val < 0i8 {
    write_str("-")
    write_u64((0i32 - (val as i32)) as u64)
  } else {
    write_u64(val as u64)
  }
}

fn main() -> i32 {
  let mut rng = 0x27003c0de2026u64
  let max_u = wrapping_sub(0usize, 1usize)
  let edge: [usize; 8] = [0usize, 1usize, 127usize, 128usize, 129usize, max_u - 128usize, max_u - 127usize, max_u]
  let mut i = 0usize
  while i < 1000 {
    let mut x = 0usize
    if i < 8 {
      x = edge[i]
    } else {
      rng = next_rng(rng)
      x = rng as usize
    }
    write_str("R128_")
    write_u64(i as u64)
    write_str("=")
    write_u64(bitnet_round128(x) as u64)
    write_str("\n")
    i = i + 1
  }
  let mut m = 0usize
  while m < 1000 {
    let mut a = 0usize
    let mut b = 0usize
    if m == 0 { a = 0usize; b = max_u }
    else if m == 1 { a = max_u; b = 2usize }
    else if m == 2 { a = 1usize << 32usize; b = 1usize << 32usize }
    else if m == 3 { a = (1usize << 32usize) - 1usize; b = (1usize << 32usize) - 1usize }
    else {
      rng = next_rng(rng)
      a = rng as usize
      rng = next_rng(rng)
      b = rng as usize
    }
    let ok = bitnet_checked_mul_ok(a, b)
    let prod = bitnet_checked_mul(a, b)
    write_str("MUL_")
    write_u64(m as u64)
    write_str("=")
    if ok { write_str("1:") } else { write_str("0:") }
    write_u64(prod as u64)
    write_str("\n")
    m = m + 1
  }
  let mut sm = 0x123456789abcdef0u64
  let mut s = 0usize
  while s < 1000 {
    let out_sm = bitnet_splitmix64(&mut sm)
    write_str("SM_")
    write_u64(s as u64)
    write_str("=")
    write_u64(out_sm)
    write_str(":")
    write_u64(sm)
    write_str("\n")
    s = s + 1
  }
  let mut dr = 0xdeadbeefcafebabeu64
  let mut d = 0usize
  while d < 1000 {
    let b = bitnet_draw_trit5_unbiased(&mut dr)
    write_str("DR_")
    write_u64(d as u64)
    write_str("=")
    write_u64(b as u64)
    write_str(":")
    write_u64(dr)
    write_str("\n")
    d = d + 1
  }
  let mut w: [i8; 5] = [0i8, 0i8, 0i8, 0i8, 0i8]
  let mut t = 0usize
  while t < 1000 {
    let mut c = 0u8
    if t < 256 {
      c = t as u8
    } else {
      rng = next_rng(rng)
      c = (rng & 0xFFu64) as u8
    }
    bitnet_decode_trit5(c, &mut w[0..5])
    write_str("T5_")
    write_u64(t as u64)
    write_str("=")
    write_i8(w[0])
    write_str(",")
    write_i8(w[1])
    write_str(",")
    write_i8(w[2])
    write_str(",")
    write_i8(w[3])
    write_str(",")
    write_i8(w[4])
    write_str("\n")
    t = t + 1
  }
  0i32
}
