// Parity & unit test for pure safe Phase std/core/bitnet.ph
// Verifies 1,000 fresh inputs against runtime/phase_bitnet.c vocab functions.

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

fn write_u32(val: u32) {
  let mut digits: [u8; 10] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  let mut nd = 0usize
  let mut v = val
  if v == 0u32 {
    digits[0] = 48u8
    nd = 1
  } else {
    while v > 0u32 && nd < 10 {
      digits[nd] = ((v % 10u32) + 48u32) as u8
      v = v / 10u32
      nd = nd + 1
    }
  }
  let mut out: [u8; 10] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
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

fn main() -> i32 {
  let mut rng = 0x27dec282026u64
  write_str("ENCODE_NULL=")
  write_u32(phase_bitnet_cpu_vocab_encode(0usize as *u8, 0))
  write_str("\n")
  let empty: [u8; 1] = [0u8]
  write_str("ENCODE_EMPTY=")
  write_u32(phase_bitnet_cpu_vocab_encode(&empty[0] as *u8, 0))
  write_str("\n")
  let mut i = 0u32
  while i < 64u32 {
    let r = bitnet_vocab_root(i)
    write_str("R")
    write_u32(i)
    write_str("=")
    write_u32(bitnet_vocab_encode_str(r))
    write_str("\n")
    i = i + 1u32
  }
  let mut buf: [u8; 128] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let mut t = 0u32
  while t < 1000u32 {
    rng = next_rng(rng)
    let len = (((rng >> 32u64) % 128u64) + 1u64) as usize
    let mut j = 0usize
    while j < len {
      rng = next_rng(rng)
      buf[j] = ((rng >> 40u64) & 0xFFu64) as u8
      j = j + 1
    }
    write_str("E")
    write_u32(t)
    write_str("=")
    write_u32(phase_bitnet_cpu_vocab_encode(&buf[0] as *u8, len))
    write_str("\n")
    t = t + 1u32
  }
  let mut k = 0u32
  while k < 1000u32 {
    let mut id = k
    if k >= 64u32 {
      rng = next_rng(rng)
      id = ((rng >> 32u64) & 0xFFFFu64) as u32
    }
    write_str("D")
    write_u32(k)
    write_str("=")
    write_str(bitnet_vocab_decode(id))
    write_str("\nP")
    write_u32(k)
    write_str("=")
    phase_bitnet_cpu_vocab_print(id)
    write_str("\n")
    k = k + 1u32
  }
  0i32
}
