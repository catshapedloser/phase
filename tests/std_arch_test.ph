// Comprehensive verification for std/arch.ph.
// Checks published RFC/NIST/FIPS vectors AND 1,000,000 random inputs against
// plain-Phase reference implementations.
use std::arch::{crc32, crc32_step_u8, crc32_step_u32, crc32_step_u64, crc32c, crc32c_step_u8, crc32c_step_u32, crc32c_step_u64, clmul, clmul_wide, mul_wide, count_ones, count_ones_u32, leading_zeros, leading_zeros_u32, trailing_zeros, reverse_bits, reverse_bits_u32, bswap_u32_val, bswap_u64_val, sha256_block, aes_round, aes_dec_round}

fn crc32_soft(data: &[u8]) -> u32 {
  let mut c: u32 = 0xffffffffu32
  for i in 0usize..data.len {
    c = c ^ (data[i] as u32)
    for _b in 0i32..8i32 {
      if (c & 1u32) != 0u32 {
        c = (c >> 1u32) ^ 0xedb88320u32
      } else {
        c = c >> 1u32
      }
    }
  }
  c ^ 0xffffffffu32
}

fn crc32c_soft(data: &[u8]) -> u32 {
  let mut c: u32 = 0xffffffffu32
  for i in 0usize..data.len {
    c = c ^ (data[i] as u32)
    for _b in 0i32..8i32 {
      if (c & 1u32) != 0u32 {
        c = (c >> 1u32) ^ 0x82f63b78u32
      } else {
        c = c >> 1u32
      }
    }
  }
  c ^ 0xffffffffu32
}

fn popcnt_soft(x: u64) -> u64 {
  let mut v: u64 = x
  let mut n: u64 = 0u64
  while v != 0u64 {
    v = v & (v - 1u64)
    n = n + 1u64
  }
  n
}

fn clz_soft(x: u64) -> u64 {
  if x == 0u64 { return 64u64 }
  let mut n: u64 = 0u64
  let mut m: u64 = 0x8000000000000000u64
  while (x & m) == 0u64 {
    n = n + 1u64
    m = m >> 1u64
  }
  n
}

fn ctz_soft(x: u64) -> u64 {
  if x == 0u64 { return 64u64 }
  let mut n: u64 = 0u64
  let mut v: u64 = x
  while (v & 1u64) == 0u64 {
    n = n + 1u64
    v = v >> 1u64
  }
  n
}

fn rbit_soft(x: u64) -> u64 {
  let mut r: u64 = 0u64
  let mut v: u64 = x
  for _i in 0i32..64i32 {
    r = (r << 1u64) | (v & 1u64)
    v = v >> 1u64
  }
  r
}

fn mul_wide_soft(a: u64, b: u64) -> (u64, u64) {
  let a0: u64 = a & 0xffffffffu64
  let a1: u64 = a >> 32u64
  let b0: u64 = b & 0xffffffffu64
  let b1: u64 = b >> 32u64
  let p00: u64 = a0 * b0
  let p01: u64 = a0 * b1
  let p10: u64 = a1 * b0
  let p11: u64 = a1 * b1
  let mid: u64 = (p00 >> 32u64) + (p01 & 0xffffffffu64) + (p10 & 0xffffffffu64)
  let hi: u64 = p11 + (p01 >> 32u64) + (p10 >> 32u64) + (mid >> 32u64)
  let lo: u64 = (p00 & 0xffffffffu64) | (mid << 32u64)
  (hi, lo)
}

fn aes_xtime_ref(x: u8) -> u8 {
  let y: u8 = x << 1u8
  if (x & 0x80u8) != 0u8 { y ^ 0x1bu8 } else { y }
}

fn aes_inv_mix_ref(s: &[u8], out: &mut [u8]) {
  for c in 0usize..4usize {
    let i: usize = c * 4usize
    let a0: u8 = s[i]; let a1: u8 = s[i + 1usize]; let a2: u8 = s[i + 2usize]; let a3: u8 = s[i + 3usize]
    let t: u8 = a0 ^ a1 ^ a2 ^ a3
    let u: u8 = aes_xtime_ref(aes_xtime_ref(a0 ^ a2))
    let v: u8 = aes_xtime_ref(aes_xtime_ref(a1 ^ a3))
    let b0: u8 = a0 ^ u; let b1: u8 = a1 ^ v; let b2: u8 = a2 ^ u; let b3: u8 = a3 ^ v
    out[i] = b0 ^ aes_xtime_ref(b0 ^ b1) ^ t
    out[i + 1usize] = b1 ^ aes_xtime_ref(b1 ^ b2) ^ t
    out[i + 2usize] = b2 ^ aes_xtime_ref(b2 ^ b3) ^ t
    out[i + 3usize] = b3 ^ aes_xtime_ref(b3 ^ b0) ^ t
  }
}

fn clmul_wide_soft(a: u64, b: u64) -> (u64, u64) {
  let mut lo: u64 = 0u64
  let mut hi: u64 = 0u64
  for i in 0u64..64u64 {
    if ((b >> i) & 1u64) != 0u64 {
      lo = lo ^ (a << i)
      if i > 0u64 {
        hi = hi ^ (a >> (64u64 - i))
      }
    }
  }
  (hi, lo)
}

fn xorshift64(s: &mut [u64]) -> u64 {
  let mut x: u64 = s[0]
  x = x ^ (x << 13u64)
  x = x ^ (x >> 7u64)
  x = x ^ (x << 17u64)
  s[0] = x
  x
}

fn main() -> i32 {
  let mut fails: i32 = 0

  // 1. Published vectors: "123456789"
  let msg: [u8; 9] = [49u8, 50u8, 51u8, 52u8, 53u8, 54u8, 55u8, 56u8, 57u8]
  if crc32(&msg) != 0xcbf43926u32 { println("FAIL: crc32(123456789)"); fails += 1 }
  if crc32c(&msg) != 0xe3069283u32 { println("FAIL: crc32c(123456789)"); fails += 1 }
  if clmul(5u64, 3u64) != 15u64 { println("FAIL: clmul(5, 3)"); fails += 1 }
  let (cw_hi, cw_lo) = clmul_wide(0x8000000000000001u64, 0x8000000000000001u64)
  if cw_hi != 0x4000000000000000u64 || cw_lo != 0x0000000000000001u64 {
    println("FAIL: clmul_wide"); fails += 1
  }
  let (mw_hi, mw_lo) = mul_wide(1u64 << 40u64, 1u64 << 40u64)
  if mw_hi != 65536u64 || mw_lo != 0u64 { println("FAIL: mul_wide(2^40, 2^40)"); fails += 1 }
  if count_ones(0xdeadbeefcafebabeu64) != 46u64 { println("FAIL: count_ones"); fails += 1 }
  if count_ones_u32(0xdeadbeefu32) != 24u32 { println("FAIL: count_ones_u32"); fails += 1 }
  if leading_zeros(1u64 << 40u64) != 23u64 { println("FAIL: leading_zeros"); fails += 1 }
  if leading_zeros(0u64) != 64u64 { println("FAIL: leading_zeros(0)"); fails += 1 }
  if leading_zeros_u32(0x00ff0000u32) != 8u32 { println("FAIL: leading_zeros_u32"); fails += 1 }
  if trailing_zeros(0x1000u64) != 12u64 { println("FAIL: trailing_zeros"); fails += 1 }
  if reverse_bits(0x0123456789abcdefu64) != 0xf7b3d591e6a2c480u64 { println("FAIL: reverse_bits"); fails += 1 }
  if reverse_bits_u32(0x12345678u32) != 0x1e6a2c48u32 { println("FAIL: reverse_bits_u32"); fails += 1 }
  if bswap_u32_val(0x12345678u32) != 0x78563412u32 { println("FAIL: bswap_u32"); fails += 1 }
  if bswap_u64_val(0x0102030405060708u64) != 0x0807060504030201u64 { println("FAIL: bswap_u64"); fails += 1 }

  // 2. SHA-256 empty-message block (FIPS 180-4)
  let mut st: [u32; 8] = [
    0x6a09e667u32, 0xbb67ae85u32, 0x3c6ef372u32, 0xa54ff53au32,
    0x510e527fu32, 0x9b05688cu32, 0x1f83d9abu32, 0x5be0cd19u32
  ]
  let mut blk: [u8; 64] = [0u8; 64]
  blk[0] = 0x80u8
  sha256_block(&mut st, &blk)
  if st[0] != 0xe3b0c442u32 || st[1] != 0x98fc1c14u32 || st[2] != 0x9afbf4c8u32 || st[3] != 0x996fb924u32 ||
     st[4] != 0x27ae41e4u32 || st[5] != 0x649b934cu32 || st[6] != 0xa495991bu32 || st[7] != 0x7852b855u32 {
    println("FAIL: sha256_block empty"); fails += 1
  }

  // 3. AES-128 round 1 known vector (FIPS 197 Appendix A.1)
  // After initial AddRoundKey: 19 3d e3 be a0 f4 e2 2b 9a c6 8d 2a e9 f8 48 08
  // Round key 1:               a0 fa fe 17 88 54 2c b1 23 a3 39 39 2a 6c 76 05
  // Expected after round 1:    a4 9c 7f f2 68 9f 35 2b 6b 5b ea 43 02 6a 50 49
  let mut ast: [u8; 16] = [
    0x19u8, 0x3du8, 0xe3u8, 0xbeu8, 0xa0u8, 0xf4u8, 0xe2u8, 0x2bu8,
    0x9au8, 0xc6u8, 0x8du8, 0x2au8, 0xe9u8, 0xf8u8, 0x48u8, 0x08u8
  ]
  let ark: [u8; 16] = [
    0xa0u8, 0xfau8, 0xfeu8, 0x17u8, 0x88u8, 0x54u8, 0x2cu8, 0xb1u8,
    0x23u8, 0xa3u8, 0x39u8, 0x39u8, 0x2au8, 0x6cu8, 0x76u8, 0x05u8
  ]
  let aexp: [u8; 16] = [
    0xa4u8, 0x9cu8, 0x7fu8, 0xf2u8, 0x68u8, 0x9fu8, 0x35u8, 0x2bu8,
    0x6bu8, 0x5bu8, 0xeau8, 0x43u8, 0x02u8, 0x6au8, 0x50u8, 0x49u8
  ]
  aes_round(&mut ast, &ark)
  for i in 0usize..16usize {
    if ast[i] != aexp[i] { println("FAIL: aes_round FIPS 197"); fails += 1 }
  }
  // Exact FIPS-197 Appendix B equivalent inverse round:
  // aes_dec_round(sr_sb_r1, InvMixColumns(rk0)) == InvMixColumns(plaintext)
  let mut sr_sb_r1: [u8; 16] = [
    0xd4u8, 0xbfu8, 0x5du8, 0x30u8, 0xe0u8, 0xb4u8, 0x52u8, 0xaeu8,
    0xb8u8, 0x41u8, 0x11u8, 0xf1u8, 0x1eu8, 0x27u8, 0x98u8, 0xe5u8
  ]
  let rk0: [u8; 16] = [
    0x2bu8, 0x7eu8, 0x15u8, 0x16u8, 0x28u8, 0xaeu8, 0xd2u8, 0xa6u8,
    0xabu8, 0xf7u8, 0x15u8, 0x88u8, 0x09u8, 0xcfu8, 0x4fu8, 0x3cu8
  ]
  let plaintext: [u8; 16] = [
    0x32u8, 0x43u8, 0xf6u8, 0xa8u8, 0x88u8, 0x5au8, 0x30u8, 0x8du8,
    0x31u8, 0x31u8, 0x98u8, 0xa2u8, 0xe0u8, 0x37u8, 0x07u8, 0x34u8
  ]
  let mut irk0: [u8; 16] = [0u8; 16]
  let mut want_inv: [u8; 16] = [0u8; 16]
  aes_inv_mix_ref(&rk0, &mut irk0)
  aes_inv_mix_ref(&plaintext, &mut want_inv)
  aes_dec_round(&mut sr_sb_r1, &irk0)
  for i in 0usize..16usize {
    if sr_sb_r1[i] != want_inv[i] { println("FAIL: aes_dec_round FIPS 197"); fails += 1 }
  }

  // 3b. Word-wide CRC-32 and CRC-32C step wrappers on "123456789"
  let mut cs: u32 = 0xffffffffu32
  cs = crc32_step_u64(cs, 0x3837363534333231u64)
  cs = crc32_step_u8(cs, 0x39u8)
  if (cs ^ 0xffffffffu32) != 0xcbf43926u32 { println("FAIL: crc32_step_u64/u8"); fails += 1 }
  let mut cs2: u32 = 0xffffffffu32
  cs2 = crc32_step_u32(cs2, 0x34333231u32)
  cs2 = crc32_step_u32(cs2, 0x38373635u32)
  cs2 = crc32_step_u8(cs2, 0x39u8)
  if (cs2 ^ 0xffffffffu32) != 0xcbf43926u32 { println("FAIL: crc32_step_u32/u8"); fails += 1 }

  let mut cc: u32 = 0xffffffffu32
  cc = crc32c_step_u64(cc, 0x3837363534333231u64)
  cc = crc32c_step_u8(cc, 0x39u8)
  if (cc ^ 0xffffffffu32) != 0xe3069283u32 { println("FAIL: crc32c_step_u64/u8"); fails += 1 }
  let mut cc2: u32 = 0xffffffffu32
  cc2 = crc32c_step_u32(cc2, 0x34333231u32)
  cc2 = crc32c_step_u32(cc2, 0x38373635u32)
  cc2 = crc32c_step_u8(cc2, 0x39u8)
  if (cc2 ^ 0xffffffffu32) != 0xe3069283u32 { println("FAIL: crc32c_step_u32/u8"); fails += 1 }

  // 4. 1,000,000 random inputs check against plain-Phase reference
  let mut rng: [u64; 1] = [0x9e3779b97f4a7c15u64]
  let mut buf8: [u8; 8] = [0u8; 8]
  let mut n: i32 = 0i32
  while n < 1000000i32 {
    let a: u64 = xorshift64(&mut rng)
    let b: u64 = xorshift64(&mut rng)
    if count_ones(a) != popcnt_soft(a) { println("FAIL: rand count_ones"); fails += 1; break }
    if leading_zeros(a) != clz_soft(a) { println("FAIL: rand leading_zeros"); fails += 1; break }
    if trailing_zeros(a) != ctz_soft(a) { println("FAIL: rand trailing_zeros"); fails += 1; break }
    if reverse_bits(a) != rbit_soft(a) { println("FAIL: rand reverse_bits"); fails += 1; break }
    let (h1, l1) = mul_wide(a, b)
    let (h2, l2) = mul_wide_soft(a, b)
    if h1 != h2 || l1 != l2 { println("FAIL: rand mul_wide"); fails += 1; break }
    if n < 50000i32 {
      let (ch1, cl1) = clmul_wide(a, b)
      let (ch2, cl2) = clmul_wide_soft(a, b)
      if ch1 != ch2 || cl1 != cl2 { println("FAIL: rand clmul_wide"); fails += 1; break }
      if clmul(a, b) != cl2 { println("FAIL: rand clmul"); fails += 1; break }
      for k in 0usize..8usize { buf8[k] = ((a >> ((k * 8usize) as u64)) & 0xffu64) as u8 }
      if crc32(&buf8) != crc32_soft(&buf8) { println("FAIL: rand crc32"); fails += 1; break }
      if crc32c(&buf8) != crc32c_soft(&buf8) { println("FAIL: rand crc32c"); fails += 1; break }
      if (crc32_step_u64(0xffffffffu32, a) ^ 0xffffffffu32) != crc32_soft(&buf8) { println("FAIL: rand crc32_step_u64"); fails += 1; break }
      if (crc32c_step_u64(0xffffffffu32, a) ^ 0xffffffffu32) != crc32c_soft(&buf8) { println("FAIL: rand crc32c_step_u64"); fails += 1; break }
    }
    n += 1i32
  }

  if fails == 0i32 {
    println("STD_ARCH_TEST_PASS vectors=22 steps=6 rand=1000000")
    return 0i32
  }
  println("STD_ARCH_TEST_FAIL")
  return 1i32
}
