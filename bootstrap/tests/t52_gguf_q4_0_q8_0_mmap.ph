// Deterministic parity test for GGUF Q4_0 and Q8_0 mmap decode and matvec builtins (bid 63..66)

pub fn main() -> i64 {
  let mut score: i64 = 0

  region r {
    // 1) Q4_0 fixture: 2 rows x 64 cols = 4 blocks = 72 bytes
    // f16 0.5 = 0x3800 (lo=0, hi=56), f16 1.0 = 0x3C00 (lo=0, hi=60), f16 2.0 = 0x4000 (lo=0, hi=64)
    let mut q4_raw = alloc<u8>(72usize) in r
    // Row 0, block 0: d=0.5, lo=10 (+2 -> +1.0), hi=6 (-2 -> -1.0) -> byte = 6*16 + 10 = 106
    q4_raw[0] = 0u8; q4_raw[1] = 56u8
    let mut j: usize = 0usize
    while j < 16usize {
      q4_raw[2usize + j] = 106u8
      j = j + 1usize
    }
    // Row 0, block 1: d=1.0, lo=9 (+1 -> +1.0), hi=7 (-1 -> -1.0) -> byte = 7*16 + 9 = 121
    q4_raw[18] = 0u8; q4_raw[19] = 60u8
    j = 0usize
    while j < 16usize {
      q4_raw[20usize + j] = 121u8
      j = j + 1usize
    }
    // Row 1, block 0: d=2.0, lo=9 (+1 -> +2.0), hi=8 (0 -> 0.0) -> byte = 8*16 + 9 = 137
    q4_raw[36] = 0u8; q4_raw[37] = 64u8
    j = 0usize
    while j < 16usize {
      q4_raw[38usize + j] = 137u8
      j = j + 1usize
    }
    // Row 1, block 1: d=0.5, lo=12 (+4 -> +2.0), hi=4 (-4 -> -2.0) -> byte = 4*16 + 12 = 76
    q4_raw[54] = 0u8; q4_raw[55] = 56u8
    j = 0usize
    while j < 16usize {
      q4_raw[56usize + j] = 76u8
      j = j + 1usize
    }

    let q4_path: str = "/tmp/t52_q4_0.bin"
    if write_bytes(q4_path, q4_raw) == 72i64 { score = score + 1 }

    let h4: i64 = mmap_open(q4_path)
    if h4 >= 1i64 && mmap_size(h4) == 72i64 { score = score + 2 }

    // Decode first 2 blocks (64 floats)
    let mut dec4 = alloc<f32>(64usize) in r
    let n4: i64 = mmap_read_q4_0_to_f32(h4, 0i64, dec4)
    if n4 == 64i64 { score = score + 4 }
    if dec4[0] == 1.0f32 && dec4[15] == 1.0f32 && dec4[16] == -1.0f32 && dec4[31] == -1.0f32 {
      score = score + 8
    }
    if dec4[32] == 1.0f32 && dec4[47] == 1.0f32 && dec4[48] == -1.0f32 && dec4[63] == -1.0f32 {
      score = score + 16
    }

    // Matvec Q4_0: x[0..15]=1, x[16..31]=2, x[32..47]=3, x[48..63]=1
    // Row 0: 16*(1*1 + 2*(-1)) + 16*(3*1 + 1*(-1)) = -16 + 32 = 16.0
    // Row 1: 16*(1*2 + 2*0)    + 16*(3*2 + 1*(-2)) = 32 + 64 = 96.0
    let mut x64 = alloc<f32>(64usize) in r
    let mut i: usize = 0usize
    while i < 16usize {
      x64[i] = 1.0f32
      x64[i + 16usize] = 2.0f32
      x64[i + 32usize] = 3.0f32
      x64[i + 48usize] = 1.0f32
      i = i + 1usize
    }
    let mut out4 = alloc<f32>(2usize) in r
    if mmap_matvec_q4_0_f32(h4, 0i64, x64, out4, 2usize, 64usize) == 0i32 {
      if out4[0] == 16.0f32 && out4[1] == 96.0f32 { score = score + 32 }
    }

    // Error checks on Q4_0 matvec: -3 (cols%32!=0), -2 (short out), -4 (OOB), -1 (bad handle)
    let e4_align: i32 = mmap_matvec_q4_0_f32(h4, 0i64, x64, out4, 1usize, 30usize)
    let mut out1 = alloc<f32>(1usize) in r
    let e4_short: i32 = mmap_matvec_q4_0_f32(h4, 0i64, x64, out1, 2usize, 64usize)
    let e4_oob: i32 = mmap_matvec_q4_0_f32(h4, 36i64, x64, out4, 2usize, 64usize)
    let e4_badh: i32 = mmap_matvec_q4_0_f32(0i64, 0i64, x64, out4, 2usize, 64usize)
    if e4_align == -3i32 && e4_short == -2i32 && e4_oob == -4i32 && e4_badh == -1i32 {
      score = score + 64
    }

    if mmap_close(h4) == 0i64 { score = score + 128 }

    // 2) Q8_0 fixture: 2 rows x 64 cols = 4 blocks = 136 bytes
    let mut q8_raw = alloc<u8>(136usize) in r
    // Row 0, block 0: d=0.5, q=+4 (4 -> +2.0)
    q8_raw[0] = 0u8; q8_raw[1] = 56u8
    j = 0usize
    while j < 32usize {
      q8_raw[2usize + j] = 4u8
      j = j + 1usize
    }
    // Row 0, block 1: d=1.0, q=-3 (253 -> -3.0)
    q8_raw[34] = 0u8; q8_raw[35] = 60u8
    j = 0usize
    while j < 32usize {
      q8_raw[36usize + j] = 253u8
      j = j + 1usize
    }
    // Row 1, block 0: d=0.25 (0x3400: lo=0, hi=52), q=-8 (248 -> -2.0)
    q8_raw[68] = 0u8; q8_raw[69] = 52u8
    j = 0usize
    while j < 32usize {
      q8_raw[70usize + j] = 248u8
      j = j + 1usize
    }
    // Row 1, block 1: d=2.0 (0x4000: lo=0, hi=64), q=+5 (5 -> +10.0)
    q8_raw[102] = 0u8; q8_raw[103] = 64u8
    j = 0usize
    while j < 32usize {
      q8_raw[104usize + j] = 5u8
      j = j + 1usize
    }

    let q8_path: str = "/tmp/t52_q8_0.bin"
    if write_bytes(q8_path, q8_raw) == 136i64 { score = score + 256 }

    let h8: i64 = mmap_open(q8_path)
    if h8 >= 1i64 && mmap_size(h8) == 136i64 { score = score + 512 }

    // Decode 2 blocks from offset 68 (Row 1)
    let mut dec8 = alloc<f32>(64usize) in r
    let n8: i64 = mmap_read_q8_0_to_f32(h8, 68i64, dec8)
    if n8 == 64i64 && dec8[0] == -2.0f32 && dec8[31] == -2.0f32 && dec8[32] == 10.0f32 && dec8[63] == 10.0f32 {
      score = score + 1024
    }

    // Matvec Q8_0 with x64 (sum(x[0..31]) = 48; sum(x[32..63]) = 64):
    // Row 0: 48 * 2.0 + 64 * (-3.0) = 96 - 192 = -96.0
    // Row 1: 48 * (-2.0) + 64 * 10.0 = -96 + 640 = 544.0
    let mut out8 = alloc<f32>(2usize) in r
    if mmap_matvec_q8_0_f32(h8, 0i64, x64, out8, 2usize, 64usize) == 0i32 {
      if out8[0] == -96.0f32 && out8[1] == 544.0f32 { score = score + 2048 }
    }

    // Error checks on Q8_0 matvec + decode
    let e8_align: i32 = mmap_matvec_q8_0_f32(h8, 0i64, x64, out8, 1usize, 33usize)
    let e8_short: i32 = mmap_matvec_q8_0_f32(h8, 0i64, x64, out1, 2usize, 64usize)
    let e8_oob: i32 = mmap_matvec_q8_0_f32(h8, 68i64, x64, out8, 2usize, 64usize)
    let e8_read_bad: i64 = mmap_read_q8_0_to_f32(h8, 200i64, dec8)
    if e8_align == -3i32 && e8_short == -2i32 && e8_oob == -4i32 && e8_read_bad == -1i64 {
      score = score + 4096
    }

    if mmap_close(h8) == 0i64 && mmap_live_handles() == 0i64 { score = score + 8192 }
  }

  // Expected: 2^14 - 1 = 16383
  score
}
