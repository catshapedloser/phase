// Deterministic parity test for GGUF Q6_K mmap decode, matvec, and batched matmul (bid 73..75)

fn pack_q6_k_block(buf: &mut [u8], base: usize, ql_byte: u8, qh_byte: u8, sc_pos: u8, sc_neg: u8, d_hi: u8) {
  let mut i: usize = 0usize
  while i < 128usize {
    buf[base + i] = ql_byte
    i = i + 1usize
  }
  let mut j: usize = 0usize
  while j < 64usize {
    buf[base + 128usize + j] = qh_byte
    j = j + 1usize
  }
  // scales[0..15]: even indices = sc_pos (positive i8), odd indices = sc_neg (negative i8)
  let mut s: usize = 0usize
  while s < 16usize {
    if (s % 2usize) == 0usize {
      buf[base + 192usize + s] = sc_pos
    } else {
      buf[base + 192usize + s] = sc_neg
    }
    s = s + 1usize
  }
  // f16 d = (0, d_hi): 52 -> 0.25, 56 -> 0.5
  buf[base + 208usize] = 0u8
  buf[base + 209usize] = d_hi
}

pub fn main() -> i64 {
  let mut score: i64 = 0

  region r {
    // 2 rows x 256 cols = 2 Q6_K super-blocks = 420 bytes
    let mut raw = alloc<u8>(420usize) in r

    // Row 0: d=0.25 (52), ql=0x24 (lo=4, hi=2), qh=0xE4 (b0=0, b1=1, b2=2, b3=3)
    //   q1 = (4 | 0) - 32 = -28
    //   q2 = (4 | 16) - 32 = -12
    //   q3 = (2 | 32) - 32 = +2
    //   q4 = (2 | 48) - 32 = +18
    //   sc_pos = +2 (2u8), sc_neg = -4 (252u8)
    //   For l=0..15 (is=0, even scales = +2):
    //     w1 = 0.25*2*(-28) = -14.0, w2 = -6.0, w3 = +1.0, w4 = +9.0 (sum = -10.0 per l)
    //   For l=16..31 (is=1, odd scales = -4):
    //     w1 = 0.25*(-4)*(-28) = +28.0, w2 = +12.0, w3 = -2.0, w4 = -18.0 (sum = +20.0 per l)
    //   Across h=0,1: Row 0 sum = 2 * (16*(-10.0) + 16*(20.0)) = 2 * 160.0 = 320.0
    pack_q6_k_block(raw, 0usize, 36u8, 228u8, 2u8, 252u8, 52u8)

    // Row 1: d=0.5 (56), ql=0x00 (lo=0, hi=0), qh=0xAA (b0=2, b1=2, b2=2, b3=2 -> all q = 32-32 = 0? No, use qh=0xFF: all b=3 -> q=48-32=+16)
    //   q1=q2=q3=q4 = +16
    //   sc_pos = +1 (1u8), sc_neg = -1 (255u8)
    //   l=0..15 (is=0, +1): w = 0.5*1*16 = +8.0 (128 weights -> +1024)
    //   l=16..31 (is=1, -1): w = 0.5*(-1)*16 = -8.0 (128 weights -> -1024)
    //   Wait: use sc_pos=+3 (3u8), sc_neg=-1 (255u8) so sum != 0:
    //   l=0..15: w = 0.5*3*16 = +24.0 (128 weights -> +3072.0)
    //   l=16..31: w = 0.5*(-1)*16 = -8.0 (128 weights -> -1024.0)
    //   Row 1 sum = 2048.0
    pack_q6_k_block(raw, 210usize, 0u8, 255u8, 3u8, 255u8, 56u8)

    let path: str = "/tmp/t55_q6_k.bin"
    if write_bytes(path, raw) == 420i64 { score = score + 1 }

    let h: i64 = mmap_open(path)
    if h >= 1i64 && mmap_size(h) == 420i64 { score = score + 2 }

    // 1) Decode Row 0 (256 floats)
    let mut dec0 = alloc<f32>(256usize) in r
    let n0: i64 = mmap_read_q6_k_to_f32(h, 0i64, dec0)
    if n0 == 256i64 { score = score + 4 }
    if dec0[0] == -14.0f32 && dec0[32] == -6.0f32 && dec0[64] == 1.0f32 && dec0[96] == 9.0f32 {
      score = score + 8
    }
    if dec0[16] == 28.0f32 && dec0[48] == 12.0f32 && dec0[80] == -2.0f32 && dec0[112] == -18.0f32 {
      score = score + 16
    }

    // 2) Decode Row 1 from offset 210
    let mut dec1 = alloc<f32>(256usize) in r
    let n1: i64 = mmap_read_q6_k_to_f32(h, 210i64, dec1)
    if n1 == 256i64 && dec1[0] == 24.0f32 && dec1[16] == -8.0f32 && dec1[128] == 24.0f32 && dec1[255] == -8.0f32 {
      score = score + 32
    }

    // 3) Matvec with x = all 1.0f32: Row 0 = 320.0, Row 1 = 2048.0
    let mut x1 = alloc<f32>(256usize) in r
    let mut i: usize = 0usize
    while i < 256usize {
      x1[i] = 1.0f32
      i = i + 1usize
    }
    let mut out_mv = alloc<f32>(2usize) in r
    if mmap_matvec_q6_k_f32(h, 0i64, x1, out_mv, 2usize, 256usize) == 0i32 {
      if out_mv[0] == 320.0f32 && out_mv[1] == 2048.0f32 { score = score + 64 }
    }

    // 4) Batched matmul (batch=2): batch 0 = all 1.0, batch 1 = all 2.0
    let mut xb = alloc<f32>(512usize) in r
    i = 0usize
    while i < 256usize {
      xb[i] = 1.0f32
      xb[256usize + i] = 2.0f32
      i = i + 1usize
    }
    let mut out_mm = alloc<f32>(4usize) in r
    if mmap_matmul_q6_k_f32(h, 0i64, xb, out_mm, 2usize, 2usize, 256usize) == 0i32 {
      if out_mm[0] == 320.0f32 && out_mm[1] == 2048.0f32 && out_mm[2] == 640.0f32 && out_mm[3] == 4096.0f32 {
        score = score + 128
      }
    }

    // 5) Error checks: -3 (cols%256!=0), -2 (short out), -4 (OOB), -1 (bad handle / bad read off)
    let mut tiny = alloc<f32>(1usize) in r
    let e_align: i32 = mmap_matvec_q6_k_f32(h, 0i64, x1, out_mv, 2usize, 128usize)
    let e_short: i32 = mmap_matvec_q6_k_f32(h, 0i64, x1, tiny, 2usize, 256usize)
    let e_oob: i32 = mmap_matvec_q6_k_f32(h, 210i64, x1, out_mv, 2usize, 256usize)
    let e_badh: i32 = mmap_matmul_q6_k_f32(0i64, 0i64, xb, out_mm, 2usize, 2usize, 256usize)
    if e_align == -3i32 && e_short == -2i32 && e_oob == -4i32 && e_badh == -1i32 {
      score = score + 256
    }

    let e_mm_short: i32 = mmap_matmul_q6_k_f32(h, 0i64, xb, out_mv, 2usize, 2usize, 256usize)
    let e_read_bad: i64 = mmap_read_q6_k_to_f32(h, 500i64, dec0)
    if e_mm_short == -2i32 && e_read_bad == -1i64 { score = score + 512 }

    if mmap_close(h) == 0i64 && mmap_live_handles() == 0i64 { score = score + 1024 }
  }

  // Expected: 2^11 - 1 = 2047
  score
}
