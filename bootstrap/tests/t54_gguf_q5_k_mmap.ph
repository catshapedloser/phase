// Deterministic parity test for GGUF Q5_K mmap decode, matvec, and batched matmul (bid 70..72)

fn pack_q5_k_block(buf: &mut [u8], base: usize, sc_lo: usize, sc_hi: usize, m_lo: usize, m_hi: usize, qh_byte: u8, q_byte: u8) {
  // d = 0.5f16 = 0x3800 (0, 56), dmin = 0.25f16 = 0x3400 (0, 52)
  buf[base + 0usize] = 0u8
  buf[base + 1usize] = 56u8
  buf[base + 2usize] = 0u8
  buf[base + 3usize] = 52u8

  let mut k: usize = 0usize
  while k < 4usize {
    buf[base + 4usize + k] = ((sc_lo & 63usize) | ((sc_hi >> 4usize) << 6usize)) as u8
    buf[base + 8usize + k] = ((m_lo & 63usize) | ((m_hi >> 4usize) << 6usize)) as u8
    buf[base + 12usize + k] = ((sc_hi & 15usize) | ((m_hi & 15usize) << 4usize)) as u8
    k = k + 1usize
  }
  let mut h_i: usize = 0usize
  while h_i < 32usize {
    buf[base + 16usize + h_i] = qh_byte
    h_i = h_i + 1usize
  }
  let mut i: usize = 0usize
  while i < 128usize {
    buf[base + 48usize + i] = q_byte
    i = i + 1usize
  }
}

pub fn main() -> i64 {
  let mut score: i64 = 0

  region r {
    // 2 rows x 256 cols = 2 Q5_K super-blocks = 352 bytes
    let mut raw = alloc<u8>(352usize) in r
    // Row 0: d=0.5, dmin=0.25, sc_lo=2 (d1=1.0), m_lo=4 (m1=1.0), sc_hi=18 (d1=9.0), m_hi=20 (m1=5.0)
    // qh_byte = 0x55 (bits 0,2,4,6 set => lo nibbles get +16, hi nibbles get +0)
    // q_byte = 0x21 (lo=1 -> 17, hi=2 -> 2):
    //   g=0,1 (j=0..3): lo_w = 1.0*17 - 1.0 = 16.0, hi_w = 1.0*2 - 1.0 = 1.0
    //   g=2,3 (j=4..7): lo_w = 9.0*17 - 5.0 = 148.0, hi_w = 9.0*2 - 5.0 = 13.0
    pack_q5_k_block(raw, 0usize, 2usize, 18usize, 4usize, 20usize, 85u8, 33u8)

    // Row 1: d=0.5, dmin=0.25, sc_lo=4 (d1=2.0), m_lo=8 (m1=2.0), sc_hi=16 (d1=8.0), m_hi=16 (m1=4.0)
    // qh_byte = 0xAA (bits 1,3,5,7 set => lo nibbles get +0, hi nibbles get +16)
    // q_byte = 0x13 (lo=3 -> 3, hi=1 -> 17):
    //   g=0,1 (j=0..3): lo_w = 2.0*3 - 2.0 = 4.0, hi_w = 2.0*17 - 2.0 = 32.0
    //   g=2,3 (j=4..7): lo_w = 8.0*3 - 4.0 = 20.0, hi_w = 8.0*17 - 4.0 = 132.0
    pack_q5_k_block(raw, 176usize, 4usize, 16usize, 8usize, 16usize, 170u8, 19u8)

    let path: str = "/tmp/phase_w502_q5k/t54_q5_k.bin"
    if write_bytes(path, raw) == 352i64 { score = score + 1 }

    let h: i64 = mmap_open(path)
    if h >= 1i64 && mmap_size(h) == 352i64 { score = score + 2 }

    // 1) Decode Row 0 (256 floats)
    let mut dec0 = alloc<f32>(256usize) in r
    let n0: i64 = mmap_read_q5_k_to_f32(h, 0i64, dec0)
    if n0 == 256i64 { score = score + 4 }
    if dec0[0] == 16.0f32 && dec0[31] == 16.0f32 && dec0[32] == 1.0f32 && dec0[63] == 1.0f32 {
      score = score + 8
    }
    if dec0[128] == 148.0f32 && dec0[159] == 148.0f32 && dec0[160] == 13.0f32 && dec0[255] == 13.0f32 {
      score = score + 16
    }

    // 2) Decode Row 1 from offset 176
    let mut dec1 = alloc<f32>(256usize) in r
    let n1: i64 = mmap_read_q5_k_to_f32(h, 176i64, dec1)
    if n1 == 256i64 && dec1[0] == 4.0f32 && dec1[32] == 32.0f32 && dec1[128] == 20.0f32 && dec1[160] == 132.0f32 {
      score = score + 32
    }

    // 3) Matvec with x = all 1.0f32:
    // Row 0 sum: 64*16 + 64*1 + 64*148 + 64*13 = 1024 + 64 + 9472 + 832 = 11392.0
    // Row 1 sum: 64*4 + 64*32 + 64*20 + 64*132 = 256 + 2048 + 1280 + 8448 = 12032.0
    let mut x1 = alloc<f32>(256usize) in r
    let mut i: usize = 0usize
    while i < 256usize {
      x1[i] = 1.0f32
      i = i + 1usize
    }
    let mut out_mv = alloc<f32>(2usize) in r
    if mmap_matvec_q5_k_f32(h, 0i64, x1, out_mv, 2usize, 256usize) == 0i32 {
      if out_mv[0] == 11392.0f32 && out_mv[1] == 12032.0f32 { score = score + 64 }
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
    if mmap_matmul_q5_k_f32(h, 0i64, xb, out_mm, 2usize, 2usize, 256usize) == 0i32 {
      if out_mm[0] == 11392.0f32 && out_mm[1] == 12032.0f32 && out_mm[2] == 22784.0f32 && out_mm[3] == 24064.0f32 {
        score = score + 128
      }
    }

    // 5) Error checks matching runtime/phase_rt.c:
    // -1 (cols%256!=0, bad handle), -2 (short out), -3 (OOB mmap slice)
    let mut tiny = alloc<f32>(1usize) in r
    let e_align: i32 = mmap_matvec_q5_k_f32(h, 0i64, x1, out_mv, 2usize, 128usize)
    let e_short: i32 = mmap_matvec_q5_k_f32(h, 0i64, x1, tiny, 2usize, 256usize)
    let e_oob: i32 = mmap_matvec_q5_k_f32(h, 176i64, x1, out_mv, 2usize, 256usize)
    let e_badh: i32 = mmap_matmul_q5_k_f32(0i64, 0i64, xb, out_mm, 2usize, 2usize, 256usize)
    if e_align == -1i32 && e_short == -2i32 && e_oob == -3i32 && e_badh == -1i32 {
      score = score + 256
    }

    let e_mm_short: i32 = mmap_matmul_q5_k_f32(h, 0i64, xb, out_mv, 2usize, 2usize, 256usize)
    let e_read_bad: i64 = mmap_read_q5_k_to_f32(h, 500i64, dec0)
    if e_mm_short == -2i32 && e_read_bad == -1i64 { score = score + 512 }

    if mmap_close(h) == 0i64 && mmap_live_handles() == 0i64 { score = score + 1024 }
  }

  // Expected: 2^11 - 1 = 2047
  score
}
