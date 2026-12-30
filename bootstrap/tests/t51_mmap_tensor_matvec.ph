// Deterministic parity test for mmap_read_f16_to_f32, mmap_read_bf16_to_f32,
// mmap_matvec_bf16_f32, mmap_matvec_f16_f32, and directory/bounds error checks.

pub fn main() -> i64 {
  let mut score: i64 = 0

  region r {
    // 1. Directory and missing file rejection + 0-byte file lifecycle
    if mmap_open("/tmp/t51_no_such_file.bin") < 0i64 { score = score + 1 }
    if mmap_open("/tmp") < 0i64 { score = score + 2 }

    let empty_path: str = "/tmp/t51_empty.bin"
    let mut ebuf = alloc<u8>(0usize) in r
    if write_bytes(empty_path, ebuf) == 0i64 { score = score + 4 }
    let he: i64 = mmap_open(empty_path)
    if he >= 1i64 && mmap_size(he) == 0i64 { score = score + 8 }
    if mmap_close(he) == 0i64 && mmap_close(he) == -1i64 { score = score + 16 }

    // 2. mmap_read_f16_to_f32 (1.0, -2.0, 0.5, 0.0) + offset slice
    let mut raw_f16 = alloc<u8>(8usize) in r
    raw_f16[0] = 0u8; raw_f16[1] = 60u8
    raw_f16[2] = 0u8; raw_f16[3] = 192u8
    raw_f16[4] = 0u8; raw_f16[5] = 56u8
    raw_f16[6] = 0u8; raw_f16[7] = 0u8
    let p_f16: str = "/tmp/t51_f16.bin"
    let _ = write_bytes(p_f16, raw_f16)
    let hf: i64 = mmap_open(p_f16)
    let mut vf = alloc<f32>(4usize) in r
    let nf: i64 = mmap_read_f16_to_f32(hf, 0i64, vf)
    if nf == 4i64 && vf[0] == 1.0f32 && vf[1] == -2.0f32 && vf[2] == 0.5f32 && vf[3] == 0.0f32 {
      score = score + 32
    }
    let mut subf = alloc<f32>(2usize) in r
    let nf2: i64 = mmap_read_f16_to_f32(hf, 2i64, subf)
    if nf2 == 2i64 && subf[0] == -2.0f32 && subf[1] == 0.5f32 {
      score = score + 64
    }
    let _ = mmap_close(hf)

    // 3. mmap_read_bf16_to_f32 (1.0, -3.0, 0.25, 6.0)
    let mut raw_bf16 = alloc<u8>(8usize) in r
    raw_bf16[0] = 128u8; raw_bf16[1] = 63u8
    raw_bf16[2] = 64u8;  raw_bf16[3] = 192u8
    raw_bf16[4] = 128u8; raw_bf16[5] = 62u8
    raw_bf16[6] = 192u8; raw_bf16[7] = 64u8
    let p_bf16: str = "/tmp/t51_bf16.bin"
    let _ = write_bytes(p_bf16, raw_bf16)
    let hb: i64 = mmap_open(p_bf16)
    let mut vb = alloc<f32>(4usize) in r
    let nb: i64 = mmap_read_bf16_to_f32(hb, 0i64, vb)
    if nb == 4i64 && vb[0] == 1.0f32 && vb[1] == -3.0f32 && vb[2] == 0.25f32 && vb[3] == 6.0f32 {
      score = score + 128
    }
    let _ = mmap_close(hb)

    // 4. mmap_matvec_bf16_f32 (4x9 with 16-byte header) + bounds checks
    let mut mv_bf = alloc<u8>(88usize) in r
    for i in 0usize..16usize { mv_bf[i] = 0u8 }
    for j in 0usize..9usize {
      let b0: usize = 16usize + j * 2usize
      mv_bf[b0] = 128u8; mv_bf[b0 + 1usize] = 63u8
      let b1: usize = 16usize + 18usize + j * 2usize
      mv_bf[b1] = 0u8; mv_bf[b1 + 1usize] = 64u8
      let b2: usize = 16usize + 36usize + j * 2usize
      mv_bf[b2] = 0u8; mv_bf[b2 + 1usize] = 191u8
      let b3: usize = 16usize + 54usize + j * 2usize
      mv_bf[b3] = 128u8; mv_bf[b3 + 1usize] = 62u8
    }
    let p_mvb: str = "/tmp/t51_mv_bf16.bin"
    let _ = write_bytes(p_mvb, mv_bf)
    let hmb: i64 = mmap_open(p_mvb)
    let mut x = alloc<f32>(9usize) in r
    for j in 0usize..9usize { x[j] = (j + 1usize) as f32 }
    let mut out4 = alloc<f32>(4usize) in r
    if mmap_matvec_bf16_f32(hmb, 16i64, x, out4, 4usize, 9usize) == 0i32 {
      if out4[0] == 45.0f32 && out4[1] == 90.0f32 && out4[2] == -22.5f32 && out4[3] == 11.25f32 {
        score = score + 256
      }
    }
    let mut small = alloc<f32>(2usize) in r
    if mmap_matvec_bf16_f32(hmb, 18i64, x, out4, 4usize, 9usize) < 0i32 { score = score + 512 }
    if mmap_matvec_bf16_f32(hmb, 16i64, x, small, 4usize, 9usize) < 0i32 { score = score + 1024 }
    if mmap_matvec_bf16_f32(999i64, 16i64, x, out4, 4usize, 9usize) < 0i32 { score = score + 2048 }
    let _ = mmap_close(hmb)

    // 5. mmap_matvec_f16_f32 (3x9 with 8-byte header)
    let mut mv_f16 = alloc<u8>(62usize) in r
    for i in 0usize..8usize { mv_f16[i] = 0u8 }
    for j in 0usize..9usize {
      let b0: usize = 8usize + j * 2usize
      mv_f16[b0] = 0u8; mv_f16[b0 + 1usize] = 60u8
      let b1: usize = 8usize + 18usize + j * 2usize
      mv_f16[b1] = 0u8; mv_f16[b1 + 1usize] = 192u8
      let b2: usize = 8usize + 36usize + j * 2usize
      mv_f16[b2] = 0u8; mv_f16[b2 + 1usize] = 56u8
    }
    let p_mvf: str = "/tmp/t51_mv_f16.bin"
    let _ = write_bytes(p_mvf, mv_f16)
    let hmf: i64 = mmap_open(p_mvf)
    let mut out3 = alloc<f32>(3usize) in r
    if mmap_matvec_f16_f32(hmf, 8i64, x, out3, 3usize, 9usize) == 0i32 {
      if out3[0] == 45.0f32 && out3[1] == -90.0f32 && out3[2] == 22.5f32 {
        score = score + 4096
      }
    }
    let _ = mmap_close(hmf)
    if mmap_live_handles() == 0i64 { score = score + 8192 }
  }

  // Expected: 2^14 - 1 = 16383
  score
}
