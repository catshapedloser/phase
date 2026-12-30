// Stage-2 bootstrap parity test for mmap_matmul_metal_f32 (bid 84),
// tensor_metal_batch_commit_async/wait (bid 85..86), and
// tensor_kv_write_and_flash_attn_decode_fp8_metal_f32 (bid 87).

fn abs_f32(x: f32) -> f32 {
  if x < 0.0f32 {
    return 0.0f32 - x
  }
  return x
}

fn write_f32_le(buf: &mut [u8], off: usize, bits: u32) {
  buf[off] = (bits & 255u32) as u8
  buf[off + 1] = ((bits >> 8) & 255u32) as u8
  buf[off + 2] = ((bits >> 16) & 255u32) as u8
  buf[off + 3] = ((bits >> 24) & 255u32) as u8
}

fn main() -> i64 {
  let mut mask: i64 = 0

  region r {
    // Bit 0 + Bit 1: mmap_matmul_metal_f32 (aligned + unaligned offset + error guards)
    // Build a 128-byte buffer with 2x4 f32 matrix at offset 5 (unaligned):
    // Row 0: [1.0, 2.0, 1.0, 2.0], Row 1: [2.0, 1.0, 2.0, 1.0]
    let fbuf = alloc<u8>(128) in r
    let mut i: usize = 0
    while i < 128 {
      fbuf[i] = 0u8
      i = i + 1
    }
    let one_bits: u32 = 1065353216u32
    let two_bits: u32 = 1073741824u32
    let off: usize = 5
    write_f32_le(fbuf, off + 0, one_bits)
    write_f32_le(fbuf, off + 4, two_bits)
    write_f32_le(fbuf, off + 8, one_bits)
    write_f32_le(fbuf, off + 12, two_bits)
    write_f32_le(fbuf, off + 16, two_bits)
    write_f32_le(fbuf, off + 20, one_bits)
    write_f32_le(fbuf, off + 24, two_bits)
    write_f32_le(fbuf, off + 28, one_bits)

    let path = "/tmp/t58_f32_weights.bin"
    let wrc = write_bytes(path, fbuf)
    let h = mmap_open(path)
    let x = alloc<f32>(8) in r
    let out = alloc<f32>(4) in r
    let short_x = alloc<f32>(2) in r
    x[0] = 1.0f32
    x[1] = 2.0f32
    x[2] = 3.0f32
    x[3] = 4.0f32
    x[4] = 2.0f32
    x[5] = 1.0f32
    x[6] = 2.0f32
    x[7] = 1.0f32

    let rc_mm = mmap_matmul_metal_f32(h, off as i64, x, out, 2usize, 2usize, 4usize)
    // bt=0: r0 = 1*1 + 2*2 + 3*1 + 4*2 = 16, r1 = 1*2 + 2*1 + 3*2 + 4*1 = 14
    // bt=1: r0 = 2*1 + 1*2 + 2*1 + 1*2 = 8,  r1 = 2*2 + 1*1 + 2*2 + 1*1 = 10
    if wrc == 128i64 && h > 0 && rc_mm == 0 && abs_f32(out[0] - 16.0f32) < 0.001f32 && abs_f32(out[1] - 14.0f32) < 0.001f32 && abs_f32(out[2] - 8.0f32) < 0.001f32 && abs_f32(out[3] - 10.0f32) < 0.001f32 {
      mask = mask + 1
    }

    // Error guards: bad handle (-1), neg offset (-1), off > len (-1), short_x (-2), OOB (-2), zero-dim (0)
    let g1 = mmap_matmul_metal_f32(0i64, 0i64, x, out, 2usize, 2usize, 4usize)
    let g2 = mmap_matmul_metal_f32(h, -4i64, x, out, 2usize, 2usize, 4usize)
    let g3 = mmap_matmul_metal_f32(h, 256i64, x, out, 2usize, 2usize, 4usize)
    let g4 = mmap_matmul_metal_f32(h, 0i64, short_x, out, 2usize, 2usize, 4usize)
    let g5 = mmap_matmul_metal_f32(h, 112i64, x, out, 2usize, 2usize, 4usize)
    let g6 = mmap_matmul_metal_f32(h, 0i64, x, out, 0usize, 2usize, 4usize)
    let crc = mmap_close(h)
    if g1 == -1 && g2 == -1 && g3 == -1 && g4 == -2 && g5 == -2 && g6 == 0 && crc == 0 {
      mask = mask + 2
    }

    // Bit 2: tensor_metal_batch_commit_async + tensor_metal_batch_wait
    let a0 = tensor_metal_batch_commit_async()
    let a1 = tensor_metal_batch_wait()
    let a2 = tensor_metal_batch_begin()
    let a3 = tensor_metal_batch_commit_async()
    let a4 = tensor_metal_batch_wait()
    let a5 = tensor_metal_batch_commit_async()
    if a0 == -1 && a1 == 0 && a2 == 0 && a3 == 0 && a4 == 0 && a5 == -1 {
      mask = mask + 4
    }

    // Bit 3: tensor_kv_write_and_flash_attn_decode_fp8_metal_f32 parity vs separate write + decode + guards
    let nh: usize = 2
    let nkvh: usize = 1
    let hd: usize = 4
    let kv_base: usize = 4
    let q = alloc<f32>(8) in r
    let ks = alloc<f32>(4) in r
    let vs = alloc<f32>(4) in r
    let kc_ref = alloc<u8>(20) in r
    let vc_ref = alloc<u8>(20) in r
    let kc_fus = alloc<u8>(20) in r
    let vc_fus = alloc<u8>(20) in r
    let o_ref = alloc<f32>(8) in r
    let o_fus = alloc<f32>(8) in r
    i = 0
    while i < 8 {
      q[i] = 0.25f32 * ((i as f32) - 3.0f32)
      i = i + 1
    }
    i = 0
    while i < 4 {
      ks[i] = 0.5f32 + (i as f32) * 0.25f32
      vs[i] = -0.5f32 + (i as f32) * 0.5f32
      i = i + 1
    }
    let rw = tensor_kv_cache_write_fp8_metal_f32(ks, vs, kc_ref, vc_ref, kv_base, 0usize, 4usize, 0.5f32, 0.5f32)
    let ra = tensor_flash_attn_decode_fp8_metal_f32(q, kc_ref, vc_ref, o_ref, kv_base, 1usize, nh, nkvh, hd, 0.5f32, 0.5f32)
    let rf = tensor_kv_write_and_flash_attn_decode_fp8_metal_f32(q, ks, vs, kc_fus, vc_fus, o_fus, kv_base, 0usize, nh, nkvh, hd, 0.5f32, 0.5f32)
    let fb1 = tensor_kv_write_and_flash_attn_decode_fp8_metal_f32(q, ks, vs, kc_fus, vc_fus, o_fus, kv_base, 0usize, nh, nkvh, hd, 0.0f32, 0.5f32)
    let fb2 = tensor_kv_write_and_flash_attn_decode_fp8_metal_f32(q, ks, vs, kc_fus, vc_fus, o_fus, kv_base, 0usize, 5usize, 2usize, hd, 0.5f32, 0.5f32)
    let fb3 = tensor_kv_write_and_flash_attn_decode_fp8_metal_f32(q, ks, vs, kc_fus, vc_fus, o_fus, kv_base, 4usize, nh, nkvh, hd, 0.5f32, 0.5f32)
    let mut ok3: i64 = 1
    if rw != 0 || ra != 0 || rf != 0 || fb1 != -1 || fb2 != -1 || fb3 != -2 {
      ok3 = 0
    }
    i = 0
    while i < 8 {
      if abs_f32(o_ref[i] - o_fus[i]) >= 0.001f32 {
        ok3 = 0
      }
      i = i + 1
    }
    if ok3 == 1 {
      mask = mask + 8
    }
  }

  return mask
}
