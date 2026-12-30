fn approx_eq(a: f32, b: f32, tol: f32) -> bool {
    let d = a - b;
    if d < 0.0f32 {
        return (0.0f32 - d) <= tol;
    }
    return d <= tol;
}

fn main() -> i32 {
    region r {
        // 1. tensor_add_rmsnorm_offset_metal_f32: 2 rows x 4 dim, weight offset 2
        let x = alloc<f32>(8usize) in r;
        x[0] = 1.0f32; x[1] = 2.0f32; x[2] = 3.0f32; x[3] = 4.0f32;
        x[4] = -1.0f32; x[5] = 0.0f32; x[6] = 1.0f32; x[7] = 2.0f32;
        let res = alloc<f32>(8usize) in r;
        res[0] = 1.0f32; res[1] = 0.0f32; res[2] = -1.0f32; res[3] = 0.0f32;
        res[4] = 2.0f32; res[5] = 1.0f32; res[6] = 0.0f32; res[7] = -1.0f32;
        let w = alloc<f32>(6usize) in r;
        w[0] = 99.0f32; w[1] = 99.0f32; w[2] = 1.0f32; w[3] = 2.0f32; w[4] = 0.5f32; w[5] = 1.5f32;
        let out = alloc<f32>(8usize) in r;
        let rc1 = tensor_add_rmsnorm_offset_metal_f32(x, res, w, 2usize, out, 2usize, 4usize, 1e-5f32);
        if rc1 != 0 { return 1; }
        // Row 0 after add: [2, 2, 2, 4] -> mean_sq = 7.0 -> inv = 1/sqrt(7.00001)
        if !approx_eq(x[0], 2.0f32, 1e-4f32) { return 2; }
        if !approx_eq(x[2], 2.0f32, 1e-4f32) { return 3; }
        let inv0 = 1.0f32 / sqrt(7.00001f32);
        if !approx_eq(out[0], 2.0f32 * inv0 * 1.0f32, 1e-4f32) { return 4; }
        if !approx_eq(out[1], 2.0f32 * inv0 * 2.0f32, 1e-4f32) { return 5; }
        if !approx_eq(out[2], 2.0f32 * inv0 * 0.5f32, 1e-4f32) { return 6; }
        if !approx_eq(out[3], 4.0f32 * inv0 * 1.5f32, 1e-4f32) { return 7; }
        // Row 1 after add: [1, 1, 1, 1] -> mean_sq = 1.0 -> inv ~= 0.999995
        if !approx_eq(x[4], 1.0f32, 1e-4f32) { return 8; }
        if !approx_eq(out[5], 2.0f32, 1e-3f32) { return 9; }

        // Error guards for tensor_add_rmsnorm_offset_metal_f32
        let short_buf = alloc<f32>(2usize) in r;
        if tensor_add_rmsnorm_offset_metal_f32(x, res, w, 2usize, out, 2usize, 0usize, 1e-5f32) != -1 { return 10; }
        if tensor_add_rmsnorm_offset_metal_f32(x, res, w, 2usize, out, 2usize, 4usize, -1.0f32) != -1 { return 11; }
        if tensor_add_rmsnorm_offset_metal_f32(x, res, w, 2usize, out, 0usize, 4usize, 1e-5f32) != 0 { return 12; }
        if tensor_add_rmsnorm_offset_metal_f32(short_buf, res, w, 2usize, out, 2usize, 4usize, 1e-5f32) != -2 { return 13; }
        if tensor_add_rmsnorm_offset_metal_f32(x, res, w, 3usize, out, 2usize, 4usize, 1e-5f32) != -2 { return 14; }

        // 2. tensor_add_layernorm_offset_metal_f32: 1 row x 4 dim, w_off=1, b_off=2
        let xl = alloc<f32>(4usize) in r;
        xl[0] = 0.0f32; xl[1] = 1.0f32; xl[2] = 2.0f32; xl[3] = 3.0f32;
        let resl = alloc<f32>(4usize) in r;
        resl[0] = 1.0f32; resl[1] = 1.0f32; resl[2] = 1.0f32; resl[3] = 1.0f32;
        let wl = alloc<f32>(5usize) in r;
        wl[0] = 9.0f32; wl[1] = 2.0f32; wl[2] = 1.0f32; wl[3] = 1.0f32; wl[4] = 0.5f32;
        let bl = alloc<f32>(6usize) in r;
        bl[0] = 8.0f32; bl[1] = 8.0f32; bl[2] = 0.5f32; bl[3] = -0.5f32; bl[4] = 1.0f32; bl[5] = 2.0f32;
        let outl = alloc<f32>(4usize) in r;
        let rc2 = tensor_add_layernorm_offset_metal_f32(xl, resl, wl, 1usize, bl, 2usize, outl, 1usize, 4usize, 1e-5f32);
        if rc2 != 0 { return 15; }
        // xl after add: [1, 2, 3, 4], mean = 2.5, var = 1.25
        if !approx_eq(xl[0], 1.0f32, 1e-4f32) { return 16; }
        if !approx_eq(xl[3], 4.0f32, 1e-4f32) { return 17; }
        let invl = 1.0f32 / sqrt(1.25001f32);
        let exp0 = (1.0f32 - 2.5f32) * invl * 2.0f32 + 0.5f32;
        let exp3 = (4.0f32 - 2.5f32) * invl * 0.5f32 + 2.0f32;
        if !approx_eq(outl[0], exp0, 1e-4f32) { return 18; }
        if !approx_eq(outl[3], exp3, 1e-4f32) { return 19; }

        // Error guards for tensor_add_layernorm_offset_metal_f32
        if tensor_add_layernorm_offset_metal_f32(xl, resl, wl, 1usize, bl, 2usize, outl, 1usize, 0usize, 1e-5f32) != -1 { return 20; }
        if tensor_add_layernorm_offset_metal_f32(xl, resl, wl, 1usize, bl, 2usize, outl, 1usize, 4usize, -0.5f32) != -1 { return 21; }
        if tensor_add_layernorm_offset_metal_f32(xl, resl, wl, 1usize, bl, 2usize, outl, 0usize, 4usize, 1e-5f32) != 0 { return 22; }
        if tensor_add_layernorm_offset_metal_f32(xl, resl, wl, 1usize, bl, 3usize, outl, 1usize, 4usize, 1e-5f32) != -2 { return 23; }

        // 3. tensor_bias_gelu_metal_f32: 2 rows x 3 dim, bias_offset = 1
        let ag = alloc<f32>(6usize) in r;
        ag[0] = 0.0f32; ag[1] = 1.0f32; ag[2] = -1.0f32;
        ag[3] = 100.0f32; ag[4] = -100.0f32; ag[5] = 0.5f32;
        let bg = alloc<f32>(4usize) in r;
        bg[0] = 77.0f32; bg[1] = 0.0f32; bg[2] = 0.0f32; bg[3] = 0.0f32;
        let rc3 = tensor_bias_gelu_metal_f32(ag, bg, 1usize, 2usize, 3usize);
        if rc3 != 0 { return 24; }
        if !approx_eq(ag[0], 0.0f32, 1e-4f32) { return 25; }
        if !approx_eq(ag[1], 0.84119f32, 1e-3f32) { return 26; }
        if !approx_eq(ag[2], -0.15881f32, 1e-3f32) { return 27; }
        if !approx_eq(ag[3], 100.0f32, 1e-3f32) { return 28; }
        if !approx_eq(ag[4], 0.0f32, 1e-4f32) { return 29; }

        // Error guards for tensor_bias_gelu_metal_f32
        if tensor_bias_gelu_metal_f32(ag, bg, 1usize, 0usize, 3usize) != 0 { return 30; }
        if tensor_bias_gelu_metal_f32(ag, bg, 1usize, 2usize, 0usize) != 0 { return 31; }
        if tensor_bias_gelu_metal_f32(short_buf, bg, 1usize, 2usize, 3usize) != -2 { return 32; }
        if tensor_bias_gelu_metal_f32(ag, bg, 2usize, 2usize, 3usize) != -2 { return 33; }

        // 4. mmap_read_f32: unaligned offset + tail clamp + error guards
        // 17 bytes: 1 padding byte + 4 f32s: 1.5, -2.25, 0.0, 4.0
        let p = "/tmp/t64_mmap_read_f32.bin";
        let raw = alloc<u8>(17usize) in r;
        raw[0] = 0xAAu8;
        raw[1] = 0x00u8; raw[2] = 0x00u8; raw[3] = 0xC0u8; raw[4] = 0x3Fu8;
        raw[5] = 0x00u8; raw[6] = 0x00u8; raw[7] = 0x10u8; raw[8] = 0xC0u8;
        raw[9] = 0x00u8; raw[10] = 0x00u8; raw[11] = 0x00u8; raw[12] = 0x00u8;
        raw[13] = 0x00u8; raw[14] = 0x00u8; raw[15] = 0x80u8; raw[16] = 0x40u8;
        if write_bytes(p, raw) != 17i64 { return 34; }
        let h = mmap_open(p);
        if h <= 0i64 { return 35; }
        let dst = alloc<f32>(4usize) in r;
        let n1 = mmap_read_f32(h, 1i64, dst);
        if n1 != 4i64 { return 36; }
        if !approx_eq(dst[0], 1.5f32, 1e-5f32) { return 37; }
        if !approx_eq(dst[1], -2.25f32, 1e-5f32) { return 38; }
        if !approx_eq(dst[2], 0.0f32, 1e-5f32) { return 39; }
        if !approx_eq(dst[3], 4.0f32, 1e-5f32) { return 40; }

        // Tail clamp: offset 9 leaves 8 bytes -> 2 f32s even though dst has len 4
        let tail = alloc<f32>(4usize) in r;
        let n2 = mmap_read_f32(h, 9i64, tail);
        if n2 != 2i64 { return 41; }
        if !approx_eq(tail[0], 0.0f32, 1e-5f32) { return 42; }
        if !approx_eq(tail[1], 4.0f32, 1e-5f32) { return 43; }

        // Error guards for mmap_read_f32
        if mmap_read_f32(0i64, 0i64, dst) != -1i64 { return 44; }
        if mmap_read_f32(h, -1i64, dst) != -1i64 { return 45; }
        if mmap_read_f32(h, 18i64, dst) != -1i64 { return 46; }
        mmap_close(h);
        if mmap_read_f32(h, 1i64, dst) != -1i64 { return 47; }
    }
    return 64;
}
