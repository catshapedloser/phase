fn abs_f32(x: f32) -> f32 {
    if x < 0.0f32 {
        return 0.0f32 - x;
    }
    return x;
}

fn main() -> i32 {
    region r {
        let m: usize = 2;
        let n: usize = 4;
        let k: usize = 64;
        let a = alloc<f32>(m * k) in r;
        let mut i: usize = 0;
        while i < m * k {
            a[i] = (((i * 11 + 3) % 19) as f32 - 9.0f32) * 0.1f32;
            i = i + 1;
        }

        // 1. BitNet t2 (in-memory + mmap)
        let row_bytes_t2: usize = (k + 3) / 4;
        let w_t2 = alloc<u8>(n * row_bytes_t2) in r;
        i = 0;
        while i < n * row_bytes_t2 {
            let c0: usize = (i + 1) % 3;
            let c1: usize = (i + 2) % 3;
            let c2: usize = (i + 0) % 3;
            let c3: usize = (i * 2 + 1) % 3;
            w_t2[i] = (c0 | (c1 << 2) | (c2 << 4) | (c3 << 6)) as u8;
            i = i + 1;
        }
        let c_t2_mem = alloc<f32>(m * n) in r;
        let c_t2_mm = alloc<f32>(m * n) in r;
        let scale_t2: f32 = 0.5f32;
        if tensor_matmul_metal_t2_f32(a, w_t2, c_t2_mem, m, n, k, scale_t2) != 0 { return 1; }
        if tensor_matmul_metal_t2_f32(a, w_t2, c_t2_mem, m, n + 1, k, scale_t2) != -2 { return 2; }

        // 2. Q8_0 (in-memory + mmap)
        let nb: usize = k / 32;
        let w_q8 = alloc<u8>(n * nb * 34) in r;
        let mut row: usize = 0;
        while row < n {
            let mut b: usize = 0;
            while b < nb {
                let blk: usize = (row * nb + b) * 34;
                w_q8[blk + 0] = 0u8;
                w_q8[blk + 1] = 52u8; // 0.25f16
                let mut l: usize = 0;
                while l < 32 {
                    let qv: i64 = (((row * 7 + b * 5 + l * 3) % 31) as i64) - 15;
                    w_q8[blk + 2 + l] = (qv & 255) as u8;
                    l = l + 1;
                }
                b = b + 1;
            }
            row = row + 1;
        }
        let c_q8_mem = alloc<f32>(m * n) in r;
        let c_q8_mm = alloc<f32>(m * n) in r;
        if tensor_matmul_metal_q8_0_f32(a, w_q8, c_q8_mem, m, n, k) != 0 { return 3; }
        if tensor_matmul_metal_q8_0_f32(a, w_q8, c_q8_mem, m, n, 40) != -1 { return 4; }

        // 3. Q4_0 (in-memory + mmap)
        let w_q4 = alloc<u8>(n * nb * 18) in r;
        row = 0;
        while row < n {
            let mut b: usize = 0;
            while b < nb {
                let blk: usize = (row * nb + b) * 18;
                w_q4[blk + 0] = 0u8;
                w_q4[blk + 1] = 56u8; // 0.5f16
                let mut l: usize = 0;
                while l < 16 {
                    let lo: usize = (row * 3 + b * 5 + l * 7 + 1) & 15;
                    let hi: usize = (row * 5 + b * 3 + l * 11 + 2) & 15;
                    w_q4[blk + 2 + l] = (lo | (hi << 4)) as u8;
                    l = l + 1;
                }
                b = b + 1;
            }
            row = row + 1;
        }
        let c_q4_mem = alloc<f32>(m * n) in r;
        let c_q4_mm = alloc<f32>(m * n) in r;
        if tensor_matmul_metal_q4_0_f32(a, w_q4, c_q4_mem, m, n, k) != 0 { return 5; }
        if tensor_matmul_metal_q4_0_f32(a, w_q4, c_q4_mem, m, n, 40) != -1 { return 6; }

        // 4. FP8 E4M3FN (in-memory + mmap)
        let w_fp8 = alloc<u8>(n * k) in r;
        i = 0;
        while i < n * k {
            let mv: usize = i % 4;
            if mv == 0 { w_fp8[i] = 56u8; }      // 1.0
            else if mv == 1 { w_fp8[i] = 48u8; } // 0.5
            else if mv == 2 { w_fp8[i] = 184u8; } // -1.0
            else { w_fp8[i] = 64u8; }            // 2.0
            i = i + 1;
        }
        let c_fp8_mem = alloc<f32>(m * n) in r;
        let c_fp8_mm = alloc<f32>(m * n) in r;
        if tensor_matmul_fp8_e4m3_f32(a, w_fp8, c_fp8_mem, m, n, k, 0.75f32) != 0 { return 7; }

        // Write combined file for mmap_matmul_metal_{t2,q8_0,q4_0,fp8_e4m3}_f32
        let fbytes: usize = 4096;
        let raw = alloc<u8>(fbytes) in r;
        i = 0;
        while i < fbytes { raw[i] = 0u8; i = i + 1; }
        let off_t2: usize = 64;
        let off_q8: usize = 512;
        let off_q4: usize = 1024;
        let off_fp8: usize = 1536;
        i = 0;
        while i < n * row_bytes_t2 { raw[off_t2 + i] = w_t2[i]; i = i + 1; }
        i = 0;
        while i < n * nb * 34 { raw[off_q8 + i] = w_q8[i]; i = i + 1; }
        i = 0;
        while i < n * nb * 18 { raw[off_q4 + i] = w_q4[i]; i = i + 1; }
        i = 0;
        while i < n * k { raw[off_fp8 + i] = w_fp8[i]; i = i + 1; }

        let path: str = "/tmp/t62_mmap.bin";
        if write_bytes(path, raw) != (fbytes as i64) { return 8; }
        let h = mmap_open(path);
        if h <= 0 { return 9; }

        if mmap_matmul_metal_t2_f32(h, off_t2 as i64, a, c_t2_mm, m, n, k, scale_t2) != 0 { return 10; }
        if mmap_matmul_metal_q8_0_f32(h, off_q8 as i64, a, c_q8_mm, m, n, k) != 0 { return 11; }
        if mmap_matmul_metal_q4_0_f32(h, off_q4 as i64, a, c_q4_mm, m, n, k) != 0 { return 12; }
        if mmap_matmul_metal_fp8_e4m3_f32(h, off_fp8 as i64, a, c_fp8_mm, m, n, k, 0.75f32) != 0 { return 13; }

        i = 0;
        while i < m * n {
            if abs_f32(c_t2_mem[i] - c_t2_mm[i]) > 0.001f32 { return 14; }
            if abs_f32(c_q8_mem[i] - c_q8_mm[i]) > 0.001f32 { return 15; }
            if abs_f32(c_q4_mem[i] - c_q4_mm[i]) > 0.001f32 { return 16; }
            if abs_f32(c_fp8_mem[i] - c_fp8_mm[i]) > 0.001f32 { return 17; }
            i = i + 1;
        }

        // Error guards
        if mmap_matmul_metal_q8_0_f32(h, off_q8 as i64, a, c_q8_mm, 1, 1, 24) != -3 { return 18; }
        if mmap_matmul_metal_q4_0_f32(h, 4080, a, c_q4_mm, 1, n, k) != -2 { return 19; }
        if mmap_matmul_metal_fp8_e4m3_f32(h, 4000, a, c_fp8_mm, 1, n, k, 1.0f32) != -2 { return 20; }
        if mmap_matmul_metal_t2_f32(h, -16, a, c_t2_mm, 1, 1, k, 1.0f32) != -1 { return 21; }

        if mmap_close(h) != 0 { return 22; }
        if mmap_matmul_metal_q8_0_f32(h, off_q8 as i64, a, c_q8_mm, 1, 1, k) != -1 { return 23; }
    }
    return 62;
}
