fn abs_f32(x: f32) -> f32 {
    if x < 0.0f32 {
        return 0.0f32 - x;
    }
    return x;
}

fn fill_scales_k4(buf: &mut [u8], base: usize, seed: usize) {
    let sc0: usize = ((1 + seed) % 16) + 1;
    let sc1: usize = ((2 + seed) % 16) + 1;
    let sc2: usize = ((3 + seed) % 16) + 1;
    let sc3: usize = ((4 + seed) % 16) + 1;
    let sc4: usize = 16 + ((4 + seed) % 12);
    let sc5: usize = 16 + ((5 + seed) % 12);
    let sc6: usize = 16 + ((6 + seed) % 12);
    let sc7: usize = 16 + ((7 + seed) % 12);

    let m0: usize = (0 + seed) % 8;
    let m1: usize = (1 + seed) % 8;
    let m2: usize = (2 + seed) % 8;
    let m3: usize = (3 + seed) % 8;
    let m4: usize = 16 + ((5 + seed) % 10);
    let m5: usize = 16 + ((6 + seed) % 10);
    let m6: usize = 16 + ((7 + seed) % 10);
    let m7: usize = 16 + ((8 + seed) % 10);

    buf[base + 4] = ((sc0 & 63) | ((sc4 >> 4) << 6)) as u8;
    buf[base + 5] = ((sc1 & 63) | ((sc5 >> 4) << 6)) as u8;
    buf[base + 6] = ((sc2 & 63) | ((sc6 >> 4) << 6)) as u8;
    buf[base + 7] = ((sc3 & 63) | ((sc7 >> 4) << 6)) as u8;
    buf[base + 8] = ((m0 & 63) | ((m4 >> 4) << 6)) as u8;
    buf[base + 9] = ((m1 & 63) | ((m5 >> 4) << 6)) as u8;
    buf[base + 10] = ((m2 & 63) | ((m6 >> 4) << 6)) as u8;
    buf[base + 11] = ((m3 & 63) | ((m7 >> 4) << 6)) as u8;
    buf[base + 12] = ((sc4 & 15) | ((m4 & 15) << 4)) as u8;
    buf[base + 13] = ((sc5 & 15) | ((m5 & 15) << 4)) as u8;
    buf[base + 14] = ((sc6 & 15) | ((m6 & 15) << 4)) as u8;
    buf[base + 15] = ((sc7 & 15) | ((m7 & 15) << 4)) as u8;
}

fn write_q4_k_block(buf: &mut [u8], base: usize, seed: usize) {
    buf[base + 0] = 0u8;
    buf[base + 1] = 56u8;
    buf[base + 2] = 0u8;
    buf[base + 3] = 52u8;
    fill_scales_k4(buf, base, seed);
    let mut k: usize = 0;
    while k < 128 {
        let lo: usize = (k * 3 + seed + 1) & 15;
        let hi: usize = (k * 5 + seed + 7) & 15;
        buf[base + 16 + k] = (lo | (hi << 4)) as u8;
        k = k + 1;
    }
}

fn write_q5_k_block(buf: &mut [u8], base: usize, seed: usize) {
    buf[base + 0] = 0u8;
    buf[base + 1] = 56u8;
    buf[base + 2] = 0u8;
    buf[base + 3] = 52u8;
    fill_scales_k4(buf, base, seed);
    let mut l: usize = 0;
    while l < 32 {
        buf[base + 16 + l] = ((l * 29 + seed * 17 + 5) & 255) as u8;
        l = l + 1;
    }
    let mut k: usize = 0;
    while k < 128 {
        let lo: usize = (k * 3 + seed + 1) & 15;
        let hi: usize = (k * 5 + seed + 7) & 15;
        buf[base + 48 + k] = (lo | (hi << 4)) as u8;
        k = k + 1;
    }
}

fn write_q6_k_block(buf: &mut [u8], base: usize, seed: usize) {
    let mut i: usize = 0;
    while i < 128 {
        let lo: usize = (i * 7 + seed + 3) & 15;
        let hi: usize = (i * 11 + seed + 5) & 15;
        buf[base + i] = (lo | (hi << 4)) as u8;
        i = i + 1;
    }
    i = 0;
    while i < 64 {
        buf[base + 128 + i] = ((i * 19 + seed * 13 + 7) & 255) as u8;
        i = i + 1;
    }
    i = 0;
    while i < 16 {
        let sc: i64 = (((i * 5 + seed * 3) % 15) as i64) - 7;
        buf[base + 192 + i] = (sc & 255) as u8;
        i = i + 1;
    }
    buf[base + 208] = 0u8;
    buf[base + 209] = 52u8;
}

fn main() -> i32 {
    region r {
        // 1. Batched interleaved RoPE parity + error guards
        let seq: usize = 3;
        let nh: usize = 2;
        let nkv: usize = 1;
        let hd: usize = 4;
        let half: usize = 2;
        let q = alloc<f32>(seq * nh * hd) in r;
        let k = alloc<f32>(seq * nkv * hd) in r;
        let q_ref = alloc<f32>(seq * nh * hd) in r;
        let k_ref = alloc<f32>(seq * nkv * hd) in r;
        let cos_t = alloc<f32>(seq * half) in r;
        let sin_t = alloc<f32>(seq * half) in r;

        let mut i: usize = 0;
        while i < seq * nh * hd {
            let v: f32 = ((i % 11) as f32) * 0.1f32 - 0.5f32;
            q[i] = v;
            q_ref[i] = v;
            i = i + 1;
        }
        i = 0;
        while i < seq * nkv * hd {
            let v: f32 = ((i % 7) as f32) * 0.12f32 - 0.3f32;
            k[i] = v;
            k_ref[i] = v;
            i = i + 1;
        }
        let mut t: usize = 0;
        while t < seq {
            let mut j: usize = 0;
            while j < half {
                let ang: f32 = ((t + 1) as f32) * (0.15f32 + (j as f32) * 0.25f32);
                cos_t[t * half + j] = cos(ang);
                sin_t[t * half + j] = sin(ang);
                j = j + 1;
            }
            t = t + 1;
        }
        t = 0;
        while t < seq {
            let tb: usize = t * half;
            let mut h: usize = 0;
            while h < nh {
                let base: usize = (t * nh + h) * hd;
                let mut j: usize = 0;
                while j < half {
                    let idx: usize = base + 2 * j;
                    let x0: f32 = q_ref[idx];
                    let x1: f32 = q_ref[idx + 1];
                    let c: f32 = cos_t[tb + j];
                    let s: f32 = sin_t[tb + j];
                    q_ref[idx] = x0 * c - x1 * s;
                    q_ref[idx + 1] = x0 * s + x1 * c;
                    j = j + 1;
                }
                h = h + 1;
            }
            let kbase: usize = t * hd;
            let mut j: usize = 0;
            while j < half {
                let idx: usize = kbase + 2 * j;
                let x0: f32 = k_ref[idx];
                let x1: f32 = k_ref[idx + 1];
                let c: f32 = cos_t[tb + j];
                let s: f32 = sin_t[tb + j];
                k_ref[idx] = x0 * c - x1 * s;
                k_ref[idx + 1] = x0 * s + x1 * c;
                j = j + 1;
            }
            t = t + 1;
        }

        if tensor_rope_interleaved_batched_metal_f32(q, k, cos_t, sin_t, seq, nh, nkv, hd) != 0 { return 1; }
        i = 0;
        while i < seq * nh * hd {
            if abs_f32(q[i] - q_ref[i]) > 0.0005f32 { return 2; }
            i = i + 1;
        }
        i = 0;
        while i < seq * nkv * hd {
            if abs_f32(k[i] - k_ref[i]) > 0.0005f32 { return 3; }
            i = i + 1;
        }
        if tensor_rope_interleaved_batched_metal_f32(q, k, cos_t, sin_t, seq, nh, nkv, 3) != -1 { return 4; }
        if tensor_rope_interleaved_batched_metal_f32(q, k, cos_t, sin_t, seq, nh, nkv, 0) != -1 { return 5; }
        if tensor_rope_interleaved_batched_metal_f32(q, k, cos_t, sin_t, 5, nh, nkv, hd) != -2 { return 6; }

        // 2. Metal K-quant matmul (Q4_K, Q5_K, Q6_K) parity vs CPU mmap + error guards
        let m: usize = 2;
        let n: usize = 3;
        let kk: usize = 256;
        let a = alloc<f32>(m * kk) in r;
        i = 0;
        while i < m * kk {
            a[i] = (((i * 11 + 3) % 23) as f32 - 11.0f32) * 0.04f32;
            i = i + 1;
        }

        let w4 = alloc<u8>(n * 144) in r;
        let w5 = alloc<u8>(n * 176) in r;
        let w6 = alloc<u8>(n * 210) in r;
        let mut row: usize = 0;
        while row < n {
            write_q4_k_block(w4, row * 144, row + 1);
            write_q5_k_block(w5, row * 176, row + 2);
            write_q6_k_block(w6, row * 210, row + 3);
            row = row + 1;
        }

        let p4: str = "/tmp/t61_q4k.bin";
        let p5: str = "/tmp/t61_q5k.bin";
        let p6: str = "/tmp/t61_q6k.bin";
        if write_bytes(p4, w4) != ((n * 144) as i64) { return 7; }
        if write_bytes(p5, w5) != ((n * 176) as i64) { return 8; }
        if write_bytes(p6, w6) != ((n * 210) as i64) { return 9; }

        let c_cpu = alloc<f32>(m * n) in r;
        let c_gpu = alloc<f32>(m * n) in r;

        let h4 = mmap_open(p4);
        if h4 <= 0 { return 10; }
        if mmap_matmul_q4_k_f32(h4, 0, a, c_cpu, m, n, kk) != 0 { return 11; }
        if mmap_close(h4) != 0 { return 12; }
        if tensor_matmul_metal_q4_k_f32(a, w4, c_gpu, m, n, kk) != 0 { return 13; }
        i = 0;
        while i < m * n {
            if abs_f32(c_cpu[i] - c_gpu[i]) > 0.005f32 { return 14; }
            i = i + 1;
        }
        if tensor_matmul_metal_q4_k_f32(a, w4, c_gpu, m, n, 128) != -1 { return 15; }
        if tensor_matmul_metal_q4_k_f32(a, w4, c_gpu, m, n + 1, kk) != -2 { return 16; }

        let h5 = mmap_open(p5);
        if h5 <= 0 { return 17; }
        if mmap_matmul_q5_k_f32(h5, 0, a, c_cpu, m, n, kk) != 0 { return 18; }
        if mmap_close(h5) != 0 { return 19; }
        if tensor_matmul_metal_q5_k_f32(a, w5, c_gpu, m, n, kk) != 0 { return 20; }
        i = 0;
        while i < m * n {
            if abs_f32(c_cpu[i] - c_gpu[i]) > 0.005f32 { return 21; }
            i = i + 1;
        }
        if tensor_matmul_metal_q5_k_f32(a, w5, c_gpu, m, n, 300) != -1 { return 22; }
        if tensor_matmul_metal_q5_k_f32(a, w5, c_gpu, m, n + 1, kk) != -2 { return 23; }

        let h6 = mmap_open(p6);
        if h6 <= 0 { return 24; }
        if mmap_matmul_q6_k_f32(h6, 0, a, c_cpu, m, n, kk) != 0 { return 25; }
        if mmap_close(h6) != 0 { return 26; }
        if tensor_matmul_metal_q6_k_f32(a, w6, c_gpu, m, n, kk) != 0 { return 27; }
        i = 0;
        while i < m * n {
            if abs_f32(c_cpu[i] - c_gpu[i]) > 0.005f32 { return 28; }
            i = i + 1;
        }
        if tensor_matmul_metal_q6_k_f32(a, w6, c_gpu, m, n, 64) != -1 { return 29; }
        if tensor_matmul_metal_q6_k_f32(a, w6, c_gpu, m, n + 1, kk) != -2 { return 30; }
    }
    return 61;
}
