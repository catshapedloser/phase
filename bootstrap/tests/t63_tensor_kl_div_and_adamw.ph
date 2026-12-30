fn abs_f64(x: f64) -> f64 {
    if x < 0.0 {
        return 0.0 - x;
    }
    return x;
}

fn main() -> i32 {
    region r {
        let rows: usize = 2;
        let vocab: usize = 4;
        let n: usize = rows * vocab;
        let s = alloc<f32>(n) in r;
        let t = alloc<f32>(n) in r;
        let g = alloc<f32>(n) in r;

        // 1. Identical logits => KL loss == 0.0, all grads == 0.0
        let mut i: usize = 0;
        while i < n {
            let v: f32 = (((i * 7 + 1) % 11) as f32 - 5.0f32) * 0.25f32;
            s[i] = v;
            t[i] = v;
            g[i] = 99.0f32;
            i = i + 1;
        }
        let kl0: f64 = tensor_kl_div_f32(s, t, g, rows, vocab, 1.0f32);
        if abs_f64(kl0) > 0.0001 { return 1; }
        i = 0;
        while i < n {
            if abs_f64(g[i] as f64) > 0.0001 { return 2; }
            i = i + 1;
        }

        // 2. Distinct logits with temp=2.0 => KL > 0, each row grad sums to 0.0
        s[0] = 1.0f32; s[1] = 0.0f32; s[2] = -0.5f32; s[3] = 0.5f32;
        s[4] = -1.0f32; s[5] = 1.5f32; s[6] = 0.25f32; s[7] = -0.25f32;
        t[0] = 2.0f32; t[1] = -0.5f32; t[2] = 0.0f32; t[3] = 1.0f32;
        t[4] = 0.5f32; t[5] = -0.5f32; t[6] = 1.0f32; t[7] = -1.0f32;
        let kl1: f64 = tensor_kl_div_f32(s, t, g, rows, vocab, 2.0f32);
        if kl1 <= 0.05 { return 3; }
        let mut ridx: usize = 0;
        while ridx < rows {
            let mut rsum: f64 = 0.0;
            let mut cidx: usize = 0;
            while cidx < vocab {
                rsum = rsum + (g[ridx * vocab + cidx] as f64);
                cidx = cidx + 1;
            }
            if abs_f64(rsum) > 0.0001 { return 4; }
            ridx = ridx + 1;
        }

        // 3. tensor_kl_div_f32 error guards
        if tensor_kl_div_f32(s, t, g, 0, vocab, 1.0f32) != -1.0 { return 5; }
        if tensor_kl_div_f32(s, t, g, rows, vocab, 0.0f32) != -1.0 { return 6; }
        if tensor_kl_div_f32(s, t, g, rows + 1, vocab, 1.0f32) != -2.0 { return 7; }

        // 4. tensor_adamw_f32 step 1 and step 2 numerical parity
        let p = alloc<f32>(4) in r;
        let gr = alloc<f32>(4) in r;
        let m = alloc<f32>(4) in r;
        let v = alloc<f32>(4) in r;
        p[0] = 1.0f32; p[1] = -2.0f32; p[2] = 0.5f32; p[3] = 3.0f32;
        gr[0] = 0.5f32; gr[1] = -0.25f32; gr[2] = 1.0f32; gr[3] = 0.0f32;
        m[0] = 0.0f32; m[1] = 0.0f32; m[2] = 0.0f32; m[3] = 0.0f32;
        v[0] = 0.0f32; v[1] = 0.0f32; v[2] = 0.0f32; v[3] = 0.0f32;

        let rc1: i32 = tensor_adamw_f32(p, gr, m, v, 4, 0.01f32, 0.9f32, 0.999f32, 1.0e-8f32, 0.1f32, 1);
        if rc1 != 0 { return 8; }
        // At step 1, p[3] had grad=0 so decoupled decay only: 3.0 * (1 - 0.001) = 2.997
        if abs_f64((p[3] as f64) - 2.997) > 0.0005 { return 9; }
        // At step 1, p[0] moves down by ~lr: 1.0 * 0.999 - 0.01 = 0.989
        if abs_f64((p[0] as f64) - 0.989) > 0.0005 { return 10; }
        // m[0] = 0.1 * 0.5 = 0.05; v[0] = 0.001 * 0.25 = 0.00025
        if abs_f64((m[0] as f64) - 0.05) > 0.0001 { return 11; }
        if abs_f64((v[0] as f64) - 0.00025) > 0.00001 { return 12; }

        let rc2: i32 = tensor_adamw_f32(p, gr, m, v, 4, 0.01f32, 0.9f32, 0.999f32, 1.0e-8f32, 0.1f32, 2);
        if rc2 != 0 { return 13; }
        if (p[0] as f64) >= 0.989 { return 14; }
        if (p[1] as f64) <= -1.998 { return 15; }

        // 5. tensor_adamw_f32 error guards & n==0
        if tensor_adamw_f32(p, gr, m, v, 0, 0.01f32, 0.9f32, 0.999f32, 1.0e-8f32, 0.1f32, 1) != 0 { return 16; }
        if tensor_adamw_f32(p, gr, m, v, 4, 0.01f32, 0.9f32, 0.999f32, 1.0e-8f32, 0.1f32, 0) != -1 { return 17; }
        if tensor_adamw_f32(p, gr, m, v, 4, 0.01f32, 1.0f32, 0.999f32, 1.0e-8f32, 0.1f32, 1) != -1 { return 18; }
        if tensor_adamw_f32(p, gr, m, v, 5, 0.01f32, 0.9f32, 0.999f32, 1.0e-8f32, 0.1f32, 1) != -2 { return 19; }

        // Negative variance must return -5 without mutating p[0]
        let saved_p0: f64 = p[0] as f64;
        v[0] = -0.1f32;
        if tensor_adamw_f32(p, gr, m, v, 4, 0.01f32, 0.9f32, 0.999f32, 1.0e-8f32, 0.1f32, 3) != -5 { return 20; }
        if abs_f64((p[0] as f64) - saved_p0) > 1.0e-9 { return 21; }
    }
    return 63;
}
