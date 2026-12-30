// Loops where Phase proves every index is in range, so no check runs:
// 1. while/if constant upper bounds (i < CONST, CONST > i, i <= CONST, i < const_var)
// 2. BitAnd with variable mask (x & mask_var where mask_var is proven_const_u64)
// 3. Rem with variable modulus (x % cap_var) and symbolic modulus (x % s.len, x % n where n <= s.len)
// 4. Shl power-of-2 strided/interleaved indexing (buf[i << 1], buf[(i << 1) + 1])

pub fn sum_while_const(a: &[i64]) -> i64 {
    if a.len < 64usize { return 0i64 }
    let mut acc: i64 = 0i64
    let mut i: usize = 0usize
    while i < 64usize {
        acc = acc + a[i]
        i = i + 1usize
    }
    return acc
}

pub fn sum_while_gt_const(a: &[i64]) -> i64 {
    if a.len < 32usize { return 0i64 }
    let mut acc: i64 = 0i64
    let mut i: usize = 0usize
    while 32usize > i {
        acc = acc + a[i]
        i = i + 1usize
    }
    return acc
}

pub fn sum_bitand_var_mask(lut: &[i64], keys: &[usize]) -> i64 {
    if lut.len < 256usize { return 0i64 }
    let mask: usize = 255usize
    let mut acc: i64 = 0i64
    for i in 0usize..keys.len {
        let k: usize = keys[i]
        acc = acc + lut[k & mask]
    }
    return acc
}

pub fn sum_rem_symbolic_len(lut: &[i64], keys: &[usize]) -> i64 {
    if lut.len == 0usize { return 0i64 }
    let mut acc: i64 = 0i64
    for i in 0usize..keys.len {
        let k: usize = keys[i]
        acc = acc + lut[k % lut.len]
    }
    return acc
}

pub fn sum_rem_var_cap(lut: &[i64], keys: &[usize]) -> i64 {
    if lut.len < 128usize { return 0i64 }
    let cap: usize = 128usize
    let mut acc: i64 = 0i64
    for i in 0usize..keys.len {
        let k: usize = keys[i]
        acc = acc + lut[k % cap]
    }
    return acc
}

pub fn dot_interleaved_shl(pairs: &[f32], weights: &[f32]) -> f32 {
    if pairs.len < 128usize || weights.len < 64usize { return 0.0f32 }
    let mut acc: f32 = 0.0f32
    for i in 0usize..64usize {
        let x0: f32 = pairs[i << 1usize]
        let x1: f32 = pairs[(i << 1usize) + 1usize]
        acc = acc + (x0 + x1) * weights[i]
    }
    return acc
}

pub fn test_all_bce_kernels() -> () {
    region r {
        let mut a = alloc<i64>(256usize) in r
        let mut keys = alloc<usize>(32usize) in r
        for i in 0usize..256usize { a[i] = (i as i64) + 1i64 }
        for i in 0usize..32usize { keys[i] = i * 37usize + 13usize }

        assert(sum_while_const(a) == 2080i64)
        assert(sum_while_gt_const(a) == 528i64)

        let m_sum: i64 = sum_bitand_var_mask(a, keys)
        let r_sym: i64 = sum_rem_symbolic_len(a, keys)
        assert(m_sum == r_sym)
        assert(sum_rem_var_cap(a, keys) > 0i64)

        let mut pairs = alloc<f32>(128usize) in r
        let mut w = alloc<f32>(64usize) in r
        for i in 0usize..128usize { pairs[i] = 1.0f32 }
        for i in 0usize..64usize { w[i] = 0.5f32 }
        let d: f32 = dot_interleaved_shl(pairs, w)
        assert(d > 63.9f32 && d < 64.1f32)
    }
}

pub fn main() -> i32 {
    test_all_bce_kernels()
    print_i64(1i64)
    return 0i32
}
