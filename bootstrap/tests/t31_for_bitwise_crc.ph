// Bitwise CRC-like rolling mix + counted for-loops + else-if + logical ops + tail return.

fn mix_step(state: i64, x: i64) -> i64 {
    let mut s: i64 = state ^ ((x & 255) << 3);
    s = (s ^ (s >> 5)) + ((x * 37) & 4095);
    if (s & 1) != 0 && !(x == 0) {
        s = (s ^ 12345) | 2;
    } else if (s & 2) != 0 || x > 40 {
        s += 99;
    } else {
        s -= 17;
    }
    s & 1073741823
}

fn main() -> i64 {
    // Integer reductions must agree in the compiler's evaluator and
    // the native executable. Keep the seed once, even for empty ranges.
    let lo = par reduce(min, 99) for i in 2..7 { 3 - i };
    let hi = par reduce(max, -5) for i in 2..7 { 3 - i };
    let mask = par reduce(&, 31) for i in 2..4 { i };
    let bits = par reduce(|, 8) for i in 1..5 { i };
    let flip = par reduce(^, 13) for i in 1..4 { i * 3 };
    let prod = par reduce(*, 2) for i in 1..5 { i };
    let empty = par reduce(+, 17) for i in 3..3 { i };
    let total = par reduce(+, 11) for i in 1..4 { i * i };
    if lo != -3 || hi != 1 || mask != 2 || bits != 15 || flip != 1 ||
       prod != 48 || empty != 17 || total != 25 { return -1 }
    let crossing = par reduce(+, 7i64) for i in 9223372036854775807u64..9223372036854775809u64 { 1i64 };
    let reversed = par reduce(+, 7i64) for i in 18446744073709551615usize..0usize { 1i64 };
    if crossing != 9 || reversed != 7 { return -1 }
    let mut acc: i64 = 98765;
    for i in 0..64 {
        acc = mix_step(acc, i);
    }
    let mut bonus: i64 = 0;
    for j in 1..16 {
        if (j & 3) == 0 {
            bonus += j << 2;
        } else if (j & 1) == 1 {
            bonus += j;
        } else {
            bonus -= 1;
        }
    }
    (acc + bonus) & 1073741823
}
