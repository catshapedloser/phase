// Verified Phase quickstart example: pure functions, static requires contracts,
// unit tests (#test), and deterministic CLI execution via phasec.

fn clamp_i64(x: i64, lo: i64, hi: i64) -> i64
    requires lo <= hi
{
    if x < lo { return lo; }
    if x > hi { return hi; }
    return x;
}

fn sum_to(n: i64) -> i64
    requires n >= 0
{
    let mut total: i64 = 0;
    let mut i: i64 = 1;
    while i <= n {
        total = total + i;
        i = i + 1;
    }
    return total;
}

#test
fn test_clamp_bounds() {
    assert(clamp_i64(-5, 0, 10) == 0);
    assert(clamp_i64(7, 0, 10) == 7);
    assert(clamp_i64(99, 0, 10) == 10);
}

#test
fn test_sum_formula() {
    assert(sum_to(0) == 0);
    assert(sum_to(10) == 55);
    assert(sum_to(100) == 5050);
}

fn main() -> i64 {
    print_i64(sum_to(100));
    return 0;
}
