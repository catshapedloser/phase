// Onboarding Example: Safe Clamping, Division Guards & #test Verification
// Run with:
//   phasec check  examples/onboarding_slice_bounds.ph
//   phasec verify examples/onboarding_slice_bounds.ph
//   phasec test   examples/onboarding_slice_bounds.ph
//   phasec run    examples/onboarding_slice_bounds.ph

fn clamp_i64(x: i64, lo: i64, hi: i64) -> i64
    requires lo <= hi
{
    if x < lo {
        return lo;
    }
    if x > hi {
        return hi;
    }
    return x;
}

fn safe_avg(total: i64, count: i64) -> i64
    requires total >= 0
    requires count > 0
{
    return total / count;
}

fn progress_pct(done: i64, total: i64) -> i64
    requires done >= 0
    requires total > 0
    requires done <= total
{
    return (done * 100) / total;
}

#test
fn test_01_clamp_bounds() {
    assert(clamp_i64(-5, 0, 100) == 0);
    assert(clamp_i64(42, 0, 100) == 42);
    assert(clamp_i64(150, 0, 100) == 100);
}

#test
fn test_02_safe_avg_and_pct() {
    assert(safe_avg(100, 4) == 25);
    assert(safe_avg(0, 5) == 0);
    assert(progress_pct(3, 4) == 75);
    assert(progress_pct(24, 24) == 100);
}

fn main() -> i64 {
    let pct: i64 = progress_pct(24, 28);
    let clamped: i64 = clamp_i64(pct, 0, 100);
    print_i64(clamped);
    return 0;
}
