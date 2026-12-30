// Onboarding Tutorial: Verified Integer Window Mean in Phase
//
// Shows how `requires` contracts eliminate divide-by-zero risk
// and keep arithmetic loops easy to test with `#test` blocks.
//
// Run:
//   phasec check examples/onboarding_verified_window_mean.ph
//   phasec verify examples/onboarding_verified_window_mean.ph
//   phasec test examples/onboarding_verified_window_mean.ph
//   phasec run examples/onboarding_verified_window_mean.ph

fn sum_range_inclusive(lo: i64, hi: i64) -> i64
    requires lo >= 0
    requires hi >= lo
{
    let mut acc: i64 = 0;
    let mut i: i64 = lo;
    while i <= hi {
        acc = acc + i;
        i = i + 1;
    }
    return acc;
}

fn mean_range_inclusive(lo: i64, hi: i64) -> i64
    requires lo >= 0
    requires hi >= lo
{
    let count: i64 = (hi - lo) + 1;
    let total: i64 = sum_range_inclusive(lo, hi);
    return total / count;
}

#test
fn test_01_sum_and_mean_basic() {
    assert(sum_range_inclusive(1, 5) == 15);
    assert(mean_range_inclusive(1, 5) == 3);
    assert(sum_range_inclusive(10, 10) == 10);
    assert(mean_range_inclusive(10, 10) == 10);
}

#test
fn test_02_wider_window() {
    assert(sum_range_inclusive(0, 10) == 55);
    assert(mean_range_inclusive(0, 10) == 5);
    assert(mean_range_inclusive(2, 6) == 4);
}

fn main() -> i64 {
    let avg: i64 = mean_range_inclusive(1, 9);
    print_i64(avg);
    return 0;
}
