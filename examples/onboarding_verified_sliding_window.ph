// Runnable Phase Onboarding Example (examples/):
// Verified sliding-window bounds, safe integer clamp, and monotonic step accumulation.
// Run with: phasec check / verify / test / run examples/onboarding_verified_sliding_window.ph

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

fn window_in_bounds(start: i64, width: i64, total: i64) -> i64
    requires start >= 0
    requires width >= 1
    requires total >= 0
{
    if (start + width) <= total {
        return 1;
    }
    return 0;
}

fn stride_steps(total: i64, width: i64, stride: i64) -> i64
    requires total >= 0
    requires width >= 1
    requires stride >= 1
{
    if total < width {
        return 0;
    }
    return ((total - width) / stride) + 1;
}

#test
fn test_01_clamp_and_window() {
    assert(clamp_i64(-5, 0, 10) == 0);
    assert(clamp_i64(4, 0, 10) == 4);
    assert(clamp_i64(25, 0, 10) == 10);
    assert(window_in_bounds(0, 4, 10) == 1);
    assert(window_in_bounds(6, 4, 10) == 1);
    assert(window_in_bounds(7, 4, 10) == 0);
}

#test
fn test_02_stride_steps() {
    assert(stride_steps(10, 4, 2) == 4);
    assert(stride_steps(10, 4, 1) == 7);
    assert(stride_steps(3, 4, 1) == 0);
    assert(stride_steps(4, 4, 3) == 1);
}

fn main() -> i64 {
    let c: i64 = clamp_i64(7, 0, 10);
    let w: i64 = window_in_bounds(2, 4, 10);
    let s: i64 = stride_steps(10, 4, 2);
    print_i64(c * 100 + w * 10 + s);
    return 0;
}
