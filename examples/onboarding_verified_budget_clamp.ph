// Runnable Onboarding Example (examples/):
// Pure-Phase verified budget clamping with requires contracts and #test cases.
// Zero C wrappers. Run directly via:
//   phasec check examples/onboarding_verified_budget_clamp.ph
//   phasec verify examples/onboarding_verified_budget_clamp.ph
//   phasec test examples/onboarding_verified_budget_clamp.ph
//   phasec run examples/onboarding_verified_budget_clamp.ph

fn clamp_i64(val: i64, lo: i64, hi: i64) -> i64
    requires lo <= hi
{
    if val < lo {
        return lo;
    }
    if val > hi {
        return hi;
    }
    return val;
}

fn within_budget(used: i64, limit: i64) -> i64
    requires used >= 0
    requires limit >= 0
{
    if used <= limit {
        return 1;
    }
    return 0;
}

#test
fn test_01_clamp_bounds() {
    assert(clamp_i64(5, 10, 20) == 10);
    assert(clamp_i64(15, 10, 20) == 15);
    assert(clamp_i64(25, 10, 20) == 20);
    assert(clamp_i64(10, 10, 10) == 10);
}

#test
fn test_02_within_budget() {
    assert(within_budget(0, 100) == 1);
    assert(within_budget(100, 100) == 1);
    assert(within_budget(101, 100) == 0);
}

fn main() -> i64 {
    let clamped: i64 = clamp_i64(42, 0, 100);
    let ok: i64 = within_budget(clamped, 100);
    print_i64(clamped * 10 + ok);
    return 0;
}
