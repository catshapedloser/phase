// Onboarding Tutorial: Safe Buffer Slices, Alignment & Guard Checks in Phase.
// Run locally with:
//   phasec check examples/onboarding_region_mmap_guard.ph
//   phasec verify examples/onboarding_region_mmap_guard.ph
//   phasec test examples/onboarding_region_mmap_guard.ph
//   phasec run examples/onboarding_region_mmap_guard.ph

fn is_aligned(offset: i64, align: i64) -> i64
    requires offset >= 0
    requires align > 0
{
    if (offset % align) == 0 {
        return 1;
    }
    return 0;
}

fn slice_in_bounds(offset: i64, len: i64, cap: i64) -> i64
    requires offset >= 0
    requires len >= 0
    requires cap >= 0
{
    if offset <= cap {
        if len <= (cap - offset) {
            return 1;
        }
    }
    return 0;
}

fn guard_margin_ok(used: i64, guard: i64, cap: i64) -> i64
    requires used >= 0
    requires guard >= 0
    requires cap >= 0
{
    if used <= cap {
        if guard <= (cap - used) {
            return 1;
        }
    }
    return 0;
}

#test
fn test_01_alignment_and_slice() {
    assert(is_aligned(4096, 64) == 1);
    assert(is_aligned(4098, 64) == 0);
    assert(slice_in_bounds(1024, 512, 4096) == 1);
    assert(slice_in_bounds(3800, 512, 4096) == 0);
}

#test
fn test_02_guard_margin() {
    assert(guard_margin_ok(2048, 512, 4096) == 1);
    assert(guard_margin_ok(4000, 512, 4096) == 0);
    assert(guard_margin_ok(4096, 0, 4096) == 1);
}

fn main() -> i64 {
    let a: i64 = is_aligned(4096, 64);
    let s: i64 = slice_in_bounds(1024, 512, 4096);
    let g: i64 = guard_margin_ok(2048, 512, 4096);
    print_i64(a * 100 + s * 10 + g);
    return 0;
}
