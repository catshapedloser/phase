// phasec build tests/runtime/region_totals.ph -o /tmp/region-totals && /tmp/region-totals
// A new region may reuse storage from the previous iteration. Fresh
// counters, sums and byte flags must begin at zero even after a reset.
fn totals_start_at_zero(n: usize) -> bool {
    let mut clean = true
    for step in 0..4 {
        region work {
            let counts = alloc<i64>(n) in work
            let totals = alloc<f64>(n) in work
            let flags = alloc<u8>(n) in work
            for i in 0..n {
                counts[i] += 1
                totals[i] += 1.5
                flags[i] += 1
                if counts[i] != 1 || totals[i] != 1.5 || flags[i] != 1 { clean = false }
            }
        }
    }
    clean
}

// Reuse a large slab with two neighboring allocations. Check every
// byte, including the tail shorter than a page, before writing it.
fn pixels_start_at_zero(n: usize) -> bool {
    let mut clean = true
    for frame in 0..3 {
        region image {
            let prefix = alloc<u8>(31) in image
            prefix[30] = 73
            let pixels = alloc<u8>(n) in image
            let suffix = alloc<u8>(11) in image
            suffix[0] = 51
            for i in 0..n {
                if pixels[i] != 0 { clean = false }
                pixels[i] = 147
            }
            if prefix[30] != 73 || suffix[0] != 51 { clean = false }
        }
    }
    clean
}

fn main() -> i32 {
    if !totals_start_at_zero(0) { return 1 }
    if !totals_start_at_zero(13) { return 2 }
    if !totals_start_at_zero(1787) { return 3 }
    if !totals_start_at_zero(32771) { return 4 }
    if !pixels_start_at_zero(1048575) { return 5 }
    if !pixels_start_at_zero(1048576) { return 6 }
    if !pixels_start_at_zero(1048579) { return 7 }
    0
}
