// Runnable Phase Onboarding Example (examples/):
// Verified ring-buffer cursor advance, occupancy count, free space, and full check.
// Demonstrates requires preconditions, deterministic integer logic, and #test blocks.

fn ring_advance(cursor: i64, capacity: i64) -> i64
    requires cursor >= 0
    requires capacity >= 1
{
    let next: i64 = cursor + 1;
    if next >= capacity {
        return 0;
    }
    return next;
}

fn ring_count_ok(count: i64, capacity: i64) -> i64
    requires count >= 0
    requires capacity >= 1
{
    if count <= capacity {
        return 1;
    }
    return 0;
}

fn ring_free_space(count: i64, capacity: i64) -> i64
    requires count >= 0
    requires capacity >= 1
{
    if count <= capacity {
        return capacity - count;
    }
    return 0;
}

fn ring_can_push(count: i64, capacity: i64) -> i64
    requires count >= 0
    requires capacity >= 1
{
    if count < capacity {
        return 1;
    }
    return 0;
}

#test
fn test_01_advance_and_wrap() {
    assert(ring_advance(0, 4) == 1);
    assert(ring_advance(2, 4) == 3);
    assert(ring_advance(3, 4) == 0);
}

#test
fn test_02_occupancy_and_push() {
    assert(ring_count_ok(0, 8) == 1);
    assert(ring_count_ok(8, 8) == 1);
    assert(ring_count_ok(9, 8) == 0);
    assert(ring_free_space(3, 8) == 5);
    assert(ring_free_space(8, 8) == 0);
    assert(ring_can_push(7, 8) == 1);
    assert(ring_can_push(8, 8) == 0);
}

fn main() -> i64 {
    let a: i64 = ring_advance(0, 8);
    let c: i64 = ring_count_ok(3, 8);
    let f: i64 = ring_free_space(7, 8);
    let p: i64 = ring_can_push(3, 8);
    print_i64(a * 1000 + c * 100 + f * 10 + p);
    return 0;
}
