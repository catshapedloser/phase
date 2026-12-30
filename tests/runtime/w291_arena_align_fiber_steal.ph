// Pure-Phase Runtime & Memory Contracts:
// region/arena bump alignment, page-rounded mmap byte sizing (4 KiB / 16 KiB),
// zero-GC work-stealing fiber deque steal eligibility, and 128B cache-line
// false-sharing padding check. Zero C wrappers.

fn align_up(offset: i64, align: i64) -> i64
    requires offset >= 0
    requires align > 0
{
    let rem: i64 = offset % align;
    if rem == 0 {
        return offset;
    }
    return offset + (align - rem);
}

fn arena_can_alloc(cursor: i64, size: i64, align: i64, cap: i64) -> i64
    requires cursor >= 0
    requires size >= 0
    requires align > 0
    requires cap >= 0
{
    let start: i64 = align_up(cursor, align);
    if (start + size) <= cap {
        return 1;
    }
    return 0;
}

fn mmap_page_round_up(bytes: i64, page_bytes: i64) -> i64
    requires bytes >= 0
    requires page_bytes > 0
{
    return align_up(bytes, page_bytes);
}

fn fiber_deque_can_steal(top: i64, bottom: i64) -> i64
    requires top >= 0
    requires bottom >= 0
{
    if bottom > top {
        return 1;
    }
    return 0;
}

fn cache_line_isolated(offset_a: i64, offset_b: i64, line_bytes: i64) -> i64
    requires offset_a >= 0
    requires offset_b >= 0
    requires line_bytes > 0
{
    if (offset_a / line_bytes) != (offset_b / line_bytes) {
        return 1;
    }
    return 0;
}

#test
fn test_01_arena_align_and_bounds() {
    assert(align_up(0, 128) == 0);
    assert(align_up(1, 128) == 128);
    assert(align_up(128, 128) == 128);
    assert(arena_can_alloc(100, 128, 64, 256) == 1);
    assert(arena_can_alloc(100, 129, 64, 256) == 0);
}

#test
fn test_02_mmap_page_rounding() {
    // 16 KiB Apple Silicon VM page rounding
    assert(mmap_page_round_up(1, 16384) == 16384);
    assert(mmap_page_round_up(16384, 16384) == 16384);
    assert(mmap_page_round_up(20000, 4096) == 20480);
}

#test
fn test_03_fiber_steal_and_cache_line() {
    assert(fiber_deque_can_steal(4, 7) == 1);
    assert(fiber_deque_can_steal(4, 4) == 0);
    assert(fiber_deque_can_steal(5, 4) == 0);
    assert(cache_line_isolated(0, 128, 128) == 1);
    assert(cache_line_isolated(16, 96, 128) == 0);
}

fn main() -> i64 {
    let aligned: i64 = align_up(100, 64);
    let steal: i64 = fiber_deque_can_steal(4, 7);
    let iso: i64 = cache_line_isolated(0, 128, 128);
    print_i64(aligned * 100 + steal * 10 + iso);
    return 0;
}
