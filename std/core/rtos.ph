// std/core/rtos.ph: Pure safe Phase bare-metal embedded & RTOS primitives.
// Replaces runtime/phase_embedded_rtos.c (zero heap allocation, O(1) WCET,
// zero unsafe blocks, zero C stdlib calls).

fn ctz32(x: u32) -> i32 {
    if x == 0u32 { return -1 }
    let mut v: u32 = x
    let mut n: i32 = 0
    if (v & 0x0000FFFFu32) == 0u32 { n = n + 16; v = v >> 16u32 }
    if (v & 0x000000FFu32) == 0u32 { n = n + 8;  v = v >> 8u32 }
    if (v & 0x0000000Fu32) == 0u32 { n = n + 4;  v = v >> 4u32 }
    if (v & 0x00000003u32) == 0u32 { n = n + 2;  v = v >> 2u32 }
    if (v & 0x00000001u32) == 0u32 { n = n + 1 }
    n
}

fn ctz64(x: u64) -> i32 {
    if x == 0u64 { return -1 }
    let lo: u32 = (x & 0xFFFFFFFFu64) as u32
    if lo != 0u32 { return ctz32(lo) }
    32 + ctz32((x >> 32u64) as u32)
}

// 1. O(1) Static Priority Bitmap Scheduler (0 = highest, 31 = lowest)
pub struct RtosSched {
    ready_bitmap: u32,
    task_mask: [u32; 32]
}

pub fn rtos_sched_new() -> RtosSched {
    RtosSched { ready_bitmap: 0u32, task_mask: [0u32; 32] }
}

pub fn rtos_set_ready(s: &mut RtosSched, prio: u32) -> bool {
    if prio >= 32u32 { return false }
    let bit: u32 = 1u32 << prio
    s.ready_bitmap = s.ready_bitmap | bit
    s.task_mask[prio as usize] = s.task_mask[prio as usize] | 1u32
    true
}

pub fn rtos_clear_ready(s: &mut RtosSched, prio: u32) -> bool {
    if prio >= 32u32 { return false }
    let bit: u32 = 1u32 << prio
    s.ready_bitmap = s.ready_bitmap & (bit ^ 0xFFFFFFFFu32)
    s.task_mask[prio as usize] = 0u32
    true
}

pub fn rtos_pick_highest(s: &RtosSched) -> i32 {
    ctz32(s.ready_bitmap)
}

// 2. Bounds- & Alignment-Checked MMIO Region
pub struct MmioRegion {
    size_bytes: usize,
    rejected_accesses: u64
}

pub fn mmio_region_new(size_bytes: usize) -> MmioRegion {
    MmioRegion { size_bytes: size_bytes, rejected_accesses: 0u64 }
}

pub fn mmio_read32(r: &mut MmioRegion, regs: &[u32], offset: usize, out: &mut [u32]) -> bool {
    if (offset & 3usize) != 0usize { r.rejected_accesses = r.rejected_accesses + 1u64; return false }
    if offset >= r.size_bytes || (r.size_bytes - offset) < 4usize {
        r.rejected_accesses = r.rejected_accesses + 1u64
        return false
    }
    let idx: usize = offset >> 2usize
    if idx >= regs.len || out.len == 0usize {
        r.rejected_accesses = r.rejected_accesses + 1u64
        return false
    }
    out[0] = regs[idx]
    true
}

pub fn mmio_write32(r: &mut MmioRegion, regs: &mut [u32], offset: usize, val: u32) -> bool {
    if (offset & 3usize) != 0usize { r.rejected_accesses = r.rejected_accesses + 1u64; return false }
    if offset >= r.size_bytes || (r.size_bytes - offset) < 4usize {
        r.rejected_accesses = r.rejected_accesses + 1u64
        return false
    }
    let idx: usize = offset >> 2usize
    if idx >= regs.len {
        r.rejected_accesses = r.rejected_accesses + 1u64
        return false
    }
    regs[idx] = val
    true
}

pub fn mmio_modify32(r: &mut MmioRegion, regs: &mut [u32], offset: usize, clear_mask: u32, set_mask: u32) -> bool {
    let mut cur: [u32; 1] = [0u32; 1]
    if !mmio_read32(r, regs, offset, &mut cur) { return false }
    let next: u32 = (cur[0] & (clear_mask ^ 0xFFFFFFFFu32)) | set_mask
    mmio_write32(r, regs, offset, next)
}

// 3. Power-of-Two SPSC ISR-Safe Byte Ring Buffer
pub struct IsrRing {
    mask: usize,
    head: usize,
    tail: usize,
    drops: usize,
    valid: bool
}

pub fn isr_ring_new(cap_pow2: usize) -> IsrRing {
    let is_pow2: bool = cap_pow2 >= 2usize && (cap_pow2 & (cap_pow2 - 1usize)) == 0usize
    if !is_pow2 {
        return IsrRing { mask: 0usize, head: 0usize, tail: 0usize, drops: 0usize, valid: false }
    }
    IsrRing { mask: cap_pow2 - 1usize, head: 0usize, tail: 0usize, drops: 0usize, valid: true }
}

pub fn isr_ring_len(q: &IsrRing) -> usize {
    if !q.valid { return 0usize }
    wrapping_sub(q.head, q.tail)
}

pub fn isr_ring_push(q: &mut IsrRing, buf: &mut [u8], byte: u8) -> bool {
    if !q.valid || buf.len <= q.mask { return false }
    let cap: usize = q.mask + 1usize
    if wrapping_sub(q.head, q.tail) >= cap {
        q.drops = q.drops + 1usize
        return false
    }
    buf[q.head & q.mask] = byte
    q.head = wrapping_add(q.head, 1usize)
    true
}

pub fn isr_ring_pop(q: &mut IsrRing, buf: &[u8], out: &mut [u8]) -> bool {
    if !q.valid || buf.len <= q.mask || out.len == 0usize { return false }
    if q.head == q.tail { return false }
    out[0] = buf[q.tail & q.mask]
    q.tail = wrapping_add(q.tail, 1usize)
    true
}

pub fn isr_ring_push_batch(q: &mut IsrRing, buf: &mut [u8], data: &[u8], len: usize) -> usize {
    if !q.valid || buf.len <= q.mask { return 0usize }
    let mut n: usize = len
    if n > data.len { n = data.len }
    let mut pushed: usize = 0usize
    while pushed < n {
        if !isr_ring_push(q, buf, data[pushed]) { break }
        pushed = pushed + 1usize
    }
    pushed
}

pub fn isr_ring_pop_batch(q: &mut IsrRing, buf: &[u8], out: &mut [u8], max_len: usize) -> usize {
    if !q.valid || buf.len <= q.mask { return 0usize }
    let mut n: usize = max_len
    if n > out.len { n = out.len }
    let mut popped: usize = 0usize
    while popped < n {
        if q.head == q.tail { break }
        out[popped] = buf[q.tail & q.mask]
        q.tail = wrapping_add(q.tail, 1usize)
        popped = popped + 1usize
    }
    popped
}

// 4. O(1) Deterministic Fixed-Block Static Slab Allocator (up to 64 blocks)
pub struct RtosSlab {
    block_size: usize,
    block_count: usize,
    valid_mask: u64,
    used_mask: u64,
    rejected_frees: u64,
    valid: bool
}

pub fn rtos_slab_new(block_size: usize, block_count: usize) -> RtosSlab {
    if block_size == 0usize || block_count == 0usize || block_count > 64usize {
        return RtosSlab { block_size: 0usize, block_count: 0usize, valid_mask: 0u64, used_mask: 0u64, rejected_frees: 0u64, valid: false }
    }
    let mask: u64 = if block_count == 64usize {
        0xFFFFFFFFFFFFFFFFu64
    } else {
        (1u64 << (block_count as u64)) - 1u64
    }
    RtosSlab { block_size: block_size, block_count: block_count, valid_mask: mask, used_mask: 0u64, rejected_frees: 0u64, valid: true }
}

pub fn rtos_slab_alloc(p: &mut RtosSlab) -> i32 {
    if !p.valid { return -1 }
    let free_mask: u64 = p.valid_mask & (p.used_mask ^ 0xFFFFFFFFFFFFFFFFu64)
    if free_mask == 0u64 { return -1 }
    let idx: i32 = ctz64(free_mask)
    if idx < 0 || (idx as usize) >= p.block_count { return -1 }
    p.used_mask = p.used_mask | (1u64 << (idx as u64))
    idx
}

pub fn rtos_slab_free(p: &mut RtosSlab, slot: i32) -> bool {
    if !p.valid || slot < 0 || (slot as usize) >= p.block_count {
        p.rejected_frees = p.rejected_frees + 1u64
        return false
    }
    let bit: u64 = 1u64 << (slot as u64)
    if (p.used_mask & bit) == 0u64 {
        p.rejected_frees = p.rejected_frees + 1u64
        return false
    }
    p.used_mask = p.used_mask & (bit ^ 0xFFFFFFFFFFFFFFFFu64)
    true
}

pub fn rtos_slab_in_use(p: &RtosSlab) -> usize {
    let mut x: u64 = p.used_mask
    let mut c: usize = 0usize
    while x != 0u64 {
        x = x & (x - 1u64)
        c = c + 1usize
    }
    c
}

// 5. O(1) Deterministic 64-Task Deadline Watchdog Supervisor
pub struct RtosWatchdog {
    armed_mask: u64,
    deadline_ticks: [u64; 64],
    missed_count: u64
}

pub fn rtos_wdog_new() -> RtosWatchdog {
    RtosWatchdog { armed_mask: 0u64, deadline_ticks: [0u64; 64], missed_count: 0u64 }
}

pub fn rtos_wdog_kick(w: &mut RtosWatchdog, task_id: u32, now_ticks: u64, timeout_ticks: u64) -> bool {
    if task_id >= 64u32 || timeout_ticks == 0u64 { return false }
    w.armed_mask = w.armed_mask | (1u64 << (task_id as u64))
    w.deadline_ticks[task_id as usize] = wrapping_add(now_ticks, timeout_ticks)
    true
}

pub fn rtos_wdog_disarm(w: &mut RtosWatchdog, task_id: u32) -> bool {
    if task_id >= 64u32 { return false }
    let bit: u64 = 1u64 << (task_id as u64)
    w.armed_mask = w.armed_mask & (bit ^ 0xFFFFFFFFFFFFFFFFu64)
    true
}

pub fn rtos_wdog_check(w: &mut RtosWatchdog, now_ticks: u64) -> u64 {
    let mut remaining: u64 = w.armed_mask
    let mut expired: u64 = 0u64
    while remaining != 0u64 {
        let idx: i32 = ctz64(remaining)
        let bit: u64 = 1u64 << (idx as u64)
        remaining = remaining & (bit ^ 0xFFFFFFFFFFFFFFFFu64)
        let diff: i64 = wrapping_sub(now_ticks, w.deadline_ticks[idx as usize]) as i64
        if diff >= 0i64 {
            expired = expired | bit
            w.missed_count = w.missed_count + 1u64
        }
    }
    w.armed_mask = w.armed_mask & (expired ^ 0xFFFFFFFFFFFFFFFFu64)
    expired
}

// 6. 32-Bit RTOS Event Flags Group
pub struct RtosEvents {
    bits: u32
}

pub fn rtos_events_new() -> RtosEvents { RtosEvents { bits: 0u32 } }
pub fn rtos_events_set(e: &mut RtosEvents, mask: u32) -> u32 { e.bits = e.bits | mask; e.bits }
pub fn rtos_events_clear(e: &mut RtosEvents, mask: u32) -> u32 { e.bits = e.bits & (mask ^ 0xFFFFFFFFu32); e.bits }

pub fn rtos_events_poll(e: &mut RtosEvents, wait_mask: u32, wait_all: bool, auto_clear: bool, out_matched: &mut [u32]) -> bool {
    let matched: u32 = e.bits & wait_mask
    let ok: bool = if wait_all { wait_mask != 0u32 && matched == wait_mask } else { matched != 0u32 }
    if ok {
        if out_matched.len > 0usize { out_matched[0] = matched }
        if auto_clear { e.bits = e.bits & (wait_mask ^ 0xFFFFFFFFu32) }
    }
    ok
}

// 7. 32-Bit Counting Semaphore
pub struct RtosSem {
    count: u32,
    max_count: u32,
    rejected_gives: u32
}

pub fn rtos_sem_new(initial: u32, max_count: u32) -> RtosSem {
    let clamped: u32 = if initial > max_count { max_count } else { initial }
    RtosSem { count: clamped, max_count: max_count, rejected_gives: 0u32 }
}

pub fn rtos_sem_give(s: &mut RtosSem) -> bool {
    if s.max_count == 0u32 || s.count >= s.max_count {
        s.rejected_gives = s.rejected_gives + 1u32
        return false
    }
    s.count = s.count + 1u32
    true
}

pub fn rtos_sem_try_take(s: &mut RtosSem) -> bool {
    if s.count == 0u32 { return false }
    s.count = s.count - 1u32
    true
}

// 8. Ownership Mutex (owner == 0 unlocked)
pub struct RtosMutex {
    owner: u32,
    bad_unlocks: u32
}

pub fn rtos_mutex_new() -> RtosMutex { RtosMutex { owner: 0u32, bad_unlocks: 0u32 } }

pub fn rtos_mutex_try_lock(m: &mut RtosMutex, task_id: u32) -> bool {
    if task_id == 0u32 || m.owner != 0u32 { return false }
    m.owner = task_id
    true
}

pub fn rtos_mutex_unlock(m: &mut RtosMutex, task_id: u32) -> bool {
    if task_id == 0u32 || m.owner != task_id {
        m.bad_unlocks = m.bad_unlocks + 1u32
        return false
    }
    m.owner = 0u32
    true
}
