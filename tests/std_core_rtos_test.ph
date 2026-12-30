use std::core::rtos

fn main() {
    // 1. Static priority bitmap scheduler
    let mut s = rtos_sched_new()
    assert(rtos_pick_highest(&s) == -1)
    assert(rtos_set_ready(&mut s, 31u32))
    assert(rtos_set_ready(&mut s, 5u32))
    assert(!rtos_set_ready(&mut s, 32u32))
    assert(rtos_pick_highest(&s) == 5)
    assert(rtos_clear_ready(&mut s, 5u32))
    assert(rtos_pick_highest(&s) == 31)
    assert(rtos_clear_ready(&mut s, 31u32))
    assert(rtos_pick_highest(&s) == -1)

    // 2. Bounds- & alignment-checked MMIO region
    let mut regs: [u32; 4] = [0u32; 4]
    let mut out32: [u32; 1] = [0u32; 1]
    let mut mmio = mmio_region_new(16usize)
    assert(mmio_write32(&mut mmio, &mut regs, 4usize, 0x123400FFu32))
    assert(mmio_modify32(&mut mmio, &mut regs, 4usize, 0x00FFu32, 0x00AAu32))
    assert(mmio_read32(&mut mmio, &regs, 4usize, &mut out32))
    assert(out32[0] == 0x123400AAu32)
    assert(!mmio_read32(&mut mmio, &regs, 2usize, &mut out32))   // unaligned
    assert(!mmio_write32(&mut mmio, &mut regs, 16usize, 1u32))   // OOB
    assert(mmio.rejected_accesses == 2u64)

    // 3. Power-of-two ISR ring buffer
    let bad_q = isr_ring_new(6usize)
    assert(!bad_q.valid)
    let mut q = isr_ring_new(4usize)
    let mut qbuf: [u8; 4] = [0u8; 4]
    let mut out8: [u8; 1] = [0u8; 1]
    let payload: [u8; 5] = [10u8, 20u8, 30u8, 40u8, 50u8]
    assert(isr_ring_push_batch(&mut q, &mut qbuf, &payload, 5usize) == 4usize)
    assert(q.drops == 1usize)
    assert(isr_ring_len(&q) == 4usize)
    assert(isr_ring_pop(&mut q, &qbuf, &mut out8) && out8[0] == 10u8)
    let mut got: [u8; 4] = [0u8; 4]
    assert(isr_ring_pop_batch(&mut q, &qbuf, &mut got, 4usize) == 3usize)
    assert(got[0] == 20u8 && got[1] == 30u8 && got[2] == 40u8)
    assert(!isr_ring_pop(&mut q, &qbuf, &mut out8))

    // 4. O(1) deterministic slab allocator
    let mut slab = rtos_slab_new(64usize, 3usize)
    let a = rtos_slab_alloc(&mut slab)
    let b = rtos_slab_alloc(&mut slab)
    let c = rtos_slab_alloc(&mut slab)
    assert(a == 0 && b == 1 && c == 2)
    assert(rtos_slab_alloc(&mut slab) == -1)
    assert(rtos_slab_in_use(&slab) == 3usize)
    assert(rtos_slab_free(&mut slab, b))
    assert(!rtos_slab_free(&mut slab, b)) // double free rejected
    assert(!rtos_slab_free(&mut slab, 9)) // OOB rejected
    assert(slab.rejected_frees == 2u64)
    assert(rtos_slab_alloc(&mut slab) == 1)

    // 5. Watchdog supervisor (including u64 wrap-around)
    let mut w = rtos_wdog_new()
    let near_max: u64 = 0xFFFFFFFFFFFFFFF0u64
    assert(rtos_wdog_kick(&mut w, 7u32, near_max, 32u64)) // deadline wraps to 0x10
    assert(rtos_wdog_check(&mut w, 0x0Fu64) == 0u64)
    assert(rtos_wdog_check(&mut w, 0x10u64) == (1u64 << 7u64))
    assert(w.missed_count == 1u64)

    // 6. Event flags group
    let mut ev = rtos_events_new()
    let mut matched: [u32; 1] = [0u32; 1]
    assert(rtos_events_set(&mut ev, 0b0101u32) == 0b0101u32)
    assert(!rtos_events_poll(&mut ev, 0b0111u32, true, false, &mut matched))
    assert(rtos_events_poll(&mut ev, 0b0110u32, false, true, &mut matched))
    assert(matched[0] == 0b0100u32)
    assert(ev.bits == 0b0001u32)

    // 7. Counting semaphore
    let mut sem = rtos_sem_new(1u32, 2u32)
    assert(rtos_sem_give(&mut sem))
    assert(!rtos_sem_give(&mut sem)) // overflow rejected
    assert(sem.rejected_gives == 1u32)
    assert(rtos_sem_try_take(&mut sem))
    assert(rtos_sem_try_take(&mut sem))
    assert(!rtos_sem_try_take(&mut sem)) // underflow rejected

    // 8. Ownership mutex
    let mut mtx = rtos_mutex_new()
    assert(!rtos_mutex_try_lock(&mut mtx, 0u32))
    assert(rtos_mutex_try_lock(&mut mtx, 42u32))
    assert(!rtos_mutex_try_lock(&mut mtx, 42u32)) // self-lock rejected
    assert(!rtos_mutex_unlock(&mut mtx, 99u32))   // non-owner rejected
    assert(mtx.bad_unlocks == 1u32)
    assert(rtos_mutex_unlock(&mut mtx, 42u32))
    assert(mtx.owner == 0u32)

    println("PASS std/core/rtos.ph: sched/mmio/ring/slab/wdog/events/sem/mutex all EXACT")
}
