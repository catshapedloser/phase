// tests/std_tasks_test.ph:
// Standalone pure safe Phase test suite for std/tasks.ph (Pass 2):
//   1. TaskScope deadlines, monotonic child clamping, expiry, remaining, cancel
//   2. ScopeTree cascading parent->child cancellation (no sibling/ancestor leak)
//   3. Wake-one WorkerPool across N=256 workers proving wakes == jobs vs
//      256 * jobs broadcast baseline (zero thundering herd)
//   4. Wake coalescing on busy unparked worker + lost-wakeup-free park guard
//   5. Least-loaded & round-robin routing, FIFO ring wraparound, fail-closed
//      backpressure when full, invalid-arg fail-closed checks
//   6. Scoped submit rejection (cancelled/expired) & clean shutdown/drain
//
// Zero unsafe. Zero extern "C". Pure ASCII LF. 100% deterministic (zero sleeps).

use std::tasks;

// ============================================================================
// 1. TaskScope deadlines, clamping, remaining, expiry, cancel
// ============================================================================

#test
pub fn test_task_scope_deadlines_and_clamping() -> i32 {
  // Timeout helper (normal, zero, negative, saturating overflow guard)
  if scope_deadline_for_timeout(1000, 500) != 1500 { return 101 }
  if scope_deadline_for_timeout(1000, 0) != 1000 { return 102 }
  if scope_deadline_for_timeout(1000, -250) != 1000 { return 103 }
  if scope_deadline_for_timeout(-50, 200) != 200 { return 104 }
  if scope_deadline_for_timeout(TASK_DEADLINE_NONE - 10, 100) != TASK_DEADLINE_NONE { return 105 }

  // Root scope with deadline 1000ns
  let mut root = scope_new(1000)
  if scope_deadline(&root) != 1000 { return 106 }
  if scope_cancelled(&root) { return 107 }
  if scope_expired(&root, 0) { return 108 }
  if scope_expired(&root, 999) { return 109 }
  if !scope_expired(&root, 1000) { return 110 }
  if !scope_expired(&root, 2500) { return 111 }

  if scope_remaining(&root, 0) != 1000 { return 112 }
  if scope_remaining(&root, 250) != 750 { return 113 }
  if scope_remaining(&root, 999) != 1 { return 114 }
  if scope_remaining(&root, 1000) != 0 { return 115 }
  if scope_remaining(&root, 5000) != 0 { return 116 }
  if scope_remaining(&root, -100) != 1000 { return 117 }
  if !scope_active(&root, 999) { return 118 }
  if scope_active(&root, 1000) { return 119 }

  // Monotonic clamping: child requesting LARGER deadline (5000) is clamped to 1000!
  let child_wide = scope_child(&root, 5000)
  if scope_deadline(&child_wide) != 1000 { return 120 }
  if scope_remaining(&child_wide, 400) != 600 { return 121 }
  if child_wide.parent_id != root.id { return 122 }

  // Monotonic clamping: child requesting TIGHTER deadline (600) keeps 600.
  let child_tight = scope_child(&root, 600)
  if scope_deadline(&child_tight) != 600 { return 123 }
  if scope_remaining(&child_tight, 400) != 200 { return 124 }
  if !scope_expired(&child_tight, 600) { return 125 }
  if scope_expired(&root, 600) { return 126 }

  // Grandchild cannot widen tight parent deadline even when asking for unbounded!
  let grandchild = scope_child(&child_tight, TASK_DEADLINE_NONE)
  if scope_deadline(&grandchild) != 600 { return 127 }
  if scope_remaining(&grandchild, 550) != 50 { return 128 }

  // Unbounded scope stays active at large finite timestamps
  let unb = scope_unbounded()
  if scope_deadline(&unb) != TASK_DEADLINE_NONE { return 129 }
  if scope_expired(&unb, 1000000000) { return 130 }
  if scope_remaining(&unb, 0) != TASK_DEADLINE_NONE { return 131 }
  if scope_remaining(&unb, -10) != TASK_DEADLINE_NONE { return 132 }

  // Negative deadline clamps to 0 (immediately expired at t >= 0)
  let neg = scope_new(-500)
  if scope_deadline(&neg) != 0 { return 133 }
  if !scope_expired(&neg, 0) { return 134 }
  if scope_remaining(&neg, 0) != 0 { return 135 }

  // Cancellation propagates to newly spawned children; remaining drops to 0.
  scope_cancel(&mut root)
  if !scope_cancelled(&root) { return 136 }
  if scope_active(&root, 100) { return 137 }
  if scope_remaining(&root, 100) != 0 { return 138 }
  if scope_deadline(&root) != 1000 { return 139 }

  let post_cancel_child = scope_child(&root, 500)
  if !scope_cancelled(&post_cancel_child) { return 140 }
  if scope_remaining(&post_cancel_child, 100) != 0 { return 141 }
  if scope_deadline(&post_cancel_child) != 500 { return 142 }

  0
}

// ============================================================================
// 2. ScopeTree live cascading cancellation (no ancestor/sibling leak)
// ============================================================================

#test
pub fn test_scope_tree_cascading_cancel() -> i32 {
  let mut tree = scope_tree_new()
  let root = scope_tree_root(&mut tree, 10000)

  // Branch A: a (clamped to 10000) -> a1 (4000) -> a2 (9000 -> clamped to 4000)
  let a_i = scope_tree_child(&mut tree, root, 20000)
  if a_i < 0 { return 201 }
  let a = a_i as usize
  if scope_tree_deadline(&tree, a) != 10000 { return 202 }

  let a1_i = scope_tree_child(&mut tree, a, 4000)
  if a1_i < 0 { return 203 }
  let a1 = a1_i as usize
  if scope_tree_deadline(&tree, a1) != 4000 { return 204 }

  let a2_i = scope_tree_child(&mut tree, a1, 9000)
  if a2_i < 0 { return 205 }
  let a2 = a2_i as usize
  if scope_tree_deadline(&tree, a2) != 4000 { return 206 }

  // Branch B (sibling of A): b (7000) -> b1 (3000)
  let b_i = scope_tree_child(&mut tree, root, 7000)
  if b_i < 0 { return 207 }
  let b = b_i as usize
  let b1_i = scope_tree_child(&mut tree, b, 3000)
  if b1_i < 0 { return 208 }
  let b1 = b1_i as usize

  if scope_tree_count(&tree) != 6 { return 209 }
  if scope_tree_remaining(&tree, a2, 1500) != 2500 { return 210 }
  if scope_tree_remaining(&tree, b1, 1500) != 1500 { return 211 }

  // Cancel Branch A -> cascades to a, a1, a2 (3 scopes); root, b, b1 stay LIVE!
  let n_canc = scope_tree_cancel(&mut tree, a)
  if n_canc != 3 { return 212 }
  if !scope_tree_cancelled(&tree, a) || !scope_tree_cancelled(&tree, a1) || !scope_tree_cancelled(&tree, a2) { return 213 }
  if scope_tree_remaining(&tree, a2, 100) != 0 { return 214 }
  if scope_tree_active(&tree, a, 100) { return 215 }

  if scope_tree_cancelled(&tree, root) || scope_tree_cancelled(&tree, b) || scope_tree_cancelled(&tree, b1) { return 216 }
  if !scope_tree_active(&tree, b1, 100) { return 217 }

  // Spawning a child under already-cancelled `a` inherits cancelled state immediately.
  let a_late_i = scope_tree_child(&mut tree, a, 5000)
  if a_late_i < 0 { return 218 }
  let a_late = a_late_i as usize
  if !scope_tree_cancelled(&tree, a_late) { return 219 }
  if scope_tree_remaining(&tree, a_late, 0) != 0 { return 220 }

  // Snapshot preserves clamped deadline & cancelled bit.
  let snap_b1 = scope_tree_snapshot(&tree, b1)
  if scope_deadline(&snap_b1) != 3000 || scope_cancelled(&snap_b1) { return 221 }
  let snap_a2 = scope_tree_snapshot(&tree, a2)
  if scope_deadline(&snap_a2) != 4000 || !scope_cancelled(&snap_a2) { return 222 }

  // Re-cancelling `a` cancels 0 additional scopes (idempotent).
  if scope_tree_cancel(&mut tree, a) != 0 { return 223 }

  // Cancelling root cancels remaining live scopes (root, b, b1 = 3).
  if scope_tree_cancel(&mut tree, root) != 3 { return 224 }
  if !scope_tree_cancelled(&tree, root) || !scope_tree_cancelled(&tree, b) || !scope_tree_cancelled(&tree, b1) { return 225 }

  // Fail-closed invalid handle checks.
  if scope_tree_child(&mut tree, 9999, 1000) != TASK_ERR_INVALID_SCOPE { return 226 }
  if scope_tree_cancel(&mut tree, 9999) != TASK_ERR_INVALID_SCOPE { return 227 }
  if !scope_tree_cancelled(&tree, 9999) { return 228 }
  if !scope_tree_expired(&tree, 9999, 0) { return 229 }
  if scope_tree_remaining(&tree, 9999, 0) != 0 { return 230 }
  if scope_tree_active(&tree, 9999, 0) { return 231 }

  // Trigger dynamic resize (>32 and >64 scopes) and confirm ancestors/deadlines remain intact.
  let mut big = scope_tree_new()
  let br = scope_tree_root(&mut big, 50000)
  for k in 0..80 {
    let cid = scope_tree_child(&mut big, br, 100000 + (k as i64))
    if cid < 0 { return 232 }
    if scope_tree_deadline(&big, cid as usize) != 50000 { return 233 }
  }
  if scope_tree_count(&big) != 81 { return 234 }
  // Cancelling a single leaf child leaves root and siblings active.
  if scope_tree_cancel(&mut big, 5) != 1 { return 235 }
  if !scope_tree_cancelled(&big, 5) || scope_tree_cancelled(&big, br) || scope_tree_cancelled(&big, 6) { return 236 }
  // Cancelling root cancels remaining 80 live scopes (1 already cancelled).
  if scope_tree_cancel(&mut big, br) != 80 { return 237 }

  0
}

// ============================================================================
// 3. Wake-one WorkerPool: N=256 workers proving wakes == jobs vs 256*jobs
// ============================================================================

#test
pub fn test_pool_256_workers_wake_one() -> i32 {
  let n_workers: usize = 256
  let ring_cap: usize = 4
  let jobs: usize = 1024
  let mut pool = pool_new(n_workers, ring_cap, TASK_POLICY_ROUND_ROBIN)
  if pool_last_error(&pool) != TASK_OK { return 301 }

  // Initially all 256 workers must be parked.
  for w in 0..n_workers {
    if !pool_worker_is_parked(&pool, w) { return 302 }
  }

  // Submit 1024 jobs, waking strictly 1 targeted worker per job, popping, and re-parking.
  for j in 0..jobs {
    let jid = (j + 1) as u64
    let pay = jid * 17u64 + 3u64
    let dl = 10000 + (j as i64)
    let dr = pool_submit(&mut pool, jid, pay, dl, 7u64)
    if !dr.ok || dr.err != TASK_OK { return 303 }
    if !dr.woke { return 304 }
    let expected_w = (j % n_workers) as i64
    if dr.target_worker != expected_w { return 305 }
    if dr.queue_depth != 1 { return 306 }

    let w = dr.target_worker as usize
    if pool_worker_is_parked(&pool, w) { return 307 }

    let pr = pool_pop(&mut pool, w)
    if !pr.ok || pr.err != TASK_OK { return 308 }
    if pr.job_id != jid || pr.payload != pay || pr.deadline_ns != dl || pr.scope_id != 7u64 { return 309 }

    // Re-park after empty check succeeds (no lost wakeup).
    if !pool_worker_park(&mut pool, w) { return 310 }
    if !pool_worker_is_parked(&pool, w) { return 311 }
  }

  // Exact wake-one proof: 1024 wakes issued vs 262144 wake-all broadcast baseline (256x!).
  if pool_dispatches_total(&pool) != (jobs as u64) { return 312 }
  if pool_wakes_issued(&pool) != (jobs as u64) { return 313 }
  if pool_wakes_coalesced(&pool) != 0u64 { return 314 }
  if pool_wake_all_baseline(&pool) != (jobs as u64) * (n_workers as u64) { return 315 }
  if pool_jobs_completed(&pool) != (jobs as u64) { return 316 }
  if pool_total_queued(&pool) != 0 { return 317 }
  if pool_avg_wakes_per_dispatch(&pool) != 1.0 { return 318 }
  if pool_wake_amplification_saved(&pool) != 256.0 { return 319 }

  // Every single worker must have received exactly 4 wakes and executed 4 jobs.
  for w in 0..n_workers {
    if pool_worker_wakes(&pool, w) != 4u64 { return 320 }
    if pool_worker_runs(&pool, w) != 4u64 { return 321 }
  }

  println("  wake-one proof: N={n_workers} jobs={jobs} wakes={pool_wakes_issued(&pool)} wake_all_baseline={pool_wake_all_baseline(&pool)} saved={pool_wake_amplification_saved(&pool)}x")
  0
}

// ============================================================================
// 4. Wake coalescing, lost-wakeup guard, least-loaded routing, FIFO wraparound
// ============================================================================

#test
pub fn test_pool_coalesce_routing_and_backpressure() -> i32 {
  let mut pool = pool_new(4, 4, TASK_POLICY_LEAST_LOADED)
  if pool_last_error(&pool) != TASK_OK { return 401 }

  // Pinned burst of 4 jobs to worker 2: only the FIRST job issues a wake;
  // the next 3 coalesce cleanly because worker 2 is already awake!
  for k in 0..4 {
    let dr = pool_submit_to(&mut pool, 2, (100 + k) as u64, (k * 10) as u64, 5000, 1u64)
    if !dr.ok || dr.target_worker != 2 { return 402 }
    if k == 0 && !dr.woke { return 403 }
    if k > 0 && dr.woke { return 404 }
  }
  if pool_wakes_issued(&pool) != 1u64 { return 405 }
  if pool_wakes_coalesced(&pool) != 3u64 { return 406 }
  if pool_worker_depth(&pool, 2) != 4 { return 407 }

  // Lost-wakeup guard: cannot park worker 2 while queue is non-empty!
  if pool_worker_park(&mut pool, 2) { return 408 }
  if pool_worker_is_parked(&pool, 2) { return 409 }

  // Submitting a 5th job directly to full worker 2 fails closed!
  let full_pin = pool_submit_to(&mut pool, 2, 999u64, 999u64, 5000, 1u64)
  if full_pin.ok || full_pin.err != TASK_ERR_QUEUE_FULL { return 410 }
  if pool_rejected_full(&pool) != 1u64 { return 411 }

  // Least-loaded routing avoids full worker 2 and fills workers 0, 1, 3 first (12 slots left).
  for j in 0..12 {
    let dr = pool_submit(&mut pool, (200 + j) as u64, j as u64, 5000, 2u64)
    if !dr.ok { return 412 }
    if dr.target_worker == 2 { return 413 }
  }
  if pool_total_queued(&pool) != 16 { return 414 }

  // All 4 rings are now full (4 * 4 = 16): pool_submit must fail closed!
  let full_all = pool_submit(&mut pool, 888u64, 888u64, 5000, 2u64)
  if full_all.ok || full_all.err != TASK_ERR_QUEUE_FULL || full_all.target_worker != -1 { return 415 }
  if pool_rejected_full(&pool) != 2u64 { return 416 }

  // FIFO wraparound stress on worker 2 (pop 2, push 2, repeat 20 cycles).
  let mut expect_pop: u64 = 100u64
  let mut next_push: u64 = 104u64
  for cyc in 0..20 {
    let p1 = pool_pop(&mut pool, 2)
    let p2 = pool_pop(&mut pool, 2)
    if !p1.ok || p1.job_id != expect_pop { return 417 }
    if !p2.ok || p2.job_id != expect_pop + 1u64 { return 418 }
    expect_pop = expect_pop + 2u64

    let d1 = pool_submit_to(&mut pool, 2, next_push, next_push * 3u64, 9000, 3u64)
    let d2 = pool_submit_to(&mut pool, 2, next_push + 1u64, (next_push + 1u64) * 3u64, 9000, 3u64)
    if !d1.ok || !d2.ok { return 419 }
    next_push = next_push + 2u64
  }

  // Drain worker 2 completely and verify FIFO order + auto-park on empty pop.
  let mut rem_count: usize = 0
  while true {
    let pr = pool_pop(&mut pool, 2)
    if !pr.ok {
      if pr.err != TASK_ERR_QUEUE_EMPTY { return 420 }
      break
    }
    if pr.job_id != expect_pop { return 421 }
    expect_pop = expect_pop + 1u64
    rem_count += 1
  }
  if rem_count != 4 { return 422 }
  if !pool_worker_is_parked(&pool, 2) { return 423 }

  // Switch policy dynamically & reject invalid policy.
  if pool_set_policy(&mut pool, TASK_POLICY_ROUND_ROBIN) != TASK_OK { return 424 }
  if pool_set_policy(&mut pool, 99) != TASK_ERR_INVALID_POLICY { return 425 }

  // Drain remaining 12 jobs across workers 0, 1, 3.
  let drained = pool_drain_all(&mut pool)
  if drained != 12 { return 426 }
  if pool_total_queued(&pool) != 0 { return 427 }

  // Fail-closed invalid worker id.
  let bad_w = pool_submit_to(&mut pool, 99, 1u64, 1u64, 1000, 1u64)
  if bad_w.ok || bad_w.err != TASK_ERR_INVALID_WORKER { return 428 }
  let bad_p = pool_pop(&mut pool, 99)
  if bad_p.ok || bad_p.err != TASK_ERR_INVALID_WORKER { return 429 }

  // Fail-closed pool constructors.
  let p_zero = pool_new(0, 4, TASK_POLICY_ROUND_ROBIN)
  if pool_last_error(&p_zero) != TASK_ERR_INVALID_WORKER { return 430 }
  let p_nw_max = pool_new(TASK_MAX_WORKERS + 1, 4, TASK_POLICY_ROUND_ROBIN)
  if pool_last_error(&p_nw_max) != TASK_ERR_INVALID_WORKER { return 431 }
  let p_rc_zero = pool_new(4, 0, TASK_POLICY_ROUND_ROBIN)
  if pool_last_error(&p_rc_zero) != TASK_ERR_INVALID_CAPACITY { return 432 }
  let p_rc_max = pool_new(4, TASK_MAX_RING_CAP * 2, TASK_POLICY_ROUND_ROBIN)
  if pool_last_error(&p_rc_max) != TASK_ERR_INVALID_CAPACITY { return 433 }
  let p_np2 = pool_new(4, 6, TASK_POLICY_ROUND_ROBIN)
  if pool_last_error(&p_np2) != TASK_ERR_INVALID_CAPACITY { return 434 }
  let p_pol = pool_new(4, 4, 7)
  if pool_last_error(&p_pol) != TASK_ERR_INVALID_POLICY { return 435 }
  let p_big = pool_new(TASK_MAX_WORKERS, 128, TASK_POLICY_ROUND_ROBIN)
  if pool_last_error(&p_big) != TASK_ERR_CAPACITY_LIMIT { return 436 }
  // Empty-pool telemetry ratios must safely return 0.0 (zero div-by-zero).
  let p_empty = pool_new(4, 4, TASK_POLICY_ROUND_ROBIN)
  if pool_avg_wakes_per_dispatch(&p_empty) != 0.0 { return 437 }
  if pool_wake_amplification_saved(&p_empty) != 0.0 { return 438 }
  // Failing pool rejects submit/pop cleanly.
  let bad_sub = pool_submit(&mut pool_new(0, 4, TASK_POLICY_ROUND_ROBIN), 1u64, 1u64, 1000, 1u64)
  if bad_sub.ok || bad_sub.err != TASK_ERR_INVALID_WORKER { return 439 }

  0
}

// ============================================================================
// 5. Scoped submit (cancelled/expired rejection) & clean shutdown/drain
// ============================================================================

#test
pub fn test_pool_scoped_submit_and_shutdown_drain() -> i32 {
  let mut pool = pool_new(8, 4, TASK_POLICY_ROUND_ROBIN)
  if pool_last_error(&pool) != TASK_OK { return 501 }

  let mut active = scope_new_with_id(42u64, 1000)
  // Valid scoped submit at t=200 succeeds.
  let ok_r = pool_submit_scoped(&mut pool, &active, 200, 1u64, 111u64)
  if !ok_r.ok { return 502 }

  // Expired scoped submit at t=1000 fails closed.
  let exp_r = pool_submit_scoped(&mut pool, &active, 1000, 2u64, 222u64)
  if exp_r.ok || exp_r.err != TASK_ERR_DEADLINE_EXPIRED { return 503 }
  if pool_rejected_expired(&pool) != 1u64 { return 504 }

  // Cancelled scoped submit at t=200 fails closed.
  scope_cancel(&mut active)
  let canc_r = pool_submit_scoped(&mut pool, &active, 200, 3u64, 333u64)
  if canc_r.ok || canc_r.err != TASK_ERR_CANCELLED { return 505 }
  if pool_rejected_cancelled(&pool) != 1u64 { return 506 }

  // Queue two more jobs, then shut down pool.
  let r2 = pool_submit(&mut pool, 4u64, 444u64, 500, 9u64)
  let r3 = pool_submit(&mut pool, 5u64, 555u64, 2000, 9u64)
  if !r2.ok || !r3.ok { return 507 }

  pool_shutdown(&mut pool)
  if !pool_is_shutdown(&pool) { return 508 }
  if pool_is_drained(&pool) { return 509 }

  // Post-shutdown submit fails closed without losing queued jobs or issuing wakes.
  let wakes_before_sd = pool_wakes_issued(&pool)
  let disp_before_sd = pool_dispatches_total(&pool)
  let post_sd = pool_submit(&mut pool, 6u64, 666u64, 9999, 9u64)
  if post_sd.ok || post_sd.err != TASK_ERR_SHUTDOWN { return 510 }
  if pool_rejected_shutdown(&pool) != 1u64 { return 511 }
  if pool_wakes_issued(&pool) != wakes_before_sd { return 512 }
  if pool_dispatches_total(&pool) != disp_before_sd { return 513 }

  // Pop job 2 (deadline=500) and verify expiry helper at t=600.
  let p_j2 = pool_pop(&mut pool, r2.target_worker as usize)
  if !p_j2.ok || p_j2.job_id != 4u64 { return 514 }
  if !pool_is_job_expired(&p_j2, 600) { return 515 }
  if pool_is_job_expired(&p_j2, 499) { return 516 }

  // Drain remaining 2 queued jobs and verify clean drained state & all workers parked.
  let drained = pool_drain_all(&mut pool)
  if drained != 2 { return 517 }
  if !pool_is_drained(&pool) { return 518 }
  if pool_total_queued(&pool) != 0 { return 519 }
  if pool_jobs_completed(&pool) != 3u64 { return 520 }
  for w in 0..8 {
    if !pool_worker_is_parked(&pool, w) { return 521 }
  }

  0
}

pub fn main() -> i32 {
  let r1 = test_task_scope_deadlines_and_clamping()
  if r1 != 0 {
    println("FAIL test_task_scope_deadlines_and_clamping: code={r1}")
    return r1
  }
  println("PASS test_task_scope_deadlines_and_clamping")

  let r2 = test_scope_tree_cascading_cancel()
  if r2 != 0 {
    println("FAIL test_scope_tree_cascading_cancel: code={r2}")
    return r2
  }
  println("PASS test_scope_tree_cascading_cancel")

  let r3 = test_pool_256_workers_wake_one()
  if r3 != 0 {
    println("FAIL test_pool_256_workers_wake_one: code={r3}")
    return r3
  }
  println("PASS test_pool_256_workers_wake_one")

  let r4 = test_pool_coalesce_routing_and_backpressure()
  if r4 != 0 {
    println("FAIL test_pool_coalesce_routing_and_backpressure: code={r4}")
    return r4
  }
  println("PASS test_pool_coalesce_routing_and_backpressure")

  let r5 = test_pool_scoped_submit_and_shutdown_drain()
  if r5 != 0 {
    println("FAIL test_pool_scoped_submit_and_shutdown_drain: code={r5}")
    return r5
  }
  println("PASS test_pool_scoped_submit_and_shutdown_drain")

  println("ALL STD TASKS PASS 2 TESTS PASSED")
  0
}
