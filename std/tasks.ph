// std/tasks.ph: Pure safe Phase structured task deadlines and wake-one worker pool.
// Two parts:
//   1. TaskScope & ScopeTree deadlines: monotonic child clamping,
//      deterministic injected clock `now_ns`, remaining budget, expiry, and
//      cascading parent->child cancellation propagation.
//   2. Wake-one per-worker bounded SPSC ring dispatcher: flat SoA
//      per-worker queues with explicit `target_worker` wake routing, zero
//      thundering-herd broadcast wakeups, round-robin / least-loaded routing,
//      fail-closed backpressure when full, lost-wakeup-free park guard, and
//      clean drain/shutdown telemetry (`wakes_issued` vs `wake_all_baseline`).
//
// Zero unsafe. Zero extern "C". Pure ASCII LF. Deterministic (zero sleeps or
// ambient clocks).

// ============================================================================
// Constants
// ============================================================================

pub const TASK_OK: i64 = 0
pub const TASK_ERR_INVALID_WORKER: i64 = -1
pub const TASK_ERR_INVALID_CAPACITY: i64 = -2
pub const TASK_ERR_QUEUE_FULL: i64 = -3
pub const TASK_ERR_QUEUE_EMPTY: i64 = -4
pub const TASK_ERR_SHUTDOWN: i64 = -5
pub const TASK_ERR_CANCELLED: i64 = -6
pub const TASK_ERR_DEADLINE_EXPIRED: i64 = -7
pub const TASK_ERR_INVALID_SCOPE: i64 = -8
pub const TASK_ERR_CAPACITY_LIMIT: i64 = -9
pub const TASK_ERR_INVALID_POLICY: i64 = -10

pub const TASK_DEADLINE_NONE: i64 = 9223372036854775807
pub const TASK_NO_SCOPE_ID: u64 = 0u64
pub const TASK_NO_PARENT: usize = 18446744073709551615

pub const TASK_POLICY_ROUND_ROBIN: i64 = 0
pub const TASK_POLICY_LEAST_LOADED: i64 = 1

pub const TASK_MAX_WORKERS: usize = 4096
pub const TASK_MAX_RING_CAP: usize = 65536
pub const TASK_MAX_TOTAL_SLOTS: usize = 262144

pub const TASK_WORKER_AWAKE: u8 = 0u8
pub const TASK_WORKER_PARKED: u8 = 1u8

pub const TASK_SCOPE_LIVE: u8 = 0u8
pub const TASK_SCOPE_CANCELLED: u8 = 1u8

// ============================================================================
// Verified slice accessors (caller-discharged `requires` -> elided BCE)
// ============================================================================

fn tasks_get_usize(xs: &[usize], idx: usize) -> usize requires idx < xs.len {
  xs[idx]
}

fn tasks_set_usize(xs: &mut [usize], idx: usize, val: usize) requires idx < xs.len {
  xs[idx] = val
}

fn tasks_get_u64(xs: &[u64], idx: usize) -> u64 requires idx < xs.len {
  xs[idx]
}

fn tasks_set_u64(xs: &mut [u64], idx: usize, val: u64) requires idx < xs.len {
  xs[idx] = val
}

fn tasks_get_i64(xs: &[i64], idx: usize) -> i64 requires idx < xs.len {
  xs[idx]
}

fn tasks_set_i64(xs: &mut [i64], idx: usize, val: i64) requires idx < xs.len {
  xs[idx] = val
}

fn tasks_get_u8(xs: &[u8], idx: usize) -> u8 requires idx < xs.len {
  xs[idx]
}

fn tasks_set_u8(xs: &mut [u8], idx: usize, val: u8) requires idx < xs.len {
  xs[idx] = val
}

fn tasks_copy_usize(src: &[usize], dst: &mut [usize], n: usize)
  requires n <= src.len && n <= dst.len
{
  for i in 0..n {
    if i < src.len && i < dst.len {
      dst[i] = src[i]
    }
  }
}

fn tasks_copy_i64(src: &[i64], dst: &mut [i64], n: usize)
  requires n <= src.len && n <= dst.len
{
  for i in 0..n {
    if i < src.len && i < dst.len {
      dst[i] = src[i]
    }
  }
}

fn tasks_copy_u8(src: &[u8], dst: &mut [u8], n: usize)
  requires n <= src.len && n <= dst.len
{
  for i in 0..n {
    if i < src.len && i < dst.len {
      dst[i] = src[i]
    }
  }
}

fn clamp_deadline_nonneg(deadline_ns: i64) -> i64 {
  if deadline_ns < 0 { 0 } else { deadline_ns }
}

fn is_power_of_two(x: usize) -> bool {
  x > 0 && (x & (x - 1)) == 0
}

// ============================================================================
// Part 1: TaskScope deadlines & cancellation
// ============================================================================

pub struct TaskScope {
  pub id: u64,
  pub parent_id: u64,
  pub deadline_ns: i64,
  pub cancelled: bool,
}

// Saturating `now_ns + timeout_ns` clamped to [0, TASK_DEADLINE_NONE].
pub fn scope_deadline_for_timeout(now_ns: i64, timeout_ns: i64) -> i64 {
  let base = clamp_deadline_nonneg(now_ns)
  let dur = clamp_deadline_nonneg(timeout_ns)
  if dur >= TASK_DEADLINE_NONE - base {
    return TASK_DEADLINE_NONE
  }
  base + dur
}

pub fn scope_new(deadline_ns: i64) -> TaskScope {
  TaskScope(1u64, TASK_NO_SCOPE_ID, clamp_deadline_nonneg(deadline_ns), false)
}

pub fn scope_new_with_id(id: u64, deadline_ns: i64) -> TaskScope {
  TaskScope(id, TASK_NO_SCOPE_ID, clamp_deadline_nonneg(deadline_ns), false)
}

pub fn scope_unbounded() -> TaskScope {
  TaskScope(1u64, TASK_NO_SCOPE_ID, TASK_DEADLINE_NONE, false)
}

// Spawn a child scope whose deadline is monotonically clamped to
// min(parent.deadline_ns, child_deadline_ns) and inherits parent cancellation.
pub fn scope_child(parent: &TaskScope, child_deadline_ns: i64) -> TaskScope {
  let p_dl = clamp_deadline_nonneg(parent.deadline_ns)
  let c_dl = clamp_deadline_nonneg(child_deadline_ns)
  let eff_dl = if c_dl < p_dl { c_dl } else { p_dl }
  let child_id = if parent.id == 18446744073709551615u64 {
    parent.id
  } else {
    parent.id + 1u64
  }
  TaskScope(child_id, parent.id, eff_dl, parent.cancelled)
}

pub fn scope_deadline(scope: &TaskScope) -> i64 {
  clamp_deadline_nonneg(scope.deadline_ns)
}

pub fn scope_cancelled(scope: &TaskScope) -> bool {
  scope.cancelled
}

pub fn scope_expired(scope: &TaskScope, now_ns: i64) -> bool {
  now_ns >= clamp_deadline_nonneg(scope.deadline_ns)
}

// Remaining usable budget in nanoseconds (>= 0).
// Returns 0 when cancelled or expired at `now_ns`.
pub fn scope_remaining(scope: &TaskScope, now_ns: i64) -> i64 {
  let dl = clamp_deadline_nonneg(scope.deadline_ns)
  if scope.cancelled || now_ns >= dl || dl == 0 {
    return 0
  }
  let eff_now = if now_ns < 0 { 0 } else { now_ns }
  dl - eff_now
}

pub fn scope_active(scope: &TaskScope, now_ns: i64) -> bool {
  !scope.cancelled && !scope_expired(scope, now_ns)
}

pub fn scope_cancel(scope: &mut TaskScope) {
  scope.cancelled = true
}

// ============================================================================
// Part 1b: ScopeTree for live cascading parent->child cancellation
// ============================================================================

pub struct ScopeTree {
  pub parent_idx: tensor<usize>[0],
  pub deadline_ns: tensor<i64>[0],
  pub cancelled: tensor<u8>[0],
  pub n: usize,
  pub cap: usize,
  pub last_err: i64,
}

pub fn scope_tree_new() -> ScopeTree {
  let cap: usize = 32
  ScopeTree(
    tensor<usize>[cap](TASK_NO_PARENT),
    tensor<i64>[cap](0),
    tensor<u8>[cap](TASK_SCOPE_LIVE),
    0,
    cap,
    TASK_OK,
  )
}

fn scope_tree_reserve(tree: &mut ScopeTree, need: usize) {
  if need <= tree.cap {
    return
  }
  let mut ncap = if tree.cap < 32 { 32 } else { tree.cap }
  while ncap < need {
    ncap = ncap * 2
  }
  let mut np = tensor<usize>[ncap](TASK_NO_PARENT)
  let mut nd = tensor<i64>[ncap](0)
  let mut nc = tensor<u8>[ncap](TASK_SCOPE_LIVE)
  let n = tree.n
  if n <= tree.parent_idx.len && n <= np.len {
    tasks_copy_usize(tree.parent_idx.as_flat(), np.as_flat_mut(), n)
  }
  if n <= tree.deadline_ns.len && n <= nd.len {
    tasks_copy_i64(tree.deadline_ns.as_flat(), nd.as_flat_mut(), n)
  }
  if n <= tree.cancelled.len && n <= nc.len {
    tasks_copy_u8(tree.cancelled.as_flat(), nc.as_flat_mut(), n)
  }
  tree.parent_idx = np
  tree.deadline_ns = nd
  tree.cancelled = nc
  tree.cap = ncap
}

pub fn scope_tree_root(tree: &mut ScopeTree, deadline_ns: i64) -> usize {
  scope_tree_reserve(tree, tree.n + 1)
  let idx = tree.n
  let dl = clamp_deadline_nonneg(deadline_ns)
  if idx < tree.parent_idx.len && idx < tree.deadline_ns.len && idx < tree.cancelled.len {
    tasks_set_usize(tree.parent_idx.as_flat_mut(), idx, TASK_NO_PARENT)
    tasks_set_i64(tree.deadline_ns.as_flat_mut(), idx, dl)
    tasks_set_u8(tree.cancelled.as_flat_mut(), idx, TASK_SCOPE_LIVE)
  }
  tree.n = idx + 1
  tree.last_err = TASK_OK
  idx
}

// Create a child scope in `tree`. Returns child index (>= 0) or TASK_ERR_INVALID_SCOPE.
// Deadline is monotonically clamped to min(parent.deadline_ns, child_deadline_ns),
// and cancellation state is inherited immediately if parent is already cancelled.
pub fn scope_tree_child(tree: &mut ScopeTree, parent: usize, child_deadline_ns: i64) -> i64 {
  if parent >= tree.n {
    tree.last_err = TASK_ERR_INVALID_SCOPE
    return TASK_ERR_INVALID_SCOPE
  }
  if parent >= tree.deadline_ns.len || parent >= tree.cancelled.len {
    tree.last_err = TASK_ERR_INVALID_SCOPE
    return TASK_ERR_INVALID_SCOPE
  }
  let p_dl = clamp_deadline_nonneg(tasks_get_i64(tree.deadline_ns.as_flat(), parent))
  let c_dl = clamp_deadline_nonneg(child_deadline_ns)
  let eff_dl = if c_dl < p_dl { c_dl } else { p_dl }
  let p_cancelled = tasks_get_u8(tree.cancelled.as_flat(), parent)

  scope_tree_reserve(tree, tree.n + 1)
  let idx = tree.n
  if idx < tree.parent_idx.len && idx < tree.deadline_ns.len && idx < tree.cancelled.len {
    tasks_set_usize(tree.parent_idx.as_flat_mut(), idx, parent)
    tasks_set_i64(tree.deadline_ns.as_flat_mut(), idx, eff_dl)
    tasks_set_u8(tree.cancelled.as_flat_mut(), idx, p_cancelled)
  }
  tree.n = idx + 1
  tree.last_err = TASK_OK
  idx as i64
}

pub fn scope_tree_count(tree: &ScopeTree) -> usize {
  tree.n
}

pub fn scope_tree_deadline(tree: &ScopeTree, id: usize) -> i64 {
  if id >= tree.n || id >= tree.deadline_ns.len {
    return 0
  }
  clamp_deadline_nonneg(tasks_get_i64(tree.deadline_ns.as_flat(), id))
}

pub fn scope_tree_cancelled(tree: &ScopeTree, id: usize) -> bool {
  if id >= tree.n || id >= tree.cancelled.len {
    return true
  }
  tasks_get_u8(tree.cancelled.as_flat(), id) != TASK_SCOPE_LIVE
}

pub fn scope_tree_expired(tree: &ScopeTree, id: usize, now_ns: i64) -> bool {
  if id >= tree.n || id >= tree.deadline_ns.len {
    return true
  }
  now_ns >= clamp_deadline_nonneg(tasks_get_i64(tree.deadline_ns.as_flat(), id))
}

pub fn scope_tree_remaining(tree: &ScopeTree, id: usize, now_ns: i64) -> i64 {
  if id >= tree.n || id >= tree.deadline_ns.len || id >= tree.cancelled.len {
    return 0
  }
  let dl = clamp_deadline_nonneg(tasks_get_i64(tree.deadline_ns.as_flat(), id))
  let is_canc = tasks_get_u8(tree.cancelled.as_flat(), id) != TASK_SCOPE_LIVE
  if is_canc || now_ns >= dl || dl == 0 {
    return 0
  }
  let eff_now = if now_ns < 0 { 0 } else { now_ns }
  dl - eff_now
}

pub fn scope_tree_active(tree: &ScopeTree, id: usize, now_ns: i64) -> bool {
  !scope_tree_cancelled(tree, id) && !scope_tree_expired(tree, id, now_ns)
}

// Iteratively cancel `id` and propagate cancellation downward to every descendant.
// Siblings and ancestors are never modified. Returns count of newly cancelled scopes,
// or TASK_ERR_INVALID_SCOPE if `id` is out of range.
pub fn scope_tree_cancel(tree: &mut ScopeTree, id: usize) -> i64 {
  if id >= tree.n {
    tree.last_err = TASK_ERR_INVALID_SCOPE
    return TASK_ERR_INVALID_SCOPE
  }
  let n = tree.n
  let mut queue = tensor<usize>[n](0)
  let mut qh: usize = 0
  let mut qt: usize = 0
  if qt < queue.len {
    tasks_set_usize(queue.as_flat_mut(), qt, id)
    qt += 1
  }
  let mut newly_cancelled: i64 = 0

  while qh < qt {
    let cur = if qh < queue.len {
      tasks_get_usize(queue.as_flat(), qh)
    } else {
      break
    }
    qh += 1

    if cur < tree.cancelled.len {
      let prev = tasks_get_u8(tree.cancelled.as_flat(), cur)
      if prev == TASK_SCOPE_LIVE {
        tasks_set_u8(tree.cancelled.as_flat_mut(), cur, TASK_SCOPE_CANCELLED)
        newly_cancelled += 1
      }
    }

    for i in 0..n {
      if i < tree.parent_idx.len && i < tree.cancelled.len {
        let p = tasks_get_usize(tree.parent_idx.as_flat(), i)
        let st = tasks_get_u8(tree.cancelled.as_flat(), i)
        if p == cur && st == TASK_SCOPE_LIVE && qt < queue.len {
          tasks_set_usize(queue.as_flat_mut(), qt, i)
          qt += 1
        }
      }
    }
  }
  tree.last_err = TASK_OK
  newly_cancelled
}

pub fn scope_tree_snapshot(tree: &ScopeTree, id: usize) -> TaskScope {
  if id >= tree.n || id >= tree.parent_idx.len || id >= tree.deadline_ns.len || id >= tree.cancelled.len {
    return TaskScope(TASK_NO_SCOPE_ID, TASK_NO_SCOPE_ID, 0, true)
  }
  let p = tasks_get_usize(tree.parent_idx.as_flat(), id)
  let pid = if p == TASK_NO_PARENT { TASK_NO_SCOPE_ID } else { (p + 1) as u64 }
  let dl = clamp_deadline_nonneg(tasks_get_i64(tree.deadline_ns.as_flat(), id))
  let canc = tasks_get_u8(tree.cancelled.as_flat(), id) != TASK_SCOPE_LIVE
  TaskScope((id + 1) as u64, pid, dl, canc)
}

// ============================================================================
// Part 2: Wake-one per-worker bounded SPSC ring dispatcher
// ============================================================================

pub struct DispatchResult {
  pub ok: bool,
  pub err: i64,
  pub target_worker: i64,
  pub woke: bool,
  pub queue_depth: usize,
}

pub struct PopResult {
  pub ok: bool,
  pub err: i64,
  pub job_id: u64,
  pub payload: u64,
  pub deadline_ns: i64,
  pub scope_id: u64,
}

pub struct WorkerPool {
  pub num_workers: usize,
  pub ring_cap: usize,
  pub ring_mask: usize,
  pub total_slots: usize,
  pub policy: i64,
  pub rr_cursor: usize,
  pub total_queued: usize,
  pub shutting_down: bool,
  pub last_err: i64,
  pub dispatches_total: u64,
  pub wakes_issued: u64,
  pub wakes_coalesced: u64,
  pub wake_all_baseline: u64,
  pub rejected_full: u64,
  pub rejected_shutdown: u64,
  pub rejected_expired: u64,
  pub rejected_cancelled: u64,
  pub jobs_completed: u64,
  pub q_head: tensor<usize>[0],
  pub q_tail: tensor<usize>[0],
  pub q_len: tensor<usize>[0],
  pub worker_parked: tensor<u8>[0],
  pub worker_wake_count: tensor<u64>[0],
  pub worker_run_count: tensor<u64>[0],
  pub slot_job_id: tensor<u64>[0],
  pub slot_payload: tensor<u64>[0],
  pub slot_deadline_ns: tensor<i64>[0],
  pub slot_scope_id: tensor<u64>[0],
}

fn dispatch_err(err: i64) -> DispatchResult {
  DispatchResult(false, err, -1, false, 0)
}

fn pop_err(err: i64) -> PopResult {
  PopResult(false, err, 0u64, 0u64, 0, TASK_NO_SCOPE_ID)
}

// Construct a wake-one pool with `num_workers` private bounded SPSC rings of
// power-of-two capacity `ring_cap`. All workers start parked (awaiting wake-one).
// Fails closed by setting `last_err` if arguments are invalid or exceed limits.
pub fn pool_new(num_workers: usize, ring_cap: usize, policy: i64) -> WorkerPool {
  let mut err = TASK_OK
  if num_workers == 0 || num_workers > TASK_MAX_WORKERS {
    err = TASK_ERR_INVALID_WORKER
  } else if ring_cap == 0 || ring_cap > TASK_MAX_RING_CAP || !is_power_of_two(ring_cap) {
    err = TASK_ERR_INVALID_CAPACITY
  } else if num_workers > TASK_MAX_TOTAL_SLOTS / ring_cap {
    err = TASK_ERR_CAPACITY_LIMIT
  } else if policy != TASK_POLICY_ROUND_ROBIN && policy != TASK_POLICY_LEAST_LOADED {
    err = TASK_ERR_INVALID_POLICY
  }

  let nw = if err == TASK_OK { num_workers } else { 0 }
  let rc = if err == TASK_OK { ring_cap } else { 0 }
  let mask = if err == TASK_OK { ring_cap - 1 } else { 0 }
  let total = if err == TASK_OK { num_workers * ring_cap } else { 0 }
  let w_alloc = if err == TASK_OK { num_workers } else { 1 }
  let s_alloc = if err == TASK_OK { total } else { 1 }

  WorkerPool(
    nw,
    rc,
    mask,
    total,
    policy,
    0,
    0,
    false,
    err,
    0u64,
    0u64,
    0u64,
    0u64,
    0u64,
    0u64,
    0u64,
    0u64,
    0u64,
    tensor<usize>[w_alloc](0),
    tensor<usize>[w_alloc](0),
    tensor<usize>[w_alloc](0),
    tensor<u8>[w_alloc](TASK_WORKER_PARKED),
    tensor<u64>[w_alloc](0u64),
    tensor<u64>[w_alloc](0u64),
    tensor<u64>[s_alloc](0u64),
    tensor<u64>[s_alloc](0u64),
    tensor<i64>[s_alloc](0),
    tensor<u64>[s_alloc](TASK_NO_SCOPE_ID),
  )
}

pub fn pool_set_policy(pool: &mut WorkerPool, policy: i64) -> i64 {
  if pool.last_err != TASK_OK {
    return pool.last_err
  }
  if policy != TASK_POLICY_ROUND_ROBIN && policy != TASK_POLICY_LEAST_LOADED {
    return TASK_ERR_INVALID_POLICY
  }
  pool.policy = policy
  TASK_OK
}

fn pool_select_worker(pool: &WorkerPool) -> i64 {
  let nw = pool.num_workers
  let rcap = pool.ring_cap
  if nw == 0 || rcap == 0 {
    return -1
  }
  let start = if pool.rr_cursor < nw { pool.rr_cursor } else { 0 }

  if pool.policy == TASK_POLICY_ROUND_ROBIN {
    for step in 0..nw {
      let w = (start + step) % nw
      if w < pool.q_len.len {
        let depth = tasks_get_usize(pool.q_len.as_flat(), w)
        if depth < rcap {
          return w as i64
        }
      }
    }
    return -1
  }

  // Least-loaded routing with deterministic round-robin tie-breaking from `start`.
  let mut best_w: i64 = -1
  let mut best_depth: usize = rcap
  for step in 0..nw {
    let w = (start + step) % nw
    if w < pool.q_len.len {
      let depth = tasks_get_usize(pool.q_len.as_flat(), w)
      if depth < best_depth {
        best_depth = depth
        best_w = w as i64
      }
    }
  }
  best_w
}

// Submit directly into worker `worker_id`'s private bounded ring.
// Issues at most 1 wake signal strictly targeting `worker_id` (zero broadcast).
pub fn pool_submit_to(
  pool: &mut WorkerPool,
  worker_id: usize,
  job_id: u64,
  payload: u64,
  deadline_ns: i64,
  scope_id: u64,
) -> DispatchResult {
  if pool.last_err != TASK_OK {
    return dispatch_err(pool.last_err)
  }
  if pool.shutting_down {
    pool.rejected_shutdown = pool.rejected_shutdown + 1u64
    return dispatch_err(TASK_ERR_SHUTDOWN)
  }
  if worker_id >= pool.num_workers {
    return dispatch_err(TASK_ERR_INVALID_WORKER)
  }
  if worker_id >= pool.q_len.len || worker_id >= pool.q_tail.len || worker_id >= pool.worker_parked.len || worker_id >= pool.worker_wake_count.len {
    return dispatch_err(TASK_ERR_INVALID_WORKER)
  }

  let depth = tasks_get_usize(pool.q_len.as_flat(), worker_id)
  if depth >= pool.ring_cap {
    pool.rejected_full = pool.rejected_full + 1u64
    return dispatch_err(TASK_ERR_QUEUE_FULL)
  }

  let tail = tasks_get_usize(pool.q_tail.as_flat(), worker_id)
  let slot_off = tail & pool.ring_mask
  let slot = worker_id * pool.ring_cap + slot_off
  if slot >= pool.slot_job_id.len || slot >= pool.slot_payload.len || slot >= pool.slot_deadline_ns.len || slot >= pool.slot_scope_id.len {
    return dispatch_err(TASK_ERR_INVALID_CAPACITY)
  }

  tasks_set_u64(pool.slot_job_id.as_flat_mut(), slot, job_id)
  tasks_set_u64(pool.slot_payload.as_flat_mut(), slot, payload)
  tasks_set_i64(pool.slot_deadline_ns.as_flat_mut(), slot, clamp_deadline_nonneg(deadline_ns))
  tasks_set_u64(pool.slot_scope_id.as_flat_mut(), slot, scope_id)

  let next_tail = (tail + 1) & pool.ring_mask
  tasks_set_usize(pool.q_tail.as_flat_mut(), worker_id, next_tail)
  let new_depth = depth + 1
  tasks_set_usize(pool.q_len.as_flat_mut(), worker_id, new_depth)
  pool.total_queued = pool.total_queued + 1
  pool.dispatches_total = pool.dispatches_total + 1u64
  pool.wake_all_baseline = pool.wake_all_baseline + (pool.num_workers as u64)

  // Wake-one targeted signaling: only wake `worker_id` if currently parked.
  let is_parked = tasks_get_u8(pool.worker_parked.as_flat(), worker_id) == TASK_WORKER_PARKED
  let mut woke = false
  if is_parked {
    tasks_set_u8(pool.worker_parked.as_flat_mut(), worker_id, TASK_WORKER_AWAKE)
    let wc = tasks_get_u64(pool.worker_wake_count.as_flat(), worker_id)
    tasks_set_u64(pool.worker_wake_count.as_flat_mut(), worker_id, wc + 1u64)
    pool.wakes_issued = pool.wakes_issued + 1u64
    woke = true
  } else {
    pool.wakes_coalesced = pool.wakes_coalesced + 1u64
  }

  DispatchResult(true, TASK_OK, worker_id as i64, woke, new_depth)
}

// Route a job according to `pool.policy` (round-robin or least-loaded).
// Fails closed with TASK_ERR_QUEUE_FULL when every worker ring is full.
pub fn pool_submit(
  pool: &mut WorkerPool,
  job_id: u64,
  payload: u64,
  deadline_ns: i64,
  scope_id: u64,
) -> DispatchResult {
  if pool.last_err != TASK_OK {
    return dispatch_err(pool.last_err)
  }
  if pool.shutting_down {
    pool.rejected_shutdown = pool.rejected_shutdown + 1u64
    return dispatch_err(TASK_ERR_SHUTDOWN)
  }
  let target = pool_select_worker(pool)
  if target < 0 {
    pool.rejected_full = pool.rejected_full + 1u64
    return dispatch_err(TASK_ERR_QUEUE_FULL)
  }
  let w = target as usize
  let res = pool_submit_to(pool, w, job_id, payload, deadline_ns, scope_id)
  if res.ok && pool.num_workers > 0 {
    pool.rr_cursor = (w + 1) % pool.num_workers
  }
  res
}

// Submit a job bound to a TaskScope; rejects cancelled or expired scopes fail-closed.
pub fn pool_submit_scoped(
  pool: &mut WorkerPool,
  scope: &TaskScope,
  now_ns: i64,
  job_id: u64,
  payload: u64,
) -> DispatchResult {
  if pool.last_err != TASK_OK {
    return dispatch_err(pool.last_err)
  }
  if pool.shutting_down {
    pool.rejected_shutdown = pool.rejected_shutdown + 1u64
    return dispatch_err(TASK_ERR_SHUTDOWN)
  }
  if scope_cancelled(scope) {
    pool.rejected_cancelled = pool.rejected_cancelled + 1u64
    return dispatch_err(TASK_ERR_CANCELLED)
  }
  if scope_expired(scope, now_ns) {
    pool.rejected_expired = pool.rejected_expired + 1u64
    return dispatch_err(TASK_ERR_DEADLINE_EXPIRED)
  }
  pool_submit(pool, job_id, payload, scope_deadline(scope), scope.id)
}

// Pop the oldest queued job from worker `worker_id`'s private ring.
// Automatically parks the worker when its queue is observed empty.
pub fn pool_pop(pool: &mut WorkerPool, worker_id: usize) -> PopResult {
  if pool.last_err != TASK_OK {
    return pop_err(pool.last_err)
  }
  if worker_id >= pool.num_workers {
    return pop_err(TASK_ERR_INVALID_WORKER)
  }
  if worker_id >= pool.q_len.len || worker_id >= pool.q_head.len || worker_id >= pool.worker_parked.len || worker_id >= pool.worker_run_count.len {
    return pop_err(TASK_ERR_INVALID_WORKER)
  }

  let depth = tasks_get_usize(pool.q_len.as_flat(), worker_id)
  if depth == 0 {
    tasks_set_u8(pool.worker_parked.as_flat_mut(), worker_id, TASK_WORKER_PARKED)
    return pop_err(TASK_ERR_QUEUE_EMPTY)
  }

  let head = tasks_get_usize(pool.q_head.as_flat(), worker_id)
  let slot_off = head & pool.ring_mask
  let slot = worker_id * pool.ring_cap + slot_off
  if slot >= pool.slot_job_id.len || slot >= pool.slot_payload.len || slot >= pool.slot_deadline_ns.len || slot >= pool.slot_scope_id.len {
    return pop_err(TASK_ERR_INVALID_CAPACITY)
  }

  let job_id = tasks_get_u64(pool.slot_job_id.as_flat(), slot)
  let payload = tasks_get_u64(pool.slot_payload.as_flat(), slot)
  let deadline_ns = tasks_get_i64(pool.slot_deadline_ns.as_flat(), slot)
  let scope_id = tasks_get_u64(pool.slot_scope_id.as_flat(), slot)

  let next_head = (head + 1) & pool.ring_mask
  tasks_set_usize(pool.q_head.as_flat_mut(), worker_id, next_head)
  tasks_set_usize(pool.q_len.as_flat_mut(), worker_id, depth - 1)
  if pool.total_queued > 0 {
    pool.total_queued = pool.total_queued - 1
  }
  let rc = tasks_get_u64(pool.worker_run_count.as_flat(), worker_id)
  tasks_set_u64(pool.worker_run_count.as_flat_mut(), worker_id, rc + 1u64)
  pool.jobs_completed = pool.jobs_completed + 1u64

  PopResult(true, TASK_OK, job_id, payload, deadline_ns, scope_id)
}

// Park `worker_id` only if its ring is empty (prevents lost wakeups).
pub fn pool_worker_park(pool: &mut WorkerPool, worker_id: usize) -> bool {
  if pool.last_err != TASK_OK || worker_id >= pool.num_workers {
    return false
  }
  if worker_id >= pool.q_len.len || worker_id >= pool.worker_parked.len {
    return false
  }
  if tasks_get_usize(pool.q_len.as_flat(), worker_id) != 0 {
    return false
  }
  tasks_set_u8(pool.worker_parked.as_flat_mut(), worker_id, TASK_WORKER_PARKED)
  true
}

pub fn pool_worker_is_parked(pool: &WorkerPool, worker_id: usize) -> bool {
  if worker_id >= pool.num_workers || worker_id >= pool.worker_parked.len {
    return false
  }
  tasks_get_u8(pool.worker_parked.as_flat(), worker_id) == TASK_WORKER_PARKED
}

pub fn pool_worker_depth(pool: &WorkerPool, worker_id: usize) -> usize {
  if worker_id >= pool.num_workers || worker_id >= pool.q_len.len {
    return 0
  }
  tasks_get_usize(pool.q_len.as_flat(), worker_id)
}

pub fn pool_worker_wakes(pool: &WorkerPool, worker_id: usize) -> u64 {
  if worker_id >= pool.num_workers || worker_id >= pool.worker_wake_count.len {
    return 0u64
  }
  tasks_get_u64(pool.worker_wake_count.as_flat(), worker_id)
}

pub fn pool_worker_runs(pool: &WorkerPool, worker_id: usize) -> u64 {
  if worker_id >= pool.num_workers || worker_id >= pool.worker_run_count.len {
    return 0u64
  }
  tasks_get_u64(pool.worker_run_count.as_flat(), worker_id)
}

pub fn pool_is_job_expired(item: &PopResult, now_ns: i64) -> bool {
  if !item.ok {
    return false
  }
  now_ns >= clamp_deadline_nonneg(item.deadline_ns)
}

pub fn pool_shutdown(pool: &mut WorkerPool) {
  pool.shutting_down = true
}

pub fn pool_is_shutdown(pool: &WorkerPool) -> bool {
  pool.shutting_down
}

pub fn pool_is_drained(pool: &WorkerPool) -> bool {
  pool.shutting_down && pool.total_queued == 0
}

pub fn pool_drain_worker(pool: &mut WorkerPool, worker_id: usize) -> usize {
  if pool.last_err != TASK_OK || worker_id >= pool.num_workers {
    return 0
  }
  let mut drained: usize = 0
  while true {
    let r = pool_pop(pool, worker_id)
    if !r.ok {
      break
    }
    drained += 1
  }
  drained
}

pub fn pool_drain_all(pool: &mut WorkerPool) -> usize {
  if pool.last_err != TASK_OK {
    return 0
  }
  let mut total: usize = 0
  let nw = pool.num_workers
  for w in 0..nw {
    total += pool_drain_worker(pool, w)
  }
  total
}

// ============================================================================
// Telemetry & wake-one proof counters
// ============================================================================

pub fn pool_wakes_issued(pool: &WorkerPool) -> u64 {
  pool.wakes_issued
}

pub fn pool_wakes_coalesced(pool: &WorkerPool) -> u64 {
  pool.wakes_coalesced
}

pub fn pool_wake_all_baseline(pool: &WorkerPool) -> u64 {
  pool.wake_all_baseline
}

pub fn pool_dispatches_total(pool: &WorkerPool) -> u64 {
  pool.dispatches_total
}

pub fn pool_jobs_completed(pool: &WorkerPool) -> u64 {
  pool.jobs_completed
}

pub fn pool_rejected_full(pool: &WorkerPool) -> u64 {
  pool.rejected_full
}

pub fn pool_rejected_shutdown(pool: &WorkerPool) -> u64 {
  pool.rejected_shutdown
}

pub fn pool_rejected_expired(pool: &WorkerPool) -> u64 {
  pool.rejected_expired
}

pub fn pool_rejected_cancelled(pool: &WorkerPool) -> u64 {
  pool.rejected_cancelled
}

pub fn pool_total_queued(pool: &WorkerPool) -> usize {
  pool.total_queued
}

pub fn pool_last_error(pool: &WorkerPool) -> i64 {
  pool.last_err
}

pub fn pool_avg_wakes_per_dispatch(pool: &WorkerPool) -> f64 {
  if pool.dispatches_total == 0u64 {
    return 0.0
  }
  (pool.wakes_issued as f64) / (pool.dispatches_total as f64)
}

pub fn pool_wake_amplification_saved(pool: &WorkerPool) -> f64 {
  if pool.wakes_issued == 0u64 {
    return 0.0
  }
  (pool.wake_all_baseline as f64) / (pool.wakes_issued as f64)
}
