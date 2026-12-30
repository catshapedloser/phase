// std/core/par_abi.ph: the threads behind `par for` and `par reduce` in Linux programs, in Phase.
//
// phasec links this file into every Linux program that has a parallel loop, and points the calls
// to phase_par_for, phase_par_for_ranges and phase_par_reduce_* here (see PHASE_POOL_CALLS in
// crates/phase-codegen/src/lib.rs). A loop is cut into the same chunks as in runtime/phase_rt.c,
// and a reduce adds them up in the same order, so the bits are the same. macOS uses GCD instead.
//
// This file ends up in programs that have names of their own. phasec keeps all of ours out of their
// way except `__wrap_`. The other way round, a C function that is called from here is looked up by
// its name, and a program may have its own `open`. So only the names that the threads in
// phase_rt.c or Linux threads as such need are used, and PHASE_POOL_NEW_NAMES in lib.rs lists the
// ones that phase_rt.c does without: a program that has one of those keeps the threads in C.
//
// How it works:
//  - A loop is handed out in batches of chunks. MU, one lock, guards everything the threads share:
//    which batch is next, how many are finished, which loop it is.
//  - The loop is over when every batch is finished. A thread that took none is not waited for, and
//    because it took none it never looks at the loop, however late it wakes up.
//  - Idle threads watch the WAKE semaphore for a moment and then sleep on it.
//  - The thread that starts a loop holds CALLER until the loop is over. If CALLER is taken, by a
//    loop around this one or by another thread, the loop simply runs right here.
//  - Tiny loops run on the calling thread alone, and so do loops that lost time by sharing because
//    the machine is busy. That only decides who runs the chunks, never what the chunks are.

extern "C" {
  fn pthread_create(thread: *mut u64, attr: *u8, start: *u8, arg: *mut u8) -> i32;
  fn pthread_detach(thread: u64) -> i32;
  fn pthread_mutex_lock(m: *mut u8) -> i32;
  fn pthread_mutex_trylock(m: *mut u8) -> i32;
  fn pthread_mutex_unlock(m: *mut u8) -> i32;
  fn sem_init(s: *mut u8, shared: i32, value: u32) -> i32;
  fn sem_post(s: *mut u8) -> i32;
  fn sem_wait(s: *mut u8) -> i32;
  fn sem_trywait(s: *mut u8) -> i32;
  fn clock_gettime(clk_id: i32, tp: *mut i64) -> i32;
  fn sysconf(name: i32) -> i64;
  fn getenv(name: *u8) -> *u8;
  fn strtol(s: *u8, end: *mut u8, base: i32) -> i64;
  fn malloc(n: usize) -> *mut u8;
  fn free(p: *mut u8);
  fn pthread_atfork(before: *u8, parent: *u8, child: *u8) -> i32;
  // Made by phasec next to this file (PHASE_POOL_GLUE): zeroed memory for the pool, a mark that each
  // thread has for itself, Linux itself without a C function in between (below 0: it failed), and
  // calls through the plain function pointers that compiled loops pass in.
  fn phase_pool_memory() -> *mut u8;
  fn phase_pool_busy() -> i32;
  fn phase_pool_set_busy(yes: i32);
  fn phase_pool_open(path: *u8) -> i64;
  fn phase_pool_read(fd: i64, buf: *mut u8, n: usize) -> i64;
  fn phase_pool_close(fd: i64) -> i64;
  fn phase_pool_affinity(mask: *mut u64, size: usize) -> i64;
  fn phase_pool_call_item(f: *u8, ctx: *mut u8, i: usize);
  fn phase_pool_call_range(f: *u8, ctx: *mut u8, chunk: usize, start: usize, end: usize);
  fn phase_pool_call_f64(f: *u8, ctx: *mut u8, start: usize, end: usize) -> f64;
  fn phase_pool_call_f32(f: *u8, ctx: *mut u8, start: usize, end: usize) -> f32;
  fn phase_pool_call_i64(f: *u8, ctx: *mut u8, start: usize, end: usize) -> i64;
  fn phase_pool_join_f64(f: *u8, a: f64, b: f64) -> f64;
  fn phase_pool_join_f32(f: *u8, a: f32, b: f32) -> f32;
  fn phase_pool_join_i64(f: *u8, a: i64, b: i64) -> i64;
  fn phase_pool_no_callback();
}

const MAX_THREADS: usize = 64usize

// Where things are in the pool's memory (POOL_BYTES in PHASE_POOL_GLUE). A lock that is all zeros
// is an open lock on Linux.
const CALLER: usize = 0usize     // lock: held by the thread that started the running loop
const MU: usize = 128usize       // lock: guards the block from NEXT to ONLINE
const WAKE: usize = 256usize     // semaphore: one count for each worker that should come and look
const DONE: usize = 384usize     // semaphore: the last batch is finished
const NEXT: usize = 512usize     // next batch to take
const BATCHES: usize = 520usize
const LEFT: usize = 528usize     // batches that are not finished
const WAITING: usize = 536usize  // the caller waits on DONE
const POSTED: usize = 544usize   // counts given to WAKE that no worker has taken yet
const ASLEEP: usize = 552usize   // workers that went to sleep
const WORK_NS: usize = 560usize  // CPU time the workers spent on this loop
const JOB: usize = 568usize      // address of the running loop's Job
const TAKEN: usize = 576usize    // items handed out so far, for PHASE_PAR_DYN
const ONLINE: usize = 584usize   // CPUs of the machine, asked once: Linux opens a file each time
// Guarded by CALLER:
const USABLE: usize = 640usize   // CPUs this program may use, 0 before the first loop
const STARTED: usize = 648usize  // the workers have been started
const WORKERS: usize = 656usize
const WATCH_NS: usize = 664usize // how long an idle worker watches before it sleeps (set before they start)
const WOKE: usize = 672usize     // the loop before had to wake somebody
const FORKS: usize = 680usize    // after_fork is set up
const SEEN: usize = 1024usize    // SEEN_LOOPS times name, last cost, cost before that, owed, resting
const SEEN_BYTES: usize = 40usize
const SEEN_LOOPS: usize = 64usize

const IDLE_WATCH_NS: u64 = 100000u64
const CALLER_WATCH_NS: u64 = 200000u64
const TINY_NS: u64 = 5000u64      // less work than this is over before a second thread could help
const WAKING_NS: u64 = 50000u64   // about what waking a thread takes
const OWED_MAX_NS: u64 = 4000000u64
const ALONE_FOR: u64 = 4u64

const CLOCK_WALL: i32 = 1i32   // CLOCK_MONOTONIC
const CLOCK_THREAD: i32 = 3i32 // CLOCK_THREAD_CPUTIME_ID: stands still while the thread is off its CPU

const ITEMS: usize = 0usize
const RANGES: usize = 1usize
const STEAL: usize = 2usize
const SUM_F64: usize = 3usize
const SUM_F32: usize = 4usize
const SUM_I64: usize = 5usize

struct Job {
  kind: usize,
  total: usize,
  chunks: usize,
  batch: usize,
  grain: usize,
  f: *u8,
  ctx: *mut u8,
  out: usize,
}

struct Cost {
  work: u64,
  wall: u64,
}

fn get(at: usize) -> usize {
  unsafe { *(at as *usize) }
}

fn put(at: usize, v: usize) {
  unsafe { *(at as *mut usize) = v }
}

fn lock(m: usize) {
  // MU is held for a few instructions only, so try a little before going to sleep.
  let mut tries = 0usize
  while tries < 100usize {
    if pthread_mutex_trylock(m as *mut u8) == 0i32 {
      return
    }
    tries += 1usize
  }
  let _ = pthread_mutex_lock(m as *mut u8)
}

fn unlock(m: usize) {
  let _ = pthread_mutex_unlock(m as *mut u8)
}

fn clock_ns(clock: i32) -> u64 {
  let mut t: [i64; 2] = [0i64; 2]
  let _ = clock_gettime(clock, &mut t[0] as *mut i64)
  (t[0] as u64) * 1000000000u64 + (t[1] as u64)
}

fn less(a: usize, b: usize) -> usize {
  if a < b { a } else { b }
}

// ---------------------------------------------------------------------------
// How many threads
// ---------------------------------------------------------------------------

fn online_cpus(s: usize) -> usize {
  lock(s + MU)
  let mut n = get(s + ONLINE)
  if n == 0usize {
    let asked = sysconf(84i32) // _SC_NPROCESSORS_ONLN
    n = if asked < 1i64 { 1usize } else { less(asked as usize, 256usize) }
    put(s + ONLINE, n)
  }
  unlock(s + MU)
  n
}

// PHASE_THREADS if it is set to 1 or more, otherwise n. Never more than MAX_THREADS.
fn threads_or(n: usize) -> usize {
  let name: [u8; 14] = [80u8, 72u8, 65u8, 83u8, 69u8, 95u8, 84u8, 72u8, 82u8, 69u8, 65u8, 68u8, 83u8, 0u8]
  let v = getenv(&name[0] as *u8)
  if (v as usize) != 0usize {
    let want = strtol(v, 0usize as *mut u8, 10i32)
    if want >= 1i64 {
      return less(want as usize, MAX_THREADS)
    }
  }
  less(n, MAX_THREADS)
}

fn affinity_cpus() -> usize {
  let mut mask: [u64; 128] = [0u64; 128]
  if phase_pool_affinity(&mut mask[0] as *mut u64, 1024usize) < 0i64 {
    return 0usize
  }
  let mut n = 0usize
  for i in 0usize..128usize {
    let mut bits = mask[i]
    while bits != 0u64 {
      bits = bits & (bits - 1u64)
      n += 1usize
    }
  }
  n
}

fn read_small_file(path: &[u8], out: &mut [u8]) -> usize {
  if path.len == 0usize || out.len == 0usize {
    return 0usize
  }
  let fd = phase_pool_open(&path[0] as *u8)
  if fd < 0i64 {
    return 0usize
  }
  let n = phase_pool_read(fd, &mut out[0] as *mut u8, out.len)
  let _ = phase_pool_close(fd)
  if n <= 0i64 { 0usize } else { less(n as usize, out.len) }
}

// Reads a whole number at `at`. 0 if there is none ("max", "-1").
fn number_at(text: &[u8], at: usize) -> usize {
  let mut v = 0usize
  let mut i = at
  while i < text.len {
    let c = text[i]
    if c < 48u8 || c > 57u8 || v > 1000000000000usize {
      break
    }
    v = v * 10usize + ((c - 48u8) as usize)
    i += 1usize
  }
  v
}

fn append(path: &mut [u8], at: usize, more: str) -> usize {
  let mut n = at
  for i in 0usize..more.len() {
    if n < path.len {
      path[n] = str_byte(more, i)
      n += 1usize
    }
  }
  if n < path.len {
    path[n] = 0u8
  }
  n
}

fn whole_cpus(quota: usize, period: usize) -> usize {
  if quota == 0usize || period == 0usize { 0usize } else { (quota - 1usize) / period + 1usize }
}

// The tightest CPU limit on this program's control group or one above it (docker --cpus,
// Kubernetes, systemd CPUQuota), in CPUs rounded up. 0: no limit found.
fn cgroup_cpus() -> usize {
  let mut path: [u8; 1024] = [0u8; 1024]
  let mut text: [u8; 4096] = [0u8; 4096]
  let mut best = 0usize

  // Version 2: the line "0::/some/group", then cpu.max in that folder and every folder above it.
  let _ = append(&mut path, 0usize, "/proc/self/cgroup")
  let got = read_small_file(&path, &mut text)
  let root = append(&mut path, 0usize, "/sys/fs/cgroup")
  let mut end = root
  let mut i = 0usize
  while i + 3usize < got {
    if text[i] == 48u8 && text[i + 1usize] == 58u8 && text[i + 2usize] == 58u8 {
      i += 3usize
      while i < got && end < 900usize {
        if text[i] == 10u8 {
          break
        }
        path[end] = text[i]
        end += 1usize
        i += 1usize
      }
      break
    }
    while i < got && i < 4096usize {
      i += 1usize
      if text[i - 1usize] == 10u8 {
        break
      }
    }
  }
  while true {
    let _ = append(&mut path, end, "/cpu.max")
    let n = read_small_file(&path, &mut text) // "max 100000" or "150000 100000"
    if n < 4096usize {
      text[n] = 0u8
      let mut gap = 0usize
      while gap < n && text[gap] != 32u8 {
        gap += 1usize
      }
      let cpus = whole_cpus(number_at(&text, 0usize), number_at(&text, gap + 1usize))
      if n > 0usize && cpus > 0usize && (best == 0usize || cpus < best) {
        best = cpus
      }
    }
    if end <= root {
      break
    }
    end -= 1usize
    while end > root && path[end] != 47u8 {
      end -= 1usize
    }
  }

  // Version 1, as a container sees it.
  let _ = append(&mut path, root, "/cpu/cpu.cfs_quota_us")
  let q = read_small_file(&path, &mut text)
  let quota = if q > 0usize { number_at(&text, 0usize) } else { 0usize }
  if quota > 0usize {
    let _ = append(&mut path, root, "/cpu/cpu.cfs_period_us")
    let p = read_small_file(&path, &mut text)
    let cpus = if p > 0usize { whole_cpus(quota, number_at(&text, 0usize)) } else { 0usize }
    if cpus > 0usize && (best == 0usize || cpus < best) {
      best = cpus
    }
  }
  best
}

// CPUs this program can really use at once. Only decides how many threads share a loop. The chunks
// follow online_cpus, so a sum has the same bits in a container as on the whole machine.
fn usable_cpus(s: usize) -> usize {
  let mut n = get(s + USABLE)
  if n == 0usize {
    n = online_cpus(s)
    let allowed = affinity_cpus()
    if allowed != 0usize {
      n = less(n, allowed)
    }
    if n > 1usize {
      let limit = cgroup_cpus()
      if limit != 0usize {
        n = less(n, limit)
      }
    }
    put(s + USABLE, n)
  }
  n
}

// Same rule as phase_par_default_chunks in runtime/phase_rt.c, for chunks of 1024 items or more.
fn default_chunks(s: usize, total: usize) -> usize {
  if total < 256usize {
    return 1usize
  }
  let by_work = (total - 1usize) / 1024usize + 1usize
  let threads = threads_or(online_cpus(s))
  let target = less(less(threads * 4usize, MAX_THREADS), total)
  if by_work >= target {
    return target
  }
  let at_least = if total >= threads * 64usize { threads } else { by_work }
  if by_work > at_least { by_work } else { at_least }
}

// ---------------------------------------------------------------------------
// Running chunks
// ---------------------------------------------------------------------------

fn run_chunk(s: usize, j: &Job, c: usize) {
  if j.kind == ITEMS {
    phase_pool_call_item(j.f, j.ctx, c)
    return
  }
  if j.kind == STEAL {
    while true {
      lock(s + MU)
      let start = get(s + TAKEN)
      let end = start + less(j.grain, j.total - start)
      put(s + TAKEN, end)
      unlock(s + MU)
      if start >= end {
        return
      }
      phase_pool_call_range(j.f, j.ctx, c, start, end)
    }
  }
  let base = j.total / j.chunks
  let extra = j.total % j.chunks
  let start = c * base + less(c, extra)
  let end = start + base + (if c < extra { 1usize } else { 0usize })
  if j.kind == RANGES {
    phase_pool_call_range(j.f, j.ctx, c, start, end)
  } else if j.kind == SUM_F64 {
    unsafe { *((j.out + c * 8usize) as *mut f64) = phase_pool_call_f64(j.f, j.ctx, start, end) }
  } else if j.kind == SUM_F32 {
    unsafe { *((j.out + c * 8usize) as *mut f32) = phase_pool_call_f32(j.f, j.ctx, start, end) }
  } else {
    unsafe { *((j.out + c * 8usize) as *mut i64) = phase_pool_call_i64(j.f, j.ctx, start, end) }
  }
}

fn run_batch(s: usize, j: &Job, b: usize) {
  let first = b * j.batch
  for c in first..first + less(j.batch, j.chunks - first) {
    run_chunk(s, j, c)
  }
}

// Takes batches until none are left. Returns how many. Call with MU held, returns with MU held.
fn run_batches(s: usize) -> usize {
  let mut mine = 0usize
  while get(s + NEXT) < get(s + BATCHES) {
    let b = get(s + NEXT)
    put(s + NEXT, b + 1usize)
    let job = get(s + JOB)
    unlock(s + MU)
    run_batch(s, unsafe { &*(job as *Job) }, b)
    mine += 1usize
    lock(s + MU)
  }
  mine
}

fn sleep_on(sem: usize) {
  // Comes back early when a signal arrives.
  while sem_wait(sem as *mut u8) != 0i32 {}
}

fn watch(sem: usize, ns: u64) -> bool {
  if sem_trywait(sem as *mut u8) == 0i32 {
    return true
  }
  if ns == 0u64 {
    return false
  }
  let from = clock_ns(CLOCK_WALL)
  while clock_ns(CLOCK_WALL) - from < ns {
    for _ in 0usize..8usize {
      if sem_trywait(sem as *mut u8) == 0i32 {
        return true
      }
    }
  }
  false
}

fn worker_main(memory: *mut u8) -> *mut u8 {
  let s = memory as usize
  let watch_ns = get(s + WATCH_NS) as u64
  phase_pool_set_busy(1i32)
  while true {
    let slept = !watch(s + WAKE, watch_ns)
    if slept {
      lock(s + MU)
      put(s + ASLEEP, get(s + ASLEEP) + 1usize)
      unlock(s + MU)
      sleep_on(s + WAKE)
    }
    let t0 = clock_ns(CLOCK_THREAD)
    lock(s + MU)
    if slept {
      put(s + ASLEEP, get(s + ASLEEP) - 1usize)
    }
    put(s + POSTED, get(s + POSTED) - 1usize)
    let mine = run_batches(s)
    if mine > 0usize {
      // The loop is still there: these batches are not counted as finished yet.
      unlock(s + MU)
      let ns = clock_ns(CLOCK_THREAD) - t0
      lock(s + MU)
      put(s + WORK_NS, get(s + WORK_NS) + (ns as usize))
      let left = get(s + LEFT) - mine
      put(s + LEFT, left)
      if left == 0usize && get(s + WAITING) != 0usize {
        put(s + WAITING, 0usize)
        let _ = sem_post((s + DONE) as *mut u8)
      }
    }
    unlock(s + MU)
  }
  return memory
}

fn start_workers(s: usize, threads: usize) {
  let _ = sem_init((s + WAKE) as *mut u8, 0i32, 0u32)
  let _ = sem_init((s + DONE) as *mut u8, 0i32, 0u32)
  // With more threads than CPUs, watching keeps the CPU from the thread that is being watched.
  put(s + WATCH_NS, if threads <= usable_cpus(s) { IDLE_WATCH_NS as usize } else { 0usize })
  let mut n = 0usize
  for _ in 1usize..threads {
    let mut id: [u64; 1] = [0u64; 1]
    if pthread_create(&mut id[0] as *mut u64, 0usize as *u8, worker_main as *u8, s as *mut u8) == 0i32 {
      let _ = pthread_detach(id[0])
      n += 1usize
    }
  }
  put(s + WORKERS, n)
  put(s + STARTED, 1usize)
}

// Runs the batches from `first` on together with the workers.
fn run_shared(s: usize, j: &Job, first: usize, batches: usize) -> Cost {
  let begin = clock_ns(CLOCK_WALL)
  lock(s + MU)
  // The caller keeps batch `first` for itself.
  put(s + JOB, (j as *Job) as usize)
  put(s + NEXT, first + 1usize)
  put(s + BATCHES, batches)
  put(s + LEFT, batches - first)
  put(s + WORK_NS, 0usize)
  let asleep = get(s + ASLEEP)
  let want = less(batches - first - 1usize, get(s + WORKERS))
  let posted = get(s + POSTED)
  if want > posted {
    put(s + POSTED, want)
  }
  unlock(s + MU)
  for _ in posted..want {
    let _ = sem_post((s + WAKE) as *mut u8)
  }

  let t0 = clock_ns(CLOCK_WALL)
  run_batch(s, j, first)
  lock(s + MU)
  let mine = run_batches(s) + 1usize
  let mut work = clock_ns(CLOCK_WALL) - t0
  let left = get(s + LEFT) - mine
  put(s + LEFT, left)
  if left != 0usize {
    put(s + WAITING, 1usize)
    unlock(s + MU)
    let ns = if get(s + WATCH_NS) == 0usize { 0u64 } else { CALLER_WATCH_NS }
    if !watch(s + DONE, ns) {
      sleep_on(s + DONE)
    }
    lock(s + MU)
  }
  work += get(s + WORK_NS) as u64
  unlock(s + MU)

  let mut wall = clock_ns(CLOCK_WALL) - begin
  if asleep > 0usize && (first > 0usize || get(s + WOKE) == 0usize) {
    // Waking them pays off from the next loop on, so this one isn't blamed for it.
    let waking = t0 - begin
    wall -= if waking < WAKING_NS { waking } else { WAKING_NS }
  }
  put(s + WOKE, if asleep > 0usize { 1usize } else { 0usize })
  Cost(work, wall)
}

fn mix(v: u64) -> u64 {
  let mut z = wrapping_mul(v ^ (v >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

fn leave(s: usize) {
  phase_pool_set_busy(0i32)
  unlock(s + CALLER)
}

// Runs every chunk of the loop once, on this thread or shared with the workers.
fn run_loop(s: usize, kind: usize, total: usize, chunks: usize, grain: usize, f: *u8, ctx: *mut u8, out: usize) {
  let mut j = Job(kind, total, chunks, chunks, grain, f, ctx, out)
  if pthread_mutex_trylock((s + CALLER) as *mut u8) != 0i32 {
    if kind == STEAL {
      phase_pool_call_range(f, ctx, 0usize, 0usize, total)
    } else {
      run_batch(s, &j, 0usize)
    }
    return
  }
  phase_pool_set_busy(1i32)
  if get(s + FORKS) == 0usize {
    put(s + FORKS, 1usize)
    let _ = pthread_atfork(0usize as *u8, 0usize as *u8, after_fork as *u8)
  }
  if kind == STEAL {
    lock(s + MU)
    put(s + TAKEN, 0usize)
    unlock(s + MU)
  }
  let threads = threads_or(usable_cpus(s))
  if threads <= 1usize {
    run_batch(s, &j, 0usize)
    leave(s)
    return
  }
  if chunks > threads {
    let quarter = chunks / (threads * 4usize)
    j.batch = if quarter < 1usize { 1usize } else { less(quarter, 64usize) }
  } else {
    j.batch = 1usize
  }
  let batches = (chunks - 1usize) / j.batch + 1usize

  // What we know about this loop. `owed` is the time that sharing it has lost against running it
  // alone: on a busy machine a worker takes a batch, is pushed off its CPU, and the caller waits
  // for it. When that is more than waking a thread takes, the caller runs the loop alone for four
  // times as long, 16 ms at most, before it tries again.
  let name = mix(((f as usize) as u64) ^ mix((total as u64) ^ mix(chunks as u64))) | 1u64
  let seen = s + SEEN + ((name >> 32u64) as usize % SEEN_LOOPS) * SEEN_BYTES
  let known = get(seen) as u64 == name
  let last = get(seen + 8usize) as u64
  let before = get(seen + 16usize) as u64
  let mut owed = if known { get(seen + 24usize) as u64 } else { 0u64 }
  let mut resting = known && get(seen + 32usize) != 0usize
  let mut alone = if resting { owed * ALONE_FOR } else { 0u64 }
  // Tiny means that both of its last two runs were: a run that was pushed off its CPU looks long.
  if alone < TINY_NS && known && (last < TINY_NS || before < TINY_NS) {
    alone = TINY_NS
  }

  let mut next = 0usize
  let mut spent = 0u64
  if alone > 0u64 {
    let t0 = clock_ns(CLOCK_WALL)
    while next < batches && spent < alone {
      run_batch(s, &j, next)
      next += 1usize
      spent = clock_ns(CLOCK_WALL) - t0
    }
    let paid = spent / ALONE_FOR + 1u64
    owed = if owed > paid { owed - paid } else { 0u64 }
    resting = resting && owed > 0u64
  }
  if next < batches {
    if get(s + STARTED) == 0usize {
      start_workers(s, threads)
    }
    let cost = run_shared(s, &j, next, batches)
    spent += cost.work
    if cost.wall > cost.work {
      owed += cost.wall - cost.work
      if owed > OWED_MAX_NS {
        owed = OWED_MAX_NS
      }
    } else {
      let won = cost.work - cost.wall
      owed = if owed > won { owed - won } else { 0u64 }
    }
    resting = resting || owed > WAKING_NS
  }
  put(seen, name as usize)
  put(seen + 8usize, spent as usize)
  put(seen + 16usize, if known { last as usize } else { spent as usize })
  put(seen + 24usize, owed as usize)
  put(seen + 32usize, if resting { 1usize } else { 0usize })
  leave(s)
}

// Runs in the child after a fork. Only the thread that forked is there, so no loop is running
// unless it is this thread's own, and a lock that is taken would stay taken for ever. Everything
// starts from new, with new workers when the next loop wants them.
fn after_fork() {
  if phase_pool_busy() != 0i32 {
    return
  }
  let s = phase_pool_memory() as usize
  let mut at = 0usize
  while at < 4096usize {
    if at != ONLINE && at != USABLE && at != FORKS {
      put(s + at, 0usize)
    }
    at += 8usize
  }
}

fn need(p: *u8) {
  if (p as usize) == 0usize {
    phase_pool_no_callback()
  }
}

// ---------------------------------------------------------------------------
// What compiled programs and the C libraries call. `__wrap_` is the linker's name for "call this
// one instead" (--wrap).
// ---------------------------------------------------------------------------

pub fn __wrap_phase_par_for(count: usize, ctx: *mut u8, f: *u8) {
  if count == 0usize {
    return
  }
  need(f)
  if count == 1usize {
    phase_pool_call_item(f, ctx, 0usize)
    return
  }
  run_loop(phase_pool_memory() as usize, ITEMS, count, count, 0usize, f, ctx, 0usize)
}

// PHASE_PAR_DYN=<items>: hand out that many items at a time instead of even chunks.
fn steal_grain() -> usize {
  let name: [u8; 14] = [80u8, 72u8, 65u8, 83u8, 69u8, 95u8, 80u8, 65u8, 82u8, 95u8, 68u8, 89u8, 78u8, 0u8]
  let v = getenv(&name[0] as *u8)
  if (v as usize) == 0usize {
    return 0usize
  }
  let n = strtol(v, 0usize as *mut u8, 10i32)
  if n > 0i64 { n as usize } else { 0usize }
}

pub fn __wrap_phase_par_for_ranges(total: usize, num_chunks: usize, ctx: *mut u8, f: *u8) {
  if total == 0usize {
    return
  }
  need(f)
  let s = phase_pool_memory() as usize
  if (num_chunks == 0usize || num_chunks == 256usize) && total >= 4096usize {
    let grain = steal_grain()
    if grain > 0usize {
      let threads = less(threads_or(online_cpus(s)), (total - 1usize) / grain + 1usize)
      if threads > 1usize {
        run_loop(s, STEAL, total, threads, grain, f, ctx, 0usize)
        return
      }
    }
  }
  let chunks = less(if num_chunks == 0usize { default_chunks(s, total) } else { num_chunks }, total)
  if chunks <= 1usize {
    phase_pool_call_range(f, ctx, 0usize, 0usize, total)
    return
  }
  run_loop(s, RANGES, total, chunks, 0usize, f, ctx, 0usize)
}

// One 8 byte result for each chunk: on the caller's stack for up to 64 chunks, on the heap above.
fn more_slots(chunks: usize) -> usize {
  if chunks <= 64usize {
    return 0usize
  }
  let p = if chunks < 1152921504606846976usize { malloc(chunks * 8usize) } else { 0usize as *mut u8 }
  need(p as *u8)
  p as usize
}

pub fn __wrap_phase_par_reduce_f64(total: usize, num_chunks: usize, start: f64, ctx: *mut u8, f: *u8, join: *u8) -> f64 {
  if total == 0usize {
    return start
  }
  need(f)
  need(join)
  let s = phase_pool_memory() as usize
  let chunks = less(if num_chunks == 0usize { default_chunks(s, total) } else { num_chunks }, total)
  if chunks <= 1usize {
    return phase_pool_join_f64(join, start, phase_pool_call_f64(f, ctx, 0usize, total))
  }
  let mut few: [u64; 64] = [0u64; 64]
  let heap = more_slots(chunks)
  let slots = if heap != 0usize { heap } else { (&mut few[0] as *mut u64) as usize }
  run_loop(s, SUM_F64, total, chunks, 0usize, f, ctx, slots)
  let mut all = start
  for c in 0usize..chunks {
    all = phase_pool_join_f64(join, all, unsafe { *((slots + c * 8usize) as *f64) })
  }
  if heap != 0usize {
    free(heap as *mut u8)
  }
  all
}

pub fn __wrap_phase_par_reduce_f32(total: usize, num_chunks: usize, start: f32, ctx: *mut u8, f: *u8, join: *u8) -> f32 {
  if total == 0usize {
    return start
  }
  need(f)
  need(join)
  let s = phase_pool_memory() as usize
  let chunks = less(if num_chunks == 0usize { default_chunks(s, total) } else { num_chunks }, total)
  if chunks <= 1usize {
    return phase_pool_join_f32(join, start, phase_pool_call_f32(f, ctx, 0usize, total))
  }
  let mut few: [u64; 64] = [0u64; 64]
  let heap = more_slots(chunks)
  let slots = if heap != 0usize { heap } else { (&mut few[0] as *mut u64) as usize }
  run_loop(s, SUM_F32, total, chunks, 0usize, f, ctx, slots)
  let mut all = start
  for c in 0usize..chunks {
    all = phase_pool_join_f32(join, all, unsafe { *((slots + c * 8usize) as *f32) })
  }
  if heap != 0usize {
    free(heap as *mut u8)
  }
  all
}

pub fn __wrap_phase_par_reduce_i64(total: usize, num_chunks: usize, start: i64, ctx: *mut u8, f: *u8, join: *u8) -> i64 {
  if total == 0usize {
    return start
  }
  need(f)
  need(join)
  let s = phase_pool_memory() as usize
  let chunks = less(if num_chunks == 0usize { default_chunks(s, total) } else { num_chunks }, total)
  if chunks <= 1usize {
    return phase_pool_join_i64(join, start, phase_pool_call_i64(f, ctx, 0usize, total))
  }
  let mut few: [u64; 64] = [0u64; 64]
  let heap = more_slots(chunks)
  let slots = if heap != 0usize { heap } else { (&mut few[0] as *mut u64) as usize }
  run_loop(s, SUM_I64, total, chunks, 0usize, f, ctx, slots)
  let mut all = start
  for c in 0usize..chunks {
    all = phase_pool_join_i64(join, all, unsafe { *((slots + c * 8usize) as *i64) })
  }
  if heap != 0usize {
    free(heap as *mut u8)
  }
  all
}
