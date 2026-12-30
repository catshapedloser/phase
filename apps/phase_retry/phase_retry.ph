// phase_retry.ph - Pure safe Phase composable Schedule, Retry & Circuit Breaker
//
// Zero unsafe, zero extern "C", zero hidden heap allocations, pure ASCII.
// Effect-style composable schedules built as a flat SoA DAG arena inside a lexical region:
//   - Base schedules: fixed(ms), linear(base_ms, step_ms), exponential(base_ms, factor_pct),
//                     fibonacci(base_ms)
//   - Combinators:    cap_delay(max_ms), max_attempts(n), max_elapsed(total_ms),
//                     jitter_pct(seed, pct), intersect(left, right), union(left, right)
//   - Execution:      retry_schedule(...) with retryable predicate & optional circuit breaker
//   - CircuitBreaker: closed / open / half_open state machine with probe threshold
//
// CLI modes:
//   phase_retry --help | -h
//   phase_retry --version | -V
//   phase_retry --selftest [--json]
//   phase_retry --plan <kind> <params...> [combinators...] [--json]
//
// Kinds:
//   fixed <ms>
//   linear <base_ms> <step_ms>
//   exponential <base_ms> <factor_pct>
//   fibonacci <base_ms>
//
// Combinators (applied in order to the current schedule root):
//   --cap <max_ms>
//   --max-attempts <n>     (alias: --attempts <n>)
//   --max-elapsed <total_ms>
//   --jitter <seed> <pct>  (deterministic splitmix64, pct in 0..=100)
//   --intersect <kind> <params...>
//   --union <kind> <params...>
//   --json                 (emit JSON instead of human-readable text)

// ---------- Limits & Constants ----------

const MAX_NODES: usize = 64usize
const MAX_STEPS: i64 = 1024i64
const DEFAULT_PREVIEW_STEPS: i64 = 8i64
const MAX_DELAY_MS: i64 = 1000000000000i64
const MAX_ARG_BYTES: usize = 128usize
const MAX_OUT_BUF: usize = 262144usize

// Schedule node kinds
const SCHED_FIXED: i64 = 0i64
const SCHED_LINEAR: i64 = 1i64
const SCHED_EXPONENTIAL: i64 = 2i64
const SCHED_FIBONACCI: i64 = 3i64
const SCHED_CAP_DELAY: i64 = 4i64
const SCHED_MAX_ATTEMPTS: i64 = 5i64
const SCHED_MAX_ELAPSED: i64 = 6i64
const SCHED_JITTER_PCT: i64 = 7i64
const SCHED_INTERSECT: i64 = 8i64
const SCHED_UNION: i64 = 9i64

// Circuit breaker states
const CB_CLOSED: i64 = 0i64
const CB_OPEN: i64 = 1i64
const CB_HALF_OPEN: i64 = 2i64

// Operation outcome codes for retry_schedule
const OP_OK: i64 = 0i64
const OP_RETRYABLE_ERR: i64 = 1i64
const OP_FATAL_ERR: i64 = 2i64

// Retry loop final outcomes
const RETRY_OK: i64 = 0i64
const RETRY_EXHAUSTED: i64 = 1i64
const RETRY_FATAL: i64 = 2i64
const RETRY_CIRCUIT_OPEN: i64 = 3i64

// ---------- Overflow-Safe Arithmetic ----------

fn sat_add(a: i64, b: i64) -> i64 {
  if a < 0i64 { return 0i64 }
  if b < 0i64 { return 0i64 }
  if a >= MAX_DELAY_MS { return MAX_DELAY_MS }
  if b >= MAX_DELAY_MS - a { return MAX_DELAY_MS }
  a + b
}

fn sat_mul(a: i64, b: i64) -> i64 {
  if a <= 0i64 || b <= 0i64 { return 0i64 }
  if a >= MAX_DELAY_MS / b { return MAX_DELAY_MS }
  a * b
}

fn sat_mul_pct(val: i64, pct: i64) -> i64 {
  if val <= 0i64 || pct <= 0i64 { return 0i64 }
  if val >= MAX_DELAY_MS { return MAX_DELAY_MS }
  let q: i64 = val / 100i64
  let r: i64 = val % 100i64
  let p1: i64 = sat_mul(q, pct)
  let p2: i64 = sat_mul(r, pct) / 100i64
  sat_add(p1, p2)
}

fn min_i64(a: i64, b: i64) -> i64 {
  if a < b { a } else { b }
}

fn max_i64(a: i64, b: i64) -> i64 {
  if a > b { a } else { b }
}

// ---------- Deterministic PRNG (splitmix64) ----------

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = wrapping_add(x, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

// Applies deterministic symmetric jitter in [-pct%, +pct%] around delay_ms.
// Guarantees result >= 0 and |result - delay_ms| <= floor(delay_ms * pct / 100).
fn apply_jitter(delay_ms: i64, seed: u64, attempt: i64, pct: i64) -> i64 {
  if delay_ms <= 0i64 || pct <= 0i64 { return max_i64(0i64, delay_ms) }
  let clamped_pct: i64 = min_i64(pct, 100i64)
  let span: i64 = sat_mul_pct(delay_ms, clamped_pct)
  if span <= 0i64 { return delay_ms }
  let mix: u64 = seed ^ wrapping_mul(attempt as u64, 11400714819323198485u64)
  let rnd: u64 = splitmix64(mix)
  let range_u: u64 = wrapping_add(wrapping_mul(span as u64, 2u64), 1u64)
  let offset_i: i64 = (rnd % range_u) as i64
  let delta: i64 = offset_i - span
  let out: i64 = delay_ms + delta
  if out < 0i64 { 0i64 } else { out }
}

// ---------- Base Schedule Delay Formulas ----------

fn eval_linear(base_ms: i64, step_ms: i64, attempt: i64) -> i64 {
  if attempt <= 0i64 { return min_i64(max_i64(0i64, base_ms), MAX_DELAY_MS) }
  sat_add(base_ms, sat_mul(attempt, step_ms))
}

fn eval_exponential(base_ms: i64, factor_pct: i64, attempt: i64) -> i64 {
  if base_ms <= 0i64 { return 0i64 }
  let mut cur: i64 = min_i64(base_ms, MAX_DELAY_MS)
  let mut i: i64 = 0i64
  while i < attempt {
    let next: i64 = sat_mul_pct(cur, factor_pct)
    cur = next
    if cur == 0i64 || cur >= MAX_DELAY_MS { return cur }
    i = i + 1i64
  }
  cur
}

// fib sequence: attempt 0 -> 1*base, 1 -> 1*base, 2 -> 2*base, 3 -> 3*base, 4 -> 5*base, ...
fn eval_fibonacci(base_ms: i64, attempt: i64) -> i64 {
  if base_ms <= 0i64 { return 0i64 }
  let mut a: i64 = 1i64
  let mut b: i64 = 1i64
  let mut i: i64 = 0i64
  while i < attempt {
    let next: i64 = sat_add(a, b)
    a = b
    b = next
    if a >= MAX_DELAY_MS { return MAX_DELAY_MS }
    i = i + 1i64
  }
  sat_mul(a, base_ms)
}

// ---------- Flat SoA Schedule Arena Constructors ----------

fn sched_push(
  kinds: &mut [i64],
  p0: &mut [i64],
  p1: &mut [i64],
  lefts: &mut [i64],
  rights: &mut [i64],
  count: &mut [i64],
  kind: i64,
  a: i64,
  b: i64,
  l: i64,
  r: i64
) -> i64 {
  let idx: i64 = count[0usize]
  if idx < 0i64 || (idx as usize) >= MAX_NODES {
    return -1i64
  }
  let iu: usize = idx as usize
  if iu >= kinds.len() || iu >= p0.len() || iu >= p1.len() || iu >= lefts.len() || iu >= rights.len() {
    return -1i64
  }
  kinds[iu] = kind
  p0[iu] = a
  p1[iu] = b
  lefts[iu] = l
  rights[iu] = r
  count[0usize] = idx + 1i64
  idx
}

fn sched_fixed(
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64],
  ms: i64
) -> i64 {
  sched_push(kinds, p0, p1, lefts, rights, count, SCHED_FIXED, ms, 0i64, -1i64, -1i64)
}

fn sched_linear(
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64],
  base_ms: i64, step_ms: i64
) -> i64 {
  sched_push(kinds, p0, p1, lefts, rights, count, SCHED_LINEAR, base_ms, step_ms, -1i64, -1i64)
}

fn sched_exponential(
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64],
  base_ms: i64, factor_pct: i64
) -> i64 {
  sched_push(kinds, p0, p1, lefts, rights, count, SCHED_EXPONENTIAL, base_ms, factor_pct, -1i64, -1i64)
}

fn sched_fibonacci(
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64],
  base_ms: i64
) -> i64 {
  sched_push(kinds, p0, p1, lefts, rights, count, SCHED_FIBONACCI, base_ms, 0i64, -1i64, -1i64)
}

fn sched_cap_delay(
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64],
  inner: i64, max_ms: i64
) -> i64 {
  sched_push(kinds, p0, p1, lefts, rights, count, SCHED_CAP_DELAY, max_ms, 0i64, inner, -1i64)
}

fn sched_max_attempts(
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64],
  inner: i64, max_n: i64
) -> i64 {
  sched_push(kinds, p0, p1, lefts, rights, count, SCHED_MAX_ATTEMPTS, max_n, 0i64, inner, -1i64)
}

fn sched_max_elapsed(
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64],
  inner: i64, total_ms: i64
) -> i64 {
  sched_push(kinds, p0, p1, lefts, rights, count, SCHED_MAX_ELAPSED, total_ms, 0i64, inner, -1i64)
}

fn sched_jitter_pct(
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64],
  inner: i64, seed: i64, pct: i64
) -> i64 {
  sched_push(kinds, p0, p1, lefts, rights, count, SCHED_JITTER_PCT, seed, pct, inner, -1i64)
}

fn sched_intersect(
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64],
  left: i64, right: i64
) -> i64 {
  sched_push(kinds, p0, p1, lefts, rights, count, SCHED_INTERSECT, 0i64, 0i64, left, right)
}

fn sched_union(
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64],
  left: i64, right: i64
) -> i64 {
  sched_push(kinds, p0, p1, lefts, rights, count, SCHED_UNION, 0i64, 0i64, left, right)
}

// ---------- Iterative Bottom-Up Schedule Evaluator ----------
// Evaluates nodes 0..node_count in topological order with zero recursion.
// Writes (cont_out[0] = 1/0, delay_out[0] = ms) for the given root node.
fn sched_eval(
  kinds: &[i64], p0: &[i64], p1: &[i64],
  lefts: &[i64], rights: &[i64],
  node_count: i64, root: i64,
  attempt: i64, elapsed_ms: i64,
  cont_scratch: &mut [i64], delay_scratch: &mut [i64],
  out_cont: &mut [i64], out_delay: &mut [i64]
) -> bool {
  if node_count <= 0i64 || root < 0i64 || root >= node_count {
    out_cont[0usize] = 0i64
    out_delay[0usize] = 0i64
    return false
  }
  let n: usize = node_count as usize
  if n > MAX_NODES || n > kinds.len() || n > p0.len() || n > p1.len() ||
     n > lefts.len() || n > rights.len() || n > cont_scratch.len() || n > delay_scratch.len() {
    out_cont[0usize] = 0i64
    out_delay[0usize] = 0i64
    return false
  }

  let mut i: usize = 0usize
  while i < n {
    let k: i64 = kinds[i]
    let a: i64 = p0[i]
    let b: i64 = p1[i]
    let l: i64 = lefts[i]
    let r: i64 = rights[i]
    let mut c: i64 = 0i64
    let mut d: i64 = 0i64

    if k == SCHED_FIXED {
      c = 1i64
      d = min_i64(max_i64(0i64, a), MAX_DELAY_MS)
    } else if k == SCHED_LINEAR {
      c = 1i64
      d = eval_linear(a, b, attempt)
    } else if k == SCHED_EXPONENTIAL {
      c = 1i64
      d = eval_exponential(a, b, attempt)
    } else if k == SCHED_FIBONACCI {
      c = 1i64
      d = eval_fibonacci(a, attempt)
    } else if k == SCHED_CAP_DELAY {
      if l >= 0i64 && (l as usize) < i {
        let lu: usize = l as usize
        c = cont_scratch[lu]
        d = min_i64(delay_scratch[lu], max_i64(0i64, a))
      }
    } else if k == SCHED_MAX_ATTEMPTS {
      if l >= 0i64 && (l as usize) < i {
        let lu: usize = l as usize
        if cont_scratch[lu] != 0i64 && attempt < a {
          c = 1i64
          d = delay_scratch[lu]
        }
      }
    } else if k == SCHED_MAX_ELAPSED {
      if l >= 0i64 && (l as usize) < i {
        let lu: usize = l as usize
        if cont_scratch[lu] != 0i64 && elapsed_ms < a {
          let inner_d: i64 = delay_scratch[lu]
          if sat_add(elapsed_ms, inner_d) <= a {
            c = 1i64
            d = inner_d
          }
        }
      }
    } else if k == SCHED_JITTER_PCT {
      if l >= 0i64 && (l as usize) < i {
        let lu: usize = l as usize
        if cont_scratch[lu] != 0i64 {
          c = 1i64
          d = apply_jitter(delay_scratch[lu], a as u64, attempt, b)
        }
      }
    } else if k == SCHED_INTERSECT {
      if l >= 0i64 && (l as usize) < i && r >= 0i64 && (r as usize) < i {
        let lu: usize = l as usize
        let ru: usize = r as usize
        if cont_scratch[lu] != 0i64 && cont_scratch[ru] != 0i64 {
          c = 1i64
          d = max_i64(delay_scratch[lu], delay_scratch[ru])
        }
      }
    } else if k == SCHED_UNION {
      if l >= 0i64 && (l as usize) < i && r >= 0i64 && (r as usize) < i {
        let lu: usize = l as usize
        let ru: usize = r as usize
        let cl: i64 = cont_scratch[lu]
        let cr: i64 = cont_scratch[ru]
        if cl != 0i64 && cr != 0i64 {
          c = 1i64
          d = min_i64(delay_scratch[lu], delay_scratch[ru])
        } else if cl != 0i64 {
          c = 1i64
          d = delay_scratch[lu]
        } else if cr != 0i64 {
          c = 1i64
          d = delay_scratch[ru]
        }
      }
    }

    cont_scratch[i] = c
    delay_scratch[i] = d
    i = i + 1i64 as usize
  }

  let ru: usize = root as usize
  out_cont[0usize] = cont_scratch[ru]
  out_delay[0usize] = delay_scratch[ru]
  cont_scratch[ru] != 0i64
}

// ---------- Circuit Breaker State Machine ----------
// State array layout (len >= 5):
//   [0] = state (CB_CLOSED=0, CB_OPEN=1, CB_HALF_OPEN=2)
//   [1] = consecutive_failures
//   [2] = consecutive_successes
//   [3] = opened_at_ms
//   [4] = half_open_in_flight

fn cb_init(cb: &mut [i64]) {
  cb[0usize] = CB_CLOSED
  cb[1usize] = 0i64
  cb[2usize] = 0i64
  cb[3usize] = 0i64
  cb[4usize] = 0i64
}

fn cb_allow(cb: &mut [i64], now_ms: i64, open_timeout_ms: i64) -> bool {
  let st: i64 = cb[0usize]
  if st == CB_CLOSED {
    return true
  }
  if st == CB_OPEN {
    let opened_at: i64 = cb[3usize]
    if now_ms >= opened_at && (now_ms - opened_at) >= open_timeout_ms {
      cb[0usize] = CB_HALF_OPEN
      cb[2usize] = 0i64
      cb[4usize] = 1i64
      return true
    }
    return false
  }
  // CB_HALF_OPEN: allow a single probe at a time
  if cb[4usize] == 0i64 {
    cb[4usize] = 1i64
    return true
  }
  false
}

fn cb_record_success(cb: &mut [i64], success_threshold: i64) {
  let st: i64 = cb[0usize]
  if st == CB_CLOSED {
    cb[1usize] = 0i64
    return
  }
  if st == CB_HALF_OPEN {
    if cb[4usize] > 0i64 { cb[4usize] = cb[4usize] - 1i64 }
    let sc: i64 = cb[2usize] + 1i64
    cb[2usize] = sc
    if sc >= max_i64(1i64, success_threshold) {
      cb[0usize] = CB_CLOSED
      cb[1usize] = 0i64
      cb[2usize] = 0i64
      cb[4usize] = 0i64
    }
  }
}

fn cb_record_failure(cb: &mut [i64], now_ms: i64, failure_threshold: i64) {
  let st: i64 = cb[0usize]
  if st == CB_CLOSED {
    let fc: i64 = cb[1usize] + 1i64
    cb[1usize] = fc
    if fc >= max_i64(1i64, failure_threshold) {
      cb[0usize] = CB_OPEN
      cb[3usize] = now_ms
      cb[2usize] = 0i64
      cb[4usize] = 0i64
    }
    return
  }
  if st == CB_HALF_OPEN {
    cb[0usize] = CB_OPEN
    cb[3usize] = now_ms
    cb[2usize] = 0i64
    cb[4usize] = 0i64
    return
  }
  // CB_OPEN
  cb[3usize] = now_ms
}

// ---------- Retry Execution Loop Driver ----------
// Executes scripted outcomes[0..outcomes_len] (OP_OK / OP_RETRYABLE_ERR / OP_FATAL_ERR)
// under the given schedule and optional circuit breaker (use_cb = true/false).
// out_stats[0] = final outcome (RETRY_OK / RETRY_EXHAUSTED / RETRY_FATAL / RETRY_CIRCUIT_OPEN)
// out_stats[1] = attempts performed
// out_stats[2] = total delay elapsed (ms)
// out_stats[3] = last delay slept (ms)
fn retry_schedule(
  kinds: &[i64], p0: &[i64], p1: &[i64],
  lefts: &[i64], rights: &[i64],
  node_count: i64, root: i64,
  outcomes: &[i64], outcomes_len: usize,
  use_cb: bool, cb: &mut [i64],
  cb_fail_thresh: i64, cb_succ_thresh: i64, cb_open_timeout_ms: i64,
  start_ms: i64,
  out_stats: &mut [i64]
) {
  region scratch {
    let mut cont_s = alloc<i64>(MAX_NODES) in scratch
    let mut delay_s = alloc<i64>(MAX_NODES) in scratch
    let mut oc = alloc<i64>(1usize) in scratch
    let mut od = alloc<i64>(1usize) in scratch

    let mut attempt: i64 = 0i64
    let mut elapsed: i64 = 0i64
    let mut last_delay: i64 = 0i64
    let mut final_code: i64 = RETRY_EXHAUSTED

    let mut running: bool = true
    while running {
      let now_ms: i64 = sat_add(start_ms, elapsed)
      if use_cb && !cb_allow(cb, now_ms, cb_open_timeout_ms) {
        final_code = RETRY_CIRCUIT_OPEN
        running = false
      } else {
        let idx: usize = if (attempt as usize) < outcomes_len {
          attempt as usize
        } else if outcomes_len > 0usize {
          outcomes_len - 1usize
        } else {
          0usize
        }
        let code: i64 = if outcomes_len > 0usize { outcomes[idx] } else { OP_RETRYABLE_ERR }
        attempt = attempt + 1i64

        if code == OP_OK {
          if use_cb { cb_record_success(cb, cb_succ_thresh) }
          final_code = RETRY_OK
          running = false
        } else if code == OP_FATAL_ERR {
          if use_cb { cb_record_failure(cb, now_ms, cb_fail_thresh) }
          final_code = RETRY_FATAL
          running = false
        } else {
          if use_cb { cb_record_failure(cb, now_ms, cb_fail_thresh) }
          let keep: bool = sched_eval(
            kinds, p0, p1, lefts, rights, node_count, root,
            attempt - 1i64, elapsed,
            cont_s, delay_s, oc, od
          )
          if !keep || attempt >= MAX_STEPS {
            final_code = RETRY_EXHAUSTED
            running = false
          } else {
            last_delay = od[0usize]
            elapsed = sat_add(elapsed, last_delay)
          }
        }
      }
    }

    out_stats[0usize] = final_code
    out_stats[1usize] = attempt
    out_stats[2usize] = elapsed
    out_stats[3usize] = last_delay
  }
}

// ---------- Output & Error Helpers ----------

fn fail(msg: str) -> i32 {
  region e {
    let prefix: str = "phase_retry: "
    let pn: usize = prefix.len()
    let mn: usize = msg.len()
    let total: usize = pn + mn + 1usize
    let mut b = alloc<u8>(total) in e
    let mut i: usize = 0usize
    while i < pn { b[i] = str_byte(prefix, i); i = i + 1usize }
    let mut j: usize = 0usize
    while j < mn { b[pn + j] = str_byte(msg, j); j = j + 1usize }
    b[pn + mn] = '\n' as u8
    let _w: i64 = write_stderr_bytes(&b[0usize..total])
    stderr_flush()
  }
  2i32
}

fn fail_with_arg(prefix: str, arg: &[u8], arg_len: usize) -> i32 {
  region e {
    let hdr: str = "phase_retry: "
    let hn: usize = hdr.len()
    let pn: usize = prefix.len()
    let total: usize = hn + pn + arg_len + 1usize
    let mut b = alloc<u8>(total) in e
    let mut pos: usize = 0usize
    let mut i: usize = 0usize
    while i < hn { b[pos] = str_byte(hdr, i); pos = pos + 1usize; i = i + 1usize }
    i = 0usize
    while i < pn { b[pos] = str_byte(prefix, i); pos = pos + 1usize; i = i + 1usize }
    i = 0usize
    while i < arg_len { b[pos] = arg[i]; pos = pos + 1usize; i = i + 1usize }
    b[pos] = '\n' as u8
    let _w: i64 = write_stderr_bytes(&b[0usize..total])
    stderr_flush()
  }
  2i32
}

fn out_str(s: str) {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    stdout_write_byte(str_byte(s, i))
    i = i + 1usize
  }
}

fn out_i64(val: i64) {
  if val == 0i64 {
    stdout_write_byte('0' as u8)
    return
  }
  let mut v: i64 = val
  if v < 0i64 {
    stdout_write_byte('-' as u8)
    v = -v
  }
  region dreg {
    let mut digs = alloc<u8>(24usize) in dreg
    let mut k: usize = 0usize
    while v > 0i64 && k < 24usize {
      digs[k] = (('0' as u8) as i64 + (v % 10i64)) as u8
      k = k + 1usize
      v = v / 10i64
    }
    while k > 0usize {
      k = k - 1usize
      stdout_write_byte(digs[k])
    }
  }
}

// ---------- Strict Argument Parsing (Fail-Closed) ----------

fn eq_lit(buf: &[u8], n: usize, lit: str) -> bool {
  let m: usize = lit.len()
  if n != m { return false }
  let mut i: usize = 0usize
  while i < m {
    if buf[i] != str_byte(lit, i) { return false }
    i = i + 1usize
  }
  true
}

// Strictly parses a non-negative base-10 integer into out[0].
// Rejects empty strings, signs (+/-), non-digits, and values > max_val.
fn parse_u63_max(buf: &[u8], n: usize, max_val: i64, out: &mut [i64]) -> bool {
  if n == 0usize { return false }
  let mut v: i64 = 0i64
  let mut i: usize = 0usize
  while i < n {
    let ch: u8 = buf[i]
    if ch < '0' as u8 || ch > '9' as u8 {
      return false
    }
    let digit: i64 = (ch - '0' as u8) as i64
    if v > (max_val - digit) / 10i64 {
      return false
    }
    v = v * 10i64 + digit
    i = i + 1usize
  }
  out[0usize] = v
  true
}

fn read_arg(idx: i64, argc: i64, buf: &mut [u8], out_len: &mut [usize]) -> bool {
  if idx < 0i64 || idx >= argc { return false }
  let n: i64 = cli_arg_bytes(idx as usize, buf)
  if n < 0i64 || (n as usize) >= MAX_ARG_BYTES { return false }
  out_len[0usize] = n as usize
  true
}

// ---------- Self-Test Suite ----------

fn st_ok(cond: bool, msg: str, passed: &mut [i64], failed: &mut [i64]) {
  if cond {
    passed[0usize] = passed[0usize] + 1i64
  } else {
    failed[0usize] = failed[0usize] + 1i64
    let _ = fail(msg)
  }
}

fn st_eq(got: i64, want: i64, msg: str, passed: &mut [i64], failed: &mut [i64]) {
  st_ok(got == want, msg, passed, failed)
}

fn run_selftest(as_json: bool) -> i32 {
  region st {
    let mut kinds = alloc<i64>(MAX_NODES) in st
    let mut p0 = alloc<i64>(MAX_NODES) in st
    let mut p1 = alloc<i64>(MAX_NODES) in st
    let mut lefts = alloc<i64>(MAX_NODES) in st
    let mut rights = alloc<i64>(MAX_NODES) in st
    let mut count = alloc<i64>(1usize) in st
    let mut cont_s = alloc<i64>(MAX_NODES) in st
    let mut delay_s = alloc<i64>(MAX_NODES) in st
    let mut oc = alloc<i64>(1usize) in st
    let mut od = alloc<i64>(1usize) in st
    let mut passed = alloc<i64>(1usize) in st
    let mut failed = alloc<i64>(1usize) in st
    let mut cb = alloc<i64>(5usize) in st
    let mut stats = alloc<i64>(4usize) in st
    let mut outcomes = alloc<i64>(8usize) in st

    count[0usize] = 0i64
    passed[0usize] = 0i64
    failed[0usize] = 0i64

    // 1. fixed(50)
    let r_fix: i64 = sched_fixed(kinds, p0, p1, lefts, rights, count, 50i64)
    let c0: bool = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_fix, 0i64, 0i64, cont_s, delay_s, oc, od)
    st_ok(c0 && od[0usize] == 50i64, "fixed 0", passed, failed)
    let c1: bool = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_fix, 5i64, 250i64, cont_s, delay_s, oc, od)
    st_ok(c1 && od[0usize] == 50i64, "fixed 5", passed, failed)

    // 2. linear(100, 25) -> 100, 125, 150, 175
    let r_lin: i64 = sched_linear(kinds, p0, p1, lefts, rights, count, 100i64, 25i64)
    let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_lin, 0i64, 0i64, cont_s, delay_s, oc, od)
    st_eq(od[0usize], 100i64, "linear 0", passed, failed)
    let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_lin, 1i64, 0i64, cont_s, delay_s, oc, od)
    st_eq(od[0usize], 125i64, "linear 1", passed, failed)
    let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_lin, 3i64, 0i64, cont_s, delay_s, oc, od)
    st_eq(od[0usize], 175i64, "linear 3", passed, failed)

    // 3. exponential(100, 200) -> 100, 200, 400, 800 + overflow saturate
    let r_exp: i64 = sched_exponential(kinds, p0, p1, lefts, rights, count, 100i64, 200i64)
    let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_exp, 0i64, 0i64, cont_s, delay_s, oc, od)
    st_eq(od[0usize], 100i64, "exp 0", passed, failed)
    let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_exp, 2i64, 0i64, cont_s, delay_s, oc, od)
    st_eq(od[0usize], 400i64, "exp 2", passed, failed)
    let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_exp, 3i64, 0i64, cont_s, delay_s, oc, od)
    st_eq(od[0usize], 800i64, "exp 3", passed, failed)
    let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_exp, 60i64, 0i64, cont_s, delay_s, oc, od)
    st_eq(od[0usize], MAX_DELAY_MS, "exp sat", passed, failed)

    // 4. fibonacci(100) -> 100, 100, 200, 300, 500, 800
    let r_fib: i64 = sched_fibonacci(kinds, p0, p1, lefts, rights, count, 100i64)
    let mut fi: i64 = 0i64
    let mut fa: i64 = 100i64
    let mut fb: i64 = 100i64
    while fi < 6i64 {
      let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_fib, fi, 0i64, cont_s, delay_s, oc, od)
      st_eq(od[0usize], fa, "fib", passed, failed)
      let fnxt: i64 = fa + fb
      fa = fb
      fb = fnxt
      fi = fi + 1i64
    }

    // 5. cap_delay, max_attempts, max_elapsed
    let r_cap: i64 = sched_cap_delay(kinds, p0, p1, lefts, rights, count, r_exp, 350i64)
    let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_cap, 2i64, 0i64, cont_s, delay_s, oc, od)
    st_eq(od[0usize], 350i64, "cap", passed, failed)

    let r_ma: i64 = sched_max_attempts(kinds, p0, p1, lefts, rights, count, r_cap, 3i64)
    let m2: bool = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_ma, 2i64, 0i64, cont_s, delay_s, oc, od)
    let m3: bool = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_ma, 3i64, 0i64, cont_s, delay_s, oc, od)
    st_ok(m2 && !m3, "max_attempts", passed, failed)

    let r_ma0: i64 = sched_max_attempts(kinds, p0, p1, lefts, rights, count, r_fix, 0i64)
    st_ok(!sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_ma0, 0i64, 0i64, cont_s, delay_s, oc, od), "ma0", passed, failed)

    let r_me: i64 = sched_max_elapsed(kinds, p0, p1, lefts, rights, count, r_fix, 120i64)
    let e0: bool = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_me, 0i64, 0i64, cont_s, delay_s, oc, od)
    let e1: bool = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_me, 1i64, 50i64, cont_s, delay_s, oc, od)
    let e2: bool = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_me, 2i64, 100i64, cont_s, delay_s, oc, od)
    st_ok(e0 && e1 && !e2, "max_elapsed", passed, failed)

    // 6. jitter_pct determinism & bounds [delay-span, delay+span]
    let r_ja: i64 = sched_jitter_pct(kinds, p0, p1, lefts, rights, count, r_exp, 42i64, 25i64)
    let r_jb: i64 = sched_jitter_pct(kinds, p0, p1, lefts, rights, count, r_exp, 42i64, 25i64)
    let mut j_ok: bool = true
    let mut a_idx: i64 = 0i64
    while a_idx < 6i64 {
      let base: i64 = eval_exponential(100i64, 200i64, a_idx)
      let span: i64 = sat_mul_pct(base, 25i64)
      let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_ja, a_idx, 0i64, cont_s, delay_s, oc, od)
      let da: i64 = od[0usize]
      let _ = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_jb, a_idx, 0i64, cont_s, delay_s, oc, od)
      let db: i64 = od[0usize]
      if da != db || da < (base - span) || da > (base + span) || da < 0i64 { j_ok = false }
      a_idx = a_idx + 1i64
    }
    st_ok(j_ok, "jitter", passed, failed)

    // 7. intersect & union
    let r_a: i64 = sched_max_attempts(kinds, p0, p1, lefts, rights, count, r_fix, 2i64)
    let r_b: i64 = sched_max_attempts(kinds, p0, p1, lefts, rights, count, r_lin, 4i64)
    let r_int: i64 = sched_intersect(kinds, p0, p1, lefts, rights, count, r_a, r_b)
    let i1: bool = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_int, 1i64, 0i64, cont_s, delay_s, oc, od)
    st_ok(i1 && od[0usize] == 125i64, "intersect 1", passed, failed)
    st_ok(!sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_int, 2i64, 0i64, cont_s, delay_s, oc, od), "intersect 2", passed, failed)

    let r_uni: i64 = sched_union(kinds, p0, p1, lefts, rights, count, r_a, r_b)
    let u1: bool = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_uni, 1i64, 0i64, cont_s, delay_s, oc, od)
    st_ok(u1 && od[0usize] == 50i64, "union 1", passed, failed)
    let u3: bool = sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_uni, 3i64, 0i64, cont_s, delay_s, oc, od)
    st_ok(u3 && od[0usize] == 175i64, "union 3", passed, failed)
    st_ok(!sched_eval(kinds, p0, p1, lefts, rights, count[0usize], r_uni, 4i64, 0i64, cont_s, delay_s, oc, od), "union 4", passed, failed)

    // 8. retry_schedule: ok, fatal, exhausted
    outcomes[0usize] = OP_RETRYABLE_ERR
    outcomes[1usize] = OP_RETRYABLE_ERR
    outcomes[2usize] = OP_OK
    cb_init(cb)
    retry_schedule(kinds, p0, p1, lefts, rights, count[0usize], r_ma, outcomes, 3usize, false, cb, 3i64, 2i64, 500i64, 0i64, stats)
    st_ok(stats[0usize] == RETRY_OK && stats[1usize] == 3i64 && stats[2usize] == 300i64, "retry ok", passed, failed)

    outcomes[0usize] = OP_FATAL_ERR
    retry_schedule(kinds, p0, p1, lefts, rights, count[0usize], r_ma, outcomes, 1usize, false, cb, 3i64, 2i64, 500i64, 0i64, stats)
    st_ok(stats[0usize] == RETRY_FATAL && stats[1usize] == 1i64 && stats[2usize] == 0i64, "retry fatal", passed, failed)

    outcomes[0usize] = OP_RETRYABLE_ERR
    retry_schedule(kinds, p0, p1, lefts, rights, count[0usize], r_ma, outcomes, 1usize, false, cb, 3i64, 2i64, 500i64, 0i64, stats)
    st_ok(stats[0usize] == RETRY_EXHAUSTED && stats[1usize] == 4i64, "retry exhausted", passed, failed)

    // 9. CircuitBreaker lifecycle + integrated retry
    cb_init(cb)
    st_ok(cb_allow(cb, 0i64, 500i64), "cb init", passed, failed)
    cb_record_failure(cb, 10i64, 2i64)
    st_eq(cb[0usize], CB_CLOSED, "cb stay closed", passed, failed)
    cb_record_failure(cb, 20i64, 2i64)
    st_ok(cb[0usize] == CB_OPEN && !cb_allow(cb, 100i64, 500i64), "cb open", passed, failed)
    st_ok(cb_allow(cb, 520i64, 500i64) && cb[0usize] == CB_HALF_OPEN && !cb_allow(cb, 521i64, 500i64), "cb half-open", passed, failed)
    cb_record_failure(cb, 530i64, 2i64)
    st_eq(cb[0usize], CB_OPEN, "cb reopen", passed, failed)
    st_ok(cb_allow(cb, 1030i64, 500i64), "cb retry probe", passed, failed)
    cb_record_success(cb, 2i64)
    st_ok(cb[0usize] == CB_HALF_OPEN && cb_allow(cb, 1040i64, 500i64), "cb probe 2", passed, failed)
    cb_record_success(cb, 2i64)
    st_eq(cb[0usize], CB_CLOSED, "cb closed", passed, failed)

    cb_init(cb)
    outcomes[0usize] = OP_RETRYABLE_ERR
    retry_schedule(kinds, p0, p1, lefts, rights, count[0usize], r_fix, outcomes, 1usize, true, cb, 2i64, 1i64, 1000i64, 0i64, stats)
    st_ok(stats[0usize] == RETRY_CIRCUIT_OPEN && stats[1usize] == 2i64, "retry cb open", passed, failed)

    if as_json {
      out_str("{\"mode\":\"selftest\",\"passed\":")
      out_i64(passed[0usize])
      out_str(",\"failed\":")
      out_i64(failed[0usize])
      out_str(",\"ok\":")
      if failed[0usize] == 0i64 { out_str("true") } else { out_str("false") }
      out_str("}\n")
    } else {
      out_str("selftest: ")
      out_i64(passed[0usize])
      out_str(" passed, ")
      out_i64(failed[0usize])
      out_str(" failed\n")
    }
    stdout_flush()
    if failed[0usize] == 0i64 { 0i32 } else { 1i32 }
  }
}

// ---------- CLI Plan Parser & Printer ----------

fn parse_base_schedule(
  argc: i64,
  idx_ref: &mut [i64],
  arg_buf: &mut [u8],
  len_buf: &mut [usize],
  val_buf: &mut [i64],
  kinds: &mut [i64], p0: &mut [i64], p1: &mut [i64],
  lefts: &mut [i64], rights: &mut [i64], count: &mut [i64]
) -> i64 {
  let idx: i64 = idx_ref[0usize]
  if !read_arg(idx, argc, arg_buf, len_buf) {
    let _ = fail("missing schedule kind (expected fixed|linear|exponential|fibonacci)")
    return -1i64
  }
  let kn: usize = len_buf[0usize]
  if eq_lit(arg_buf, kn, "fixed") {
    if !read_arg(idx + 1i64, argc, arg_buf, len_buf) ||
       !parse_u63_max(arg_buf, len_buf[0usize], MAX_DELAY_MS, val_buf) {
      let _ = fail("fixed requires non-negative <ms> within range")
      return -1i64
    }
    idx_ref[0usize] = idx + 2i64
    return sched_fixed(kinds, p0, p1, lefts, rights, count, val_buf[0usize])
  }
  if eq_lit(arg_buf, kn, "linear") {
    if !read_arg(idx + 1i64, argc, arg_buf, len_buf) ||
       !parse_u63_max(arg_buf, len_buf[0usize], MAX_DELAY_MS, val_buf) {
      let _ = fail("linear requires non-negative <base_ms> within range")
      return -1i64
    }
    let base: i64 = val_buf[0usize]
    if !read_arg(idx + 2i64, argc, arg_buf, len_buf) ||
       !parse_u63_max(arg_buf, len_buf[0usize], MAX_DELAY_MS, val_buf) {
      let _ = fail("linear requires non-negative <step_ms> within range")
      return -1i64
    }
    let step: i64 = val_buf[0usize]
    idx_ref[0usize] = idx + 3i64
    return sched_linear(kinds, p0, p1, lefts, rights, count, base, step)
  }
  if eq_lit(arg_buf, kn, "exponential") {
    if !read_arg(idx + 1i64, argc, arg_buf, len_buf) ||
       !parse_u63_max(arg_buf, len_buf[0usize], MAX_DELAY_MS, val_buf) {
      let _ = fail("exponential requires non-negative <base_ms> within range")
      return -1i64
    }
    let base: i64 = val_buf[0usize]
    if !read_arg(idx + 2i64, argc, arg_buf, len_buf) ||
       !parse_u63_max(arg_buf, len_buf[0usize], 1000000i64, val_buf) {
      let _ = fail("exponential requires non-negative <factor_pct> (0..=1000000)")
      return -1i64
    }
    let factor: i64 = val_buf[0usize]
    idx_ref[0usize] = idx + 3i64
    return sched_exponential(kinds, p0, p1, lefts, rights, count, base, factor)
  }
  if eq_lit(arg_buf, kn, "fibonacci") {
    if !read_arg(idx + 1i64, argc, arg_buf, len_buf) ||
       !parse_u63_max(arg_buf, len_buf[0usize], MAX_DELAY_MS, val_buf) {
      let _ = fail("fibonacci requires non-negative <base_ms> within range")
      return -1i64
    }
    idx_ref[0usize] = idx + 2i64
    return sched_fibonacci(kinds, p0, p1, lefts, rights, count, val_buf[0usize])
  }
  let _ = fail_with_arg("unknown schedule kind: ", arg_buf, kn)
  -1i64
}

fn print_help() {
  out_str("phase_retry 0.1.0 - Pure safe Phase composable Schedule & Retry\n")
  out_str("Usage:\n")
  out_str("  phase_retry --help | -h\n")
  out_str("  phase_retry --version | -V\n")
  out_str("  phase_retry --selftest [--json]\n")
  out_str("  phase_retry --plan <kind> <params...> [combinators...] [--json]\n")
  out_str("Kinds:\n")
  out_str("  fixed <ms>\n")
  out_str("  linear <base_ms> <step_ms>\n")
  out_str("  exponential <base_ms> <factor_pct>\n")
  out_str("  fibonacci <base_ms>\n")
  out_str("Combinators:\n")
  out_str("  --cap <max_ms>\n")
  out_str("  --max-attempts <n>       (alias: --attempts <n>)\n")
  out_str("  --max-elapsed <total_ms>\n")
  out_str("  --jitter <seed> <pct>    (pct 0..=100, deterministic splitmix64)\n")
  out_str("  --intersect <kind> <params...>\n")
  out_str("  --union <kind> <params...>\n")
  out_str("  --json\n")
  stdout_flush()
}

fn run_plan(argc: i64, start_idx: i64, arg_buf: &mut [u8], len_buf: &mut [usize], val_buf: &mut [i64]) -> i32 {
  region pl {
    let mut kinds = alloc<i64>(MAX_NODES) in pl
    let mut p0 = alloc<i64>(MAX_NODES) in pl
    let mut p1 = alloc<i64>(MAX_NODES) in pl
    let mut lefts = alloc<i64>(MAX_NODES) in pl
    let mut rights = alloc<i64>(MAX_NODES) in pl
    let mut count = alloc<i64>(1usize) in pl
    let mut idx_ref = alloc<i64>(1usize) in pl
    let mut cont_s = alloc<i64>(MAX_NODES) in pl
    let mut delay_s = alloc<i64>(MAX_NODES) in pl
    let mut oc = alloc<i64>(1usize) in pl
    let mut od = alloc<i64>(1usize) in pl
    let mut delays = alloc<i64>(MAX_STEPS as usize) in pl

    count[0usize] = 0i64
    idx_ref[0usize] = start_idx

    let mut root: i64 = parse_base_schedule(
      argc, idx_ref, arg_buf, len_buf, val_buf,
      kinds, p0, p1, lefts, rights, count
    )
    if root < 0i64 { return 2i32 }

    let mut as_json: bool = false
    let mut has_bound: bool = false

    while idx_ref[0usize] < argc {
      let cur: i64 = idx_ref[0usize]
      if !read_arg(cur, argc, arg_buf, len_buf) {
        return fail("invalid or oversized argument")
      }
      let an: usize = len_buf[0usize]
      if eq_lit(arg_buf, an, "--json") {
        as_json = true
        idx_ref[0usize] = cur + 1i64
      } else if eq_lit(arg_buf, an, "--cap") {
        if !read_arg(cur + 1i64, argc, arg_buf, len_buf) ||
           !parse_u63_max(arg_buf, len_buf[0usize], MAX_DELAY_MS, val_buf) {
          return fail("--cap requires non-negative <max_ms>")
        }
        root = sched_cap_delay(kinds, p0, p1, lefts, rights, count, root, val_buf[0usize])
        if root < 0i64 { return fail("schedule node limit exceeded") }
        idx_ref[0usize] = cur + 2i64
      } else if eq_lit(arg_buf, an, "--max-attempts") || eq_lit(arg_buf, an, "--attempts") {
        if !read_arg(cur + 1i64, argc, arg_buf, len_buf) ||
           !parse_u63_max(arg_buf, len_buf[0usize], MAX_STEPS, val_buf) {
          return fail("--max-attempts requires integer in 0..=1024")
        }
        root = sched_max_attempts(kinds, p0, p1, lefts, rights, count, root, val_buf[0usize])
        if root < 0i64 { return fail("schedule node limit exceeded") }
        has_bound = true
        idx_ref[0usize] = cur + 2i64
      } else if eq_lit(arg_buf, an, "--max-elapsed") {
        if !read_arg(cur + 1i64, argc, arg_buf, len_buf) ||
           !parse_u63_max(arg_buf, len_buf[0usize], MAX_DELAY_MS, val_buf) {
          return fail("--max-elapsed requires non-negative <total_ms>")
        }
        root = sched_max_elapsed(kinds, p0, p1, lefts, rights, count, root, val_buf[0usize])
        if root < 0i64 { return fail("schedule node limit exceeded") }
        has_bound = true
        idx_ref[0usize] = cur + 2i64
      } else if eq_lit(arg_buf, an, "--jitter") {
        if !read_arg(cur + 1i64, argc, arg_buf, len_buf) ||
           !parse_u63_max(arg_buf, len_buf[0usize], 9223372036854775806i64, val_buf) {
          return fail("--jitter requires non-negative <seed>")
        }
        let seed: i64 = val_buf[0usize]
        if !read_arg(cur + 2i64, argc, arg_buf, len_buf) ||
           !parse_u63_max(arg_buf, len_buf[0usize], 100i64, val_buf) {
          return fail("--jitter requires <pct> in 0..=100")
        }
        let pct: i64 = val_buf[0usize]
        root = sched_jitter_pct(kinds, p0, p1, lefts, rights, count, root, seed, pct)
        if root < 0i64 { return fail("schedule node limit exceeded") }
        idx_ref[0usize] = cur + 3i64
      } else if eq_lit(arg_buf, an, "--intersect") {
        idx_ref[0usize] = cur + 1i64
        let rhs: i64 = parse_base_schedule(
          argc, idx_ref, arg_buf, len_buf, val_buf,
          kinds, p0, p1, lefts, rights, count
        )
        if rhs < 0i64 { return 2i32 }
        root = sched_intersect(kinds, p0, p1, lefts, rights, count, root, rhs)
        if root < 0i64 { return fail("schedule node limit exceeded") }
      } else if eq_lit(arg_buf, an, "--union") {
        idx_ref[0usize] = cur + 1i64
        let rhs: i64 = parse_base_schedule(
          argc, idx_ref, arg_buf, len_buf, val_buf,
          kinds, p0, p1, lefts, rights, count
        )
        if rhs < 0i64 { return 2i32 }
        root = sched_union(kinds, p0, p1, lefts, rights, count, root, rhs)
        if root < 0i64 { return fail("schedule node limit exceeded") }
      } else {
        return fail_with_arg("unknown flag: ", arg_buf, an)
      }
    }

    let limit: i64 = if has_bound { MAX_STEPS } else { DEFAULT_PREVIEW_STEPS }
    let mut emitted: i64 = 0i64
    let mut total_ms: i64 = 0i64
    let mut step: i64 = 0i64
    while step < limit {
      let keep: bool = sched_eval(
        kinds, p0, p1, lefts, rights, count[0usize], root,
        step, total_ms, cont_s, delay_s, oc, od
      )
      if !keep {
        step = limit
      } else {
        let d: i64 = od[0usize]
        delays[emitted as usize] = d
        emitted = emitted + 1i64
        total_ms = sat_add(total_ms, d)
        step = step + 1i64
      }
    }

    if as_json {
      out_str("{\"mode\":\"plan\",\"count\":")
      out_i64(emitted)
      out_str(",\"total_ms\":")
      out_i64(total_ms)
      out_str(",\"delays_ms\":[")
      let mut i: i64 = 0i64
      while i < emitted {
        if i > 0i64 { out_str(",") }
        out_i64(delays[i as usize])
        i = i + 1i64
      }
      out_str("]}\n")
    } else {
      let mut i: i64 = 0i64
      while i < emitted {
        out_str("attempt ")
        out_i64(i)
        out_str(": ")
        out_i64(delays[i as usize])
        out_str(" ms\n")
        i = i + 1i64
      }
      out_str("total: ")
      out_i64(emitted)
      out_str(" delays, ")
      out_i64(total_ms)
      out_str(" ms\n")
    }
    stdout_flush()
    0i32
  }
}

fn main() -> i32 {
  let argc: i64 = cli_arg_count()
  if argc <= 1i64 {
    return fail("missing command (use --help, --selftest, or --plan)")
  }
  region cli {
    let mut arg_buf = alloc<u8>(MAX_ARG_BYTES) in cli
    let mut len_buf = alloc<usize>(1usize) in cli
    let mut val_buf = alloc<i64>(1usize) in cli

    if !read_arg(1i64, argc, arg_buf, len_buf) {
      return fail("invalid or oversized argument")
    }
    let a1n: usize = len_buf[0usize]

    if eq_lit(arg_buf, a1n, "-h") || eq_lit(arg_buf, a1n, "--help") {
      if argc != 2i64 { return fail("unexpected extra argument after --help") }
      print_help()
      return 0i32
    }
    if eq_lit(arg_buf, a1n, "-V") || eq_lit(arg_buf, a1n, "--version") {
      if argc != 2i64 { return fail("unexpected extra argument after --version") }
      out_str("phase_retry 0.1.0\n")
      stdout_flush()
      return 0i32
    }
    if eq_lit(arg_buf, a1n, "--selftest") {
      let mut as_json: bool = false
      let mut i: i64 = 2i64
      while i < argc {
        if !read_arg(i, argc, arg_buf, len_buf) {
          return fail("invalid or oversized argument")
        }
        if eq_lit(arg_buf, len_buf[0usize], "--json") {
          as_json = true
        } else {
          return fail_with_arg("unexpected argument with --selftest: ", arg_buf, len_buf[0usize])
        }
        i = i + 1i64
      }
      return run_selftest(as_json)
    }
    if eq_lit(arg_buf, a1n, "--plan") {
      return run_plan(argc, 2i64, arg_buf, len_buf, val_buf)
    }
    fail_with_arg("unknown command: ", arg_buf, a1n)
  }
}
