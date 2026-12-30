// std/sim.ph: Pure safe Phase seeded deterministic simulator
// (TigerBeetle VOPR / FoundationDB simulation pattern).
// Zero ambient randomness or wall clocks: explicit SplitMix64 SimRng,
// monotonic SimClock, configurable SimFaults (drop/delay/reorder/crash),
// and deterministic (tick, seq)-ordered binary min-heap SimLoop.

pub const SIM_OK: i64 = 0
pub const SIM_ERR_INVALID_NODE: i64 = -1
pub const SIM_ERR_INVALID_FAULTS: i64 = -2
pub const SIM_ERR_CLOCK_BACKWARDS: i64 = -3
pub const SIM_ERR_EMPTY: i64 = -4

pub const SIM_EV_MSG: i64 = 1
pub const SIM_EV_CRASH: i64 = 2
pub const SIM_EV_RECOVER: i64 = 3
pub const SIM_EV_TIMER: i64 = 4

pub const SIM_SEND_QUEUED: i64 = 1
pub const SIM_SEND_DROPPED: i64 = 2

pub const SIM_STEP_IDLE: i64 = 0
pub const SIM_STEP_DELIVERED: i64 = 1
pub const SIM_STEP_DROPPED_DOWN: i64 = 2
pub const SIM_STEP_CRASHED: i64 = 3
pub const SIM_STEP_RECOVERED: i64 = 4
pub const SIM_STEP_TIMER: i64 = 5

pub struct SimRng {
  pub state: u64,
  pub calls: u64,
}

pub fn sim_rng_new(seed: u64) -> SimRng {
  SimRng(seed, 0u64)
}

// SplitMix64 (Steele et al. 2014): exact bit-reproducible 64-bit PRNG.
pub fn sim_rng_next_u64(rng: &mut SimRng) -> u64 {
  rng.state = wrapping_add(rng.state, 0x9e3779b97f4a7c15u64)
  rng.calls = rng.calls + 1u64
  let mut z = rng.state
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

// Unbiased uniform integer in [0, bound). Fail-closed returns 0 when bound == 0.
pub fn sim_rng_range_u64(rng: &mut SimRng, bound: u64) -> u64 {
  if bound <= 1u64 {
    return 0u64
  }
  let thresh = wrapping_sub(0u64, bound) % bound
  let mut r = sim_rng_next_u64(rng)
  while r < thresh {
    r = sim_rng_next_u64(rng)
  }
  r % bound
}

// Basis-points Bernoulli trial (bps in 0..=10000).
pub fn sim_rng_chance_bps(rng: &mut SimRng, bps: u64) -> bool {
  if bps == 0u64 {
    return false
  }
  if bps >= 10000u64 {
    return true
  }
  sim_rng_range_u64(rng, 10000u64) < bps
}

pub struct SimClock {
  pub now: u64,
  pub steps: u64,
}

pub fn sim_clock_new(start_tick: u64) -> SimClock {
  SimClock(start_tick, 0u64)
}

pub fn sim_clock_now(clk: &SimClock) -> u64 {
  clk.now
}

// Fail-closed monotonic clock advance: rejects target < clk.now.
pub fn sim_clock_advance(clk: &mut SimClock, target: u64) -> bool {
  if target < clk.now {
    return false
  }
  clk.now = target
  clk.steps = clk.steps + 1u64
  true
}

pub fn sim_clock_step(clk: &mut SimClock, delta: u64) {
  clk.now = wrapping_add(clk.now, delta)
  clk.steps = clk.steps + 1u64
}

pub struct SimFaults {
  pub drop_bps: u64,
  pub delay_bps: u64,
  pub max_delay: u64,
  pub reorder_bps: u64,
  pub max_reorder: u64,
  pub crash_bps: u64,
  pub crash_duration: u64,
  pub dropped: u64,
  pub delayed: u64,
  pub reordered: u64,
  pub crashed: u64,
  pub delivered: u64,
  pub dropped_while_down: u64,
}

pub fn sim_faults_none() -> SimFaults {
  SimFaults(0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64)
}

pub fn sim_faults_new(
  drop_bps: u64,
  delay_bps: u64,
  max_delay: u64,
  reorder_bps: u64,
  max_reorder: u64,
  crash_bps: u64,
  crash_duration: u64,
) -> SimFaults {
  SimFaults(
    drop_bps,
    delay_bps,
    max_delay,
    reorder_bps,
    max_reorder,
    crash_bps,
    crash_duration,
    0u64,
    0u64,
    0u64,
    0u64,
    0u64,
    0u64,
  )
}

pub fn sim_faults_valid(f: &SimFaults) -> bool {
  if f.drop_bps > 10000u64 { return false }
  if f.delay_bps > 10000u64 { return false }
  if f.reorder_bps > 10000u64 { return false }
  if f.crash_bps > 10000u64 { return false }
  true
}

fn sim_mix64(h: u64, x: u64) -> u64 {
  let mut z = wrapping_add(h ^ x, 0x9e3779b97f4a7c15u64)
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

pub struct SimLoop {
  pub rng: SimRng,
  pub clock: SimClock,
  pub faults: SimFaults,
  pub node_count: usize,
  pub node_down_until: tensor<u64>[0],
  pub node_state_hash: tensor<u64>[0],
  pub node_recv_count: tensor<u64>[0],
  pub node_last_seq: tensor<u64>[0],
  pub out_of_order_deliveries: u64,
  pub ev_tick: tensor<u64>[0],
  pub ev_seq: tensor<u64>[0],
  pub ev_kind: tensor<i64>[0],
  pub ev_src: tensor<usize>[0],
  pub ev_dst: tensor<usize>[0],
  pub ev_payload: tensor<u64>[0],
  pub q_len: usize,
  pub q_cap: usize,
  pub next_seq: u64,
  pub exec_hash: u64,
  pub last_err: i64,
}

pub fn sim_loop_new(seed: u64, node_count: usize, faults: SimFaults) -> SimLoop {
  let n_alloc = if node_count == 0 { 1 } else { node_count }
  let q_cap: usize = 64
  let err = if node_count == 0 {
    SIM_ERR_INVALID_NODE
  } else if !sim_faults_valid(&faults) {
    SIM_ERR_INVALID_FAULTS
  } else {
    SIM_OK
  }
  let mut init_hash = 0xcbf29ce484222325u64
  init_hash = sim_mix64(init_hash, seed)
  init_hash = sim_mix64(init_hash, node_count as u64)
  SimLoop(
    sim_rng_new(seed),
    sim_clock_new(0u64),
    faults,
    node_count,
    tensor<u64>[n_alloc](0u64),
    tensor<u64>[n_alloc](0xcbf29ce484222325u64),
    tensor<u64>[n_alloc](0u64),
    tensor<u64>[n_alloc](0u64),
    0u64,
    tensor<u64>[q_cap](0u64),
    tensor<u64>[q_cap](0u64),
    tensor<i64>[q_cap](0),
    tensor<usize>[q_cap](0),
    tensor<usize>[q_cap](0),
    tensor<u64>[q_cap](0u64),
    0,
    q_cap,
    1u64,
    init_hash,
    err,
  )
}

fn sim_q_reserve(sim: &mut SimLoop, need: usize) {
  if need <= sim.q_cap {
    return
  }
  let mut ncap = if sim.q_cap < 64 { 64 } else { sim.q_cap }
  while ncap < need {
    ncap = ncap * 2
  }
  let mut nt = tensor<u64>[ncap](0u64)
  let mut ns = tensor<u64>[ncap](0u64)
  let mut nk = tensor<i64>[ncap](0)
  let mut nsrc = tensor<usize>[ncap](0)
  let mut ndst = tensor<usize>[ncap](0)
  let mut np = tensor<u64>[ncap](0u64)

  let ot = sim.ev_tick.as_flat()
  let os = sim.ev_seq.as_flat()
  let ok = sim.ev_kind.as_flat()
  let osrc = sim.ev_src.as_flat()
  let odst = sim.ev_dst.as_flat()
  let op = sim.ev_payload.as_flat()

  for i in 0..sim.q_len {
    nt[i] = ot[i]
    ns[i] = os[i]
    nk[i] = ok[i]
    nsrc[i] = osrc[i]
    ndst[i] = odst[i]
    np[i] = op[i]
  }
  sim.ev_tick = nt
  sim.ev_seq = ns
  sim.ev_kind = nk
  sim.ev_src = nsrc
  sim.ev_dst = ndst
  sim.ev_payload = np
  sim.q_cap = ncap
}

fn sim_ev_less(t_a: u64, s_a: u64, t_b: u64, s_b: u64) -> bool {
  if t_a < t_b {
    return true
  }
  if t_a == t_b && s_a < s_b {
    return true
  }
  false
}

fn sim_ev_swap(sim: &mut SimLoop, a: usize, b: usize) {
  let mut tf = sim.ev_tick.as_flat_mut()
  let tt = tf[a]
  tf[a] = tf[b]
  tf[b] = tt
  let mut sf = sim.ev_seq.as_flat_mut()
  let ts = sf[a]
  sf[a] = sf[b]
  sf[b] = ts
  let mut kf = sim.ev_kind.as_flat_mut()
  let tk = kf[a]
  kf[a] = kf[b]
  kf[b] = tk
  let mut srcf = sim.ev_src.as_flat_mut()
  let tsrc = srcf[a]
  srcf[a] = srcf[b]
  srcf[b] = tsrc
  let mut dstf = sim.ev_dst.as_flat_mut()
  let tdst = dstf[a]
  dstf[a] = dstf[b]
  dstf[b] = tdst
  let mut pf = sim.ev_payload.as_flat_mut()
  let tp = pf[a]
  pf[a] = pf[b]
  pf[b] = tp
}

fn sim_push_event(
  sim: &mut SimLoop,
  tick: u64,
  kind: i64,
  src: usize,
  dst: usize,
  payload: u64,
) -> u64 {
  sim_q_reserve(sim, sim.q_len + 1)
  let seq = sim.next_seq
  sim.next_seq = seq + 1u64
  let mut idx = sim.q_len
  sim.q_len = idx + 1
  let mut tf = sim.ev_tick.as_flat_mut()
  tf[idx] = tick
  let mut sf = sim.ev_seq.as_flat_mut()
  sf[idx] = seq
  let mut kf = sim.ev_kind.as_flat_mut()
  kf[idx] = kind
  let mut srcf = sim.ev_src.as_flat_mut()
  srcf[idx] = src
  let mut dstf = sim.ev_dst.as_flat_mut()
  dstf[idx] = dst
  let mut pf = sim.ev_payload.as_flat_mut()
  pf[idx] = payload

  while idx > 0 {
    let parent_idx = (idx - 1) / 2
    let tf2 = sim.ev_tick.as_flat()
    let sf2 = sim.ev_seq.as_flat()
    let is_less = sim_ev_less(tf2[idx], sf2[idx], tf2[parent_idx], sf2[parent_idx])
    if !is_less {
      break
    }
    sim_ev_swap(sim, idx, parent_idx)
    idx = parent_idx
  }
  seq
}

pub fn sim_crash_node(sim: &mut SimLoop, node: usize, duration: u64) -> bool {
  if sim.last_err != SIM_OK || node >= sim.node_count {
    sim.last_err = SIM_ERR_INVALID_NODE
    return false
  }
  let now = sim.clock.now
  let recover_at = wrapping_add(now, if duration == 0u64 { 1u64 } else { duration })
  let _ = sim_push_event(sim, now, SIM_EV_CRASH, node, node, recover_at)
  let _ = sim_push_event(sim, recover_at, SIM_EV_RECOVER, node, node, recover_at)
  true
}

pub fn sim_schedule_timer(sim: &mut SimLoop, node: usize, delay: u64, payload: u64) -> bool {
  if sim.last_err != SIM_OK || node >= sim.node_count {
    sim.last_err = SIM_ERR_INVALID_NODE
    return false
  }
  let fire_at = wrapping_add(sim.clock.now, delay)
  let _ = sim_push_event(sim, fire_at, SIM_EV_TIMER, node, node, payload)
  true
}

pub fn sim_send(
  sim: &mut SimLoop,
  src: usize,
  dst: usize,
  payload: u64,
  base_latency: u64,
) -> i64 {
  if sim.last_err != SIM_OK {
    return sim.last_err
  }
  if src >= sim.node_count || dst >= sim.node_count {
    sim.last_err = SIM_ERR_INVALID_NODE
    return SIM_ERR_INVALID_NODE
  }
  if !sim_faults_valid(&sim.faults) {
    sim.last_err = SIM_ERR_INVALID_FAULTS
    return SIM_ERR_INVALID_FAULTS
  }

  // Optional crash injection on destination before delivery.
  if sim.faults.crash_bps > 0u64 && sim_rng_chance_bps(&mut sim.rng, sim.faults.crash_bps) {
    let df = sim.node_down_until.as_flat()
    let down_until = df[dst]
    if down_until <= sim.clock.now {
      let dur = if sim.faults.crash_duration > 0u64 {
        1u64 + sim_rng_range_u64(&mut sim.rng, sim.faults.crash_duration)
      } else {
        5u64
      }
      let _ = sim_crash_node(sim, dst, dur)
    }
  }

  // Packet drop injection.
  if sim.faults.drop_bps > 0u64 && sim_rng_chance_bps(&mut sim.rng, sim.faults.drop_bps) {
    sim.faults.dropped = sim.faults.dropped + 1u64
    sim.exec_hash = sim_mix64(sim.exec_hash, 0xdd00u64 ^ payload ^ (src as u64) ^ ((dst as u64) << 16u64))
    return SIM_SEND_DROPPED
  }

  let mut latency = base_latency
  // Delay injection.
  if sim.faults.delay_bps > 0u64 && sim.faults.max_delay > 0u64 {
    if sim_rng_chance_bps(&mut sim.rng, sim.faults.delay_bps) {
      let extra = 1u64 + sim_rng_range_u64(&mut sim.rng, sim.faults.max_delay)
      latency = wrapping_add(latency, extra)
      sim.faults.delayed = sim.faults.delayed + 1u64
    }
  }

  // Reorder injection (adds jitter window so subsequent packets can overtake).
  if sim.faults.reorder_bps > 0u64 && sim.faults.max_reorder > 0u64 {
    if sim_rng_chance_bps(&mut sim.rng, sim.faults.reorder_bps) {
      let jitter = 1u64 + sim_rng_range_u64(&mut sim.rng, sim.faults.max_reorder)
      latency = wrapping_add(latency, jitter)
      sim.faults.reordered = sim.faults.reordered + 1u64
    }
  }

  let deliver_tick = wrapping_add(sim.clock.now, latency)
  let _ = sim_push_event(sim, deliver_tick, SIM_EV_MSG, src, dst, payload)
  SIM_SEND_QUEUED
}

pub fn sim_step(sim: &mut SimLoop) -> i64 {
  if sim.last_err != SIM_OK {
    return sim.last_err
  }
  if sim.q_len == 0 {
    return SIM_STEP_IDLE
  }

  let tf0 = sim.ev_tick.as_flat()
  let sf0 = sim.ev_seq.as_flat()
  let kf0 = sim.ev_kind.as_flat()
  let srcf0 = sim.ev_src.as_flat()
  let dstf0 = sim.ev_dst.as_flat()
  let pf0 = sim.ev_payload.as_flat()
  let tick = tf0[0]
  let seq = sf0[0]
  let kind = kf0[0]
  let src = srcf0[0]
  let dst = dstf0[0]
  let payload = pf0[0]

  let last = sim.q_len - 1
  sim.q_len = last
  if last > 0 {
    sim_ev_swap(sim, 0, last)
    let mut idx: usize = 0
    while true {
      let l = idx * 2 + 1
      let r = idx * 2 + 2
      let mut best = idx
      if l < last {
        let tf = sim.ev_tick.as_flat()
        let sf = sim.ev_seq.as_flat()
        if sim_ev_less(tf[l], sf[l], tf[best], sf[best]) {
          best = l
        }
      }
      if r < last {
        let tf = sim.ev_tick.as_flat()
        let sf = sim.ev_seq.as_flat()
        if sim_ev_less(tf[r], sf[r], tf[best], sf[best]) {
          best = r
        }
      }
      if best == idx {
        break
      }
      sim_ev_swap(sim, idx, best)
      idx = best
    }
  }

  if !sim_clock_advance(&mut sim.clock, tick) {
    sim.last_err = SIM_ERR_CLOCK_BACKWARDS
    return SIM_ERR_CLOCK_BACKWARDS
  }

  let mut h = sim.exec_hash
  h = sim_mix64(h, tick)
  h = sim_mix64(h, seq)
  h = sim_mix64(h, kind as u64)
  h = sim_mix64(h, ((src as u64) << 32u64) | (dst as u64))
  h = sim_mix64(h, payload)

  if kind == SIM_EV_CRASH {
    let mut dm = sim.node_down_until.as_flat_mut()
    if payload > dm[dst] {
      dm[dst] = payload
    }
    sim.faults.crashed = sim.faults.crashed + 1u64
    sim.exec_hash = sim_mix64(h, 0xc4a5u64)
    return SIM_STEP_CRASHED
  }

  if kind == SIM_EV_RECOVER {
    let mut dm = sim.node_down_until.as_flat_mut()
    if dm[dst] <= tick {
      dm[dst] = 0u64
    }
    sim.exec_hash = sim_mix64(h, 0x7ec0u64)
    return SIM_STEP_RECOVERED
  }

  if kind == SIM_EV_TIMER {
    let df = sim.node_down_until.as_flat()
    if df[dst] > tick {
      sim.exec_hash = sim_mix64(h, 0x71d0u64)
      return SIM_STEP_DROPPED_DOWN
    }
    let mut nh = sim.node_state_hash.as_flat_mut()
    nh[dst] = sim_mix64(nh[dst], payload ^ tick)
    sim.exec_hash = sim_mix64(h, 0x7100u64)
    return SIM_STEP_TIMER
  }

  // SIM_EV_MSG
  let df = sim.node_down_until.as_flat()
  if df[dst] > tick {
    sim.faults.dropped_while_down = sim.faults.dropped_while_down + 1u64
    sim.exec_hash = sim_mix64(h, 0xd00du64)
    return SIM_STEP_DROPPED_DOWN
  }

  let ls = sim.node_last_seq.as_flat()
  let prev_seq = ls[dst]
  if seq < prev_seq {
    sim.out_of_order_deliveries = sim.out_of_order_deliveries + 1u64
  } else {
    let mut lsm = sim.node_last_seq.as_flat_mut()
    lsm[dst] = seq
  }

  let mut rc = sim.node_recv_count.as_flat_mut()
  rc[dst] = rc[dst] + 1u64
  let mut nh = sim.node_state_hash.as_flat_mut()
  nh[dst] = sim_mix64(nh[dst], payload ^ (src as u64) ^ tick)
  sim.faults.delivered = sim.faults.delivered + 1u64
  sim.exec_hash = sim_mix64(h, 0xde11u64)
  SIM_STEP_DELIVERED
}

pub fn sim_run_until(sim: &mut SimLoop, max_tick: u64, max_steps: usize) -> u64 {
  let mut steps: usize = 0
  while steps < max_steps && sim.q_len > 0 && sim.last_err == SIM_OK {
    let tf = sim.ev_tick.as_flat()
    let next_tick = tf[0]
    if next_tick > max_tick {
      break
    }
    let _ = sim_step(sim)
    steps += 1
  }
  sim.exec_hash
}

pub fn sim_exec_hash(sim: &SimLoop) -> u64 {
  sim.exec_hash
}

pub fn sim_node_hash(sim: &SimLoop, node: usize) -> u64 {
  if node >= sim.node_count {
    return 0u64
  }
  let nf = sim.node_state_hash.as_flat()
  nf[node]
}

pub fn sim_node_recv_count(sim: &SimLoop, node: usize) -> u64 {
  if node >= sim.node_count {
    return 0u64
  }
  let rf = sim.node_recv_count.as_flat()
  rf[node]
}

pub fn sim_node_is_down(sim: &SimLoop, node: usize) -> bool {
  if node >= sim.node_count {
    return true
  }
  let df = sim.node_down_until.as_flat()
  df[node] > sim.clock.now
}

pub fn sim_pending_events(sim: &SimLoop) -> usize {
  sim.q_len
}

pub fn sim_last_error(sim: &SimLoop) -> i64 {
  sim.last_err
}
