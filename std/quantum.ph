// std/quantum.ph: makes a quantum circuit smaller before anything runs it, without changing one answer.
//
//   use std::quantum::{QuantumStep, Q_H, Q_RZ, quantum_simplify};
//   let left = quantum_simplify(steps, count, qubits, true)
//
// A simulator pays for a turn (Q_RZ) far more than for the easy gates: each one that matters can double the work.
// So two turns that do the same job become one, however many steps lie between them, and a turn that no measurement
// can ever notice goes away. T then T is one S, and S is an easy gate: a circuit can go from hard to easy.
//
// How it knows. The easy gates only change what a turn is about, so every turn is written down as the question it asks of
// the qubits at the start of the circuit: a row of bits. Two turns are the same job when their rows are the same. One may
// move next to the other only if it doesn't mind the order with every turn, measurement, reset and "if" in between.
// Whatever isn't sure to be safe stays where it was.
// References: Litinski 2019 (arXiv 1808.02892), Zhang and Chen 2019 (arXiv 1903.12456).

pub const Q_GONE: i64 = 0
pub const Q_H: i64 = 1
pub const Q_S: i64 = 2
pub const Q_SDG: i64 = 3
pub const Q_X: i64 = 4
pub const Q_Y: i64 = 5
pub const Q_Z: i64 = 6
pub const Q_CX: i64 = 7
pub const Q_CZ: i64 = 8
pub const Q_SWAP: i64 = 9
pub const Q_RZ: i64 = 10      // turns qubit a by `angle`
pub const Q_MEASURE: i64 = 11 // qubit a, the answer goes in bit b
pub const Q_RESET: i64 = 12

pub const Q_QUARTER: f64 = 1.5707963267948966
const Q_SAME: f64 = 0.000000000001    // closer than this to a quarter turn is a quarter turn
const Q_WIDEST: f64 = 1000.0          // bigger angles have lost too many digits to be added up
const Q_WORK: usize = 400000000       // about a fifth of a second of looking back, at most, for one pass

// One step of a circuit. `only_if` is below 0 when it always happens. Otherwise it only happens when classical
// bits say so, and what `only_if` and `want` mean is up to whoever runs the circuit.
pub copy struct QuantumStep { kind: i64, a: usize, b: usize, angle: f64, only_if: i64, want: i64 }

fn q_ones(v: u64) -> u64 {
  let a = v - ((v >> 1u64) & 0x5555555555555555u64)
  let b = (a & 0x3333333333333333u64) + ((a >> 2u64) & 0x3333333333333333u64)
  let c = (b + (b >> 4u64)) & 0x0F0F0F0F0F0F0F0Fu64
  let d = c + (c >> 8u64)
  let e = d + (d >> 16u64)
  (e + (e >> 32u64)) & 127u64
}

fn q_odd(v: u64) -> bool {
  let a = v ^ (v >> 32u64)
  let b = a ^ (a >> 16u64)
  let c = b ^ (b >> 8u64)
  let d = c ^ (c >> 4u64)
  let e = d ^ (d >> 2u64)
  (e ^ (e >> 1u64)) & 1u64 == 1u64
}

// ---- the table: what every qubit's questions look like from the start of the circuit ----
//
// `half` words say which qubits are flipped (X), `half` more say which are asked about (Z), and one holds the power
// of i in front. Row q is "flip qubit q", row n + q is "is qubit q a 1".

pub fn quantum_table_words(n: usize) -> usize { 2 * n * (2 * ((n + 63) / 64) + 1) }

pub fn quantum_table_start(row: &mut [u64], n: usize) {
  let half = (n + 63) / 64
  let step = 2 * half + 1
  for i in 0..row.len { row[i] = 0u64 }
  for q in 0..n {
    let one = 1u64 << ((q % 64) as u64)
    row[q * step + q / 64] = one
    row[(n + q) * step + half + q / 64] = one
  }
}

fn q_times(row: &mut [u64], half: usize, a: usize, b: usize, turn: u64) {
  let step = 2 * half + 1
  let mut t = row[a * step + 2 * half] + row[b * step + 2 * half] + turn
  for i in 0..half {
    t += 2u64 * q_ones(row[a * step + half + i] & row[b * step + i])
    row[a * step + i] = row[a * step + i] ^ row[b * step + i]
    row[a * step + half + i] = row[a * step + half + i] ^ row[b * step + half + i]
  }
  row[a * step + 2 * half] = t % 4u64
}

fn q_trade(row: &mut [u64], half: usize, a: usize, b: usize) {
  let step = 2 * half + 1
  for i in 0..step { let t = row[a * step + i]; row[a * step + i] = row[b * step + i]; row[b * step + i] = t }
}

fn q_negate(row: &mut [u64], half: usize, a: usize) {
  let at = a * (2 * half + 1) + 2 * half
  row[at] = (row[at] + 2u64) % 4u64
}

// Does one easy gate to the table.
pub fn quantum_table_gate(row: &mut [u64], n: usize, kind: i64, a: usize, b: usize) {
  let half = (n + 63) / 64
  if kind == Q_H { q_trade(row, half, a, n + a) }
  if kind == Q_S { q_times(row, half, a, n + a, 3u64) }
  if kind == Q_SDG { q_times(row, half, a, n + a, 1u64) }
  if kind == Q_X || kind == Q_Y { q_negate(row, half, n + a) }
  if kind == Q_Z || kind == Q_Y { q_negate(row, half, a) }
  if kind == Q_CX { q_times(row, half, a, b, 0u64); q_times(row, half, n + b, n + a, 0u64) }
  if kind == Q_CZ { q_times(row, half, a, n + b, 0u64); q_times(row, half, b, n + a, 0u64) }
  if kind == Q_SWAP { q_trade(row, half, a, b); q_trade(row, half, n + a, n + b) }
}

// ---- turns that can still be joined ----

struct Waiting { half: usize, count: usize, most: usize, next: usize, at: &mut [usize], row: &mut [u64] }

fn q_drop(w: &mut Waiting, k: usize) {
  let step = 2 * w.half + 1
  w.count -= 1
  let last = w.count
  if k != last {
    w.at[k] = w.at[last]
    for i in 0..step { w.row[k * step + i] = w.row[last * step + i] }
  }
}

// Everything that minds the order with this row can't move past it any more. Says where the same row waits, or w.most.
fn q_pass(w: &mut Waiting, rows: &[u64], from: usize) -> usize {
  let half = w.half
  let step = 2 * half + 1
  let mut same = w.most
  let mut k = w.count
  while k > 0 {
    k -= 1
    let o = k * step
    let mut clash = 0u64
    let mut apart = 0u64
    for i in 0..half {
      let x = w.row[o + i]
      let z = w.row[o + half + i]
      clash = clash ^ (x & rows[from + half + i]) ^ (z & rows[from + i])
      apart = apart | (x ^ rows[from + i]) | (z ^ rows[from + half + i])
    }
    // Everything that waits gets along with everything else that waits. So when the same row is here already, nothing
    // is dropped, and the place it was found in stays right.
    if apart == 0u64 { same = k } else if q_odd(clash) { q_drop(w, k) }
  }
  same
}

fn q_near(angle: f64) -> f64 { floor(angle / Q_QUARTER + 0.5) }

// 0 to 3 when the angle is that many quarter turns, or -1.
fn q_quarters(angle: f64) -> i64 {
  if !(abs(angle) < Q_WIDEST) { return -1 }
  let near = q_near(angle)
  if !(abs(angle - near * Q_QUARTER) < Q_SAME) { return -1 }
  (near - 4.0 * floor(near / 4.0)) as i64
}

fn q_pass_over(steps: &mut [QuantumStep], count: usize, n: usize, rows: &mut [u64], w: &mut Waiting, measured: bool) -> bool {
  let half = w.half
  let step = 2 * half + 1
  let mut again = false
  quantum_table_start(rows, n)
  w.count = 0
  for at in 0..count {
    let s = steps[at]
    let flips = s.a * step
    let asks = (n + s.a) * step
    if s.kind == Q_RZ {
      let whole = q_quarters(s.angle)
      if s.only_if < 0 && whole >= 0 {
        // A quarter turn is an easy gate.
        if whole == 1 { quantum_table_gate(rows, n, Q_S, s.a, s.a) }
        if whole == 2 { quantum_table_gate(rows, n, Q_Z, s.a, s.a) }
        if whole == 3 { quantum_table_gate(rows, n, Q_SDG, s.a, s.a) }
        if whole == 0 { steps[at].kind = Q_GONE }
        continue
      }
      let same = q_pass(w, rows, asks)
      if s.only_if >= 0 || !(abs(s.angle) < Q_WIDEST) {
        continue
      }
      if same < w.most {
        let o = same * step + 2 * half
        let first = w.at[same]
        let before = steps[first].angle
        let both = if w.row[o] == rows[asks + 2 * half] { s.angle + before } else { s.angle - before }
        steps[first].kind = Q_GONE
        steps[at].angle = both - 4.0 * Q_QUARTER * floor(both / (4.0 * Q_QUARTER) + 0.5)
        w.at[same] = at
        w.row[o] = rows[asks + 2 * half]
        again = true
        continue
      }
      // Full: the one that waited longest or so stays in its place for good. That's always safe.
      let mut k = w.count
      if k == w.most { k = w.next; w.next = (w.next + 1) % w.most } else { w.count += 1 }
      w.at[k] = at
      for i in 0..step { w.row[k * step + i] = rows[asks + i] }
    } else if s.kind == Q_MEASURE {
      let _ = q_pass(w, rows, asks)
    } else if s.kind == Q_RESET {
      let _ = q_pass(w, rows, asks)
      let _ = q_pass(w, rows, flips)
    } else if s.kind != Q_GONE && s.only_if >= 0 {
      // Maybe it happens, maybe not. Only what has nothing to do with it can move past.
      if s.kind != Q_X { let _ = q_pass(w, rows, asks) }
      if s.kind != Q_Z { let _ = q_pass(w, rows, flips) }
      if s.b != s.a {
        let _ = q_pass(w, rows, (n + s.b) * step)
        let _ = q_pass(w, rows, s.b * step)
      }
    } else { quantum_table_gate(rows, n, s.kind, s.a, s.b) }
  }
  if measured {
    // Nothing that is still waiting was ever in the way of a measurement.
    for k in 0..w.count { steps[w.at[k]].kind = Q_GONE; again = true }
  }
  again
}

// Makes the first `count` steps as few as it can and says how many are left. `measured` is true when only the
// measured bits matter. Say false when somebody still wants the qubits themselves afterwards.
// Up to a phase in front of everything, which no measurement can see, the circuit does exactly the same.
pub fn quantum_simplify(steps: &mut [QuantumStep], count: usize, qubits: usize, measured: bool) -> usize {
  let mut left = min(count, steps.len)
  let mut turns = 0usize
  for i in 0..left {
    if steps[i].a >= qubits { return left }
    if steps[i].b >= qubits && steps[i].kind != Q_MEASURE { return left }
    if steps[i].kind == Q_RZ { turns += 1 }
  }
  if turns == 0 { return left }
  let half = (qubits + 63) / 64
  let most = min(turns, max(64, Q_WORK / turns / half))
  region c {
    let rows = alloc<u64>(quantum_table_words(qubits)) in c
    let mut w = Waiting(half, 0usize, most, 0usize, alloc<usize>(most) in c, alloc<u64>(most * (2 * half + 1)) in c)
    // Joining turns can make an easy gate, and that can bring two others together. It rarely takes more than three.
    for _round in 0..12 {
      let again = q_pass_over(steps, left, qubits, rows, &mut w, measured)
      let mut to = 0usize
      for i in 0..left { if steps[i].kind != Q_GONE { steps[to] = steps[i]; to += 1 } }
      left = to
      if !again { break }
    }
  }
  left
}
