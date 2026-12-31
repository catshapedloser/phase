// Does std::quantum ever change an answer? Thousands of random circuits, each run on a plain simulator that knows
// nothing about it, before and after quantum_simplify. The plain one keeps every number and follows every
// measurement both ways, so it gives the exact chance of every answer, not a sample.
use std::quantum::{QuantumStep, Q_H, Q_S, Q_X, Q_Z, Q_CX, Q_CZ, Q_SWAP, Q_RZ, Q_MEASURE, Q_RESET, quantum_simplify};

const N: usize = 4
const SIZE: usize = 16
const BITS: usize = 3
const PI: f64 = 3.141592653589793

fn dice(luck: &mut [u64], sides: usize) -> usize {
  luck[0] = luck[0] ^ (luck[0] << 13u64)
  luck[0] = luck[0] ^ (luck[0] >> 7u64)
  luck[0] = luck[0] ^ (luck[0] << 17u64)
  ((luck[0] >> 11u64) % (sides as u64)) as usize
}

fn gate(re: &mut [f64], im: &mut [f64], s: QuantumStep) {
  let a = 1usize << s.a
  let b = 1usize << s.b
  for i in 0..SIZE {
    let x = re[i]
    let y = im[i]
    let on = i & a != 0
    if s.kind == Q_RZ {
      let c = cos(s.angle / 2.0)
      let d = if on { sin(s.angle / 2.0) } else { -sin(s.angle / 2.0) }
      re[i] = c * x - d * y
      im[i] = c * y + d * x
    }
    if on && s.kind == Q_S { re[i] = -y; im[i] = x }
    if on && s.kind == Q_S + 1 { re[i] = y; im[i] = -x }
    if on && s.kind == Q_Z { re[i] = -x; im[i] = -y }
    if on && i & b != 0 && s.kind == Q_CZ { re[i] = -x; im[i] = -y }
    let mut o = i
    if !on && (s.kind == Q_H || s.kind == Q_X || s.kind == Q_X + 1) { o = i | a }
    if on && i & b == 0 && s.kind == Q_CX { o = i | b }
    if on && i & b == 0 && s.kind == Q_SWAP { o = (i ^ a) | b }
    if o == i { continue }
    let u = re[o]
    let v = im[o]
    if s.kind == Q_H {
      let r = 0.7071067811865476
      re[i] = r * (x + u); im[i] = r * (y + v); re[o] = r * (x - u); im[o] = r * (y - v)
    } else if s.kind == Q_X + 1 {
      re[i] = v; im[i] = -u; re[o] = -y; im[o] = x
    } else { re[i] = u; im[i] = v; re[o] = x; im[o] = y }
  }
}

// Adds the chance of every answer to `odds`. The numbers shrink with every measurement, so what's left is the chance.
// With `force` 0 or more its bits pick the way at each measurement instead, and the qubits stay as they ended up.
fn follow(steps: &[QuantumStep], from: usize, count: usize, re: &mut [f64], im: &mut [f64], word0: usize, odds: &mut [f64], force: i64) {
  let mut word = word0
  let mut path = force
  for at in from..count {
    let s = steps[at]
    if s.only_if >= 0 && (word >> (s.only_if as usize)) & 1 != s.want as usize { continue }
    if s.kind != Q_MEASURE && s.kind != Q_RESET { gate(re, im, s); continue }
    let a = 1usize << s.a
    if force < 0 {
      let mut re2 = [0.0; 16]
      let mut im2 = [0.0; 16]
      let mut much = 0.0
      for i in 0..SIZE { if i & a != 0 {
        let to = if s.kind == Q_RESET { i ^ a } else { i }
        re2[to] = re[i]; im2[to] = im[i]; much += re[i] * re[i] + im[i] * im[i]
      } }
      if much > 0.00000000000001 { follow(steps, at + 1, count, &mut re2, &mut im2, if s.kind == Q_MEASURE { word | (1usize << s.b) } else { word }, odds, force) }
      for i in 0..SIZE { if i & a != 0 { re[i] = 0.0; im[i] = 0.0 } }
      if s.kind == Q_MEASURE { word = word & !(1usize << s.b) }
    } else {
      let one = path % 2 == 1
      path = path / 2
      for i in 0..SIZE { if (i & a != 0) != one { re[i] = 0.0; im[i] = 0.0 } }
      if s.kind == Q_MEASURE { word = if one { word | (1usize << s.b) } else { word & !(1usize << s.b) } }
      else if one { gate(re, im, QuantumStep(Q_X, s.a, s.a, 0.0, -1, 0)) }
    }
  }
  if force < 0 { for i in 0..SIZE { odds[word] += re[i] * re[i] + im[i] * im[i] } }
}

fn begin(re: &mut [f64], im: &mut [f64], start: usize) {
  for i in 0..SIZE { re[i] = 0.0; im[i] = 0.0 }
  re[start] = 1.0
}

// Mostly turns, because they're what gets joined. Style 0 has only T gates, 1 any angle, 2 almost nothing else but them.
fn build(luck: &mut [u64], steps: &mut [QuantumStep], style: usize, looks: bool) -> usize {
  let count = 8 + dice(luck, 40)
  let mut most = 6
  for i in 0..count {
    let a = dice(luck, N)
    let b = (a + 1 + dice(luck, N - 1)) % N
    let mut kind = Q_RZ
    let what = dice(luck, 10)
    if what < (if style == 2 { 2usize } else { 5usize }) { kind = if dice(luck, 5) < 2 { Q_H } else { 1 + dice(luck, 9) as i64 } }
    if looks && most > 0 && dice(luck, 8) == 0 { most -= 1; kind = if dice(luck, 3) == 0 { Q_RESET } else { Q_MEASURE } }
    let mut angle = 0.0
    if kind == Q_RZ {
      let eighth = dice(luck, 17) as f64 - 8.0
      angle = if style == 1 && dice(luck, 3) > 0 { eighth * 0.37 + dice(luck, 5) as f64 / 7.0 } else { eighth * PI / 4.0 }
      if dice(luck, 40) == 0 { angle = angle + 2000.0 * PI }
    }
    let bits = if kind == Q_MEASURE { dice(luck, BITS) } else { b }
    let maybe = looks && dice(luck, 6) == 0
    steps[i] = QuantumStep(kind, a, bits, angle, if maybe { dice(luck, BITS) as i64 } else { -1 }, dice(luck, 2) as i64)
  }
  count
}

pub fn main() -> i32 {
  let mut luck = [88172645463325252u64; 1]
  let mut wrong = 0
  let mut before = 0usize
  let mut after = 0usize
  let mut worst = 0.0
  region c {
    let steps = alloc<QuantumStep>(64) in c
    let less = alloc<QuantumStep>(64) in c
    let re = alloc<f64>(SIZE) in c
    let im = alloc<f64>(SIZE) in c
    let re2 = alloc<f64>(SIZE) in c
    let im2 = alloc<f64>(SIZE) in c
    let odds = alloc<f64>(8) in c
    let odds2 = alloc<f64>(8) in c
    for round in 0..12000 {
      let looks = round % 4 != 0
      let count = build(&mut luck, steps, round % 3, looks)
      for keep in 0..2 {
        // First only the answers have to match. Then the qubits too, whatever was measured on the way.
        let mut n = count
        for i in 0..count { less[i] = steps[i] }
        if keep == 0 { for q in 0..BITS { less[n] = QuantumStep(Q_MEASURE, q, q, 0.0, -1, 0); steps[n] = less[n]; n += 1 } }
        let m = quantum_simplify(less, n, N, keep == 0)
        for i in 0..n { if steps[i].kind == Q_RZ { before += 1 } }
        for i in 0..m { if less[i].kind == Q_RZ { after += 1 } }
        let mut off = 0.0
        let start = dice(&mut luck, SIZE)
        begin(re, im, start)
        begin(re2, im2, start)
        if keep == 0 {
          for i in 0..8 { odds[i] = 0.0; odds2[i] = 0.0 }
          follow(steps, 0, n, re, im, 0, odds, -1)
          follow(less, 0, m, re2, im2, 0, odds2, -1)
          for i in 0..8 { off = max(off, abs(odds[i] - odds2[i])) }
        } else {
          let way = dice(&mut luck, 65536) as i64
          follow(steps, 0, n, re, im, 0, odds, way)
          follow(less, 0, m, re2, im2, 0, odds2, way)
          // The same up to a phase: |<a|b>|^2 = <a|a><b|b>, and as long as each other.
          let mut aa = 0.0
          let mut bb = 0.0
          let mut cr = 0.0
          let mut ci = 0.0
          for i in 0..SIZE {
            aa += re[i] * re[i] + im[i] * im[i]
            bb += re2[i] * re2[i] + im2[i] * im2[i]
            cr += re[i] * re2[i] + im[i] * im2[i]
            ci += re[i] * im2[i] - im[i] * re2[i]
          }
          off = max(abs(aa - bb), abs(cr * cr + ci * ci - aa * bb))
        }
        worst = max(worst, off)
        if !(off < 0.000000001) { wrong += 1; if wrong < 4 { println("circuit {round}, keep {keep}: off by {off}") } }
      }
    }
  }
  println("24000 checks, {wrong} wrong, turns {before} -> {after}")
  if worst > 0.00000000001 { println("rounding is bigger than expected: {worst}") }
  if wrong == 0 && after < before { println("QUANTUM_SIMPLIFY_OK"); 0 } else { 1 }
}
