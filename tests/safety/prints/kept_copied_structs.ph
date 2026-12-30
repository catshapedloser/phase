// prints: 7 8 7 50 50 3 50 1 1 11 5 9 150 11 8 77 20 21 22 24 0 5 7 5 22 91 5 1 94 1 91 984 0 1000
// fixed: in the compiler written in Phase a copied struct was the same struct, so a change to one changed the other (issue 101)

struct P { x: i64, y: i64 }
struct Big { a1: i64, a2: i64, a3: i64, a4: i64, a5: i64, a6: i64, a7: i64, a8: i64, a9: i64, a10: i64, a11: i64, a12: i64, a13: i64, a14: i64, a15: i64, a16: i64, a17: i64, a18: i64, a19: i64, a20: i64, a21: i64, a22: P, a23: [i64; 2] }
fn set(o: &mut P, v: P) { *o = v }
fn wide() {
  let mut b = Big { a1: 1, a2: 2, a3: 3, a4: 4, a5: 5, a6: 6, a7: 7, a8: 8, a9: 9, a10: 10, a11: 11, a12: 12, a13: 13, a14: 14, a15: 15, a16: 16, a17: 17, a18: 18, a19: 19, a20: 20, a21: 21, a22: P { x: 22, y: 1 }, a23: [23, 24] }
  let c = b
  b.a21 = 0
  b.a22.x = 5
  b.a23[1] = 7
  println("{c.a20} {c.a21} {c.a22.x} {c.a23[1]} {b.a21} {b.a22.x} {b.a23[1]}")
  let mut p = c.a22
  set(&mut p, b.a22)
  b.a22.x = 90
  println("{p.x} {c.a22.x}")
  set(&mut b.a22, p)
  p.x = 91
  println("{p.x} {b.a22.x} {b.a22.y}")
  let mut n = 0
  let mut w = p
  while n < 3 { let old = w; w.x = old.x + 1; w.y = w.x - old.x; n += 1 }
  println("{w.x} {w.y} {p.x}")
}
struct Q { a: P, n: i64, l: [i64; 3] }
fn half(a: P, b: P) -> P { P { x: a.x + (b.x - a.x) / 2, y: b.y - a.y } }
fn pick(a: P, b: P, first: bool) -> P { if first { a } else { b } }
fn bump(p: &mut P) { p.x += 100 }
fn both(p: P, q: &mut P) -> i64 { q.x = 50; p.x }
fn same(p: P) -> P { p }
fn main() {
  let mut a = P { x: 1, y: 2 }
  let r = &mut a
  *r = P { x: 7, y: 8 }
  println("{a.x} {a.y}")
  println("{both(a, &mut a)} {a.x}")
  let mut s = same(a)
  s.x = 3
  println("{a.x} {s.x}")
  let mut q = Q { a: a, n: 1, l: [1, 2, 3] }
  let mut z = q
  z.a.x = 11
  z.l[0] = 9
  z.n = 5
  println("{q.a.x} {q.n} {q.l[0]} {z.a.x} {z.n} {z.l[0]}")
  bump(&mut q.a)
  println("{q.a.x} {z.a.x}")
  z = q
  q.a.y = 77
  println("{z.a.y} {q.a.y}")
  wide()
  let mut near = P { x: 0, y: 0 }
  let far = P { x: 1000, y: 7 }
  for i in 0..9 { let was = near; near = half(near, far); let kept = pick(near, was, i % 3 != 0); near = kept }
  println("{near.x} {near.y} {far.x}")
}
