// prints: 67
struct B { data: tensor<u8>[64], n: i64 }
struct A { b: &mut B }
struct P { a: &mut A, src: &[u8] }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn grow(q: &mut A) { q.b.data = mkt(66) }
fn step(p: &mut P) -> i64 { let v = p.src; grow(p.a); let w = p.a.b.data.as_flat(); (v[0] + w[0]) as i64 }
fn main() -> i32 { let t = mkt(1); let mut b = B(mkt(65), 1); let mut a = A(&mut b); let mut p = P(&mut a, t.as_flat()); println("{step(&mut p)}"); 0 }
