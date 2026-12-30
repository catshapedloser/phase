struct B { data: tensor<u8>[64], n: i64 }
struct A { b: &mut B }
struct P { a: &mut A, k: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn grow(q: &mut A) { q.b.data = mkt(66) }
fn step(p: &mut P) -> i64 { let v = p.a.b.data.as_flat(); grow(p.a); v[0] as i64 }
fn main() -> i32 { let mut b = B(mkt(65), 1); let mut a = A(&mut b); let mut p = P(&mut a, 1); println("{step(&mut p)}"); 0 }
