struct B { data: tensor<u8>[64], n: i64 }
struct In { b: &mut B, k: i64 }
struct Out { i: In, n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn wipe(b: &mut B) { b.data = mkt(66) }
fn step(o: Out) -> i64 { let v = o.i.b.data.as_flat(); let i = o.i; wipe(i.b); v[0] as i64 }
fn main() -> i32 { let mut b = B(mkt(65), 1); println("{step(Out(In(&mut b, 1), 2))}"); 0 }
