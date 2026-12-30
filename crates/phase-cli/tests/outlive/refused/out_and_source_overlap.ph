struct B { data: tensor<u8>[64], n: i64 }
struct W { out: &mut B, body: &[u8] }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn step(p: &mut W) -> i64 { p.out.data = mkt(66); p.body[0] as i64 }
fn main() -> i32 { let mut b = B(mkt(65), 1); let v = b.data.as_flat(); let mut w = W(&mut b, v); println("{step(&mut w)}"); 0 }
