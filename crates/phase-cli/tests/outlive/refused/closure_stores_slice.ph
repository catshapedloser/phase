struct Card { name: str, n: i64 }
struct Keep { t: tensor<u8>[64], n: i64 }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn view(b: &[u8]) -> str { bytes_to_str(b, 4) }
fn reset(k: &mut Keep) { k.t = mkt(66) }
fn first(b: &[u8]) -> u8 { b[0] }
struct S { b: &[u8], n: i64 }
fn main() -> i32 { let mut t = mkt(65); let z = mkt(1); let mut c = S(z.as_flat(), 1); let f = |q: &mut S, b: &[u8]| { q.b = b; 1 }; println("{f(&mut c, &t)}"); t = mkt(66); println("{c.b[1]}"); 0 }
