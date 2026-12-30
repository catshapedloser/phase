struct Keep { t: tensor<u8>[64] }
struct R { k: &mut Keep }
fn go(r: &R) -> &[u8] { r.k.t.as_flat() }
fn main() -> i32 { let mut k = Keep(tensor<u8>[64](65)); let r = R(&mut k); let s = go(&r); r.k.t = tensor<u8>[64](66); println("{s[1]}"); 0 }
