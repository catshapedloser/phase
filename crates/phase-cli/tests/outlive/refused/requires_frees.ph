struct Keep { t: tensor<u8>[64], n: i64 }
fn reset(k: &mut Keep) -> bool { k.t = tensor<u8>[64](66); true }
fn f(k: &mut Keep, n: i64) requires reset(k) { k.n = n }
fn main() -> i32 { let mut k = Keep(tensor<u8>[64](65), 1); let s = k.t.as_flat(); f(&mut k, 2); println("{s[k.n]}"); 0 }
