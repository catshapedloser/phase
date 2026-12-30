struct Keep { t: tensor<u8>[64], n: i64 }
fn f(k: &mut Keep, g: fn(&mut Keep) -> bool) requires g(k) { k.n = 2 }
fn main() -> i32 { let mut k = Keep(tensor<u8>[64](65), 1); let s = k.t.as_flat(); f(&mut k, |q: &mut Keep| { q.t = tensor<u8>[64](66); true }); println("{s[k.n]}"); 0 }
