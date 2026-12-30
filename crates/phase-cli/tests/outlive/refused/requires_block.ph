struct Keep { t: tensor<u8>[64], n: i64 }
fn f(k: &mut Keep) requires { k.t = tensor<u8>[64](66); true } { k.n = 2 }
fn main() -> i32 { let mut k = Keep(tensor<u8>[64](65), 1); let s = k.t.as_flat(); f(&mut k); println("{s[k.n]}"); 0 }
