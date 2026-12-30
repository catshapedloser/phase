// a closure that a function hands back forgets what calling it can free
struct Keep { t: tensor<u8>[64], n: i64 }
fn mk(k: &mut Keep) -> aff fn(i64) -> i64 { |j: i64| { k.t = tensor<u8>[64](66); j } }
fn main() -> i32 { let mut k = Keep(tensor<u8>[64](65), 1); let go = mk(&mut k); let s = k.t.as_flat(); go(1); println("{s[1]}"); 0 }
