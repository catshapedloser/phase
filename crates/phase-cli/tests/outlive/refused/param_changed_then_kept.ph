struct Keep { t: tensor<u8>[64], n: i64 }
fn go(k: Keep) -> Keep { k.t = tensor<u8>[64](66); k }
fn main() -> i32 { let x = Keep(tensor<u8>[64](65), 1); let s = x.t.as_flat(); let y = go(x); println("{s[1]}{y.n}"); 0 }
