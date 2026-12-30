struct V { t: &tensor<u8>[64] }
fn mk() -> V { let b = tensor<u8>[64](65); V(&b) }
fn main() -> i32 { let v = mk(); println("{v.t[3]}"); 0 }
