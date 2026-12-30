// a local with the name of a function hides it here, but the build still calls the function
struct Keep { t: tensor<u8>[64], n: i64 }
fn reset(k: &mut Keep) { k.t = tensor<u8>[64](66) }
fn main() -> i32 { let mut k = Keep(tensor<u8>[64](65), 1); let s = k.t.as_flat(); let reset = 1; reset(&mut k); println("{s[1]}"); 0 }
