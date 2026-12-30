fn go() -> &[u8] { return tensor<u8>[64](65).as_flat() }
fn main() -> i32 { let s = go(); let z = tensor<u8>[64](90); println("{s[1]}{z[1]}"); 0 }
