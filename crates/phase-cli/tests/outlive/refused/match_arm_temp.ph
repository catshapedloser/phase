// the build frees the unnamed values of a match arm when the arm ends, the check when the line ends
fn main() -> i32 { let s = match 1 { 1 => tensor<u8>[64](65).as_flat(), _ => tensor<u8>[64](66).as_flat() }; let z = tensor<u8>[64](90); println("{s[1]}{z[1]}"); 0 }
