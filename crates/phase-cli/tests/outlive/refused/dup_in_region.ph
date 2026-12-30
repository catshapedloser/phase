struct K { t: tensor<u8>[64], n: i64 }
fn main() -> i32 { let s = K(tensor<u8>[64](65), 1); let mut t = K(tensor<u8>[64](1), 1); region a { t = dup(s) }; region b { let w = alloc<u8>(4096) in b; for j in 0..4096 { w[j] = 90 }; println("{t.t[t.n]} {w[1]}") }; 0 }
