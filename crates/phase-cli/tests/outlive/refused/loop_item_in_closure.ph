struct Keep { t: tensor<u8>[64], n: i64 }
fn main() -> i32 { let ks = [Keep(tensor<u8>[64](65), 1), Keep(tensor<u8>[64](67), 2)]; for k in &ks { let f = |i: i64| k.t[i] as i64 + k.n; println("{f(1)}") }; println("{ks[0].t[1]}"); 0 }
