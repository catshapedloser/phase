struct K { t: tensor<u8>[64], n: i64 }
fn main() -> i32 { let n = cli_arg_count() as i64; let ks = [K(tensor<u8>[64](65), n), K(tensor<u8>[64](67), n + 5), K(tensor<u8>[64](69), n)]; let mut best = &ks[0]; for k in &ks { if k.n > best.n { best = &k } }; println("{best.t[1]} {best.n}"); 0 }
