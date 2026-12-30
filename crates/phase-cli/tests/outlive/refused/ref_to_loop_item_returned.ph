struct K { t: tensor<u8>[64], n: i64 }
fn best(ks: &[K]) -> &K { for k in ks { if k.n > 3 { return &k } }; &ks[0] }
fn main() -> i32 { let n = cli_arg_count() as i64; let ks = [K(tensor<u8>[64](65), n), K(tensor<u8>[64](67), n + 5), K(tensor<u8>[64](69), n)]; let b = best(&ks); let z = best(&ks); println("{b.t[1]} {b.n} {z.n}"); 0 }
