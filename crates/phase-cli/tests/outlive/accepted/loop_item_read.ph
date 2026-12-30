// prints: 266 65
struct K { t: tensor<u8>[64], n: i64 }
struct W { k: K, m: i64 }
fn mk(v: u8) -> K { K(tensor<u8>[64](v), 1) }
fn reset(k: &mut K) { k.t = tensor<u8>[64](99) }
fn bump(k: &mut K) { k.n += 1 }
fn first(k: &K) -> i64 { k.t[k.n] as i64 }
fn eat(k: K) -> i64 { k.n }
fn main() -> i32 { let n = cli_arg_count() as i64; let mut ks = [mk(65), mk(67)]; let mut s = 0; for k in &ks { s += first(&k) + k.n + k.t[n] as i64 }; println("{s} {first(&ks[0])}"); 0 }
