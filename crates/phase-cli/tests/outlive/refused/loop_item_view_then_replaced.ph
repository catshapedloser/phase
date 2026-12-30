struct K { t: tensor<u8>[64], n: i64 }
struct W { k: K, m: i64 }
fn mk(v: u8) -> K { K(tensor<u8>[64](v), 1) }
fn reset(k: &mut K) { k.t = tensor<u8>[64](99) }
fn bump(k: &mut K) { k.n += 1 }
fn first(k: &K) -> i64 { k.t[k.n] as i64 }
fn eat(k: K) -> i64 { k.n }
fn main() -> i32 { let n = cli_arg_count() as i64; let mut ks = [mk(65), mk(67)]; let mut i = 0; for k in &ks { let s = k.t.as_flat(); ks[i].t = tensor<u8>[64](70); let z = tensor<u8>[64](90); println("{s[n as usize]} {z[0]}"); i += 1 }; 0 }
