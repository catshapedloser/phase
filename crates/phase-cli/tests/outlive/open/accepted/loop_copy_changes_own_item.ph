// prints: 132 3
struct K { t: tensor<u8>[64], n: i64 }
struct W { k: K, m: i64 }
enum E { Nope, Has(K), Two(K, i64) }
fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
fn mk(v: u8) -> K { K(tensor<u8>[64](v), 1) }
fn reset(k: &mut K) { k.t = tensor<u8>[64](99) }
fn eat(k: K) -> i64 { k.n }
fn first(k: &K) -> i64 { k.t[k.n] as i64 }
fn look(k: &K) -> &[u8] { k.t.as_flat() }
fn tref(k: &K) -> &tensor<u8>[64] { &k.t }
fn kref(w: &W) -> &K { &w.k }
fn clob() -> i64 { let z = tensor<u8>[64](90); z[1] as i64 }
fn main() -> i32 { let n = cli_arg_count() as usize; let mut ks = [mk(65), mk(67)]; let mut i = 0; let mut s = 0; for k in ks { s += k.t[n] as i64; ks[i].t = mkt(3); i += 1 }; println("{s} {ks[1].t[n]}"); 0 }
