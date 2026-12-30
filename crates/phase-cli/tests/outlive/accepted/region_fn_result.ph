// prints: 1.5
struct K { t: tensor<u8>[64], n: i64 }
struct W { k: K, m: i64 }
fn mk(v: u8) -> K { K(tensor<u8>[64](v), 1) }
fn reset(k: &mut K) { k.t = tensor<u8>[64](99) }
fn bump(k: &mut K) { k.n += 1 }
fn first(k: &K) -> i64 { k.t[k.n] as i64 }
fn eat(k: K) -> i64 { k.n }
fn make(n: usize) in r -> tensor<f64>[4] { let t = tensor<f64>[4](1.5); t } fn main() -> i32 { region r { let t = make(4) in r; println("{t[1]}") }; 0 }
