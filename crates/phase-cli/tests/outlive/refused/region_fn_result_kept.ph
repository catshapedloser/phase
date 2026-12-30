struct K { t: tensor<u8>[64], n: i64 }
struct W { k: K, m: i64 }
fn mk(v: u8) -> K { K(tensor<u8>[64](v), 1) }
fn reset(k: &mut K) { k.t = tensor<u8>[64](99) }
fn bump(k: &mut K) { k.n += 1 }
fn first(k: &K) -> i64 { k.t[k.n] as i64 }
fn eat(k: K) -> i64 { k.n }
fn make() in r -> tensor<f64>[4] { tensor<f64>[4](1.5) } fn main() -> i32 { let n = cli_arg_count(); let mut t = tensor<f64>[4](0.5); region r { t = make() in r }; region q { let w = alloc<f64>(64) in q; for i in 0..64 { w[i] = 9.0 }; println("{t[n as usize]} {w[1]}") }; 0 }
