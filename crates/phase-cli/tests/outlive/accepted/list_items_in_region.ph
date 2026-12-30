// prints: one|two|two
struct K { t: tensor<u8>[64], n: i64 }
struct W { k: K, m: i64 }
fn mk(v: u8) -> K { K(tensor<u8>[64](v), 1) }
fn reset(k: &mut K) { k.t = tensor<u8>[64](99) }
fn bump(k: &mut K) { k.n += 1 }
fn first(k: &K) -> i64 { k.t[k.n] as i64 }
fn eat(k: K) -> i64 { k.n }
fn main() -> i32 { let mut xs = list(); sl_push_str(&mut xs, "one"); sl_push_str(&mut xs, "two"); region r { for x in xs { println("{x}") }; let y = xs[1]; println("{y}") }; 0 }
