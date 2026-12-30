// TigerBeetle | same seed, same run
// prints: same
use std::sim::{sim_rng_new, sim_rng_next_u64}
fn main() -> i32 {
  let mut a = sim_rng_new(42u64)
  let mut b = sim_rng_new(42u64)
  if sim_rng_next_u64(&mut a) == sim_rng_next_u64(&mut b) { println("same") }
  0
}
