// Odin, Jai | each field side by side in memory, one word
// prints: 6
soa table P { x: f32, y: f32 }
fn main() -> i32 {
  region r {
    let mut ps = P::new(3) in r
    for i in 0..3 { ps.x[i] = i as f32 * 2.0f32 }
    println("{(ps.x[0] + ps.x[1] + ps.x[2]) as i64}")
  }
  0
}
