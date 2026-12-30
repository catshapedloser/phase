// Rust | parallel writes, each to its own place
// prints: 9900
fn main() -> i32 {
  region r {
    let mut out = alloc<i64>(100) in r
    par for i in 0..100 { out[i] = i as i64 * 2 }
    println("{out.sum()}")
  }
  0
}
