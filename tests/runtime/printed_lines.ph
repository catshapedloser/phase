// Each line has to leave in one write, also one with values in it. What comes before a value that
// prints by itself still comes out first, and so does the start of a line that never gets finished.
// Run by crates/phase-cli/tests/ultra_step2_rt_abi_e2e.rs.
fn noisy(n: i64) -> i64 {
  println("noise")
  n + 1
}

fn main() {
  let xs = [10, 20, 30]
  let mut i: usize = 1
  let half = 0.5
  let word = "text"
  println("plain")
  println("x={i} y={xs[i]} z={half} {i > 0} {word}")
  println("a={noisy(1)} b")
  println(xs[i])
  while true {
    println("no {i}: {xs[i]}")
    i += 1
  }
}
