// Zig | memory by the block, gone at the end
// prints: 6
fn main() -> i32 {
  region r {
    let mut b = alloc<i64>(3) in r
    b[0] = 6
    println("{b[0]}")
  }
  0
}
