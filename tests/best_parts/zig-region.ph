// Zig | keeping memory after its block is refused
// refused: E_REGION
fn keep() -> i64 {
  let mut k = 0
  let mut held = [1].map(|x| x)
  region r {
    let b = alloc<i64>(3) in r
    held = b
  }
  held[0]
}
fn main() -> i32 { println("{keep()}"); 0 }
