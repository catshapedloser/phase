// prints: 3 4
// fixed: 24 December, `return unsafe { ... }` was refused with "expected ';'"
extern "C" { fn abs(x: i32) -> i32; }
fn three() -> i32 { return unsafe { abs(-3i32) } }
fn four(go: bool) -> i32 {
  if go { return unsafe { abs(-4i32) } }
  0i32
}
pub fn main() -> i32 { println("{three()} {four(true)}"); 0i32 }
