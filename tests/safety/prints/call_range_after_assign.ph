// prints: 1 1
// What a condition says about a variable ends when the variable changes.
fn id(x: i64) -> i64 { x }
fn small(x: i64) -> i64 { if x > 100 { 1 } else { 2 } }
fn after_test(k: i64) -> i64 {
  let mut x = 3
  if k > 1000 { x = 5 }
  if x < 4 { x = 400; small(x) } else { 0 }
}
fn tiny(x: u8) -> i64 { if x > 100u8 { 1 } else { 2 } }
fn after_product(k: i64) -> i64 {
  let mut x = 2u8
  if k > 1000 { x = 1u8 }
  let y = x * 100u8 / 100u8
  x = 200u8
  tiny(x) + (y as i64) - (y as i64)
}
pub fn main() -> i32 {
  print_i64(after_test(id(4)))
  print_i64(after_product(id(4)))
  0i32
}
