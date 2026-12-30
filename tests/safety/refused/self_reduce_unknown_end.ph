// refused: E_UNBOUND_VAR
// Nobody declared the x in the last line. Random breakage found this one.
fn id(x: i64) -> i64 { x }
fn small(x: i64) -> i64 { if x > 100 { 1 } else { 2 } }
fn over(c: i64) -> i64 { par reduce(|, 0) for i in 0..5 { small(c) } }
fn deep(x: i64) -> i64 { if x > 100 { 1 } else { 0 } }
pub fn main() -> i32 {
  print_i64(small(3)); print_i64(over(id(400)))
  print_i64(par reduce(+, 0) for i in (deep(4))..5 { 1 })
  print_i64(par reduce(+, deep(id(400))) for i in 0..x { 0 })
  0i32
}
