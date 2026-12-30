// refused: E_UNBOUND_MOD_ITEM
mod util { pub fn two() -> i64 { 2 } }
fn one() -> i64 { 1 }
pub fn main() -> i32 {
  print_i64(util::one())
  0i32
}
