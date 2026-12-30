// refused: E_UNBOUND_MOD_ITEM
mod util {
}
  pub fn one() -> i32 { 1i32 }

use util::one;

pub fn main() -> i32 {
  print_i64(one() as i64)
  0i32
}
