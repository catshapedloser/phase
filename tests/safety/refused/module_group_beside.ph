// refused: E_UNBOUND_MOD_ITEM
mod util { pub fn two() -> i64 { 2 } }
fn one() -> i64 { 1 }
use util::{two, one}
pub fn main() -> i32 {
  print_i64(one() + two())
  0i32
}
