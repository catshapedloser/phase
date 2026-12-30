// refused: E_UNBOUND_MOD_ITEM
// Constants of a module as patterns: inside it, through its name, and brought in with `use`.
mod colors { pub const RED: i64 = 1i64
  pub fn name(n: i64) -> i64 { match n { RED => 100i64, BLUE => 200i64, other => other } } }
  pub const BLUE: i64 = 2i64
use colors::BLUE
fn main() { print_i64(colors::name(1i64))
  print_i64(colors::name(2i64))
  print_i64(colors::name(7i64))
  print_i64(match 1i64 { colors::RED => 5i64, BLUE => 6i64, _ => 7i64 })
  print_i64(match 2i64 { colors::RED => 5i64, BLUE => 6i64, _ => 7i64 }) }
