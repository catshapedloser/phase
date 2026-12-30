// prints: 4
mod util { pub fn two() -> i64 { 2 }
  pub fn four() -> i64 { util::two() * 2 } }
pub fn main() -> i32 {
  print_i64(util::four())
  0i32
}
