// refused: E_REGION_ESCAPE
struct H { r: &i64 }
pub fn main() -> i32 {
  let h = { let x = 5i64; H { r: &x } }; print_i64(*h.r)
  0i32
}
