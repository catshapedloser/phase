// refused: E_TYPE_MISMATCH

pub fn main() -> i32 {
  let t = true; let (p, q) = if t { (1, 2.5) } else { (1.5, 2) }; print_i64(p)
  0i32
}
