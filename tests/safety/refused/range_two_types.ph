// refused: E_TYPE_MISMATCH
fn id(x: i64) -> i64 { x }
pub fn main() -> i32 {
  region r {
    let b = alloc<i64>(4) in r
    let c = &b[id(3) as i64..id(1) as usize]; print_i64(c.len as i64)
  }
  0i32
}
