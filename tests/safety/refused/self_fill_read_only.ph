// refused: E_TYPE_MISMATCH
// A built-in only fills a list that may be changed.
pub fn main() -> i32 {
  let buf = [0u8; 8]
  print_i64(read_bytes("nothing", &buf) as i64)
  0i32
}
