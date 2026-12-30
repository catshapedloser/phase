// prints: 4
pub fn main() -> i32 {
  let a = [1i64; 8]
  let n: i64 = 5
  let c = &a[1..n]
  print_i64(c.len as i64)
  0i32
}
