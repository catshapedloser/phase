// stops: integer mul overflow
pub fn main() -> i32 {
  let mut a: [i32; 10] = [1i32; 10]
  let mut p = a[0usize..10usize]
  let f = |v| { p[3usize] = v }
  f(2000000000i32)
  let mut t: i64 = 0i64
  for i in 0usize..10usize { t = t + ((a[i] * 1000i32) as i64) }
  print_i64(t)
  0i32
}
