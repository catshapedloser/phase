// stops: integer mul overflow
fn clear(p: &mut [i32]) -> () { p.fill(3i32) }
pub fn main() -> i32 {
  let mut a: [i32; 10] = [2000000000i32; 10]
  clear(&mut a[0usize..5usize])
  let mut t: i64 = 0i64
  for i in 0usize..10usize { t = t + ((a[i] * 1000i32) as i64) }
  print_i64(t)
  0i32
}
