// stops: integer mul overflow
pub fn main() -> i32 {
  let mut a: [i32; 2] = [1i32; 2]
  for i in 0usize..2usize { a[i] = 3i32 }
  match (&mut a[0usize..2usize], 1i32) { (q, _) => { let mut w = q
    w[0usize] = 2000000000i32 } }
  for i in 0usize..2usize { print_i64((a[i] * 1000i32) as i64) }
  0i32
}
