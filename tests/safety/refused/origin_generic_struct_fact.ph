// refused: E_BORROW_ALIAS
struct Box2<T> { v: T, n: i32 }
fn mk<T>(v: T) -> Box2<T> { Box2(v, 1i32) }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  let mut h = mk(&mut a[0usize..8usize])
  for i in 0usize..8usize { a[i] = 3i32 }
  h.v[1usize] = 2000000000i32
  let mut t: i64 = 0i64
  for i in 0usize..8usize { t = t + ((a[i] * 1000i32) as i64) }
  print_i64(t)
  0i32
}
