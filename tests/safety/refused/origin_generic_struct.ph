// refused: E_BORROW_ALIAS
struct Box2<T> { v: T, n: i32 }
fn mk<T>(v: T) -> Box2<T> { Box2(v, 1i32) }
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(8usize) in r
  let mut h = mk(&mut a[0usize..4usize])
  h.v[0usize] = 9i64
  print_i64(a[0usize])
  h.v[0usize] = 10i64 }
  0i32
}
