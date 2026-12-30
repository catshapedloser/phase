// refused: E_REGION_ESCAPE
struct Box2 { data: &mut [i64] }
impl Box2 {
  fn put(&mut self, v: &mut [i64]) -> () { self.data = v }
}
pub fn main() -> i32 {
  region outer {
    let first = alloc<i64>(1usize) in outer
    let mut b: Box2 = Box2(first)
    region r {
      let x = alloc<i64>(4usize) in r
      b.put(x)
    }
    b.data[0usize] = 7i64
  }
  0i32
}
