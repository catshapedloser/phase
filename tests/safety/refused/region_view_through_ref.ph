// refused: E_REGION_ESCAPE
struct Box2 { data: &mut [i64] }
pub fn main() -> i32 {
  region outer {
    let first = alloc<i64>(1usize) in outer
    let mut b: Box2 = Box2(first)
    region r {
      let x = alloc<i64>(4usize) in r
      let p = &mut b
      p.data = x
    }
    b.data[0usize] = 7i64
  }
  0i32
}
