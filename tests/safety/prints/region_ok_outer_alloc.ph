// prints: 9
pub fn main() -> i32 {
  region outer {
    let first: &mut [i64] = alloc<i64>(2usize) in outer
    first[0usize] = 3i64
    let mut kept: &mut [i64] = first
    region r {
      let y: &mut [i64] = alloc<i64>(3usize) in outer
      y[0usize] = 9i64
      kept = y
    }
    print_i64(kept[0usize])
  }
  0i32
}
