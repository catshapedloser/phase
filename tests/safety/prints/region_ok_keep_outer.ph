// prints: 5 0
pub fn main() -> i32 {
  region outer {
    let first: &mut [i64] = alloc<i64>(2usize) in outer
    first[0usize] = 3i64
    let o: &[i64] = alloc<i64>(2usize) in outer
    let mut kept: &[i64] = o
    region r {
      let x: &mut [i64] = alloc<i64>(4usize) in r
      x[0usize] = 5i64
      kept = o
      print_i64(x[0usize] + kept[0usize])
    }
    print_i64(kept[1usize])
  }
  0i32
}
