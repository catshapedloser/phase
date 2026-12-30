// prints: 32
pub fn main() -> i32 {
  region outer {
    let first: &mut [i64] = alloc<i64>(2usize) in outer
    first[0usize] = 3i64
    let mut n: i64 = 0i64
    region r {
      let mut cur: &mut [i64] = alloc<i64>(4usize) in r
      let mut next: &mut [i64] = alloc<i64>(4usize) in r
      cur[0usize] = 1i64
      for i in 0usize..5usize {
        next[0usize] = cur[0usize] * 2i64
        let t = cur
        cur = next
        next = t
      }
      n = cur[0usize]
    }
    print_i64(n)
  }
  0i32
}
