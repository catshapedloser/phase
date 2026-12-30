// stops: integer mul overflow
fn two(p: &mut [i32], n: usize) -> () { let n = 1usize
  for i in 0usize..n { p[i] = 0i32 } }
pub fn main() -> i32 {
  region r { let a: &mut [i32] = alloc<i32>(2usize) in r
  a[1usize] = 2000000000i32
  two(a, 2usize)
  for i in 0usize..2usize { print_i64((a[i] * 1000i32) as i64) } }
  0i32
}
