// stops: integer mul overflow

pub fn main() -> i32 {
  region r {
    let a: &mut [i32] = alloc<i32>(10usize) in r
    for i in 0usize..10usize { a[i] = (i % 7usize) as i32 }
    let mut p = a[0usize..10usize]
    let mut q = p
    q[3usize] = 2000000000i32
    let mut t: i64 = 0i64
    for i in 0usize..10usize { t = t + ((a[i] * 1000i32) as i64) }
    print_i64(t)
  }
  0i32
}
