// prints: 7
struct S { d: &mut [i32], n: i32 }
struct O { s: S, k: i32 }
fn set(p: &mut [i32]) -> () { p[0usize] = 7i32 }
fn f(q: &mut O) -> () { set(q.s.d) }
pub fn main() -> i32 {
  region r {
    let a: &mut [i32] = alloc<i32>(4usize) in r
    for i in 0usize..4usize { a[i] = 1i32 }
    let mut o = O(S(a, 1i32), 2i32)
    f(&mut o)
    print_i64(o.s.d[0usize] as i64)
  }
  0i32
}
