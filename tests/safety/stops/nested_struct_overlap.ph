// stops: aliasing mutable borrows: arguments overlap
struct S { d: &mut [i32], n: i32 }
struct O { s: S, k: i32 }
fn f(q: &mut O, p: &mut [i32]) -> () { q.s.d[0usize] = 7i32
  p[0usize] = 8i32 }
fn both(q: &mut O) -> () { f(q, q.s.d) }
pub fn main() -> i32 {
  region r {
    let a: &mut [i32] = alloc<i32>(4usize) in r
    let mut o = O(S(a, 1i32), 2i32)
    both(&mut o)
    print_i64(o.s.d[0usize] as i64)
  }
  0i32
}
