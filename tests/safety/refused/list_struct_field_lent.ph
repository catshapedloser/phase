// refused: E_BORROW_ALIAS
struct S { size: usize, n: usize, all: [i64; 4] }
fn two(a: &mut S, b: &mut S) -> () { a.n = b.n }
pub fn main() -> i32 { region app { let l = alloc<S>(2) in app
 let s = &mut l[0]
 let q = &mut s.all
 s.all[1] = 3i64
 q[0] = 1i64  }
  0i32
}
