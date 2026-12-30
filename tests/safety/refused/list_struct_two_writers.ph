// refused: E_BORROW_ALIAS
struct S { size: usize, n: usize, all: [i64; 4] }
fn two(a: &mut S, b: &mut S) -> () { a.n = b.n }
pub fn main() -> i32 { region app { let l = alloc<S>(2) in app
 let s = &mut l[0]
 let b = &mut l[0]
 b.n = 1usize
 s.n = 2usize  }
  0i32
}
