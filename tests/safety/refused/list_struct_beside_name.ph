// refused: E_BORROW_ALIAS
struct S { size: usize, n: usize, all: [i64; 4] }
fn two(a: &mut S, b: &mut S) -> () { a.n = b.n }
pub fn main() -> i32 { region app { let l = alloc<S>(2) in app
 let s = &mut l[0]
 l[0].size = 4usize
 s.size = 3usize  }
  0i32
}
