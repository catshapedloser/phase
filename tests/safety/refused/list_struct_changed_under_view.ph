// refused: E_BORROW_ALIAS
struct S { size: usize, n: usize, all: [i64; 4] }
fn two(a: &mut S, b: &mut S) -> () { a.n = b.n }
pub fn main() -> i32 { region app { let l = alloc<S>(2) in app
 let s = &l[0]
 l[0].size = 4usize
 print_i64(s.size as i64)  }
  0i32
}
