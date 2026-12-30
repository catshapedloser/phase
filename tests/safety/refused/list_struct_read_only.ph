// refused: E_IMMUT_ASSIGN
struct S { size: usize, n: usize, all: [i64; 4] }
fn two(a: &mut S, b: &mut S) -> () { a.n = b.n }
pub fn main() -> i32 { region app { let l = alloc<S>(2) in app
 let s = &l[0]
 s.size = 4usize  }
  0i32
}
