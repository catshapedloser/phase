// prints: 8
struct S { size: usize, n: usize, all: [i64; 4] }
fn two(a: &mut S, b: &mut S) -> () { a.n = b.n }
pub fn main() -> i32 { region app { let l = alloc<S>(2) in app
 let s = &mut l[0]
 s.size = 3usize
 let b = &mut l[1]
 b.all[2] = 5i64
 print_i64(l[0].size as i64 + l[1].all[2])  }
  0i32
}
