// stops: integer add overflow
fn f(s: &mut [u8], n: usize) -> i64 { for i in 0usize..n { s[i] = s[i] + 200u8 }
 s[0] as i64 }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

let c = alloc<u8>(64) in r
 for i in 0usize..64usize { c[i] = 100u8 }
 print_i64(f(c, 64usize))
}
 0i32 }
