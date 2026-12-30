// refused: E_REGION_ESCAPE
struct View { s: &[i64] }
fn main() -> i32 { region q { let z = alloc<i64>(1) in q
  let mut v = View(z)
  region r { let a = alloc<i64>(4) in r
    a[0] = 5i64
    v = View(a) }
  print_i64(v.s[0usize]) }
  0i32 }
