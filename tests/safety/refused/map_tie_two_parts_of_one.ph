// refused: E_REGION_ESCAPE
struct H { p: &[i64] }
struct W { h: &mut H, other: &[i64] }
fn go(w: W) { w.h.p = w.other }
pub fn main() -> i32 { let c = [1i64; 4]
  let mut h = H(&c[0usize..4usize])
  region r { let a = alloc<i64>(4) in r
    a[0] = 5i64
    go(W(&mut h, &a[0usize..4usize])) }
  region q { let b = alloc<i64>(4) in q
    b[0] = 77i64
    print_i64(h.p[0]) }
  0i32 }
