// refused: E_REGION_ESCAPE
pub fn main() -> i32 { let c = [1i64; 4]
  let mut p = &c[0usize..4usize]
  let pp = &mut p
  region r { let a = alloc<i64>(4) in r
    *pp = &a[0usize..4usize] }
  print_i64(p[0])
  0i32 }
