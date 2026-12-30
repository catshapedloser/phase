// refused: E_REGION_ESCAPE
fn pick<@r, @s>(a: &[i64]@r, b: &[i64]@s) -> &[i64]@r { b }
pub fn main() -> i32 { let c = [1i64; 4]
  let p = region r { let a = alloc<i64>(4) in r
    a[0] = 5i64
    pick(&c[0usize..4usize], &a[0usize..4usize]) }
  region q { let b = alloc<i64>(4) in q
    b[0] = 99i64
    print_i64(p[0]) }
  0i32 }
