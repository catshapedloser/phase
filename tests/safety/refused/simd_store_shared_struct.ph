// refused: E_IMMUT_BORROW
struct S { d: &mut [f32], n: i32 }
fn f(o: &S) -> () { let v = f32x4::splat(7.0f32)
  v.store(o.d, 0usize) }
pub fn main() -> i32 {
  region r { let a: &mut [f32] = alloc<f32>(4usize) in r
    a[0usize] = 1.0f32
    let mut s = S(a, 1i32)
    f(&s)
    print_f64(s.d[0usize] as f64) }
  0i32
}
