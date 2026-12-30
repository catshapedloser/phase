// refused: E_REGION_ESCAPE
fn id<T>(x: T) -> T { x }
fn f() -> &mut [i64] { region r { let x: &mut [i64] = alloc<i64>(4usize) in r
  x[0usize] = 5i64
  id(x) } }
pub fn main() -> i32 { let k = f()
  print_i64(k[0usize])
  0i32
}
