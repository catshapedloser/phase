// refused: E_REGION_ESCAPE
fn id<T>(x: T) -> T { x }
fn f() -> &[i64] { let z = [5i64; 4]
  id(&z[0usize..4usize]) }
pub fn main() -> i32 { let k = f()
  print_i64(k[0usize])
  0i32
}
