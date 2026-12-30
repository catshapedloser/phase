// refused: E_REGION_ESCAPE
fn id<T>(x: T) -> T { x }
fn f() -> &mut [i64] { region r { let x: &mut [i64] = alloc<i64>(4096usize) in r
  id(x) } }
pub fn main() -> i32 { let k = f()
  region s { let y: &mut [i64] = alloc<i64>(4096usize) in s
    y[0usize] = 7i64
    k[0usize] = 9i64
    print_i64(y[0usize]) }
  0i32
}
