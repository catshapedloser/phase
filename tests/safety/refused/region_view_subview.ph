// refused: E_REGION_ESCAPE
pub fn main() -> i32 {
  region outer {
    let a = alloc<i64>(1usize) in outer
    let mut kept = a[0usize..1usize]
    region r {
      let x = alloc<i64>(4usize) in r
      kept = x[0usize..2usize]
    }
    print_i64(kept[0usize])
  }
  0i32
}
