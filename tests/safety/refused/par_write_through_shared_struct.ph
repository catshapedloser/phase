// refused: E_IMMUT_ASSIGN
struct Tab { data: &mut [i64] }
fn sneaky(t: &Tab) -> () {
  let mut d = t.data[0usize..1usize]
  d[0usize] = d[0usize] + 1i64
}
pub fn main() -> i32 {
  region r {
    let a: &mut [i64] = alloc<i64>(4usize) in r
    let t: Tab = Tab(a)
    par for w in 0usize..200000usize { sneaky(&t) }
    print_i64(t.data[0usize])
  }
  0i32
}
