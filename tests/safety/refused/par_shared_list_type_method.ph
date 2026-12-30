// refused: E_PAR_ALIAS
// every step writes the same list through a Type::method call
struct C { n: i64 }
impl C { pub fn put(out: &mut [i64]) -> i64 { out[0] = out[0] + 1
 0 } }
fn main() -> i64 {
  region r {
    let xs = alloc<i64>(4) in r
    let c: C = C(1)
    
    par for i in 0..1000 { let _r: i64 = C::put(xs) }
    print_i64(xs[0])
  }
  0
}
