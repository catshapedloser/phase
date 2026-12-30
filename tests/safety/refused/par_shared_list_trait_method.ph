// refused: E_PAR_ALIAS
// every step writes the same list through a trait method
struct C { n: i64 }
trait Put { fn put(&self, out: &mut [i64]) -> i64; }
impl Put for C { fn put(&self, out: &mut [i64]) -> i64 { out[0] = out[0] + 1
 0 } }
fn main() -> i64 {
  region r {
    let xs = alloc<i64>(4) in r
    let c: C = C(1)
    
    par for i in 0..1000 { let _r: i64 = c.put(xs) }
    print_i64(xs[0])
  }
  0
}
