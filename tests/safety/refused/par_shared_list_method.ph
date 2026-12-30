// refused: E_PAR_ALIAS
// every step writes the same list through a method
struct C { n: i64 }
impl C { pub fn get(&self, out: &mut [i64]) -> i64 {
  for k in 0..20000 { out[0] = (out[0] * 3 + self.n) % 1000003 }
  out[1] = out[1] + 1
  0
} }
fn main() -> i64 {
  region r {
    let xs = alloc<i64>(4) in r
    let ys = alloc<i64>(20000) in r
    let c: C = C(1)
    par for i in 0..20000 { let _r: i64 = c.get(xs)
 ys[i as usize] = 1 }
    print_i64(xs[1])
  }
  0
}
