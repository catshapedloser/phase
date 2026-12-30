// prints: 0
struct C { n: i64 }
impl C { pub fn get(&self, a: &[i64]) -> i64 { a[0] + self.n } }
fn main() -> i64 {
  region r {
    let xs = alloc<i64>(4) in r
    let c: C = C(1)
    
    par for i in 0..1000 { let _r: i64 = c.get(xs) }
    print_i64(xs[0])
  }
  0
}
