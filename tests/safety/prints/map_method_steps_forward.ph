// prints: 2 3
struct Cur { rest: &[i64] }
impl Cur { fn step(&mut self) { self.rest = &self.rest[1usize..self.rest.len] } }
fn skip(p: &mut &[i64]) { *p = &(*p)[1usize..(*p).len] }
pub fn main() -> i32 { let c = [1i64, 2i64, 3i64]
  let mut k = Cur(&c[0usize..3usize])
  k.step()
  print_i64(k.rest[0])
  let mut q = k.rest
  skip(&mut q)
  print_i64(q[0])
  0i32 }
