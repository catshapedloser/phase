// prints: 1
soa table P { x: i64, y: i64 }
fn fill(p: &mut P) { p.x[0] = 1i64 }
pub fn main() -> i32 {
  region r { let mut p = P::new(4usize) in r
    fill(&mut p)
    print_i64(p.x[0]) }
  0i32
}
