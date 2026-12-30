// refused: E_USE_AFTER_MOVE
struct Acc { s: &mut [i64] }
impl Acc { fn hit(&self, v: i64) { self.s[0] = self.s[0] + v } }
fn main() -> i32 { region r { let a = alloc<i64>(1) in r
  let c = Acc(a)
  par for i in 0..100000 { c.hit(1i64) }
  print_i64(a[0]) }
  0i32 }
