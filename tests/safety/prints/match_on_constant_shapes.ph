// prints: 1 2 9 1 7 0 1 1 0
// Constants that hold a variant, a tuple, a character, a bool or the largest u64, each as a pattern.
enum Shade { Dark, Light(i64) }
const D: Shade = Shade::Dark
const L: Shade = Shade::Light(3i64)
const P: (i64, bool) = (2i64, true)
const NL: char = 'x'
const YES: bool = true
const BIG: u64 = 18446744073709551615u64
fn f(s: Shade) -> i64 { match s { D => 1i64, L => 2i64, Shade::Light(n) => n } }
fn g(p: (i64, bool)) -> i64 { match p { P => 1i64, (a, YES) => a, _ => 0i64 } }
fn main() { print_i64(f(Shade::Dark))
  print_i64(f(Shade::Light(3i64)))
  print_i64(f(Shade::Light(9i64)))
  print_i64(g((2i64, true)))
  print_i64(g((7i64, true)))
  print_i64(g((7i64, false)))
  print_i64(match 'x' { NL => 1i64, _ => 0i64 })
  print_i64(match 18446744073709551615u64 { BIG => 1i64, _ => 0i64 })
  print_i64(match 7u64 { BIG => 1i64, _ => 0i64 }) }
