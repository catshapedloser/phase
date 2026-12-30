// prints: 1 4 5 8
// fixed: 24 December, an enum written above the struct it holds kept 8 bytes for it (in the spelling older Phase reads too)
enum Shape { Dot, Box(Big) }
struct Big { x: i64, y: i64, z: i64, w: i64 }
fn mk(i: i64) -> Shape { return Shape::Box(Big(i, i + 1, i + 2, i + 3)); }
fn main() -> i32 {
  let a: Shape = mk(1); let b: Shape = mk(5);
  match a { Shape::Box(v) => { print_i64(v.x); print_i64(v.w); }, Shape::Dot => { print_i64(0); } }
  match b { Shape::Box(v) => { print_i64(v.x); print_i64(v.w); }, Shape::Dot => { print_i64(0); } }
  return 0i32;
}
