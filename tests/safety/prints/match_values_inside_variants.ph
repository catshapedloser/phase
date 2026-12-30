// prints: 0 1 2 9 3 8 60 2 1 3 0 1 7 5 6 1 2 3 1 2 3 1 2 3 4 1 10 3 21
enum Shape { Dot, Box(i64), Line(i64, i64) }
enum Color { Red, Green, Blue }
const BEST: Color = Color::Green
const SIZE: i64 = 2i64 * 3i64
const SMALL: i64 = 1i64
const YES: bool = true
const STAR: char = '*'
const NOTHING: Option<i64> = None
fn s(x: Shape) -> i64 { match x { Shape::Dot => 0i64, Shape::Box(SIZE) => 1i64, Shape::Box(-4) => 2i64, Shape::Box(n) => n, Shape::Line(SMALL, SIZE) => 3i64, Shape::Line(a, 5) => a, Shape::Line(_, b) => b * 10i64 } }
fn c(x: Color) -> i64 { match x { BEST => 1i64, Color::Red => 2i64, _ => 3i64 } }
fn o(x: Option<i64>) -> i64 { match x { None => 0i64, Some(SIZE) => 1i64, Some(n) => n } }
fn p(x: Option<i64>) -> i64 { match x { NOTHING => 5i64, _ => 6i64 } }
fn t(x: Option<bool>) -> i64 { match x { Some(YES) => 1i64, Some(false) => 2i64, Some(_) => 9i64, None => 3i64 } }
fn h(x: char) -> i64 { match x { STAR => 1i64, 'b' => 2i64, _ => 3i64 } }
fn e(x: Option<Color>) -> i64 { match x { Some(BEST) => 1i64, Some(Color::Red) => 2i64, Some(_) => 3i64, None => 4i64 } }
fn r(x: Result<i64, i64>) -> i64 { match x { Ok(SMALL) => 1i64, Ok(v) => v * 2i64, Err(SIZE) => 3i64, Err(q) => q * 3i64 } }
fn main() {
  print_i64(s(Shape::Dot)); print_i64(s(Shape::Box(6i64))); print_i64(s(Shape::Box(-4i64))); print_i64(s(Shape::Box(9i64)))
  print_i64(s(Shape::Line(1i64, 6i64))); print_i64(s(Shape::Line(8i64, 5i64))); print_i64(s(Shape::Line(8i64, 6i64)))
  print_i64(c(Color::Red)); print_i64(c(Color::Green)); print_i64(c(Color::Blue))
  print_i64(o(None)); print_i64(o(Some(6i64))); print_i64(o(Some(7i64)))
  print_i64(p(None)); print_i64(p(Some(1i64)))
  print_i64(t(Some(true))); print_i64(t(Some(false))); print_i64(t(None))
  print_i64(h('*')); print_i64(h('b')); print_i64(h('c'))
  print_i64(e(Some(Color::Green))); print_i64(e(Some(Color::Red))); print_i64(e(Some(Color::Blue))); print_i64(e(None))
  print_i64(r(Ok(1i64))); print_i64(r(Ok(5i64))); print_i64(r(Err(6i64))); print_i64(r(Err(7i64)))
}
