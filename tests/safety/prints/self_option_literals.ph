// prints: 3 7 4 9
// Numbers written inside Option and Result take the type that is asked for.
fn small(o: Option<i32>) -> i32 { match o { Some(x) => x, None => 0i32 } }
fn try_it(x: i64) -> Result<i64, i64> { if x > 5 { Err(9) } else { Ok(x + 1) } }
pub fn main() -> i32 {
  print_i64(small(Some(3)) as i64)
  let o = Some(7)
  print_i64(match o { Some(x) => x, None => 0 })
  print_i64(match try_it(3) { Ok(x) => x, Err(e) => e })
  print_i64(match try_it(6) { Ok(x) => x, Err(e) => e })
  0i32
}
