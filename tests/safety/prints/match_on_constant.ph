// prints: 2 1 1 2 1 9 0 1 2
// A constant's name in a pattern means its value. It once took every value, like a new name does.
const ONE: i64 = 1i64
const LIM: u8 = 200u8
const LOW: i64 = -4i64
fn pick(o: Option<i64>) -> i64 { match o { Some(ONE) => 1i64, Some(n) => n, None => 0i64 } }
fn main() { let x = 5i64
  print_i64(match x { ONE => 1i64, _ => 2i64 })
  print_i64(match x - 4i64 { ONE => 1i64, _ => 2i64 })
  let y = 200u8
  match y { LIM => { print_i64(1i64) }, _ => { print_i64(2i64) } }
  let z = 0i64 - 5i64
  print_i64(match z { LOW => 1i64, -5 => 2i64, _ => 3i64 })
  print_i64(pick(Some(1i64)))
  print_i64(pick(Some(9i64)))
  print_i64(pick(None))
  let r = match z + 1i64 { LOW => { let w = ONE
    w }, other => other }
  print_i64(r)
  print_i64(match 7i64 { ONE => 1i64, n => n - 5i64 }) }
