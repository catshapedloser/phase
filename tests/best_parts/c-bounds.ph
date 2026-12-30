// C, minus its worst part | reading past the end stops, never reads junk
// stops
fn main() -> i32 {
  region r {
    let mut b = alloc<i64>(3) in r
    let mut k = 0
    for w in "a b c d e".words() { k += 1 }
    println("{b[k]}")
  }
  0
}
