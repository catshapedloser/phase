// refused: E_PARSE_IDENT
// a raw pointer points at one kind of thing, not at a list
fn main() -> i32 {
  let a = [7i64, 8i64]
  let c = [a.as_ptr() as usize, 2usize]
  unsafe { println((c.as_ptr() as *[i64])[0usize][1usize]) }
  0
}
