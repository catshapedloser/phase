// Rust | two writers to one place are refused
// refused: E_PAR
fn main() -> i32 {
  region r {
    let mut out = alloc<i64>(100) in r
    par for i in 0..100 { out[0] = i as i64 }
    println("{out[0]}")
  }
  0
}
