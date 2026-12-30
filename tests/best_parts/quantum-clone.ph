// Q# | copying a qubit is refused, as in physics
// refused: E_
fn main() -> i32 {
  let mut q = qreg<2>()
  let a = measure_all(q)
  let b = measure_all(q)
  0
}
