// Q# | two qubits that agree with each other
// prints: same
fn main() -> i32 {
  let mut q = qreg<2>()
  h(&mut q[0])
  cnot(&mut q[0], &mut q[1])
  let m = measure_all(q)
  if m[0] == m[1] { println("same") } else { println("differ") }
  0
}
