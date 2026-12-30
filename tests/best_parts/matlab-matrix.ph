// MATLAB, NumPy | multiply grids of numbers with one sign
// prints: 19 22
fn main() -> i32 {
  region r {
    let mut a = tensor<f64>[2, 2](0.0)
    let mut b = tensor<f64>[2, 2](0.0)
    a[0, 0] = 1.0
    a[0, 1] = 2.0
    b[0, 0] = 5.0
    b[0, 1] = 6.0
    b[1, 0] = 7.0
    b[1, 1] = 8.0
    let c = a @ b
    println("{c[0, 0] as i64} {c[0, 1] as i64}")
  }
  0
}
