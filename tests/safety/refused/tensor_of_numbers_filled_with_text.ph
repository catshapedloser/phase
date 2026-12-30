// refused: E_TYPE_MISMATCH
fn main() {
    let t = tensor<f64>[4]("a")
    print("{}", t[0])
}
