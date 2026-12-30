// refused: E_TYPE_MISMATCH
// `x` can be anything. With 0.5 the list held 0.
fn two<copy T>(x: T) -> i64 {
    let a = [1, x]
    a[1]
}
fn main() {
    print("{}", two(0.5))
}
