// refused: E_TYPE_MISMATCH
// The second row is shorter, so `b[1][1]` would read past it.
fn main() {
    let b = [[0.5, 1], [2]]
    print("{}", b[1][1])
}
