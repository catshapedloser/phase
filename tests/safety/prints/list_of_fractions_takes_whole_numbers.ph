// prints: 2 -3 -4 7 5
// Whole numbers written without a type fill in for fractions, below zero and in a list of lists too.
fn main() {
    let a = [1.5, 2, -3]
    let b = [[0.5, 1], [-4, 7]]
    let c = [-1.5, 5]
    print("{} {} {} {} {}", a[1], a[2], b[1][0], b[1][1], c[1])
}
