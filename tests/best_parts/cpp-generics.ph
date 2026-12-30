// C++ | one function for every type, no cost
// prints: 9 2.5
fn bigger<T>(a: T, b: T) -> T { if a > b { a } else { b } }
println("{bigger(4, 9)} {bigger(2.5, 1.5)}")
