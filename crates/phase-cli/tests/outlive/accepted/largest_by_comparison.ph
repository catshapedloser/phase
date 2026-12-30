// prints: 7
fn largest<copy T>(items: &[T], start: T, above: fn(T, T) -> bool) -> T {
    let mut best = start
    for i in 0usize..items.len { if above(items[i], best) { best = items[i] } }
    best
}
fn main() -> i32 { let a = [3i64, 7i64, 1i64]; let m = largest(&a[0usize..3usize], 0i64, |x, y| x > y); println("{m}"); 0 }
