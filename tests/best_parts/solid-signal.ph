// SolidJS, Excel | change one number, what depends on it follows
// prints: 20 50
use std::signal::{signal_graph, signal, derived_scale, set, get}
fn main() -> i32 { let mut g = signal_graph(); let a = signal(&mut g, 2); let b = derived_scale(&mut g, a, 10, 0); let x = get(&g, b); set(&mut g, a, 5); println("{x} {get(&g, b)}"); 0 }
