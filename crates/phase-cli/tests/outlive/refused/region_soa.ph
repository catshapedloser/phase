// a table made inside a region lives in the region
soa table Ent { px: i64 }
fn put(w: &mut &[i64], c: &[i64]) { *w = c }
fn main() -> i32 { let z = [1, 2]; let mut w: &[i64] = &z; region r { let mut e = Ent::new(3000000) in r; for i in 0..e.len { e.px[i] = 65 }; put(&mut w, e.px) }; println("{w[1]}"); 0 }
