// `b[lo..hi]` runs `Bag__slice`, and what it hands back looks into `b`.
struct Bag { x: tensor<i64>[0] }
fn Bag__slice(b: &Bag, lo: usize, hi: usize) -> &[i64] { &b.x[lo..hi] }
fn main() -> i32 {
    let v = {
        let b = Bag(tensor<i64>[4](7));
        b[1..3]
    };
    print_i64(v[0]);
    0
}
