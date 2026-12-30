// Draws a shiny ball and saves it as ball.ppm. No drawing library, just Phase.
fn brightness(x: f64, y: f64) -> f64 {
  let d = x * x + y * y
  if d > 1.0 {
    return 0.08 // outside the ball
  }
  let z = sqrt(1.0 - d) // how far the ball sticks out here
  let light = 0.5 * z - 0.5 * x - 0.7 * y // the light is up on the left
  if light < 0.1 {
    0.1
  } else {
    min(light, 1.0)
  }
}

fn main() -> i32 {
  let size = 400usize
  let header = "P6 400 400 255\n"
  region r {
    let mut picture = alloc<u8>(header.len() + size * size * 3usize) in r
    for i in 0usize..header.len() {
      picture[i] = str_byte(header, i)
    }
    for row in 0usize..size {
      for col in 0usize..size {
        let light = brightness(col as f64 / 160.0 - 1.25, row as f64 / 160.0 - 1.25)
        let at = header.len() + (row * size + col) * 3usize
        picture[at] = (light * 255.0) as u8
        picture[at + 1usize] = (light * 120.0) as u8
        picture[at + 2usize] = (light * 160.0) as u8
      }
    }
    let _ = write_bytes("ball.ppm", picture)
  }
  0i32
}
