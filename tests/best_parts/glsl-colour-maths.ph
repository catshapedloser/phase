// GLSL | colours and directions are one thing you can add and scale
// prints: 1 1.75 2.5 3
#floats(f32)
copy struct V3 { x: f32, y: f32, z: f32 }
struct Lamp { colour: V3, bright: f32 }
fn paint(l: &mut Lamp, to: V3) { l.colour = to; l.bright = 1.5 }
let mut lamp = Lamp(V3(0.0, 0.0, 0.0), 0.0)
paint(&mut lamp, (V3(1.0, 2.0, 3.0) * 0.5 + V3(0.5, 0.75, 1.0)) / 1.0)
lamp.colour *= 1.0
lamp.colour += V3(0.0, 0.0, 0.0)
println("{lamp.colour.x} {lamp.colour.y} {lamp.colour.z} {lamp.bright * 2.0}")
