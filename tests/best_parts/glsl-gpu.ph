// GLSL, WGSL | one function for the graphics chip and the processor
// prints: 3
#gpu fn tint(x: f32) -> f32 { x * 2.0 + 1.0 }
println("{tint(1.0) as i64}")
