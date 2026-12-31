#include <flutter/runtime_effect.glsl>

precision highp float;

uniform vec2 uSize;
uniform float uTime;

out vec4 fragColor;

float hash21(vec2 p) {
  p = fract(p * vec2(123.34, 345.45));
  p += dot(p, p + 34.345);
  return fract(p.x * p.y);
}

float valueNoise(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  vec2 u = f * f * (3.0 - 2.0 * f);
  float a = hash21(i);
  float b = hash21(i + vec2(1.0, 0.0));
  float c = hash21(i + vec2(0.0, 1.0));
  float d = hash21(i + vec2(1.0, 1.0));
  return mix(mix(a, b, u.x), mix(c, d, u.x), u.y);
}

float fbm(vec2 p) {
  float value = 0.0;
  float amplitude = 0.5;
  for (int i = 0; i < 4; i++) {
    value += amplitude * valueNoise(p);
    p = p * 2.03 + vec2(13.7, 7.1);
    amplitude *= 0.5;
  }
  return value;
}

void main() {
  vec2 uv = FlutterFragCoord().xy / uSize;
  vec2 centered = uv - 0.5;
  float aspect = uSize.x / max(uSize.y, 1.0);
  centered.x *= aspect;
  float t = uTime;

  // Basalt obsidian field with a slow vertical lift.
  vec3 col = mix(vec3(0.028, 0.032, 0.046), vec3(0.043, 0.050, 0.074), smoothstep(0.0, 1.0, uv.y));

  // Layered aeolian field: broad dunes and finer drifting ridges.
  float duneField = fbm(vec2(uv.x * 2.15 + t * 0.028, uv.y * 2.65 - t * 0.014) + vec2(1.7, 2.3));
  float ridgeField = fbm(vec2(uv.x * 4.8 - t * 0.020, uv.y * 4.4 + t * 0.010) + vec2(8.2, 1.4));
  float dune = smoothstep(0.44, 0.84, duneField * 0.78 + ridgeField * 0.32);

  // Sandstone contour filaments: fine topographic traces, never dominant.
  float contour = abs(fract(duneField * 7.0 + ridgeField * 2.6 - t * 0.008) - 0.5);
  contour = smoothstep(0.468, 0.5, contour) * 0.115;
  col += vec3(0.80, 0.69, 0.52) * contour * (0.25 + 0.75 * uv.x);
  col += vec3(0.105, 0.078, 0.056) * dune * 0.24;

  // Nabataean ember light pooling at the south-west edge.
  float ember = exp(-7.5 * length((uv - vec2(0.07, 1.05)) * vec2(1.0, 0.84)));
  ember += 0.42 * exp(-13.0 * length(uv - vec2(0.01, 0.89)));
  col += vec3(0.72, 0.135, 0.072) * ember * 0.27;

  // Red Sea bioluminescence bleeding in from the eastern edge.
  float bloom = exp(-8.2 * length((uv - vec2(1.04, 0.23)) * vec2(1.12, 0.82)));
  bloom += 0.38 * exp(-14.0 * length(uv - vec2(0.93, 0.48)));
  col += vec3(0.0, 0.53, 0.63) * bloom * 0.23;

  // A few vertical bioluminescent threads on the far right.
  float thread = sin(uv.y * 36.0 + duneField * 6.0 - t * 0.14);
  thread = smoothstep(0.976, 1.0, thread * 0.5 + 0.5);
  thread *= smoothstep(0.58, 1.0, uv.x);
  col += vec3(0.0, 0.78, 0.86) * thread * 0.046;

  // Soft sheen along the upper rim.
  col += vec3(0.055, 0.060, 0.078) * smoothstep(0.38, 0.0, uv.y) * 0.42;

  // Vignette so foreground panels and hairlines stay readable.
  float vignette = smoothstep(1.02, 0.28, length(centered));
  col *= 0.64 + 0.42 * vignette;

  // Fine mineral grain; changes slowly to keep the surface alive.
  float grain = hash21(FlutterFragCoord().xy + fract(t * 0.05) * 29.0) - 0.5;
  col += grain * 0.018;

  fragColor = vec4(max(col, vec3(0.0)), 1.0);
}
