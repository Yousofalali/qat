import 'dart:math' as math;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/model/qat_relief.dart';
import 'package:qat/src/theme/qat_tokens.dart';

/// V2.1 — the matte-obsidian spatial telemetry field.
///
/// A hairline survey chart layered over THE RELIEF: Gulf of Aqaba bathymetry
/// on the western shelf, Petra's Siq drawn as a triangulated canyon wireframe
/// in the east, a WGS-84 graticule, and the three signal colours of the deck:
///
///   * cyan  #00F0FF — nominal filaments and sonar pings
///   * crimson #FF1E42 — blocked / taint shockwaves
///   * gold  #E5C158 — sealed proof + escrow pulses
///
/// This is an illustrative schematic, never survey data. All geometry is
/// derived from the canvas size and [data] only, so tests and goldens remain
/// deterministic when [animation] is null.
class SpatialDeckPainter extends CustomPainter {
  SpatialDeckPainter({required this.data, this.animation})
    : super(repaint: animation);

  final QatReliefData data;
  final Animation<double>? animation;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width < 60 || size.height < 60) return;
    final double s = (math.min(
      size.width / 1440.0,
      size.height / 900.0,
    )).clamp(0.6, 3.0).toDouble();
    final double phase = animation?.value ?? 0.0;
    final double dim = data.empty ? 0.55 : (data.degraded ? 0.78 : 1.0);
    canvas.save();
    canvas.clipRect(Offset.zero & size);
    _paintGraticule(canvas, size, s, dim);
    _paintBathymetry(canvas, size, s, phase, dim);
    _paintCanyonWireframe(canvas, size, s, dim);
    _paintFilaments(canvas, size, s, phase, dim);
    _paintEscrowPulses(canvas, size, s, phase, dim);
    if (data.alert) _paintShockwave(canvas, size, s, phase);
    if (data.proofVerified) _paintSealedPulse(canvas, size, s, phase);
    _paintSurveyLegend(canvas, size, s, dim);
    canvas.restore();
  }

  // ---------------------------------------------------------------------------
  // WGS-84 graticule: hairline grid, sparse survey crosses, edge ruler.
  // ---------------------------------------------------------------------------
  void _paintGraticule(Canvas canvas, Size size, double s, double dim) {
    final Paint grid = Paint()..strokeWidth = 0.5;
    final double stepX = 84 * s;
    final double stepY = 76 * s;
    for (int i = 0; i * stepX <= size.width; i++) {
      final double x = i * stepX;
      grid.color = QatColors.platinum.withValues(
        alpha: (i % 4 == 0 ? 0.060 : 0.026) * dim,
      );
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), grid);
    }
    for (int i = 0; i * stepY <= size.height; i++) {
      final double y = i * stepY;
      grid.color = QatColors.platinum.withValues(
        alpha: (i % 4 == 0 ? 0.055 : 0.024) * dim,
      );
      canvas.drawLine(Offset(0, y), Offset(size.width, y), grid);
    }
    // Sparse registration crosses at major graticule intersections.
    final Paint cross = Paint()
      ..strokeWidth = 0.8
      ..color = QatColors.filamentCyan.withValues(alpha: 0.20 * dim);
    for (int xi = 4; xi * stepX < size.width - 30 * s; xi += 4) {
      for (int yi = 4; yi * stepY < size.height - 34 * s; yi += 4) {
        final Offset p = Offset(xi * stepX, yi * stepY);
        canvas.drawLine(p - Offset(4 * s, 0), p + Offset(4 * s, 0), cross);
        canvas.drawLine(p - Offset(0, 4 * s), p + Offset(0, 4 * s), cross);
      }
    }
    // Bottom edge ruler ticks.
    final Paint tick = Paint()
      ..strokeWidth = 1
      ..color = QatColors.platinum.withValues(alpha: 0.16 * dim);
    for (double x = 40 * s; x < size.width - 20 * s; x += 24 * s) {
      final bool major = ((x - 40 * s) / (24 * s)).round() % 5 == 0;
      canvas.drawLine(
        Offset(x, size.height - (major ? 6 : 3) * s),
        Offset(x, size.height),
        tick,
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Gulf of Aqaba bathymetry — wobbled nested isobaths + shelf contours.
  // ---------------------------------------------------------------------------
  void _paintBathymetry(
    Canvas canvas,
    Size size,
    double s,
    double phase,
    double dim,
  ) {
    final Offset center = Offset(size.width * 0.185, size.height * 0.525);
    final Paint stroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;
    const int rings = 9;
    for (int ring = 0; ring < rings; ring++) {
      final double t = ring / (rings - 1);
      final double rx = size.width * (0.035 + 0.205 * t);
      final double ry = size.height * (0.030 + 0.235 * t);
      final Path path = Path();
      const int steps = 72;
      for (int i = 0; i <= steps; i++) {
        final double a = (i / steps) * math.pi * 2;
        final double wobble =
            1 +
            0.085 * math.sin(a * 3 + ring * 0.72) +
            0.040 * math.sin(a * 7 - ring * 0.5);
        final double x = center.dx + math.cos(a) * rx * wobble;
        final double y = center.dy + math.sin(a) * ry * wobble;
        if (i == 0) {
          path.moveTo(x, y);
        } else {
          path.lineTo(x, y);
        }
      }
      path.close();
      final Color base = Color.lerp(
        QatColors.filamentCyan,
        QatColors.platinum,
        0.35 + 0.45 * t,
      )!;
      stroke
        ..strokeWidth = ring % 3 == 0 ? 1.0 : 0.6
        ..color = base.withValues(
          alpha: (0.16 - 0.10 * t) * dim + (ring == 0 ? 0.05 : 0.0),
        );
      canvas.drawPath(path, stroke);
      if (ring % 3 == 1) {
        final double a = -0.55 + ring * 0.23;
        final double x = center.dx + math.cos(a) * rx * 1.02;
        final double y = center.dy + math.sin(a) * ry * 1.02;
        _label(
          canvas,
          '-${20 + ring * 55}M',
          Offset(x + 4 * s, y - 3 * s),
          base.withValues(alpha: 0.34 * dim),
          6.1 * s,
          0.8,
        );
      }
    }
    // Open shelf isobaths sweeping from the shoreline toward the deep gulf.
    final Paint shelf = Paint()
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeWidth = 0.7;
    for (int i = 0; i < 5; i++) {
      final Path p = Path();
      final double baseY = size.height * (0.700 + i * 0.028);
      for (int k = 0; k <= 28; k++) {
        final double u = k / 28;
        final double x = size.width * (0.015 + u * 0.44);
        final double y =
            baseY +
            math.sin(u * 8 + i * 0.8) * 6 * s +
            math.cos(u * 20 + i) * 2.4 * s;
        if (k == 0) {
          p.moveTo(x, y);
        } else {
          p.lineTo(x, y);
        }
      }
      shelf.color = QatColors.filamentCyan.withValues(
        alpha: (0.10 + (i == 2 ? 0.05 : 0.0)) * dim,
      );
      canvas.drawPath(p, shelf);
    }
    // A slow sonar ping outward from the shallow shelf.
    final double ping = (phase * 0.9) % 1.0;
    final Offset pingCenter = Offset(size.width * 0.16, size.height * 0.56);
    canvas.drawCircle(
      pingCenter,
      (18 + ping * 74) * s,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.8
        ..color = QatColors.filamentCyan.withValues(
          alpha: (1 - ping) * 0.10 * dim,
        ),
    );
  }

  // ---------------------------------------------------------------------------
  // Petra canyon wireframe — five converging ridge layers, triangulated struts,
  // and the gold-rimmed slit of the Siq.
  // ---------------------------------------------------------------------------
  void _paintCanyonWireframe(Canvas canvas, Size size, double s, double dim) {
    const int layers = 5;
    const int samples = 16;
    double ridgeX(int i) => size.width * (0.60 + 0.40 * i / samples);
    double ridgeY(int layer, int i) {
      final double u = i / samples;
      final double base = size.height * (0.430 + layer * 0.044);
      final double peak = size.height * (0.050 + 0.018 * math.sin(layer * 1.1));
      final double jag =
          0.52 +
          0.48 *
              (0.5 + 0.5 * math.sin(i * 0.93 + layer * 1.71)) *
              (0.55 + 0.45 * math.sin(i * 2.3 - layer * 0.6));
      return base - peak * jag * math.sin(u * math.pi * 0.92 + 0.12);
    }

    final Paint wire = Paint()
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;
    for (int layer = 0; layer < layers; layer++) {
      final Path ridge = Path();
      for (int i = 0; i <= samples; i++) {
        final double x = ridgeX(i);
        final double y = ridgeY(layer, i);
        if (i == 0) {
          ridge.moveTo(x, y);
        } else {
          ridge.lineTo(x, y);
        }
      }
      wire
        ..strokeWidth = layer == 0 ? 1.15 : 0.62
        ..color = Color.lerp(
          QatColors.sandstoneWarm,
          QatColors.sealedGold,
          0.35,
        )!.withValues(alpha: (0.30 - layer * 0.04) * dim);
      canvas.drawPath(ridge, wire);

      final Path struts = Path();
      for (int i = 1; i < samples; i += 2) {
        final double x = ridgeX(i);
        final double y = ridgeY(layer, i);
        final double floorY = size.height * (0.56 + layer * 0.044);
        struts
          ..moveTo(x, y)
          ..lineTo(x, floorY);
        if (layer < layers - 1) {
          struts
            ..moveTo(x, y)
            ..lineTo(ridgeX(i + 1), ridgeY(layer + 1, i));
        }
      }
      wire
        ..strokeWidth = 0.5
        ..color = QatColors.sealedGold.withValues(
          alpha: (0.06 + 0.02 * layer) * dim,
        );
      canvas.drawPath(struts, wire);
    }

    // The Siq's slit: one gold-rimmed incision narrowing toward the treasury.
    final Path slit = Path();
    for (int i = 0; i <= samples; i++) {
      final double x = ridgeX(i);
      final double y =
          size.height * (0.505 - 0.050 * math.sin((i / samples) * math.pi));
      if (i == 0) {
        slit.moveTo(x, y);
      } else {
        slit.lineTo(x, y);
      }
    }
    canvas.drawPath(
      slit,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.0
        ..strokeCap = StrokeCap.round
        ..color = QatColors.sealedGold.withValues(alpha: 0.30 * dim),
    );
  }

  // ---------------------------------------------------------------------------
  // Nominal cyan filaments with travelling telemetry dots.
  // ---------------------------------------------------------------------------
  void _paintFilaments(
    Canvas canvas,
    Size size,
    double s,
    double phase,
    double dim,
  ) {
    final List<List<Offset>> arcs = <List<Offset>>[
      <Offset>[
        Offset(size.width * 0.06, size.height * 0.74),
        Offset(size.width * 0.30, size.height * 0.60),
        Offset(size.width * 0.48, size.height * 0.66),
      ],
      <Offset>[
        Offset(size.width * 0.10, size.height * 0.40),
        Offset(size.width * 0.26, size.height * 0.46),
        Offset(size.width * 0.40, size.height * 0.40),
      ],
      <Offset>[
        Offset(size.width * 0.52, size.height * 0.80),
        Offset(size.width * 0.70, size.height * 0.68),
        Offset(size.width * 0.90, size.height * 0.82),
      ],
      <Offset>[
        Offset(size.width * 0.56, size.height * 0.34),
        Offset(size.width * 0.68, size.height * 0.42),
        Offset(size.width * 0.82, size.height * 0.36),
      ],
    ];
    for (int index = 0; index < arcs.length; index++) {
      final Offset a = arcs[index][0];
      final Offset c = arcs[index][1];
      final Offset b = arcs[index][2];
      canvas.drawPath(
        Path()
          ..moveTo(a.dx, a.dy)
          ..quadraticBezierTo(c.dx, c.dy, b.dx, b.dy),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.8
          ..strokeCap = StrokeCap.round
          ..color = QatColors.filamentCyan.withValues(alpha: 0.13 * dim),
      );
      final double t = (phase * 0.8 + index * 0.23) % 1.0;
      final double u = 1 - t;
      final Offset dot = a * (u * u) + c * (2 * u * t) + b * (t * t);
      canvas.drawCircle(
        dot,
        8 * s,
        Paint()
          ..color = QatColors.filamentCyan.withValues(alpha: 0.16 * dim)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 6 * s),
      );
      canvas.drawCircle(
        dot,
        2.1 * s,
        Paint()..color = QatColors.filamentCyan.withValues(alpha: 0.85 * dim),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Gold escrow pulses for active scopes (sealed/escrow telemetry).
  // ---------------------------------------------------------------------------
  void _paintEscrowPulses(
    Canvas canvas,
    Size size,
    double s,
    double phase,
    double dim,
  ) {
    if (data.activeScope <= 0) return;
    final int pulses = math.min(5, data.activeScope + 1);
    for (int i = 0; i < pulses; i++) {
      final double t = (phase * 0.6 + i / pulses) % 1.0;
      final Offset p = Offset(
        size.width * (0.055 + t * 0.33),
        size.height * (0.86 - 0.02 * math.sin(t * math.pi * 2)),
      );
      final Path diamond = Path()
        ..moveTo(p.dx, p.dy - 4 * s)
        ..lineTo(p.dx + 4 * s, p.dy)
        ..lineTo(p.dx, p.dy + 4 * s)
        ..lineTo(p.dx - 4 * s, p.dy)
        ..close();
      canvas.drawCircle(
        p,
        7 * s,
        Paint()
          ..color = QatColors.sealedGold.withValues(alpha: 0.10 * dim)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 6 * s),
      );
      canvas.drawPath(
        diamond,
        Paint()..color = QatColors.sealedGold.withValues(alpha: 0.55 * dim),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Crimson blocked/taint shockwave — expanding ripple rings + radial ticks.
  // ---------------------------------------------------------------------------
  void _paintShockwave(Canvas canvas, Size size, double s, double phase) {
    final Offset origin = Offset(size.width * 0.62, size.height * 0.42);
    for (int ring = 0; ring < 3; ring++) {
      final double t = (phase * 0.7 + ring / 3) % 1.0;
      final double r = (36 + t * 360) * s;
      final double alpha = (1 - t) * 0.34;
      canvas.drawCircle(
        origin,
        r,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 5 * s
          ..color = QatColors.shockCrimson.withValues(alpha: alpha * 0.28)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 8 * s),
      );
      canvas.drawCircle(
        origin,
        r,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = (2.0 - t * 1.2) * s
          ..color = QatColors.shockCrimson.withValues(alpha: alpha),
      );
    }
    final Paint tick = Paint()
      ..strokeWidth = 1
      ..color = QatColors.shockCrimson.withValues(alpha: 0.42);
    for (int i = 0; i < 24; i++) {
      final double a = i * math.pi / 12 + phase * math.pi * 0.6;
      final Offset dir = Offset(math.cos(a), math.sin(a));
      canvas.drawLine(
        origin + dir * (26 + (i % 3) * 8) * s,
        origin + dir * (34 + (i % 3) * 8) * s,
        tick,
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Gold sealed-proof pulse, centred on the seal glyph in the overlay.
  // ---------------------------------------------------------------------------
  void _paintSealedPulse(Canvas canvas, Size size, double s, double phase) {
    final Offset base = Offset(size.width * 0.250, size.height * 0.205);
    for (int ring = 0; ring < 3; ring++) {
      final double t = (phase * 0.6 + ring / 3) % 1.0;
      final double r = (30 + t * 150) * s;
      canvas.drawCircle(
        base,
        r,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = (1.4 - t * 0.7) * s
          ..color = QatColors.sealedGold.withValues(alpha: (1 - t) * 0.36),
      );
    }
    final double breathe = 0.5 + 0.5 * math.sin(phase * math.pi * 2);
    canvas.drawCircle(
      base,
      (34 + breathe * 8) * s,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.8
        ..color = QatColors.sealedGold.withValues(alpha: 0.28),
    );
    for (int i = 0; i < 4; i++) {
      final Offset p =
          base +
          Offset(math.cos(i * math.pi / 2), math.sin(i * math.pi / 2)) *
              (44 + breathe * 4) *
              s;
      final Path diamond = Path()
        ..moveTo(p.dx, p.dy - 3.4 * s)
        ..lineTo(p.dx + 3.4 * s, p.dy)
        ..lineTo(p.dx, p.dy + 3.4 * s)
        ..lineTo(p.dx - 3.4 * s, p.dy)
        ..close();
      canvas.drawPath(
        diamond,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.9
          ..color = QatColors.sealedGold.withValues(alpha: 0.62),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Survey legend: tiny cartographic labels, never more than whisper-loud.
  // ---------------------------------------------------------------------------
  void _paintSurveyLegend(Canvas canvas, Size size, double s, double dim) {
    _label(
      canvas,
      'GULF OF AQABA // BATHYMETRY',
      Offset(size.width * 0.030, size.height * 0.435),
      QatColors.filamentCyan.withValues(alpha: 0.46 * dim),
      7.0 * s,
      1.6,
      FontWeight.w700,
    );
    _label(
      canvas,
      '29.532°N · 35.007°E · WGS-84 · SCHEMATIC',
      Offset(size.width * 0.030, size.height * 0.451),
      QatColors.platinum.withValues(alpha: 0.28 * dim),
      6.0 * s,
      0.9,
    );
    _label(
      canvas,
      'PETRA CANYON // THE SIQ WIREFRAME',
      Offset(size.width * 0.700, size.height * 0.335),
      QatColors.sealedGold.withValues(alpha: 0.40 * dim),
      7.0 * s,
      1.6,
      FontWeight.w700,
    );
    _label(
      canvas,
      'HAIRLINE GRATICULE · 84 × 76 PX',
      Offset(size.width * 0.700, size.height * 0.350),
      QatColors.platinum.withValues(alpha: 0.24 * dim),
      6.0 * s,
      0.9,
    );
    if (data.proofVerified) {
      _label(
        canvas,
        'ESCROW SEALED // ARCHIVE EMITTED',
        Offset(size.width * 0.150, size.height * 0.120),
        QatColors.sealedGold.withValues(alpha: 0.78),
        6.8 * s,
        1.5,
        FontWeight.w700,
      );
    }
    if (data.alert) {
      _label(
        canvas,
        'TAINT SHOCKWAVE // BLOCKED PATH',
        Offset(size.width * 0.620, size.height * 0.372),
        QatColors.shockCrimson.withValues(alpha: 0.85),
        6.8 * s,
        1.5,
        FontWeight.w700,
      );
    }
  }

  void _label(
    Canvas canvas,
    String text,
    Offset at,
    Color color,
    double size,
    double tracking, [
    FontWeight weight = FontWeight.w500,
  ]) {
    final TextPainter tp = TextPainter(
      text: TextSpan(
        text: text,
        style: qatMono(
          size: size,
          color: color,
          weight: weight,
          tracking: tracking,
          height: 1.2,
        ),
      ),
      textDirection: TextDirection.ltr,
    )..layout();
    tp.paint(canvas, at);
  }

  @override
  bool shouldRepaint(covariant SpatialDeckPainter oldDelegate) =>
      oldDelegate.data.empty != data.empty ||
      oldDelegate.data.alert != data.alert ||
      oldDelegate.data.degraded != data.degraded ||
      oldDelegate.data.proofVerified != data.proofVerified ||
      oldDelegate.data.activeScope != data.activeScope ||
      oldDelegate.data.killTriggered != data.killTriggered ||
      oldDelegate.animation != animation;
}

/// A quiet, non-animated echo of the same field for the command palette glass:
/// a corner of bathymetry rings and graticule so the overlay belongs to the
/// same ocean as THE RELIEF behind it.
class SpatialPaletteFieldPainter extends CustomPainter {
  const SpatialPaletteFieldPainter();

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width < 40 || size.height < 40) return;
    canvas.save();
    canvas.clipRect(Offset.zero & size);
    final Paint grid = Paint()
      ..strokeWidth = 0.5
      ..color = QatColors.platinum.withValues(alpha: 0.035);
    for (double x = 24; x < size.width; x += 46) {
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), grid);
    }
    for (double y = 24; y < size.height; y += 46) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), grid);
    }
    final Offset center = Offset(size.width * 0.86, size.height * 0.92);
    final Paint ring = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 0.7;
    for (int i = 0; i < 7; i++) {
      final double t = i / 6;
      final double r = 44 + t * 240;
      ring.color = QatColors.filamentCyan.withValues(alpha: 0.11 - t * 0.07);
      final Path p = Path();
      for (int k = 0; k <= 48; k++) {
        final double a = k / 48 * math.pi * 2;
        final double wobble = 1 + 0.07 * math.sin(a * 3 + i * 0.8);
        final double x = center.dx + math.cos(a) * r * wobble;
        final double y = center.dy + math.sin(a) * r * 0.72 * wobble;
        if (k == 0) {
          p.moveTo(x, y);
        } else {
          p.lineTo(x, y);
        }
      }
      p.close();
      canvas.drawPath(p, ring);
    }
    // One gold thread across the top-right, hinting at the sealed layer.
    canvas.drawLine(
      Offset(size.width * 0.52, 14),
      Offset(size.width - 16, 14),
      Paint()
        ..strokeWidth = 1
        ..shader =
            LinearGradient(
              colors: <Color>[
                QatColors.sealedGold.withValues(alpha: 0.0),
                QatColors.sealedGold.withValues(alpha: 0.55),
              ],
            ).createShader(
              Rect.fromLTWH(size.width * 0.52, 13, size.width * 0.48, 2),
            ),
    );
    canvas.restore();
  }

  @override
  bool shouldRepaint(covariant SpatialPaletteFieldPainter oldDelegate) => false;
}
