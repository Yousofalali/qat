import 'dart:math' as math;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/model/qat_relief.dart';
import 'package:qat/src/theme/qat_tokens.dart';

const Color _void = QatColors.reliefVoid;
const Color _platinum = QatColors.platinum;
const Color _platinumBright = QatColors.platinumBright;
const Color _cyan = QatColors.redSeaCyan;
const Color _crimson = QatColors.nabataeanCrimson;
const Color _hot = QatColors.shockCrimson;
const Color _gold = QatColors.sealedGold;
const Color _warm = QatColors.sandstoneWarm;

Color _lerpColor(Color a, Color b, double t) =>
    Color.lerp(a, b, t.clamp(0.0, 1.0).toDouble())!;

Color _toneColor(QatReliefTone tone, {required bool alert}) => switch (tone) {
  QatReliefTone.cyan => _cyan,
  QatReliefTone.crimson => alert ? _hot : _crimson,
  QatReliefTone.platinum => _platinum,
  QatReliefTone.sand => _warm,
};

/// Obsidian void behind the relief. A single optical field, not a panel.
class QatCoreBackdropPainter extends CustomPainter {
  const QatCoreBackdropPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = Offset.zero & size;
    canvas.drawRect(rect, Paint()..color = _void);
    canvas.drawRect(
      rect,
      Paint()
        ..shader = RadialGradient(
          center: const Alignment(-0.08, -0.12),
          radius: 1.05,
          colors: const <Color>[
            Color(0xFF0A1017),
            Color(0xFF05080C),
            Color(0xFF030406),
          ],
          stops: const <double>[0.0, 0.55, 1.0],
        ).createShader(rect),
    );
    // A low Red Sea haze under the landing shelf.
    canvas.drawRect(
      rect,
      Paint()
        ..shader = RadialGradient(
          center: const Alignment(-0.72, 0.42),
          radius: 0.62,
          colors: <Color>[
            _cyan.withValues(alpha: 0.07),
            _cyan.withValues(alpha: 0.0),
          ],
        ).createShader(rect),
    );
    // Rare warm bounce from the Petra massif.
    canvas.drawRect(
      rect,
      Paint()
        ..shader = RadialGradient(
          center: const Alignment(0.34, 0.1),
          radius: 0.46,
          colors: <Color>[
            _warm.withValues(alpha: 0.055),
            _warm.withValues(alpha: 0.0),
          ],
        ).createShader(rect),
    );
    final math.Random random = math.Random(0x0A9AB4);
    final Paint dust = Paint();
    for (int index = 0; index < 190; index++) {
      dust.color = (index % 11 == 0 ? _cyan : _platinum).withValues(
        alpha: 0.025 + random.nextDouble() * 0.055,
      );
      canvas.drawCircle(
        Offset(
          random.nextDouble() * size.width,
          random.nextDouble() * size.height,
        ),
        0.7 + random.nextDouble() * 0.5,
        dust,
      );
    }
    // A barely-there vignette; the edges fall into pure void.
    canvas.drawRect(
      rect,
      Paint()
        ..shader = RadialGradient(
          center: const Alignment(0, 0.04),
          radius: 0.88,
          colors: const <Color>[
            Color(0x00000000),
            Color(0x00000000),
            Color(0xB3030406),
          ],
          stops: const <double>[0.0, 0.6, 1.0],
        ).createShader(rect),
    );
  }

  @override
  bool shouldRepaint(covariant QatCoreBackdropPainter oldDelegate) => false;
}

/// Volumetric elevation mesh: stylised Jordan coastline, Gulf water, Petra
/// canyons and the eastern sandstone highlands. Not survey data.
class QatReliefTerrainPainter extends CustomPainter {
  QatReliefTerrainPainter({required this.data});

  final QatReliefData data;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width < 20 || size.height < 20) return;
    final QatReliefProjection projection = QatReliefProjection(size);
    const int cols = 84;
    const int rows = 48;
    final double dim = data.empty ? 0.62 : (data.degraded ? 0.78 : 1.0);
    final double alertBlend = data.alert ? 0.1 : 0.0;

    final List<List<Offset>> points = List<List<Offset>>.generate(rows + 1, (
      int r,
    ) {
      final double v = 1.0 - r / rows;
      return List<Offset>.generate(cols + 1, (int c) {
        final double u = c / cols;
        return projection.project(u, v);
      });
    });
    final List<List<double>> heights = List<List<double>>.generate(rows + 1, (
      int r,
    ) {
      final double v = 1.0 - r / rows;
      return List<double>.generate(
        cols + 1,
        (int c) => projection.isWater(c / cols, v)
            ? 0.0
            : projection.terrainHeight(c / cols, v),
      );
    });
    final List<List<bool>> water = List<List<bool>>.generate(rows + 1, (int r) {
      final double v = 1.0 - r / rows;
      return List<bool>.generate(
        cols + 1,
        (int c) => projection.isWater(c / cols, v),
      );
    });

    // Fill the mesh from far (north) to near (south) for painter occlusion.
    for (int r = 0; r < rows; r++) {
      final double v1 = 1.0 - (r + 1) / rows;
      for (int c = 0; c < cols; c++) {
        final Offset p00 = points[r][c];
        final Offset p10 = points[r][c + 1];
        final Offset p01 = points[r + 1][c];
        final Offset p11 = points[r + 1][c + 1];
        final bool allWater =
            water[r][c] &&
            water[r][c + 1] &&
            water[r + 1][c] &&
            water[r + 1][c + 1];
        final Color fill;
        if (allWater) {
          final double depth =
              ((1 - v1) * 0.7 + 0.2 * math.sin((c / cols) * 9.0 + v1 * 14.0))
                  .clamp(0.0, 1.0)
                  .toDouble();
          fill = _lerpColor(
            const Color(0xFF040C12),
            const Color(0xFF08202A),
            depth,
          ).withValues(alpha: 0.82 * dim);
        } else {
          final List<double> landHeights = <double>[
            if (!water[r][c]) heights[r][c],
            if (!water[r][c + 1]) heights[r][c + 1],
            if (!water[r + 1][c]) heights[r + 1][c],
            if (!water[r + 1][c + 1]) heights[r + 1][c + 1],
          ];
          final double avg = landHeights.isEmpty
              ? 0.0
              : landHeights.reduce((double a, double b) => a + b) /
                    landHeights.length;
          final double e = (avg / 1.05).clamp(0.0, 1.0).toDouble();
          final double fbm =
              0.5 + 0.5 * math.sin((c * 0.61 + r * 0.43) + avg * 7.0);
          Color land = _lerpColor(
            const Color(0xFF070B11),
            const Color(0xFF201B19),
            (e * 1.06).clamp(0.0, 0.82).toDouble(),
          );
          land = _lerpColor(
            land,
            const Color(0xFF573F30),
            (e * e * e * 0.78 + fbm * 0.04).clamp(0.0, 0.56).toDouble(),
          );
          land = _lerpColor(
            land,
            _warm,
            (e * e * e * 0.3).clamp(0.0, 0.2).toDouble(),
          );
          if (alertBlend > 0) {
            land = _lerpColor(land, _crimson, alertBlend * (0.4 + 0.6 * e));
          }
          fill = land.withValues(alpha: 0.84 * dim);
        }
        final Path quad = Path()
          ..moveTo(p00.dx, p00.dy)
          ..lineTo(p10.dx, p10.dy)
          ..lineTo(p11.dx, p11.dy)
          ..lineTo(p01.dx, p01.dy)
          ..close();
        canvas.drawPath(
          quad,
          Paint()
            ..color = fill
            ..isAntiAlias = true,
        );
      }
    }

    // Dawn-side water glints: hairlines, not a texture.
    final Paint glint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 0.9
      ..strokeCap = StrokeCap.round;
    for (int index = 0; index < 22; index++) {
      final double v = 0.08 + (index % 11) * 0.038;
      final double coast = projection.coastU(v);
      final double u =
          0.025 + ((index * 37) % 100) / 100.0 * math.max(0.02, coast - 0.06);
      final Offset p = projection.project(u, v, 0.002);
      final double length =
          (18 + (index * 13) % 36).toDouble() * projection.scale;
      glint.color = (index % 4 == 0 ? _platinum : _cyan).withValues(
        alpha: (0.08 + (index % 5) * 0.025) * dim,
      );
      canvas.drawLine(
        p,
        p + Offset(length, (index.isEven ? -1.2 : 1.2) * projection.scale),
        glint,
      );
    }

    // Sparse survey mesh: quiet platinum hairlines, never a boxed grid.
    final Paint mesh = Paint()
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeWidth = 0.55;
    for (int r = 0; r <= rows; r += 3) {
      final Path rowPath = Path();
      for (int c = 0; c <= cols; c++) {
        final Offset pt = points[r][c];
        if (c == 0) {
          rowPath.moveTo(pt.dx, pt.dy);
        } else {
          rowPath.lineTo(pt.dx, pt.dy);
        }
      }
      mesh.color = _platinum.withValues(alpha: 0.05 * dim);
      canvas.drawPath(rowPath, mesh);
    }
    for (int c = 0; c <= cols; c += 4) {
      final Path colPath = Path();
      for (int r = 0; r <= rows; r++) {
        final Offset pt = points[r][c];
        if (r == 0) {
          colPath.moveTo(pt.dx, pt.dy);
        } else {
          colPath.lineTo(pt.dx, pt.dy);
        }
      }
      mesh.color = _platinum.withValues(alpha: 0.04 * dim);
      canvas.drawPath(colPath, mesh);
    }

    // True topographic contour lines from the sculpted height field.
    final Paint contour = Paint()
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;
    const List<double> levels = <double>[
      0.08,
      0.15,
      0.22,
      0.3,
      0.38,
      0.47,
      0.56,
      0.66,
      0.77,
      0.9,
    ];
    for (int li = 0; li < levels.length; li++) {
      final double level = levels[li];
      final Path cp = Path();
      Offset? cross(Offset a, Offset b, double ha, double hb) {
        if ((ha < level) == (hb < level)) return null;
        final double denominator = hb - ha;
        if (denominator.abs() < 0.00001) return null;
        final double t = ((level - ha) / denominator)
            .clamp(0.0, 1.0)
            .toDouble();
        return Offset.lerp(a, b, t);
      }

      for (int r = 0; r < rows; r++) {
        for (int c = 0; c < cols; c++) {
          if (water[r][c] ||
              water[r][c + 1] ||
              water[r + 1][c] ||
              water[r + 1][c + 1]) {
            continue;
          }
          final Offset tl = points[r][c];
          final Offset tr = points[r][c + 1];
          final Offset br = points[r + 1][c + 1];
          final Offset bl = points[r + 1][c];
          final double htl = heights[r][c];
          final double htr = heights[r][c + 1];
          final double hbr = heights[r + 1][c + 1];
          final double hbl = heights[r + 1][c];
          final List<Offset> hits = <Offset>[
            if (cross(tl, tr, htl, htr) != null) cross(tl, tr, htl, htr)!,
            if (cross(tr, br, htr, hbr) != null) cross(tr, br, htr, hbr)!,
            if (cross(br, bl, hbr, hbl) != null) cross(br, bl, hbr, hbl)!,
            if (cross(bl, tl, hbl, htl) != null) cross(bl, tl, hbl, htl)!,
          ];
          if (hits.length == 2) {
            cp.moveTo(hits[0].dx, hits[0].dy);
            cp.lineTo(hits[1].dx, hits[1].dy);
          } else if (hits.length == 4) {
            cp.moveTo(hits[0].dx, hits[0].dy);
            cp.lineTo(hits[1].dx, hits[1].dy);
            cp.moveTo(hits[2].dx, hits[2].dy);
            cp.lineTo(hits[3].dx, hits[3].dy);
          }
        }
      }
      final double warmth = (level * 0.9).clamp(0.0, 0.7).toDouble();
      contour
        ..strokeWidth = li % 2 == 0 ? 0.95 : 0.72
        ..color = _lerpColor(
          _platinum,
          _warm,
          warmth,
        ).withValues(alpha: (li % 2 == 0 ? 0.34 : 0.21) * dim);
      canvas.drawPath(cp, contour);
    }

    // Luminous shoreline: where the Gulf meets the Jordan shelf.
    final Paint shoreGlow = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 5 * projection.scale
      ..strokeCap = StrokeCap.round
      ..color = _cyan.withValues(alpha: 0.15 * dim)
      ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5);
    final Paint shore = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.15
      ..strokeCap = StrokeCap.round
      ..color = Color.lerp(
        _cyan,
        _platinum,
        0.45,
      )!.withValues(alpha: 0.76 * dim);
    final Path shorePath = Path();
    for (int index = 0; index <= 96; index++) {
      final double v = 0.02 + (0.565 - 0.02) * index / 96;
      final Offset pt = projection.project(projection.coastU(v), v, 0.002);
      if (index == 0) {
        shorePath.moveTo(pt.dx, pt.dy);
      } else {
        shorePath.lineTo(pt.dx, pt.dy);
      }
    }
    canvas.drawPath(shorePath, shoreGlow);
    canvas.drawPath(shorePath, shore);

    // Dissolve the mesh edges into the void; no border, no card.
    final Rect rect = Offset.zero & size;
    canvas.drawRect(
      rect,
      Paint()
        ..shader = LinearGradient(
          colors: <Color>[
            _void.withValues(alpha: 0.96),
            _void.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromLTWH(0, 0, size.width * 0.2, size.height)),
    );
    canvas.drawRect(
      rect,
      Paint()
        ..shader =
            LinearGradient(
              begin: Alignment.centerRight,
              end: Alignment.centerLeft,
              colors: <Color>[
                _void.withValues(alpha: 0.96),
                _void.withValues(alpha: 0.0),
              ],
            ).createShader(
              Rect.fromLTWH(size.width * 0.8, 0, size.width * 0.2, size.height),
            ),
    );
    canvas.drawRect(
      rect,
      Paint()
        ..shader =
            LinearGradient(
              begin: Alignment.bottomCenter,
              end: Alignment.topCenter,
              colors: <Color>[
                _void.withValues(alpha: 0.98),
                _void.withValues(alpha: 0.0),
              ],
            ).createShader(
              Rect.fromLTWH(
                0,
                size.height * 0.86,
                size.width,
                size.height * 0.14,
              ),
            ),
    );
    canvas.drawRect(
      rect,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[
            _void.withValues(alpha: 0.88),
            _void.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromLTWH(0, 0, size.width, size.height * 0.16)),
    );
  }

  @override
  bool shouldRepaint(covariant QatReliefTerrainPainter oldDelegate) =>
      oldDelegate.data.empty != data.empty ||
      oldDelegate.data.alert != data.alert ||
      oldDelegate.data.degraded != data.degraded ||
      oldDelegate.data.replay != data.replay;
}

/// The living layer over the relief: fibre arteries, execution filaments,
/// pulses, orbits, stations, fracture, replay ghosts and the proof seal.
class QatReliefOverlayPainter extends CustomPainter {
  QatReliefOverlayPainter({
    required this.scene,
    required this.data,
    required this.hoveredRecordId,
    required this.selectedRecordId,
    this.hoverPosition,
    this.animation,
  }) : super(repaint: animation);

  final QatReliefScene scene;
  final QatReliefData data;
  final String? hoveredRecordId;
  final String? selectedRecordId;
  final Offset? hoverPosition;
  final Animation<double>? animation;

  double get _s => (math.min(
    scene.size.width / 1440.0,
    scene.size.height / 900.0,
  )).clamp(0.6, 3.0).toDouble();

  @override
  void paint(Canvas canvas, Size size) {
    final double s = _s;
    final double phase = animation?.value ?? 0.0;
    final double staticPhase = animation == null ? 0.37 : phase;
    final bool dim = data.degraded;
    final Rect rect = Offset.zero & size;
    canvas.save();
    canvas.clipRect(rect);

    _paintOrbits(canvas, phase, staticPhase, s);
    _paintReplayGhosts(canvas, phase, s);
    _paintFilaments(canvas, phase, staticPhase, s, dim);
    _paintStations(canvas, s);
    if (data.proofVerified) _paintSeal(canvas, phase, s, dim);
    if (data.alert) _paintFracture(canvas, phase, s);
    if (data.degraded && !data.alert) _paintDegradedHalo(canvas, phase, s);
    if (hoverPosition != null) _paintHoverReticle(canvas, hoverPosition!, s);
    canvas.restore();
  }

  void _paintOrbits(Canvas canvas, double phase, double staticPhase, double s) {
    if (data.peers.isEmpty && data.tools.isEmpty) return;
    final Offset center = Offset(
      scene.size.width * 0.56,
      scene.size.height * 0.49,
    );
    for (int index = 0; index < data.peers.length; index++) {
      final QatMeshPeer peer = data.peers[index];
      final double rtt = peer.rttMs ?? 40;
      final double rx = scene.size.width * (0.22 + index * 0.04 + rtt / 1800);
      final double ry =
          scene.size.height * (0.055 + index * 0.018 + rtt / 3800);
      final double rotation = -0.26 + index * 0.15;
      final Color color = peer.healthy ? _cyan : QatColors.amber;
      canvas.save();
      canvas.translate(center.dx, center.dy);
      canvas.rotate(rotation);
      final Rect orbit = Rect.fromCenter(
        center: Offset.zero,
        width: rx * 2,
        height: ry * 2,
      );
      _dashPath(
        canvas,
        Path()..addOval(orbit),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.9
          ..strokeCap = StrokeCap.round
          ..color = color.withValues(alpha: peer.healthy ? 0.22 : 0.38),
        dash: 3.2 * s,
        gap: 7 * s,
      );
      // One moving peer marker on each orbit.
      final double angle =
          (data.hasData ? staticPhase * math.pi * 2 * 0.35 : 0.0) + index * 1.8;
      final Offset marker = Offset(math.cos(angle) * rx, math.sin(angle) * ry);
      canvas.drawCircle(
        marker,
        5 * s,
        Paint()
          ..color = color.withValues(alpha: 0.22)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 6 * s),
      );
      canvas.drawCircle(
        marker,
        2.1 * s,
        Paint()..color = color.withValues(alpha: 0.9),
      );
      canvas.drawCircle(marker, 0.8 * s, Paint()..color = _platinumBright);
      canvas.restore();
    }
    for (int index = 0; index < data.tools.length; index++) {
      final QatTool tool = data.tools[index];
      final double angle =
          2.35 +
          index * 0.24 +
          (data.hasData ? staticPhase * math.pi * 2 * 0.2 : 0.0);
      final double rx = scene.size.width * 0.30;
      final double ry = scene.size.height * 0.09;
      final Offset marker =
          center + Offset(math.cos(angle) * rx, math.sin(angle) * ry);
      final Color color = tool.mounted ? _cyan : QatColors.amber;
      final Path diamond = Path()
        ..moveTo(marker.dx, marker.dy - 3.4 * s)
        ..lineTo(marker.dx + 3.4 * s, marker.dy)
        ..lineTo(marker.dx, marker.dy + 3.4 * s)
        ..lineTo(marker.dx - 3.4 * s, marker.dy)
        ..close();
      canvas.drawCircle(
        marker,
        7 * s,
        Paint()
          ..color = color.withValues(alpha: 0.15)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 6 * s),
      );
      canvas.drawPath(diamond, Paint()..color = _void.withValues(alpha: 0.85));
      canvas.drawPath(
        diamond,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1
          ..color = color.withValues(alpha: 0.9),
      );
      canvas.drawCircle(marker, 1.0 * s, Paint()..color = color);
    }
  }

  void _paintReplayGhosts(Canvas canvas, double phase, double s) {
    if (!data.replay) return;
    final Offset center = Offset(
      scene.size.width * 0.52,
      scene.size.height * 0.49,
    );
    final Paint ghost = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..color = QatColors.amber.withValues(alpha: 0.32);
    for (int ring = 0; ring < 3; ring++) {
      final double grow = ring * 24.0 * s;
      final double rx = scene.size.width * 0.245 + grow;
      final double ry = scene.size.height * 0.15 + grow * 0.55;
      canvas.save();
      canvas.translate(center.dx, center.dy);
      canvas.rotate(-0.18 + ring * 0.07);
      final Paint ringPaint = ring == 1
          ? (Paint()
              ..style = PaintingStyle.stroke
              ..strokeWidth = 1.05
              ..color = _cyan.withValues(alpha: 0.22))
          : ghost;
      _dashPath(
        canvas,
        Path()..addOval(
          Rect.fromCenter(center: Offset.zero, width: rx * 2, height: ry * 2),
        ),
        ringPaint,
        dash: 5 * s,
        gap: 8 * s,
      );
      canvas.restore();
    }
  }

  void _paintFilaments(
    Canvas canvas,
    double phase,
    double staticPhase,
    double s,
    bool dim,
  ) {
    if (scene.strands.isEmpty) return;
    final QatReliefStrandPath? hovered;
    QatReliefStrandPath? hoverTarget;
    for (final QatReliefStrandPath path in scene.strands) {
      if (path.seed.recordId == hoveredRecordId ||
          path.seed.recordId == selectedRecordId) {
        hoverTarget = path;
        break;
      }
    }
    hovered = hoverTarget;
    for (final QatReliefStrandPath path in scene.strands) {
      if (path.seed.recordId == hovered?.seed.recordId) continue;
      _paintStrand(canvas, path, phase, staticPhase, s, dim, active: false);
    }
    if (hovered != null) {
      _paintStrand(canvas, hovered, phase, staticPhase, s, dim, active: true);
    }
  }

  void _paintStrand(
    Canvas canvas,
    QatReliefStrandPath path,
    double phase,
    double staticPhase,
    double s,
    bool dim, {
    required bool active,
  }) {
    final QatReliefStrandSeed seed = path.seed;
    if (path.points.length < 2) return;
    Color color = _toneColor(seed.tone, alert: data.alert);
    if (data.replay) color = _lerpColor(color, QatColors.amber, 0.22);
    final double alphaBase = seed.event
        ? 0.58
        : (dim && !seed.intrusion ? 0.44 : 0.9);
    final double alpha = active ? 1.0 : alphaBase;
    final Path line = _smoothPath(path.points);
    final double width =
        seed.width *
        (active ? 1.75 : 1.0) *
        (seed.event ? 0.82 : 1.0) *
        math.max(0.85, s);

    canvas.drawPath(
      line,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeCap = StrokeCap.round
        ..strokeWidth = width * (seed.subsea ? 7.0 : 5.2)
        ..color = color.withValues(
          alpha: (active ? 0.26 : 0.11) * (dim ? 0.5 : 1.0),
        )
        ..maskFilter = MaskFilter.blur(
          BlurStyle.normal,
          (seed.subsea ? 8.0 : 5.0) * s,
        ),
    );
    canvas.drawPath(
      line,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeCap = StrokeCap.round
        ..strokeWidth = width
        ..color = color.withValues(alpha: alpha),
    );
    // Platinum core hairline: the filament feels lit from inside.
    canvas.drawPath(
      line,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeCap = StrokeCap.round
        ..strokeWidth = math.max(0.55, width * 0.36)
        ..color = _lerpColor(
          color,
          _platinumBright,
          0.62,
        ).withValues(alpha: alpha * (active ? 0.85 : 0.55)),
    );
    if (seed.intrusion) {
      _dashPath(
        canvas,
        line,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 2.2 * s
          ..strokeCap = StrokeCap.round
          ..color = _hot.withValues(
            alpha: 0.7 + 0.25 * math.sin(staticPhase * math.pi * 2),
          ),
        dash: 7 * s,
        gap: 5 * s,
      );
    }
    // Moving evidence beads. Empty snapshots never animate.
    if (!data.hasData || path.points.length < 2) return;
    final int beads = seed.subsea ? 3 : (seed.event ? 1 : 2);
    final double base = (animation == null ? staticPhase : phase);
    for (int index = 0; index < beads; index++) {
      final double speed = seed.intrusion ? 0.85 : (seed.subsea ? 0.42 : 0.3);
      final double offset = _seedUnit(seed.id, index + 1);
      final double t = (base * speed * 3.0 + offset + index / beads) % 1.0;
      final Offset point = _pointAt(path.points, t);
      final Color bead = seed.tone == QatReliefTone.crimson
          ? (_hot)
          : _platinumBright;
      canvas.drawCircle(
        point,
        (seed.subsea ? 7.0 : 5.2) * s,
        Paint()
          ..color = color.withValues(alpha: 0.32)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 7 * s),
      );
      canvas.drawCircle(
        point,
        (seed.subsea ? 2.6 : 2.0) * s,
        Paint()..color = bead.withValues(alpha: 0.96),
      );
    }
    if (data.proofVerified && seed.subsea && animation != null) {
      final double t = (base * 1.7 + 0.2) % 1.0;
      final Offset point = _pointAt(path.points, t);
      canvas.drawCircle(
        point,
        12 * s,
        Paint()
          ..color = _cyan.withValues(alpha: 0.45)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 12 * s),
      );
      canvas.drawCircle(point, 3.4 * s, Paint()..color = Colors.white);
    }
  }

  void _paintStations(Canvas canvas, double s) {
    if (!data.hasData) {
      // Calm coast reticle only; no fake filigree or motion in the empty state.
      _paintLandingBeacon(canvas, s, powered: false);
      _paintKernelBeacon(canvas, s, powered: false);
      return;
    }
    _paintLandingBeacon(canvas, s, powered: true);
    _paintKernelBeacon(canvas, s, powered: true);
    // Offshore fibre head.
    canvas.drawCircle(
      scene.offshore,
      5 * s,
      Paint()
        ..color = _cyan.withValues(alpha: 0.15)
        ..maskFilter = MaskFilter.blur(BlurStyle.normal, 6 * s),
    );
    canvas.drawCircle(
      scene.offshore,
      2.4 * s,
      Paint()..color = _cyan.withValues(alpha: 0.86),
    );
    canvas.drawCircle(
      scene.offshore,
      7 * s,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.8
        ..color = _cyan.withValues(alpha: 0.32),
    );

    for (final QatReliefNodeSeed seed in data.nodes) {
      final Offset? anchor = scene.nodeAnchors[seed.node.id];
      if (anchor == null) continue;
      final bool active =
          seed.node.id == hoveredRecordId || seed.node.id == selectedRecordId;
      final Color color = seed.node.isInferred
          ? _crimson
          : (data.verified ? _cyan : _platinum);
      final Offset ground = scene.projection.project(seed.u, seed.v, 0);
      canvas.drawLine(
        ground,
        anchor,
        Paint()
          ..strokeWidth = 0.75
          ..color = color.withValues(alpha: active ? 0.55 : 0.25),
      );
      canvas.drawCircle(
        ground,
        2.2 * s,
        Paint()..color = color.withValues(alpha: 0.35),
      );
      final double r = (active ? 8.0 : 4.6) * s;
      canvas.drawCircle(
        anchor,
        r * 2.0,
        Paint()
          ..color = color.withValues(alpha: active ? 0.24 : 0.1)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 7 * s),
      );
      canvas.drawCircle(
        anchor,
        r,
        Paint()..color = _void.withValues(alpha: 0.9),
      );
      canvas.drawCircle(
        anchor,
        r,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = active ? 1.7 : 1.15
          ..color = color.withValues(alpha: active ? 1.0 : 0.86),
      );
      canvas.drawCircle(
        anchor,
        math.max(1.2, r * 0.32),
        Paint()..color = active ? _platinumBright : color,
      );
      if (seed.node.isInferred) {
        // Inferred junction gets a broken outer ring.
        _dashPath(
          canvas,
          Path()..addOval(Rect.fromCircle(center: anchor, radius: r + 4.5 * s)),
          Paint()
            ..style = PaintingStyle.stroke
            ..strokeWidth = 0.9
            ..color = _crimson.withValues(alpha: 0.55),
          dash: 3 * s,
          gap: 2.8 * s,
        );
      }
      if (active) {
        canvas.drawCircle(
          anchor,
          r + 12 * s,
          Paint()
            ..style = PaintingStyle.stroke
            ..strokeWidth = 0.9
            ..color = color.withValues(alpha: 0.34),
        );
        _paintMicroLabel(
          canvas,
          seed.node.title,
          anchor + Offset(0, -(r + 24 * s)),
          color: _platinumBright,
          align: TextAlign.center,
          fontSize: 8.2 * s,
        );
      }
    }
  }

  void _paintLandingBeacon(Canvas canvas, double s, {required bool powered}) {
    final Offset c = scene.landing;
    final Color color = data.alert ? _hot : (powered ? _cyan : _platinum);
    final double alpha = powered ? 0.8 : 0.34;
    canvas.drawCircle(
      c,
      16 * s,
      Paint()
        ..color = color.withValues(alpha: powered ? 0.16 : 0.05)
        ..maskFilter = MaskFilter.blur(BlurStyle.normal, 10 * s),
    );
    canvas.drawCircle(
      c,
      9.5 * s,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.1
        ..color = color.withValues(alpha: alpha),
    );
    for (final double angle in <double>[
      0,
      math.pi / 2,
      math.pi,
      math.pi * 1.5,
    ]) {
      final Offset dir = Offset(math.cos(angle), math.sin(angle));
      canvas.drawLine(
        c + dir * (12 * s),
        c + dir * (18 * s),
        Paint()
          ..strokeWidth = 1.2
          ..color = color.withValues(alpha: alpha),
      );
    }
    final Path diamond = Path()
      ..moveTo(c.dx, c.dy - 5 * s)
      ..lineTo(c.dx + 5 * s, c.dy)
      ..lineTo(c.dx, c.dy + 5 * s)
      ..lineTo(c.dx - 5 * s, c.dy)
      ..close();
    canvas.drawPath(diamond, Paint()..color = _void.withValues(alpha: 0.88));
    canvas.drawPath(
      diamond,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.2
        ..color = color.withValues(alpha: alpha + 0.1),
    );
    if (powered) {
      canvas.drawCircle(c, 2.2 * s, Paint()..color = _platinumBright);
      _dashPath(
        canvas,
        Path()..addOval(Rect.fromCircle(center: c, radius: 27 * s)),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.85
          ..color = color.withValues(alpha: data.alert ? 0.6 : 0.26),
        dash: 4 * s,
        gap: 7 * s,
      );
    }
  }

  void _paintKernelBeacon(Canvas canvas, double s, {required bool powered}) {
    final Offset c = scene.kernel;
    final Color color = data.alert ? _hot : (powered ? _cyan : _platinum);
    final double alpha = powered ? 0.78 : 0.3;
    final Path diamond = Path()
      ..moveTo(c.dx, c.dy - 9 * s)
      ..lineTo(c.dx + 7 * s, c.dy)
      ..lineTo(c.dx, c.dy + 9 * s)
      ..lineTo(c.dx - 7 * s, c.dy)
      ..close();
    canvas.drawCircle(
      c,
      14 * s,
      Paint()
        ..color = color.withValues(alpha: powered ? 0.15 : 0.04)
        ..maskFilter = MaskFilter.blur(BlurStyle.normal, 9 * s),
    );
    canvas.drawPath(diamond, Paint()..color = _void.withValues(alpha: 0.86));
    canvas.drawPath(
      diamond,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.2
        ..color = color.withValues(alpha: alpha),
    );
    canvas.drawCircle(
      c,
      2.2 * s,
      Paint()..color = color.withValues(alpha: alpha + 0.15),
    );
    if (powered) {
      _paintMicroLabel(
        canvas,
        'RING-0',
        c + Offset(0, -21 * s),
        color: color.withValues(alpha: 0.6),
        align: TextAlign.center,
        fontSize: 7.2 * s,
        tracking: 1.2,
      );
    }
  }

  void _paintSeal(Canvas canvas, double phase, double s, bool dim) {
    final Offset base = Offset(
      scene.landing.dx - 74 * s,
      scene.landing.dy - 62 * s,
    );
    final Color color = _gold;
    final double breathe = animation == null
        ? 0.0
        : 0.5 + 0.5 * math.sin(phase * math.pi * 2);
    // Gold escrow ripple: expanding sealed-proof rings from the landing point.
    for (int ring = 0; ring < 3; ring++) {
      final double r = (30 + ring * 24 + breathe * 8) * s;
      canvas.drawCircle(
        scene.landing,
        r,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = ring == 0 ? 1.2 : 0.8
          ..color = color.withValues(alpha: 0.34 - ring * 0.09),
      );
      canvas.drawCircle(
        scene.landing,
        r,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 4 * s
          ..color = color.withValues(alpha: 0.07)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 6 * s),
      );
    }
    for (int tick = 0; tick < 16; tick++) {
      final double a = tick * math.pi / 8 + breathe * 0.2;
      final Offset dir = Offset(math.cos(a), math.sin(a));
      canvas.drawLine(
        scene.landing + dir * (30 + breathe * 8) * s,
        scene.landing + dir * (36 + breathe * 8) * s,
        Paint()
          ..strokeWidth = 0.8
          ..color = color.withValues(alpha: 0.38),
      );
    }
    canvas.drawCircle(
      base,
      35 * s,
      Paint()
        ..color = color.withValues(alpha: 0.12 + 0.05 * breathe)
        ..maskFilter = MaskFilter.blur(BlurStyle.normal, 16 * s),
    );
    canvas.drawCircle(
      base,
      23 * s,
      Paint()..color = _void.withValues(alpha: 0.86),
    );
    canvas.drawCircle(
      base,
      23 * s,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.5
        ..color = _platinumBright.withValues(alpha: 0.9),
    );
    canvas.drawCircle(
      base,
      19 * s,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.8
        ..color = color.withValues(alpha: 0.8),
    );
    for (int index = 0; index < 16; index++) {
      final double angle = index * math.pi / 8;
      final Offset dir = Offset(math.cos(angle), math.sin(angle));
      canvas.drawLine(
        base + dir * (23 * s),
        base + dir * (28 * s),
        Paint()
          ..strokeWidth = index % 4 == 0 ? 1.5 : 0.9
          ..color = color.withValues(alpha: index % 4 == 0 ? 0.9 : 0.46),
      );
    }
    // Seal glyph: a check-cut diamond.
    final Path glyph = Path()
      ..moveTo(base.dx - 7 * s, base.dy)
      ..lineTo(base.dx - 1.5 * s, base.dy + 5.5 * s)
      ..lineTo(base.dx + 8 * s, base.dy - 6 * s);
    canvas.drawPath(
      glyph,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.2 * s
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round
        ..color = _platinumBright,
    );
    _paintMicroLabel(
      canvas,
      'VERIFIED',
      base + Offset(0, 39 * s),
      color: _platinumBright,
      align: TextAlign.center,
      fontSize: 9.2 * s,
      tracking: 2.0,
      weight: FontWeight.w700,
    );
    _paintMicroLabel(
      canvas,
      'PROOF ${_short(data.proofSha, 10)}',
      base + Offset(0, 52 * s),
      color: color.withValues(alpha: 0.86),
      align: TextAlign.center,
      fontSize: 7.5 * s,
      tracking: 1.0,
    );
  }

  void _paintFracture(Canvas canvas, double phase, double s) {
    final double breathe = animation == null
        ? 0.55
        : 0.5 + 0.5 * math.sin(phase * math.pi * 2);
    final math.Random random = math.Random(0x0F4AC7);
    final Offset origin = Offset(
      scene.size.width * 0.62,
      scene.size.height * 0.42,
    );
    // Crimson taint shockwave: three expanding, decaying ripples.
    for (int ring = 0; ring < 3; ring++) {
      final double t = (phase * 0.7 + ring / 3) % 1.0;
      final double r = (36 + t * 360) * s;
      final double alpha = (1 - t) * 0.36;
      canvas.drawCircle(
        origin,
        r,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = (2.1 - t * 1.3) * s
          ..color = _hot.withValues(alpha: alpha),
      );
      canvas.drawCircle(
        origin,
        r,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 5 * s
          ..color = _hot.withValues(alpha: alpha * 0.3)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 8 * s),
      );
    }
    for (int tick = 0; tick < 24; tick++) {
      final double a = tick * math.pi / 12 + phase * math.pi * 0.6;
      final Offset dir = Offset(math.cos(a), math.sin(a));
      canvas.drawLine(
        origin + dir * (26 + (tick % 3) * 8) * s,
        origin + dir * (34 + (tick % 3) * 8) * s,
        Paint()
          ..strokeWidth = 1
          ..color = _hot.withValues(alpha: 0.42),
      );
    }
    final Path cracks = Path();
    for (int branch = 0; branch < 4; branch++) {
      Offset p =
          origin +
          Offset((branch - 1.5) * 11 * s, (branch % 2 == 0 ? -6 : 6) * s);
      cracks.moveTo(p.dx, p.dy);
      final double angle = 0.9 + branch * 0.55;
      for (int step = 0; step < 11; step++) {
        final double length = (22 + random.nextDouble() * 26) * s;
        final double a =
            angle +
            (random.nextDouble() - 0.5) * 0.9 +
            (branch.isEven ? 0.22 : -0.22);
        p = p + Offset(math.cos(a) * length, math.sin(a) * length * 0.75);
        cracks.lineTo(p.dx, p.dy);
        if (step % 3 == 1) {
          cracks.moveTo(p.dx, p.dy);
        }
      }
    }
    // Crimson ground glow at the tamper ridge.
    canvas.drawCircle(
      origin,
      130 * s,
      Paint()
        ..color = _crimson.withValues(alpha: 0.10 + 0.06 * breathe)
        ..maskFilter = MaskFilter.blur(BlurStyle.normal, 45 * s),
    );
    canvas.drawPath(
      cracks,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 9 * s
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round
        ..color = _hot.withValues(alpha: 0.18 + 0.12 * breathe)
        ..maskFilter = MaskFilter.blur(BlurStyle.normal, 9 * s),
    );
    canvas.drawPath(
      cracks,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = (1.35 + 0.35 * breathe) * s
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round
        ..color = _lerpColor(
          _crimson,
          _hot,
          0.5 + 0.5 * breathe,
        ).withValues(alpha: 0.92),
    );
    // Faint hot embers along the fracture.
    for (int index = 0; index < 7; index++) {
      final Offset point =
          origin +
          Offset(
            (random.nextDouble() - 0.5) * 220 * s,
            (random.nextDouble() - 0.3) * 150 * s,
          );
      canvas.drawCircle(
        point,
        (1.0 + random.nextDouble() * 1.6) * s,
        Paint()
          ..color = _hot.withValues(alpha: 0.35 + 0.3 * random.nextDouble()),
      );
    }
  }

  void _paintDegradedHalo(Canvas canvas, double phase, double s) {
    final Offset c = scene.landing;
    final double breathe = animation == null
        ? 0.5
        : 0.5 + 0.5 * math.sin(phase * math.pi * 2);
    final Paint broken = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.3
      ..strokeCap = StrokeCap.round
      ..color = QatColors.amber.withValues(alpha: 0.38 + 0.16 * breathe);
    for (int index = 0; index < 5; index++) {
      final double start = -0.4 + index * 1.27;
      canvas.drawArc(
        Rect.fromCircle(center: c, radius: (54 + index * 9) * s),
        start,
        0.5,
        false,
        broken,
      );
    }
    canvas.drawCircle(
      c,
      90 * s,
      Paint()
        ..color = QatColors.amber.withValues(alpha: 0.06 + 0.03 * breathe)
        ..maskFilter = MaskFilter.blur(BlurStyle.normal, 34 * s),
    );
  }

  void _paintHoverReticle(Canvas canvas, Offset point, double s) {
    final double r = 13 * s;
    final Paint paint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.2
      ..strokeCap = StrokeCap.round
      ..color = _platinumBright.withValues(alpha: 0.8);
    for (final int sx in <int>[-1, 1]) {
      for (final int sy in <int>[-1, 1]) {
        final Offset corner = point + Offset(sx * r, sy * r);
        canvas.drawLine(corner, corner - Offset(sx * 6 * s, 0), paint);
        canvas.drawLine(corner, corner - Offset(0, sy * 6 * s), paint);
      }
    }
  }

  void _paintMicroLabel(
    Canvas canvas,
    String text,
    Offset anchor, {
    required Color color,
    TextAlign align = TextAlign.left,
    double fontSize = 8.5,
    double tracking = 0.8,
    FontWeight weight = FontWeight.w500,
  }) {
    final TextPainter painter = TextPainter(
      text: TextSpan(
        text: text,
        style: qatMono(
          size: fontSize,
          color: color,
          weight: weight,
          tracking: tracking,
          height: 1.2,
        ),
      ),
      textDirection: TextDirection.ltr,
      maxLines: 1,
      ellipsis: '…',
    )..layout(maxWidth: scene.size.width * 0.42);
    final double dx = switch (align) {
      TextAlign.center => anchor.dx - painter.width / 2,
      TextAlign.right => anchor.dx - painter.width,
      _ => anchor.dx,
    };
    final double dy = switch (align) {
      TextAlign.center => anchor.dy - painter.height / 2,
      _ => anchor.dy,
    };
    painter.paint(canvas, Offset(dx, dy));
  }

  @override
  bool shouldRepaint(covariant QatReliefOverlayPainter oldDelegate) {
    return oldDelegate.scene != scene ||
        oldDelegate.hoveredRecordId != hoveredRecordId ||
        oldDelegate.selectedRecordId != selectedRecordId ||
        oldDelegate.hoverPosition != hoverPosition ||
        oldDelegate.animation != animation;
  }
}

/// Live telemetry silk for the tactile bottom rail. It falls to a quiet flat
/// trace when there is no evidence; it never performs a canned busy loop.
class QatAcousticWavePainter extends CustomPainter {
  QatAcousticWavePainter({required this.data, this.animation})
    : super(repaint: animation);

  final QatReliefData data;
  final Animation<double>? animation;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width < 12 || size.height < 8) return;
    final double s = (math.min(
      size.width / 400.0,
      size.height / 34.0,
    )).clamp(0.65, 2.0).toDouble();
    final double cy = size.height / 2;
    final double phase = animation?.value ?? 0.0;
    final bool active = data.hasData;
    final double energy =
        (4.2 + data.energy * 9.0 + math.min(data.records, 8) * 0.7).clamp(
          4.2,
          15.0,
        ) *
        s;
    final double amp = active ? energy : 0.0;
    final double breathe = animation == null
        ? 0.7
        : 0.72 + 0.28 * math.sin(phase * math.pi * 2);

    final List<Color> colors = data.alert
        ? <Color>[_hot, _platinum, _crimson]
        : <Color>[_platinumBright, _cyan, _crimson];
    for (int layer = 0; layer < 3; layer++) {
      final Path path = Path();
      const int samples = 96;
      for (int index = 0; index <= samples; index++) {
        final double t = index / samples;
        final double x = t * size.width;
        final double envelope = math.pow(math.sin(math.pi * t), 1.4).toDouble();
        double y = cy;
        if (active) {
          final double wave =
              math.sin(
                    t * math.pi * 2 * (2.2 + layer * 0.8) +
                        phase * math.pi * 2 * (1.25 + layer * 0.3) +
                        layer * 1.7,
                  ) *
                  0.58 +
              math.sin(
                    t * math.pi * 2 * (5.1 + layer * 1.3) -
                        phase * math.pi * 2 * 1.6 +
                        layer * 0.9,
                  ) *
                  0.24 +
              math.sin(t * math.pi * 2 * 0.7 + phase * math.pi * 2 * 0.6) *
                  0.18;
          y += wave * amp * envelope * breathe;
        }
        y += (layer - 1) * 1.5 * s;
        if (index == 0) {
          path.moveTo(x, y);
        } else {
          path.lineTo(x, y);
        }
      }
      final Color color = colors[layer];
      canvas.drawPath(
        path,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = (layer == 0 ? 1.2 : 0.9) * s
          ..strokeCap = StrokeCap.round
          ..color = color.withValues(
            alpha: active ? (layer == 0 ? 0.9 : 0.58) : 0.24,
          ),
      );
      if (layer == 0 && active) {
        canvas.drawPath(
          path,
          Paint()
            ..style = PaintingStyle.stroke
            ..strokeWidth = 5.5 * s
            ..strokeCap = StrokeCap.round
            ..color = color.withValues(alpha: 0.13)
            ..maskFilter = MaskFilter.blur(BlurStyle.normal, 5 * s),
        );
      }
    }
    if (active) {
      // A small leading light at the right edge of the silk.
      final double pulse = 0.5 + 0.5 * math.sin(phase * math.pi * 2);
      canvas.drawCircle(
        Offset(size.width - 6 * s, cy),
        (2.2 + pulse * 0.9) * s,
        Paint()..color = colors[0].withValues(alpha: 0.9),
      );
    }
  }

  @override
  bool shouldRepaint(covariant QatAcousticWavePainter oldDelegate) =>
      oldDelegate.data != data || oldDelegate.animation != animation;
}

Path _smoothPath(List<Offset> points) {
  final Path path = Path();
  if (points.isEmpty) return path;
  path.moveTo(points.first.dx, points.first.dy);
  if (points.length == 2) {
    path.lineTo(points[1].dx, points[1].dy);
    return path;
  }
  for (int index = 1; index < points.length - 1; index++) {
    final Offset mid = Offset.lerp(points[index], points[index + 1], 0.5)!;
    path.quadraticBezierTo(points[index].dx, points[index].dy, mid.dx, mid.dy);
  }
  path.lineTo(points.last.dx, points.last.dy);
  return path;
}

Offset _pointAt(List<Offset> points, double t) {
  if (points.isEmpty) return Offset.zero;
  if (points.length == 1) return points.first;
  final double clamped = t.clamp(0.0, 1.0).toDouble();
  final double f = clamped * (points.length - 1);
  final int index = f.floor().clamp(0, points.length - 2);
  return Offset.lerp(points[index], points[index + 1], f - index)!;
}

double _seedUnit(String seed, int salt) {
  int hash = 0x811c9dc5;
  for (final int unit in seed.codeUnits) {
    hash ^= unit;
    hash = (hash * 0x01000193) & 0x7fffffff;
  }
  hash = (hash ^ (salt * 0x9e3779b1)) & 0x7fffffff;
  return ((hash >> 6) & 0xffff) / 65535.0;
}

void _dashPath(
  Canvas canvas,
  Path path,
  Paint paint, {
  required double dash,
  required double gap,
}) {
  for (final metric in path.computeMetrics()) {
    double distance = 0;
    while (distance < metric.length) {
      final double end = math.min(distance + dash, metric.length);
      canvas.drawPath(metric.extractPath(distance, end), paint);
      distance += dash + gap;
    }
  }
}

String _short(String value, int length) {
  if (value.length <= length) return value;
  return '${value.substring(0, length)}…';
}
