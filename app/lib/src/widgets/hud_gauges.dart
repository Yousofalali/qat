import 'dart:math' as math;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/theme/qat_tokens.dart';

/// Painted arc gauge used for integrity, fuzz coverage, and other bounded facts.
/// A missing fraction is drawn as an open, dashed rail rather than zero.
class QatRadialGauge extends StatelessWidget {
  const QatRadialGauge({
    super.key,
    required this.fraction,
    required this.valueText,
    required this.caption,
    required this.color,
    this.size = 120,
    this.tickCount = 42,
  });

  final double? fraction;
  final String valueText;
  final String caption;
  final Color color;
  final double size;
  final int tickCount;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: size,
      height: size,
      child: CustomPaint(
        painter: _RadialGaugePainter(
          fraction: fraction,
          color: color,
          tickCount: tickCount,
        ),
        child: Padding(
          padding: EdgeInsets.all(size * 0.22),
          child: Center(
            child: FittedBox(
              fit: BoxFit.scaleDown,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Text(
                    valueText,
                    maxLines: 1,
                    style: qatText(
                      size: math.max(17, size * 0.185),
                      color: fraction == null ? QatColors.muted : color,
                      weight: FontWeight.w600,
                      tracking: 0.8,
                      height: 1.05,
                    ),
                  ),
                  SizedBox(height: math.max(2, size * 0.025)),
                  Text(
                    caption,
                    maxLines: 1,
                    style: qatMono(
                      size: math.max(7.4, size * 0.067),
                      color: QatColors.sandDim,
                      tracking: 1.05,
                      weight: FontWeight.w600,
                      height: 1.1,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _RadialGaugePainter extends CustomPainter {
  const _RadialGaugePainter({required this.fraction, required this.color, required this.tickCount});

  final double? fraction;
  final Color color;
  final int tickCount;

  static const double _start = math.pi * 0.75;
  static const double _sweep = math.pi * 1.5;

  @override
  void paint(Canvas canvas, Size size) {
    final Offset c = size.center(Offset.zero);
    final double r = math.min(size.width, size.height) / 2 - 2;
    if (r <= 4) return;

    // Soft field behind the gauge.
    canvas.drawCircle(
      c,
      r * 0.88,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[color.withValues(alpha: fraction == null ? 0.04 : 0.11), color.withValues(alpha: 0.0)],
        ).createShader(Rect.fromCircle(center: c, radius: r * 0.88)),
    );

    // Outer tick ring.
    final double? value = fraction?.clamp(0.0, 1.0).toDouble();
    for (int index = 0; index < tickCount; index++) {
      final double t = tickCount == 1 ? 0 : index / (tickCount - 1);
      final double angle = _start + _sweep * t;
      final bool major = index % 6 == 0;
      final double inner = r * (major ? 0.85 : 0.895);
      final double outer = r;
      final bool lit = value != null && t <= value + 0.001;
      canvas.drawLine(
        c + Offset(math.cos(angle), math.sin(angle)) * inner,
        c + Offset(math.cos(angle), math.sin(angle)) * outer,
        Paint()
          ..strokeWidth = major ? 1.5 : 1
          ..color = lit ? color.withValues(alpha: 0.9) : QatColors.sand.withValues(alpha: major ? 0.34 : 0.16),
      );
    }

    // Track arc.
    final Rect arcRect = Rect.fromCircle(center: c, radius: r * 0.74);
    final Paint track = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = math.max(3.5, r * 0.075)
      ..strokeCap = StrokeCap.butt
      ..color = QatColors.basaltLight;
    canvas.drawArc(arcRect, _start, _sweep, false, track);

    if (value == null) {
      final Paint dashed = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = math.max(2.5, r * 0.05)
        ..color = QatColors.muted.withValues(alpha: 0.55);
      for (int index = 0; index < 18; index++) {
        canvas.drawArc(arcRect, _start + _sweep * (index / 18) + 0.025, _sweep / 30, false, dashed);
      }
    } else if (value > 0) {
      final double swept = _sweep * value;
      canvas.drawArc(
        arcRect,
        _start,
        swept,
        false,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = math.max(7, r * 0.15)
          ..strokeCap = StrokeCap.round
          ..color = color.withValues(alpha: 0.4)
          ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 7),
      );
      canvas.drawArc(
        arcRect,
        _start,
        swept,
        false,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = math.max(3.8, r * 0.08)
          ..strokeCap = StrokeCap.round
          ..color = color,
      );
      final Offset tip = c + Offset(math.cos(_start + swept), math.sin(_start + swept)) * (r * 0.74);
      canvas.drawCircle(tip, math.max(2.4, r * 0.05), Paint()..color = QatColors.obsidian);
      canvas.drawCircle(tip, math.max(1.6, r * 0.035), Paint()..color = color);
      canvas.drawCircle(tip, math.max(3.2, r * 0.09), Paint()..color = color.withValues(alpha: 0.3)..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5));
    }

    // Inner reference ring and cardinal notches.
    canvas.drawCircle(
      c,
      r * 0.58,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = QatColors.hairline.withValues(alpha: 0.65),
    );
    final Paint notch = Paint()
      ..strokeWidth = 1
      ..color = color.withValues(alpha: 0.45);
    for (final double angle in <double>[math.pi, 0, math.pi / 2]) {
      final Offset direction = Offset(math.cos(angle), math.sin(angle));
      canvas.drawLine(c + direction * (r * 0.58), c + direction * (r * 0.64), notch);
    }
    canvas.drawLine(Offset(c.dx - r * 0.3, c.dy), Offset(c.dx - r * 0.25, c.dy), notch);
    canvas.drawLine(Offset(c.dx + r * 0.25, c.dy), Offset(c.dx + r * 0.3, c.dy), notch);
  }

  @override
  bool shouldRepaint(covariant _RadialGaugePainter oldDelegate) =>
      oldDelegate.fraction != fraction || oldDelegate.color != color || oldDelegate.tickCount != tickCount;
}

/// Painted observed / inferred composition rail.
class QatSplitBar extends StatelessWidget {
  const QatSplitBar({super.key, required this.observed, required this.inferred, this.height = 6});

  final int observed;
  final int inferred;
  final double height;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: double.infinity,
      height: height,
      child: CustomPaint(painter: _SplitBarPainter(observed: observed, inferred: inferred)),
    );
  }
}

class _SplitBarPainter extends CustomPainter {
  const _SplitBarPainter({required this.observed, required this.inferred});

  final int observed;
  final int inferred;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = Offset.zero & size;
    canvas.drawRect(rect, Paint()..color = QatColors.basaltLight);
    final int total = observed + inferred;
    if (total <= 0) {
      final Paint hatch = Paint()
        ..strokeWidth = 1
        ..color = QatColors.sand.withValues(alpha: 0.18);
      for (double x = -size.height; x < size.width; x += 6) {
        canvas.drawLine(Offset(x, size.height), Offset(x + size.height, 0), hatch);
      }
      return;
    }
    final double observedWidth = size.width * observed / total;
    if (observedWidth > 0) {
      canvas.drawRect(
        Rect.fromLTWH(0, 0, observedWidth, size.height),
        Paint()
          ..shader = LinearGradient(
            colors: <Color>[QatColors.cyan.withValues(alpha: 0.55), QatColors.cyan],
          ).createShader(Rect.fromLTWH(0, 0, observedWidth, size.height)),
      );
    }
    if (observedWidth < size.width) {
      canvas.drawRect(
        Rect.fromLTWH(observedWidth, 0, size.width - observedWidth, size.height),
        Paint()..color = QatColors.crimson.withValues(alpha: 0.78),
      );
    }
    if (observedWidth > 1 && observedWidth < size.width - 1) {
      canvas.drawRect(Rect.fromLTWH(observedWidth - 1, -1, 2, size.height + 2), Paint()..color = QatColors.obsidian);
    }
    final Paint notch = Paint()..color = QatColors.obsidian.withValues(alpha: 0.55);
    for (double x = 10; x < size.width; x += 10) {
      canvas.drawRect(Rect.fromLTWH(x, 0, 1, size.height), notch);
    }
  }

  @override
  bool shouldRepaint(covariant _SplitBarPainter oldDelegate) => oldDelegate.observed != observed || oldDelegate.inferred != inferred;
}

/// The command-deck core instrument: three orbit lanes around a hexagonal core.
class QatCoreReactor extends StatefulWidget {
  const QatCoreReactor({
    super.key,
    required this.size,
    required this.color,
    this.secondary = QatColors.crimson,
    this.centerText = 'QAT',
    this.caption = 'CORE',
    this.animate = true,
  });

  final double size;
  final Color color;
  final Color secondary;
  final String centerText;
  final String caption;
  final bool animate;

  @override
  State<QatCoreReactor> createState() => _QatCoreReactorState();
}

class _QatCoreReactorState extends State<QatCoreReactor> with SingleTickerProviderStateMixin {
  AnimationController? _controller;

  @override
  void initState() {
    super.initState();
    if (widget.animate) {
      _controller = AnimationController(vsync: this, duration: const Duration(seconds: 11))..repeat();
    }
  }

  @override
  void dispose() {
    _controller?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    Widget buildReactor(double phase) {
      return SizedBox(
        width: widget.size,
        height: widget.size,
        child: Stack(
          fit: StackFit.expand,
          children: <Widget>[
            CustomPaint(
              painter: _CoreReactorPainter(
                phase: phase,
                color: widget.color,
                secondary: widget.secondary,
              ),
            ),
            Center(
              child: FittedBox(
                fit: BoxFit.scaleDown,
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    Text(
                      widget.centerText,
                      style: qatText(
                        size: widget.size * 0.2,
                        color: QatColors.bone,
                        weight: FontWeight.w700,
                        tracking: 1.6,
                        height: 1.0,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      widget.caption,
                      style: qatMono(
                        size: math.max(6.8, widget.size * 0.068),
                        color: widget.color.withValues(alpha: 0.9),
                        tracking: 1.4,
                        weight: FontWeight.w600,
                        height: 1.0,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      );
    }

    final AnimationController? controller = _controller;
    if (controller == null) return buildReactor(0.18);
    return AnimatedBuilder(
      animation: controller,
      builder: (BuildContext context, Widget? child) => buildReactor(controller.value),
    );
  }
}

class _CoreReactorPainter extends CustomPainter {
  const _CoreReactorPainter({required this.phase, required this.color, required this.secondary});

  final double phase;
  final Color color;
  final Color secondary;

  @override
  void paint(Canvas canvas, Size size) {
    final Offset c = size.center(Offset.zero);
    final double r = math.min(size.width, size.height) / 2 - 2;
    if (r <= 4) return;

    canvas.drawCircle(
      c,
      r,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[color.withValues(alpha: 0.15), color.withValues(alpha: 0.02), color.withValues(alpha: 0.0)],
          stops: const <double>[0.0, 0.55, 1.0],
        ).createShader(Rect.fromCircle(center: c, radius: r)),
    );

    // Outer bearing ring.
    canvas.drawCircle(
      c,
      r * 0.98,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = QatColors.hairline.withValues(alpha: 0.8),
    );
    for (int index = 0; index < 48; index++) {
      final double angle = index * math.pi * 2 / 48;
      final bool major = index % 6 == 0;
      final Offset dir = Offset(math.cos(angle), math.sin(angle));
      canvas.drawLine(
        c + dir * (r * (major ? 0.86 : 0.91)),
        c + dir * (r * 0.97),
        Paint()
          ..strokeWidth = major ? 1.4 : 1
          ..color = (major ? color : QatColors.sand).withValues(alpha: major ? 0.66 : 0.25),
      );
    }

    // Three orbit lanes.
    for (int lane = 0; lane < 3; lane++) {
      final double laneRadius = r * (0.72 - lane * 0.13);
      final Color laneColor = lane == 1 ? secondary : color;
      final double direction = lane.isEven ? 1 : -1;
      final double base = phase * math.pi * 2 * direction + lane * 1.7;
      canvas.drawCircle(
        c,
        laneRadius,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1
          ..color = laneColor.withValues(alpha: 0.15),
      );
      for (int arc = 0; arc < 2; arc++) {
        canvas.drawArc(
          Rect.fromCircle(center: c, radius: laneRadius),
          base + arc * math.pi,
          math.pi * 0.42,
          false,
          Paint()
            ..style = PaintingStyle.stroke
            ..strokeWidth = lane == 0 ? 1.8 : 1.3
            ..strokeCap = StrokeCap.round
            ..color = laneColor.withValues(alpha: 0.62 - lane * 0.12),
        );
      }
      final double nodeAngle = base + 0.8 + lane * 1.9;
      final Offset node = c + Offset(math.cos(nodeAngle), math.sin(nodeAngle)) * laneRadius;
      canvas.drawCircle(node, r * 0.085, Paint()..color = laneColor.withValues(alpha: 0.22)..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5));
      canvas.drawCircle(node, r * 0.035, Paint()..color = laneColor);
    }

    // Hexagonal core.
    final Path hex = Path();
    for (int index = 0; index < 6; index++) {
      final double angle = math.pi / 6 + index * math.pi / 3;
      final Offset p = c + Offset(math.cos(angle), math.sin(angle)) * (r * 0.34);
      if (index == 0) {
        hex.moveTo(p.dx, p.dy);
      } else {
        hex.lineTo(p.dx, p.dy);
      }
    }
    hex.close();
    canvas.drawPath(hex, Paint()..color = QatColors.obsidian.withValues(alpha: 0.82));
    canvas.drawPath(
      hex,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.3
        ..color = color.withValues(alpha: 0.84),
    );
    canvas.drawCircle(c, r * 0.2, Paint()..style = PaintingStyle.stroke..strokeWidth = 1..color = secondary.withValues(alpha: 0.7));
    canvas.drawLine(Offset(c.dx - r * 0.52, c.dy), Offset(c.dx - r * 0.37, c.dy), Paint()..color = color.withValues(alpha: 0.6)..strokeWidth = 1);
    canvas.drawLine(Offset(c.dx + r * 0.37, c.dy), Offset(c.dx + r * 0.52, c.dy), Paint()..color = color.withValues(alpha: 0.6)..strokeWidth = 1);
  }

  @override
  bool shouldRepaint(covariant _CoreReactorPainter oldDelegate) =>
      oldDelegate.phase != phase || oldDelegate.color != color || oldDelegate.secondary != secondary;
}

/// Command-deck kill switch instrument. Telemetry labels and values are
/// overlaid by the command view; this painter renders the hazard dial.
class QatKillSwitchDial extends StatelessWidget {
  const QatKillSwitchDial({super.key, required this.telemetry, required this.size});

  final QatKillSwitch telemetry;
  final double size;

  @override
  Widget build(BuildContext context) {
    final Color color = !telemetry.present
        ? QatColors.muted
        : telemetry.triggered
            ? QatColors.crimsonHot
            : telemetry.armed
                ? QatColors.crimson
                : QatColors.cyanDim;
    final String status = telemetry.stateLabel;
    return SizedBox(
      width: size,
      height: size,
      child: Stack(
        fit: StackFit.expand,
        children: <Widget>[
          CustomPaint(
            painter: _KillDialPainter(
              color: color,
              armed: telemetry.armed,
              triggered: telemetry.triggered,
              present: telemetry.present,
            ),
          ),
          Center(
            child: Padding(
              padding: EdgeInsets.all(size * 0.19),
              child: FittedBox(
                fit: BoxFit.scaleDown,
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    Text(
                      'DOUBLE-ESC',
                      style: qatMono(
                        size: math.max(6.8, size * 0.061),
                        color: color.withValues(alpha: 0.85),
                        weight: FontWeight.w700,
                        tracking: 1.1,
                        height: 1.0,
                      ),
                    ),
                    SizedBox(height: size * 0.03),
                    Text(
                      status,
                      maxLines: 1,
                      style: qatText(
                        size: math.max(15, size * 0.17),
                        color: telemetry.triggered ? QatColors.bone : color,
                        weight: FontWeight.w700,
                        tracking: 1.2,
                        height: 1.02,
                      ),
                    ),
                    SizedBox(height: size * 0.03),
                    Text(
                      'GEN ${telemetry.generation.toString().padLeft(3, '0')}',
                      style: qatMono(
                        size: math.max(8.2, size * 0.074),
                        color: QatColors.sand,
                        weight: FontWeight.w600,
                        tracking: 0.9,
                        height: 1.0,
                      ),
                    ),
                    SizedBox(height: size * 0.018),
                    Text(
                      'ESC · ESC',
                      style: qatMono(
                        size: math.max(6.8, size * 0.056),
                        color: QatColors.sandDim,
                        tracking: 1.0,
                        height: 1.0,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _KillDialPainter extends CustomPainter {
  const _KillDialPainter({required this.color, required this.armed, required this.triggered, required this.present});

  final Color color;
  final bool armed;
  final bool triggered;
  final bool present;

  @override
  void paint(Canvas canvas, Size size) {
    final Offset c = size.center(Offset.zero);
    final double r = math.min(size.width, size.height) / 2 - 1.5;
    if (r <= 4) return;

    canvas.drawCircle(
      c,
      r,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[color.withValues(alpha: present ? 0.18 : 0.05), color.withValues(alpha: 0.045), color.withValues(alpha: 0.0)],
          stops: const <double>[0.0, 0.55, 1.0],
        ).createShader(Rect.fromCircle(center: c, radius: r)),
    );

    // Outer bearing tick ring.
    for (int index = 0; index < 72; index++) {
      final double angle = index * math.pi * 2 / 72;
      final bool major = index % 6 == 0;
      final Offset dir = Offset(math.cos(angle), math.sin(angle));
      canvas.drawLine(
        c + dir * (r * (major ? 0.86 : 0.91)),
        c + dir * (r * 0.97),
        Paint()
          ..strokeWidth = major ? 1.5 : 1
          ..color = (major ? color : QatColors.sand).withValues(alpha: major ? 0.65 : 0.22),
      );
    }
    canvas.drawCircle(c, r * 0.95, Paint()..style = PaintingStyle.stroke..strokeWidth = 1..color = QatColors.hairline.withValues(alpha: 0.7));
    canvas.drawCircle(c, r * 0.68, Paint()..style = PaintingStyle.stroke..strokeWidth = 1..color = color.withValues(alpha: present ? 0.34 : 0.14));

    // Danger arc: charged proportion rises with armed / triggered state.
    const double start = math.pi * 0.75;
    const double sweep = math.pi * 1.5;
    final double fraction = !present ? 0.0 : triggered ? 1.0 : armed ? 0.72 : 0.2;
    final Rect arcRect = Rect.fromCircle(center: c, radius: r * 0.8);
    canvas.drawArc(
      arcRect,
      start,
      sweep,
      false,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = math.max(4.5, r * 0.07)
        ..strokeCap = StrokeCap.butt
        ..color = QatColors.basaltLight,
    );
    if (fraction > 0) {
      canvas.drawArc(
        arcRect,
        start,
        sweep * fraction,
        false,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = math.max(8, r * 0.14)
          ..strokeCap = StrokeCap.round
          ..color = color.withValues(alpha: triggered ? 0.52 : 0.32)
          ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 8),
      );
      canvas.drawArc(
        arcRect,
        start,
        sweep * fraction,
        false,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = math.max(4, r * 0.065)
          ..strokeCap = StrokeCap.round
          ..color = color,
      );
    }
    // Sparse guard dashes outside the arc.
    for (int index = 0; index < 9; index++) {
      final double angle = start + sweep * (index / 8);
      final Offset dir = Offset(math.cos(angle), math.sin(angle));
      canvas.drawLine(
        c + dir * (r * 0.69),
        c + dir * (r * 0.63),
        Paint()
          ..strokeWidth = 1.4
          ..color = color.withValues(alpha: 0.42),
      );
    }

    // Crosshair arms and central shield notch.
    final Paint cross = Paint()
      ..strokeWidth = 1
      ..color = color.withValues(alpha: 0.28);
    canvas.drawLine(Offset(c.dx - r * 0.58, c.dy), Offset(c.dx - r * 0.45, c.dy), cross);
    canvas.drawLine(Offset(c.dx + r * 0.45, c.dy), Offset(c.dx + r * 0.58, c.dy), cross);
    final Path chevron = Path()
      ..moveTo(c.dx, c.dy - r * 0.56)
      ..lineTo(c.dx + r * 0.06, c.dy - r * 0.47)
      ..lineTo(c.dx - r * 0.06, c.dy - r * 0.47)
      ..close();
    canvas.drawPath(chevron, Paint()..color = color.withValues(alpha: 0.65));

    // Hazard side pips.
    for (final double sign in <double>[-1, 1]) {
      final Offset base = Offset(c.dx + sign * r * 0.66, c.dy + r * 0.28);
      final Path pip = Path()
        ..moveTo(base.dx, base.dy - 4)
        ..lineTo(base.dx + 4 * sign, base.dy + 4)
        ..lineTo(base.dx - 3 * sign, base.dy + 4)
        ..close();
      canvas.drawPath(pip, Paint()..color = color.withValues(alpha: 0.55));
    }
  }

  @override
  bool shouldRepaint(covariant _KillDialPainter oldDelegate) =>
      oldDelegate.color != color || oldDelegate.armed != armed || oldDelegate.triggered != triggered || oldDelegate.present != present;
}

/// Decorative voice waveform. It visualises the local STT preference only;
/// the command view labels that audio capture is not wired in this build.
class QatVoiceWave extends StatelessWidget {
  const QatVoiceWave({super.key, required this.active, this.height = 26});

  final bool active;
  final double height;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: height,
      width: double.infinity,
      child: CustomPaint(painter: _VoiceWavePainter(active: active)),
    );
  }
}

class _VoiceWavePainter extends CustomPainter {
  const _VoiceWavePainter({required this.active});

  final bool active;

  @override
  void paint(Canvas canvas, Size size) {
    final Color color = active ? QatColors.cyan : QatColors.muted;
    final Paint rail = Paint()
      ..strokeWidth = 1
      ..color = QatColors.hairline;
    canvas.drawLine(Offset(0, size.height / 2), Offset(size.width, size.height / 2), rail);
    final int bars = math.max(12, (size.width / 6).floor());
    final math.Random random = math.Random(0x5717);
    for (int index = 0; index < bars; index++) {
      final double x = index * size.width / (bars - 1);
      final double seeded = random.nextDouble();
      final double factor = active ? (0.18 + seeded * 0.82) * (0.4 + 0.6 * math.sin(index * 0.9).abs()) : 0.08 + seeded * 0.06;
      final double barHeight = math.max(1.4, (size.height - 4) * factor);
      canvas.drawLine(
        Offset(x, size.height / 2 - barHeight / 2),
        Offset(x, size.height / 2 + barHeight / 2),
        Paint()
          ..strokeWidth = 1.5
          ..strokeCap = StrokeCap.round
          ..color = color.withValues(alpha: active ? (0.3 + seeded * 0.5) : 0.35),
      );
    }
    if (active) {
      final double markerX = size.width * 0.5;
      canvas.drawRect(Rect.fromLTWH(markerX - 1, 1, 2, size.height - 2), Paint()..color = QatColors.amber.withValues(alpha: 0.8));
    }
  }

  @override
  bool shouldRepaint(covariant _VoiceWavePainter oldDelegate) => oldDelegate.active != active;
}
