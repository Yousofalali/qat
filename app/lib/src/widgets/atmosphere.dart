import 'dart:math' as math;
import 'dart:ui' as ui;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/theme/qat_tokens.dart';

/// Full-bleed atmosphere: a real GLSL fragment shader with a painted fallback
/// and a static scanline/grain overlay. The shader asset is baked at build time;
/// if the runtime cannot load it, the fallback keeps the HUD intact.
class QatAtmosphere extends StatefulWidget {
  const QatAtmosphere({super.key, this.animate = true, this.shaderEnabled = true});

  final bool animate;
  final bool shaderEnabled;

  @override
  State<QatAtmosphere> createState() => _QatAtmosphereState();
}

class _QatAtmosphereState extends State<QatAtmosphere> with SingleTickerProviderStateMixin {
  ui.FragmentProgram? _program;
  AnimationController? _controller;

  @override
  void initState() {
    super.initState();
    if (widget.animate) {
      _controller = AnimationController(vsync: this, duration: const Duration(seconds: 44))..repeat();
    }
    if (widget.shaderEnabled) {
      _loadShader();
    }
  }

  Future<void> _loadShader() async {
    try {
      final ui.FragmentProgram program = await ui.FragmentProgram.fromAsset('shaders/qat_atmosphere.frag');
      if (!mounted) return;
      setState(() => _program = program);
    } catch (_) {
      if (!mounted) return;
      setState(() => _program = null);
    }
  }

  @override
  void dispose() {
    _controller?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final ui.FragmentProgram? program = _program;
    return Stack(
      fit: StackFit.expand,
      children: <Widget>[
        RepaintBoundary(
          child: program != null
              ? CustomPaint(
                  key: const ValueKey<String>('atmosphere-shader'),
                  painter: _ShaderAtmospherePainter(program: program, repaint: _controller, animation: _controller),
                )
              : CustomPaint(
                  key: const ValueKey<String>('atmosphere-fallback'),
                  painter: const _FallbackAtmospherePainter(),
                ),
        ),
        IgnorePointer(
          child: RepaintBoundary(
            child: CustomPaint(painter: const _AtmosphereOverlayPainter()),
          ),
        ),
      ],
    );
  }
}

class _ShaderAtmospherePainter extends CustomPainter {
  _ShaderAtmospherePainter({required this.program, super.repaint, this.animation});

  final ui.FragmentProgram program;
  final Animation<double>? animation;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 0 || size.height <= 0) return;
    try {
      final ui.FragmentShader shader = program.fragmentShader();
      shader.setFloat(0, size.width);
      shader.setFloat(1, size.height);
      shader.setFloat(2, (animation?.value ?? 0.0) * 6.283185307);
      canvas.drawRect(Offset.zero & size, Paint()..shader = shader);
    } catch (_) {
      canvas.drawRect(Offset.zero & size, Paint()..color = QatColors.obsidian);
    }
  }

  @override
  bool shouldRepaint(covariant _ShaderAtmospherePainter oldDelegate) =>
      oldDelegate.program != program || oldDelegate.animation != animation;
}

class _FallbackAtmospherePainter extends CustomPainter {
  const _FallbackAtmospherePainter();

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 0 || size.height <= 0) return;
    final Rect rect = Offset.zero & size;
    canvas.drawRect(
      rect,
      Paint()
        ..shader = const LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[Color(0xFF07080D), Color(0xFF0B0D14), Color(0xFF090B11)],
        ).createShader(rect),
    );

    final double radius = math.max(size.width, size.height);
    canvas.drawRect(
      rect,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[QatColors.crimson.withValues(alpha: 0.22), QatColors.crimson.withValues(alpha: 0.0)],
          stops: const <double>[0.0, 1.0],
        ).createShader(Rect.fromCircle(center: Offset(size.width * 0.02, size.height * 1.02), radius: radius * 0.62)),
    );
    canvas.drawRect(
      rect,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[QatColors.cyan.withValues(alpha: 0.16), QatColors.cyan.withValues(alpha: 0.0)],
          stops: const <double>[0.0, 1.0],
        ).createShader(Rect.fromCircle(center: Offset(size.width * 1.04, size.height * 0.22), radius: radius * 0.48)),
    );

    // Aeolian ridge lines approximating the shader's contour filaments.
    for (int line = 0; line < 9; line++) {
      final Path path = Path();
      final double base = size.height * (0.50 + line * 0.061);
      for (double x = 0; x <= size.width + 24; x += 24) {
        final double phase = x * 0.0065;
        final double y = base +
            math.sin(phase + line * 0.83) * (15 + line * 1.6) +
            math.sin(x * 0.0141 + line * 0.4) * 6 +
            math.cos(x * 0.0023 + line) * 24;
        if (x == 0) {
          path.moveTo(x, y);
        } else {
          path.lineTo(x, y);
        }
      }
      canvas.drawPath(
        path,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1
          ..color = QatColors.sand.withValues(alpha: 0.035 + (line % 3) * 0.012),
      );
    }

    final math.Random random = math.Random(0x51A7);
    final Paint grain = Paint();
    for (int index = 0; index < 420; index++) {
      grain.color = (index % 9 == 0 ? QatColors.crimson : QatColors.bone).withValues(alpha: 0.018 + random.nextDouble() * 0.035);
      canvas.drawRect(Rect.fromLTWH(random.nextDouble() * size.width, random.nextDouble() * size.height, 1.2, 1.2), grain);
    }
  }

  @override
  bool shouldRepaint(covariant _FallbackAtmospherePainter oldDelegate) => false;
}

class _AtmosphereOverlayPainter extends CustomPainter {
  const _AtmosphereOverlayPainter();

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 0 || size.height <= 0) return;
    final Rect rect = Offset.zero & size;

    // Faint survey grid, clipped to the margins by the panels above it.
    final Paint grid = Paint()
      ..strokeWidth = 1
      ..color = QatColors.bone.withValues(alpha: 0.018);
    for (double x = 0; x <= size.width; x += 92) {
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), grid);
    }
    for (double y = 0; y <= size.height; y += 92) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), grid);
    }

    // A ghost of the Arabic wordmark on the lower-right horizon.
    final TextPainter wordmark = TextPainter(
      text: TextSpan(
        text: 'قَطّ',
        style: qatArabic(
          size: math.min(size.width, size.height) * 0.36,
          color: QatColors.bone.withValues(alpha: 0.022),
          weight: FontWeight.w700,
          tracking: 0,
        ),
      ),
      textDirection: TextDirection.rtl,
    )..layout();
    wordmark.paint(canvas, Offset(size.width - wordmark.width - 12, size.height - wordmark.height + 24));

    // Corner survey brackets.
    final Paint bracket = Paint()
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.24);
    const double inset = 12;
    const double arm = 15;
    Path corner(Offset origin, double sx, double sy) => Path()
      ..moveTo(origin.dx + sx * arm, origin.dy)
      ..lineTo(origin.dx, origin.dy)
      ..lineTo(origin.dx, origin.dy + sy * arm);
    canvas.drawPath(corner(Offset(inset, inset), 1, 1), bracket);
    canvas.drawPath(corner(Offset(size.width - inset, inset), -1, 1), bracket);
    canvas.drawPath(corner(Offset(inset, size.height - inset), 1, -1), bracket);
    canvas.drawPath(corner(Offset(size.width - inset, size.height - inset), -1, -1), bracket);

    // CRT scanlines.
    final Paint scan = Paint()
      ..strokeWidth = 1
      ..color = const Color(0xFF000000).withValues(alpha: 0.10);
    for (double y = 0.5; y < size.height; y += 3) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), scan);
    }

    // Mineral dust.
    final math.Random random = math.Random(0x0BA5E);
    final Paint dust = Paint();
    for (int index = 0; index < 280; index++) {
      dust.color = (index % 13 == 0 ? QatColors.cyan : QatColors.bone).withValues(alpha: 0.02 + random.nextDouble() * 0.045);
      canvas.drawRect(Rect.fromLTWH(random.nextDouble() * size.width, random.nextDouble() * size.height, 1, 1), dust);
    }

    // Vignette keeps the edges quiet and the centre readable.
    canvas.drawRect(
      rect,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[const Color(0x00000000), const Color(0x00000000), const Color(0x99000000)],
          stops: const <double>[0.0, 0.62, 1.0],
          radius: 0.82,
        ).createShader(rect),
    );
  }

  @override
  bool shouldRepaint(covariant _AtmosphereOverlayPainter oldDelegate) => false;
}
