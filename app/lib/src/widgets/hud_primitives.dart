import 'dart:math' as math;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/theme/qat_tokens.dart';

/// Asymmetric chamfer used across panels, chips, and controls.
Path qatChamferPath(Rect rect, double cut) {
  final double c = math.min(cut, math.min(rect.width, rect.height) * 0.45);
  return Path()
    ..moveTo(rect.left, rect.top + c * 0.62)
    ..lineTo(rect.left + c * 0.62, rect.top)
    ..lineTo(rect.right - c, rect.top)
    ..lineTo(rect.right, rect.top + c)
    ..lineTo(rect.right, rect.bottom)
    ..lineTo(rect.left + c, rect.bottom)
    ..lineTo(rect.left, rect.bottom - c)
    ..close();
}

enum HudTone { cyan, crimson, sand, muted, amber, bone }

Color hudToneColor(HudTone tone) => switch (tone) {
      HudTone.cyan => QatColors.cyan,
      HudTone.crimson => QatColors.crimsonHot,
      HudTone.sand => QatColors.sand,
      HudTone.muted => QatColors.muted,
      HudTone.amber => QatColors.amber,
      HudTone.bone => QatColors.bone,
    };

/// The single surface primitive for the HUD. It paints its own basalt body,
/// hairlines, chamfers, registration ticks, and accent brackets so no default
/// Material card treatment leaks into the interface.
class HudPanel extends StatelessWidget {
  const HudPanel({
    super.key,
    this.title,
    this.arabic,
    this.code,
    this.trailing,
    required this.child,
    this.padding,
    this.accent = QatColors.cyan,
    this.dense = false,
  });

  final String? title;
  final String? arabic;
  final String? code;
  final Widget? trailing;
  final Widget child;
  final EdgeInsets? padding;
  final Color accent;
  final bool dense;

  @override
  Widget build(BuildContext context) {
    final EdgeInsets pad = padding ?? (dense ? qatPanelPaddingCompact : qatPanelPadding);
    final bool hasHeader = title != null || code != null || trailing != null;
    // The panel owns its single flex slot. A caller may hand over an Expanded
    // wrapper; unwrap it here so both call styles resolve to the same tight body.
    final Widget body = switch (child) {
      Expanded(child: final Widget nested) => nested,
      _ => child,
    };
    return CustomPaint(
      painter: _HudPanelPainter(accent: accent, dense: dense),
      child: Padding(
        padding: pad,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            if (hasHeader) ...<Widget>[
              SizedBox(
                height: dense ? 20 : 22,
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.center,
                  children: <Widget>[
                    Container(
                      width: 3,
                      height: dense ? 11 : 13,
                      decoration: BoxDecoration(
                        color: accent,
                        boxShadow: <BoxShadow>[BoxShadow(color: accent.withValues(alpha: 0.55), blurRadius: 7, spreadRadius: 0.5)],
                      ),
                    ),
                    const SizedBox(width: 7),
                    if (code != null) ...<Widget>[
                      Text(
                        code!,
                        style: qatMono(size: dense ? 8.5 : 9.2, color: accent.withValues(alpha: 0.9), weight: FontWeight.w600, tracking: 1.0),
                      ),
                      const SizedBox(width: 8),
                    ],
                    Expanded(
                      child: Row(
                        children: <Widget>[
                          Flexible(
                            child: Text(
                              title ?? '',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: qatText(
                                size: dense ? 11 : 12,
                                color: QatColors.bone,
                                weight: FontWeight.w600,
                                tracking: 1.15,
                              ),
                            ),
                          ),
                          if (arabic != null && arabic!.isNotEmpty) ...<Widget>[
                            const SizedBox(width: 8),
                            Flexible(
                              child: Text(
                                arabic!,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                textDirection: TextDirection.rtl,
                                style: qatArabic(size: dense ? 10.5 : 12, color: QatColors.sandDim),
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                    if (trailing != null) ...<Widget>[
                      const SizedBox(width: 8),
                      Flexible(child: trailing!),
                    ],
                  ],
                ),
              ),
              SizedBox(height: dense ? 6 : 8),
            ],
            Expanded(child: body),
          ],
        ),
      ),
    );
  }
}

class _HudPanelPainter extends CustomPainter {
  const _HudPanelPainter({required this.accent, required this.dense});

  final Color accent;
  final bool dense;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 2 || size.height <= 2) return;
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final double cut = dense ? 10 : 15;
    final Path body = qatChamferPath(rect, cut);

    canvas.drawPath(
      body,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: const <Color>[Color(0xF412141D), Color(0xF20D0F16), Color(0xF5090A0F)],
          stops: const <double>[0.0, 0.55, 1.0],
        ).createShader(rect),
    );

    canvas.save();
    canvas.clipPath(body);
    // A faint mineral hatch in the lower-left corner.
    final Paint hatch = Paint()
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.032);
    for (double offset = -size.height; offset < size.width * 0.32; offset += 9) {
      canvas.drawLine(Offset(offset, size.height), Offset(offset + 70, size.height - 70), hatch);
    }
    // Subtle top sheen.
    canvas.drawRect(
      Rect.fromLTWH(0, 0, size.width, 30),
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[accent.withValues(alpha: 0.055), accent.withValues(alpha: 0.0)],
        ).createShader(Rect.fromLTWH(0, 0, size.width, 30)),
    );
    canvas.restore();

    final Paint border = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..shader = LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: <Color>[
          accent.withValues(alpha: 0.48),
          QatColors.hairline.withValues(alpha: 0.74),
          QatColors.hairline.withValues(alpha: 0.5),
          accent.withValues(alpha: 0.3),
        ],
        stops: const <double>[0.0, 0.3, 0.78, 1.0],
      ).createShader(rect);
    canvas.drawPath(body, border);

    // Top accent filament and signal corner ticks.
    final Paint topFilament = Paint()
      ..strokeWidth = 1.4
      ..color = accent.withValues(alpha: 0.85);
    canvas.drawLine(Offset(cut * 0.62, 0.7), Offset(math.min(size.width * 0.3, 128), 0.7), topFilament);
    canvas.drawPath(
      Path()
        ..moveTo(size.width - cut + 0.5, 0.5)
        ..lineTo(size.width - 0.5, cut + 0.5),
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.2
        ..color = accent.withValues(alpha: 0.62),
    );
    final Paint emberLine = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.2
      ..color = QatColors.crimson.withValues(alpha: 0.66);
    canvas.drawLine(Offset(0.7, size.height - cut), Offset(cut, size.height - 0.7), emberLine);

    // Registration ticks on the right edge.
    final Paint tick = Paint()
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.42);
    for (int index = 0; index < 4; index++) {
      final double x = size.width - 5.0 - index * 4.0;
      canvas.drawLine(Offset(x, 12), Offset(x, 12 + (index == 0 ? 7 : 4)), tick);
    }
    // A small corner brace at bottom-right.
    canvas.drawPath(
      Path()
        ..moveTo(size.width - 14, size.height - 6)
        ..lineTo(size.width - 6, size.height - 6)
        ..lineTo(size.width - 6, size.height - 14),
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = QatColors.sand.withValues(alpha: 0.45),
    );
  }

  @override
  bool shouldRepaint(covariant _HudPanelPainter oldDelegate) => oldDelegate.accent != accent || oldDelegate.dense != dense;
}

class HudTag extends StatelessWidget {
  const HudTag({
    super.key,
    required this.label,
    this.tone = HudTone.sand,
    this.dot = true,
    this.dense = false,
    this.arabic,
  });

  final String label;
  final HudTone tone;
  final bool dot;
  final bool dense;
  final String? arabic;

  @override
  Widget build(BuildContext context) {
    final Color color = hudToneColor(tone);
    return CustomPaint(
      painter: _TagPainter(color: color),
      child: Padding(
        padding: EdgeInsets.symmetric(horizontal: dense ? 5.5 : 7.5, vertical: dense ? 2.8 : 3.6),
        child: FittedBox(
          fit: BoxFit.scaleDown,
          alignment: Alignment.center,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              if (dot) ...<Widget>[
                Container(
                  width: dense ? 3.5 : 4.5,
                  height: dense ? 3.5 : 4.5,
                  decoration: BoxDecoration(color: color, shape: BoxShape.circle),
                ),
                const SizedBox(width: 5),
              ],
              Text(
                label,
                maxLines: 1,
                style: qatMono(
                  size: dense ? 8.4 : 9.3,
                  color: color,
                  weight: FontWeight.w600,
                  tracking: 0.85,
                  height: 1.1,
                ),
              ),
              if (arabic != null && arabic!.isNotEmpty) ...<Widget>[
                const SizedBox(width: 5),
                Text(
                  arabic!,
                  textDirection: TextDirection.rtl,
                  style: qatArabic(size: dense ? 8.5 : 9.6, color: color.withValues(alpha: 0.8), height: 1.1),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _TagPainter extends CustomPainter {
  const _TagPainter({required this.color});

  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final Path path = qatChamferPath(rect, 5);
    canvas.drawPath(path, Paint()..color = color.withValues(alpha: 0.085));
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.9
        ..color = color.withValues(alpha: 0.46),
    );
    canvas.drawLine(Offset(rect.left + 4, rect.bottom - 0.8), Offset(rect.left + 12, rect.bottom - 0.8), Paint()..color = color.withValues(alpha: 0.9)..strokeWidth = 1.2);
  }

  @override
  bool shouldRepaint(covariant _TagPainter oldDelegate) => oldDelegate.color != color;
}

enum HudButtonVariant { primary, danger, ghost, quiet }

class HudButton extends StatefulWidget {
  const HudButton({
    super.key,
    required this.label,
    this.arabic,
    this.onTap,
    this.variant = HudButtonVariant.ghost,
    this.height = 34,
    this.expand = false,
    this.busy = false,
    this.busyLabel,
    this.leading,
  });

  final String label;
  final String? arabic;
  final VoidCallback? onTap;
  final HudButtonVariant variant;
  final double height;
  final bool expand;
  final bool busy;
  final String? busyLabel;
  final String? leading;

  @override
  State<HudButton> createState() => _HudButtonState();
}

class _HudButtonState extends State<HudButton> {
  bool _hovered = false;
  bool _focused = false;

  @override
  Widget build(BuildContext context) {
    final bool enabled = widget.onTap != null && !widget.busy;
    final Color accent = switch (widget.variant) {
      HudButtonVariant.danger => QatColors.crimsonHot,
      HudButtonVariant.primary => QatColors.cyan,
      HudButtonVariant.ghost => QatColors.sand,
      HudButtonVariant.quiet => QatColors.sandDim,
    };
    final String shownLabel = widget.busy ? (widget.busyLabel ?? 'WORKING…') : widget.label;
    final Widget body = CustomPaint(
      painter: _ButtonPainter(
        variant: widget.variant,
        accent: accent,
        enabled: enabled,
        hovered: _hovered,
        focused: _focused,
      ),
      child: SizedBox(
        height: widget.height,
        width: widget.expand ? double.infinity : null,
        child: Padding(
          padding: EdgeInsets.symmetric(horizontal: widget.height >= 34 ? 12 : 9),
          child: Center(
            child: FittedBox(
              fit: BoxFit.scaleDown,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  if (widget.leading != null) ...<Widget>[
                    Text(widget.leading!, style: qatMono(size: 12, color: accent, weight: FontWeight.w700, height: 1)),
                    const SizedBox(width: 6),
                  ],
                  Text(
                    shownLabel,
                    maxLines: 1,
                    style: qatText(
                      size: widget.height >= 36 ? 11.5 : 10.5,
                      color: !enabled ? QatColors.muted : (widget.variant == HudButtonVariant.danger ? QatColors.bone : accent),
                      weight: FontWeight.w700,
                      tracking: 1.2,
                      height: 1.1,
                    ),
                  ),
                  if (widget.arabic != null && widget.arabic!.isNotEmpty && !widget.busy) ...<Widget>[
                    const SizedBox(width: 7),
                    Text(
                      widget.arabic!,
                      textDirection: TextDirection.rtl,
                      style: qatArabic(size: 10.5, color: enabled ? accent.withValues(alpha: 0.8) : QatColors.muted, height: 1.1),
                    ),
                  ],
                  const SizedBox(width: 7),
                  Text('›', style: qatMono(size: 13, color: enabled ? accent : QatColors.muted, weight: FontWeight.w700, height: 1)),
                ],
              ),
            ),
          ),
        ),
      ),
    );
    return Semantics(
      button: true,
      enabled: enabled,
      label: widget.label,
      child: MouseRegion(
        cursor: enabled ? SystemMouseCursors.click : SystemMouseCursors.basic,
        child: Material(
          type: MaterialType.transparency,
          child: InkWell(
            onTap: enabled ? widget.onTap : null,
            onHover: (bool value) {
              if (_hovered != value) setState(() => _hovered = value);
            },
            onFocusChange: (bool value) {
              if (_focused != value) setState(() => _focused = value);
            },
            hoverColor: Colors.transparent,
            focusColor: Colors.transparent,
            highlightColor: Colors.transparent,
            splashFactory: NoSplash.splashFactory,
            child: body,
          ),
        ),
      ),
    );
  }
}

class _ButtonPainter extends CustomPainter {
  const _ButtonPainter({
    required this.variant,
    required this.accent,
    required this.enabled,
    required this.hovered,
    required this.focused,
  });

  final HudButtonVariant variant;
  final Color accent;
  final bool enabled;
  final bool hovered;
  final bool focused;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 2 || size.height <= 2) return;
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final Path path = qatChamferPath(rect, 8);
    final Color bright = enabled ? accent : QatColors.muted;
    Color fill;
    switch (variant) {
      case HudButtonVariant.danger:
        fill = QatColors.crimson.withValues(alpha: enabled ? (hovered ? 0.96 : 0.82) : 0.22);
      case HudButtonVariant.primary:
        fill = accent.withValues(alpha: enabled ? (hovered ? 0.28 : 0.14) : 0.05);
      case HudButtonVariant.ghost:
        fill = (hovered ? QatColors.bone.withValues(alpha: 0.09) : QatColors.basalt.withValues(alpha: 0.55));
      case HudButtonVariant.quiet:
        fill = QatColors.bone.withValues(alpha: hovered ? 0.07 : 0.025);
    }
    canvas.drawPath(path, Paint()..color = fill);
    if (variant == HudButtonVariant.danger && enabled) {
      canvas.drawPath(
        path,
        Paint()
          ..color = QatColors.crimsonHot.withValues(alpha: hovered ? 0.45 : 0.24)
          ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 8),
      );
      canvas.drawPath(path, Paint()..color = fill);
    }
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = focused ? 1.6 : 1
        ..color = bright.withValues(alpha: enabled ? (hovered || focused ? 0.92 : 0.56) : 0.25),
    );
    if (variant == HudButtonVariant.danger) {
      canvas.drawLine(
        Offset(rect.left + 8, rect.top + 3.5),
        Offset(rect.left + 20, rect.top + 3.5),
        Paint()
          ..strokeWidth = 1.4
          ..color = QatColors.bone.withValues(alpha: 0.7),
      );
    }
    // Tiny corner notch echo.
    canvas.drawLine(
      Offset(rect.right - 11, rect.top + 2),
      Offset(rect.right - 2, rect.top + 11),
      Paint()
        ..strokeWidth = 1
        ..color = bright.withValues(alpha: enabled ? 0.6 : 0.2),
    );
  }

  @override
  bool shouldRepaint(covariant _ButtonPainter oldDelegate) =>
      oldDelegate.variant != variant ||
      oldDelegate.accent != accent ||
      oldDelegate.enabled != enabled ||
      oldDelegate.hovered != hovered ||
      oldDelegate.focused != focused;
}

class HudToggle extends StatelessWidget {
  const HudToggle({super.key, required this.value, required this.onChanged, this.semanticLabel = 'Toggle'});

  final bool value;
  final ValueChanged<bool>? onChanged;
  final String semanticLabel;

  @override
  Widget build(BuildContext context) {
    final bool enabled = onChanged != null;
    return Semantics(
      toggled: value,
      enabled: enabled,
      label: semanticLabel,
      child: MouseRegion(
        cursor: enabled ? SystemMouseCursors.click : SystemMouseCursors.basic,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: enabled ? () => onChanged!(!value) : null,
          child: SizedBox(
            width: 46,
            height: 24,
            child: CustomPaint(painter: _TogglePainter(value: value, enabled: enabled)),
          ),
        ),
      ),
    );
  }
}

class _TogglePainter extends CustomPainter {
  const _TogglePainter({required this.value, required this.enabled});

  final bool value;
  final bool enabled;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(1);
    final Path track = qatChamferPath(rect, 6);
    final Color accent = value ? QatColors.cyan : QatColors.muted;
    canvas.drawPath(track, Paint()..color = accent.withValues(alpha: enabled ? (value ? 0.18 : 0.1) : 0.04));
    canvas.drawPath(
      track,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = accent.withValues(alpha: enabled ? (value ? 0.8 : 0.42) : 0.2),
    );
    final double knobSize = size.height - 10;
    final double knobX = value ? size.width - knobSize - 5 : 5;
    final Rect knob = Rect.fromLTWH(knobX, 5, knobSize, knobSize);
    if (value) {
      canvas.drawCircle(knob.center, knobSize * 0.72, Paint()..color = QatColors.cyan.withValues(alpha: 0.3)..maskFilter = const MaskFilter.blur(BlurStyle.normal, 6));
    }
    canvas.drawPath(
      qatChamferPath(knob, 4),
      Paint()..color = enabled ? (value ? QatColors.cyan : QatColors.sandDim) : QatColors.muted,
    );
    // Micro notch in the track.
    canvas.drawLine(
      Offset(value ? 9 : size.width - 11, size.height / 2),
      Offset(value ? 13 : size.width - 7, size.height / 2),
      Paint()
        ..strokeWidth = 1
        ..color = accent.withValues(alpha: 0.7),
    );
  }

  @override
  bool shouldRepaint(covariant _TogglePainter oldDelegate) => oldDelegate.value != value || oldDelegate.enabled != enabled;
}

class HudNotice extends StatelessWidget {
  const HudNotice({super.key, required this.text, this.isError = false, this.dense = false, this.trailing});

  final String text;
  final bool isError;
  final bool dense;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    final Color color = isError ? QatColors.crimsonHot : QatColors.cyan;
    return Tooltip(
      message: text,
      child: CustomPaint(
        painter: _NoticePainter(color: color),
        child: Padding(
          padding: EdgeInsets.fromLTRB(11, dense ? 5 : 7, 10, dense ? 5 : 7),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: <Widget>[
              Text(
                isError ? 'FAULT //' : 'SIGNAL //',
                style: qatMono(size: dense ? 8.2 : 9.0, color: color, weight: FontWeight.w700, tracking: 0.9, height: 1.2),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  text,
                  maxLines: dense ? 2 : 3,
                  overflow: TextOverflow.ellipsis,
                  style: qatMono(size: dense ? 9.4 : 10.2, color: isError ? QatColors.bone : QatColors.sand, height: 1.3),
                ),
              ),
              if (trailing != null) ...<Widget>[const SizedBox(width: 8), trailing!],
            ],
          ),
        ),
      ),
    );
  }
}

class _NoticePainter extends CustomPainter {
  const _NoticePainter({required this.color});

  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final Path path = qatChamferPath(rect, 7);
    canvas.drawPath(path, Paint()..color = color.withValues(alpha: 0.075));
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.9
        ..color = color.withValues(alpha: 0.38),
    );
    canvas.drawLine(Offset(0.8, 6), Offset(0.8, size.height - 10), Paint()..color = color..strokeWidth = 2);
  }

  @override
  bool shouldRepaint(covariant _NoticePainter oldDelegate) => oldDelegate.color != color;
}

class HudEmptyState extends StatelessWidget {
  const HudEmptyState({
    super.key,
    required this.title,
    required this.detail,
    this.overline = 'NO SIGNAL',
    this.arabic,
    this.action,
    this.accent = QatColors.cyan,
    this.compact = false,
  });

  final String title;
  final String detail;
  final String overline;
  final String? arabic;
  final Widget? action;
  final Color accent;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final double reticle = compact ? 58 : 84;
    return Center(
      child: SingleChildScrollView(
        padding: EdgeInsets.all(compact ? 10 : 18),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 470),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              SizedBox(
                width: reticle,
                height: reticle,
                child: CustomPaint(painter: _ReticlePainter(accent: accent)),
              ),
              SizedBox(height: compact ? 8 : 14),
              Text(overline, style: qatMono(size: 8.8, color: accent.withValues(alpha: 0.85), tracking: 1.7)),
              const SizedBox(height: 5),
              Text(
                title,
                textAlign: TextAlign.center,
                style: qatText(size: compact ? 15 : 19, color: QatColors.bone, weight: FontWeight.w600, tracking: 1.4, height: 1.2),
              ),
              if (arabic != null) ...<Widget>[
                const SizedBox(height: 3),
                Text(arabic!, textAlign: TextAlign.center, textDirection: TextDirection.rtl, style: qatArabic(size: compact ? 12 : 14, color: QatColors.sandDim)),
              ],
              SizedBox(height: compact ? 6 : 9),
              Text(
                detail,
                textAlign: TextAlign.center,
                style: qatMono(size: compact ? 9.5 : 10.5, color: QatColors.sandDim, height: 1.55),
              ),
              if (action != null) ...<Widget>[SizedBox(height: compact ? 10 : 16), action!],
            ],
          ),
        ),
      ),
    );
  }
}

class _ReticlePainter extends CustomPainter {
  const _ReticlePainter({required this.accent});

  final Color accent;

  @override
  void paint(Canvas canvas, Size size) {
    final Offset c = size.center(Offset.zero);
    final double r = math.min(size.width, size.height) / 2 - 2;
    final Paint faint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..color = accent.withValues(alpha: 0.24);
    canvas.drawCircle(c, r, faint);
    canvas.drawCircle(c, r * 0.66, faint..color = accent.withValues(alpha: 0.16));
    // Dashed outer ring.
    final Paint dashed = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.4
      ..color = accent.withValues(alpha: 0.6);
    for (int index = 0; index < 24; index++) {
      final double a0 = index * math.pi / 12;
      if (index % 2 == 0) {
        canvas.drawArc(Rect.fromCircle(center: c, radius: r * 0.84), a0, math.pi / 14, false, dashed);
      }
    }
    // Bearing ticks.
    final Paint tick = Paint()
      ..strokeWidth = 1
      ..color = accent.withValues(alpha: 0.55);
    for (final double a in <double>[0, math.pi / 2, math.pi, math.pi * 1.5]) {
      final Offset dir = Offset(math.cos(a), math.sin(a));
      canvas.drawLine(c + dir * (r * 0.78), c + dir * r, tick);
    }
    // Centre diamond and crosshair.
    final Path diamond = Path()
      ..moveTo(c.dx, c.dy - r * 0.24)
      ..lineTo(c.dx + r * 0.24, c.dy)
      ..lineTo(c.dx, c.dy + r * 0.24)
      ..lineTo(c.dx - r * 0.24, c.dy)
      ..close();
    canvas.drawPath(diamond, Paint()..color = accent.withValues(alpha: 0.12));
    canvas.drawPath(
      diamond,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.2
        ..color = accent.withValues(alpha: 0.9),
    );
    canvas.drawLine(c - Offset(r * 0.48, 0), c - Offset(r * 0.3, 0), tick);
    canvas.drawLine(c + Offset(r * 0.3, 0), c + Offset(r * 0.48, 0), tick);
    canvas.drawLine(c - Offset(0, r * 0.48), c - Offset(0, r * 0.3), tick);
    canvas.drawLine(c + Offset(0, r * 0.3), c + Offset(0, r * 0.48), tick);
  }

  @override
  bool shouldRepaint(covariant _ReticlePainter oldDelegate) => oldDelegate.accent != accent;
}

/// Label/value readout used in headers and sidebars.
class HudMetric extends StatelessWidget {
  const HudMetric({
    super.key,
    required this.label,
    required this.value,
    this.arabic,
    this.color = QatColors.bone,
    this.valueSize = 20,
    this.alignEnd = false,
    this.labelColor = QatColors.sandDim,
  });

  final String label;
  final String value;
  final String? arabic;
  final Color color;
  final double valueSize;
  final bool alignEnd;
  final Color labelColor;

  @override
  Widget build(BuildContext context) {
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: alignEnd ? CrossAxisAlignment.end : CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Flexible(
              child: Text(
                label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: qatMono(size: 8.2, color: labelColor, tracking: 1.15, weight: FontWeight.w600),
              ),
            ),
            if (arabic != null) ...<Widget>[
              const SizedBox(width: 5),
              Text(arabic!, textDirection: TextDirection.rtl, style: qatArabic(size: 8.6, color: labelColor.withValues(alpha: 0.8), height: 1.1)),
            ],
          ],
        ),
        const SizedBox(height: 2),
        FittedBox(
          fit: BoxFit.scaleDown,
          alignment: alignEnd ? Alignment.centerRight : Alignment.centerLeft,
          child: Text(
            value,
            maxLines: 1,
            style: qatText(size: valueSize, color: color, weight: FontWeight.w600, tracking: 0.5, height: 1.05),
          ),
        ),
      ],
    );
  }
}

class HudDatum extends StatelessWidget {
  const HudDatum({
    super.key,
    required this.label,
    required this.value,
    this.valueColor = QatColors.bone,
    this.mono = true,
    this.labelWidth = 76,
  });

  final String label;
  final String value;
  final Color valueColor;
  final bool mono;
  final double labelWidth;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2.4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(
            width: labelWidth,
            child: Text(label, style: qatMono(size: 8.5, color: QatColors.sandDim, tracking: 0.9, height: 1.45)),
          ),
          Expanded(
            child: Text(
              value.isEmpty ? '—' : value,
              style: mono
                  ? qatMono(size: 10.2, color: valueColor, height: 1.45)
                  : qatText(size: 10.8, color: valueColor, height: 1.35),
            ),
          ),
        ],
      ),
    );
  }
}

class HudInlineEmpty extends StatelessWidget {
  const HudInlineEmpty({super.key, required this.text, this.arabic, this.color = QatColors.sandDim, this.dense = false});

  final String text;
  final String? arabic;
  final Color color;
  final bool dense;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.symmetric(vertical: dense ? 4 : 7),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Container(width: 5, height: 5, decoration: BoxDecoration(color: color.withValues(alpha: 0.75), shape: BoxShape.circle)),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(text, style: qatMono(size: dense ? 9.4 : 10.2, color: color, height: 1.45)),
                if (arabic != null) Text(arabic!, textDirection: TextDirection.rtl, style: qatArabic(size: dense ? 9.5 : 10.5, color: color.withValues(alpha: 0.7))),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// A thin painted progress rail, used for sandbox tests and mount readiness.
class HudMeter extends StatelessWidget {
  const HudMeter({super.key, this.value, required this.color, this.height = 4});

  final double? value;
  final Color color;
  final double height;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: height,
      width: double.infinity,
      child: CustomPaint(painter: _MeterPainter(value: value, color: color, height: height)),
    );
  }
}

class _MeterPainter extends CustomPainter {
  const _MeterPainter({required this.value, required this.color, required this.height});

  final double? value;
  final Color color;
  final double height;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect track = Offset.zero & size;
    canvas.drawRect(track, Paint()..color = QatColors.hairline.withValues(alpha: 0.6));
    final double? v = value;
    if (v == null) return;
    final double filled = (v.clamp(0.0, 1.0) * size.width).toDouble();
    if (filled <= 0) return;
    canvas.drawRect(
      Rect.fromLTWH(0, 0, filled, size.height),
      Paint()
        ..shader = LinearGradient(colors: <Color>[color.withValues(alpha: 0.45), color]).createShader(Rect.fromLTWH(0, 0, filled, size.height)),
    );
    canvas.drawRect(Rect.fromLTWH(math.max(0, filled - 1), 0, 1, size.height), Paint()..color = QatColors.bone.withValues(alpha: 0.85));
    // Segment the rail with fine notches.
    final Paint notch = Paint()..color = QatColors.obsidian.withValues(alpha: 0.85);
    for (double x = 8; x < size.width; x += 8) {
      canvas.drawRect(Rect.fromLTWH(x, 0, 1, size.height), notch);
    }
  }

  @override
  bool shouldRepaint(covariant _MeterPainter oldDelegate) => oldDelegate.value != value || oldDelegate.color != color;
}

class HudRule extends StatelessWidget {
  const HudRule({super.key, this.color = QatColors.hairlineSoft, this.height = 1});

  final Color color;
  final double height;

  @override
  Widget build(BuildContext context) {
    return Container(height: height, decoration: BoxDecoration(color: color));
  }
}
