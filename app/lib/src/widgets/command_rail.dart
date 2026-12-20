import 'dart:math' as math;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/theme/qat_tokens.dart';

class QatRailDestination {
  const QatRailDestination({
    required this.index,
    required this.label,
    required this.arabic,
    required this.code,
  });

  final String index;
  final String label;
  final String arabic;
  final String code;
}

const List<QatRailDestination> qatDestinations = <QatRailDestination>[
  QatRailDestination(index: '01', label: 'COMMAND', arabic: 'القيادة', code: 'Sovereign Command'),
  QatRailDestination(index: '02', label: 'TOPOLOGY', arabic: 'الخريطة', code: 'Attack Surface'),
  QatRailDestination(index: '03', label: 'WORKBENCH', arabic: 'المختبر', code: 'Binary & Forge'),
  QatRailDestination(index: '04', label: 'RSI FORGE', arabic: 'المصهر', code: 'Skill Forge'),
  QatRailDestination(index: '05', label: 'SIJILL', arabic: 'السجل', code: 'Evidence Capsule'),
];

/// The bespoke left command rail: brand sigil, wordmark, five numeric
/// destinations, and a live link block. No stock navigation chrome is used.
class QatCommandRail extends StatelessWidget {
  const QatCommandRail({
    super.key,
    required this.width,
    required this.selectedIndex,
    required this.onSelect,
    required this.compact,
    this.snapshot,
    this.connected = true,
    this.onHome,
  });

  final double width;
  final int selectedIndex;
  final ValueChanged<int> onSelect;
  final bool compact;
  final QatSnapshot? snapshot;
  final bool connected;
  final VoidCallback? onHome;

  @override
  Widget build(BuildContext context) {
    final double topPad = compact ? 16 : 26;
    final double sigilSize = compact ? 42 : 54;
    return CustomPaint(
      painter: _RailBackgroundPainter(compact: compact),
      child: SizedBox(
        width: width,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            SizedBox(height: topPad),
            Padding(
              padding: EdgeInsets.symmetric(horizontal: compact ? 14 : 18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Tooltip(
                    message: 'Return to Core (0)',
                    child: MouseRegion(
                      cursor: onHome == null ? SystemMouseCursors.basic : SystemMouseCursors.click,
                      child: GestureDetector(
                        behavior: HitTestBehavior.opaque,
                        onTap: onHome,
                        child: Row(
                          crossAxisAlignment: CrossAxisAlignment.center,
                          children: <Widget>[
                            SizedBox(width: sigilSize, height: sigilSize, child: const CustomPaint(painter: _QatSigilPainter())),
                      SizedBox(width: compact ? 8 : 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            Text(
                              'PROJECT QAT',
                              maxLines: 1,
                              overflow: TextOverflow.clip,
                              style: qatMono(size: compact ? 7.2 : 8.0, color: QatColors.cyanDim, tracking: 1.5, weight: FontWeight.w600),
                            ),
                            const SizedBox(height: 1),
                            FittedBox(
                              fit: BoxFit.scaleDown,
                              alignment: Alignment.centerLeft,
                              child: Text(
                                'قَطّ',
                                textDirection: TextDirection.rtl,
                                style: qatArabic(
                                  size: compact ? 29 : 36,
                                  color: QatColors.bone,
                                  weight: FontWeight.w700,
                                  tracking: 0,
                                  height: 1.15,
                                ),
                              ),
                            ),
                            Text(
                              'QAT',
                              style: qatText(
                                size: compact ? 15 : 19,
                                color: QatColors.bone,
                                weight: FontWeight.w600,
                                tracking: compact ? 7 : 9,
                                height: 1.05,
                              ),
                            ),
                          ],
                        ),
                      ),
                          ],
                        ),
                      ),
                    ),
                  ),
                  SizedBox(height: compact ? 10 : 16),
                  Row(
                    children: <Widget>[
                      Expanded(child: Container(height: 1, color: QatColors.hairline)),
                      const SizedBox(width: 6),
                      Container(width: 24, height: 2, color: QatColors.crimson.withValues(alpha: 0.85)),
                    ],
                  ),
                ],
              ),
            ),
            SizedBox(height: compact ? 12 : 20),
            Expanded(
              child: SingleChildScrollView(
                primary: false,
                physics: const ClampingScrollPhysics(),
                child: Padding(
                  padding: EdgeInsets.symmetric(horizontal: compact ? 8 : 10),
                  child: Column(
                    children: <Widget>[
                      for (int index = 0; index < qatDestinations.length; index++)
                        Padding(
                          padding: EdgeInsets.only(bottom: compact ? 5 : 7),
                          child: _RailNavTile(
                            key: ValueKey<String>('nav-$index'),
                            destination: qatDestinations[index],
                            selected: selectedIndex == index,
                            compact: compact,
                            onTap: () => onSelect(index),
                          ),
                        ),
                    ],
                  ),
                ),
              ),
            ),
            _RailFooter(compact: compact, snapshot: snapshot, connected: connected),
          ],
        ),
      ),
    );
  }
}

class _RailNavTile extends StatefulWidget {
  const _RailNavTile({
    super.key,
    required this.destination,
    required this.selected,
    required this.compact,
    required this.onTap,
  });

  final QatRailDestination destination;
  final bool selected;
  final bool compact;
  final VoidCallback onTap;

  @override
  State<_RailNavTile> createState() => _RailNavTileState();
}

class _RailNavTileState extends State<_RailNavTile> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final QatRailDestination destination = widget.destination;
    final bool active = widget.selected;
    return Semantics(
      button: true,
      selected: active,
      label: '${destination.index} ${destination.code}',
      child: MouseRegion(
        cursor: SystemMouseCursors.click,
        onEnter: (_) => setState(() => _hovered = true),
        onExit: (_) => setState(() => _hovered = false),
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: widget.onTap,
          child: CustomPaint(
            painter: _RailTilePainter(selected: active, hovered: _hovered),
            child: SizedBox(
              height: widget.compact ? 53 : 63,
              child: Padding(
                padding: EdgeInsets.fromLTRB(widget.compact ? 9 : 11, 7, 7, 6),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.center,
                  children: <Widget>[
                    SizedBox(
                      width: 25,
                      child: Column(
                        mainAxisAlignment: MainAxisAlignment.center,
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            destination.index,
                            style: qatMono(
                              size: widget.compact ? 9.2 : 10.2,
                              color: active ? QatColors.crimsonHot : QatColors.sandDim.withValues(alpha: 0.7),
                              weight: FontWeight.w700,
                              tracking: 0.6,
                              height: 1.1,
                            ),
                          ),
                          const SizedBox(height: 3),
                          Container(
                            width: active ? 13 : 7,
                            height: 1.5,
                            color: active ? QatColors.cyan : QatColors.hairline.withValues(alpha: 0.8),
                          ),
                        ],
                      ),
                    ),
                    Expanded(
                      child: Column(
                        mainAxisAlignment: MainAxisAlignment.center,
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          FittedBox(
                            fit: BoxFit.scaleDown,
                            alignment: Alignment.centerLeft,
                            child: Text(
                              destination.label,
                              maxLines: 1,
                              style: qatText(
                                size: widget.compact ? 10.6 : 11.8,
                                color: active ? QatColors.bone : (_hovered ? QatColors.sand : QatColors.sandDim),
                                weight: active ? FontWeight.w700 : FontWeight.w500,
                                tracking: 1.05,
                                height: 1.1,
                              ),
                            ),
                          ),
                          const SizedBox(height: 3),
                          Text(
                            destination.arabic,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            textDirection: TextDirection.rtl,
                            style: qatArabic(
                              size: widget.compact ? 9.6 : 10.8,
                              color: active ? QatColors.cyan.withValues(alpha: 0.82) : QatColors.sandDim.withValues(alpha: 0.68),
                              height: 1.1,
                            ),
                          ),
                        ],
                      ),
                    ),
                    if (active)
                      Container(
                        width: 4,
                        height: 4,
                        margin: const EdgeInsets.only(left: 4),
                        decoration: BoxDecoration(
                          color: QatColors.cyan,
                          shape: BoxShape.circle,
                          boxShadow: <BoxShadow>[BoxShadow(color: QatColors.cyan.withValues(alpha: 0.7), blurRadius: 6)],
                        ),
                      ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _RailTilePainter extends CustomPainter {
  const _RailTilePainter({required this.selected, required this.hovered});

  final bool selected;
  final bool hovered;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final Path path = Path()
      ..moveTo(rect.left, rect.top)
      ..lineTo(rect.right - 9, rect.top)
      ..lineTo(rect.right, rect.top + 9)
      ..lineTo(rect.right, rect.bottom)
      ..lineTo(rect.left + 9, rect.bottom)
      ..lineTo(rect.left, rect.bottom - 9)
      ..close();
    if (selected) {
      canvas.drawPath(
        path,
        Paint()
          ..shader = LinearGradient(
            colors: <Color>[QatColors.cyan.withValues(alpha: 0.14), QatColors.cyan.withValues(alpha: 0.035), QatColors.cyan.withValues(alpha: 0.0)],
          ).createShader(rect),
      );
      canvas.drawPath(
        path,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.9
          ..color = QatColors.cyan.withValues(alpha: 0.38),
      );
      // The crimson prow marks the active destination.
      canvas.drawRect(Rect.fromLTWH(0, 11, 3, size.height - 22), Paint()..color = QatColors.crimson);
      canvas.drawRect(Rect.fromLTWH(0, 11, 3, 12), Paint()..color = QatColors.crimsonHot..maskFilter = const MaskFilter.blur(BlurStyle.normal, 3));
    } else if (hovered) {
      canvas.drawPath(path, Paint()..color = QatColors.bone.withValues(alpha: 0.045));
      canvas.drawPath(
        path,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.8
          ..color = QatColors.hairline.withValues(alpha: 0.75),
      );
    }
  }

  @override
  bool shouldRepaint(covariant _RailTilePainter oldDelegate) => oldDelegate.selected != selected || oldDelegate.hovered != hovered;
}

class _RailFooter extends StatelessWidget {
  const _RailFooter({required this.compact, this.snapshot, required this.connected});

  final bool compact;
  final QatSnapshot? snapshot;
  final bool connected;

  @override
  Widget build(BuildContext context) {
    final QatSnapshot? snap = snapshot;
    final bool verified = snap?.evidence.verified ?? false;
    final Color linkColor = connected ? QatColors.cyan : QatColors.crimsonHot;
    return Padding(
      padding: EdgeInsets.fromLTRB(compact ? 14 : 18, 10, compact ? 12 : 16, compact ? 12 : 18),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Container(height: 1, color: QatColors.hairline),
          SizedBox(height: compact ? 8 : 12),
          Row(
            children: <Widget>[
              Container(
                width: 5,
                height: 5,
                decoration: BoxDecoration(color: linkColor, shape: BoxShape.circle, boxShadow: <BoxShadow>[BoxShadow(color: linkColor.withValues(alpha: 0.65), blurRadius: 5)]),
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  connected ? 'CORE LINK LIVE' : 'CORE LINK DOWN',
                  maxLines: 1,
                  overflow: TextOverflow.clip,
                  style: qatMono(size: compact ? 7.4 : 8.2, color: linkColor, weight: FontWeight.w600, tracking: 0.85),
                ),
              ),
            ],
          ),
          SizedBox(height: compact ? 5 : 8),
          Text(
            'QAT ${snap?.coreVersionLabel ?? 'v—'}',
            style: qatText(size: compact ? 12 : 14, color: QatColors.sand, weight: FontWeight.w600, tracking: 1.4),
          ),
          const SizedBox(height: 2),
          Text(
            snap == null ? 'AWAITING RUNTIME' : '${snap.stats.records} RECORDS · ${verified ? 'ATTESTED' : 'UNATTESTED'}',
            maxLines: 1,
            overflow: TextOverflow.clip,
            style: qatMono(size: compact ? 7.1 : 7.9, color: QatColors.sandDim, tracking: 0.55),
          ),
          SizedBox(height: compact ? 7 : 11),
          // A small barcode-like rule gives the footer a stamped identity.
          SizedBox(
            height: compact ? 15 : 19,
            width: double.infinity,
            child: CustomPaint(painter: _BarcodePainter()),
          ),
          SizedBox(height: compact ? 5 : 8),
          Text(
            'BUILT FOR THE RED SEA',
            maxLines: 1,
            overflow: TextOverflow.clip,
            style: qatMono(size: compact ? 6.6 : 7.2, color: QatColors.sandDim.withValues(alpha: 0.72), tracking: 1.15),
          ),
        ],
      ),
    );
  }
}

class _BarcodePainter extends CustomPainter {
  const _BarcodePainter();

  @override
  void paint(Canvas canvas, Size size) {
    const List<int> pattern = <int>[2, 1, 1, 3, 1, 2, 1, 1, 4, 1, 2, 1, 3, 1, 1, 2, 1, 4, 1, 2, 1, 1, 3, 1, 2, 1, 4, 1, 1, 2, 1];
    double x = 0;
    int index = 0;
    while (x < size.width - 2) {
      final double width = pattern[index % pattern.length].toDouble();
      if (index.isEven) {
        canvas.drawRect(Rect.fromLTWH(x, 0, math.min(width, size.width - x), size.height), Paint()..color = QatColors.sand.withValues(alpha: 0.34));
      }
      x += width + 1.5;
      index++;
    }
  }

  @override
  bool shouldRepaint(covariant _BarcodePainter oldDelegate) => false;
}

class _RailBackgroundPainter extends CustomPainter {
  const _RailBackgroundPainter({required this.compact});

  final bool compact;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = Offset.zero & size;
    canvas.drawRect(
      rect,
      Paint()
        ..shader = const LinearGradient(
          begin: Alignment.centerLeft,
          end: Alignment.centerRight,
          colors: <Color>[Color(0xFF07080C), Color(0xFF0A0B11), Color(0xFF0B0D14)],
        ).createShader(rect),
    );
    // A thin crimson seam at the very top and a cyan rune at the bottom.
    canvas.drawRect(Rect.fromLTWH(0, 0, 3, compact ? 74 : 98), Paint()..color = QatColors.crimson.withValues(alpha: 0.85));
    canvas.drawRect(Rect.fromLTWH(0, compact ? 70 : 92, 3, 16), Paint()..color = QatColors.crimsonDeep.withValues(alpha: 0.65));
    canvas.drawRect(Rect.fromLTWH(size.width - 1, 0, 1, size.height), Paint()..color = QatColors.hairline.withValues(alpha: 0.8));
    canvas.drawRect(Rect.fromLTWH(size.width - 1, size.height * 0.28, 1, size.height * 0.22), Paint()..color = QatColors.cyan.withValues(alpha: 0.36));

    // Fine ruling every 28 px on the right edge.
    final Paint tick = Paint()
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.22);
    for (double y = 18; y < size.height; y += 28) {
      canvas.drawLine(Offset(size.width - 6, y), Offset(size.width - 1, y), tick);
    }

    // Mineral hatch.
    canvas.save();
    final Paint hatch = Paint()
      ..strokeWidth = 1
      ..color = QatColors.bone.withValues(alpha: 0.018);
    for (double offset = -size.height; offset < size.width; offset += 16) {
      canvas.drawLine(Offset(offset, size.height), Offset(offset + size.height, 0), hatch);
    }
    canvas.restore();

    // Corner registration block.
    final Paint brace = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.35);
    canvas.drawPath(
      Path()
        ..moveTo(size.width - 16, size.height - 10)
        ..lineTo(size.width - 10, size.height - 10)
        ..lineTo(size.width - 10, size.height - 16),
      brace,
    );
  }

  @override
  bool shouldRepaint(covariant _RailBackgroundPainter oldDelegate) => oldDelegate.compact != compact;
}

/// Geometric feline/oracle sigil: a slit pupil inside a sandstone eye.
class _QatSigilPainter extends CustomPainter {
  const _QatSigilPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final Offset c = size.center(Offset.zero);
    final double r = math.min(size.width, size.height) / 2 - 1;
    canvas.drawCircle(c, r, Paint()..color = QatColors.obsidian.withValues(alpha: 0.55));
    canvas.drawCircle(
      c,
      r * 0.97,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = QatColors.sand.withValues(alpha: 0.38),
    );
    // Diamond.
    final Path diamond = Path()
      ..moveTo(c.dx, c.dy - r * 0.66)
      ..lineTo(c.dx + r * 0.66, c.dy)
      ..lineTo(c.dx, c.dy + r * 0.66)
      ..lineTo(c.dx - r * 0.66, c.dy)
      ..close();
    canvas.drawPath(
      diamond,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = QatColors.sand.withValues(alpha: 0.5),
    );
    // Upper crimson lid, lower cyan lid.
    final Rect eye = Rect.fromCircle(center: c, radius: r * 0.62);
    canvas.drawArc(
      eye,
      math.pi * 1.1,
      math.pi * 0.8,
      false,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.1
        ..strokeCap = StrokeCap.round
        ..color = QatColors.crimson,
    );
    canvas.drawArc(
      eye,
      math.pi * 0.14,
      math.pi * 0.72,
      false,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.4
        ..strokeCap = StrokeCap.round
        ..color = QatColors.cyan.withValues(alpha: 0.88),
    );
    // Slit pupil.
    final RRect pupil = RRect.fromRectAndRadius(
      Rect.fromCenter(center: c, width: r * 0.13, height: r * 0.5),
      Radius.circular(r * 0.08),
    );
    canvas.drawRRect(pupil, Paint()..color = QatColors.cyan.withValues(alpha: 0.25)..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5));
    canvas.drawRRect(pupil, Paint()..color = QatColors.cyan);
    // Two qaf dots.
    canvas.drawCircle(Offset(c.dx - r * 0.18, c.dy - r * 0.8), 1.4, Paint()..color = QatColors.bone.withValues(alpha: 0.85));
    canvas.drawCircle(Offset(c.dx + r * 0.18, c.dy - r * 0.8), 1.4, Paint()..color = QatColors.bone.withValues(alpha: 0.85));
    // Cardinal ticks.
    for (final double angle in <double>[0, math.pi / 2, math.pi, math.pi * 1.5]) {
      final Offset dir = Offset(math.cos(angle), math.sin(angle));
      canvas.drawLine(c + dir * (r * 0.82), c + dir * r, Paint()..strokeWidth = 1.2..color = QatColors.sand.withValues(alpha: 0.6));
    }
  }

  @override
  bool shouldRepaint(covariant _QatSigilPainter oldDelegate) => false;
}
