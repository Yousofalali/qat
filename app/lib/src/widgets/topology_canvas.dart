import 'dart:math' as math;

import 'package:flutter/gestures.dart';
// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/model/qat_graph_layout.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/theme/qat_tokens.dart';
import 'package:qat/src/widgets/hud_primitives.dart';

/// Interactive, custom-painted topology surface.
///
/// Layout is a seeded force simulation; painting runs through Flutter's canvas
/// (GPU-backed on the desktop embedder) with pan, wheel zoom, pinch zoom, hover
/// feedback, node selection, and an animated focus orbit.
class TopologyCanvas extends StatefulWidget {
  const TopologyCanvas({
    super.key,
    required this.topology,
    required this.selectedId,
    required this.onNodeTap,
    this.animate = true,
  });

  final QatTopology topology;
  final String? selectedId;
  final ValueChanged<String> onNodeTap;
  final bool animate;

  @override
  State<TopologyCanvas> createState() => _TopologyCanvasState();
}

class _TopologyCanvasState extends State<TopologyCanvas> with SingleTickerProviderStateMixin {
  AnimationController? _pulse;
  QatForceLayout? _layout;
  QatTopology? _layoutTopology;
  Size _layoutSize = Size.zero;
  Size _viewport = Size.zero;
  double _zoom = 1.0;
  Offset _pan = Offset.zero;
  Offset _gestureStartFocal = Offset.zero;
  Offset _gestureStartPan = Offset.zero;
  double _gestureStartZoom = 1.0;
  String? _hoveredId;

  @override
  void initState() {
    super.initState();
    if (widget.animate) {
      _pulse = AnimationController(vsync: this, duration: const Duration(seconds: 14))..repeat();
    }
  }

  @override
  void dispose() {
    _pulse?.dispose();
    super.dispose();
  }

  QatForceLayout _layoutFor(Size size) {
    if (_layout != null && _layoutSize == size && identical(_layoutTopology, widget.topology)) {
      return _layout!;
    }
    _layoutSize = size;
    _layoutTopology = widget.topology;
    return QatForceLayout.compute(
      nodes: widget.topology.nodes,
      edges: widget.topology.edges,
      size: size,
    );
  }

  String? _nodeAt(Offset local) {
    final QatForceLayout? layout = _layout;
    if (layout == null || layout.positions.isEmpty) return null;
    final Offset world = (local - _pan) / _zoom;
    String? best;
    double bestDistance = double.infinity;
    for (final QatNode node in widget.topology.nodes) {
      final Offset? position = layout.positions[node.id];
      if (position == null) continue;
      final double radius = (layout.radii[node.id] ?? 9.0) + 9.0;
      final double distance = (world - position).distance;
      if (distance <= radius && distance < bestDistance) {
        bestDistance = distance;
        best = node.id;
      }
    }
    return best;
  }

  void _handleTap(TapUpDetails details) {
    final String? id = _nodeAt(details.localPosition);
    if (id != null) widget.onNodeTap(id);
  }

  void _handleHover(PointerHoverEvent event) {
    final String? id = _nodeAt(event.localPosition);
    if (id != _hoveredId) {
      setState(() => _hoveredId = id);
    }
  }

  void _handleScaleStart(ScaleStartDetails details) {
    _gestureStartFocal = details.localFocalPoint;
    _gestureStartPan = _pan;
    _gestureStartZoom = _zoom;
  }

  void _handleScaleUpdate(ScaleUpdateDetails details) {
    final double nextZoom = (_gestureStartZoom * details.scale).clamp(0.55, 3.4).toDouble();
    final Offset anchorWorld = (_gestureStartFocal - _gestureStartPan) / _gestureStartZoom;
    final Offset nextPan = details.localFocalPoint - anchorWorld * nextZoom;
    if (nextZoom == _zoom && nextPan == _pan) return;
    setState(() {
      _zoom = nextZoom;
      _pan = nextPan;
    });
  }

  void _zoomAt(Offset focal, double factor) {
    final double nextZoom = (_zoom * factor).clamp(0.55, 3.4).toDouble();
    final Offset anchorWorld = (focal - _pan) / _zoom;
    setState(() {
      _zoom = nextZoom;
      _pan = focal - anchorWorld * nextZoom;
    });
  }

  void _handlePointerSignal(PointerSignalEvent event) {
    if (event is PointerScrollEvent) {
      _zoomAt(event.localPosition, event.scrollDelta.dy > 0 ? 0.9 : 1.1);
    }
  }

  void _zoomByButton(double factor) {
    _zoomAt(Offset(_viewport.width / 2, _viewport.height / 2), factor);
  }

  void _fit() {
    setState(() {
      _zoom = 1.0;
      _pan = Offset.zero;
    });
  }

  @override
  Widget build(BuildContext context) {
    final QatTopology topology = widget.topology;
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final Size size = Size(constraints.maxWidth, constraints.maxHeight);
        _viewport = size;
        final QatForceLayout layout = _layoutFor(size);
        _layout = layout;
        return MouseRegion(
          cursor: _hoveredId != null ? SystemMouseCursors.click : SystemMouseCursors.grab,
          onHover: _handleHover,
          onExit: (_) {
            if (_hoveredId != null) setState(() => _hoveredId = null);
          },
          child: Listener(
            key: const ValueKey<String>('topology-canvas'),
            onPointerSignal: _handlePointerSignal,
            child: GestureDetector(
              behavior: HitTestBehavior.opaque,
              onTapUp: _handleTap,
              onScaleStart: _handleScaleStart,
              onScaleUpdate: _handleScaleUpdate,
              child: ClipRect(
                child: Stack(
                  fit: StackFit.expand,
                  children: <Widget>[
                    Positioned.fill(
                      child: RepaintBoundary(
                        child: CustomPaint(
                          painter: QatTopologyPainter(
                            topology: topology,
                            layout: layout,
                            selectedId: widget.selectedId,
                            hoveredId: _hoveredId,
                            zoom: _zoom,
                            pan: _pan,
                            animation: _pulse,
                          ),
                        ),
                      ),
                    ),
                    if (topology.nodes.isEmpty)
                      Positioned.fill(
                        child: HudEmptyState(
                          title: 'NO OBJECTS IN THIS FRAME',
                          arabic: 'لا توجد كيانات في هذا الإطار',
                          overline: 'EMPTY TOPOLOGY',
                          detail: 'The selected ledger frame contains no topology nodes. Rewind to another record or return to live.',
                          accent: QatColors.sandDim,
                          compact: size.height < 300,
                        ),
                      ),
                    Positioned(
                      top: 6,
                      right: 6,
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: <Widget>[
                          _CanvasControl(
                            key: const ValueKey<String>('topology-zoom-in'),
                            label: '+',
                            tooltip: 'Zoom in',
                            onTap: () => _zoomByButton(1.22),
                          ),
                          const SizedBox(height: 4),
                          _CanvasControl(
                            key: const ValueKey<String>('topology-zoom-out'),
                            label: '−',
                            tooltip: 'Zoom out',
                            onTap: () => _zoomByButton(0.82),
                          ),
                          const SizedBox(height: 4),
                          _CanvasControl(
                            key: const ValueKey<String>('topology-fit'),
                            label: 'FIT',
                            tooltip: 'Fit topology to frame',
                            onTap: _fit,
                            wide: true,
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        );
      },
    );
  }
}

class _CanvasControl extends StatefulWidget {
  const _CanvasControl({super.key, required this.label, required this.tooltip, required this.onTap, this.wide = false});

  final String label;
  final String tooltip;
  final VoidCallback onTap;
  final bool wide;

  @override
  State<_CanvasControl> createState() => _CanvasControlState();
}

class _CanvasControlState extends State<_CanvasControl> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    return Tooltip(
      message: widget.tooltip,
      child: Semantics(
        button: true,
        label: widget.tooltip,
        child: MouseRegion(
          cursor: SystemMouseCursors.click,
          onEnter: (_) => setState(() => _hovered = true),
          onExit: (_) => setState(() => _hovered = false),
          child: GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTap: widget.onTap,
            child: CustomPaint(
              painter: _CanvasControlPainter(hovered: _hovered),
              child: SizedBox(
                width: widget.wide ? 36 : 26,
                height: 24,
                child: Center(
                  child: Text(
                    widget.label,
                    style: qatMono(
                      size: widget.wide ? 8.2 : 12.0,
                      color: _hovered ? QatColors.cyan : QatColors.sand,
                      weight: FontWeight.w700,
                      tracking: widget.wide ? 0.8 : 0,
                      height: 1.0,
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _CanvasControlPainter extends CustomPainter {
  const _CanvasControlPainter({required this.hovered});

  final bool hovered;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final Path path = qatChamferPath(rect, 5);
    canvas.drawPath(path, Paint()..color = QatColors.obsidian.withValues(alpha: 0.82));
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.9
        ..color = (hovered ? QatColors.cyan : QatColors.sand).withValues(alpha: hovered ? 0.8 : 0.36),
    );
  }

  @override
  bool shouldRepaint(covariant _CanvasControlPainter oldDelegate) => oldDelegate.hovered != hovered;
}

/// Painted topology renderer. Every visual (shell, links, arrows, evidence
/// treatment, focus orbit, labels) is drawn onto a single canvas.
class QatTopologyPainter extends CustomPainter {
  QatTopologyPainter({
    required this.topology,
    required this.layout,
    required this.selectedId,
    required this.hoveredId,
    required this.zoom,
    required this.pan,
    this.animation,
  }) : super(repaint: animation);

  final QatTopology topology;
  final QatForceLayout layout;
  final String? selectedId;
  final String? hoveredId;
  final double zoom;
  final Offset pan;
  final Animation<double>? animation;

  @override
  void paint(Canvas canvas, Size size) {
    _paintBackdrop(canvas, size);
    if (topology.nodes.isEmpty) return;
    final double phase = animation?.value ?? 0.0;
    final Rect bounds = Offset.zero & size;

    canvas.save();
    canvas.clipRect(bounds);
    canvas.translate(pan.dx, pan.dy);
    canvas.scale(zoom);

    final Map<String, QatNode> byId = <String, QatNode>{
      for (final QatNode node in topology.nodes) node.id: node,
    };

    // Links first, with selected adjacency lifted above the base web.
    final List<QatEdge> edges = topology.edges.where((QatEdge edge) {
      return layout.positions.containsKey(edge.from) && layout.positions.containsKey(edge.to);
    }).toList(growable: false);
    final List<QatEdge> quiet = edges.where((QatEdge edge) => !_touchesSelection(edge)).toList(growable: false);
    final List<QatEdge> active = edges.where(_touchesSelection).toList(growable: false);
    for (final QatEdge edge in quiet) {
      _paintEdge(canvas, edge, byId, selected: false, phase: phase);
    }
    for (final QatEdge edge in active) {
      _paintEdge(canvas, edge, byId, selected: true, phase: phase);
    }

    final List<QatNode> ordered = topology.nodes.where((QatNode node) => node.id != selectedId).toList(growable: false);
    for (final QatNode node in ordered) {
      _paintNode(canvas, node, selected: false, hovered: node.id == hoveredId, phase: phase);
    }
    final QatNode? selected = selectedId == null ? null : byId[selectedId];
    if (selected != null) {
      _paintNode(canvas, selected, selected: true, hovered: selected.id == hoveredId, phase: phase);
    }

    canvas.restore();
  }

  bool _touchesSelection(QatEdge edge) => selectedId != null && (edge.from == selectedId || edge.to == selectedId);

  void _paintBackdrop(Canvas canvas, Size size) {
    final Rect rect = Offset.zero & size;
    canvas.drawRect(
      rect,
      Paint()
        ..shader = RadialGradient(
          center: const Alignment(-0.15, -0.1),
          radius: 1.05,
          colors: <Color>[QatColors.cyan.withValues(alpha: 0.045), QatColors.obsidian.withValues(alpha: 0.4), QatColors.obsidianDeep.withValues(alpha: 0.55)],
          stops: const <double>[0.0, 0.55, 1.0],
        ).createShader(rect),
    );
    final Offset c = size.center(Offset.zero);
    final double minSide = math.min(size.width, size.height);
    if (minSide <= 4) return;
    // Radar rings and bearing spokes.
    final Paint ring = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.07);
    for (final double factor in <double>[0.3, 0.55, 0.82, 1.08]) {
      canvas.drawCircle(c, minSide * factor * 0.52, ring);
    }
    final Paint spoke = Paint()
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.055);
    for (int index = 0; index < 12; index++) {
      final double angle = index * math.pi / 6;
      final Offset dir = Offset(math.cos(angle), math.sin(angle));
      canvas.drawLine(c + dir * minSide * 0.08, c + dir * minSide * 0.56, spoke);
    }
    // A warm ember arc at the lower-left and a cool arc at the upper-right.
    canvas.drawArc(
      Rect.fromCircle(center: c, radius: minSide * 0.45),
      math.pi * 0.48,
      math.pi * 0.25,
      false,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.4
        ..color = QatColors.crimson.withValues(alpha: 0.28),
    );
    canvas.drawArc(
      Rect.fromCircle(center: c, radius: minSide * 0.45),
      -math.pi * 0.24,
      math.pi * 0.22,
      false,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.4
        ..color = QatColors.cyan.withValues(alpha: 0.26),
    );
    // Survey ticks on the bottom edge.
    final Paint tick = Paint()
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.16);
    for (double x = 18; x < size.width - 12; x += 38) {
      canvas.drawLine(Offset(x, size.height - 5), Offset(x, size.height - 1), tick);
    }
  }

  void _paintEdge(Canvas canvas, QatEdge edge, Map<String, QatNode> byId, {required bool selected, required double phase}) {
    final Offset? a = layout.positions[edge.from];
    final Offset? b = layout.positions[edge.to];
    if (a == null || b == null || edge.from == edge.to) return;
    final double ra = layout.radii[edge.from] ?? 9.0;
    final double rb = layout.radii[edge.to] ?? 9.0;
    final Offset delta = b - a;
    final double distance = delta.distance;
    if (distance < 1) return;
    final Offset unit = delta / distance;
    final Offset start = a + unit * math.min(ra + 3.0, distance * 0.3);
    final Offset end = b - unit * math.min(rb + 9.0, distance * 0.42);
    if ((end - start).distance < 3) return;

    final bool observed = edge.isObserved;
    final bool inferred = edge.isInferred;
    final Color color = observed ? QatColors.cyan : (inferred ? QatColors.crimsonHot : QatColors.sand);
    final double alpha = selected ? 0.95 : 0.44;
    final double width = selected ? 1.6 : 1.05;

    if (observed && selected) {
      canvas.drawLine(
        start,
        end,
        Paint()
          ..strokeWidth = 5
          ..strokeCap = StrokeCap.round
          ..color = color.withValues(alpha: 0.22)
          ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5),
      );
    }
    final Paint line = Paint()
      ..strokeWidth = width
      ..strokeCap = StrokeCap.round
      ..color = color.withValues(alpha: alpha);
    if (inferred) {
      _drawDashedLine(canvas, start, end, line, dash: selected ? 7 : 5, gap: 4.5);
    } else {
      canvas.drawLine(start, end, line);
    }

    // Arrowhead at the target.
    final double angle = math.atan2(unit.dy, unit.dx);
    final double arrowSize = selected ? 7.0 : 5.2;
    final Path arrow = Path()
      ..moveTo(end.dx, end.dy)
      ..lineTo(end.dx - math.cos(angle - 0.48) * arrowSize, end.dy - math.sin(angle - 0.48) * arrowSize)
      ..lineTo(end.dx - math.cos(angle + 0.48) * arrowSize, end.dy - math.sin(angle + 0.48) * arrowSize)
      ..close();
    canvas.drawPath(arrow, Paint()..color = color.withValues(alpha: selected ? 0.95 : 0.6));

    if (selected) {
      // A token of light travelling the selected link.
      final double t = (phase + (edge.sequence % 7) / 7.0) % 1.0;
      final Offset pulse = Offset.lerp(start, end, t)!;
      canvas.drawCircle(
        pulse,
        3.3,
        Paint()
          ..color = color.withValues(alpha: 0.24)
          ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5),
      );
      canvas.drawCircle(pulse, 1.6, Paint()..color = QatColors.bone.withValues(alpha: 0.9));
    }

    // Relation label only on the focused edge to avoid clutter.
    if (selected && edge.relation.isNotEmpty) {
      final Offset mid = Offset.lerp(start, end, 0.5)!;
      _paintTag(canvas, edge.relationLabel, mid + const Offset(0, -9), color.withValues(alpha: 0.9), anchorMode: _TextAnchor.center, fontSize: 7.8);
    }
  }

  void _paintNode(Canvas canvas, QatNode node, {required bool selected, required bool hovered, required double phase}) {
    final Offset? position = layout.positions[node.id];
    if (position == null) return;
    final double r = layout.radii[node.id] ?? 9.0;
    final bool observed = node.isObserved;
    final bool inferred = node.isInferred;
    final Color accent = observed ? QatColors.cyan : (inferred ? QatColors.crimsonHot : QatColors.sand);

    if (selected || hovered) {
      final double pulse = selected ? 2.0 + math.sin(phase * math.pi * 2) * 1.4 : 0.0;
      canvas.drawCircle(
        position,
        r + 10 + pulse,
        Paint()
          ..color = accent.withValues(alpha: selected ? 0.2 : 0.11)
          ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 9),
      );
      // Rotating bearing reticle around the focused node.
      final double base = phase * math.pi * 2;
      final Paint ring = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = accent.withValues(alpha: 0.72);
      for (int index = 0; index < 4; index++) {
        canvas.drawArc(Rect.fromCircle(center: position, radius: r + 7.5), base + index * math.pi / 2, 0.72, false, ring);
      }
      if (selected) {
        final Offset orbit = position + Offset(math.cos(-base), math.sin(-base)) * (r + 13.0);
        canvas.drawCircle(orbit, 2.0, Paint()..color = QatColors.bone.withValues(alpha: 0.9));
      }
    } else if (inferred) {
      _drawDashedCircle(canvas, position, r + 4.6, QatColors.crimsonHot.withValues(alpha: 0.45));
    }

    final Path shape = _nodeShape(node, position, r);
    canvas.drawPath(shape, Paint()..color = QatColors.obsidian.withValues(alpha: 0.94));
    canvas.drawPath(shape, Paint()..color = accent.withValues(alpha: observed ? 0.15 : 0.065));
    canvas.drawPath(
      shape,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = selected ? 1.9 : 1.3
        ..color = accent.withValues(alpha: selected ? 1.0 : (hovered ? 0.95 : 0.84)),
    );
    if (observed) {
      canvas.drawCircle(position, math.max(2.2, r * 0.24), Paint()..color = accent.withValues(alpha: 0.95));
      canvas.drawCircle(position, math.max(1.1, r * 0.11), Paint()..color = QatColors.bone.withValues(alpha: 0.95));
    } else if (inferred) {
      canvas.drawCircle(
        position,
        math.max(2.1, r * 0.22),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.1
          ..color = accent.withValues(alpha: 0.9),
      );
    } else {
      canvas.drawLine(position - Offset(r * 0.18, 0), position + Offset(r * 0.18, 0), Paint()..color = accent.withValues(alpha: 0.8)..strokeWidth = 1.1);
    }

    // Label policy: always show the focused node, plus neighbours; otherwise
    // show labels when the graph is small enough to stay legible.
    final bool neighbour = selectedId != null && topology.edges.any((QatEdge edge) {
      return (edge.from == selectedId && edge.to == node.id) || (edge.to == selectedId && edge.from == node.id);
    });
    final bool showLabel = selected || hovered || neighbour || topology.nodes.length <= 14;
    if (showLabel) {
      final String text = node.title.length > 26 ? '${node.title.substring(0, 25)}…' : node.title;
      final Color color = selected || hovered ? QatColors.bone : QatColors.sand.withValues(alpha: 0.84);
      _paintTag(
        canvas,
        text,
        position + Offset(0, r + 8),
        color,
        anchorMode: _TextAnchor.topCenter,
        fontSize: selected ? 9.2 : 8.4,
        weight: selected ? FontWeight.w600 : FontWeight.w500,
        borderColor: selected ? accent.withValues(alpha: 0.5) : null,
      );
    }
  }

  Path _nodeShape(QatNode node, Offset c, double r) {
    final String kind = node.kind.trim().toLowerCase();
    switch (kind) {
      case 'vulnerability':
      case 'vuln':
        return _polygon(c, r * 1.18, 3, -math.pi / 2);
      case 'decoy_node':
      case 'decoy':
      case 'trap':
      case 'symbol':
        return _polygon(c, r * 1.12, 4, -math.pi / 2);
      case 'binary':
      case 'patch':
      case 'skill_artifact':
        return qatChamferPath(Rect.fromCircle(center: c, radius: r * 0.93), r * 0.42);
      case 'service':
      case 'syscall_event':
        return Path()..addOval(Rect.fromCircle(center: c, radius: r));
      case 'host':
      case 'exploit_chain':
      default:
        return _polygon(c, r * 1.12, 6, math.pi / 6);
    }
  }

  Path _polygon(Offset c, double radius, int sides, double rotation) {
    final Path path = Path();
    for (int index = 0; index < sides; index++) {
      final double angle = rotation + index * math.pi * 2 / sides;
      final Offset p = c + Offset(math.cos(angle), math.sin(angle)) * radius;
      if (index == 0) {
        path.moveTo(p.dx, p.dy);
      } else {
        path.lineTo(p.dx, p.dy);
      }
    }
    return path..close();
  }

  void _drawDashedLine(Canvas canvas, Offset a, Offset b, Paint paint, {required double dash, required double gap}) {
    final Offset delta = b - a;
    final double length = delta.distance;
    if (length <= 0) return;
    final Offset unit = delta / length;
    double cursor = 0;
    while (cursor < length) {
      final double end = math.min(cursor + dash, length);
      canvas.drawLine(a + unit * cursor, a + unit * end, paint);
      cursor += dash + gap;
    }
  }

  void _drawDashedCircle(Canvas canvas, Offset center, double radius, Color color) {
    final Paint paint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..color = color;
    for (int index = 0; index < 16; index++) {
      canvas.drawArc(Rect.fromCircle(center: center, radius: radius), index * math.pi / 8, math.pi / 18, false, paint);
    }
  }

  void _paintTag(
    Canvas canvas,
    String text,
    Offset anchor,
    Color color, {
    required _TextAnchor anchorMode,
    double fontSize = 8.4,
    FontWeight weight = FontWeight.w500,
    Color? borderColor,
  }) {
    final TextPainter painter = TextPainter(
      text: TextSpan(text: text, style: qatMono(size: fontSize, color: color, weight: weight, height: 1.15, tracking: 0.15)),
      textDirection: TextDirection.ltr,
      maxLines: 1,
    )..layout();
    const double padX = 4.2;
    const double padY = 2.2;
    final double width = painter.width + padX * 2;
    final double height = painter.height + padY * 2;
    final Offset topLeft;
    switch (anchorMode) {
      case _TextAnchor.center:
        topLeft = anchor - Offset(width / 2, height / 2);
      case _TextAnchor.topCenter:
        topLeft = Offset(anchor.dx - width / 2, anchor.dy);
    }
    final Rect rect = Rect.fromLTWH(topLeft.dx, topLeft.dy, width, height);
    final Path plate = qatChamferPath(rect, 3.5);
    canvas.drawPath(plate, Paint()..color = QatColors.obsidian.withValues(alpha: 0.82));
    canvas.drawPath(
      plate,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.75
        ..color = borderColor ?? color.withValues(alpha: 0.22),
    );
    painter.paint(canvas, Offset(rect.left + padX, rect.top + padY));
  }

  @override
  bool shouldRepaint(covariant QatTopologyPainter oldDelegate) {
    return oldDelegate.topology != topology ||
        oldDelegate.layout != layout ||
        oldDelegate.selectedId != selectedId ||
        oldDelegate.hoveredId != hoveredId ||
        oldDelegate.zoom != zoom ||
        oldDelegate.pan != pan ||
        oldDelegate.animation != animation;
  }
}

enum _TextAnchor { center, topCenter }
