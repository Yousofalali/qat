import 'dart:math' as math;

import 'package:flutter/widgets.dart';

import 'qat_models.dart';

/// Deterministic force-directed placement for the topology canvas.
///
/// The simulation runs Fruchterman-Reingold style repulsion and spring
/// attraction with seeded phyllotaxis initial positions, so the same ledger
/// frame always reconstructs the same map.
class QatForceLayout {
  const QatForceLayout({
    required this.positions,
    required this.radii,
    required this.size,
    required this.padding,
    required this.edgeCount,
  });

  final Map<String, Offset> positions;
  final Map<String, double> radii;
  final Size size;
  final EdgeInsets padding;
  final int edgeCount;

  static QatForceLayout compute({
    required List<QatNode> nodes,
    required List<QatEdge> edges,
    required Size size,
    EdgeInsets padding = const EdgeInsets.fromLTRB(40, 32, 40, 48),
  }) {
    if (nodes.isEmpty || size.width <= 0 || size.height <= 0) {
      return QatForceLayout(
        positions: const <String, Offset>{},
        radii: const <String, double>{},
        size: size,
        padding: padding,
        edgeCount: 0,
      );
    }

    final double innerWidth = math.max(1.0, size.width - padding.horizontal);
    final double innerHeight = math.max(1.0, size.height - padding.vertical);
    final Offset center = Offset(padding.left + innerWidth / 2, padding.top + innerHeight / 2);
    final int count = nodes.length;
    final Map<String, int> indexById = <String, int>{
      for (int index = 0; index < count; index++) nodes[index].id: index,
    };

    final List<int> linkFrom = <int>[];
    final List<int> linkTo = <int>[];
    final List<int> degree = List<int>.filled(count, 0);
    final Set<String> seen = <String>{};
    for (final QatEdge edge in edges) {
      final int? from = indexById[edge.from];
      final int? to = indexById[edge.to];
      if (from == null || to == null || from == to) continue;
      final String key = '$from>$to:${edge.id}';
      if (!seen.add(key)) continue;
      linkFrom.add(from);
      linkTo.add(to);
      degree[from]++;
      degree[to]++;
    }

    final List<Offset> points = List<Offset>.generate(count, (int index) {
      final int hash = _fnv(nodes[index].id);
      final double jitter = _unit(hash, 3) * 0.55;
      final double angle = index * 2.399963229728653 + jitter + _unit(hash, 7) * 0.4;
      final double radial = count == 1 ? 0.0 : 0.24 * math.sqrt((index + 1) / count);
      return Offset(
        center.dx + math.cos(angle) * radial * innerWidth,
        center.dy + math.sin(angle) * radial * innerHeight,
      );
    });

    final double area = innerWidth * innerHeight;
    final double k = math.sqrt(area / count) * 0.66;
    final List<Offset> displacement = List<Offset>.filled(count, Offset.zero);
    final double initialTemperature = math.min(innerWidth, innerHeight) * 0.14;

    for (int iteration = 0; iteration < 260; iteration++) {
      final double temperature = initialTemperature * (1.0 - iteration / 260.0) + 0.35;
      for (int index = 0; index < count; index++) {
        displacement[index] = Offset.zero;
      }

      for (int a = 0; a < count; a++) {
        for (int b = a + 1; b < count; b++) {
          double dx = points[a].dx - points[b].dx;
          double dy = points[a].dy - points[b].dy;
          double distance = math.sqrt(dx * dx + dy * dy);
          if (distance < 0.01) {
            final int hash = _fnv('${nodes[a].id}|${nodes[b].id}|$iteration');
            dx = _unit(hash, 11) - 0.5;
            dy = _unit(hash, 17) - 0.5;
            distance = 0.5;
          }
          final double repulsion = (k * k) / distance;
          final Offset unit = Offset(dx / distance, dy / distance);
          displacement[a] += unit * repulsion;
          displacement[b] -= unit * repulsion;
        }
      }

      for (int link = 0; link < linkFrom.length; link++) {
        final int a = linkFrom[link];
        final int b = linkTo[link];
        final double dx = points[a].dx - points[b].dx;
        final double dy = points[a].dy - points[b].dy;
        final double distance = math.max(0.01, math.sqrt(dx * dx + dy * dy));
        final double attraction = (distance * distance) / k * 0.78;
        final Offset unit = Offset(dx / distance, dy / distance);
        displacement[a] -= unit * attraction;
        displacement[b] += unit * attraction;
      }

      for (int index = 0; index < count; index++) {
        final Offset towardCenter = center - points[index];
        displacement[index] += towardCenter * 0.045;
        final double length = displacement[index].distance;
        if (length > 0.001) {
          final double step = math.min(length, temperature);
          points[index] += displacement[index] / length * step;
        }
        points[index] = Offset(
          points[index].dx.clamp(padding.left, size.width - padding.right).toDouble(),
          points[index].dy.clamp(padding.top, size.height - padding.bottom).toDouble(),
        );
      }
    }

    // Fit the settled cloud into the canvas with breathing room for labels.
    double minX = points.first.dx;
    double maxX = points.first.dx;
    double minY = points.first.dy;
    double maxY = points.first.dy;
    for (final Offset point in points) {
      minX = math.min(minX, point.dx);
      maxX = math.max(maxX, point.dx);
      minY = math.min(minY, point.dy);
      maxY = math.max(maxY, point.dy);
    }
    final double spanX = math.max(1.0, maxX - minX);
    final double spanY = math.max(1.0, maxY - minY);
    final double fit = count == 1 ? 1.0 : math.min(1.0, math.min(innerWidth / spanX, innerHeight / spanY) * 0.9);
    final double cloudCenterX = (minX + maxX) / 2;
    final double cloudCenterY = (minY + maxY) / 2;
    final Map<String, Offset> positions = <String, Offset>{};
    for (int index = 0; index < count; index++) {
      final Offset point = points[index];
      positions[nodes[index].id] = Offset(
        center.dx + (point.dx - cloudCenterX) * fit,
        center.dy + (point.dy - cloudCenterY) * fit,
      );
    }

    final Map<String, double> radii = <String, double>{
      for (int index = 0; index < count; index++) nodes[index].id: qatNodeRadius(nodes[index], degree[index]),
    };

    return QatForceLayout(
      positions: positions,
      radii: radii,
      size: size,
      padding: padding,
      edgeCount: linkFrom.length,
    );
  }

  Offset? positionOf(String id) => positions[id];
}

double qatNodeRadius(QatNode node, [int degree = 0]) {
  final String kind = node.kind.trim().toLowerCase();
  final double base = switch (kind) {
    'host' => 12.0,
    'decoy_node' || 'decoy' || 'trap' => 11.0,
    'binary' || 'patch' => 10.0,
    'exploit_chain' => 9.5,
    'vulnerability' => 8.5,
    _ => 9.0,
  };
  return (base + math.min(degree, 4) * 0.65).clamp(8.0, 15.0).toDouble();
}

int _fnv(String value) {
  int hash = 0x811c9dc5;
  for (final int unit in value.codeUnits) {
    hash ^= unit;
    hash = (hash * 0x01000193) & 0x7fffffff;
  }
  return hash & 0x7fffffff;
}

double _unit(int hash, int salt) {
  final int mixed = (hash ^ (salt * 0x9e3779b1)) & 0x7fffffff;
  return ((mixed >> 7) & 0xffff) / 65535.0;
}

/// A simple link description shared by the CFG and call-graph painters.
class QatLayeredLink {
  const QatLayeredLink({required this.from, required this.to, this.inferred = true});

  final String from;
  final String to;
  final bool inferred;
}

class QatLayeredLayout {
  const QatLayeredLayout({
    required this.rects,
    required this.links,
    required this.scale,
    required this.viewport,
    required this.naturalSize,
  });

  final Map<String, Rect> rects;
  final List<QatLayeredLink> links;
  final double scale;
  final Size viewport;
  final Size naturalSize;

  bool get isEmpty => rects.isEmpty;

  static QatLayeredLayout compute({
    required List<String> ids,
    required List<QatLayeredLink> links,
    required Size viewport,
    EdgeInsets padding = const EdgeInsets.fromLTRB(10, 22, 10, 12),
    double nodeWidth = 104,
    double nodeHeight = 38,
    double horizontalGap = 18,
    double verticalGap = 24,
  }) {
    final List<String> order = <String>[];
    final Set<String> known = <String>{};
    for (final String id in ids) {
      if (id.isNotEmpty && known.add(id)) order.add(id);
    }
    final List<QatLayeredLink> validLinks = links
        .where((QatLayeredLink link) => known.contains(link.from) && known.contains(link.to) && link.from != link.to)
        .toList(growable: false);
    final double availableWidth = math.max(1.0, viewport.width - padding.horizontal);
    final double availableHeight = math.max(1.0, viewport.height - padding.vertical);
    if (order.isEmpty) {
      return QatLayeredLayout(
        rects: const <String, Rect>{},
        links: validLinks,
        scale: 1,
        viewport: viewport,
        naturalSize: Size.zero,
      );
    }

    final Map<String, int> layer = <String, int>{for (final String id in order) id: 0};
    if (validLinks.isNotEmpty) {
      for (int sweep = 0; sweep < order.length; sweep++) {
        bool changed = false;
        for (final QatLayeredLink link in validLinks) {
          final int fromLayer = layer[link.from] ?? 0;
          final int toLayer = layer[link.to] ?? 0;
          if (toLayer <= fromLayer && toLayer < order.length - 1) {
            layer[link.to] = math.min(order.length - 1, fromLayer + 1);
            changed = true;
          }
        }
        if (!changed) break;
      }
    }

    final int maxLayer = layer.values.fold<int>(0, math.max);
    final List<List<String>> rows = List<List<String>>.generate(maxLayer + 1, (_) => <String>[]);
    for (final String id in order) {
      rows[layer[id] ?? 0].add(id);
    }

    int columns = 1;
    if (validLinks.isEmpty) {
      columns = math.max(1, math.min(order.length, ((availableWidth + horizontalGap) / (nodeWidth + horizontalGap)).floor()));
      rows.clear();
      for (int start = 0; start < order.length; start += columns) {
        rows.add(order.sublist(start, math.min(order.length, start + columns)));
      }
    }

    int widest = 1;
    for (final List<String> row in rows) {
      widest = math.max(widest, row.length);
    }
    final double naturalWidth = widest * nodeWidth + (widest - 1) * horizontalGap;
    final double naturalHeight = rows.length * nodeHeight + (rows.length - 1) * verticalGap;
    final double widthScale = naturalWidth <= availableWidth ? 1.0 : availableWidth / naturalWidth;
    final double heightScale = naturalHeight <= availableHeight ? 1.0 : availableHeight / naturalHeight;
    final double scale = math.min(1.0, math.min(widthScale, heightScale)).clamp(0.35, 1.0).toDouble();
    final double originX = padding.left + (availableWidth - naturalWidth * scale) / 2;
    final double originY = padding.top + (availableHeight - naturalHeight * scale) / 2;

    final Map<String, Rect> rects = <String, Rect>{};
    for (int rowIndex = 0; rowIndex < rows.length; rowIndex++) {
      final List<String> row = rows[rowIndex];
      final double rowWidth = row.length * nodeWidth + math.max(0, row.length - 1) * horizontalGap;
      final double startX = (naturalWidth - rowWidth) / 2;
      for (int columnIndex = 0; columnIndex < row.length; columnIndex++) {
        final String id = row[columnIndex];
        rects[id] = Rect.fromLTWH(
          originX + (startX + columnIndex * (nodeWidth + horizontalGap)) * scale,
          originY + rowIndex * (nodeHeight + verticalGap) * scale,
          nodeWidth * scale,
          nodeHeight * scale,
        );
      }
    }

    return QatLayeredLayout(
      rects: rects,
      links: validLinks,
      scale: scale,
      viewport: viewport,
      naturalSize: Size(naturalWidth, naturalHeight),
    );
  }
}
