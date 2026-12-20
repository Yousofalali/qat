import 'dart:ui';

import 'package:flutter_test/flutter_test.dart';
import 'package:qat/src/model/qat_graph_layout.dart';
import 'package:qat/src/model/qat_models.dart';

import 'fixtures/qat_fixtures.dart';

void main() {
  final QatSnapshot snapshot = QatSnapshot.fromJson(qatSampleSnapshot());

  group('force-directed topology layout', () {
    test('is deterministic, bounded and positions every node', () {
      const Size size = Size(760, 460);
      final QatForceLayout first = QatForceLayout.compute(nodes: snapshot.topology.nodes, edges: snapshot.topology.edges, size: size);
      final QatForceLayout second = QatForceLayout.compute(nodes: snapshot.topology.nodes, edges: snapshot.topology.edges, size: size);
      expect(first.positions, hasLength(5));
      expect(first.radii, hasLength(5));
      expect(first.edgeCount, 3);
      for (final QatNode node in snapshot.topology.nodes) {
        final Offset? position = first.positions[node.id];
        expect(position, isNotNull, reason: node.id);
        expect(position!.dx.isFinite, isTrue);
        expect(position.dy.isFinite, isTrue);
        expect(position.dx, inInclusiveRange(first.padding.left, size.width - first.padding.right));
        expect(position.dy, inInclusiveRange(first.padding.top, size.height - first.padding.bottom));
        expect(first.radii[node.id], greaterThan(7.0));
        expect(first.positions[node.id], second.positions[node.id]);
      }
      // Distinct nodes should not all collapse onto one point.
      expect(first.positions.values.toSet().length, greaterThan(1));
    });

    test('ignores links that point at unknown nodes and survives an empty graph', () {
      final QatTopology topology = snapshot.topology;
      final List<QatEdge> edges = <QatEdge>[
        ...topology.edges,
        QatEdge(id: 'orphan', from: 'not-a-node', to: fqHostId, evidence: 'inferred'),
      ];
      final QatForceLayout layout = QatForceLayout.compute(nodes: topology.nodes, edges: edges, size: const Size(500, 360));
      expect(layout.edgeCount, 3);
      expect(layout.positions, hasLength(5));
      final QatForceLayout empty = QatForceLayout.compute(nodes: const <QatNode>[], edges: const <QatEdge>[], size: const Size(500, 360));
      expect(empty.positions, isEmpty);
      expect(empty.radii, isEmpty);
      final QatForceLayout tiny = QatForceLayout.compute(nodes: topology.nodes, edges: topology.edges, size: Size.zero);
      expect(tiny.positions, isEmpty);
    });

    test('a single node is centered and node radius grows with degree', () {
      final QatNode node = snapshot.topology.nodes.first;
      final QatForceLayout layout = QatForceLayout.compute(nodes: <QatNode>[node], edges: const <QatEdge>[], size: const Size(400, 300));
      final Offset position = layout.positions[node.id]!;
      expect(position.dx, closeTo(200, 0.01));
      expect(position.dy, closeTo(142, 0.01));
      expect(qatNodeRadius(node, 0), lessThan(qatNodeRadius(node, 6)));
      expect(qatNodeRadius(const QatNode(kind: 'host'), 0), greaterThan(qatNodeRadius(const QatNode(kind: 'unknown'), 0)));
    });
  });

  group('layered CFG / call-graph layout', () {
    test('places successors below predecessors and keeps sibling nodes apart', () {
      final QatLayeredLayout layout = QatLayeredLayout.compute(
        ids: <String>['a', 'b', 'c', 'd'],
        links: const <QatLayeredLink>[
          QatLayeredLink(from: 'a', to: 'b'),
          QatLayeredLink(from: 'a', to: 'c'),
          QatLayeredLink(from: 'b', to: 'd'),
          QatLayeredLink(from: 'missing', to: 'd'),
        ],
        viewport: const Size(420, 260),
      );
      expect(layout.rects, hasLength(4));
      expect(layout.links, hasLength(3));
      expect(layout.scale, inInclusiveRange(0.35, 1.0));
      final Rect a = layout.rects['a']!;
      final Rect b = layout.rects['b']!;
      final Rect c = layout.rects['c']!;
      final Rect d = layout.rects['d']!;
      expect(a.top, lessThan(b.top));
      expect(b.top, equals(c.top));
      expect(d.top, greaterThan(b.top));
      expect(b.right <= c.left || c.right <= b.left, isTrue);
      for (final Rect rect in layout.rects.values) {
        expect(rect.left, greaterThanOrEqualTo(0));
        expect(rect.top, greaterThanOrEqualTo(0));
        expect(rect.right, lessThanOrEqualTo(420));
        expect(rect.bottom, lessThanOrEqualTo(260));
        expect(rect.width, greaterThan(0));
        expect(rect.height, greaterThan(0));
      }
    });

    test('uses a wrapped grid when there are no links', () {
      final QatLayeredLayout layout = QatLayeredLayout.compute(
        ids: <String>['a', 'b', 'c', 'd', 'e'],
        links: const <QatLayeredLink>[],
        viewport: const Size(300, 240),
      );
      expect(layout.rects, hasLength(5));
      expect(layout.links, isEmpty);
      final Rect first = layout.rects['a']!;
      final Rect second = layout.rects['b']!;
      final Rect third = layout.rects['c']!;
      expect(first.top, closeTo(second.top, 0.01));
      expect(third.top, greaterThan(first.top));
      for (final Rect rect in layout.rects.values) {
        expect(rect.right, lessThanOrEqualTo(300.01));
        expect(rect.bottom, lessThanOrEqualTo(240.01));
      }
    });

    test('handles empty inputs and large cyclic graphs without exceptions', () {
      final QatLayeredLayout empty = QatLayeredLayout.compute(ids: const <String>[], links: const <QatLayeredLink>[], viewport: const Size(240, 180));
      expect(empty.isEmpty, isTrue);
      final QatLayeredLayout cyclic = QatLayeredLayout.compute(
        ids: <String>['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'],
        links: const <QatLayeredLink>[
          QatLayeredLink(from: 'a', to: 'b'),
          QatLayeredLink(from: 'b', to: 'a'),
          QatLayeredLink(from: 'b', to: 'c'),
          QatLayeredLink(from: 'c', to: 'd'),
          QatLayeredLink(from: 'd', to: 'e'),
          QatLayeredLink(from: 'e', to: 'f'),
          QatLayeredLink(from: 'f', to: 'g'),
          QatLayeredLink(from: 'g', to: 'h'),
          QatLayeredLink(from: 'h', to: 'c'),
        ],
        viewport: const Size(320, 180),
      );
      expect(cyclic.rects, hasLength(8));
      expect(cyclic.scale, greaterThanOrEqualTo(0.35));
      for (final Rect rect in cyclic.rects.values) {
        expect(rect.left.isFinite && rect.top.isFinite, isTrue);
        expect(rect.width, greaterThan(0));
      }
    });
  });
}
