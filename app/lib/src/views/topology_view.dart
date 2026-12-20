import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/state/qat_controller.dart';
import 'package:qat/src/theme/qat_tokens.dart';
import 'package:qat/src/widgets/hud_primitives.dart';
import 'package:qat/src/widgets/topology_canvas.dart';
import 'package:qat/src/widgets/view_header.dart';

class TopologyView extends StatefulWidget {
  const TopologyView({super.key, required this.controller, required this.compact, this.motion = true});

  final QatController controller;
  final bool compact;
  final bool motion;

  @override
  State<TopologyView> createState() => _TopologyViewState();
}

class _TopologyViewState extends State<TopologyView> {
  String? _focusedNodeId;

  String? _defaultFocus(QatTopology topology) {
    if (topology.nodes.isEmpty) return null;
    final Map<String, int> degree = <String, int>{};
    for (final QatEdge edge in topology.edges) {
      degree[edge.from] = (degree[edge.from] ?? 0) + 1;
      degree[edge.to] = (degree[edge.to] ?? 0) + 1;
    }
    QatNode best = topology.nodes.first;
    int bestDegree = degree[best.id] ?? 0;
    for (final QatNode node in topology.nodes.skip(1)) {
      final int value = degree[node.id] ?? 0;
      if (value > bestDegree) {
        best = node;
        bestDegree = value;
      }
    }
    return best.id;
  }

  void _selectNode(String id) {
    setState(() => _focusedNodeId = id);
  }

  void _onTimelineSelect(int index) {
    final QatController controller = widget.controller;
    final List<QatTimelineRecord> rows = controller.timeline;
    if (index >= rows.length) {
      unawaited(controller.returnToLive());
      return;
    }
    setState(() => _focusedNodeId = null);
    unawaited(controller.checkoutAt(index));
  }

  @override
  Widget build(BuildContext context) {
    final QatController controller = widget.controller;
    final QatSnapshot? snapshot = controller.snapshot;
    final bool compact = widget.compact;
    final double gap = compact ? 8 : 12;
    final QatTopology topology = controller.displayedTopology;
    final String? fallback = _defaultFocus(topology);
    String? focusedId = _focusedNodeId;
    QatNode? focusedNode;
    if (focusedId != null) {
      for (final QatNode node in topology.nodes) {
        if (node.id == focusedId) {
          focusedNode = node;
          break;
        }
      }
      if (focusedNode == null) focusedId = null;
    }
    if (focusedNode == null) {
      focusedId = fallback;
      if (fallback != null) {
        for (final QatNode node in topology.nodes) {
          if (node.id == fallback) {
            focusedNode = node;
            break;
          }
        }
      }
    }

    final bool timeTravel = controller.isTimeTravel;
    final String head = controller.displayedHead;
    final QatEvidence evidence = snapshot?.evidence ?? const QatEvidence();
    final List<QatTimelineRecord> rows = controller.timeline;
    final int selectedIndex = controller.selectedTimelineIndex;
    String targetLine;
    if (controller.checkoutError.isNotEmpty) {
      targetLine = controller.checkoutError;
    } else if (timeTravel) {
      targetLine = 'CHECKOUT · ${qatShorten(controller.activeCheckoutTarget, 16)} · ${controller.displayedRecordCount} RECORDS';
    } else if (rows.isNotEmpty && selectedIndex < rows.length) {
      final QatTimelineRecord row = rows[selectedIndex];
      targetLine = 'TARGET #${row.sequence.toString().padLeft(3, '0')} · ${row.typeLabel} · ${row.label}';
    } else if (head.isNotEmpty) {
      targetLine = 'LIVE HEAD · ${qatShorten(head, 20)}';
    } else {
      targetLine = 'NO CHRONICLE RECORDS';
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        QatViewHeader(
          index: '02',
          overline: 'LIVE ATTACK SURFACE & DECEPTION TOPOLOGY',
          title: 'ATTACK SURFACE',
          arabic: 'سطح الهجوم والخداع',
          compact: compact,
          trailing: <Widget>[
            HudTag(
              key: const ValueKey<String>('topology-frame-badge'),
              label: timeTravel ? 'TIME-TRAVEL' : 'FRAME · LIVE',
              tone: timeTravel ? HudTone.amber : HudTone.cyan,
              dense: compact,
            ),
            Tooltip(
              message: head.isEmpty ? 'No evidence head yet' : 'Displayed evidence head: $head',
              child: HudTag(
                label: 'HEAD · ${head.isEmpty ? 'EMPTY' : qatShorten(head, 12)}',
                tone: HudTone.sand,
                dense: compact,
              ),
            ),
          ],
        ),
        SizedBox(height: gap),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Expanded(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    Expanded(
                      child: _GraphPanel(
                        topology: topology,
                        focusedId: focusedId,
                        compact: compact,
                        motion: widget.motion,
                        trapCount: snapshot?.traps.length ?? 0,
                        onNodeTap: _selectNode,
                      ),
                    ),
                    SizedBox(width: gap),
                    SizedBox(
                      width: compact ? 270 : 342,
                      child: _FieldDossier(
                        compact: compact,
                        node: focusedNode,
                        topology: topology,
                        traps: snapshot?.traps ?? const <QatTrap>[],
                        mesh: snapshot?.mesh ?? const QatMesh(),
                        evidence: evidence,
                        head: head,
                        asOfUs: controller.displayedAsOfUs,
                        recordCount: controller.displayedRecordCount,
                        timeTravel: timeTravel,
                      ),
                    ),
                  ],
                ),
              ),
              SizedBox(height: gap),
              SizedBox(
                height: compact ? 102 : 116,
                child: _TimelineDock(
                  compact: compact,
                  rows: rows,
                  selectedIndex: selectedIndex,
                  timeTravel: timeTravel,
                  error: controller.checkoutError,
                  info: targetLine,
                  busy: controller.busyCheckout,
                  onSelect: _onTimelineSelect,
                  onLive: () => unawaited(controller.returnToLive()),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _GraphPanel extends StatelessWidget {
  const _GraphPanel({
    required this.topology,
    required this.focusedId,
    required this.compact,
    required this.motion,
    required this.trapCount,
    required this.onNodeTap,
  });

  final QatTopology topology;
  final String? focusedId;
  final bool compact;
  final bool motion;
  final int trapCount;
  final ValueChanged<String> onNodeTap;

  @override
  Widget build(BuildContext context) {
    return HudPanel(
      title: 'ATTACK SURFACE',
      arabic: 'سطح الهجوم',
      code: 'TOP-0',
      dense: compact,
      accent: QatColors.crimson,
      trailing: HudTag(label: 'FORCE FIELD', tone: HudTone.sand, dense: true),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Expanded(
            child: TopologyCanvas(
              topology: topology,
              selectedId: focusedId,
              onNodeTap: onNodeTap,
              animate: motion,
            ),
          ),
          const SizedBox(height: 4),
          _GraphLegend(
            nodeCount: topology.nodes.length,
            edgeCount: topology.edges.length,
            trapCount: trapCount,
            compact: compact,
          ),
        ],
      ),
    );
  }
}

class _LegendSwatch extends StatelessWidget {
  const _LegendSwatch({required this.observed});

  final bool observed;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: 14,
      height: 8,
      child: CustomPaint(painter: _LegendSwatchPainter(observed: observed)),
    );
  }
}

class _LegendSwatchPainter extends CustomPainter {
  const _LegendSwatchPainter({required this.observed});

  final bool observed;

  @override
  void paint(Canvas canvas, Size size) {
    final double y = size.height / 2;
    if (observed) {
      canvas.drawCircle(Offset(7, y), 3.2, Paint()..color = QatColors.cyan);
      canvas.drawCircle(Offset(7, y), 1.1, Paint()..color = QatColors.bone);
    } else {
      final Paint paint = Paint()
        ..strokeWidth = 1.4
        ..strokeCap = StrokeCap.round
        ..color = QatColors.crimsonHot;
      canvas.drawLine(Offset(1, y), Offset(4.4, y), paint);
      canvas.drawLine(Offset(8, y), Offset(12.6, y), paint);
    }
  }

  @override
  bool shouldRepaint(covariant _LegendSwatchPainter oldDelegate) => oldDelegate.observed != observed;
}

class _GraphLegend extends StatelessWidget {
  const _GraphLegend({required this.nodeCount, required this.edgeCount, required this.trapCount, required this.compact});

  final int nodeCount;
  final int edgeCount;
  final int trapCount;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final double textSize = compact ? 7.8 : 8.4;
    TextStyle label(Color color) => qatMono(size: textSize, color: color, tracking: 0.65, weight: FontWeight.w600, height: 1.15);
    return Row(
      children: <Widget>[
        const _LegendSwatch(observed: true),
        const SizedBox(width: 4),
        Text('OBSERVED', style: label(QatColors.sand)),
        const SizedBox(width: 10),
        const _LegendSwatch(observed: false),
        const SizedBox(width: 4),
        Text('INFERRED', style: label(QatColors.sand)),
        const SizedBox(width: 10),
        Text('$nodeCount N · $edgeCount E', style: label(QatColors.sandDim)),
        if (trapCount > 0) ...<Widget>[
          const SizedBox(width: 8),
          Text('TRAPS $trapCount', style: label(QatColors.crimsonHot)),
        ],
        const SizedBox(width: 8),
        Expanded(
          child: Text(
            compact ? 'DRAG · SCROLL · TAP' : 'DRAG TO PAN · SCROLL TO ZOOM · TAP A NODE',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            textAlign: TextAlign.right,
            style: qatMono(size: textSize, color: QatColors.sandDim.withValues(alpha: 0.7), tracking: 0.55, height: 1.15),
          ),
        ),
      ],
    );
  }
}

class _FieldDossier extends StatelessWidget {
  const _FieldDossier({
    required this.compact,
    required this.node,
    required this.topology,
    required this.traps,
    required this.mesh,
    required this.evidence,
    required this.head,
    required this.asOfUs,
    required this.recordCount,
    required this.timeTravel,
  });

  final bool compact;
  final QatNode? node;
  final QatTopology topology;
  final List<QatTrap> traps;
  final QatMesh mesh;
  final QatEvidence evidence;
  final String head;
  final int asOfUs;
  final int recordCount;
  final bool timeTravel;

  @override
  Widget build(BuildContext context) {
    final QatNode? selected = node;
    final Color accent = selected == null ? QatColors.sandDim : (selected.isObserved ? QatColors.cyan : QatColors.crimson);
    return HudPanel(
      title: 'FIELD DOSSIER',
      arabic: 'ملف الميدان',
      dense: compact,
      accent: accent,
      trailing: HudTag(label: selected == null ? 'NO FOCUS' : 'FOCUS', tone: selected == null ? HudTone.muted : HudTone.cyan, dense: true),
      child: Expanded(
        child: SingleChildScrollView(
          key: const ValueKey<String>('dossier-scroll'),
          primary: false,
          padding: const EdgeInsets.only(right: 4, top: 1, bottom: 4),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              if (selected == null)
                const HudInlineEmpty(
                  text: 'No topology node is focused in this frame. Rewind to another checkout or return live.',
                  arabic: 'لا توجد عقدة محددة في هذا الإطار',
                )
              else
                _NodeBlock(node: selected, compact: compact),
              const SizedBox(height: 10),
              const HudRule(),
              const SizedBox(height: 8),
              _DossierHeading(title: 'DECEPTION TRAPS', arabic: 'الفخاخ', accent: QatColors.crimson, meta: '${traps.length}'),
              const SizedBox(height: 5),
              if (traps.isEmpty)
                const HudInlineEmpty(text: 'No traps reported in snapshot.traps. No deception asset is claiming activity in this frame.', arabic: 'لا توجد فخاخ مُبلَّغ عنها')
              else
                for (int index = 0; index < traps.length; index++) ...<Widget>[
                  _TrapEntry(trap: traps[index], compact: compact),
                  if (index < traps.length - 1) const HudRule(color: QatColors.hairlineSoft),
                ],
              const SizedBox(height: 10),
              const HudRule(),
              const SizedBox(height: 8),
              _DossierHeading(title: 'MESH HEALTH', arabic: 'صحة الشبكة', accent: QatColors.cyan, meta: 'BUS ${mesh.localBusSequence}'),
              const SizedBox(height: 5),
              if (mesh.endpoint.isNotEmpty) ...<Widget>[
                HudDatum(label: 'ENDPOINT', value: mesh.endpoint, labelWidth: 62),
                const SizedBox(height: 2),
              ],
              if (mesh.peers.isEmpty)
                const HudInlineEmpty(text: 'No mesh peers in this HUD snapshot. The HUD does not discover peers. `qat mesh serve` / `qat mesh join` perform one mTLS QUIC request on loopback; they are not a live mesh.', arabic: 'لا يوجد أقران في الشبكة')
              else
                for (final QatMeshPeer peer in mesh.peers) _MeshPeerEntry(peer: peer),
              const SizedBox(height: 10),
              const HudRule(),
              const SizedBox(height: 8),
              _DossierHeading(title: 'EVIDENCE HEAD', arabic: 'رأس الدليل', accent: QatColors.cyan, meta: timeTravel ? 'CHECKOUT' : 'LIVE'),
              const SizedBox(height: 5),
              Container(
                padding: const EdgeInsets.fromLTRB(8, 6, 8, 6),
                decoration: BoxDecoration(
                  color: QatColors.obsidian.withValues(alpha: 0.55),
                  border: Border.all(color: QatColors.hairline.withValues(alpha: 0.7)),
                ),
                child: Text(
                  head.isEmpty ? '(empty head)' : head,
                  style: qatMono(size: 9.2, color: head.isEmpty ? QatColors.muted : QatColors.sand, height: 1.45),
                ),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 6,
                runSpacing: 4,
                children: <Widget>[
                  HudTag(label: evidence.verified ? 'LEDGER VALID' : 'LEDGER FAULT', tone: evidence.verified ? HudTone.cyan : HudTone.crimson, dense: true),
                  HudTag(label: '$recordCount RECORDS', tone: HudTone.sand, dense: true),
                  if (evidence.issues.isNotEmpty) HudTag(label: '${evidence.issues.length} ISSUES', tone: HudTone.crimson, dense: true),
                ],
              ),
              const SizedBox(height: 5),
              HudDatum(label: 'AS OF', value: qatStampFromUs(asOfUs), labelWidth: 60),
              if (evidence.issues.isNotEmpty) ...<Widget>[
                const SizedBox(height: 4),
                for (final String issue in evidence.issues.take(3))
                  Text('! $issue', style: qatMono(size: 9.0, color: QatColors.crimsonHot, height: 1.4)),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _NodeBlock extends StatelessWidget {
  const _NodeBlock({required this.node, required this.compact});

  final QatNode node;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final bool observed = node.isObserved;
    final Color evidenceColor = observed ? QatColors.cyan : QatColors.crimsonHot;
    final List<MapEntry<String, dynamic>> attributes = node.attributes.entries.toList(growable: false);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Wrap(
          spacing: 6,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: <Widget>[
            HudTag(label: node.kindLabel, tone: HudTone.sand, dense: true),
            HudTag(
              key: const ValueKey<String>('node-evidence-tag'),
              label: node.evidenceLabel,
              tone: observed ? HudTone.cyan : HudTone.crimson,
              dense: true,
            ),
          ],
        ),
        const SizedBox(height: 6),
        Text(
          node.title,
          maxLines: 3,
          overflow: TextOverflow.ellipsis,
          style: qatText(size: compact ? 14 : 16, color: QatColors.bone, weight: FontWeight.w600, tracking: 0.6, height: 1.22),
        ),
        const SizedBox(height: 3),
        Text('NODE ${node.handle}', style: qatMono(size: 8.8, color: QatColors.sandDim, tracking: 0.8)),
        const SizedBox(height: 6),
        HudDatum(label: 'SEQUENCE', value: '#${node.sequence.toString().padLeft(3, '0')}', labelWidth: 68),
        HudDatum(label: 'CREATED', value: qatStampUtc(node.createdUtc), labelWidth: 68),
        HudDatum(label: 'PARENTS', value: node.parents.isEmpty ? '—' : node.parents.map((String parent) => qatShorten(parent, 12)).join(', '), labelWidth: 68),
        if (node.sha256.isNotEmpty) HudDatum(label: 'SHA-256', value: node.sha256, labelWidth: 68, valueColor: QatColors.sand),
        if (node.blake3.isNotEmpty) HudDatum(label: 'BLAKE3', value: node.blake3, labelWidth: 68, valueColor: QatColors.sand),
        if (attributes.isNotEmpty) ...<Widget>[
          const SizedBox(height: 6),
          Container(height: 1, color: QatColors.hairlineSoft),
          const SizedBox(height: 5),
          Row(
            children: <Widget>[
              Container(width: 2, height: 9, color: evidenceColor.withValues(alpha: 0.8)),
              const SizedBox(width: 5),
              Expanded(child: Text('ATTRIBUTES', maxLines: 1, overflow: TextOverflow.ellipsis, style: qatMono(size: 8.4, color: QatColors.sandDim, tracking: 1.0, weight: FontWeight.w600))),
              Text('${attributes.length}', style: qatMono(size: 8.2, color: QatColors.sandDim)),
            ],
          ),
          const SizedBox(height: 3),
          for (final MapEntry<String, dynamic> entry in attributes.take(8))
            HudDatum(label: entry.key, value: _attributeText(entry.value), labelWidth: 68, mono: true, valueColor: QatColors.sand),
          if (attributes.length > 8)
            Padding(
              padding: const EdgeInsets.only(top: 3),
              child: Text('+ ${attributes.length - 8} MORE ATTRIBUTES', style: qatMono(size: 8.4, color: QatColors.sandDim, tracking: 0.7)),
            ),
        ],
      ],
    );
  }

  static String _attributeText(dynamic value) {
    if (value == null) return '—';
    if (value is String) return value;
    if (value is num || value is bool) return value.toString();
    try {
      return jsonEncode(value);
    } catch (_) {
      return value.toString();
    }
  }
}

class _DossierHeading extends StatelessWidget {
  const _DossierHeading({required this.title, required this.arabic, required this.accent, this.meta});

  final String title;
  final String arabic;
  final Color accent;
  final String? meta;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: <Widget>[
        Container(width: 3, height: 11, color: accent),
        const SizedBox(width: 6),
        Expanded(
          child: Row(
            children: <Widget>[
              Flexible(
                child: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis, style: qatText(size: 10.2, color: QatColors.bone, weight: FontWeight.w600, tracking: 1.05)),
              ),
              const SizedBox(width: 6),
              Flexible(
                child: Text(arabic, maxLines: 1, overflow: TextOverflow.ellipsis, textDirection: TextDirection.rtl, style: qatArabic(size: 10.2, color: QatColors.sandDim, height: 1.15)),
              ),
            ],
          ),
        ),
        if (meta != null) ...<Widget>[
          const SizedBox(width: 6),
          Text(meta!, style: qatMono(size: 8.2, color: QatColors.sandDim, tracking: 0.7, weight: FontWeight.w600)),
        ],
      ],
    );
  }
}

Color _severityColor(String severity) {
  return switch (severity.trim().toLowerCase()) {
    'critical' || 'high' || 'severe' => QatColors.crimsonHot,
    'medium' || 'moderate' || 'warn' || 'warning' => QatColors.amber,
    'low' || 'info' => QatColors.cyan,
    _ => QatColors.sandDim,
  };
}

class _TrapEntry extends StatelessWidget {
  const _TrapEntry({required this.trap, required this.compact});

  final QatTrap trap;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final Color color = _severityColor(trap.severity);
    return Padding(
      padding: EdgeInsets.symmetric(vertical: compact ? 4.5 : 6),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Padding(
                padding: const EdgeInsets.only(top: 3.5),
                child: Container(width: 6, height: 6, decoration: BoxDecoration(color: color, shape: BoxShape.circle, boxShadow: <BoxShadow>[BoxShadow(color: color.withValues(alpha: 0.5), blurRadius: 4)])),
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  trap.headline,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: qatText(size: compact ? 11.2 : 12, color: QatColors.bone, weight: FontWeight.w600, tracking: 0.35, height: 1.25),
                ),
              ),
              const SizedBox(width: 6),
              Text(trap.severityLabel, style: qatMono(size: 7.8, color: color, weight: FontWeight.w700, tracking: 0.65)),
            ],
          ),
          if (trap.path.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(left: 12, top: 2),
              child: Text(trap.path, style: qatMono(size: 9.0, color: QatColors.sandDim, height: 1.35)),
            ),
          Padding(
            padding: const EdgeInsets.only(left: 12, top: 4),
            child: Wrap(
              spacing: 6,
              runSpacing: 3,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: <Widget>[
                if (trap.verdict.isNotEmpty) HudTag(label: trap.verdict.toUpperCase(), tone: color == QatColors.sandDim ? HudTone.sand : HudTone.crimson, dense: true),
                if (trap.qname.isNotEmpty) Text('qname ${qatShorten(trap.qname, 14)}', style: qatMono(size: 8.3, color: QatColors.sandDim, height: 1.3)),
                if (trap.token.isNotEmpty) Text('tok ${qatShorten(trap.token, 12)}', style: qatMono(size: 8.3, color: QatColors.sandDim, height: 1.3)),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.only(left: 12, top: 2),
            child: Text(qatStampFromUs(trap.timestampUs), style: qatMono(size: 8.2, color: QatColors.sandDim.withValues(alpha: 0.75), height: 1.3)),
          ),
        ],
      ),
    );
  }
}

class _MeshPeerEntry extends StatelessWidget {
  const _MeshPeerEntry({required this.peer});

  final QatMeshPeer peer;

  @override
  Widget build(BuildContext context) {
    final Color color = peer.healthy ? QatColors.cyan : QatColors.amber;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Container(width: 6, height: 6, decoration: BoxDecoration(color: color, shape: BoxShape.circle)),
          ),
          const SizedBox(width: 6),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Expanded(child: Text(peer.name.isEmpty ? peer.address : peer.name, maxLines: 1, overflow: TextOverflow.ellipsis, style: qatText(size: 11, color: QatColors.bone, weight: FontWeight.w600, tracking: 0.4))),
                    if (peer.rttMs != null) Text('${peer.rttMs!.toStringAsFixed(1)} ms', style: qatMono(size: 8.4, color: QatColors.sandDim)),
                  ],
                ),
                const SizedBox(height: 1),
                Text(
                  '${peer.address}${peer.status.isEmpty ? '' : ' · ${peer.status.toUpperCase()}'}',
                  style: qatMono(size: 8.6, color: QatColors.sandDim, height: 1.35),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _TimelineDock extends StatelessWidget {
  const _TimelineDock({
    required this.compact,
    required this.rows,
    required this.selectedIndex,
    required this.timeTravel,
    required this.error,
    required this.info,
    required this.busy,
    required this.onSelect,
    required this.onLive,
  });

  final bool compact;
  final List<QatTimelineRecord> rows;
  final int selectedIndex;
  final bool timeTravel;
  final String error;
  final String info;
  final bool busy;
  final ValueChanged<int> onSelect;
  final VoidCallback onLive;

  @override
  Widget build(BuildContext context) {
    return HudPanel(
      title: 'TIME-TRAVEL SCRUBBER',
      arabic: 'شريط الزمن',
      code: 'CHRONO',
      dense: compact,
      accent: timeTravel ? QatColors.amber : QatColors.cyan,
      trailing: HudTag(
        key: const ValueKey<String>('scrubber-state-tag'),
        label: timeTravel ? 'CHECKOUT' : 'LIVE HEAD',
        tone: timeTravel ? HudTone.amber : HudTone.cyan,
        dense: true,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          SizedBox(
            height: compact ? 24 : 26,
            child: Row(
              children: <Widget>[
                Expanded(
                  child: Tooltip(
                    message: info,
                    child: Text(
                      info,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: qatMono(
                        size: compact ? 8.8 : 9.4,
                        color: error.isNotEmpty ? QatColors.crimsonHot : (timeTravel ? QatColors.amber : QatColors.sand),
                        weight: FontWeight.w600,
                        tracking: 0.5,
                        height: 1.2,
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                HudButton(
                  key: const ValueKey<String>('topology-live'),
                  label: 'LIVE',
                  leading: '◉',
                  variant: HudButtonVariant.primary,
                  height: compact ? 24 : 26,
                  busy: busy,
                  busyLabel: 'SYNC…',
                  onTap: busy ? null : onLive,
                ),
              ],
            ),
          ),
          SizedBox(height: compact ? 2 : 2),
          Expanded(
            child: _TimelineTrack(
              key: const ValueKey<String>('topology-scrubber'),
              rows: rows,
              selectedIndex: selectedIndex,
              enabled: !busy && rows.isNotEmpty,
              compact: compact,
              onSelect: onSelect,
            ),
          ),
        ],
      ),
    );
  }
}

class _TimelineTrack extends StatefulWidget {
  const _TimelineTrack({
    super.key,
    required this.rows,
    required this.selectedIndex,
    required this.enabled,
    required this.compact,
    required this.onSelect,
  });

  final List<QatTimelineRecord> rows;
  final int selectedIndex;
  final bool enabled;
  final bool compact;
  final ValueChanged<int> onSelect;

  @override
  State<_TimelineTrack> createState() => _TimelineTrackState();
}

class _TimelineTrackState extends State<_TimelineTrack> {
  int? _dragIndex;

  final double _leftPad = 5;
  final double _rightPad = 5;

  int _indexAt(double dx, double width) {
    final int count = widget.rows.length;
    if (count <= 0) return 0;
    final double usable = math.max(1.0, width - _leftPad - _rightPad);
    final double t = ((dx - _leftPad) / usable).clamp(0.0, 1.0).toDouble();
    return (t * count).round().clamp(0, count).toInt();
  }

  void _preview(double dx, double width) {
    if (!widget.enabled) return;
    final int next = _indexAt(dx, width);
    if (next != _dragIndex) setState(() => _dragIndex = next);
  }

  void _commit(int index) {
    setState(() => _dragIndex = null);
    if (!widget.enabled) return;
    widget.onSelect(index.clamp(0, widget.rows.length).toInt());
  }

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final double width = constraints.maxWidth;
        final int shown = (_dragIndex ?? widget.selectedIndex).clamp(0, widget.rows.length).toInt();
        return Semantics(
          label: 'Timeline scrubber',
          value: widget.rows.isEmpty ? 'No ledger records' : '$shown of ${widget.rows.length}',
          enabled: widget.enabled,
          child: GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTapUp: widget.enabled ? (TapUpDetails details) => _commit(_indexAt(details.localPosition.dx, width)) : null,
            onHorizontalDragStart: widget.enabled
                ? (DragStartDetails details) {
                    _preview(details.localPosition.dx, width);
                  }
                : null,
            onHorizontalDragUpdate: widget.enabled
                ? (DragUpdateDetails details) {
                    _preview(details.localPosition.dx, width);
                  }
                : null,
            onHorizontalDragEnd: widget.enabled
                ? (DragEndDetails details) {
                    _commit(_dragIndex ?? shown);
                  }
                : null,
            onHorizontalDragCancel: () => setState(() => _dragIndex = null),
            child: CustomPaint(
              painter: _TimelineTrackPainter(
                rows: widget.rows,
                selectedIndex: shown,
                dragging: _dragIndex != null,
                enabled: widget.enabled,
                compact: widget.compact,
                leftPad: _leftPad,
                rightPad: _rightPad,
              ),
              child: const SizedBox(width: double.infinity, height: double.infinity),
            ),
          ),
        );
      },
    );
  }
}

class _TimelineTrackPainter extends CustomPainter {
  const _TimelineTrackPainter({
    required this.rows,
    required this.selectedIndex,
    required this.dragging,
    required this.enabled,
    required this.compact,
    required this.leftPad,
    required this.rightPad,
  });

  final List<QatTimelineRecord> rows;
  final int selectedIndex;
  final bool dragging;
  final bool enabled;
  final bool compact;
  final double leftPad;
  final double rightPad;

  @override
  void paint(Canvas canvas, Size size) {
    final int count = rows.length;
    final double usable = math.max(1.0, size.width - leftPad - rightPad);
    final double trackY = compact ? 13.0 : 15.0;
    final double baseY = size.height - (compact ? 10.0 : 11.5);

    // Baseline.
    final Paint baseline = Paint()
      ..strokeWidth = 1
      ..color = QatColors.hairline.withValues(alpha: 0.9);
    canvas.drawLine(Offset(leftPad, trackY), Offset(size.width - rightPad, trackY), baseline);
    for (double x = leftPad; x <= size.width - rightPad; x += 22) {
      canvas.drawLine(Offset(x, trackY + 4), Offset(x, trackY + 6), Paint()..strokeWidth = 1..color = QatColors.sand.withValues(alpha: 0.18));
    }

    if (count == 0) {
      _text(canvas, 'NO LEDGER RECORDS TO SCRUB', Offset(size.width / 2, trackY - 1), QatColors.sandDim, 8.6, anchorMode: _TimelineTextAnchor.center);
      _text(canvas, 'GENESIS', Offset(leftPad, baseY), QatColors.sandDim.withValues(alpha: 0.7), 7.2, anchorMode: _TimelineTextAnchor.bottomLeft);
      _text(canvas, 'HEAD', Offset(size.width - rightPad, baseY), QatColors.sandDim.withValues(alpha: 0.7), 7.2, anchorMode: _TimelineTextAnchor.bottomRight);
      return;
    }

    final double step = usable / count;

    // The traversed segment up to the selected frame.
    final double selectedX = leftPad + step * selectedIndex.clamp(0, count);
    canvas.drawLine(
      Offset(leftPad, trackY),
      Offset(selectedX, trackY),
      Paint()
        ..strokeWidth = 1.4
        ..shader = LinearGradient(
          colors: <Color>[QatColors.cyan.withValues(alpha: 0.22), QatColors.cyan.withValues(alpha: enabled ? 0.85 : 0.3)],
        ).createShader(Rect.fromLTRB(leftPad, trackY - 1, math.max(selectedX, leftPad + 1), trackY + 1)),
    );

    // A tick per ledger record; the extra terminal position is the live head.
    for (int index = 0; index <= count; index++) {
      final double x = leftPad + step * index;
      if (index == count) {
        final bool live = selectedIndex == count;
        final Path diamond = Path()
          ..moveTo(x, trackY - 5)
          ..lineTo(x + 5, trackY)
          ..lineTo(x, trackY + 5)
          ..lineTo(x - 5, trackY)
          ..close();
        canvas.drawPath(diamond, Paint()..color = live ? QatColors.cyan.withValues(alpha: 0.22) : QatColors.obsidian);
        canvas.drawPath(
          diamond,
          Paint()
            ..style = PaintingStyle.stroke
            ..strokeWidth = 1.1
            ..color = live ? QatColors.cyan : QatColors.sand.withValues(alpha: 0.65),
        );
        if (live) {
          canvas.drawCircle(Offset(x, trackY), 9, Paint()..color = QatColors.cyan.withValues(alpha: 0.2)..maskFilter = const MaskFilter.blur(BlurStyle.normal, 7));
        }
        continue;
      }
      final QatTimelineRecord row = rows[index];
      final Color color = row.isObserved ? QatColors.cyan : QatColors.crimsonHot;
      final bool selected = index == selectedIndex;
      final double height = selected ? 7.5 : (index % 5 == 0 ? 5.5 : 3.5);
      canvas.drawLine(
        Offset(x, trackY - height),
        Offset(x, trackY + height),
        Paint()
          ..strokeWidth = selected ? 1.8 : 1.1
          ..color = color.withValues(alpha: selected ? 1.0 : (enabled ? 0.62 : 0.3)),
      );
      if (selected) {
        canvas.drawCircle(Offset(x, trackY), 6.5, Paint()..color = color.withValues(alpha: 0.26)..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5));
      }
    }

    // Selected knob.
    final bool live = selectedIndex >= count;
    final Color knobColor = live ? QatColors.cyan : (rows[selectedIndex].isObserved ? QatColors.cyan : QatColors.crimsonHot);
    canvas.drawLine(
      Offset(selectedX, trackY - 8),
      Offset(selectedX, trackY + 8),
      Paint()
        ..strokeWidth = dragging ? 2.0 : 1.5
        ..color = knobColor,
    );
    final Path knob = Path()
      ..moveTo(selectedX, trackY - 5.5)
      ..lineTo(selectedX + 5.5, trackY)
      ..lineTo(selectedX, trackY + 5.5)
      ..lineTo(selectedX - 5.5, trackY)
      ..close();
    canvas.drawPath(knob, Paint()..color = knobColor);
    canvas.drawPath(knob, Paint()..style = PaintingStyle.stroke..strokeWidth = 1.1..color = QatColors.bone.withValues(alpha: 0.85));

    // Selected frame caption above the knob, clamped to the rail.
    final String caption = live
        ? 'LIVE / HEAD'
        : (dragging ? 'SCRUB #${rows[selectedIndex].sequence.toString().padLeft(3, '0')}' : 'FRAME #${rows[selectedIndex].sequence.toString().padLeft(3, '0')}');
    final TextPainter painter = TextPainter(
      text: TextSpan(text: caption, style: qatMono(size: compact ? 7.4 : 7.9, color: live ? QatColors.cyan : QatColors.amber, weight: FontWeight.w600, tracking: 0.65, height: 1.0)),
      textDirection: TextDirection.ltr,
      maxLines: 1,
    )..layout();
    final double labelX = (selectedX - painter.width / 2).clamp(leftPad, math.max(leftPad, size.width - rightPad - painter.width)).toDouble();
    painter.paint(canvas, Offset(labelX, 0));

    _text(canvas, 'GENESIS · ${rows.first.sequence.toString().padLeft(2, '0')}', Offset(leftPad, baseY), QatColors.sandDim.withValues(alpha: 0.82), compact ? 7.0 : 7.5, anchorMode: _TimelineTextAnchor.bottomLeft);
    _text(canvas, 'NOW · ${rows.last.sequence.toString().padLeft(2, '0')}', Offset(size.width - rightPad, baseY), QatColors.sandDim.withValues(alpha: 0.82), compact ? 7.0 : 7.5, anchorMode: _TimelineTextAnchor.bottomRight);
  }

  void _text(
    Canvas canvas,
    String text,
    Offset anchor,
    Color color,
    double fontSize, {
    required _TimelineTextAnchor anchorMode,
  }) {
    final TextPainter painter = TextPainter(
      text: TextSpan(
        text: text,
        style: qatMono(size: fontSize, color: color, weight: FontWeight.w600, tracking: 0.55, height: 1.0),
      ),
      textDirection: TextDirection.ltr,
      maxLines: 1,
    )..layout();
    final Offset topLeft = switch (anchorMode) {
      _TimelineTextAnchor.bottomLeft => Offset(anchor.dx, anchor.dy - painter.height),
      _TimelineTextAnchor.bottomRight => Offset(anchor.dx - painter.width, anchor.dy - painter.height),
      _TimelineTextAnchor.center => Offset(anchor.dx - painter.width / 2, anchor.dy - painter.height / 2),
    };
    painter.paint(canvas, topLeft);
  }

  @override
  bool shouldRepaint(covariant _TimelineTrackPainter oldDelegate) =>
      oldDelegate.rows != rows ||
      oldDelegate.selectedIndex != selectedIndex ||
      oldDelegate.dragging != dragging ||
      oldDelegate.enabled != enabled ||
      oldDelegate.compact != compact;
}

enum _TimelineTextAnchor { bottomLeft, bottomRight, center }
