import 'dart:async';
import 'dart:math' as math;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/model/qat_diff.dart';
import 'package:qat/src/model/qat_graph_layout.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/state/qat_controller.dart';
import 'package:qat/src/theme/qat_tokens.dart';
import 'package:qat/src/widgets/hud_code.dart';
import 'package:qat/src/widgets/hud_gauges.dart';
import 'package:qat/src/widgets/hud_primitives.dart';
import 'package:qat/src/widgets/view_header.dart';

class WorkbenchView extends StatefulWidget {
  const WorkbenchView({super.key, required this.controller, required this.compact, this.motion = true});

  final QatController controller;
  final bool compact;
  final bool motion;

  @override
  State<WorkbenchView> createState() => _WorkbenchViewState();
}

class _WorkbenchViewState extends State<WorkbenchView> {
  late final TextEditingController _path;
  final FocusNode _focus = FocusNode();

  @override
  void initState() {
    super.initState();
    _path = TextEditingController(text: widget.controller.snapshot?.workbench?.path ?? '');
  }

  @override
  void dispose() {
    _path.dispose();
    _focus.dispose();
    super.dispose();
  }

  void _analyze() {
    if (widget.controller.busyAnalyze) return;
    unawaited(widget.controller.analyzePath(_path.text));
  }

  @override
  Widget build(BuildContext context) {
    final QatController controller = widget.controller;
    final bool compact = widget.compact;
    final QatWorkbench? bench = controller.snapshot?.workbench;
    final String notice = controller.analyzeNotice;
    final bool noticeError = controller.analyzeNoticeError;
    final bool showNoticeStrip = bench != null && noticeError && notice.isNotEmpty;
    final double gap = compact ? 8 : 10;

    final String stateLabel;
    final HudTone stateTone;
    if (controller.busyAnalyze) {
      stateLabel = 'ANALYZING';
      stateTone = HudTone.amber;
    } else if (noticeError) {
      stateLabel = 'ANALYZE FAULT';
      stateTone = HudTone.crimson;
    } else if (bench == null) {
      stateLabel = 'FORGE IDLE';
      stateTone = HudTone.sand;
    } else {
      stateLabel = bench.analysisStatus.isEmpty ? 'ARTIFACT LOADED' : bench.analysisStatus.toUpperCase();
      stateTone = HudTone.cyan;
    }

    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            SizedBox(
              height: compact ? 54 : 72,
              child: QatViewHeader(
                index: '03',
                overline: 'BINARY & FORGE WORKBENCH · ZWORD',
                title: 'BINARY & FORGE',
                arabic: 'مختبر الثنائيات والتزوير',
                compact: compact,
                trailing: <Widget>[
                  Tooltip(
                    message: notice.isNotEmpty ? notice : 'Workbench status from snapshot.workbench',
                    child: HudTag(
                      key: const ValueKey<String>('workbench-state-tag'),
                      label: stateLabel,
                      tone: stateTone,
                      dense: compact,
                    ),
                  ),
                ],
              ),
            ),
            SizedBox(height: gap),
            SizedBox(
              height: compact ? 44 : 50,
              child: _AnalyzeBar(
                compact: compact,
                path: _path,
                focusNode: _focus,
                busy: controller.busyAnalyze,
                onSubmit: _analyze,
              ),
            ),
            SizedBox(height: gap),
            if (showNoticeStrip) ...<Widget>[
              SizedBox(
                height: compact ? 30 : 34,
                child: HudNotice(text: notice, isError: true, dense: true),
              ),
              SizedBox(height: gap),
            ],
            if (bench != null) ...<Widget>[
              SizedBox(
                height: compact ? 34 : 40,
                child: _ArtifactStrip(bench: bench, compact: compact),
              ),
              SizedBox(height: gap),
            ],
            Expanded(
              child: bench == null
                  ? _WorkbenchEmpty(compact: compact, notice: notice, noticeError: noticeError)
                  : _WorkbenchBody(bench: bench, compact: compact),
            ),
          ],
        );
      },
    );
  }
}

class _AnalyzeBar extends StatelessWidget {
  const _AnalyzeBar({
    required this.compact,
    required this.path,
    required this.focusNode,
    required this.busy,
    required this.onSubmit,
  });

  final bool compact;
  final TextEditingController path;
  final FocusNode focusNode;
  final bool busy;
  final VoidCallback onSubmit;

  @override
  Widget build(BuildContext context) {
    return CustomPaint(
      painter: const _AnalyzeBarPainter(),
      child: Padding(
        padding: EdgeInsets.symmetric(horizontal: compact ? 9 : 12),
        child: Row(
          children: <Widget>[
            Text('PATH', style: qatMono(size: 8.6, color: QatColors.cyan, weight: FontWeight.w700, tracking: 1.3, height: 1.2)),
            const SizedBox(width: 7),
            Text('❯', style: qatMono(size: 11, color: QatColors.crimsonHot, weight: FontWeight.w700, height: 1.2)),
            const SizedBox(width: 6),
            Expanded(
              child: TextField(
                key: const ValueKey<String>('analyze-path-input'),
                controller: path,
                focusNode: focusNode,
                style: qatMono(size: compact ? 11.2 : 12.0, color: QatColors.bone, height: 1.3),
                cursorColor: QatColors.cyan,
                cursorWidth: 1.4,
                autocorrect: false,
                enableSuggestions: false,
                textInputAction: TextInputAction.go,
                onSubmitted: (_) => onSubmit(),
                decoration: InputDecoration(
                  isDense: true,
                  isCollapsed: true,
                  border: InputBorder.none,
                  enabledBorder: InputBorder.none,
                  focusedBorder: InputBorder.none,
                  contentPadding: const EdgeInsets.symmetric(vertical: 10),
                  hintText: compact ? 'مسار التحليل · C:\\path\\to\\artifact.exe' : 'Analysis path / مسار التحليل — C:\\path\\to\\artifact.exe',
                  hintStyle: qatMono(size: compact ? 10.2 : 11.0, color: QatColors.sandDim.withValues(alpha: 0.66), height: 1.3),
                  hintMaxLines: 1,
                ),
              ),
            ),
            const SizedBox(width: 8),
            Text('ZWORD', style: qatMono(size: 7.8, color: QatColors.sandDim, tracking: 0.9, height: 1.2)),
            const SizedBox(width: 8),
            HudButton(
              key: const ValueKey<String>('analyze-button'),
              label: compact ? 'RUN ZWORD' : 'RUN ZWORD / ANALYZE',
              arabic: 'تحليل',
              leading: '▸',
              variant: HudButtonVariant.primary,
              height: compact ? 30 : 34,
              busy: busy,
              busyLabel: 'ANALYZING…',
              onTap: busy ? null : onSubmit,
            ),
          ],
        ),
      ),
    );
  }
}

class _AnalyzeBarPainter extends CustomPainter {
  const _AnalyzeBarPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final Path path = qatChamferPath(rect, 9);
    canvas.drawPath(path, Paint()..color = QatColors.obsidian.withValues(alpha: 0.72));
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = QatColors.cyan.withValues(alpha: 0.3),
    );
    canvas.drawRect(Rect.fromLTWH(0.8, 9, 2, size.height - 18), Paint()..color = QatColors.cyan.withValues(alpha: 0.85));
    canvas.drawLine(Offset(12, 0.7), Offset(72, 0.7), Paint()..strokeWidth = 1.4..color = QatColors.cyan.withValues(alpha: 0.7));
    canvas.drawLine(Offset(size.width - 42, size.height - 0.7), Offset(size.width - 15, size.height - 0.7), Paint()..strokeWidth = 1.2..color = QatColors.sand.withValues(alpha: 0.38));
  }

  @override
  bool shouldRepaint(covariant _AnalyzeBarPainter oldDelegate) => false;
}

class _ArtifactStrip extends StatelessWidget {
  const _ArtifactStrip({required this.bench, required this.compact});

  final QatWorkbench bench;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final List<Widget> tags = <Widget>[
      if (bench.kind.isNotEmpty) HudTag(label: bench.kind.toUpperCase(), tone: HudTone.sand, dense: true),
      if (bench.architecture.isNotEmpty) HudTag(label: bench.architecture.toUpperCase(), tone: HudTone.sand, dense: true),
      if (bench.size > 0) HudTag(label: qatBytesLabel(bench.size), tone: HudTone.sand, dense: true),
      if (bench.sha256.isNotEmpty)
        Tooltip(message: bench.sha256, child: HudTag(label: 'SHA ${qatShorten(bench.sha256, 10)}', tone: HudTone.cyan, dense: true)),
      if (bench.entry.isNotEmpty) HudTag(label: 'ENTRY ${bench.entry}', tone: HudTone.sand, dense: true),
      if (bench.analysisStatus.isNotEmpty) HudTag(label: bench.analysisStatus.toUpperCase(), tone: HudTone.cyan, dense: true),
      if (bench.function.isNotEmpty)
        Tooltip(
          message: bench.functionAddress.isEmpty ? bench.function : '${bench.function} @ ${bench.functionAddress}',
          child: HudTag(label: bench.function, tone: HudTone.sand, dense: true),
        ),
    ];
    return CustomPaint(
      key: const ValueKey<String>('workbench-artifact-strip'),
      painter: const _ArtifactStripPainter(),
      child: Padding(
        padding: EdgeInsets.symmetric(horizontal: compact ? 9 : 12, vertical: 3),
        child: Row(
          children: <Widget>[
            SizedBox(
              width: compact ? 16 : 19,
              height: compact ? 16 : 19,
              child: const CustomPaint(painter: _ArtifactGlyphPainter()),
            ),
            SizedBox(width: compact ? 6 : 8),
            Flexible(
              flex: 3,
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    bench.name.isEmpty ? 'UNNAMED ARTIFACT' : bench.name,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: qatText(size: compact ? 11 : 12.2, color: QatColors.bone, weight: FontWeight.w600, tracking: 0.5, height: 1.15),
                  ),
                  Text(
                    bench.path.isEmpty ? '—' : bench.path,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: qatMono(size: compact ? 8.0 : 8.6, color: QatColors.sandDim, height: 1.2),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              flex: 4,
              child: SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                reverse: true,
                primary: false,
                child: Row(
                  children: <Widget>[
                    for (int index = 0; index < tags.length; index++) ...<Widget>[
                      if (index > 0) const SizedBox(width: 5),
                      tags[index],
                    ],
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ArtifactStripPainter extends CustomPainter {
  const _ArtifactStripPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final Path path = qatChamferPath(rect, 7);
    canvas.drawPath(path, Paint()..color = QatColors.basalt.withValues(alpha: 0.62));
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = QatColors.hairline.withValues(alpha: 0.8),
    );
    canvas.drawRect(Rect.fromLTWH(0.7, 7, 1.6, size.height - 14), Paint()..color = QatColors.crimson.withValues(alpha: 0.8));
  }

  @override
  bool shouldRepaint(covariant _ArtifactStripPainter oldDelegate) => false;
}

class _ArtifactGlyphPainter extends CustomPainter {
  const _ArtifactGlyphPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(1);
    final Path path = Path()
      ..moveTo(rect.left, rect.top)
      ..lineTo(rect.right - rect.width * 0.28, rect.top)
      ..lineTo(rect.right, rect.top + rect.height * 0.28)
      ..lineTo(rect.right, rect.bottom)
      ..lineTo(rect.left, rect.bottom)
      ..close();
    canvas.drawPath(path, Paint()..color = QatColors.cyan.withValues(alpha: 0.1));
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = QatColors.cyan.withValues(alpha: 0.8),
    );
    final Paint tick = Paint()
      ..strokeWidth = 1.2
      ..color = QatColors.cyan.withValues(alpha: 0.65);
    for (int index = 0; index < 3; index++) {
      final double y = rect.top + rect.height * (0.46 + index * 0.17);
      canvas.drawLine(Offset(rect.left + 3, y), Offset(rect.right - 4, y), tick);
    }
  }

  @override
  bool shouldRepaint(covariant _ArtifactGlyphPainter oldDelegate) => false;
}

class _WorkbenchEmpty extends StatelessWidget {
  const _WorkbenchEmpty({required this.compact, required this.notice, required this.noticeError});

  final bool compact;
  final String notice;
  final bool noticeError;

  @override
  Widget build(BuildContext context) {
    return HudPanel(
      title: 'FORGE TABLE',
      arabic: 'طاولة التحليل',
      code: 'ZWORD',
      dense: compact,
      accent: QatColors.cyan,
      trailing: HudTag(label: 'NO ARTIFACT', tone: HudTone.sand, dense: true),
      child: Expanded(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Expanded(
              child: HudEmptyState(
                title: 'NO ARTIFACT ON THE FORGE TABLE',
                arabic: 'لا يوجد أثر على طاولة التحليل',
                overline: 'WORKBENCH · STANDBY',
                detail: 'Paste a local binary path above and run ZWORD. Typed-C, CFG, fuzz telemetry and the patch diff will populate these panes when the analyzer returns them.',
                accent: QatColors.cyan,
                compact: compact,
              ),
            ),
            if (notice.isNotEmpty) ...<Widget>[
              const SizedBox(height: 6),
              HudNotice(text: notice, isError: noticeError, dense: true),
            ],
          ],
        ),
      ),
    );
  }
}

class _WorkbenchBody extends StatelessWidget {
  const _WorkbenchBody({required this.bench, required this.compact});

  final QatWorkbench bench;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final double gap = compact ? 8 : 10;
        final double available = math.max(0.0, constraints.maxHeight - gap);
        final double rowA = available * (compact ? 0.55 : 0.56);
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            SizedBox(
              height: rowA,
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(flex: 3, child: _HexPanel(bench: bench, compact: compact)),
                  SizedBox(width: gap),
                  Expanded(flex: 4, child: _PseudoPanel(bench: bench, compact: compact)),
                  SizedBox(width: gap),
                  Expanded(flex: 3, child: _CfgPanel(bench: bench, compact: compact)),
                ],
              ),
            ),
            SizedBox(height: gap),
            Expanded(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(flex: 3, child: _FuzzPanel(bench: bench, compact: compact)),
                  SizedBox(width: gap),
                  Expanded(flex: 7, child: _PatchPanel(bench: bench, compact: compact)),
                ],
              ),
            ),
          ],
        );
      },
    );
  }
}

class _HexPanel extends StatelessWidget {
  const _HexPanel({required this.bench, required this.compact});

  final QatWorkbench bench;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final int rows = bench.hexLines.length;
    return HudPanel(
      title: compact ? 'HEX' : 'HEX WINDOW',
      arabic: 'البايتات',
      dense: compact,
      accent: QatColors.cyan,
      trailing: HudTag(label: rows > 0 ? '$rows ROWS' : 'EMPTY', tone: rows > 0 ? HudTone.cyan : HudTone.muted, dense: true),
      child: Expanded(child: QatHexView(lines: bench.hexLines)),
    );
  }
}

class _PseudoPanel extends StatelessWidget {
  const _PseudoPanel({required this.bench, required this.compact});

  final QatWorkbench bench;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final String raw = bench.pseudocode.replaceAll('\r\n', '\n').replaceAll('\r', '\n');
    final int lines = raw.trim().isEmpty ? 0 : raw.split('\n').where((String line) => line.isNotEmpty).length;
    return HudPanel(
      title: 'TYPED-C',
      arabic: 'تفكيك C',
      code: 'ZWORD',
      dense: compact,
      accent: QatColors.amber,
      trailing: HudTag(label: lines > 0 ? '$lines LINES' : 'EMPTY', tone: lines > 0 ? HudTone.amber : HudTone.muted, dense: true),
      child: Expanded(child: QatCView(source: bench.pseudocode)),
    );
  }
}

class _CfgPanel extends StatefulWidget {
  const _CfgPanel({required this.bench, required this.compact});

  final QatWorkbench bench;
  final bool compact;

  @override
  State<_CfgPanel> createState() => _CfgPanelState();
}

class _CfgPanelState extends State<_CfgPanel> {
  bool _calls = false;

  @override
  void initState() {
    super.initState();
    _calls = widget.bench.cfgBlocks.isEmpty && !widget.bench.callGraph.isEmpty;
  }

  @override
  void didUpdateWidget(covariant _CfgPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.bench.sha256 != widget.bench.sha256) {
      _calls = widget.bench.cfgBlocks.isEmpty && !widget.bench.callGraph.isEmpty;
    }
  }

  @override
  Widget build(BuildContext context) {
    final QatWorkbench bench = widget.bench;
    final bool compact = widget.compact;
    final bool hasBlocks = bench.cfgBlocks.isNotEmpty;
    final bool hasCalls = !bench.callGraph.isEmpty;
    final bool effectiveCalls = hasCalls && (!hasBlocks || _calls);
    final bool hasData = effectiveCalls ? hasCalls : hasBlocks;
    return HudPanel(
      title: compact ? 'CFG' : 'CONTROL FLOW',
      arabic: 'مخطط التحكم',
      dense: compact,
      accent: QatColors.crimson,
      child: Expanded(
        child: Stack(
          fit: StackFit.expand,
          children: <Widget>[
            Padding(
              padding: const EdgeInsets.only(top: 23),
              child: hasData
                  ? CustomPaint(
                      painter: _LayeredGraphPainter(
                        blocks: bench.cfgBlocks,
                        callGraph: bench.callGraph,
                        callsMode: effectiveCalls,
                      ),
                    )
                  : HudEmptyState(
                      title: effectiveCalls ? 'NO CALL GRAPH' : 'NO CFG BLOCKS',
                      arabic: effectiveCalls ? 'لا يوجد مخطط نداءات' : 'لا توجد كتل تحكم',
                      overline: effectiveCalls ? 'CALL GRAPH EMPTY' : 'CFG EMPTY',
                      detail: effectiveCalls ? 'call_graph.nodes was not populated by the analyzer.' : 'workbench.cfg_blocks was not populated by the analyzer.',
                      accent: QatColors.sandDim,
                      compact: true,
                    ),
            ),
            Positioned(
              top: 0,
              left: 0,
              child: Text(
                effectiveCalls ? 'CALL GRAPH' : 'CFG BLOCKS',
                style: qatMono(size: 7.6, color: QatColors.sandDim, tracking: 0.9, weight: FontWeight.w600, height: 1.2),
              ),
            ),
            Positioned(
              top: 0,
              right: 0,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  _CfgTab(
                    key: const ValueKey<String>('cfg-tab-blocks'),
                    label: 'CFG',
                    count: bench.cfgBlocks.length,
                    selected: !effectiveCalls,
                    accent: QatColors.crimson,
                    onTap: hasBlocks ? () => setState(() => _calls = false) : null,
                  ),
                  const SizedBox(width: 4),
                  _CfgTab(
                    key: const ValueKey<String>('cfg-tab-calls'),
                    label: 'CALLS',
                    count: bench.callGraph.nodes.length,
                    selected: effectiveCalls,
                    accent: QatColors.cyan,
                    onTap: hasCalls ? () => setState(() => _calls = true) : null,
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _CfgTab extends StatefulWidget {
  const _CfgTab({super.key, required this.label, required this.count, required this.selected, required this.accent, required this.onTap});

  final String label;
  final int count;
  final bool selected;
  final Color accent;
  final VoidCallback? onTap;

  @override
  State<_CfgTab> createState() => _CfgTabState();
}

class _CfgTabState extends State<_CfgTab> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final bool enabled = widget.onTap != null;
    return MouseRegion(
      cursor: enabled ? SystemMouseCursors.click : SystemMouseCursors.basic,
      onEnter: (_) => setState(() => _hovered = true),
      onExit: (_) => setState(() => _hovered = false),
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: widget.onTap,
        child: CustomPaint(
          painter: _CfgTabPainter(selected: widget.selected, hovered: _hovered && enabled, accent: widget.accent, enabled: enabled),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2.2),
            child: Text(
              '${widget.label} ${widget.count}',
              style: qatMono(
                size: 7.8,
                color: widget.selected ? widget.accent : (enabled ? QatColors.sand : QatColors.muted),
                weight: FontWeight.w700,
                tracking: 0.6,
                height: 1.1,
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _CfgTabPainter extends CustomPainter {
  const _CfgTabPainter({required this.selected, required this.hovered, required this.accent, required this.enabled});

  final bool selected;
  final bool hovered;
  final Color accent;
  final bool enabled;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final Path path = qatChamferPath(rect, 4);
    canvas.drawPath(path, Paint()..color = selected ? accent.withValues(alpha: 0.16) : QatColors.obsidian.withValues(alpha: 0.7));
    if (hovered && !selected) canvas.drawPath(path, Paint()..color = QatColors.bone.withValues(alpha: 0.06));
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.8
        ..color = selected ? accent.withValues(alpha: 0.75) : QatColors.hairline.withValues(alpha: 0.9),
    );
  }

  @override
  bool shouldRepaint(covariant _CfgTabPainter oldDelegate) =>
      oldDelegate.selected != selected || oldDelegate.hovered != hovered || oldDelegate.accent != accent || oldDelegate.enabled != enabled;
}

class _LayeredItem {
  const _LayeredItem({required this.id, required this.label, this.sublabel = ''});
  final String id;
  final String label;
  final String sublabel;
}

class _LayeredGraphPainter extends CustomPainter {
  const _LayeredGraphPainter({required this.blocks, required this.callGraph, required this.callsMode});

  final List<QatCfgBlock> blocks;
  final QatCallGraph callGraph;
  final bool callsMode;

  @override
  void paint(Canvas canvas, Size size) {
    _paintBackdrop(canvas, size);
    final List<_LayeredItem> items;
    final List<QatLayeredLink> links;
    if (callsMode) {
      items = callGraph.nodes.map((QatCallNode node) => _LayeredItem(id: node.id, label: node.label.isEmpty ? node.id : node.label)).toList(growable: false);
      links = callGraph.edges.map((QatCallEdge edge) => QatLayeredLink(from: edge.caller, to: edge.callee, inferred: edge.inferred)).toList(growable: false);
    } else {
      items = blocks.map((QatCfgBlock block) => _LayeredItem(id: block.id, label: block.label.isEmpty ? block.id : block.label, sublabel: block.address)).toList(growable: false);
      links = <QatLayeredLink>[
        for (final QatCfgBlock block in blocks)
          for (final String successor in block.successors) QatLayeredLink(from: block.id, to: successor, inferred: true),
      ];
    }
    if (items.isEmpty) return;
    final Map<String, _LayeredItem> byId = <String, _LayeredItem>{for (final _LayeredItem item in items) item.id: item};
    final QatLayeredLayout layout = QatLayeredLayout.compute(
      ids: items.map((_LayeredItem item) => item.id).toList(growable: false),
      links: links,
      viewport: size,
      padding: const EdgeInsets.fromLTRB(8, 4, 8, 8),
      nodeWidth: 102,
      nodeHeight: 34,
      horizontalGap: 12,
      verticalGap: 20,
    );
    if (layout.rects.isEmpty) return;

    // Links first.
    for (final QatLayeredLink link in layout.links) {
      final Rect? from = layout.rects[link.from];
      final Rect? to = layout.rects[link.to];
      if (from == null || to == null) continue;
      _paintLink(canvas, from, to, link.inferred, layout.scale);
    }

    // Nodes.
    for (final MapEntry<String, Rect> entry in layout.rects.entries) {
      final _LayeredItem? item = byId[entry.key];
      if (item == null) continue;
      _paintNode(canvas, entry.value, item, layout.scale);
    }
  }

  void _paintBackdrop(Canvas canvas, Size size) {
    final Paint dot = Paint()..color = QatColors.sand.withValues(alpha: 0.12);
    for (double y = 26; y < size.height; y += 18) {
      for (double x = 10; x < size.width; x += 18) {
        canvas.drawCircle(Offset(x, y), 0.7, dot);
      }
    }
    canvas.drawLine(Offset(0, 23), Offset(size.width, 23), Paint()..strokeWidth = 1..color = QatColors.hairline.withValues(alpha: 0.55));
    final Paint brace = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.3);
    canvas.drawPath(
      Path()
        ..moveTo(size.width - 12, size.height - 4)
        ..lineTo(size.width - 4, size.height - 4)
        ..lineTo(size.width - 4, size.height - 12),
      brace,
    );
  }

  void _paintLink(Canvas canvas, Rect from, Rect to, bool inferred, double scale) {
    final Offset start = Offset(from.center.dx, from.bottom);
    final Offset end = Offset(to.center.dx, to.top - 1);
    final Path path = Path();
    Offset tangent = const Offset(0, 1);
    if (to.top >= from.bottom - 2) {
      final double bend = math.max(10.0, (end.dy - start.dy) * 0.42);
      final Offset c1 = Offset(start.dx, start.dy + bend);
      final Offset c2 = Offset(end.dx, end.dy - bend);
      path
        ..moveTo(start.dx, start.dy)
        ..cubicTo(c1.dx, c1.dy, c2.dx, c2.dy, end.dx, end.dy);
      tangent = end - c2;
    } else {
      // Back-edge: route around the right flank.
      final double flank = math.max(from.right, to.right) + 14;
      final Offset a = Offset(from.right, from.center.dy);
      final Offset b = Offset(to.right + 1, to.center.dy);
      path
        ..moveTo(a.dx, a.dy)
        ..cubicTo(flank, a.dy, flank, b.dy, b.dx, b.dy);
      tangent = const Offset(-1, 0);
    }
    final Color color = inferred ? QatColors.crimsonHot : QatColors.cyan;
    final Paint paint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.1
      ..strokeCap = StrokeCap.round
      ..color = color.withValues(alpha: 0.72);
    if (inferred) {
      _drawDashedPath(canvas, path, paint, dash: 5.0, gap: 3.8);
    } else {
      canvas.drawPath(path, paint);
    }
    // Arrowhead.
    final double angle = math.atan2(tangent.dy, tangent.dx);
    final Offset tip = path.computeMetrics().isEmpty ? end : _lastPoint(path) ?? end;
    final double arrow = 5.2;
    final Path head = Path()
      ..moveTo(tip.dx, tip.dy)
      ..lineTo(tip.dx - math.cos(angle - 0.5) * arrow, tip.dy - math.sin(angle - 0.5) * arrow)
      ..lineTo(tip.dx - math.cos(angle + 0.5) * arrow, tip.dy - math.sin(angle + 0.5) * arrow)
      ..close();
    canvas.drawPath(head, Paint()..color = color.withValues(alpha: 0.86));
  }

  Offset? _lastPoint(Path path) {
    Offset? last;
    for (final metric in path.computeMetrics()) {
      final tangent = metric.getTangentForOffset(metric.length);
      last = tangent?.position;
    }
    return last;
  }

  void _drawDashedPath(Canvas canvas, Path path, Paint paint, {required double dash, required double gap}) {
    for (final metric in path.computeMetrics()) {
      double distance = 0;
      while (distance < metric.length) {
        final double end = math.min(distance + dash, metric.length);
        canvas.drawPath(metric.extractPath(distance, end), paint);
        distance += dash + gap;
      }
    }
  }

  void _paintNode(Canvas canvas, Rect rect, _LayeredItem item, double scale) {
    final double cut = math.max(3.5, 6.5 * scale);
    final Path path = qatChamferPath(rect, cut);
    final Color accent = callsMode ? QatColors.cyan : QatColors.crimson;
    canvas.drawPath(path, Paint()..color = QatColors.obsidian.withValues(alpha: 0.92));
    canvas.drawPath(path, Paint()..color = accent.withValues(alpha: 0.085));
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.05
        ..color = accent.withValues(alpha: 0.68),
    );
    canvas.drawRect(Rect.fromLTWH(rect.left + 0.6, rect.top + 4, 1.8, rect.height - 8), Paint()..color = accent.withValues(alpha: 0.9));

    final double titleSize = (8.5 * scale).clamp(6.4, 8.6).toDouble();
    final double subSize = (7.0 * scale).clamp(5.8, 7.2).toDouble();
    final double maxTextWidth = math.max(8.0, rect.width - 13);
    final bool twoLine = !callsMode && item.sublabel.isNotEmpty;
    final double titleY = twoLine ? rect.top + rect.height * 0.20 : rect.center.dy - titleSize * 0.72;
    final TextPainter title = TextPainter(
      text: TextSpan(text: item.label, style: qatMono(size: titleSize, color: QatColors.bone, weight: FontWeight.w600, height: 1.05)),
      textDirection: TextDirection.ltr,
      maxLines: 1,
      ellipsis: '…',
    )..layout(maxWidth: maxTextWidth);
    title.paint(canvas, Offset(rect.left + 8, titleY));
    if (twoLine) {
      final TextPainter sub = TextPainter(
        text: TextSpan(text: item.sublabel, style: qatMono(size: subSize, color: QatColors.sandDim, height: 1.05)),
        textDirection: TextDirection.ltr,
        maxLines: 1,
        ellipsis: '…',
      )..layout(maxWidth: maxTextWidth);
      sub.paint(canvas, Offset(rect.left + 8, rect.top + rect.height * 0.57));
    }
  }

  @override
  bool shouldRepaint(covariant _LayeredGraphPainter oldDelegate) =>
      oldDelegate.blocks != blocks || oldDelegate.callGraph != callGraph || oldDelegate.callsMode != callsMode;
}

class _FuzzPanel extends StatelessWidget {
  const _FuzzPanel({required this.bench, required this.compact});

  final QatWorkbench bench;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final QatFuzz fuzz = bench.fuzz;
    final String status = fuzz.status.isEmpty ? (fuzz.present ? 'REPORTED' : 'NO DATA') : fuzz.status.toUpperCase();
    final String lowered = fuzz.status.toLowerCase();
    final HudTone tone = !fuzz.present
        ? HudTone.muted
        : fuzz.crashes > 0
            ? (lowered.contains('fail') || lowered.contains('error') ? HudTone.crimson : HudTone.amber)
            : (lowered.contains('fail') || lowered.contains('error') ? HudTone.crimson : HudTone.cyan);
    final double gaugeSize = compact ? 68 : 86;
    final Color coverageColor = fuzz.hasCoverage ? QatColors.cyan : QatColors.sandDim;
    final String coverageText = fuzz.coveragePercent == null
        ? '—'
        : (fuzz.coveragePercent! % 1 == 0 ? '${fuzz.coveragePercent!.toStringAsFixed(0)}%' : '${fuzz.coveragePercent!.toStringAsFixed(1)}%');

    return HudPanel(
      title: compact ? 'FUZZ' : 'FUZZ TELEMETRY',
      arabic: 'التغطية',
      dense: compact,
      accent: fuzz.present ? (fuzz.crashes > 0 ? QatColors.crimson : QatColors.cyan) : QatColors.sandDim,
      trailing: HudTag(label: status, tone: tone, dense: true),
      child: Expanded(
        child: !fuzz.present
            ? const Center(
                child: Padding(
                  padding: EdgeInsets.symmetric(horizontal: 6),
                  child: HudInlineEmpty(
                    text: 'No fuzz campaign telemetry was returned for this artifact. workbench.fuzz is empty.',
                    arabic: 'لا توجد قياسات ضجيج بعد',
                  ),
                ),
              )
            : SingleChildScrollView(
                primary: false,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.center,
                      children: <Widget>[
                        QatRadialGauge(
                          fraction: fuzz.coveragePercent == null ? null : fuzz.coveragePercent! / 100.0,
                          valueText: coverageText,
                          caption: 'COVERAGE',
                          color: coverageColor,
                          size: gaugeSize,
                        ),
                        SizedBox(width: compact ? 7 : 11),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: <Widget>[
                              Row(
                                children: <Widget>[
                                  Expanded(child: _FuzzStat(label: 'ITERATIONS', value: qatComma(fuzz.iterations), valueSize: compact ? 13.5 : 17)),
                                  Expanded(child: _FuzzStat(label: 'CRASHES', value: qatComma(fuzz.crashes), valueSize: compact ? 13.5 : 17, color: fuzz.crashes > 0 ? QatColors.crimsonHot : QatColors.bone)),
                                ],
                              ),
                              SizedBox(height: compact ? 3 : 5),
                              Row(
                                children: <Widget>[
                                  Expanded(child: _FuzzStat(label: 'UNIQUE', value: qatComma(fuzz.uniqueCrashes), valueSize: compact ? 11.8 : 14, color: fuzz.uniqueCrashes > 0 ? QatColors.crimsonHot : QatColors.sand)),
                                  Expanded(child: _FuzzStat(label: 'SEED', value: fuzz.seed == 0 ? '—' : qatComma(fuzz.seed), valueSize: compact ? 11.8 : 14, color: QatColors.sand)),
                                ],
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                    SizedBox(height: compact ? 4 : 6),
                    HudMeter(value: fuzz.coveragePercent == null ? null : fuzz.coveragePercent! / 100.0, color: coverageColor),
                    SizedBox(height: compact ? 4 : 6),
                    Row(
                      children: <Widget>[
                        Text('SIG', style: qatMono(size: 7.6, color: QatColors.sandDim, tracking: 0.8, weight: FontWeight.w600)),
                        const SizedBox(width: 5),
                        Expanded(
                          child: Tooltip(
                            message: fuzz.lastSignature.isEmpty ? 'No crash signature reported' : fuzz.lastSignature,
                            child: Text(
                              fuzz.lastSignature.isEmpty ? '— none reported' : fuzz.lastSignature,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: qatMono(size: compact ? 8.4 : 9.0, color: fuzz.lastSignature.isEmpty ? QatColors.sandDim : QatColors.sand, height: 1.25),
                            ),
                          ),
                        ),
                      ],
                    ),
                    if (fuzz.coveragePercent == null) ...<Widget>[
                      const SizedBox(height: 3),
                      Text('Coverage not reported by workbench.fuzz.', style: qatMono(size: compact ? 7.8 : 8.3, color: QatColors.sandDim, height: 1.25)),
                    ],
                    if (fuzz.dictionary.isNotEmpty) ...<Widget>[
                      const SizedBox(height: 4),
                      SingleChildScrollView(
                        scrollDirection: Axis.horizontal,
                        primary: false,
                        child: Row(
                          children: <Widget>[
                            Text('DICT', style: qatMono(size: 7.6, color: QatColors.sandDim, tracking: 0.8, weight: FontWeight.w600)),
                            const SizedBox(width: 6),
                            for (int index = 0; index < fuzz.dictionary.length; index++) ...<Widget>[
                              if (index > 0) const SizedBox(width: 4),
                              HudTag(label: fuzz.dictionary[index], tone: HudTone.sand, dense: true, dot: false),
                            ],
                          ],
                        ),
                      ),
                    ],
                  ],
                ),
              ),
      ),
    );
  }
}

class _FuzzStat extends StatelessWidget {
  const _FuzzStat({required this.label, required this.value, required this.valueSize, this.color = QatColors.bone});

  final String label;
  final String value;
  final double valueSize;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Text(label, maxLines: 1, overflow: TextOverflow.ellipsis, style: qatMono(size: 7.4, color: QatColors.sandDim, tracking: 0.8, weight: FontWeight.w600, height: 1.15)),
        const SizedBox(height: 1),
        FittedBox(
          fit: BoxFit.scaleDown,
          alignment: Alignment.centerLeft,
          child: Text(value, maxLines: 1, style: qatText(size: valueSize, color: color, weight: FontWeight.w600, tracking: 0.4, height: 1.05)),
        ),
      ],
    );
  }
}

class _PatchPanel extends StatelessWidget {
  const _PatchPanel({required this.bench, required this.compact});

  final QatWorkbench bench;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final QatPatch? patch = bench.patch;
    final String status = patch == null ? 'NO PATCH' : (patch.status.isEmpty ? 'CANDIDATE' : patch.status.toUpperCase());
    final String lowered = status.toLowerCase();
    final HudTone tone = patch == null
        ? HudTone.sand
        : (lowered.contains('fail') || lowered.contains('reject') || lowered.contains('error') ? HudTone.crimson : (lowered.contains('applied') || lowered.contains('verified') || lowered.contains('ready') ? HudTone.cyan : HudTone.amber));
    return HudPanel(
      title: 'PATCH SYNTHESIS',
      arabic: 'الترقيع',
      dense: compact,
      accent: patch == null ? QatColors.sandDim : QatColors.cyan,
      trailing: HudTag(label: status, tone: tone, dense: true),
      child: Expanded(
        child: patch == null
            ? const HudEmptyState(
                title: 'NO PATCH ON THE ANVIL',
                arabic: 'لا توجد رقعة بعد',
                overline: 'PATCH EMPTY',
                detail: 'The forge has not returned a candidate patch for this artifact. workbench.patch is null.',
                accent: QatColors.sandDim,
                compact: true,
              )
            : !patch.hasDiff
                ? Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      if (patch.rationale.isNotEmpty) Text(patch.rationale, maxLines: 3, overflow: TextOverflow.ellipsis, style: qatMono(size: 9.4, color: QatColors.sand, height: 1.45)),
                      Expanded(
                        child: HudEmptyState(
                          title: 'NO UNIFIED DIFF RETURNED',
                          arabic: 'لا يوجد فرق موحد',
                          overline: 'PATCH WITHOUT DIFF',
                          detail: patch.originalSha256.isEmpty ? 'The patch record carries no unified_diff.' : 'The patch record references original SHA-256 ${qatShorten(patch.originalSha256, 16)} but carries no unified_diff.',
                          accent: QatColors.sandDim,
                          compact: true,
                        ),
                      ),
                    ],
                  )
                : _PatchWithDiff(patch: patch, compact: compact),
      ),
    );
  }
}

class _PatchWithDiff extends StatelessWidget {
  const _PatchWithDiff({required this.patch, required this.compact});

  final QatPatch patch;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    QatDiff diff = parseUnifiedDiff(patch.unifiedDiff);
    if (diff.rows.isEmpty) {
      final List<String> rawLines = patch.unifiedDiff.replaceAll('\r\n', '\n').split('\n').where((String line) => line.trim().isNotEmpty).toList(growable: false);
      diff = QatDiff(rows: <QatDiffRow>[for (final String line in rawLines) QatDiffRow(fullWidth: line)]);
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        if (patch.rationale.isNotEmpty) ...<Widget>[
          Tooltip(
            message: patch.rationale,
            child: Text(
              patch.rationale,
              maxLines: compact ? 1 : 2,
              overflow: TextOverflow.ellipsis,
              style: qatMono(size: compact ? 8.8 : 9.4, color: QatColors.sand, height: 1.4),
            ),
          ),
          SizedBox(height: compact ? 3 : 5),
        ],
        Row(
          children: <Widget>[
            Text('+${diff.additions}', style: qatMono(size: 8.6, color: QatColors.cyan, weight: FontWeight.w700, height: 1.2)),
            const SizedBox(width: 8),
            Text('-${diff.deletions}', style: qatMono(size: 8.6, color: QatColors.crimsonHot, weight: FontWeight.w700, height: 1.2)),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                patch.originalSha256.isEmpty ? 'ORIGINAL SHA —' : 'ORIGINAL SHA ${qatShorten(patch.originalSha256, 16)}',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: qatMono(size: 8.0, color: QatColors.sandDim, tracking: 0.45, height: 1.2),
              ),
            ),
            const SizedBox(width: 6),
            Text('SIDE-BY-SIDE', style: qatMono(size: 7.4, color: QatColors.sandDim, tracking: 0.9, weight: FontWeight.w600, height: 1.2)),
          ],
        ),
        SizedBox(height: compact ? 3 : 5),
        Expanded(child: _DiffViewport(diff: diff, compact: compact)),
      ],
    );
  }
}

class _DiffViewport extends StatelessWidget {
  const _DiffViewport({required this.diff, required this.compact});

  final QatDiff diff;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    int maxChars = 0;
    for (final QatDiffRow row in diff.rows) {
      if (row.isFullWidth) {
        if (row.fullWidth.length > maxChars) maxChars = row.fullWidth.length;
      } else {
        if (row.left.length > maxChars) maxChars = row.left.length;
        if (row.right.length > maxChars) maxChars = row.right.length;
      }
    }
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final double charWidth = compact ? 5.45 : 5.7;
        final double minColumn = math.max(120.0, (constraints.maxWidth - 1) / 2);
        final double contentColumn = maxChars * charWidth + 46;
        final double column = math.max(minColumn, contentColumn);
        final double total = column * 2 + 1;
        final double rowHeight = compact ? 16.4 : 17.6;
        return SingleChildScrollView(
          primary: false,
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            primary: false,
            child: SizedBox(
              width: total,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  _DiffColumnHeader(column: column, rowHeight: rowHeight + 1.5, compact: compact),
                  for (final QatDiffRow row in diff.rows)
                    if (row.isFullWidth)
                      _DiffFullRow(row: row, totalWidth: total, rowHeight: rowHeight, compact: compact)
                    else
                      _DiffPairedRow(row: row, column: column, rowHeight: rowHeight, compact: compact),
                ],
              ),
            ),
          ),
        );
      },
    );
  }
}

class _DiffColumnHeader extends StatelessWidget {
  const _DiffColumnHeader({required this.column, required this.rowHeight, required this.compact});

  final double column;
  final double rowHeight;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    Widget cell(String label, String arabic, Color accent) {
      return Container(
        width: column,
        height: rowHeight,
        padding: const EdgeInsets.symmetric(horizontal: 7),
        decoration: BoxDecoration(
          color: accent.withValues(alpha: 0.07),
          border: Border(bottom: BorderSide(color: QatColors.hairline.withValues(alpha: 0.8))),
        ),
        child: Row(
          children: <Widget>[
            Container(width: 2, height: 9, color: accent),
            const SizedBox(width: 5),
            Text(label, style: qatMono(size: 7.7, color: accent, weight: FontWeight.w700, tracking: 1.0, height: 1.2)),
            const SizedBox(width: 5),
            Text(arabic, textDirection: TextDirection.rtl, style: qatArabic(size: 8.5, color: accent.withValues(alpha: 0.74), height: 1.15)),
          ],
        ),
      );
    }

    return Row(
      children: <Widget>[
        cell('BASELINE', 'قبل', QatColors.crimsonHot),
        Container(width: 1, height: rowHeight, color: QatColors.hairline.withValues(alpha: 0.85)),
        cell('CANDIDATE', 'بعد', QatColors.cyan),
      ],
    );
  }
}

class _DiffFullRow extends StatelessWidget {
  const _DiffFullRow({required this.row, required this.totalWidth, required this.rowHeight, required this.compact});

  final QatDiffRow row;
  final double totalWidth;
  final double rowHeight;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final bool hunk = row.isHunk;
    final Color color = hunk ? QatColors.amber : QatColors.sandDim;
    return Container(
      width: totalWidth,
      height: rowHeight,
      padding: const EdgeInsets.symmetric(horizontal: 7),
      decoration: BoxDecoration(
        color: hunk ? QatColors.amber.withValues(alpha: 0.065) : QatColors.basalt.withValues(alpha: 0.35),
        border: Border(bottom: BorderSide(color: QatColors.hairline.withValues(alpha: 0.45))),
      ),
      alignment: Alignment.centerLeft,
      child: Text(
        row.fullWidth,
        maxLines: 1,
        softWrap: false,
        overflow: TextOverflow.clip,
        style: qatMono(size: compact ? 8.2 : 8.7, color: color, weight: hunk ? FontWeight.w600 : FontWeight.w400, height: 1.15),
      ),
    );
  }
}

class _DiffPairedRow extends StatelessWidget {
  const _DiffPairedRow({required this.row, required this.column, required this.rowHeight, required this.compact});

  final QatDiffRow row;
  final double column;
  final double rowHeight;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: <Widget>[
        _DiffCell(number: row.leftNumber, text: row.left, kind: row.leftKind, width: column, rowHeight: rowHeight, compact: compact),
        Container(width: 1, height: rowHeight, color: QatColors.hairline.withValues(alpha: 0.7)),
        _DiffCell(number: row.rightNumber, text: row.right, kind: row.rightKind, width: column, rowHeight: rowHeight, compact: compact),
      ],
    );
  }
}

const Map<QatDiffKind, Color> _diffColors = <QatDiffKind, Color>{
  QatDiffKind.deletion: QatColors.crimsonHot,
  QatDiffKind.addition: QatColors.cyan,
  QatDiffKind.context: QatColors.sand,
  QatDiffKind.empty: QatColors.muted,
  QatDiffKind.hunk: QatColors.amber,
  QatDiffKind.meta: QatColors.sandDim,
};

class _DiffCell extends StatelessWidget {
  const _DiffCell({required this.number, required this.text, required this.kind, required this.width, required this.rowHeight, required this.compact});

  final int? number;
  final String text;
  final QatDiffKind kind;
  final double width;
  final double rowHeight;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final Color accent = _diffColors[kind] ?? QatColors.sand;
    Color background = Colors.transparent;
    if (kind == QatDiffKind.deletion) background = QatColors.crimson.withValues(alpha: 0.115);
    if (kind == QatDiffKind.addition) background = QatColors.cyan.withValues(alpha: 0.085);
    if (kind == QatDiffKind.empty) background = QatColors.basalt.withValues(alpha: 0.36);
    final String marker = switch (kind) {
      QatDiffKind.deletion => '-',
      QatDiffKind.addition => '+',
      QatDiffKind.context => ' ',
      _ => ' ',
    };
    return Container(
      width: width,
      height: rowHeight,
      color: background,
      child: Row(
        children: <Widget>[
          SizedBox(
            width: 27,
            child: Text(
              number == null ? '' : '$number',
              textAlign: TextAlign.right,
              maxLines: 1,
              style: qatMono(size: compact ? 7.6 : 8.0, color: QatColors.sandDim.withValues(alpha: kind == QatDiffKind.empty ? 0.3 : 0.72), height: 1.15),
            ),
          ),
          const SizedBox(width: 4),
          SizedBox(
            width: 9,
            child: Text(marker, style: qatMono(size: compact ? 8.8 : 9.3, color: accent, weight: FontWeight.w700, height: 1.15)),
          ),
          Expanded(
            child: Text(
              text,
              maxLines: 1,
              softWrap: false,
              overflow: TextOverflow.clip,
              style: qatMono(
                size: compact ? 8.8 : 9.4,
                color: kind == QatDiffKind.empty ? QatColors.sandDim : (kind == QatDiffKind.context ? QatColors.sand : QatColors.bone),
                weight: kind == QatDiffKind.addition || kind == QatDiffKind.deletion ? FontWeight.w500 : FontWeight.w400,
                height: 1.15,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
