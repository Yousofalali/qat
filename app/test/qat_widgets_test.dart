import 'dart:ui' as ui;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:qat/src/model/qat_graph_layout.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/theme/qat_tokens.dart';
import 'package:qat/src/widgets/atmosphere.dart';
import 'package:qat/src/widgets/hud_code.dart';
import 'package:qat/src/widgets/hud_gauges.dart';
import 'package:qat/src/widgets/hud_primitives.dart';
import 'package:qat/src/widgets/topology_canvas.dart';

import 'fixtures/qat_fixtures.dart';

Widget wrapWidget(Widget child, {double width = 820, double height = 760}) {
  return MaterialApp(
    debugShowCheckedModeBanner: false,
    home: Material(
      color: QatColors.obsidian,
      child: Center(
        child: SizedBox(width: width, height: height, child: child),
      ),
    ),
  );
}

void main() {
  final QatSnapshot sample = QatSnapshot.fromJson(qatSampleSnapshot());

  group('custom visual primitives', () {
    test('QAT tokens keep the three anchor colours', () {
      expect(QatColors.obsidian, const Color(0xFF090A0F));
      expect(QatColors.crimson, const Color(0xFFD93829));
      expect(QatColors.cyan, const Color(0xFF00F0FF));
      expect(qatText(size: 12).fontFamily, QatFonts.display);
      expect(qatMono(size: 12).fontFamily, QatFonts.mono);
      expect(qatArabic(size: 12).fontFamily, QatFonts.arabic);
    });

    testWidgets('panels, tags, notices, empty states and metrics paint without exceptions', (WidgetTester tester) async {
      await tester.pumpWidget(wrapWidget(
        SingleChildScrollView(
          padding: const EdgeInsets.all(12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              SizedBox(
                height: 176,
                child: HudPanel(
                  title: 'PANEL PRIMITIVE',
                  arabic: 'لوحة اختبار',
                  code: 'P-01',
                  accent: QatColors.crimson,
                  trailing: const HudTag(label: 'LIVE', tone: HudTone.cyan),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      const Text('Body copy on basalt.', style: TextStyle(color: QatColors.bone)),
                      const SizedBox(height: 8),
                      const Wrap(
                        spacing: 6,
                        runSpacing: 6,
                        children: <Widget>[
                          HudTag(label: 'OBSERVED', tone: HudTone.cyan),
                          HudTag(label: 'INFERRED', tone: HudTone.crimson),
                          HudTag(label: 'EVIDENCE', tone: HudTone.sand, arabic: 'دليل'),
                        ],
                      ),
                      const SizedBox(height: 8),
                      const Row(
                        children: <Widget>[
                          Expanded(child: HudMetric(label: 'NODES', value: '1,024', arabic: 'عقد', color: QatColors.cyan)),
                          Expanded(child: HudMetric(label: 'EDGES', value: '512', valueSize: 16)),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 10),
              const SizedBox(width: 600, child: HudNotice(text: 'The core rejected the arm request; state is unchanged.', isError: true)),
              const SizedBox(height: 8),
              const SizedBox(width: 600, child: HudNotice(text: 'Synthesis cycle accepted; snapshot refreshed.')),
              const SizedBox(height: 8),
              const Row(
                children: <Widget>[
                  SizedBox(width: 220, child: HudDatum(label: 'SEQUENCE', value: '#001', labelWidth: 76)),
                  SizedBox(width: 18),
                  SizedBox(width: 320, child: HudDatum(label: 'CREATED', value: '2026-12-20 14:06:38Z', labelWidth: 76)),
                ],
              ),
              const SizedBox(height: 8),
              const SizedBox(width: 260, child: HudMeter(value: 0.62, color: QatColors.cyan)),
              const SizedBox(height: 8),
              const SizedBox(width: 420, height: 140, child: HudEmptyState(title: 'NO SIGNAL', detail: 'Nothing has arrived on this channel yet.', arabic: 'لا إشارة', overline: 'TEST EMPTY')),
            ],
          ),
        ),
      ));
      await tester.pump();
      expect(tester.takeException(), isNull);
      expect(find.text('PANEL PRIMITIVE'), findsOneWidget);
      expect(find.text('NO SIGNAL'), findsOneWidget);
      expect(find.textContaining('core rejected'), findsOneWidget);
    });

    testWidgets('buttons and toggles emit input and update state', (WidgetTester tester) async {
      int taps = 0;
      bool toggled = false;
      await tester.pumpWidget(MaterialApp(
        home: Material(
          color: QatColors.obsidian,
          child: StatefulBuilder(
            builder: (BuildContext context, StateSetter setState) {
              return Center(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    HudButton(
                      key: const ValueKey<String>('test-action'),
                      label: 'ARM KILL',
                      arabic: 'تسليح',
                      variant: HudButtonVariant.danger,
                      onTap: () => setState(() => taps++),
                    ),
                    const SizedBox(height: 8),
                    HudButton(
                      key: const ValueKey<String>('test-disabled'),
                      label: 'DISABLED',
                      busy: true,
                      busyLabel: 'WORKING…',
                      onTap: () => setState(() => taps += 100),
                    ),
                    const SizedBox(height: 8),
                    HudToggle(
                      key: const ValueKey<String>('test-toggle'),
                      value: toggled,
                      semanticLabel: 'Test toggle',
                      onChanged: (bool value) => setState(() => toggled = value),
                    ),
                  ],
                ),
              );
            },
          ),
        ),
      ));
      expect(tester.takeException(), isNull);
      await tester.tap(find.byKey(const ValueKey<String>('test-action')));
      await tester.pump();
      expect(taps, 1);
      await tester.tap(find.byKey(const ValueKey<String>('test-disabled')));
      await tester.pump();
      expect(taps, 1);
      await tester.tap(find.byKey(const ValueKey<String>('test-toggle')));
      await tester.pump();
      expect(toggled, isTrue);
      expect(find.text('WORKING…'), findsOneWidget);
    });

    testWidgets('gauges, kill dial and reactor paint at fixed phases', (WidgetTester tester) async {
      await tester.pumpWidget(wrapWidget(
        SingleChildScrollView(
          child: Column(
            children: <Widget>[
              const Row(
                children: <Widget>[
                  QatRadialGauge(fraction: 1, valueText: 'VALID', caption: 'INTEGRITY', color: QatColors.cyan, size: 112),
                  QatRadialGauge(fraction: null, valueText: '—', caption: 'COVERAGE', color: QatColors.sandDim, size: 112),
                ],
              ),
              const SizedBox(width: 300, child: QatSplitBar(observed: 5, inferred: 3)),
              const SizedBox(height: 10),
              const QatKillSwitchDial(telemetry: QatKillSwitch(present: true, armed: true, generation: 7, triggered: false), size: 160),
              QatCoreReactor(size: 112, animate: false, color: QatColors.cyan, secondary: QatColors.crimson, centerText: 'QAT', caption: 'ATTESTED'),
              const SizedBox(height: 8),
              const QatVoiceWave(active: true, height: 32),
              const QatVoiceWave(active: false, height: 32),
            ],
          ),
        ),
      ));
      await tester.pump();
      expect(tester.takeException(), isNull);
      expect(find.text('ARMED'), findsOneWidget);
      expect(find.text('GEN 007'), findsOneWidget);
      expect(find.text('VALID'), findsOneWidget);
      expect(find.text('QAT'), findsOneWidget);
    });

    testWidgets('custom topology painter renders the sample graph and evidence styles', (WidgetTester tester) async {
      final QatForceLayout layout = QatForceLayout.compute(
        nodes: sample.topology.nodes,
        edges: sample.topology.edges,
        size: const Size(720, 440),
      );
      await tester.pumpWidget(wrapWidget(
        RepaintBoundary(
          child: CustomPaint(
            size: const Size(720, 440),
            painter: QatTopologyPainter(
              topology: sample.topology,
              layout: layout,
              selectedId: fqVulnerabilityId,
              hoveredId: fqServiceId,
              zoom: 1,
              pan: const Offset(12, -8),
            ),
          ),
        ),
        width: 720,
        height: 440,
      ));
      await tester.pump();
      expect(tester.takeException(), isNull);
    });
  });

  group('atmosphere shader', () {
    testWidgets('fallback paints when shader loading is unavailable', (WidgetTester tester) async {
      await tester.pumpWidget(const MaterialApp(
        debugShowCheckedModeBanner: false,
        home: SizedBox.expand(child: QatAtmosphere(animate: false, shaderEnabled: false)),
      ));
      await tester.pump();
      expect(tester.takeException(), isNull);
      expect(find.byKey(const ValueKey<String>('atmosphere-fallback')), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('atmosphere-shader')), findsNothing);
    });

    testWidgets('shader asset loads through FragmentProgram.fromAsset or falls back cleanly', (WidgetTester tester) async {
      await tester.pumpWidget(const MaterialApp(
        debugShowCheckedModeBanner: false,
        home: SizedBox.expand(child: QatAtmosphere(animate: false)),
      ));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 80));
      await tester.pump(const Duration(milliseconds: 80));
      expect(tester.takeException(), isNull);
      final bool shader = find.byKey(const ValueKey<String>('atmosphere-shader')).evaluate().isNotEmpty;
      final bool fallback = find.byKey(const ValueKey<String>('atmosphere-fallback')).evaluate().isNotEmpty;
      expect(shader || fallback, isTrue);
      expect(shader, isTrue, reason: 'The GLSL fragment shader asset should compile and load in the test runner.');
    });
  });

  group('topology canvas interaction', () {
    testWidgets('tapping a node reports its id for the dossier', (WidgetTester tester) async {
      String? picked;
      await tester.pumpWidget(MaterialApp(
        debugShowCheckedModeBanner: false,
        home: Material(
          color: QatColors.obsidian,
          child: Center(
            child: SizedBox(
              width: 700,
              height: 460,
              child: TopologyCanvas(
                topology: sample.topology,
                selectedId: null,
                animate: false,
                onNodeTap: (String id) => picked = id,
              ),
            ),
          ),
        ),
      ));
      await tester.pump();
      expect(tester.takeException(), isNull);
      final Finder canvas = find.byKey(const ValueKey<String>('topology-canvas'));
      expect(canvas, findsOneWidget);
      final Rect rect = tester.getRect(canvas);
      final QatForceLayout layout = QatForceLayout.compute(
        nodes: sample.topology.nodes,
        edges: sample.topology.edges,
        size: rect.size,
      );
      final QatNode target = sample.topology.nodes.firstWhere((QatNode node) => node.id == fqVulnerabilityId);
      final ui.Offset point = rect.topLeft + layout.positions[target.id]!;
      await tester.tapAt(point);
      await tester.pump();
      expect(picked, target.id);

      // Zoom controls respond without throwing and keep the canvas interactive.
      await tester.tap(find.byKey(const ValueKey<String>('topology-zoom-in')));
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey<String>('topology-fit')));
      await tester.pump();
      expect(tester.takeException(), isNull);
    });

    testWidgets('an empty topology shows the honest reticle state', (WidgetTester tester) async {
      await tester.pumpWidget(MaterialApp(
        debugShowCheckedModeBanner: false,
        home: Material(
          color: QatColors.obsidian,
          child: Center(
            child: SizedBox(
              width: 640,
              height: 420,
              child: TopologyCanvas(
                topology: const QatTopology(),
                selectedId: null,
                animate: false,
                onNodeTap: (_) {},
              ),
            ),
          ),
        ),
      ));
      await tester.pump();
      expect(tester.takeException(), isNull);
      expect(find.text('NO OBJECTS IN THIS FRAME'), findsOneWidget);
      expect(find.text('EMPTY TOPOLOGY'), findsOneWidget);
    });
  });

  group('code viewports', () {
    test('hex line parser extracts offset, bytes and ascii', () {
      final QatHexRow row = QatHexRow.parse('00000010  aa bb cc dd  |....|');
      expect(row.offset, '00000010');
      expect(row.bytes, <String>['aa', 'bb', 'cc', 'dd']);
      expect(row.ascii, '....');
      final QatHexRow raw = QatHexRow.parse('not a byte row');
      expect(raw.bytes, isEmpty);
      expect(raw.raw, 'not a byte row');
    });

    test('typed-C highlighter returns spans for keywords, types and strings', () {
      final List<InlineSpan> spans = qatHighlightC('if (len > 0) return parse_header("qat"); // note');
      expect(spans, isNotEmpty);
      final String combined = spans.map((InlineSpan span) => (span as TextSpan).text ?? '').join();
      expect(combined, 'if (len > 0) return parse_header("qat"); // note');
      expect(qatHighlightC('#include <stdint.h>').single, isA<TextSpan>());
    });

    testWidgets('hex and typed-C panes render scrollable data without exceptions', (WidgetTester tester) async {
      final QatWorkbench bench = sample.workbench!;
      await tester.pumpWidget(wrapWidget(
        Row(
          children: <Widget>[
            Expanded(child: SizedBox(height: 300, child: QatHexView(lines: bench.hexLines))),
            const SizedBox(width: 12),
            Expanded(child: SizedBox(height: 300, child: QatCView(source: bench.pseudocode))),
          ],
        ),
        width: 900,
        height: 360,
      ));
      await tester.pump();
      expect(tester.takeException(), isNull);
      expect(find.textContaining('00000010', findRichText: true), findsOneWidget);
      expect(find.textContaining('verify_token', findRichText: true), findsWidgets);
    });
  });
}
