import 'package:flutter/gestures.dart';
// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:qat/qat_app.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/model/qat_relief.dart';
import 'package:qat/src/state/qat_controller.dart';

import 'fixtures/qat_fixtures.dart';
import 'support/scripted_gateway.dart';

Future<void> _settle(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 40));
  await tester.pump(const Duration(milliseconds: 40));
}

Future<QatController> _pump(
  WidgetTester tester,
  ScriptedQatGateway gateway, {
  Size size = const Size(1440, 900),
  bool motion = false,
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  final QatController controller = QatController(gateway: gateway, pollInterval: null);
  await controller.initialize();
  await tester.pumpWidget(QatApp(controller: controller, motion: motion, shaderEnabled: false));
  await _settle(tester);
  return controller;
}

Future<void> _dispose(WidgetTester tester) async {
  await tester.pumpWidget(const SizedBox.shrink());
  await tester.pump();
}

Future<void> _key(WidgetTester tester, LogicalKeyboardKey key) async {
  await tester.sendKeyEvent(key);
  await _settle(tester);
}

void main() {
  group('relief view model', () {
    test('derives live evidence, empty state and alert without invented data', () {
      final QatSnapshot sample = QatSnapshot.fromJson(qatSampleSnapshot());
      final QatReliefData live = QatReliefData.derive(
        snapshot: sample,
        topology: sample.topology,
        frameRecords: sample.timeline,
        displayedRecords: sample.stats.records,
        replay: false,
        syncError: '',
        lastProof: null,
      );
      expect(live.hasData, isTrue);
      expect(live.empty, isFalse);
      expect(live.verified, isTrue);
      expect(live.alert, isFalse);
      expect(live.records, 8);
      expect(live.observed, 5);
      expect(live.inferred, 3);
      expect(live.nodes, hasLength(5));
      expect(live.strands, isNotEmpty);
      expect(live.strands.any((QatReliefStrandSeed seed) => seed.subsea), isTrue);
      expect(live.strands.any((QatReliefStrandSeed seed) => seed.tone == QatReliefTone.crimson), isTrue);
      expect(live.proofVerified, isFalse);

      final QatSnapshot empty = QatSnapshot.fromJson(qatEmptySnapshot());
      final QatReliefData emptyData = QatReliefData.derive(
        snapshot: empty,
        topology: empty.topology,
        frameRecords: const <QatTimelineRecord>[],
        displayedRecords: 0,
        replay: false,
        syncError: '',
        lastProof: null,
      );
      expect(emptyData.empty, isTrue);
      expect(emptyData.hasData, isFalse);
      expect(emptyData.alert, isFalse);
      expect(emptyData.strands, isEmpty);
      expect(emptyData.energy, 0);
    });

    test('tamper becomes an alert; replay uses the checkout slice; degraded is honest', () {
      final Map<String, dynamic> tampered = qatSampleSnapshot();
      final Map<String, dynamic> evidence = tampered['evidence'] as Map<String, dynamic>;
      evidence['verified'] = false;
      evidence['issues'] = <String>['record 07: sha256 mismatch'];
      final QatSnapshot snapshot = QatSnapshot.fromJson(tampered);
      final QatReliefData data = QatReliefData.derive(
        snapshot: snapshot,
        topology: snapshot.topology,
        frameRecords: snapshot.timeline,
        displayedRecords: 8,
        replay: false,
        syncError: '',
        lastProof: null,
      );
      expect(data.alert, isTrue);
      expect(data.integrityInvalid, isTrue);
      expect(data.alertLine, contains('INVALID'));
      expect(data.alertLine, contains('record 07'));
      expect(data.strands.any((QatReliefStrandSeed seed) => seed.intrusion), isTrue);
      expect(data.strands.any((QatReliefStrandSeed seed) => seed.tone == QatReliefTone.cyan && seed.subsea), isFalse);

      final QatSnapshot sample = QatSnapshot.fromJson(qatSampleSnapshot());
      final QatReliefData replay = QatReliefData.derive(
        snapshot: sample,
        topology: sample.topology,
        frameRecords: sample.timeline.take(4).toList(),
        displayedRecords: 4,
        replay: true,
        syncError: '',
        lastProof: null,
      );
      expect(replay.replay, isTrue);
      expect(replay.records, 4);
      expect(replay.observed, 3);
      expect(replay.inferred, 1);

      final QatReliefData degraded = QatReliefData.derive(
        snapshot: sample,
        topology: sample.topology,
        frameRecords: sample.timeline,
        displayedRecords: 8,
        replay: false,
        syncError: 'link down',
        lastProof: null,
      );
      expect(degraded.degraded, isTrue);
      expect(degraded.alert, isFalse);
      expect(degraded.hasData, isTrue);
    });

    test('geometry is deterministic, bounded and hit-testable', () {
      final QatSnapshot sample = QatSnapshot.fromJson(qatSampleSnapshot());
      final QatReliefData data = QatReliefData.derive(
        snapshot: sample,
        topology: sample.topology,
        frameRecords: sample.timeline,
        displayedRecords: 8,
        replay: false,
        syncError: '',
        lastProof: null,
      );
      final QatReliefScene a = QatReliefScene.compute(data, const Size(1440, 900));
      final QatReliefScene b = QatReliefScene.compute(data, const Size(1440, 900));
      expect(a.nodeAnchors.keys.toSet(), data.nodes.map((QatReliefNodeSeed seed) => seed.node.id).toSet());
      for (final QatReliefNodeSeed seed in data.nodes) {
        final Offset p = a.nodeAnchors[seed.node.id]!;
        expect(p, b.nodeAnchors[seed.node.id]);
        expect(p.dx.isFinite && p.dy.isFinite, isTrue);
        expect(p.dx, inInclusiveRange(0, 1440));
        expect(p.dy, inInclusiveRange(0, 900));
        final QatReliefHit? hit = a.hitTest(p);
        expect(hit, isNotNull);
        expect(hit!.recordId, seed.node.id);
        expect(hit.gloss, contains(seed.node.evidenceLabel));
      }
      expect(a.hitTest(const Offset(2, 2)), isNull);
      expect(a.strands, isNotEmpty);
      expect(a.landing.dx, lessThan(a.kernel.dx));
    });
  });

  group('Relief shell interaction', () {
    testWidgets('defaults to THE RELIEF and 1-5 / 0 navigate while all old views remain', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      await _pump(tester, gateway);
      expect(tester.takeException(), isNull);
      expect(find.byKey(const ValueKey<String>('core-relief')), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('core-live-caption')), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('nav-0')), findsNothing);
      expect(find.text('AGENT FLIGHT RECORDER // v1.0'), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('core-kill-state')), findsOneWidget);
      expect(find.textContaining('ESC ×2 // ARMED'), findsOneWidget);

      await _key(tester, LogicalKeyboardKey.digit2);
      expect(find.text('ATTACK SURFACE'), findsWidgets);
      await _key(tester, LogicalKeyboardKey.digit0);
      expect(find.byKey(const ValueKey<String>('core-relief')), findsOneWidget);
      await _key(tester, LogicalKeyboardKey.digit5);
      expect(find.text('SIJILL EVIDENCE'), findsWidgets);
      await _key(tester, LogicalKeyboardKey.home);
      expect(find.byKey(const ValueKey<String>('core-relief')), findsOneWidget);
      await _key(tester, LogicalKeyboardKey.digit1);
      expect(find.text('COMMAND DECK'), findsOneWidget);
      await _dispose(tester);
    });

    testWidgets('Ctrl+K palette opens, filters and navigates; shortcut sheet closes with Esc', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      await _pump(tester, gateway);
      await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyK);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
      await _settle(tester);
      expect(find.byKey(const ValueKey<String>('core-palette')), findsOneWidget);
      await tester.enterText(find.byKey(const ValueKey<String>('core-palette-input')), 'sijill');
      await _settle(tester);
      expect(find.byKey(const ValueKey<String>('palette-action-sijill')), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey<String>('palette-action-sijill')));
      await _settle(tester);
      expect(find.text('SIJILL EVIDENCE'), findsWidgets);

      await _key(tester, LogicalKeyboardKey.digit0);
      await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyK);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
      await _settle(tester);
      await tester.enterText(find.byKey(const ValueKey<String>('core-palette-input')), 'shortcut');
      await _settle(tester);
      await tester.tap(find.byKey(const ValueKey<String>('palette-action-shortcuts')));
      await _settle(tester);
      expect(find.byKey(const ValueKey<String>('core-shortcuts-sheet')), findsOneWidget);
      await _key(tester, LogicalKeyboardKey.escape);
      expect(find.byKey(const ValueKey<String>('core-shortcuts-sheet')), findsNothing);
      await _dispose(tester);
    });

    testWidgets('slash focuses the command line; Space pauses motion; side planes slide in and out', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      await _pump(tester, gateway, motion: true);
      await _key(tester, LogicalKeyboardKey.slash);
      expect(find.text('COMMAND DECK'), findsOneWidget);
      final TextField input = tester.widget<TextField>(find.byKey(const ValueKey<String>('command-input')));
      expect(input.focusNode?.hasFocus, isTrue);
      await _key(tester, LogicalKeyboardKey.escape);
      await _key(tester, LogicalKeyboardKey.digit0);
      await _key(tester, LogicalKeyboardKey.space);
      expect(find.byKey(const ValueKey<String>('core-motion-paused')), findsOneWidget);
      expect(find.text('MOTION PAUSED'), findsOneWidget);
      await _key(tester, LogicalKeyboardKey.space);
      expect(find.byKey(const ValueKey<String>('core-motion-paused')), findsNothing);

      await _key(tester, LogicalKeyboardKey.keyD);
      await tester.pump(const Duration(milliseconds: 320));
      expect(find.byKey(const ValueKey<String>('core-c-plane')).hitTestable(), findsOneWidget);
      expect(find.textContaining('CANDIDATE DIFF'), findsOneWidget);
      await _key(tester, LogicalKeyboardKey.escape);
      await tester.pump(const Duration(milliseconds: 320));
      expect(find.byKey(const ValueKey<String>('core-c-plane')).hitTestable(), findsNothing);

      await _key(tester, LogicalKeyboardKey.keyS);
      await tester.pump(const Duration(milliseconds: 320));
      expect(find.byKey(const ValueKey<String>('core-sijill-plane')).hitTestable(), findsOneWidget);
      expect(find.text('SIJILL // MERKLE-DAG'), findsOneWidget);
      await _key(tester, LogicalKeyboardKey.escape);
      await _dispose(tester);
    });

    testWidgets('[ ] scrub checkout, R replays, T toggles and Esc returns live; V verifies and seals', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = await _pump(tester, gateway);
      await _key(tester, LogicalKeyboardKey.bracketLeft);
      expect(controller.isTimeTravel, isTrue);
      expect(controller.selectedTimelineIndex, 7);
      expect(find.byKey(const ValueKey<String>('core-replay-caption')), findsOneWidget);
      await _key(tester, LogicalKeyboardKey.bracketLeft);
      expect(controller.selectedTimelineIndex, 6);
      await _key(tester, LogicalKeyboardKey.bracketRight);
      expect(controller.selectedTimelineIndex, 7);
      await _key(tester, LogicalKeyboardKey.escape);
      expect(controller.isTimeTravel, isFalse);
      expect(controller.selectedTimelineIndex, 8);

      await _key(tester, LogicalKeyboardKey.keyR);
      expect(controller.isTimeTravel, isTrue);
      await _key(tester, LogicalKeyboardKey.keyT);
      expect(controller.isTimeTravel, isFalse);
      await _key(tester, LogicalKeyboardKey.keyT);
      expect(controller.isTimeTravel, isTrue);
      await _key(tester, LogicalKeyboardKey.escape);
      expect(controller.isTimeTravel, isFalse);

      await _key(tester, LogicalKeyboardKey.keyV);
      await tester.pump(const Duration(milliseconds: 100));
      await tester.pump(const Duration(milliseconds: 100));
      expect(controller.lastProof, isNotNull);
      expect(controller.lastProof!.verified, isTrue);
      expect(gateway.calls, contains('exportProof:json'));
      expect(find.textContaining('PROOF VERIFIED'), findsOneWidget);
      await _dispose(tester);
    });

    testWidgets('hover gives a one-line gloss, click opens the evidence sheet, replay and close work', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = await _pump(tester, gateway);
      final QatReliefData data = QatReliefData.derive(
        snapshot: controller.snapshot,
        topology: controller.displayedTopology,
        frameRecords: controller.displayedTimeline,
        displayedRecords: controller.displayedRecordCount,
        replay: false,
        syncError: '',
        lastProof: null,
      );
      final QatReliefScene scene = QatReliefScene.compute(data, const Size(1440, 900));
      final Offset point = scene.nodeAnchors[fqVulnerabilityId]!;
      final TestGesture mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
      await mouse.addPointer(location: point);
      await mouse.moveTo(point);
      await _settle(tester);
      expect(find.byKey(const ValueKey<String>('core-gloss')), findsOneWidget);
      expect(find.textContaining('Unbounded header length'), findsWidgets);
      await tester.tapAt(point);
      await _settle(tester);
      expect(find.byKey(const ValueKey<String>('core-evidence-sheet')), findsOneWidget);
      expect(find.textContaining('Unbounded header length'), findsWidgets);
      expect(find.byKey(const ValueKey<String>('core-sheet-signature')), findsOneWidget);
      expect(find.text('CHAIN VERIFIED'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey<String>('core-sheet-replay')));
      await _settle(tester);
      expect(controller.isTimeTravel, isTrue);
      expect(controller.selectedTimelineIndex, 3);
      await _key(tester, LogicalKeyboardKey.escape);
      expect(find.byKey(const ValueKey<String>('core-evidence-sheet')), findsNothing);
      expect(controller.isTimeTravel, isTrue);
      await mouse.removePointer();
      await _dispose(tester);
    });

    testWidgets('kill pill arms/resets without single-click trigger; empty mint command runs', (WidgetTester tester) async {
      final Map<String, dynamic> fixture = qatSampleSnapshot();
      fixture['kill_switch'] = <String, dynamic>{'armed': false, 'generation': 0, 'triggered': false};
      final ScriptedQatGateway gateway = ScriptedQatGateway(fixture);
      final QatController controller = await _pump(tester, gateway);
      expect(find.textContaining('ESC ×2 // DISARMED'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey<String>('core-kill-pill')));
      await _settle(tester);
      expect(gateway.calls, contains('armKillSwitch'));
      expect(controller.snapshot!.killSwitch.armed, isTrue);
      expect(controller.snapshot!.killSwitch.generation, 1);
      expect(find.textContaining('ESC ×2 // ARMED'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey<String>('core-kill-pill')));
      await _settle(tester);
      expect(gateway.calls, contains('resetKillSwitch'));
      expect(controller.snapshot!.killSwitch.generation, 0);
      await _dispose(tester);

      final ScriptedQatGateway emptyGateway = ScriptedQatGateway(qatEmptySnapshot());
      await _pump(tester, emptyGateway);
      expect(find.text('NO RECORDS — 0 verified'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey<String>('core-empty-mint')));
      await _settle(tester);
      expect(emptyGateway.calls, contains('command:scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h'));
      await _dispose(tester);
    });
  });
}
