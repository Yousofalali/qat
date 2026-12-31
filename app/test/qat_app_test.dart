// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:qat/qat_app.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/state/qat_controller.dart';

import 'fixtures/qat_fixtures.dart';
import 'support/scripted_gateway.dart';

Future<void> settleHud(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 40));
  await tester.pump(const Duration(milliseconds: 40));
}

Future<void> disposeHud(WidgetTester tester) async {
  await tester.pumpWidget(const SizedBox.shrink());
  await tester.pump();
}

Future<QatController> pumpHud(
  WidgetTester tester,
  ScriptedQatGateway gateway, {
  Size size = const Size(1440, 920),
  bool initialize = true,
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  final QatController controller = QatController(gateway: gateway, pollInterval: null);
  if (initialize) await controller.initialize();
  await tester.pumpWidget(QatApp(controller: controller, motion: false, shaderEnabled: false));
  await settleHud(tester);
  return controller;
}

Future<void> tapKey(WidgetTester tester, String key) async {
  final Finder finder = find.byKey(ValueKey<String>(key));
  expect(finder, findsOneWidget, reason: 'missing key $key');
  await tester.ensureVisible(finder);
  await tester.pump();
  await tester.tap(finder);
  await settleHud(tester);
}

Future<void> goToView(WidgetTester tester, int index) async {
  final Finder nav = find.byKey(ValueKey<String>('nav-$index'));
  if (nav.evaluate().isNotEmpty) {
    await tapKey(tester, 'nav-$index');
    return;
  }
  final List<LogicalKeyboardKey> digits = <LogicalKeyboardKey>[
    LogicalKeyboardKey.digit1,
    LogicalKeyboardKey.digit2,
    LogicalKeyboardKey.digit3,
    LogicalKeyboardKey.digit4,
    LogicalKeyboardKey.digit5,
  ];
  await tester.sendKeyEvent(digits[index]);
  await settleHud(tester);
}

void main() {
  const List<String> viewTitles = <String>[
    'COMMAND DECK',
    'ATTACK SURFACE',
    'BINARY & FORGE',
    'RSI & SKILL FORGE',
    'SIJILL EVIDENCE',
  ];

  group('HUD shell', () {
    for (final Size size in <Size>[const Size(1440, 920), const Size(1100, 700)]) {
      testWidgets('all five views render without overflow at ${size.width.toInt()}x${size.height.toInt()}', (WidgetTester tester) async {
        final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
        final QatController controller = await pumpHud(tester, gateway, size: size);
        expect(tester.takeException(), isNull);
        expect(find.byKey(const ValueKey<String>('core-relief')), findsOneWidget);
        expect(find.byKey(const ValueKey<String>('core-live-caption')), findsOneWidget);
        expect(find.text('AGENT FLIGHT RECORDER // v1.0'), findsOneWidget);
        expect(find.text('QAT'), findsOneWidget);
        for (int index = 0; index < viewTitles.length; index++) {
          await goToView(tester, index);
          expect(tester.takeException(), isNull, reason: 'view $index at ${size.width}x${size.height}');
          expect(find.text(viewTitles[index]), findsWidgets, reason: 'view $index title');
        }
        expect(controller.hasSnapshot, isTrue);
        await disposeHud(tester);
      });
    }

    testWidgets('an all-empty snapshot shows honest empty states in every view', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatEmptySnapshot());
      await pumpHud(tester, gateway);
      expect(tester.takeException(), isNull);
      expect(find.text('NO RECORDS — 0 verified'), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('core-empty-mint')), findsOneWidget);
      await goToView(tester, 0);
      expect(find.text('COMMAND DECK'), findsOneWidget);
      expect(find.text('SCOPE · DEFAULT-DENY'), findsOneWidget);

      await goToView(tester, 1);
      expect(tester.takeException(), isNull);
      expect(find.text('NO OBJECTS IN THIS FRAME'), findsOneWidget);
      expect(find.text('NO LEDGER RECORDS TO SCRUB'), findsNothing); // painted in canvas, not a Text widget

      await goToView(tester, 2);
      expect(tester.takeException(), isNull);
      expect(find.text('NO ARTIFACT ON THE FORGE TABLE'), findsOneWidget);

      await goToView(tester, 3);
      expect(tester.takeException(), isNull);
      expect(find.text('NO TOOLS HOT-MOUNTED'), findsOneWidget);
      expect(find.text('NO SKILLS REGISTERED'), findsOneWidget);

      await goToView(tester, 4);
      expect(tester.takeException(), isNull);
      expect(find.text('NO LEDGER RECORDS'), findsOneWidget);
      expect(find.text('NO PROOF EXPORTED IN THIS SESSION'), findsOneWidget);
      expect(find.text('NO LEDGER'), findsOneWidget);
      await disposeHud(tester);
    });
  });

  group('Sovereign Command Deck', () {
    testWidgets('executes Arabic input and quick chips, arms/resets kill switch, toggles local STT preference', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = await pumpHud(tester, gateway);
      await goToView(tester, 0);
      expect(find.text('ROUTE · LOCAL / FORCED LOCAL'), findsOneWidget);
      expect(find.text('SCOPE · 1 ACTIVE'), findsOneWidget);
      expect(find.text('ARMED'), findsWidgets);
      expect(find.text('GEN 007'), findsWidgets);
      expect(find.text('TRIGGERED'), findsOneWidget);

      await tester.enterText(find.byKey(const ValueKey<String>('command-input')), 'حالة');
      await tester.tap(find.byKey(const ValueKey<String>('command-submit')));
      await settleHud(tester);
      expect(gateway.calls, contains('command:status'));
      expect(gateway.calls, isNot(contains('command:حالة')));
      expect(controller.terminal.last.input, 'حالة');
      expect(find.textContaining('route local'), findsWidgets);
      expect(find.textContaining('dispatch · status'), findsOneWidget);

      await tapKey(tester, 'quick-status');
      expect(gateway.calls.where((String call) => call == 'command:status').length, 2);

      await tapKey(tester, 'kill-arm');
      expect(gateway.calls, contains('armKillSwitch'));
      expect(controller.snapshot!.killSwitch.generation, 8);
      expect(controller.killNoticeError, isFalse);
      expect(find.text('GEN 008'), findsWidgets);
      expect(find.text('008'), findsWidgets);

      await tapKey(tester, 'kill-reset');
      expect(gateway.calls, contains('resetKillSwitch'));
      expect(controller.snapshot!.killSwitch.generation, 0);
      expect(controller.snapshot!.killSwitch.armed, isTrue);
      expect(find.text('GEN 000'), findsWidgets);
      expect(find.textContaining('Reset acknowledged'), findsOneWidget);

      expect(controller.sttPreference, isFalse);
      expect(find.text('PREFERENCE OFF · AUDIO NOT CAPTURED'), findsOneWidget);
      await tapKey(tester, 'stt-toggle');
      expect(controller.sttPreference, isTrue);
      expect(find.text('PREFERENCE ON · AUDIO NOT CAPTURED'), findsOneWidget);
      expect(find.textContaining('ONNX Whisper activates when model files exist'), findsOneWidget);
      expect(find.textContaining('Audio capture is not wired in this build'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });

    testWidgets('a rejected kill-switch arm is shown as a fault and does not fabricate a state change', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatEmptySnapshot());
      gateway.armShouldFail = true;
      final QatController controller = await pumpHud(tester, gateway);
      await goToView(tester, 0);
      expect(find.text('DISARMED'), findsOneWidget);
      await tapKey(tester, 'kill-arm');
      expect(controller.killNoticeError, isTrue);
      expect(find.textContaining('kill-switch hook wiring is pending'), findsOneWidget);
      expect(controller.snapshot!.killSwitch.armed, isFalse);
      expect(controller.snapshot!.killSwitch.generation, 0);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });
  });

  group('Topology and time-travel', () {
    testWidgets('shows dossier, traps, mesh, evidence and scrubs through checkout then returns live', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = await pumpHud(tester, gateway);
      await goToView(tester, 1);
      expect(tester.takeException(), isNull);
      expect(find.text('FRAME · LIVE'), findsOneWidget);
      expect(find.text('gatekeeper.exe : TCP/7443'), findsOneWidget);
      expect(find.text('OBSERVED'), findsWidgets);
      expect(find.text('DECEPTION TRAPS'), findsOneWidget);
      expect(find.textContaining('DNSObelisk'), findsOneWidget);
      expect(find.text('MESH HEALTH'), findsOneWidget);
      expect(find.text('jeddah-edge-01'), findsOneWidget);
      expect(find.text('EVIDENCE HEAD'), findsOneWidget);

      final Finder scrubber = find.byKey(const ValueKey<String>('topology-scrubber'));
      expect(scrubber, findsOneWidget);
      final Rect track = tester.getRect(scrubber);
      final int count = controller.timeline.length;
      final Offset firstTick = Offset(track.left + 5 + (track.width - 10) * 0 / count, track.center.dy);
      await tester.tapAt(firstTick);
      await settleHud(tester);
      expect(gateway.calls, contains('checkout:$fqHostId'));
      expect(controller.isTimeTravel, isTrue);
      expect(controller.displayedTopology.nodes, hasLength(1));
      expect(controller.displayedTopology.edges, isEmpty);
      expect(find.text('TIME-TRAVEL'), findsOneWidget);
      expect(find.textContaining('CHECKOUT'), findsWidgets);
      expect(tester.takeException(), isNull);

      await tapKey(tester, 'topology-live');
      expect(gateway.calls, contains('snapshot'));
      expect(controller.isTimeTravel, isFalse);
      expect(controller.displayedTopology.nodes, hasLength(5));
      expect(find.text('FRAME · LIVE'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });

    testWidgets('a checkout rejection surfaces in the timeline dock', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = await pumpHud(tester, gateway);
      await goToView(tester, 1);
      gateway.checkoutShouldFail = true;
      final Finder scrubber = find.byKey(const ValueKey<String>('topology-scrubber'));
      final Rect track = tester.getRect(scrubber);
      await tester.tapAt(Offset(track.left + 5 + (track.width - 10) * 2 / controller.timeline.length, track.center.dy));
      await settleHud(tester);
      expect(controller.checkoutError, contains('rejected by the ledger'));
      expect(find.textContaining('rejected by the ledger'), findsOneWidget);
      expect(controller.isTimeTravel, isFalse);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });
  });

  group('Binary & Forge Workbench', () {
    testWidgets('renders hex, typed-C, CFG/call graph, fuzz and side-by-side patch panes', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      await pumpHud(tester, gateway);
      await goToView(tester, 2);
      expect(tester.takeException(), isNull);
      expect(find.textContaining('gatekeeper.exe'), findsWidgets);
      expect(find.text('HEX WINDOW'), findsOneWidget);
      expect(find.text('TYPED-C'), findsOneWidget);
      expect(find.text('CONTROL FLOW'), findsOneWidget);
      expect(find.text('FUZZ TELEMETRY'), findsOneWidget);
      expect(find.text('PATCH SYNTHESIS'), findsOneWidget);
      expect(find.textContaining('len == 0 || len > 4096'), findsOneWidget);
      expect(find.textContaining('start_audit'), findsOneWidget);
      expect(find.textContaining('SIGSEGV'), findsOneWidget);
      expect(find.text('64.5%'), findsOneWidget);
      expect(find.text('128,450'), findsOneWidget);
      expect(find.text('BASELINE'), findsOneWidget);
      expect(find.text('CANDIDATE'), findsOneWidget);

      await tapKey(tester, 'cfg-tab-calls');
      expect(tester.takeException(), isNull);
      expect(find.text('CALL GRAPH'), findsOneWidget);
      await tapKey(tester, 'cfg-tab-blocks');
      expect(find.text('CFG BLOCKS'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });

    testWidgets('empty workbench accepts a path, reports a failed analysis, then populates on success', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatEmptySnapshot());
      final QatController controller = await pumpHud(tester, gateway);
      await goToView(tester, 2);
      expect(find.text('NO ARTIFACT ON THE FORGE TABLE'), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('analyze-path-input')), findsOneWidget);

      await tester.enterText(find.byKey(const ValueKey<String>('analyze-path-input')), 'missing.exe');
      await tapKey(tester, 'analyze-button');
      expect(gateway.calls, contains('analyze:missing.exe'));
      expect(controller.analyzeNoticeError, isTrue);
      expect(find.textContaining('binary not found: missing.exe'), findsOneWidget);
      expect(controller.snapshot!.workbench, isNull);
      expect(tester.takeException(), isNull);

      await tester.enterText(find.byKey(const ValueKey<String>('analyze-path-input')), 'C:\\lab\\bin\\gateway.exe');
      await tapKey(tester, 'analyze-button');
      expect(gateway.calls, contains('analyze:C:\\lab\\bin\\gateway.exe'));
      expect(controller.analyzeNoticeError, isFalse);
      expect(controller.snapshot!.workbench, isNotNull);
      expect(find.text('NO ARTIFACT ON THE FORGE TABLE'), findsNothing);
      expect(find.textContaining('gatekeeper.exe'), findsWidgets);
      expect(find.textContaining('len == 0 || len > 4096'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });
  });

  group('RSI & Skill Forge', () {
    testWidgets('shows tools, skills, sandbox status and invokes synthesis', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = await pumpHud(tester, gateway);
      await goToView(tester, 3);
      expect(tester.takeException(), isNull);
      expect(find.text('zword-decompile'), findsOneWidget);
      expect(find.text('pcap-triage'), findsWidgets);
      expect(find.text('leanrea-route'), findsOneWidget);
      expect(find.text('HOT-MOUNTED'), findsOneWidget);
      expect(find.text('SANDBOX 12/12'), findsOneWidget);
      expect(find.text('UNSIGNED'), findsOneWidget);
      expect(find.textContaining('wasm32-wasip2 build'), findsOneWidget);

      await tapKey(tester, 'rsi-synthesize');
      expect(gateway.calls, contains('rsiSynthesize'));
      expect(controller.rsiNoticeError, isFalse);
      expect(find.textContaining('synthesized pcap-triage'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });

    testWidgets('empty registries show honest states and synthesis fills them', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatEmptySnapshot());
      final QatController controller = await pumpHud(tester, gateway);
      await goToView(tester, 3);
      expect(find.text('NO TOOLS HOT-MOUNTED'), findsOneWidget);
      expect(find.text('NO SKILLS REGISTERED'), findsOneWidget);
      expect(find.text('AWAITING SYNTHESIS'), findsOneWidget);

      await tapKey(tester, 'rsi-synthesize');
      expect(gateway.calls, contains('rsiSynthesize'));
      expect(controller.snapshot!.rsi.tools, hasLength(2));
      expect(find.text('zword-decompile'), findsOneWidget);
      expect(find.text('leanrea-route'), findsOneWidget);
      expect(find.text('NO TOOLS HOT-MOUNTED'), findsNothing);
      expect(find.textContaining('synthesized pcap-triage'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });

    testWidgets('a core-reported synthesis error is shown verbatim', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatEmptySnapshot())..rsiShouldFail = true;
      final QatController controller = await pumpHud(tester, gateway);
      await goToView(tester, 3);
      await tapKey(tester, 'rsi-synthesize');
      expect(controller.rsiNoticeError, isTrue);
      expect(find.textContaining('RSI engine is not connected in this build'), findsOneWidget);
      expect(find.text('NO TOOLS HOT-MOUNTED'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });
  });

  group('Sijill Evidence Capsule', () {
    testWidgets('shows integrity, counts, ledger rows and JSON + Markdown proof receipts', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = await pumpHud(tester, gateway);
      await goToView(tester, 4);
      expect(tester.takeException(), isNull);
      expect(find.text('CHAIN ATTESTED'), findsOneWidget);
      expect(find.text('INTEGRITY VERIFIED'), findsOneWidget);
      expect(find.text('OBSERVED'), findsWidgets);
      expect(find.text('INFERRED'), findsWidgets);
      expect(find.text('EVIDENCE HEAD'), findsOneWidget);
      expect(find.text('LEDGER RECORDS'), findsOneWidget);
      expect(find.textContaining('gatekeeper.exe : TCP/7443'), findsWidgets);
      expect(find.text('NO PROOF EXPORTED IN THIS SESSION'), findsOneWidget);
      expect(find.textContaining(fqHeadId), findsOneWidget);

      await tapKey(tester, 'export-json');
      expect(gateway.calls, contains('exportProof:json'));
      final QatProofExport? jsonProof = controller.lastProof;
      expect(jsonProof, isNotNull);
      expect(find.byKey(const ValueKey<String>('proof-receipt')), findsOneWidget);
      expect(find.text('C:\\qat\\proofs\\sijill-20261220T140638Z.qat-proof'), findsOneWidget);
      expect(find.text(fqProofSha), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('proof-verify-badge')), findsOneWidget);
      expect(find.text('VERIFIED'), findsWidgets);
      expect(find.text('SIGNED · .QAT-PROOF'), findsOneWidget);
      expect(find.text('NO PROOF EXPORTED IN THIS SESSION'), findsNothing);
      expect(tester.takeException(), isNull);

      await tapKey(tester, 'export-md');
      expect(gateway.calls, contains('exportProof:md'));
      expect(controller.lastProof!.format, 'md');
      expect(find.text('C:\\qat\\proofs\\sijill-20261220T140638Z.md'), findsOneWidget);
      expect(find.text('SIGNED · MARKDOWN'), findsOneWidget);
      expect(find.text(fqProofSha), findsOneWidget);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });

    testWidgets('a failed export reports the core error and keeps the previous receipt', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = await pumpHud(tester, gateway);
      await goToView(tester, 4);
      await tapKey(tester, 'export-json');
      final QatProofExport? previous = controller.lastProof;
      expect(previous, isNotNull);
      gateway.exportShouldFail = true;
      await tapKey(tester, 'export-md');
      expect(controller.proofError, contains('not writable'));
      expect(controller.lastProof, same(previous));
      expect(find.textContaining('proof directory is not writable'), findsOneWidget);
      expect(find.text('C:\\qat\\proofs\\sijill-20261220T140638Z.qat-proof'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });
  });

  group('failure and degraded states', () {
    testWidgets('initialization failure shows the offline capsule and retry restores the HUD', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      gateway.initError = 'runtime home is not writable';
      final QatController controller = await pumpHud(tester, gateway);
      expect(controller.hasSnapshot, isFalse);
      expect(find.text('QAT CORE UNREACHABLE'), findsOneWidget);
      expect(find.textContaining('runtime home is not writable'), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('retry-core')), findsOneWidget);
      expect(tester.takeException(), isNull);

      gateway.initError = null;
      await tapKey(tester, 'retry-core');
      await settleHud(tester);
      expect(controller.hasSnapshot, isTrue);
      expect(find.byKey(const ValueKey<String>('core-live-caption')), findsOneWidget);
      expect(find.text('QAT CORE UNREACHABLE'), findsNothing);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });

    testWidgets('a degraded poll keeps the HUD data and exposes a link fault tag', (WidgetTester tester) async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = await pumpHud(tester, gateway);
      gateway.failNextSnapshot = true;
      await controller.refreshSnapshot(quiet: true);
      await settleHud(tester);
      expect(controller.hasSnapshot, isTrue);
      expect(controller.isConnected, isFalse);
      expect(find.byKey(const ValueKey<String>('core-degraded-caption')), findsOneWidget);
      expect(find.textContaining('CORE LINK DEGRADED'), findsOneWidget);
      await goToView(tester, 0);
      expect(find.byKey(const ValueKey<String>('topbar-degraded')), findsOneWidget);
      expect(find.text('LINK DEGRADED'), findsOneWidget);
      expect(find.text('COMMAND DECK'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await disposeHud(tester);
    });
  });
}
