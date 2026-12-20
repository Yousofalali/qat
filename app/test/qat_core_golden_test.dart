import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:qat/qat_app.dart';
import 'package:qat/src/model/qat_relief.dart';
import 'package:qat/src/services/qat_window.dart';
import 'package:qat/src/state/qat_controller.dart';

import 'fixtures/qat_fixtures.dart';
import 'support/golden_fonts.dart';
import 'support/scripted_gateway.dart';

Future<QatController> _pumpCore(
  WidgetTester tester,
  ScriptedQatGateway gateway, {
  Size size = const Size(1440, 900),
  bool initialize = true,
  Future<void> Function(QatController controller)? beforePump,
  Future<void> Function(WidgetTester tester, QatController controller)? beforeGolden,
  String goldenName = 'core_live.png',
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  final QatController controller = QatController(gateway: gateway, pollInterval: null);
  if (initialize) await controller.initialize();
  if (beforePump != null) await beforePump(controller);
  await tester.pumpWidget(
    RepaintBoundary(
      key: const ValueKey<String>('golden-root'),
      child: QatApp(controller: controller, motion: false, shaderEnabled: true),
    ),
  );
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 120));
  await tester.pump(const Duration(milliseconds: 120));
  final BuildContext shellContext = tester.element(find.byType(QatApp));
  await tester.runAsync(() async {
    await precacheImage(const AssetImage('assets/brand/qat-emblem.png'), shellContext);
  });
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 80));
  if (beforeGolden != null) await beforeGolden(tester, controller);
  expect(tester.takeException(), isNull);
  await expectLater(find.byKey(const ValueKey<String>('golden-root')), matchesGoldenFile('goldens/$goldenName'));
  return controller;
}

Future<void> _disposeCore(WidgetTester tester) async {
  await tester.pumpWidget(const SizedBox.shrink());
  await tester.pump();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(loadGoldenFonts);

  testWidgets('golden: initializing trust core (boot)', (WidgetTester tester) async {
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
    await _pumpCore(tester, gateway, initialize: false, goldenName: 'core_boot.png');
    expect(find.text('INITIALIZING TRUST CORE'), findsOneWidget);
    await _disposeCore(tester);
  });

  testWidgets('golden: empty first-run relief', (WidgetTester tester) async {
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatEmptySnapshot());
    await _pumpCore(tester, gateway, goldenName: 'core_empty.png');
    expect(find.text('NO RECORDS — 0 verified'), findsOneWidget);
    await _disposeCore(tester);
  });

  testWidgets('golden: live verified relief at 1440x900', (WidgetTester tester) async {
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
    await _pumpCore(tester, gateway, goldenName: 'core_live.png');
    expect(find.textContaining('records ·'), findsOneWidget);
    await _disposeCore(tester);
  });

  testWidgets('golden: alert / tampered chain', (WidgetTester tester) async {
    final Map<String, dynamic> tampered = qatSampleSnapshot();
    final Map<String, dynamic> evidence = tampered['evidence'] as Map<String, dynamic>;
    evidence['verified'] = false;
    evidence['issues'] = <String>[
      'record 07: sha256 mismatch on 77008811… (expected 9c1d4f0a…, found 7a1f0c32…)',
    ];
    (tampered['doctor'] as Map<String, dynamic>)['ledger_ok'] = false;
    final ScriptedQatGateway gateway = ScriptedQatGateway(tampered);
    await _pumpCore(tester, gateway, goldenName: 'core_alert.png');
    expect(find.textContaining('INVALID · record 07'), findsOneWidget);
    await _disposeCore(tester);
  });

  testWidgets('golden: replay / historical checkout', (WidgetTester tester) async {
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
    await _pumpCore(tester, gateway, goldenName: 'core_replay.png', beforePump: (QatController controller) async {
      await controller.checkoutAt(3);
    });
    expect(find.byKey(const ValueKey<String>('core-replay-caption')), findsOneWidget);
    await _disposeCore(tester);
  });

  testWidgets('golden: degraded link with cached evidence', (WidgetTester tester) async {
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
    await _pumpCore(tester, gateway, goldenName: 'core_degraded.png', beforePump: (QatController controller) async {
      gateway.failNextSnapshot = true;
      await controller.refreshSnapshot(quiet: true);
    });
    expect(find.textContaining('CORE LINK DEGRADED'), findsOneWidget);
    await _disposeCore(tester);
  });

  testWidgets('golden: proof verified seal', (WidgetTester tester) async {
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
    await _pumpCore(tester, gateway, goldenName: 'core_proof.png', beforePump: (QatController controller) async {
      await controller.exportProof('json');
    });
    expect(find.textContaining('PROOF VERIFIED'), findsOneWidget);
    await _disposeCore(tester);
  });

  testWidgets('golden: live verified relief at 1920x1080', (WidgetTester tester) async {
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
    await _pumpCore(tester, gateway, size: const Size(1920, 1080), goldenName: 'core_live_1920.png');
    await _disposeCore(tester);
  });

  testWidgets('golden: typed-C diff glass plane', (WidgetTester tester) async {
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
    await _pumpCore(tester, gateway, goldenName: 'core_c_plane.png', beforeGolden: (WidgetTester tester, QatController controller) async {
      await tester.sendKeyEvent(LogicalKeyboardKey.keyD);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 340));
    });
    expect(find.byKey(const ValueKey<String>('core-c-plane')), findsOneWidget);
    await _disposeCore(tester);
  });

  testWidgets('golden: Sijill glass plane and evidence sheet', (WidgetTester tester) async {
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
    await _pumpCore(tester, gateway, goldenName: 'core_sijill_plane.png', beforeGolden: (WidgetTester tester, QatController controller) async {
      await tester.sendKeyEvent(LogicalKeyboardKey.keyS);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 340));
    });
    await _disposeCore(tester);
  });

  testWidgets('golden: evidence sheet on selected record', (WidgetTester tester) async {
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
    QatReliefScene? scene;
    await _pumpCore(
      tester,
      gateway,
      goldenName: 'core_evidence_sheet.png',
      beforeGolden: (WidgetTester tester, QatController controller) async {
        final QatReliefData data = QatReliefData.derive(
          snapshot: controller.snapshot,
          topology: controller.displayedTopology,
          frameRecords: controller.displayedTimeline,
          displayedRecords: controller.displayedRecordCount,
          replay: false,
          syncError: '',
          lastProof: null,
        );
        scene = QatReliefScene.compute(data, const Size(1440, 900));
        final Offset anchor = scene!.nodeAnchors[fqVulnerabilityId]!;
        await tester.tapAt(anchor);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 200));
      },
    );
    expect(scene, isNotNull);
    expect(find.byKey(const ValueKey<String>('core-evidence-sheet')), findsOneWidget);
    await _disposeCore(tester);
  });

  testWidgets('golden: hover-only frameless window controls', (WidgetTester tester) async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
      qatWindowChannel,
      (MethodCall call) async {
        if (call.method == 'isMaximized') return false;
        return null;
      },
    );
    addTearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(qatWindowChannel, null);
    });
    final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
    final TestGesture mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await _pumpCore(
      tester,
      gateway,
      goldenName: 'core_window_controls_hover.png',
      beforeGolden: (WidgetTester tester, QatController controller) async {
        await mouse.addPointer(location: const Offset(4, 4));
        await mouse.moveTo(const Offset(1440 - 16 - 54, 24));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 220));
      },
    );
    expect(
      tester.widget<AnimatedOpacity>(find.byKey(const ValueKey<String>('window-controls-reveal'))).opacity,
      1,
    );
    expect(find.byKey(const ValueKey<String>('window-minimize')).hitTestable(), findsOneWidget);
    expect(find.byKey(const ValueKey<String>('window-close')).hitTestable(), findsOneWidget);
    await mouse.removePointer();
    await tester.pump();
    await _disposeCore(tester);
  });
}
