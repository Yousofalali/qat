import 'package:flutter/gestures.dart';
// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:qat/qat_app.dart';
import 'package:qat/src/services/qat_window.dart';
import 'package:qat/src/state/qat_controller.dart';

import 'fixtures/qat_fixtures.dart';
import 'support/scripted_gateway.dart';

class _WindowChannelMock {
  final List<MethodCall> calls = <MethodCall>[];
  bool maximized = false;

  Future<Object?> handle(MethodCall call) async {
    calls.add(call);
    if (call.method == 'isMaximized') return maximized;
    if (call.method == 'toggleMaximize') {
      maximized = !maximized;
      return maximized;
    }
    return null;
  }

  int count(String method) =>
      calls.where((MethodCall call) => call.method == method).length;
}

Future<QatController> _pumpHud(
  WidgetTester tester,
  ScriptedQatGateway gateway, {
  Size size = const Size(1440, 920),
  QatController? controller,
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  final QatController active =
      controller ?? QatController(gateway: gateway, pollInterval: null);
  if (!active.initialized) {
    await active.initialize();
  }
  await tester.pumpWidget(
    QatApp(controller: active, motion: false, shaderEnabled: false),
  );
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 100));
  return active;
}

Future<void> _disposeHud(WidgetTester tester) async {
  await tester.pumpWidget(const SizedBox.shrink());
  await tester.pump();
}

Future<TestGesture> _mouseAt(WidgetTester tester, Offset position) async {
  final TestGesture mouse = await tester.createGesture(
    kind: PointerDeviceKind.mouse,
  );
  await mouse.addPointer(location: const Offset(4, 4));
  await mouse.moveTo(position);
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 180));
  return mouse;
}

void main() {
  late _WindowChannelMock channel;

  setUp(() {
    channel = _WindowChannelMock();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(qatWindowChannel, channel.handle);
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(qatWindowChannel, null);
  });

  group('frameless window chrome', () {
    testWidgets(
      'hover-only controls reveal and drive minimize, maximize/restore and close through qat/window',
      (WidgetTester tester) async {
        final ScriptedQatGateway gateway = ScriptedQatGateway(
          qatSampleSnapshot(),
        );
        await _pumpHud(tester, gateway);

        final Finder reveal = find.byKey(
          const ValueKey<String>('window-controls-reveal'),
        );
        expect(reveal, findsOneWidget);
        expect(tester.widget<AnimatedOpacity>(reveal).opacity, 0);
        expect(
          find.byKey(const ValueKey<String>('window-minimize')).hitTestable(),
          findsNothing,
        );

        final TestGesture mouse = await _mouseAt(
          tester,
          const Offset(1440 - 16 - 54, 24),
        );
        expect(tester.widget<AnimatedOpacity>(reveal).opacity, 1);
        expect(
          find.byKey(const ValueKey<String>('window-minimize')).hitTestable(),
          findsOneWidget,
        );

        final Finder minimize = find.byKey(
          const ValueKey<String>('window-minimize'),
        );
        await mouse.down(tester.getCenter(minimize));
        await mouse.up();
        await tester.pump();
        expect(channel.count('minimize'), 1);

        final Finder maximize = find.byKey(
          const ValueKey<String>('window-maximize'),
        );
        await mouse.down(tester.getCenter(maximize));
        await mouse.up();
        await tester.pump();
        await tester.pump();
        expect(channel.count('toggleMaximize'), 1);
        expect(
          find.byKey(const ValueKey<String>('window-glyph-restore')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey<String>('window-resize-right')),
          findsNothing,
        );

        await mouse.down(tester.getCenter(maximize));
        await mouse.up();
        await tester.pump();
        await tester.pump();
        expect(channel.count('toggleMaximize'), 2);
        expect(
          find.byKey(const ValueKey<String>('window-glyph-maximize')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey<String>('window-resize-right')),
          findsOneWidget,
        );

        final Finder close = find.byKey(const ValueKey<String>('window-close'));
        await mouse.down(tester.getCenter(close));
        await mouse.up();
        await tester.pump();
        expect(channel.count('close'), 1);
        expect(await tester.takeException(), isNull);

        await mouse.removePointer();
        await tester.pump();
        await _disposeHud(tester);
      },
    );

    testWidgets(
      'top-band drag starts a native move, double-click toggles maximize, and view ticks stay clickable',
      (WidgetTester tester) async {
        final ScriptedQatGateway gateway = ScriptedQatGateway(
          qatSampleSnapshot(),
        );
        await _pumpHud(tester, gateway);

        final Rect dragBand = tester.getRect(
          find.byKey(const ValueKey<String>('window-drag-region')),
        );
        expect(dragBand.top, qatWindowResizeBorder);
        expect(dragBand.left, qatWindowResizeBorder);
        expect(
          dragBand.height,
          qatWindowDragBandHeight - qatWindowResizeBorder,
        );
        expect(dragBand.right, 1440 - qatWindowControlsReserve);

        final TestGesture mouse = await _mouseAt(tester, const Offset(720, 30));
        final Finder tick2 = find.byKey(const ValueKey<String>('core-tick-2'));
        expect(
          find.byKey(const ValueKey<String>('core-view-ticks')),
          findsOneWidget,
        );
        expect(tick2.hitTestable(), findsOneWidget);

        // A single click on an in-band view tick must still reach Flutter.
        await mouse.down(tester.getCenter(tick2));
        await mouse.up();
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 60));
        expect(find.text('ATTACK SURFACE'), findsWidgets);
        expect(channel.count('toggleMaximize'), 0);

        // Dragging in the top band hands off to the native move loop.
        await mouse.moveTo(const Offset(500, 30));
        await mouse.down(const Offset(500, 30));
        await mouse.moveTo(const Offset(590, 42));
        await tester.pump();
        await mouse.up();
        await tester.pump();
        expect(channel.count('startDrag'), 1);
        expect(channel.count('toggleMaximize'), 0);

        // Two quick presses in the band toggle maximize/restore.
        await mouse.moveTo(const Offset(500, 30));
        await mouse.down(const Offset(500, 30));
        await mouse.up();
        await tester.pump(const Duration(milliseconds: 80));
        await mouse.down(const Offset(500, 30));
        await mouse.up();
        await tester.pump();
        await tester.pump();
        expect(channel.count('toggleMaximize'), 1);
        expect(
          find.byKey(const ValueKey<String>('window-glyph-restore')),
          findsOneWidget,
        );
        expect(await tester.takeException(), isNull);

        await mouse.removePointer();
        await tester.pump();
        await _disposeHud(tester);
      },
    );

    testWidgets(
      'edge and corner sensors start a native resize while the top band still starts a drag',
      (WidgetTester tester) async {
        final ScriptedQatGateway gateway = ScriptedQatGateway(
          qatSampleSnapshot(),
        );
        await _pumpHud(tester, gateway);
        final TestGesture mouse = await tester.createGesture(
          kind: PointerDeviceKind.mouse,
        );
        await mouse.addPointer(location: const Offset(4, 4));
        await tester.pump();

        await mouse.moveTo(const Offset(1437, 460));
        await tester.pump();
        await mouse.down(const Offset(1437, 460));
        await mouse.moveTo(const Offset(1390, 460));
        await tester.pump();
        await mouse.up();
        await tester.pump();
        final List<dynamic> edges = channel.calls
            .where((MethodCall call) => call.method == 'startResize')
            .map((MethodCall call) => call.arguments)
            .toList();
        expect(edges, contains('right'));
        expect(channel.count('startDrag'), 0);

        await mouse.moveTo(const Offset(4, 4));
        await tester.pump();
        await mouse.down(const Offset(4, 4));
        await mouse.moveTo(const Offset(30, 30));
        await tester.pump();
        await mouse.up();
        await tester.pump();
        final List<dynamic> allEdges = channel.calls
            .where((MethodCall call) => call.method == 'startResize')
            .map((MethodCall call) => call.arguments)
            .toList();
        expect(allEdges, containsAll(<String>['right', 'topLeft']));
        expect(allEdges, hasLength(2));

        await mouse.moveTo(const Offset(500, 30));
        await tester.pump();
        await mouse.down(const Offset(500, 30));
        await mouse.moveTo(const Offset(590, 42));
        await tester.pump();
        await mouse.up();
        await tester.pump();
        expect(channel.count('startDrag'), 1);
        expect(
          channel.calls
              .where((MethodCall call) => call.method == 'startResize')
              .length,
          2,
        );
        expect(await tester.takeException(), isNull);

        await mouse.removePointer();
        await tester.pump();
        await _disposeHud(tester);
      },
    );

    testWidgets(
      'hiding the window suspends snapshot polling and resuming refreshes immediately',
      (WidgetTester tester) async {
        final ScriptedQatGateway gateway = ScriptedQatGateway(
          qatSampleSnapshot(),
        );
        final QatController controller = QatController(
          gateway: gateway,
          pollInterval: const Duration(seconds: 2),
        );
        await _pumpHud(tester, gateway, controller: controller);
        expect(gateway.snapshotCalls, 0);

        await tester.pump(const Duration(seconds: 2));
        expect(gateway.snapshotCalls, 1);

        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
        await tester.pump();
        expect(controller.pollingSuspended, isTrue);
        await tester.pump(const Duration(seconds: 6));
        expect(gateway.snapshotCalls, 1);

        // Desktop restore moves hidden -> inactive -> resumed. Polling resumes
        // as soon as the window is no longer hidden, with an immediate read.
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.inactive,
        );
        await tester.pump();
        expect(controller.pollingSuspended, isFalse);
        expect(gateway.snapshotCalls, 2);
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        );
        await tester.pump();
        expect(gateway.snapshotCalls, 2);
        await tester.pump(const Duration(seconds: 2));
        expect(gateway.snapshotCalls, 3);

        expect(await tester.takeException(), isNull);
        await _disposeHud(tester);
      },
    );

    testWidgets(
      'native chrome layout stays overflow-free across all views at the 1100x700 compact size',
      (WidgetTester tester) async {
        final ScriptedQatGateway gateway = ScriptedQatGateway(
          qatSampleSnapshot(),
        );
        await _pumpHud(tester, gateway, size: const Size(1100, 700));
        expect(qatFramelessChromeEnabled, isTrue);
        expect(
          find.byKey(const ValueKey<String>('window-drag-region')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);

        for (final LogicalKeyboardKey key in <LogicalKeyboardKey>[
          LogicalKeyboardKey.digit1,
          LogicalKeyboardKey.digit2,
          LogicalKeyboardKey.digit3,
          LogicalKeyboardKey.digit4,
          LogicalKeyboardKey.digit5,
        ]) {
          await tester.sendKeyEvent(key);
          await tester.pump();
          await tester.pump(const Duration(milliseconds: 80));
          expect(tester.takeException(), isNull);
        }
        await _disposeHud(tester);
      },
    );
  });
}
