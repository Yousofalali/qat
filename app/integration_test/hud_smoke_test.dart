import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:qat/qat_app.dart';
import 'package:qat/src/rust/frb_generated.dart';
import 'package:qat/src/services/qat_gateway.dart';
import 'package:qat/src/state/qat_controller.dart';

/// Native smoke check: loads the real Rust bridge, initializes a temporary
/// QAT home, and fails if the library is missing, unloadable, or returns an
/// unsuccessful snapshot. Run on Windows with:
/// `flutter test integration_test/hud_smoke_test.dart -d windows`.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('native bridge boots the QAT HUD against a real Rust snapshot', (WidgetTester tester) async {
    await RustLib.init();

    final Directory home = await Directory.systemTemp.createTemp('qat-hud-native-');
    addTearDown(() async {
      if (await home.exists()) {
        await home.delete(recursive: true);
      }
    });

    const FfiQatGateway gateway = FfiQatGateway();
    final String rawInit = await gateway.init(home: home.path);
    final Map<String, dynamic> initJson = jsonDecode(rawInit) as Map<String, dynamic>;
    expect(initJson['ok'], isTrue, reason: 'qatInit must succeed against the real Rust library: $rawInit');
    expect(initJson['evidence'], isA<Map<String, dynamic>>());
    expect((initJson['evidence'] as Map<String, dynamic>)['verified'], isTrue);
    expect(initJson['stats'], isA<Map<String, dynamic>>());
    expect((initJson['stats'] as Map<String, dynamic>)['nodes'], greaterThanOrEqualTo(1));

    final String ping = await gateway.command('ping');
    final Map<String, dynamic> pingJson = jsonDecode(ping) as Map<String, dynamic>;
    expect(pingJson['ok'], isTrue, reason: ping);
    expect(pingJson['output'].toString(), contains('core online'));

    final QatController controller = QatController(
      gateway: gateway,
      pollInterval: null,
    );
    await controller.initialize();
    expect(controller.fatalError, isEmpty, reason: controller.fatalError);
    expect(controller.snapshot, isNotNull);
    expect(controller.snapshot!.ok, isTrue);
    expect(controller.hasSnapshot, isTrue);
    expect(controller.isConnected, isTrue);
    expect(controller.snapshot!.evidence.verified, isTrue);

    await tester.pumpWidget(QatApp(controller: controller, motion: false, shaderEnabled: false));
    await tester.pump(const Duration(milliseconds: 200));
    expect(find.byType(QatApp), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
    controller.dispose();
  });
}
