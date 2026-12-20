import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:qat/qat_app.dart';
import 'package:qat/src/rust/frb_generated.dart';
import 'package:qat/src/services/qat_gateway.dart';
import 'package:qat/src/state/qat_controller.dart';

/// Native smoke check: initializes the real Rust bridge, loads the HUD, and
/// confirms the controller reached an initialized state. Run on Windows with
/// `flutter test integration_test/hud_smoke_test.dart -d windows`.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('native bridge boots the QAT HUD shell', (WidgetTester tester) async {
    await RustLib.init();
    final QatController controller = QatController(
      gateway: const FfiQatGateway(),
      pollInterval: null,
    );
    await controller.initialize();
    await tester.pumpWidget(QatApp(controller: controller, motion: false, shaderEnabled: false));
    await tester.pump(const Duration(milliseconds: 200));
    expect(controller.initialized, isTrue);
    expect(find.byType(QatApp), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
