import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:qat/qat_app.dart';
import 'package:qat/src/services/qat_gateway.dart';
import 'package:qat/src/state/qat_controller.dart';
import 'package:qat/src/rust/frb_generated.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final QatController controller = QatController(gateway: const FfiQatGateway());
  // Paint the void + assembling relief immediately; the native core initializes
  // behind the boot state and flips the shell to THE RELIEF when qatInit returns.
  runApp(QatApp(controller: controller));
  unawaited(_bootstrap(controller));
}

Future<void> _bootstrap(QatController controller) async {
  try {
    await RustLib.init();
  } catch (error) {
    controller.markBridgeUnavailable('FFI bridge initialization failed: $error');
    return;
  }
  await controller.initialize();
}
