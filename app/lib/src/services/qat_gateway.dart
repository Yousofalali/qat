import 'package:qat/src/rust/api/qat_api.dart' as ffi;

/// Thin seam over the generated flutter_rust_bridge API. The production HUD
/// uses the real native functions; tests supply a scripted implementation so
/// they never touch RustLib.
abstract interface class QatGateway {
  Future<String> init({String? home});

  Future<String> snapshot();

  Future<String> command(String input);

  Future<String> checkout(String target);

  Future<String> exportProof({required String target, required String format});

  Future<String> analyze(String path);

  Future<String> rsiSynthesize();

  Future<String> armKillSwitch();

  Future<String> resetKillSwitch();
}

class FfiQatGateway implements QatGateway {
  const FfiQatGateway();

  @override
  Future<String> init({String? home}) async => ffi.qatInit(home: home);

  @override
  Future<String> snapshot() async => ffi.qatSnapshot();

  @override
  Future<String> command(String input) async => ffi.qatCommand(input: input);

  @override
  Future<String> checkout(String target) async => ffi.qatCheckout(target: target);

  @override
  Future<String> exportProof({required String target, required String format}) async =>
      ffi.qatExportProof(target: target, format: format);

  @override
  Future<String> analyze(String path) async => ffi.qatAnalyze(path: path);

  @override
  Future<String> rsiSynthesize() async => ffi.qatRsiSynthesize();

  @override
  Future<String> armKillSwitch() async => ffi.qatArmKillSwitch();

  @override
  Future<String> resetKillSwitch() async => ffi.qatResetKillSwitch();
}
