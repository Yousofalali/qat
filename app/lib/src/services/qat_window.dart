import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Geometry contract shared by the app-level window chrome and the view top
/// bars. The controls live in a reserved 136-DIP corner of the frameless HUD.
const double qatWindowControlsReserve = 136;
const double qatWindowControlsWidth = 108;
const double qatWindowControlsHeight = 32;
const double qatWindowControlsTop = 8;
const double qatWindowControlsRight = 16;
const double qatWindowDragBandHeight = 48;
const double qatWindowResizeBorder = 8;

/// Native window methods exposed by `FlutterWindow` in the Windows runner.
const MethodChannel qatWindowChannel = MethodChannel('qat/window');

/// True only after the native runner has answered the `qat/window` channel.
///
/// Widget/golden tests and other embedders leave this false, so the original
/// edge-to-edge layout (no reserved top-right corner and no drag layer) is
/// pixel-identical. The real Windows runner answers `isMaximized` during
/// startup, which switches the HUD to its frameless chrome layout.
bool qatFramelessChromeEnabled = false;

/// Small bridge over the native frameless-window channel.
///
/// The HUD is a Windows desktop app; tests and other embedders simply lack a
/// native handler, so invocation errors are deliberately non-fatal and the
/// OS-level close/minimize shortcuts remain available. No window-management
/// third-party package is needed.
class QatWindowController extends ChangeNotifier {
  QatWindowController({MethodChannel? channel})
    : _channel = channel ?? qatWindowChannel {
    _channel.setMethodCallHandler(_handleNativeCall);
  }

  final MethodChannel _channel;
  bool _maximized = false;
  bool _disposed = false;
  bool _toggleInFlight = false;
  bool _nativeChromeAvailable = false;
  Future<void>? _initializeInFlight;

  bool get maximized => _maximized;

  /// Read the initial native maximize state. Safe to call more than once.
  Future<void> initialize() => _initializeInFlight ??= _performInitialize();

  Future<void> _performInitialize() async {
    try {
      final bool? maximized = await _channel.invokeMethod<bool>('isMaximized');
      if (!_disposed && maximized != null) {
        _nativeChromeAvailable = true;
        qatFramelessChromeEnabled = true;
        _maximized = maximized;
        notifyListeners();
      }
    } on MissingPluginException {
      // Widget tests and non-Windows hosts have no native window channel.
    } on PlatformException {
      // Keep the default; the native window can still be closed normally.
    }
  }

  Future<dynamic> _handleNativeCall(MethodCall call) async {
    if (call.method == 'maximizedChanged' && call.arguments is bool) {
      _applyMaximized(call.arguments as bool);
    }
    return null;
  }

  void _applyMaximized(bool value) {
    if (_disposed || _maximized == value) return;
    _maximized = value;
    notifyListeners();
  }

  Future<void> minimize() => _invoke('minimize');

  Future<void> close() => _invoke('close');

  Future<void> startDrag() => _invoke('startDrag');

  Future<void> startResize(String edge) => _invoke('startResize', edge);

  Future<void> toggleMaximize() async {
    if (_toggleInFlight) return;
    _toggleInFlight = true;
    try {
      final dynamic result = await _channel.invokeMethod<dynamic>(
        'toggleMaximize',
      );
      if (result is bool) {
        _applyMaximized(result);
      } else {
        final bool? current = await _channel.invokeMethod<bool>('isMaximized');
        if (current != null) _applyMaximized(current);
      }
    } on MissingPluginException {
      // No native window in tests or unsupported hosts.
    } on PlatformException {
      // Keep the last known native state.
    } finally {
      _toggleInFlight = false;
    }
  }

  Future<void> _invoke(String method, [Object? argument]) async {
    try {
      await _channel.invokeMethod<void>(method, argument);
    } on MissingPluginException {
      // No native window in tests or unsupported hosts.
    } on PlatformException {
      // Leave the OS-level close/move shortcuts in charge.
    }
  }

  @override
  void dispose() {
    _disposed = true;
    if (_nativeChromeAvailable) {
      _nativeChromeAvailable = false;
      qatFramelessChromeEnabled = false;
    }
    _channel.setMethodCallHandler(null);
    super.dispose();
  }
}
