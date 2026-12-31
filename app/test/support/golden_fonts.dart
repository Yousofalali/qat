import 'dart:io';

import 'package:flutter/services.dart';

/// Golden-only typography loader. Production uses the installed Windows fonts
/// directly; the test harness registers the same faces so pixel renders show
/// the intended Bahnschrift / Cascadia Mono / Segoe UI composition.
Future<void> loadGoldenFonts() async {
  Future<void> load(String family, List<String> candidates) async {
    final FontLoader loader = FontLoader(family);
    bool added = false;
    for (final String path in candidates) {
      final File file = File(path);
      if (!await file.exists()) continue;
      final Uint8List bytes = await file.readAsBytes();
      loader.addFont(Future<ByteData>.value(ByteData.sublistView(bytes)));
      added = true;
    }
    if (!added) return;
    try {
      await loader.load();
    } catch (_) {
      // Missing system fonts simply fall back to the test renderer.
    }
  }

  await load('Bahnschrift', <String>['C:/Windows/Fonts/bahnschrift.ttf']);
  await load('Cascadia Mono', <String>['C:/Windows/Fonts/CascadiaMono.ttf']);
  await load('Segoe UI', <String>['C:/Windows/Fonts/segoeui.ttf', 'C:/Windows/Fonts/segoeuib.ttf']);
}
