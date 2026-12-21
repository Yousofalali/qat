// ignore: deprecated_member_use
import 'package:flutter/material.dart';

/// The QAT surface family: basalt, ember, and bioluminescence.
abstract final class QatColors {
  static const Color obsidian = Color(0xFF090A0F);
  static const Color obsidianDeep = Color(0xFF06070B);
  static const Color basalt = Color(0xFF0E1017);
  static const Color basaltRaised = Color(0xFF141821);
  static const Color basaltLight = Color(0xFF1A1F2B);

  static const Color crimson = Color(0xFFD93829);
  static const Color crimsonHot = Color(0xFFFF5E48);
  static const Color crimsonDeep = Color(0xFF701E18);

  static const Color cyan = Color(0xFF00F0FF);
  static const Color cyanDim = Color(0xFF0BA6B2);
  static const Color cyanDeep = Color(0xFF063F47);

  static const Color bone = Color(0xFFEDE5D4);
  static const Color sand = Color(0xFFC9B89A);
  static const Color sandDim = Color(0xFF8F8677);
  static const Color muted = Color(0xFF777773);
  static const Color amber = Color(0xFFE7A54A);

  static const Color hairline = Color(0x26D9D3C4);
  static const Color hairlineSoft = Color(0x14D9D3C4);
  static const Color hairlineStrong = Color(0x4AD9D3C4);
  static const Color panelFill = Color(0xE60C0E15);
  static const Color panelFillSoft = Color(0xB30C0E15);

  // V2 — Jordanian coast Subsea-to-Kernel Relief tokens.
  static const Color reliefVoid = Color(0xFF030406);
  static const Color obsidianGlass = Color(0xFF080B10);
  static const Color smokedSapphire = Color(0xFF0B1522);
  static const Color smokedSapphireLight = Color(0xFF111C2E);
  static const Color platinum = Color(0xFFD9DCE1);
  static const Color platinumBright = Color(0xFFF3F4F6);
  static const Color nabataeanCrimson = Color(0xFFC8281E);
  static const Color nabataeanHot = Color(0xFFFF1E42);
  static const Color nabataeanDeep = Color(0xFF5E120E);
  static const Color redSeaCyan = Color(0xFF00E5FF);
  static const Color redSeaCyanDim = Color(0xFF0C98A8);
  static const Color sandstoneWarm = Color(0xFFB98A5A);

  // V2.1 — matte-obsidian spatial telemetry deck.
  // #030406 abyss · #00F0FF nominal filament · #FF1E42 blocked shockwave ·
  // #E5C158 sealed proof / escrow pulse.
  static const Color abyss = Color(0xFF030406);
  static const Color abyssDeep = Color(0xFF010203);
  static const Color abyssGlass = Color(0xFF080B10);
  static const Color abyssGlassHigh = Color(0xFF0D1118);
  static const Color filamentCyan = Color(0xFF00F0FF);
  static const Color shockCrimson = Color(0xFFFF1E42);
  static const Color shockCrimsonDeep = Color(0xFF6B0A18);
  static const Color sealedGold = Color(0xFFE5C158);
  static const Color sealedGoldDim = Color(0xFF8C7530);
}

abstract final class QatFonts {
  static const String display = 'Bahnschrift';
  static const String body = 'Segoe UI';
  static const String mono = 'Cascadia Mono';
  static const String arabic = 'Segoe UI';
  static const List<String> displayFallback = <String>[
    'Bahnschrift',
    'Segoe UI',
    'Tahoma',
  ];
  static const List<String> bodyFallback = <String>[
    'Segoe UI',
    'Tahoma',
    'Arial',
  ];
  static const List<String> monoFallback = <String>[
    'Cascadia Mono',
    'Consolas',
    'Courier New',
  ];
  static const List<String> arabicFallback = <String>[
    'Segoe UI',
    'Tahoma',
    'Arial',
  ];
}

/// Shared text constructor so every HUD glyph carries the same voice.
TextStyle qatText({
  double size = 12,
  Color color = QatColors.bone,
  FontWeight weight = FontWeight.w500,
  double tracking = 0.25,
  double height = 1.25,
  String font = QatFonts.display,
  bool italic = false,
}) {
  final List<String> fallback;
  if (font == QatFonts.mono) {
    fallback = QatFonts.monoFallback;
  } else if (font == QatFonts.body || font == QatFonts.arabic) {
    fallback = QatFonts.arabicFallback;
  } else {
    fallback = QatFonts.displayFallback;
  }
  return TextStyle(
    fontFamily: font,
    fontFamilyFallback: fallback,
    fontSize: size,
    color: color,
    fontWeight: weight,
    letterSpacing: tracking,
    height: height,
    fontStyle: italic ? FontStyle.italic : FontStyle.normal,
  );
}

TextStyle qatMono({
  double size = 11.5,
  Color color = QatColors.bone,
  FontWeight weight = FontWeight.w400,
  double tracking = 0.1,
  double height = 1.45,
}) => qatText(
  size: size,
  color: color,
  weight: weight,
  tracking: tracking,
  height: height,
  font: QatFonts.mono,
);

TextStyle qatArabic({
  double size = 14,
  Color color = QatColors.sand,
  FontWeight weight = FontWeight.w500,
  double tracking = 0.0,
  double height = 1.35,
}) => qatText(
  size: size,
  color: color,
  weight: weight,
  tracking: tracking,
  height: height,
  font: QatFonts.arabic,
);

const EdgeInsets qatPanelPadding = EdgeInsets.fromLTRB(14, 12, 14, 12);
const EdgeInsets qatPanelPaddingCompact = EdgeInsets.fromLTRB(11, 9, 11, 10);
const double qatGap = 12;
const double qatGapCompact = 8;
