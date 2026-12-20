// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/theme/qat_tokens.dart';
import 'package:qat/src/widgets/hud_primitives.dart';

final RegExp _cToken = RegExp(
  r'''//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:if|else|switch|case|default|for|while|do|return|break|continue|goto|sizeof|struct|union|enum|typedef|static|const|volatile|extern|unsigned|signed|register|inline|true|false|null|NULL)\b|\b(?:u?int(?:8|16|32|64)_t|size_t|ssize_t|ptrdiff_t|uintptr_t|intptr_t|void|char|short|int|long|float|double|bool|BOOL|BYTE|WORD|DWORD|QWORD|HANDLE|PVOID|LPVOID|HMODULE)\b|\b(?:0[xX][0-9A-Fa-f]+|\d+)\b|[A-Za-z_][A-Za-z0-9_]*''',
);

const Set<String> _cKeywords = <String>{
  'if', 'else', 'switch', 'case', 'default', 'for', 'while', 'do', 'return', 'break', 'continue', 'goto', 'sizeof', 'struct', 'union', 'enum', 'typedef', 'static', 'const', 'volatile', 'extern', 'unsigned', 'signed', 'register', 'inline', 'true', 'false', 'null', 'NULL',
};

const Set<String> _cTypes = <String>{
  'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t', 'int8_t', 'int16_t', 'int32_t', 'int64_t', 'size_t', 'ssize_t', 'ptrdiff_t', 'uintptr_t', 'intptr_t', 'void', 'char', 'short', 'int', 'long', 'float', 'double', 'bool', 'BOOL', 'BYTE', 'WORD', 'DWORD', 'QWORD', 'HANDLE', 'PVOID', 'LPVOID', 'HMODULE',
};

/// Lightweight, allocation-conscious C syntax colouring for the ZWORD pane.
List<InlineSpan> qatHighlightC(String line) {
  final TextStyle base = qatMono(size: 10.4, color: const Color(0xFFD7D0C2), height: 1.5);
  final List<InlineSpan> spans = <InlineSpan>[];
  if (line.trimLeft().startsWith('#')) {
    spans.add(TextSpan(text: line, style: base.copyWith(color: QatColors.amber.withValues(alpha: 0.9))));
    return spans;
  }
  int cursor = 0;
  for (final RegExpMatch match in _cToken.allMatches(line)) {
    if (match.start > cursor) {
      spans.add(TextSpan(text: line.substring(cursor, match.start), style: base));
    }
    final String token = match.group(0)!;
    TextStyle style = base;
    if (token.startsWith('//') || token.startsWith('/*')) {
      style = base.copyWith(color: QatColors.sandDim, fontStyle: FontStyle.italic);
    } else if (token.startsWith('"') || token.startsWith("'")) {
      style = base.copyWith(color: QatColors.cyan.withValues(alpha: 0.82));
    } else if (_cKeywords.contains(token)) {
      style = base.copyWith(color: QatColors.crimsonHot, fontWeight: FontWeight.w600);
    } else if (_cTypes.contains(token)) {
      style = base.copyWith(color: QatColors.cyan);
    } else if (RegExp(r'^(0[xX]|\d)').hasMatch(token)) {
      style = base.copyWith(color: QatColors.amber);
    } else {
      int next = match.end;
      while (next < line.length && line[next] == ' ') {
        next++;
      }
      if (next < line.length && line[next] == '(') {
        style = base.copyWith(color: QatColors.bone, fontWeight: FontWeight.w600);
      }
    }
    spans.add(TextSpan(text: token, style: style));
    cursor = match.end;
  }
  if (cursor < line.length) {
    spans.add(TextSpan(text: line.substring(cursor), style: base));
  }
  return spans;
}

/// One structured byte row, decoded from either a formatted preview line or a
/// map with offset / bytes / ascii fields.
class QatHexRow {
  const QatHexRow({this.offset = '', this.bytes = const <String>[], this.ascii = '', this.raw = ''});

  final String offset;
  final List<String> bytes;
  final String ascii;
  final String raw;

  bool get isStructured => bytes.isNotEmpty || raw.isEmpty;

  static QatHexRow parse(String source) {
    final String line = source.trimRight();
    if (line.isEmpty) return const QatHexRow(raw: '');
    String working = line;
    String offset = '';
    final RegExpMatch? prefix = RegExp(r'^\s*(?:0[xX])?([0-9A-Fa-f]{4,16})\s*[: ]\s*(.*)$').firstMatch(line);
    if (prefix != null) {
      offset = prefix.group(1)!;
      working = prefix.group(2)!;
    }
    String ascii = '';
    String byteField = working;
    final int firstPipe = working.indexOf('|');
    final int lastPipe = working.lastIndexOf('|');
    if (firstPipe >= 0 && lastPipe > firstPipe) {
      ascii = working.substring(firstPipe + 1, lastPipe);
      byteField = working.substring(0, firstPipe);
    }
    final List<String> tokens = RegExp(r'\b[0-9A-Fa-f]{2}\b')
        .allMatches(byteField)
        .map((RegExpMatch match) => match.group(0)!.toLowerCase())
        .toList(growable: false);
    if (tokens.isEmpty) {
      return QatHexRow(offset: offset, ascii: ascii, raw: line);
    }
    return QatHexRow(offset: offset, bytes: tokens, ascii: ascii);
  }
}

/// Scrollable byte window. It is deliberately format-agnostic: any preview
/// string returned by the workbench is preserved, and structured rows are
/// tinted token-by-token.
class QatHexView extends StatelessWidget {
  const QatHexView({super.key, required this.lines, this.maxRows = 240});

  final List<String> lines;
  final int maxRows;

  @override
  Widget build(BuildContext context) {
    if (lines.isEmpty) {
      return const HudInlineEmpty(text: 'No hex window returned. The analyzer has not emitted bytes for this artifact.');
    }
    final List<QatHexRow> rows = lines.take(maxRows).map(QatHexRow.parse).toList(growable: false);
    final bool truncated = lines.length > maxRows;
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        return SingleChildScrollView(
          primary: false,
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: ConstrainedBox(
              constraints: BoxConstraints(minWidth: constraints.maxWidth),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  for (int index = 0; index < rows.length; index++) _hexLine(rows[index], index),
                  if (truncated)
                    Padding(
                      padding: const EdgeInsets.only(top: 5),
                      child: Text('WINDOW TRUNCATED · ${lines.length - maxRows} MORE ROWS IN PREVIEW', style: qatMono(size: 8.6, color: QatColors.sandDim, tracking: 0.8)),
                    ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }

  Widget _hexLine(QatHexRow row, int index) {
    if (row.raw.isNotEmpty && row.bytes.isEmpty) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 0.3),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            SizedBox(width: 25, child: Text('${index + 1}'.padLeft(2, '0'), style: qatMono(size: 8.6, color: QatColors.muted.withValues(alpha: 0.7), height: 1.5))),
            Text(row.raw, style: qatMono(size: 10.2, color: QatColors.sandDim, height: 1.5)),
          ],
        ),
      );
    }
    final String offset = row.offset.isEmpty ? '' : row.offset.padLeft(8, '0');
    final int padCount = 16 - row.bytes.length;
    final String pad = padCount > 0 ? '   ' * padCount : '';
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 0.25),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(width: 25, child: Text('${index + 1}'.padLeft(2, '0'), style: qatMono(size: 8.6, color: QatColors.muted.withValues(alpha: 0.7), height: 1.5))),
          Text.rich(
            TextSpan(
              style: qatMono(size: 10.2, color: QatColors.bone.withValues(alpha: 0.84), height: 1.5),
              children: <InlineSpan>[
                if (offset.isNotEmpty) TextSpan(text: '$offset  ', style: qatMono(size: 10.2, color: QatColors.cyanDim, height: 1.5)),
                for (int index = 0; index < row.bytes.length; index++)
                  TextSpan(
                    text: '${row.bytes[index]} ',
                    style: qatMono(
                      size: 10.2,
                      color: row.bytes[index] == '00' ? QatColors.sandDim.withValues(alpha: 0.65) : QatColors.bone.withValues(alpha: 0.9),
                      height: 1.5,
                    ),
                  ),
                if (pad.isNotEmpty) TextSpan(text: pad, style: qatMono(size: 10.2, color: QatColors.sandDim, height: 1.5)),
                if (row.ascii.isNotEmpty) ...<InlineSpan>[
                  const TextSpan(text: '  '),
                  TextSpan(text: '|${row.ascii}|', style: qatMono(size: 10.2, color: QatColors.cyan.withValues(alpha: 0.65), height: 1.5)),
                ],
              ],
            ),
            softWrap: false,
          ),
        ],
      ),
    );
  }
}

/// Scrollable typed-C viewport with a fixed line-number gutter and ZWORD
/// syntax colouring. Long lines scroll horizontally rather than wrapping.
class QatCView extends StatelessWidget {
  const QatCView({super.key, required this.source, this.maxLines = 320});

  final String source;
  final int maxLines;

  @override
  Widget build(BuildContext context) {
    final String normalised = source.replaceAll('\r\n', '\n').replaceAll('\r', '\n');
    if (normalised.trim().isEmpty) {
      return const HudInlineEmpty(text: 'No typed-C output. ZWORD has not returned a decompilation for this artifact.');
    }
    List<String> lines = normalised.split('\n');
    if (lines.isNotEmpty && lines.last.isEmpty) lines = lines.sublist(0, lines.length - 1);
    final bool truncated = lines.length > maxLines;
    final List<String> shown = lines.take(maxLines).toList(growable: false);
    final int gutter = '${lines.length}'.length < 3 ? 3 : '${lines.length}'.length;
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        return SingleChildScrollView(
          primary: false,
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: ConstrainedBox(
              constraints: BoxConstraints(minWidth: constraints.maxWidth),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  for (int index = 0; index < shown.length; index++)
                    Padding(
                      padding: const EdgeInsets.symmetric(vertical: 0.35),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          SizedBox(
                            width: 14 + gutter * 6,
                            child: Text(
                              '${index + 1}'.padLeft(gutter, ' '),
                              style: qatMono(size: 9.2, color: QatColors.muted.withValues(alpha: 0.72), height: 1.7),
                            ),
                          ),
                          Container(width: 1, height: 16.5, margin: const EdgeInsets.only(right: 8, top: 1.2), color: QatColors.hairline.withValues(alpha: 0.55)),
                          Text.rich(TextSpan(children: qatHighlightC(shown[index])), softWrap: false),
                        ],
                      ),
                    ),
                  if (truncated)
                    Padding(
                      padding: const EdgeInsets.only(top: 5),
                      child: Text('PREVIEW TRUNCATED · ${lines.length - maxLines} MORE LINES', style: qatMono(size: 8.6, color: QatColors.sandDim, tracking: 0.8)),
                    ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }
}
