/// Pairs unified-diff removals and additions into side-by-side rows without
/// discarding context, hunk boundaries, or metadata.
enum QatDiffKind { context, addition, deletion, empty, hunk, meta }

class QatDiffRow {
  const QatDiffRow({
    this.leftNumber,
    this.rightNumber,
    this.left = '',
    this.right = '',
    this.leftKind = QatDiffKind.empty,
    this.rightKind = QatDiffKind.empty,
    this.fullWidth = '',
  });

  final int? leftNumber;
  final int? rightNumber;
  final String left;
  final String right;
  final QatDiffKind leftKind;
  final QatDiffKind rightKind;
  final String fullWidth;

  bool get isFullWidth => fullWidth.isNotEmpty;
  bool get isHunk => fullWidth.startsWith('@@');
  bool get isMeta => isFullWidth && !isHunk;
  bool get hasChange => leftKind == QatDiffKind.deletion || leftKind == QatDiffKind.addition || rightKind == QatDiffKind.deletion || rightKind == QatDiffKind.addition;
}

class QatDiff {
  const QatDiff({
    this.rows = const <QatDiffRow>[],
    this.additions = 0,
    this.deletions = 0,
    this.oldPath = '',
    this.newPath = '',
  });

  final List<QatDiffRow> rows;
  final int additions;
  final int deletions;
  final String oldPath;
  final String newPath;

  bool get isEmpty => rows.isEmpty;
}

final RegExp _hunkPattern = RegExp(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$');

class _PendingLine {
  const _PendingLine(this.number, this.text);
  final int number;
  final String text;
}

QatDiff parseUnifiedDiff(String source) {
  if (source.trim().isEmpty) return const QatDiff();
  final List<String> lines = source.replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n');
  if (lines.isNotEmpty && lines.last.isEmpty) lines.removeLast();
  final List<QatDiffRow> rows = <QatDiffRow>[];
  final List<_PendingLine> pendingDeletes = <_PendingLine>[];
  final List<_PendingLine> pendingAdds = <_PendingLine>[];
  int additions = 0;
  int deletions = 0;
  int oldLine = 1;
  int newLine = 1;
  bool inHunk = false;
  String oldPath = '';
  String newPath = '';

  void flushPending() {
    final int pairs = pendingDeletes.length > pendingAdds.length ? pendingDeletes.length : pendingAdds.length;
    for (int index = 0; index < pairs; index++) {
      final _PendingLine? left = index < pendingDeletes.length ? pendingDeletes[index] : null;
      final _PendingLine? right = index < pendingAdds.length ? pendingAdds[index] : null;
      rows.add(QatDiffRow(
        leftNumber: left?.number,
        rightNumber: right?.number,
        left: left?.text ?? '',
        right: right?.text ?? '',
        leftKind: left != null ? QatDiffKind.deletion : QatDiffKind.empty,
        rightKind: right != null ? QatDiffKind.addition : QatDiffKind.empty,
      ));
    }
    pendingDeletes.clear();
    pendingAdds.clear();
  }

  for (final String rawLine in lines) {
    if (!inHunk) {
      if (rawLine.startsWith('--- ')) {
        oldPath = rawLine.substring(4).trim();
        continue;
      }
      if (rawLine.startsWith('+++ ')) {
        newPath = rawLine.substring(4).trim();
        continue;
      }
      if (rawLine.startsWith('@@')) {
        final RegExpMatch? match = _hunkPattern.firstMatch(rawLine);
        if (match != null) {
          inHunk = true;
          oldLine = int.tryParse(match.group(1) ?? '') ?? 1;
          newLine = int.tryParse(match.group(3) ?? '') ?? 1;
          rows.add(QatDiffRow(fullWidth: rawLine));
          continue;
        }
      }
      if (rawLine.startsWith('diff --git') || rawLine.startsWith('index ') || rawLine.startsWith('new file mode') || rawLine.startsWith('deleted file mode') || rawLine.startsWith('old mode') || rawLine.startsWith('new mode')) {
        rows.add(QatDiffRow(fullWidth: rawLine));
      }
      continue;
    }

    if (rawLine.startsWith('@@')) {
      flushPending();
      final RegExpMatch? match = _hunkPattern.firstMatch(rawLine);
      if (match != null) {
        oldLine = int.tryParse(match.group(1) ?? '') ?? oldLine;
        newLine = int.tryParse(match.group(3) ?? '') ?? newLine;
        rows.add(QatDiffRow(fullWidth: rawLine));
      } else {
        rows.add(QatDiffRow(fullWidth: rawLine));
      }
      continue;
    }
    if (rawLine.startsWith('diff --git')) {
      flushPending();
      inHunk = false;
      rows.add(QatDiffRow(fullWidth: rawLine));
      continue;
    }
    if (rawLine.startsWith('\\ No newline')) {
      flushPending();
      rows.add(QatDiffRow(fullWidth: rawLine));
      continue;
    }
    if (rawLine.startsWith('-')) {
      pendingDeletes.add(_PendingLine(oldLine, rawLine.substring(1)));
      oldLine++;
      deletions++;
      continue;
    }
    if (rawLine.startsWith('+')) {
      pendingAdds.add(_PendingLine(newLine, rawLine.substring(1)));
      newLine++;
      additions++;
      continue;
    }
    flushPending();
    if (rawLine.startsWith(' ')) {
      rows.add(QatDiffRow(
        leftNumber: oldLine,
        rightNumber: newLine,
        left: rawLine.substring(1),
        right: rawLine.substring(1),
        leftKind: QatDiffKind.context,
        rightKind: QatDiffKind.context,
      ));
      oldLine++;
      newLine++;
    } else if (rawLine.isEmpty) {
      // A blank context line occasionally loses its leading space in transport.
      rows.add(QatDiffRow(
        leftNumber: oldLine,
        rightNumber: newLine,
        left: '',
        right: '',
        leftKind: QatDiffKind.context,
        rightKind: QatDiffKind.context,
      ));
      oldLine++;
      newLine++;
    } else {
      rows.add(QatDiffRow(fullWidth: rawLine));
    }
  }
  flushPending();
  return QatDiff(rows: rows, additions: additions, deletions: deletions, oldPath: oldPath, newPath: newPath);
}
