import 'package:flutter_test/flutter_test.dart';
import 'package:qat/src/model/qat_diff.dart';

import 'fixtures/qat_fixtures.dart';

void main() {
  group('unified diff pairing', () {
    test('pairs removals with additions and keeps context on both sides', () {
      final String raw = (qatSampleWorkbench()['patch'] as Map<String, dynamic>)['unified_diff'] as String;
      final QatDiff diff = parseUnifiedDiff(raw);
      expect(diff.oldPath, 'a/src/verify.c');
      expect(diff.newPath, 'b/src/verify.c');
      expect(diff.additions, 2);
      expect(diff.deletions, 1);
      expect(diff.rows.first.isHunk, isTrue);
      expect(diff.rows.first.fullWidth, startsWith('@@ -12,6 +12,7 @@'));
      expect(diff.rows, isNotEmpty);
      expect(diff.rows.where((QatDiffRow row) => row.isFullWidth).length, 1);

      final QatDiffRow paired = diff.rows.firstWhere((QatDiffRow row) => row.left.contains('if (len > 4096)'));
      expect(paired.leftKind, QatDiffKind.deletion);
      expect(paired.leftNumber, 13);
      expect(paired.right, '    if (len == 0 || len > 4096) return -1;');
      expect(paired.rightKind, QatDiffKind.addition);
      expect(paired.rightNumber, 13);

      final QatDiffRow extraAddition = diff.rows.firstWhere((QatDiffRow row) => row.right.contains('start_audit'));
      expect(extraAddition.left, isEmpty);
      expect(extraAddition.leftKind, QatDiffKind.empty);
      expect(extraAddition.rightKind, QatDiffKind.addition);
      expect(extraAddition.leftNumber, isNull);
      expect(extraAddition.rightNumber, 14);

      final List<QatDiffRow> contexts = diff.rows.where((QatDiffRow row) => row.leftKind == QatDiffKind.context).toList();
      expect(contexts, hasLength(3));
      expect(contexts.first.left, '    if (buf == NULL) return -1;');
      expect(contexts.first.leftNumber, 12);
      expect(contexts.first.rightNumber, 12);
      expect(contexts.last.left, '}');
      expect(contexts.last.leftNumber, 15);
      expect(contexts.last.rightNumber, 16);
    });

    test('handles multiple hunks and resets line numbers per header', () {
      const String raw = '--- a/file.c\n+++ b/file.c\n@@ -1,2 +1,2 @@\n-one\n+ONE\n two\n@@ -10,2 +10,3 @@\n ten\n+eleven\n eleven\n';
      final QatDiff diff = parseUnifiedDiff(raw);
      expect(diff.additions, 2);
      expect(diff.deletions, 1);
      expect(diff.rows.where((QatDiffRow row) => row.isHunk), hasLength(2));
      final QatDiffRow first = diff.rows[1];
      expect(first.left, 'one');
      expect(first.right, 'ONE');
      expect(first.rightNumber, 1);
      final QatDiffRow secondHunk = diff.rows.firstWhere((QatDiffRow row) => row.fullWidth.startsWith('@@ -10,2'));
      expect(secondHunk.fullWidth, contains('+10,3'));
      final QatDiffRow added = diff.rows.firstWhere((QatDiffRow row) => row.right == 'eleven' && row.left.isEmpty);
      expect(added.rightNumber, 11);
      expect(added.leftKind, QatDiffKind.empty);
    });

    test('empty or whitespace input returns an empty diff', () {
      expect(parseUnifiedDiff('').isEmpty, isTrue);
      expect(parseUnifiedDiff('   \n  ').isEmpty, isTrue);
    });

    test('a single replacement pair and a raw hunk without file headers parse', () {
      final QatDiff diff = parseUnifiedDiff('@@ -1 +1 @@\n-old\n+new\n');
      expect(diff.rows, hasLength(2));
      expect(diff.additions, 1);
      expect(diff.deletions, 1);
      expect(diff.rows[1].left, 'old');
      expect(diff.rows[1].right, 'new');
      expect(diff.rows[1].leftKind, QatDiffKind.deletion);
      expect(diff.rows[1].rightKind, QatDiffKind.addition);
    });

    test('unrecognised lines inside a hunk are retained as full-width rows', () {
      final QatDiff diff = parseUnifiedDiff('@@ -1 +1 @@\n-old\n+new\n\\ No newline at end of file\n');
      expect(diff.rows, hasLength(3));
      expect(diff.rows.last.isFullWidth, isTrue);
      expect(diff.rows.last.isMeta, isTrue);
      expect(diff.rows.last.fullWidth, contains('No newline'));
    });
  });
}
