import 'package:flutter_test/flutter_test.dart';
import 'package:qat/src/model/qat_escrow_timeline.dart';
import 'package:qat/src/services/qat_live_events.dart';

void main() {
  test('the five escrow and immunity steps are labelled DEMO and are not live results', () {
    final List<QatEscrowLaneStep> steps = buildEscrowImmunityLane(const <QatLiveEvent>[]);
    expect(steps, hasLength(5));
    for (final QatEscrowLaneStep step in steps) {
      expect(step.live, isFalse);
    }
    expect(steps.map((QatEscrowLaneStep step) => step.tag), <String>['LOCK', 'CHECK', 'RELEASE', 'CAPSULE', 'WASM']);
  });

  test('a live feed event appends a LIVE node without rewriting the DEMO steps as live', () {
    final QatLiveEvent event = QatLiveEvent.tryParse(
      '{"kind":"decision","verdict":"allowed","tool":"scope"}',
      sequence: 1,
    )!;
    final List<QatEscrowLaneStep> steps = buildEscrowImmunityLane(<QatLiveEvent>[event]);
    expect(steps, hasLength(6));
    expect(steps.take(5).every((QatEscrowLaneStep step) => !step.live), isTrue);
    expect(steps.last.live, isTrue);
    expect(steps.last.tag, 'LIVE');
  });
}
