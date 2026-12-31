import 'dart:convert';
import 'dart:io';

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:qat/qat_app.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/model/qat_relief.dart';
import 'package:qat/src/services/qat_live_events.dart';
import 'package:qat/src/state/qat_controller.dart';

import 'fixtures/qat_fixtures.dart';
import 'support/scripted_gateway.dart';

Future<void> _waitFor(bool Function() condition, {Duration timeout = const Duration(seconds: 4)}) async {
  final DateTime deadline = DateTime.now().add(timeout);
  while (!condition()) {
    if (DateTime.now().isAfter(deadline)) {
      fail('Timed out waiting for the live-event condition.');
    }
    await Future<void>.delayed(const Duration(milliseconds: 15));
  }
}

QatReliefData _derive(QatSnapshot snapshot, List<QatLiveEvent> events) {
  return QatReliefData.derive(
    snapshot: snapshot,
    topology: snapshot.topology,
    frameRecords: snapshot.timeline,
    displayedRecords: snapshot.stats.records,
    replay: false,
    syncError: '',
    lastProof: null,
    liveEvents: events,
  );
}

String _jsonl(List<Map<String, dynamic>> events) =>
    '${events.map(jsonEncode).join('\n')}\n';

void main() {
  group('live event parsing', () {
    test('maps kinds, verdicts, timestamps and malformed lines honestly', () {
      final int blockedMillis = DateTime.utc(2026, 12, 20, 17, 0, 7).millisecondsSinceEpoch;
      final String contents = <String>[
        '# operator comment',
        '{"ts":"2026-12-20T17:00:00Z","kind":"decision","verdict":"allowed","tool":"scope","records":8}',
        '{"ts":${DateTime.utc(2026, 12, 20, 17, 0, 3).millisecondsSinceEpoch ~/ 1000},"kind":"blocked","verdict":"blocked","subject":"ring0 write"}',
        '{"ts":$blockedMillis,"kind":"proof","verdict":"verified","sha256":"5321deadbeefcafe","head":"ab12"}',
        '{"kind":"mystery","verdict":"pending"}',
        'not json at all',
        '{"verdict":"allowed"}',
        '',
      ].join('\n');
      final QatLiveFeedState state = QatLiveEvents.parse(contents, source: 'unit-test');
      expect(state.totalEvents, 4);
      expect(state.parseErrors, 2);
      expect(state.events, hasLength(4));
      expect(state.source, 'unit-test');

      final QatLiveEvent decision = state.events[0];
      expect(decision.sequence, 2);
      expect(decision.allowed, isTrue);
      expect(decision.blocked, isFalse);
      expect(decision.seal, isFalse);
      expect(decision.tool, 'scope');
      expect(decision.records, 8);
      expect(decision.timestamp, DateTime.utc(2026, 12, 20, 17, 0, 0));

      final QatLiveEvent blocked = state.events[1];
      expect(blocked.blocked, isTrue);
      expect(blocked.allowed, isFalse);
      expect(blocked.descriptor, 'ring0 write');
      expect(blocked.timestamp, DateTime.utc(2026, 12, 20, 17, 0, 3));

      final QatLiveEvent proof = state.events[2];
      expect(proof.seal, isTrue);
      expect(proof.blocked, isFalse);
      expect(proof.sha256, '5321deadbeefcafe');
      expect(proof.timestamp, DateTime.utc(2026, 12, 20, 17, 0, 7));

      final QatLiveEvent unknown = state.events[3];
      expect(unknown.allowed, isFalse);
      expect(unknown.blocked, isFalse);
      expect(unknown.seal, isFalse);

      // A denial expressed as a decision verdict, and a failed proof, both
      // read as blocked and never raise the seal.
      final QatLiveFeedState edge = QatLiveEvents.parse(
        _jsonl(<Map<String, dynamic>>[
          <String, dynamic>{'kind': 'decision', 'verdict': 'denied', 'subject': 'scope mint'},
          <String, dynamic>{'kind': 'proof', 'verdict': 'failed'},
          <String, dynamic>{'kind': 'deny'},
        ]),
        source: 'edge',
      );
      expect(edge.events[0].blocked, isTrue);
      expect(edge.events[0].allowed, isFalse);
      expect(edge.events[1].blocked, isTrue);
      expect(edge.events[1].seal, isFalse);
      expect(edge.events[2].blocked, isTrue);
      expect(edge.blocked, isTrue);
    });
  });

  group('live event file source', () {
    test('polls appends, resets on rewrite and reports parse errors', () async {
      final Directory directory = await Directory.systemTemp.createTemp('qat-live-events-');
      addTearDown(() async {
        if (await directory.exists()) await directory.delete(recursive: true);
      });
      final File file = File('${directory.path}${Platform.pathSeparator}events.jsonl');
      final QatLiveEventSource source = QatLiveEventSource(
        file: file,
        pollInterval: const Duration(milliseconds: 20),
      );
      addTearDown(source.stop);
      final List<QatLiveFeedState> seen = <QatLiveFeedState>[];
      source.onState = seen.add;
      source.start();

      await Future<void>.delayed(const Duration(milliseconds: 80));
      expect(source.state.events, isEmpty);
      expect(source.state.error, isEmpty);

      await file.writeAsString('{"kind":"decision","verdict":"allowed","tool":"scope"}\n');
      await _waitFor(() => source.state.events.isNotEmpty);
      expect(source.state.latest?.allowed, isTrue);
      expect(seen.last.events, hasLength(1));

      await file.writeAsString(_jsonl(<Map<String, dynamic>>[
        <String, dynamic>{'kind': 'decision', 'verdict': 'allowed', 'tool': 'scope'},
        <String, dynamic>{'kind': 'blocked', 'verdict': 'blocked', 'subject': 'ring0 write'},
      ]));
      await _waitFor(() => source.state.events.length == 2);
      expect(source.state.blocked, isTrue);
      expect(seen.last.blocked, isTrue);

      // A malformed line is surfaced through parseErrors, not hidden.
      await file.writeAsString('not-json\n');
      await _waitFor(() => source.state.parseErrors == 1 && source.state.totalEvents == 0);
      expect(source.state.events, isEmpty);

      source.stop();
    });

    test('a missing feed stays a quiet empty state, not an error', () async {
      final Directory directory = await Directory.systemTemp.createTemp('qat-live-missing-');
      addTearDown(() async {
        if (await directory.exists()) await directory.delete(recursive: true);
      });
      final QatLiveEventSource source = QatLiveEventSource(
        file: File('${directory.path}${Platform.pathSeparator}never.jsonl'),
        pollInterval: const Duration(milliseconds: 20),
      );
      addTearDown(source.stop);
      source.start();
      await _waitFor(() => source.state.source.isNotEmpty);
      expect(source.state.events, isEmpty);
      expect(source.state.error, isEmpty);
      expect(source.state.blocked, isFalse);
      source.stop();
    });
  });

  group('relief reaction to live events', () {
    final QatSnapshot sample = QatSnapshot.fromJson(qatSampleSnapshot());

    test('allowed decision adds cyan filaments without an alert', () {
      final QatLiveFeedState feed = QatLiveEvents.parse(
        _jsonl(<Map<String, dynamic>>[
          <String, dynamic>{'kind': 'decision', 'verdict': 'allowed', 'tool': 'scope'},
        ]),
        source: 'test',
      );
      final QatReliefData data = _derive(sample, feed.events);
      expect(data.liveBlocked, isFalse);
      expect(data.alert, isFalse);
      expect(data.liveEvents, hasLength(1));
      expect(data.liveLatest?.allowed, isTrue);
      final QatReliefStrandSeed live = data.strands.firstWhere((QatReliefStrandSeed seed) => seed.id == 'live-1');
      expect(live.tone, QatReliefTone.cyan);
      expect(live.label, contains('LIVE'));
      expect(live.label, contains('ALLOWED'));
      expect(data.strands.any((QatReliefStrandSeed seed) => seed.id == 'live-block-route'), isFalse);
      expect(data.strands.any((QatReliefStrandSeed seed) => seed.subsea && seed.tone == QatReliefTone.cyan), isTrue);
    });

    test('blocked event turns the trunk and filaments crimson and raises the alert caption', () {
      final QatLiveFeedState feed = QatLiveEvents.parse(
        _jsonl(<Map<String, dynamic>>[
          <String, dynamic>{'kind': 'decision', 'verdict': 'allowed'},
          <String, dynamic>{'kind': 'blocked', 'verdict': 'blocked', 'subject': 'ring0 write'},
        ]),
        source: 'test',
      );
      final QatReliefData data = _derive(sample, feed.events);
      expect(data.alert, isTrue);
      expect(data.liveBlocked, isTrue);
      expect(data.alertLine, contains('LIVE BLOCK'));
      expect(data.alertLine, contains('RING0 WRITE'));
      expect(data.alertLine, contains('BLOCKED'));
      expect(data.strands.firstWhere((QatReliefStrandSeed seed) => seed.id == 'subsea-trunk').tone, QatReliefTone.crimson);
      expect(data.strands.firstWhere((QatReliefStrandSeed seed) => seed.id == 'live-1').tone, QatReliefTone.cyan);
      expect(data.strands.firstWhere((QatReliefStrandSeed seed) => seed.id == 'live-2').tone, QatReliefTone.crimson);
      expect(
        data.strands.any((QatReliefStrandSeed seed) => seed.id == 'live-block-route' && seed.intrusion && seed.tone == QatReliefTone.crimson),
        isTrue,
      );
    });

    test('unsigned live proof event does not raise the PROOF VERIFIED seal', () {
      final QatLiveFeedState feed = QatLiveEvents.parse(
        _jsonl(<Map<String, dynamic>>[
          <String, dynamic>{'kind': 'blocked', 'verdict': 'blocked', 'subject': 'ring0 write'},
          <String, dynamic>{'kind': 'proof', 'verdict': 'verified', 'sha256': '5321deadbeefcafe'},
        ]),
        source: 'test',
      );
      final QatReliefData data = _derive(sample, feed.events);
      expect(data.liveProof, isTrue);
      expect(data.proofVerified, isFalse);
      expect(data.proofSha, isEmpty);
      expect(data.alert, isFalse);
      expect(data.liveBlocked, isFalse);
      expect(data.strands.firstWhere((QatReliefStrandSeed seed) => seed.id == 'live-2').tone, QatReliefTone.cyan);
    });

    test('a verified session export raises the seal even when the live feed is silent', () {
      final QatReliefData data = QatReliefData.derive(
        snapshot: sample,
        topology: sample.topology,
        frameRecords: sample.timeline,
        displayedRecords: sample.stats.records,
        replay: false,
        syncError: '',
        lastProof: const QatProofExport(
          ok: true,
          verified: true,
          sha256: 'abc123',
          head: 'head-1',
        ),
      );
      expect(data.proofVerified, isTrue);
      expect(data.proofSha, 'abc123');
      expect(data.proofHead, 'head-1');
    });

    test('without live events the derivation is unchanged', () {
      final QatReliefData data = _derive(sample, const <QatLiveEvent>[]);
      expect(data.liveEvents, isEmpty);
      expect(data.liveLatest, isNull);
      expect(data.liveBlocked, isFalse);
      expect(data.liveProof, isFalse);
      expect(data.proofVerified, isFalse);
      expect(data.strands.any((QatReliefStrandSeed seed) => seed.id.startsWith('live-')), isFalse);
    });

    test('a triggered kill switch does not claim that execution halted', () {
      final Map<String, dynamic> json = qatSampleSnapshot();
      json['kill_switch'] = <String, dynamic>{'armed': true, 'generation': 1, 'triggered': true};
      final QatSnapshot triggered = QatSnapshot.fromJson(json);
      final QatReliefData data = _derive(triggered, const <QatLiveEvent>[]);
      expect(data.killTriggered, isTrue);
      expect(data.alertLine, contains('HUD ANALYSIS AND SYNTHESIS GATED'));
      expect(data.alertLine, isNot(contains('EXECUTION HALTED')));
    });
  });

  group('controller live feed', () {
    test('absorbed events trigger a coalesced snapshot refresh and record count follows the core', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      final int initialSnapshots = gateway.snapshotCalls;

      final QatLiveFeedState blocked = QatLiveEvents.parse(
        _jsonl(<Map<String, dynamic>>[
          <String, dynamic>{'kind': 'blocked', 'verdict': 'blocked', 'subject': 'ring0 write'},
        ]),
        source: 'test',
      );
      controller.absorbLiveFeed(blocked);
      expect(controller.liveBlocked, isTrue);
      expect(controller.liveEvents, hasLength(1));
      // absorbLiveFeed starts the refresh synchronously, so awaiting the
      // coalesced future joins that in-flight snapshot instead of adding one.
      await controller.refreshSnapshot(quiet: true);
      expect(gateway.snapshotCalls, initialSnapshots + 1);

      // Re-delivering the same state must not spam snapshot calls.
      controller.absorbLiveFeed(blocked);
      await Future<void>.delayed(Duration.zero);
      expect(gateway.snapshotCalls, initialSnapshots + 1);

      // The core reports one more record; the next live event refreshes it in.
      (gateway.state['stats'] as Map<String, dynamic>)['records'] = 9;
      final QatLiveFeedState proof = QatLiveEvents.parse(
        _jsonl(<Map<String, dynamic>>[
          <String, dynamic>{'kind': 'blocked', 'verdict': 'blocked', 'subject': 'ring0 write'},
          <String, dynamic>{'kind': 'proof', 'verdict': 'verified', 'sha256': '5321deadbeefcafe'},
        ]),
        source: 'test',
      );
      controller.absorbLiveFeed(proof);
      await controller.refreshSnapshot(quiet: true);
      expect(controller.liveProof, isTrue);
      expect(controller.liveBlocked, isFalse);
      expect(controller.snapshot?.stats.records, 9);
      expect(controller.displayedRecordCount, 9);
      expect(gateway.snapshotCalls, initialSnapshots + 2);
    });

    test('an injected file source starts with initialization and stops on dispose', () async {
      final Directory directory = await Directory.systemTemp.createTemp('qat-live-controller-');
      addTearDown(() async {
        if (await directory.exists()) await directory.delete(recursive: true);
      });
      final File file = File('${directory.path}${Platform.pathSeparator}events.jsonl');
      final QatLiveEventSource source = QatLiveEventSource(
        file: file,
        pollInterval: const Duration(milliseconds: 20),
      );
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(
        gateway: gateway,
        pollInterval: null,
        liveFeed: source,
      );
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.liveEvents, isEmpty);

      await file.writeAsString('{"kind":"decision","verdict":"allowed"}\n');
      await _waitFor(() => controller.liveEvents.isNotEmpty);
      expect(controller.liveEvents.single.allowed, isTrue);
      final int callsAfterAllowed = gateway.snapshotCalls;

      await file.writeAsString(_jsonl(<Map<String, dynamic>>[
        <String, dynamic>{'kind': 'decision', 'verdict': 'allowed'},
        <String, dynamic>{'kind': 'blocked', 'verdict': 'blocked', 'subject': 'ring0 write'},
      ]));
      await _waitFor(() => controller.liveBlocked);
      await controller.refreshSnapshot(quiet: true);
      expect(gateway.snapshotCalls, greaterThan(callsAfterAllowed));
      // addTearDown disposes the controller, which stops the injected source.
    });
  });

  group('live relief widget', () {
    testWidgets('blocked event shows a crimson alert caption + feed count; proof raises the seal', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1440, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      await controller.initialize();
      await tester.pumpWidget(QatApp(controller: controller, motion: false, shaderEnabled: false));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 40));
      await tester.pump(const Duration(milliseconds: 40));
      expect(tester.takeException(), isNull);
      expect(find.byKey(const ValueKey<String>('core-live-caption')), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('core-feed-count')), findsNothing);

      controller.absorbLiveFeed(QatLiveEvents.parse(
        _jsonl(<Map<String, dynamic>>[
          <String, dynamic>{'kind': 'blocked', 'verdict': 'blocked', 'subject': 'ring0 write'},
        ]),
        source: 'widget-test',
      ));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 40));
      expect(tester.takeException(), isNull);
      expect(find.byKey(const ValueKey<String>('core-live-blocked-caption')), findsOneWidget);
      expect(find.textContaining('LIVE BLOCK · RING0 WRITE · BLOCKED'), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('core-live-blocked-open')), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('core-feed-count')), findsOneWidget);
      expect(tester.widget<Text>(find.byKey(const ValueKey<String>('core-status-label'))).data, 'ALERT');

      controller.absorbLiveFeed(QatLiveEvents.parse(
        _jsonl(<Map<String, dynamic>>[
          <String, dynamic>{'kind': 'blocked', 'verdict': 'blocked', 'subject': 'ring0 write'},
          <String, dynamic>{'kind': 'proof', 'verdict': 'verified', 'sha256': '5321deadbeefcafe'},
        ]),
        source: 'widget-test',
      ));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 40));
      expect(tester.takeException(), isNull);
      expect(find.byKey(const ValueKey<String>('core-live-blocked-caption')), findsNothing);
      expect(find.byKey(const ValueKey<String>('core-live-caption')), findsOneWidget);
      expect(find.textContaining('PROOF VERIFIED'), findsNothing);
      expect(tester.widget<Text>(find.byKey(const ValueKey<String>('core-status-label'))).data, 'LIVE');
      expect(find.byKey(const ValueKey<String>('core-feed-count')), findsOneWidget);

      // An unreadable feed or malformed lines are surfaced, never hidden.
      controller.absorbLiveFeed(const QatLiveFeedState(
        source: 'widget-test',
        error: 'LIVE FEED READ FAILED · access is denied',
      ));
      await tester.pump();
      expect(find.byKey(const ValueKey<String>('core-feed-error')), findsOneWidget);
      expect(find.text('FEED ERR'), findsOneWidget);
      controller.absorbLiveFeed(const QatLiveFeedState(source: 'widget-test', parseErrors: 2));
      await tester.pump();
      expect(find.text('FEED !2'), findsOneWidget);
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump();
    });
  });
}
