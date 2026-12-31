import 'package:flutter_test/flutter_test.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/state/qat_controller.dart';

import 'fixtures/qat_fixtures.dart';
import 'support/scripted_gateway.dart';

void main() {
  group('Arabic / English command normalisation', () {
    test('maps documented Arabic phrases onto the engine grammar', () {
      expect(qatNormalizeCommand('حالة'), 'status');
      expect(qatNormalizeCommand('  تحقق  '), 'ledger verify');
      expect(qatNormalizeCommand('نطاق'), 'scope list');
      expect(qatNormalizeCommand('مساعدة'), 'help');
      expect(qatNormalizeCommand('إصدار'), 'scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h');
      expect(qatNormalizeCommand('تحليل C:\\lab\\bin\\gateway.exe'), 'analyze C:\\lab\\bin\\gateway.exe');
      expect(qatNormalizeCommand('افحص C:\\lab\\bin\\a b.exe'), 'analyze C:\\lab\\bin\\a b.exe');
      expect(qatNormalizeCommand('status'), 'status');
      expect(qatNormalizeCommand('  ledger verify  '), 'ledger verify');
      expect(qatNormalizeCommand('unknown-command arg'), 'unknown-command arg');
      expect(qatNormalizeCommand('   '), '');
    });
  });

  group('controller lifecycle and commands', () {
    test('initializes through qatInit-equivalent and seeds the terminal from real state', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.initialized, isTrue);
      expect(controller.hasSnapshot, isTrue);
      expect(controller.isConnected, isTrue);
      expect(controller.fatalError, isEmpty);
      expect(gateway.calls, <String>['init']);
      expect(controller.terminal, hasLength(3));
      expect(controller.terminal.first.output, contains('CORE LINK ESTABLISHED'));
      expect(controller.terminal.first.output, contains('0.1.0'));
      expect(controller.terminal[1].output, contains('ROUTE LOCAL'));
      expect(controller.terminal[2].output, contains('SCOPE 1 ACTIVE'));
      expect(controller.sttPreference, isFalse);
      controller.setSttPreference(true);
      expect(controller.sttPreference, isTrue);
    });

    test('runs English and Arabic commands and refreshes the snapshot', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();

      final bool ok = await controller.runCommand('حالة');
      expect(ok, isTrue);
      expect(gateway.calls, contains('command:status'));
      expect(gateway.snapshotCalls, 1);
      expect(controller.busyCommand, isFalse);
      final QatTerminalEntry entry = controller.terminal.last;
      expect(entry.isCommand, isTrue);
      expect(entry.input, 'حالة');
      expect(entry.dispatched, 'status');
      expect(entry.output, contains('route local'));
      expect(entry.ok, isTrue);
      expect(entry.pending, isFalse);
      expect(controller.terminal.length, 4);

      expect(await controller.runCommand('   '), isFalse);
      expect(controller.terminal.length, 4);
      expect(gateway.calls.where((String call) => call.startsWith('command:')).length, 1);

      gateway.commandError = 'unknown command `boom`';
      expect(await controller.runCommand('boom'), isFalse);
      expect(controller.terminal.last.ok, isFalse);
      expect(controller.terminal.last.output, contains('unknown command'));
      expect(controller.terminal.last.input, 'boom');
    });

    test('poll failure keeps the last good snapshot and surfaces sync error', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      gateway.failNextSnapshot = true;
      final bool ok = await controller.refreshSnapshot(quiet: true);
      expect(ok, isFalse);
      expect(controller.snapshot, isNotNull);
      expect(controller.isConnected, isFalse);
      expect(controller.syncError, contains('temporarily unavailable'));
      expect(controller.timeline, hasLength(8));
      final bool recovered = await controller.refreshSnapshot(quiet: true);
      expect(recovered, isTrue);
      expect(controller.isConnected, isTrue);
      expect(controller.syncError, isEmpty);
    });

    test('malformed snapshot envelope is reported without discarding the last good frame', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      gateway.state = <String, dynamic>{'ok': false, 'error': 'snapshot projection failed'};
      expect(await controller.refreshSnapshot(), isFalse);
      expect(controller.snapshot!.timeline, hasLength(8));
      expect(controller.syncError, 'snapshot projection failed');
    });
  });

  group('time-travel checkout', () {
    test('checkouts a historical frame and returns to live via qatSnapshot', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.isTimeTravel, isFalse);
      expect(controller.selectedTimelineIndex, 8);
      expect(controller.displayedTopology.nodes, hasLength(5));

      final bool ok = await controller.checkoutAt(0);
      expect(ok, isTrue);
      expect(controller.isTimeTravel, isTrue);
      expect(controller.activeCheckoutTarget, fqHostId);
      expect(controller.displayedTopology.nodes, hasLength(1));
      expect(controller.displayedTopology.edges, isEmpty);
      expect(controller.displayedHead, fqHostId);
      expect(controller.displayedRecordCount, 1);
      expect(controller.selectedTimelineIndex, 0);
      expect(controller.timeline, hasLength(8));
      expect(controller.checkoutError, isEmpty);
      expect(gateway.calls, contains('checkout:$fqHostId'));

      // The live snapshot is still used for global badges and the ledger table.
      expect(controller.snapshot!.timeline, hasLength(8));
      expect(controller.snapshot!.evidence.head, fqHeadId);

      final int snapshotsBefore = gateway.snapshotCalls;
      final bool live = await controller.returnToLive();
      expect(live, isTrue);
      expect(controller.isTimeTravel, isFalse);
      expect(controller.selectedTimelineIndex, 8);
      expect(controller.displayedTopology.nodes, hasLength(5));
      expect(controller.displayedHead, fqHeadId);
      expect(gateway.snapshotCalls, snapshotsBefore + 1);
      expect(controller.checkoutError, isEmpty);
    });

    test('an out-of-range timeline position selects the live snapshot', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      await controller.checkoutAt(5);
      expect(controller.isTimeTravel, isTrue);
      expect(await controller.checkoutAt(controller.timeline.length), isTrue);
      expect(controller.isTimeTravel, isFalse);
      expect(controller.selectedTimelineIndex, 8);
    });

    test('a rejected checkout reports the core error and leaves the frame intact', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      await controller.checkoutAt(3);
      final String before = controller.displayedHead;
      gateway.checkoutShouldFail = true;
      final bool ok = await controller.checkoutAt(controller.timeline.length - 1);
      expect(ok, isFalse);
      expect(controller.checkoutError, contains('rejected by the ledger'));
      expect(controller.isTimeTravel, isTrue);
      expect(controller.displayedHead, before);
      expect(controller.selectedTimelineIndex, 3);
    });
  });

  group('analysis and RSI synthesis', () {
    test('analyze validates empty input, reports errors when workbench is null, and refreshes on success', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatEmptySnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.snapshot!.workbench, isNull);

      expect(await controller.analyzePath('   '), isFalse);
      expect(controller.analyzeNoticeError, isTrue);
      expect(controller.analyzeNotice, contains('local binary path'));
      expect(gateway.calls.where((String call) => call.startsWith('analyze:')), isEmpty);

      expect(await controller.analyzePath('missing.exe'), isFalse);
      expect(controller.analyzeNoticeError, isTrue);
      expect(controller.analyzeNotice, contains('binary not found'));
      expect(controller.snapshot!.workbench, isNull);
      expect(gateway.calls, contains('analyze:missing.exe'));
      expect(controller.busyAnalyze, isFalse);

      expect(await controller.analyzePath('C:\\lab\\bin\\gateway.exe'), isTrue);
      expect(controller.analyzeNoticeError, isFalse);
      expect(controller.analyzeNotice, contains('ANALYSIS COMPLETE'));
      expect(controller.snapshot!.workbench, isNotNull);
      expect(controller.snapshot!.workbench!.path, 'C:\\lab\\bin\\gateway.exe');
      expect(controller.snapshot!.workbench!.cfgBlocks, hasLength(5));
      expect(controller.busyAnalyze, isFalse);
      expect(gateway.snapshotCalls, 2);
    });

    test('RSI synthesis failure is surfaced and a later success fills snapshot.rsi', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatEmptySnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.snapshot!.rsi.tools, isEmpty);
      gateway.rsiShouldFail = true;
      expect(await controller.synthesizeRsi(), isFalse);
      expect(controller.rsiNoticeError, isTrue);
      expect(controller.rsiNotice, contains('RSI engine is not connected'));
      expect(controller.snapshot!.rsi.tools, isEmpty);
      expect(controller.busyRsi, isFalse);

      gateway.rsiShouldFail = false;
      expect(await controller.synthesizeRsi(), isTrue);
      expect(controller.rsiNoticeError, isFalse);
      expect(controller.rsiNotice, contains('synthesized'));
      expect(controller.snapshot!.rsi.tools, hasLength(2));
      expect(controller.snapshot!.rsi.last, isNotNull);
      expect(controller.snapshot!.rsi.last!.hotSwapped, isTrue);
      expect(controller.busyRsi, isFalse);
    });
  });

  group('kill switch telemetry', () {
    test('arm and reset call the core hooks and display refreshed snapshot state', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.snapshot!.killSwitch.generation, 7);

      expect(await controller.armKillSwitch(), isTrue);
      expect(gateway.calls, contains('armKillSwitch'));
      expect(controller.killNoticeError, isFalse);
      expect(controller.killNotice, isNotEmpty);
      expect(controller.snapshot!.killSwitch.armed, isTrue);
      expect(controller.snapshot!.killSwitch.generation, 8);
      expect(controller.snapshot!.killSwitch.triggered, isFalse);

      expect(await controller.resetKillSwitch(), isTrue);
      expect(gateway.calls, contains('resetKillSwitch'));
      expect(controller.killNoticeError, isFalse);
      expect(controller.killNotice, contains('Reset acknowledged'));
      expect(controller.snapshot!.killSwitch.generation, 0);
      expect(controller.snapshot!.killSwitch.armed, isTrue);
      expect(controller.busyKill, isFalse);
    });

    test('a rejected arm shows the core error without fabricating armed state', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatEmptySnapshot());
      gateway.armShouldFail = true;
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      final bool ok = await controller.armKillSwitch();
      expect(ok, isFalse);
      expect(controller.killNoticeError, isTrue);
      expect(controller.killNotice, contains('pending'));
      expect(controller.snapshot!.killSwitch.armed, isFalse);
      expect(controller.snapshot!.killSwitch.generation, 0);
    });
  });

  group('proof export and initialization failures', () {
    test('JSON and Markdown export receipts carry path, SHA-256 and verification', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.lastProof, isNull);

      final QatProofExport? json = await controller.exportProof('json');
      expect(json, isNotNull);
      expect(json!.format, 'json');
      expect(json.path, endsWith('.qat-proof'));
      expect(json.sha256, fqProofSha);
      expect(json.verified, isTrue);
      expect(controller.lastProof, same(json));
      expect(controller.proofError, isEmpty);
      expect(gateway.calls, contains('exportProof:json'));

      final QatProofExport? markdown = await controller.exportProof('md');
      expect(markdown, isNotNull);
      expect(markdown!.format, 'md');
      expect(markdown.path, endsWith('.md'));
      expect(controller.lastProof, same(markdown));
      expect(gateway.calls, contains('exportProof:md'));

      gateway.exportShouldFail = true;
      final QatProofExport? failed = await controller.exportProof('json');
      expect(failed, isNull);
      expect(controller.proofError, contains('not writable'));
      expect(controller.lastProof, same(markdown));
      expect(controller.busyProof, isFalse);
      expect(controller.proofBusyFormat, isNull);
    });

    test('initialization failure creates an honest offline state and retry recovers', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      gateway.initError = 'runtime home is not writable';
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.initialized, isTrue);
      expect(controller.hasSnapshot, isFalse);
      expect(controller.fatalError, 'runtime home is not writable');
      expect(controller.terminal, isEmpty);

      gateway.initError = null;
      await controller.retryInitialization();
      expect(controller.hasSnapshot, isTrue);
      expect(controller.fatalError, isEmpty);
      expect(controller.isConnected, isTrue);
      expect(controller.terminal, hasLength(3));
    });

    test('bridge failure marks the controller unavailable and can be cleared by retry', () async {
      final ScriptedQatGateway gateway = ScriptedQatGateway(qatSampleSnapshot());
      final QatController controller = QatController(gateway: gateway, pollInterval: null);
      addTearDown(controller.dispose);
      controller.markBridgeUnavailable('FFI bridge initialization failed: qat_core.dll missing');
      expect(controller.initialized, isTrue);
      expect(controller.hasSnapshot, isFalse);
      expect(controller.fatalError, contains('qat_core.dll missing'));
      await controller.retryInitialization();
      expect(controller.hasSnapshot, isTrue);
    });
  });
}
