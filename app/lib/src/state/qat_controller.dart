import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/services/qat_gateway.dart';
import 'package:qat/src/services/qat_live_events.dart';

/// One line group in the live command terminal.
class QatTerminalEntry {
  const QatTerminalEntry({
    required this.id,
    required this.timestamp,
    this.isCommand = false,
    this.input = '',
    this.dispatched = '',
    this.output = '',
    this.ok = true,
    this.pending = false,
  });

  final int id;
  final DateTime timestamp;
  final bool isCommand;
  final String input;
  final String dispatched;
  final String output;
  final bool ok;
  final bool pending;

  QatTerminalEntry copyWith({String? output, bool? ok, bool? pending}) {
    return QatTerminalEntry(
      id: id,
      timestamp: timestamp,
      isCommand: isCommand,
      input: input,
      dispatched: dispatched,
      output: output ?? this.output,
      ok: ok ?? this.ok,
      pending: pending ?? this.pending,
    );
  }

  String get clock {
    final DateTime local = timestamp.toLocal();
    return '${qatTwo(local.hour)}:${qatTwo(local.minute)}:${qatTwo(local.second)}';
  }
}

/// Maps operator Arabic commands onto the engine's documented command grammar.
/// Unrecognised input is forwarded untouched so the engine can answer honestly.
String qatNormalizeCommand(String raw) {
  final String trimmed = raw.trim();
  if (trimmed.isEmpty) return '';
  const Map<String, String> exact = <String, String>{
    'مساعدة': 'help',
    'مساعدة؟': 'help',
    'دليل': 'help',
    'حالة': 'status',
    'الحالة': 'status',
    'تحقق': 'ledger verify',
    'التحقق': 'ledger verify',
    'تحقق الدفتر': 'ledger verify',
    'نطاق': 'scope list',
    'النطاق': 'scope list',
    'قائمة النطاق': 'scope list',
    'إصدار': 'scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h',
    'إصدار نطاق': 'scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h',
    'توليد': 'rsi synthesize',
    'مصهر': 'rsi synthesize',
    'إعادة': 'replay',
    'تصدير': 'proof export --format md',
  };
  final String? mapped = exact[trimmed];
  if (mapped != null) return mapped;
  for (final String key in const <String>['تحليل', 'افحص']) {
    if (trimmed == key) return 'analyze';
    if (trimmed.startsWith('$key ')) {
      return 'analyze ${trimmed.substring(key.length + 1).trim()}';
    }
  }
  return trimmed;
}

class QatController extends ChangeNotifier {
  QatController({
    required this.gateway,
    this.pollInterval = const Duration(seconds: 2),
    this.liveFeed,
  });

  final QatGateway gateway;
  final Duration? pollInterval;

  /// Optional local live-event source (JSONL poller). Started by [initialize]
  /// once the core snapshot is available; stopped by [dispose]. Tests and
  /// embedders can omit it and push the same state via [absorbLiveFeed].
  final QatLiveEventSource? liveFeed;

  Timer? _timer;
  bool _disposed = false;
  bool _initializing = false;
  bool _initialized = false;
  bool _pollingSuspended = false;
  bool _liveStarted = false;
  QatLiveFeedState _liveState = QatLiveFeedState.idle;
  Future<bool>? _refreshInFlight;
  int _entryCounter = 0;

  QatSnapshot? _snapshot;
  QatCheckout? _checkout;
  String _checkoutTarget = '';
  String _checkoutError = '';

  String _fatalError = '';
  String _syncError = '';
  DateTime? _lastSyncedAt;

  bool _busyCommand = false;
  bool _busyAnalyze = false;
  bool _busyRsi = false;
  bool _busyKill = false;
  bool _busyCheckout = false;
  bool _busyProof = false;
  String? _proofBusyFormat;

  String _analyzeNotice = '';
  bool _analyzeNoticeError = false;
  String _rsiNotice = '';
  bool _rsiNoticeError = false;
  String _killNotice = '';
  bool _killNoticeError = false;
  String _proofError = '';
  QatProofExport? _lastProof;

  bool _sttPreference = false;
  final List<QatTerminalEntry> _terminal = <QatTerminalEntry>[];

  // ---------------------------------------------------------------------------
  // Read-side state
  // ---------------------------------------------------------------------------

  QatSnapshot? get snapshot => _snapshot;
  bool get initialized => _initialized;
  bool get initializing => _initializing;
  String get fatalError => _fatalError;
  String get syncError => _syncError;
  DateTime? get lastSyncedAt => _lastSyncedAt;
  bool get isConnected => _snapshot != null && _syncError.isEmpty;
  bool get hasSnapshot => _snapshot != null;
  bool get pollingSuspended => _pollingSuspended;
  QatLiveFeedState get liveFeedState => _liveState;
  List<QatLiveEvent> get liveEvents => _liveState.events;
  bool get liveBlocked => _liveState.blocked;
  bool get liveProof => _liveState.seal;

  List<QatTerminalEntry> get terminal => List<QatTerminalEntry>.unmodifiable(_terminal);
  bool get sttPreference => _sttPreference;

  bool get busyCommand => _busyCommand;
  bool get busyAnalyze => _busyAnalyze;
  bool get busyRsi => _busyRsi;
  bool get busyKill => _busyKill;
  bool get busyCheckout => _busyCheckout;
  bool get busyProof => _busyProof;
  String? get proofBusyFormat => _proofBusyFormat;

  String get analyzeNotice => _analyzeNotice;
  bool get analyzeNoticeError => _analyzeNoticeError;
  String get rsiNotice => _rsiNotice;
  bool get rsiNoticeError => _rsiNoticeError;
  String get killNotice => _killNotice;
  bool get killNoticeError => _killNoticeError;
  String get proofError => _proofError;
  QatProofExport? get lastProof => _lastProof;
  String get checkoutError => _checkoutError;

  // ---------------------------------------------------------------------------
  // Time-travel projection
  // ---------------------------------------------------------------------------

  bool get isTimeTravel => _checkout != null;

  String get activeCheckoutTarget => _checkoutTarget;

  QatTopology get displayedTopology => _checkout?.topology ?? _snapshot?.topology ?? const QatTopology();

  List<QatTimelineRecord> get timeline => _snapshot?.timeline ?? const <QatTimelineRecord>[];

  /// Records in the displayed frame: the checked-out slice while replaying,
  /// otherwise the live timeline.
  List<QatTimelineRecord> get displayedTimeline => _checkout?.timeline ?? _snapshot?.timeline ?? const <QatTimelineRecord>[];

  String get displayedHead => _checkout?.head ?? _snapshot?.evidence.head ?? '';

  int get displayedAsOfUs => _checkout?.asOfUs ?? _snapshot?.generatedAtUs ?? 0;

  int get displayedRecordCount => _checkout?.records ?? _snapshot?.stats.records ?? 0;

  /// Returns 0..timeline.length; timeline.length denotes the live head.
  int get selectedTimelineIndex {
    final List<QatTimelineRecord> rows = timeline;
    if (_checkout == null || rows.isEmpty) return rows.length;
    final int found = rows.indexWhere((QatTimelineRecord row) => row.id == _checkoutTarget);
    return found >= 0 ? found : rows.length;
  }

  // ---------------------------------------------------------------------------
  // Lifecycle
  // ---------------------------------------------------------------------------

  Future<void> initialize() async {
    if (_initialized || _initializing) return;
    _initializing = true;
    _fatalError = '';
    _safeNotify();
    try {
      final String raw = await gateway.init();
      final QatSnapshot parsed = QatSnapshot.parse(raw);
      if (parsed.ok) {
        _snapshot = parsed;
        _syncError = '';
        _lastSyncedAt = DateTime.now().toUtc();
        _seedTerminal(parsed);
      } else {
        _fatalError = parsed.error.isEmpty ? 'The core refused initialization.' : parsed.error;
      }
    } catch (error) {
      _fatalError = 'Core initialization failed: ${_describeError(error)}';
    }
    _initializing = false;
    _initialized = true;
    if (_snapshot != null) {
      _startPolling();
      _startLiveFeed();
    } else {
      _timer?.cancel();
      _timer = null;
    }
    _safeNotify();
  }

  /// Used when the dynamic library itself cannot be loaded, before any FFI call.
  void markBridgeUnavailable(String message) {
    if (_initialized) return;
    _initializing = false;
    _initialized = true;
    _fatalError = message;
    _timer?.cancel();
    _timer = null;
    _safeNotify();
  }

  Future<void> retryInitialization() async {
    _timer?.cancel();
    _timer = null;
    _fatalError = '';
    _syncError = '';
    _initialized = false;
    await initialize();
  }

  void _startPolling() {
    _timer?.cancel();
    _timer = null;
    final Duration? interval = pollInterval;
    if (interval == null || interval <= Duration.zero || _pollingSuspended) {
      return;
    }
    _timer = Timer.periodic(interval, (_) {
      unawaited(refreshSnapshot(quiet: true));
    });
  }

  void _startLiveFeed() {
    final QatLiveEventSource? feed = liveFeed;
    if (feed == null || _liveStarted) return;
    _liveStarted = true;
    _liveState = feed.state;
    feed.onState = absorbLiveFeed;
    feed.start();
  }

  /// Applies the newest projection of the local live feed. Public so another
  /// local transport (e.g. a WebSocket bridge) can push the same state; when a
  /// new event arrives the controller coalesces a ledger snapshot refresh so
  /// record count/head/status follow the run.
  void absorbLiveFeed(QatLiveFeedState next) {
    if (_disposed) return;
    final QatLiveFeedState previous = _liveState;
    _liveState = next;
    final bool newestChanged = next.latest?.sequence != previous.latest?.sequence ||
        next.latest?.timestamp != previous.latest?.timestamp ||
        next.totalEvents != previous.totalEvents;
    _safeNotify();
    if (newestChanged && next.events.isNotEmpty) {
      unawaited(refreshSnapshot(quiet: true));
    }
  }

  /// The HUD's live channel is the core's `qatSnapshot()` projection, polled
  /// every [pollInterval] and coalesced in [refreshSnapshot]. There is no
  /// push/WebSocket subscription in the FFI bridge, so stop the timer while
  /// the window is hidden or minimized, then refresh immediately on return.
  void setPollingSuspended(bool suspended) {
    if (_disposed || _pollingSuspended == suspended) return;
    _pollingSuspended = suspended;
    if (suspended) {
      _timer?.cancel();
      _timer = null;
      return;
    }
    if (_initialized && _snapshot != null) {
      _startPolling();
      unawaited(refreshSnapshot(quiet: true));
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _timer?.cancel();
    _timer = null;
    liveFeed?.onState = null;
    liveFeed?.stop();
    super.dispose();
  }

  void _safeNotify() {
    if (!_disposed) notifyListeners();
  }

  // ---------------------------------------------------------------------------
  // Snapshot polling and command channel
  // ---------------------------------------------------------------------------

  /// Coalesces concurrent polls: a command-triggered refresh and the periodic
  /// timer share the same in-flight call instead of racing each other.
  Future<bool> refreshSnapshot({bool quiet = false}) {
    final Future<bool>? pending = _refreshInFlight;
    if (pending != null) return pending;
    final Future<bool> future = _performRefresh().whenComplete(() => _refreshInFlight = null);
    _refreshInFlight = future;
    return future;
  }

  Future<bool> _performRefresh() async {
    try {
      final String raw = await gateway.snapshot();
      final QatSnapshot parsed = QatSnapshot.parse(raw);
      if (parsed.ok) {
        _snapshot = parsed;
        _syncError = '';
        _lastSyncedAt = DateTime.now().toUtc();
        _seedTerminal(parsed);
      } else {
        _registerPollFailure(parsed.error.isEmpty ? 'The core returned an unsuccessful snapshot.' : parsed.error);
      }
      _safeNotify();
      return parsed.ok;
    } catch (error) {
      _registerPollFailure(_describeError(error));
      _safeNotify();
      return false;
    }
  }

  void _registerPollFailure(String message) {
    if (_snapshot == null) {
      _fatalError = message;
    } else {
      _syncError = message;
    }
  }

  void _seedTerminal(QatSnapshot snapshot) {
    if (_terminal.isNotEmpty) return;
    final DateTime stamp = DateTime.tryParse(snapshot.generatedUtc)?.toLocal() ?? DateTime.now();
    final String head = snapshot.evidence.head.isEmpty ? '(empty)' : snapshot.evidence.headShort;
    _terminal.addAll(<QatTerminalEntry>[
      QatTerminalEntry(
        id: _entryCounter++,
        timestamp: stamp,
        output: 'CORE LINK ESTABLISHED · QAT ${snapshot.coreVersionLabel} · ${snapshot.stats.records} RECORDS',
      ),
      QatTerminalEntry(
        id: _entryCounter++,
        timestamp: stamp,
        output: 'ROUTE ${snapshot.route.badge} · ${snapshot.route.detail} / LEDGER ${snapshot.evidence.verified ? 'VERIFIED' : 'UNVERIFIED'}',
      ),
      QatTerminalEntry(
        id: _entryCounter++,
        timestamp: stamp,
        output: 'EVIDENCE HEAD ${head.isEmpty ? '(empty)' : head} · SCOPE ${snapshot.activeScopeCount} ACTIVE / ${snapshot.statusTokenCount} MINTED',
      ),
    ]);
  }

  void _trimTerminal() {
    while (_terminal.length > 72) {
      _terminal.removeAt(0);
    }
  }

  void _replaceEntry(int id, QatTerminalEntry next) {
    final int index = _terminal.indexWhere((QatTerminalEntry entry) => entry.id == id);
    if (index >= 0) _terminal[index] = next;
  }

  Future<bool> runCommand(String raw) async {
    final String input = raw.trim();
    if (input.isEmpty || _busyCommand) return false;
    final String dispatched = qatNormalizeCommand(input);
    final QatTerminalEntry pending = QatTerminalEntry(
      id: _entryCounter++,
      timestamp: DateTime.now(),
      isCommand: true,
      input: input,
      dispatched: dispatched,
      pending: true,
    );
    _terminal.add(pending);
    _trimTerminal();
    _busyCommand = true;
    _safeNotify();

    QatEnvelope envelope;
    try {
      envelope = QatEnvelope.parse(await gateway.command(dispatched));
    } catch (error) {
      envelope = QatEnvelope(ok: false, error: 'Command transport failed: ${_describeError(error)}');
    }
    _replaceEntry(
      pending.id,
      pending.copyWith(
        output: envelope.ok ? envelope.displayText : envelope.error,
        ok: envelope.ok,
        pending: false,
      ),
    );
    final bool refreshed = await refreshSnapshot();
    if (!refreshed) {
      _terminal.add(QatTerminalEntry(
        id: _entryCounter++,
        timestamp: DateTime.now(),
        ok: false,
        output: 'SNAPSHOT REFRESH FAILED · ${_syncError.isEmpty ? 'unknown error' : _syncError}',
      ));
      _trimTerminal();
    }
    _busyCommand = false;
    _safeNotify();
    return envelope.ok;
  }

  void setSttPreference(bool enabled) {
    if (_sttPreference == enabled) return;
    _sttPreference = enabled;
    _safeNotify();
  }

  // ---------------------------------------------------------------------------
  // Time-travel checkout
  // ---------------------------------------------------------------------------

  Future<bool> checkoutAt(int index) async {
    final List<QatTimelineRecord> rows = timeline;
    if (index >= rows.length) return returnToLive();
    if (index < 0 || rows.isEmpty || _busyCheckout) return false;
    final String target = rows[index].id;
    if (target.isEmpty) {
      _checkoutError = 'This ledger record has no identifier to check out.';
      _safeNotify();
      return false;
    }
    if (_checkout != null && _checkoutTarget == target) return true;
    _busyCheckout = true;
    _checkoutError = '';
    _safeNotify();
    try {
      final QatCheckout result = QatCheckout.parse(await gateway.checkout(target));
      if (result.ok) {
        _checkout = result;
        _checkoutTarget = target;
        _checkoutError = '';
      } else {
        _checkoutError = result.error;
      }
      _busyCheckout = false;
      _safeNotify();
      return result.ok;
    } catch (error) {
      _checkoutError = 'Checkout failed: ${_describeError(error)}';
      _busyCheckout = false;
      _safeNotify();
      return false;
    }
  }

  Future<bool> returnToLive() async {
    if (_busyCheckout) return false;
    _busyCheckout = true;
    _checkoutError = '';
    _safeNotify();
    final bool refreshed = await refreshSnapshot();
    _checkout = null;
    _checkoutTarget = '';
    _checkoutError = refreshed ? '' : 'Live refresh failed; showing the last known snapshot.';
    _busyCheckout = false;
    _safeNotify();
    return refreshed;
  }

  // ---------------------------------------------------------------------------
  // Binary analysis and RSI synthesis
  // ---------------------------------------------------------------------------

  Future<bool> analyzePath(String path) async {
    final String target = path.trim();
    if (target.isEmpty) {
      _analyzeNotice = 'Enter a local binary path before running ZWORD.';
      _analyzeNoticeError = true;
      _safeNotify();
      return false;
    }
    if (_busyAnalyze) return false;
    _busyAnalyze = true;
    _analyzeNotice = '';
    _analyzeNoticeError = false;
    _safeNotify();
    QatEnvelope envelope;
    try {
      envelope = QatEnvelope.parse(await gateway.analyze(target));
    } catch (error) {
      envelope = QatEnvelope(ok: false, error: 'Analysis transport failed: ${_describeError(error)}');
    }
    final bool refreshed = await refreshSnapshot();
    if (envelope.ok) {
      final QatWorkbench? bench = _snapshot?.workbench;
      if (bench != null) {
        _analyzeNotice = 'ANALYSIS COMPLETE · ${bench.name.isEmpty ? bench.path : bench.name}';
        _analyzeNoticeError = false;
      } else {
        _analyzeNotice = refreshed
            ? 'The engine accepted the request but returned no workbench payload.'
            : 'Analysis completed, but the snapshot refresh failed.';
        _analyzeNoticeError = true;
      }
    } else {
      _analyzeNotice = envelope.error;
      _analyzeNoticeError = true;
    }
    _busyAnalyze = false;
    _safeNotify();
    return envelope.ok && _snapshot?.workbench != null;
  }

  Future<bool> synthesizeRsi() async {
    if (_busyRsi) return false;
    _busyRsi = true;
    _rsiNotice = '';
    _rsiNoticeError = false;
    _safeNotify();
    QatEnvelope envelope;
    try {
      envelope = QatEnvelope.parse(await gateway.rsiSynthesize());
    } catch (error) {
      envelope = QatEnvelope(ok: false, error: 'RSI transport failed: ${_describeError(error)}');
    }
    await refreshSnapshot();
    if (envelope.ok) {
      _rsiNotice = envelope.output.trim().isNotEmpty ? envelope.output : 'Synthesis cycle accepted · snapshot refreshed.';
      _rsiNoticeError = false;
    } else {
      _rsiNotice = envelope.error;
      _rsiNoticeError = true;
    }
    _busyRsi = false;
    _safeNotify();
    return envelope.ok;
  }

  // ---------------------------------------------------------------------------
  // Kill switch and proof export
  // ---------------------------------------------------------------------------

  Future<bool> armKillSwitch() async {
    if (_busyKill) return false;
    _busyKill = true;
    _killNotice = '';
    _killNoticeError = false;
    _safeNotify();
    QatEnvelope envelope;
    try {
      envelope = QatEnvelope.parse(await gateway.armKillSwitch());
    } catch (error) {
      envelope = QatEnvelope(ok: false, error: 'Kill-switch transport failed: ${_describeError(error)}');
    }
    await refreshSnapshot();
    if (envelope.ok) {
      _killNotice = envelope.output.trim().isNotEmpty ? envelope.output : 'Arm request accepted · snapshot refreshed.';
      _killNoticeError = false;
    } else {
      _killNotice = envelope.error;
      _killNoticeError = true;
    }
    _busyKill = false;
    _safeNotify();
    return envelope.ok;
  }

  Future<bool> resetKillSwitch() async {
    if (_busyKill) return false;
    _busyKill = true;
    _killNotice = '';
    _killNoticeError = false;
    _safeNotify();
    QatEnvelope envelope;
    try {
      envelope = QatEnvelope.parse(await gateway.resetKillSwitch());
    } catch (error) {
      envelope = QatEnvelope(ok: false, error: 'Reset transport failed: ${_describeError(error)}');
    }
    await refreshSnapshot();
    if (envelope.ok) {
      _killNotice = envelope.output.trim().isNotEmpty
          ? envelope.output
          : 'Reset acknowledged · generation cleared in the refreshed snapshot.';
      _killNoticeError = false;
    } else {
      _killNotice = envelope.error;
      _killNoticeError = true;
    }
    _busyKill = false;
    _safeNotify();
    return envelope.ok;
  }

  Future<QatProofExport?> exportProof(String format) async {
    if (_busyProof) return null;
    final String wire = (format == 'md' || format == 'markdown') ? 'md' : 'json';
    _busyProof = true;
    _proofBusyFormat = wire;
    _proofError = '';
    _safeNotify();
    QatProofExport result;
    try {
      final QatEnvelope envelope = QatEnvelope.parse(
        await gateway.exportProof(target: '', format: wire),
      );
      result = QatProofExport.fromJson(envelope);
    } catch (error) {
      result = QatProofExport(ok: false, error: 'Proof export failed: ${_describeError(error)}');
    }
    if (result.ok) {
      _lastProof = result;
      _proofError = '';
    } else {
      _proofError = result.error.isEmpty ? 'The core rejected the proof export.' : result.error;
    }
    _busyProof = false;
    _proofBusyFormat = null;
    _safeNotify();
    return result.ok ? result : null;
  }

  String _describeError(Object error) {
    final String raw = error.toString().replaceAll(RegExp(r'\s+'), ' ').trim();
    if (raw.isEmpty) return 'unknown error';
    return raw.length > 280 ? '${raw.substring(0, 280)}…' : raw;
  }
}
