import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// One event from the local QAT live feed.
///
/// The wire format is JSON Lines — one object per line:
///
/// ```json
/// {"ts":"2026-12-20T17:00:00Z","kind":"decision","verdict":"allowed","tool":"scope"}
/// {"ts":"2026-12-20T17:00:03Z","kind":"blocked","verdict":"blocked","subject":"ring0 write"}
/// {"ts":"2026-12-20T17:00:07Z","kind":"proof","verdict":"verified","sha256":"..."}
/// ```
///
/// This is local operator-supplied input, not a cryptographic attestation: the
/// HUD reflects it on the Relief, while the ledger snapshot remains the source
/// of truth for record counts, heads and chain verification.
class QatLiveEvent {
  const QatLiveEvent({
    required this.sequence,
    required this.timestamp,
    required this.kind,
    required this.verdict,
    this.subject = '',
    this.tool = '',
    this.detail = '',
    this.sha256 = '',
    this.head = '',
    this.records,
  });

  /// 1-based line number in the feed that produced this event.
  final int sequence;
  final DateTime timestamp;

  /// `decision` | `blocked` | `proof` (unknown kinds are kept as `event`).
  final String kind;

  /// Lower-cased verdict, e.g. `allowed`, `blocked`, `verified`.
  final String verdict;
  final String subject;
  final String tool;
  final String detail;
  final String sha256;
  final String head;
  final int? records;

  static const Set<String> _blockedVerdicts = <String>{
    'blocked',
    'block',
    'denied',
    'deny',
    'rejected',
    'reject',
    'failed',
    'fail',
    'tampered',
    'tamper',
    'intrusion',
    'halted',
    'halt',
    'error',
    'false',
  };

  static const Set<String> _allowedVerdicts = <String>{
    'allowed',
    'allow',
    'approved',
    'approve',
    'accepted',
    'accept',
    'ok',
    'pass',
    'passed',
    'verified',
    'verify',
    'permitted',
    'permit',
    'sealed',
    'seal',
    'true',
  };

  /// True when this event represents a refusal — either an explicit `blocked`
  /// kind or a decision/proof whose verdict is a denial.
  bool get blocked => kind == 'blocked' || verdict == 'blocked' || _blockedVerdicts.contains(verdict);

  /// True for an allowed decision. An unqualified `decision` without a verdict
  /// is treated as allowed; an unrecognised verdict stays neutral.
  bool get allowed =>
      !blocked && (kind == 'decision' || kind == 'allowed') && (verdict.isEmpty || _allowedVerdicts.contains(verdict));

  /// A non-blocked `proof` line in the unsigned local feed. The HUD may show
  /// it on the live-feed lane; it does not raise the PROOF VERIFIED seal.
  bool get seal => kind == 'proof' && !blocked;

  String get kindLabel => switch (kind) {
        'decision' => 'DECISION',
        'blocked' => 'BLOCKED',
        'proof' => 'PROOF',
        _ => kind.toUpperCase(),
      };

  String get statusLabel => verdict.isEmpty ? kindLabel : '$kindLabel · ${verdict.toUpperCase()}';

  /// Short human label for captions: subject, else tool, else detail, else kind.
  String get descriptor {
    if (subject.isNotEmpty) return subject;
    if (tool.isNotEmpty) return tool;
    if (detail.isNotEmpty) return detail;
    return kind;
  }

  /// Parses one JSONL line. Returns null for blank/comment lines and for lines
  /// that are not a JSON object with a non-empty `kind`.
  static QatLiveEvent? tryParse(String line, {required int sequence, DateTime? fallbackTimestamp}) {
    final String trimmed = line.trim();
    if (trimmed.isEmpty || trimmed.startsWith('#')) return null;
    Object? decoded;
    try {
      decoded = jsonDecode(trimmed);
    } catch (_) {
      return null;
    }
    if (decoded is! Map) return null;
    final Map<String, dynamic> map = Map<String, dynamic>.from(decoded);
    final String rawKind = _firstText(map, const <String>['kind', 'type', 'event']).toLowerCase();
    if (rawKind.isEmpty) return null;
    String kind = rawKind;
    if (kind == 'deny' || kind == 'denied' || kind == 'block') kind = 'blocked';
    if (kind == 'allow' || kind == 'allowed' || kind == 'approved') kind = 'decision';
    final String verdict = _firstText(map, const <String>['verdict', 'decision', 'result', 'outcome']).toLowerCase();
    final DateTime fallback = fallbackTimestamp ?? DateTime.now().toUtc();
    final DateTime timestamp = _parseTimestamp(map['ts'] ?? map['timestamp'] ?? map['time'], fallback);
    final Object? rawRecords = map['records'] ?? map['record_count'];
    int? records;
    if (rawRecords is int) {
      records = rawRecords;
    } else if (rawRecords is num) {
      records = rawRecords.toInt();
    } else if (rawRecords is String) {
      records = int.tryParse(rawRecords.trim());
    }
    return QatLiveEvent(
      sequence: sequence,
      timestamp: timestamp,
      kind: kind,
      verdict: verdict,
      subject: _firstText(map, const <String>['subject', 'label', 'action', 'target']),
      tool: _firstText(map, const <String>['tool', 'actor', 'scope']),
      detail: _firstText(map, const <String>['detail', 'message', 'reason', 'summary']),
      sha256: _firstText(map, const <String>['sha256', 'sha', 'proof_sha256']),
      head: _firstText(map, const <String>['head', 'ledger_head']),
      records: records,
    );
  }

  static String _firstText(Map<String, dynamic> map, List<String> keys) {
    for (final String key in keys) {
      final Object? value = map[key];
      if (value == null) continue;
      final String text = value is String ? value.trim() : value.toString().trim();
      if (text.isNotEmpty) return text;
    }
    return '';
  }

  static DateTime _parseTimestamp(Object? value, DateTime fallback) {
    if (value is num) return _fromEpoch(value.round());
    if (value is String) {
      final String text = value.trim();
      if (text.isEmpty) return fallback;
      final int? epoch = int.tryParse(text);
      if (epoch != null) return _fromEpoch(epoch);
      final DateTime? parsed = DateTime.tryParse(text);
      if (parsed != null) return parsed.toUtc();
    }
    return fallback;
  }

  static DateTime _fromEpoch(int value) {
    final int magnitude = value.abs();
    if (magnitude >= 100000000000000) {
      return DateTime.fromMicrosecondsSinceEpoch(value, isUtc: true);
    }
    if (magnitude >= 100000000000) {
      return DateTime.fromMillisecondsSinceEpoch(value, isUtc: true);
    }
    return DateTime.fromMillisecondsSinceEpoch(value * 1000, isUtc: true);
  }

  @override
  String toString() => 'QatLiveEvent(#$sequence $kind ${verdict.isEmpty ? '-' : verdict} $descriptor)';
}

/// Immutable projection of the local live feed at one point in time.
class QatLiveFeedState {
  const QatLiveFeedState({
    this.events = const <QatLiveEvent>[],
    this.totalEvents = 0,
    this.parseErrors = 0,
    this.source = '',
    this.error = '',
    this.revision = 0,
    this.updatedAt,
  });

  /// Retained events, oldest → newest (bounded by the source's `maxEvents`).
  final List<QatLiveEvent> events;

  /// Total valid events parsed from the file, including ones trimmed by the cap.
  final int totalEvents;

  /// Number of non-blank lines that could not be parsed (reported, never hidden).
  final int parseErrors;
  final String source;
  final String error;
  final int revision;
  final DateTime? updatedAt;

  static const QatLiveFeedState idle = QatLiveFeedState();

  QatLiveEvent? get latest => events.isEmpty ? null : events.last;

  bool get blocked => latest?.blocked ?? false;

  bool get seal => latest?.seal ?? false;

  bool get allowed => latest?.allowed ?? false;

  QatLiveEvent? get latestBlocked {
    for (int index = events.length - 1; index >= 0; index--) {
      if (events[index].blocked) return events[index];
    }
    return null;
  }

  QatLiveEvent? get latestProof {
    for (int index = events.length - 1; index >= 0; index--) {
      if (events[index].seal) return events[index];
    }
    return null;
  }
}

/// JSONL parsing shared by the polling source and any other local transport.
abstract final class QatLiveEvents {
  static QatLiveFeedState parse(String contents, {required String source, int maxEvents = 32}) {
    final List<String> lines = const LineSplitter().convert(contents);
    final List<QatLiveEvent> parsed = <QatLiveEvent>[];
    final DateTime now = DateTime.now().toUtc();
    int parseErrors = 0;
    for (int index = 0; index < lines.length; index++) {
      final String trimmed = lines[index].trim();
      if (trimmed.isEmpty || trimmed.startsWith('#')) continue;
      final QatLiveEvent? event = QatLiveEvent.tryParse(trimmed, sequence: index + 1, fallbackTimestamp: now);
      if (event == null) {
        parseErrors++;
        continue;
      }
      parsed.add(event);
    }
    final List<QatLiveEvent> tail =
        parsed.length > maxEvents ? parsed.sublist(parsed.length - maxEvents) : parsed;
    return QatLiveFeedState(
      events: List<QatLiveEvent>.unmodifiable(tail),
      totalEvents: parsed.length,
      parseErrors: parseErrors,
      source: source,
    );
  }
}

/// Polls a local JSONL file (default `.state/events.jsonl`, override with
/// `QAT_EVENTS_FILE`) and pushes [QatLiveFeedState] updates to [onState].
///
/// The file is optional: a missing feed is a quiet, empty state, not an error.
/// The whole file is re-read whenever its size/mtime signature changes, so
/// both appends and atomic rewrites are observed. Unreadable files surface a
/// visible error instead of silently presenting stale events.
class QatLiveEventSource {
  QatLiveEventSource({
    required this.file,
    this.pollInterval = const Duration(seconds: 1),
    this.maxEvents = 32,
  });

  final File file;
  final Duration pollInterval;
  final int maxEvents;

  void Function(QatLiveFeedState state)? onState;

  Timer? _timer;
  bool _started = false;
  bool _reading = false;
  String _signature = '';
  int _revision = 0;
  QatLiveFeedState _state = QatLiveFeedState.idle;

  QatLiveFeedState get state => _state;

  /// Reads `QAT_EVENTS_FILE` (if set) else resolves `.state/events.jsonl`.
  /// `QAT_EVENTS_POLL_MS` optionally overrides the 1000 ms poll interval.
  static QatLiveEventSource fromEnvironment() {
    final String override = (Platform.environment['QAT_EVENTS_FILE'] ?? '').trim();
    final File target = override.isNotEmpty ? File(override) : File(resolveDefaultEventsPath());
    return QatLiveEventSource(file: target, pollInterval: _intervalFromEnvironment());
  }

  static Duration _intervalFromEnvironment() {
    final int? milliseconds = int.tryParse((Platform.environment['QAT_EVENTS_POLL_MS'] ?? '').trim());
    if (milliseconds == null || milliseconds < 100 || milliseconds > 60000) {
      return const Duration(seconds: 1);
    }
    return Duration(milliseconds: milliseconds);
  }

  /// Candidate order: `cwd/.state/events.jsonl`, then `.state/events.jsonl`
  /// beside any ancestor of the executable (the release exe lives six levels
  /// below the repo root). When the repo root is identified it is watched even
  /// before the file exists, so creating it later lights the HUD up.
  static String resolveDefaultEventsPath() {
    final String separator = Platform.pathSeparator;
    final String cwdCandidate = '${Directory.current.path}$separator.state${separator}events.jsonl';
    if (File(cwdCandidate).existsSync()) return cwdCandidate;
    Directory directory = File(Platform.resolvedExecutable).parent;
    for (int depth = 0; depth < 10; depth++) {
      final String candidate = '${directory.path}$separator.state${separator}events.jsonl';
      if (File(candidate).existsSync()) return candidate;
      final bool looksLikeRepoRoot = Directory('${directory.path}${separator}app').existsSync() &&
          Directory('${directory.path}${separator}crates').existsSync();
      if (looksLikeRepoRoot) return candidate;
      final Directory parent = directory.parent;
      if (parent.path == directory.path) break;
      directory = parent;
    }
    return cwdCandidate;
  }

  /// Starts polling immediately (first read does not wait a full interval).
  void start() {
    if (_started) return;
    _started = true;
    unawaited(_tick(force: true));
    _timer = Timer.periodic(pollInterval, (_) => unawaited(_tick()));
  }

  void stop() {
    _timer?.cancel();
    _timer = null;
    _started = false;
  }

  /// Forces an immediate read regardless of the file signature. Useful from
  /// tests and from a "refresh feed" operator action.
  Future<void> refresh() => _tick(force: true);

  Future<void> _tick({bool force = false}) async {
    if (_reading) return;
    _reading = true;
    try {
      final bool exists = await file.exists();
      if (!exists) {
        if (_signature == 'missing' && !force) return;
        _signature = 'missing';
        _emit(QatLiveFeedState(source: file.path));
        return;
      }
      final FileStat stat = await file.stat();
      final String signature = '${stat.size}|${stat.modified.microsecondsSinceEpoch}';
      if (!force && signature == _signature) return;
      final String contents = await file.readAsString();
      _signature = signature;
      final QatLiveFeedState parsed = QatLiveEvents.parse(contents, source: file.path, maxEvents: maxEvents);
      _emit(QatLiveFeedState(
        events: parsed.events,
        totalEvents: parsed.totalEvents,
        parseErrors: parsed.parseErrors,
        source: parsed.source,
      ));
    } on FileSystemException catch (error) {
      _signature = 'error';
      _emit(QatLiveFeedState(
        source: file.path,
        error: 'LIVE FEED READ FAILED · ${error.message}',
      ));
    } catch (error) {
      _signature = 'error';
      _emit(QatLiveFeedState(
        source: file.path,
        error: 'LIVE FEED READ FAILED · $error',
      ));
    } finally {
      _reading = false;
    }
  }

  void _emit(QatLiveFeedState next) {
    _state = QatLiveFeedState(
      events: next.events,
      totalEvents: next.totalEvents,
      parseErrors: next.parseErrors,
      source: next.source,
      error: next.error,
      revision: ++_revision,
      updatedAt: DateTime.now().toUtc(),
    );
    onState?.call(_state);
  }
}
