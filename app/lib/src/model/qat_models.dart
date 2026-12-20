import 'dart:convert';

/// Defensive decoders. The HUD never assumes a field exists, never fills a
/// missing observation with invented telemetry, and never throws on wire drift.
Map<String, dynamic> qatMap(dynamic value) {
  if (value is Map<String, dynamic>) return value;
  if (value is Map) {
    return <String, dynamic>{
      for (final MapEntry<dynamic, dynamic> entry in value.entries)
        entry.key.toString(): entry.value,
    };
  }
  return <String, dynamic>{};
}

List<dynamic> qatList(dynamic value) => value is List ? value : const <dynamic>[];

String qatString(dynamic value, {String fallback = ''}) {
  if (value == null) return fallback;
  if (value is String) return value;
  if (value is num || value is bool) return value.toString();
  return fallback;
}

int qatInt(dynamic value, {int fallback = 0}) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  if (value is String) return int.tryParse(value.trim()) ?? fallback;
  return fallback;
}

double qatDouble(dynamic value, {double fallback = 0}) {
  if (value is num) return value.toDouble();
  if (value is String) return double.tryParse(value.trim()) ?? fallback;
  return fallback;
}

bool qatBool(dynamic value, {bool fallback = false}) {
  if (value is bool) return value;
  if (value is num) return value != 0;
  if (value is String) {
    final String normalised = value.trim().toLowerCase();
    if (normalised == 'true' || normalised == '1' || normalised == 'yes') return true;
    if (normalised == 'false' || normalised == '0' || normalised == 'no') return false;
  }
  return fallback;
}

String qatShorten(String value, [int length = 12]) {
  if (value.length <= length) return value;
  return '${value.substring(0, length)}…';
}

String qatComma(int value) {
  final String digits = value.abs().toString();
  final StringBuffer buffer = StringBuffer();
  for (int index = 0; index < digits.length; index++) {
    if (index > 0 && (digits.length - index) % 3 == 0) buffer.write(',');
    buffer.write(digits[index]);
  }
  return value < 0 ? '-$buffer' : buffer.toString();
}

String qatTwo(int value) => value.toString().padLeft(2, '0');

String qatClockUtc(String iso) {
  final DateTime? parsed = DateTime.tryParse(iso);
  if (parsed == null) return '--:--:--';
  final DateTime utc = parsed.toUtc();
  return '${qatTwo(utc.hour)}:${qatTwo(utc.minute)}:${qatTwo(utc.second)} UTC';
}

String qatStampUtc(String iso) {
  final DateTime? parsed = DateTime.tryParse(iso);
  if (parsed == null) return iso.isEmpty ? '—' : iso;
  final DateTime utc = parsed.toUtc();
  return '${utc.year}-${qatTwo(utc.month)}-${qatTwo(utc.day)} ${qatTwo(utc.hour)}:${qatTwo(utc.minute)}:${qatTwo(utc.second)}Z';
}

String qatStampFromUs(int microseconds) {
  if (microseconds <= 0) return '—';
  final DateTime utc = DateTime.fromMicrosecondsSinceEpoch(microseconds, isUtc: true);
  return '${utc.year}-${qatTwo(utc.month)}-${qatTwo(utc.day)} ${qatTwo(utc.hour)}:${qatTwo(utc.minute)}:${qatTwo(utc.second)}Z';
}

String qatBytesLabel(int bytes) {
  if (bytes <= 0) return '—';
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  if (bytes < 1024 * 1024 * 1024) return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

String qatUpper(String value) => value.trim().toUpperCase();

String qatReasonLabel(String reason) {
  return switch (reason.toLowerCase()) {
    'forced_local' => 'FORCED LOCAL',
    'air_gap' => 'AIR GAP',
    'no_api_key' => 'NO API KEY',
    'offline' => 'OFFLINE',
    'cloud_unreachable' => 'CLOUD UNREACHABLE',
    'cloud_http_error' => 'CLOUD HTTP ERROR',
    'cloud_protocol_error' => 'CLOUD PROTOCOL ERROR',
    '' => 'UNSPECIFIED',
    _ => reason.replaceAll('_', ' ').toUpperCase(),
  };
}

String qatEvidenceLabel(String evidence) {
  final String normalised = evidence.trim().toLowerCase();
  if (normalised == 'observed') return 'OBSERVED';
  if (normalised == 'inferred') return 'INFERRED';
  return normalised.isEmpty ? 'UNCLASSIFIED' : normalised.toUpperCase();
}

/// Malformed JSON becomes an error-bearing snapshot rather than an exception.
Map<String, dynamic>? qatDecodeObject(String raw) {
  try {
    final dynamic decoded = jsonDecode(raw);
    if (decoded is Map) return qatMap(decoded);
    return null;
  } on FormatException {
    return null;
  }
}

class QatRoute {
  const QatRoute({
    this.kind = '',
    this.mode = '',
    this.reason = '',
    this.endpoint = '',
    this.model = '',
  });

  final String kind;
  final String mode;
  final String reason;
  final String endpoint;
  final String model;

  factory QatRoute.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    final String kind = qatString(map['kind']);
    return QatRoute(
      kind: kind,
      mode: qatString(map['mode'], fallback: kind),
      reason: qatString(map['reason']),
      endpoint: qatString(map['endpoint']),
      model: qatString(map['model']),
    );
  }

  bool get isCloud => (mode.isEmpty ? kind : mode).toLowerCase() == 'cloud';

  bool get isKnown => kind.isNotEmpty || mode.isNotEmpty;

  String get badge => !isKnown ? 'UNKNOWN' : (isCloud ? 'CLOUD' : 'LOCAL');

  String get detail {
    if (isCloud) {
      if (model.isNotEmpty && endpoint.isNotEmpty) return '$model @ $endpoint';
      if (model.isNotEmpty) return model;
      if (endpoint.isNotEmpty) return endpoint;
      return 'REMOTE INFERENCE';
    }
    return qatReasonLabel(reason);
  }
}

class QatStats {
  const QatStats({
    this.records = 0,
    this.nodes = 0,
    this.edges = 0,
    this.observed = 0,
    this.inferred = 0,
    this.scopeTokens = 0,
    this.activeTokens = 0,
    this.busSequence = 0,
  });

  final int records;
  final int nodes;
  final int edges;
  final int observed;
  final int inferred;
  final int scopeTokens;
  final int activeTokens;
  final int busSequence;

  factory QatStats.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatStats(
      records: qatInt(map['records']),
      nodes: qatInt(map['nodes']),
      edges: qatInt(map['edges']),
      observed: qatInt(map['observed']),
      inferred: qatInt(map['inferred']),
      scopeTokens: qatInt(map['scope_tokens']),
      activeTokens: qatInt(map['active_tokens']),
      busSequence: qatInt(map['bus_sequence']),
    );
  }
}

class QatScopeToken {
  const QatScopeToken({
    this.id = '',
    this.subject = '',
    this.issuer = '',
    this.expiresUtc = '',
    this.expiresAtUs = 0,
    this.active = false,
    this.operations = const <String>[],
    this.cidrs = const <String>[],
    this.domains = const <String>[],
    this.processes = const <String>[],
    this.binarySha256 = '',
    this.signatureShort = '',
  });

  final String id;
  final String subject;
  final String issuer;
  final String expiresUtc;
  final int expiresAtUs;
  final bool active;
  final List<String> operations;
  final List<String> cidrs;
  final List<String> domains;
  final List<String> processes;
  final String binarySha256;
  final String signatureShort;

  factory QatScopeToken.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    List<String> strings(String key) => qatList(map[key])
        .map((dynamic entry) => qatString(entry))
        .where((String entry) => entry.isNotEmpty)
        .toList(growable: false);
    return QatScopeToken(
      id: qatString(map['id']),
      subject: qatString(map['subject']),
      issuer: qatString(map['issuer']),
      expiresUtc: qatString(map['expires_utc']),
      expiresAtUs: qatInt(map['expires_at_us']),
      active: qatBool(map['active']),
      operations: strings('operations'),
      cidrs: strings('cidrs'),
      domains: strings('domains'),
      processes: strings('processes'),
      binarySha256: qatString(map['binary_sha256']),
      signatureShort: qatString(map['signature_short']),
    );
  }
}

class QatScope {
  const QatScope({this.issuer = '', this.tokens = const <QatScopeToken>[]});

  final String issuer;
  final List<QatScopeToken> tokens;

  factory QatScope.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatScope(
      issuer: qatString(map['issuer']),
      tokens: qatList(map['tokens'])
          .map(QatScopeToken.fromJson)
          .toList(growable: false),
    );
  }

  int get activeCount => tokens.where((QatScopeToken token) => token.active).length;
}

class QatNode {
  const QatNode({
    this.id = '',
    this.short = '',
    this.label = '',
    this.kind = '',
    this.evidence = '',
    this.sequence = 0,
    this.createdAtUs = 0,
    this.createdUtc = '',
    this.sha256 = '',
    this.blake3 = '',
    this.parents = const <String>[],
    this.attributes = const <String, dynamic>{},
  });

  final String id;
  final String short;
  final String label;
  final String kind;
  final String evidence;
  final int sequence;
  final int createdAtUs;
  final String createdUtc;
  final String sha256;
  final String blake3;
  final List<String> parents;
  final Map<String, dynamic> attributes;

  factory QatNode.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    final String id = qatString(map['id']);
    return QatNode(
      id: id,
      short: qatString(map['short'], fallback: qatShorten(id, 12)),
      label: qatString(map['label']),
      kind: qatString(map['kind']),
      evidence: qatString(map['evidence']),
      sequence: qatInt(map['sequence']),
      createdAtUs: qatInt(map['created_at_us']),
      createdUtc: qatString(map['created_utc']),
      sha256: qatString(map['sha256']),
      blake3: qatString(map['blake3']),
      parents: qatList(map['parents']).map(qatString).where((String entry) => entry.isNotEmpty).toList(growable: false),
      attributes: qatMap(map['attributes']),
    );
  }

  bool get isObserved => evidence.trim().toLowerCase() == 'observed';
  bool get isInferred => evidence.trim().toLowerCase() == 'inferred';
  String get handle => short.isNotEmpty ? short : qatShorten(id, 12);
  String get title => label.isNotEmpty ? label : (handle.isNotEmpty ? handle : 'UNLABELLED NODE');
  String get kindLabel => kind.isEmpty ? 'NODE' : kind.replaceAll('_', ' ').toUpperCase();
  String get evidenceLabel => qatEvidenceLabel(evidence);
}

class QatEdge {
  const QatEdge({
    this.id = '',
    this.from = '',
    this.to = '',
    this.relation = '',
    this.evidence = '',
    this.sequence = 0,
    this.sha256 = '',
    this.short = '',
  });

  final String id;
  final String from;
  final String to;
  final String relation;
  final String evidence;
  final int sequence;
  final String sha256;
  final String short;

  factory QatEdge.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    final String id = qatString(map['id']);
    return QatEdge(
      id: id,
      from: qatString(map['from']),
      to: qatString(map['to']),
      relation: qatString(map['relation']),
      evidence: qatString(map['evidence']),
      sequence: qatInt(map['sequence']),
      sha256: qatString(map['sha256']),
      short: qatString(map['short'], fallback: qatShorten(id, 12)),
    );
  }

  bool get isObserved => evidence.trim().toLowerCase() == 'observed';
  bool get isInferred => evidence.trim().toLowerCase() == 'inferred';
  String get relationLabel => relation.isEmpty ? 'RELATES' : relation.replaceAll('_', ' ').toUpperCase();
}

class QatTopology {
  const QatTopology({this.nodes = const <QatNode>[], this.edges = const <QatEdge>[]});

  final List<QatNode> nodes;
  final List<QatEdge> edges;

  factory QatTopology.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatTopology(
      nodes: qatList(map['nodes']).map(QatNode.fromJson).toList(growable: false),
      edges: qatList(map['edges']).map(QatEdge.fromJson).toList(growable: false),
    );
  }

  bool get isEmpty => nodes.isEmpty && edges.isEmpty;
}

class QatTimelineRecord {
  const QatTimelineRecord({
    this.sequence = 0,
    this.record = '',
    this.id = '',
    this.short = '',
    this.kind = '',
    this.label = '',
    this.evidence = '',
    this.createdAtUs = 0,
    this.createdUtc = '',
    this.sha256 = '',
  });

  final int sequence;
  final String record;
  final String id;
  final String short;
  final String kind;
  final String label;
  final String evidence;
  final int createdAtUs;
  final String createdUtc;
  final String sha256;

  factory QatTimelineRecord.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    final String id = qatString(map['id']);
    return QatTimelineRecord(
      sequence: qatInt(map['sequence']),
      record: qatString(map['record']),
      id: id,
      short: qatString(map['short'], fallback: qatShorten(id, 12)),
      kind: qatString(map['kind']),
      label: qatString(map['label']),
      evidence: qatString(map['evidence']),
      createdAtUs: qatInt(map['created_at_us']),
      createdUtc: qatString(map['created_utc']),
      sha256: qatString(map['sha256']),
    );
  }

  bool get isObserved => evidence.trim().toLowerCase() == 'observed';
  String get evidenceLabel => qatEvidenceLabel(evidence);
  String get typeLabel => kind.isEmpty
      ? (record.isEmpty ? 'RECORD' : record.toUpperCase())
      : kind.replaceAll('_', ' ').toUpperCase();
  String get handle => short.isNotEmpty ? short : qatShorten(id, 12);
}

class QatEvidence {
  const QatEvidence({
    this.head = '',
    this.verified = false,
    this.records = 0,
    this.observed = 0,
    this.inferred = 0,
    this.ledgerKey = '',
    this.issues = const <String>[],
  });

  final String head;
  final bool verified;
  final int records;
  final int observed;
  final int inferred;
  final String ledgerKey;
  final List<String> issues;

  factory QatEvidence.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatEvidence(
      head: qatString(map['head']),
      verified: qatBool(map['verified']),
      records: qatInt(map['records']),
      observed: qatInt(map['observed']),
      inferred: qatInt(map['inferred']),
      ledgerKey: qatString(map['ledger_key']),
      issues: qatList(map['issues']).map(qatString).where((String entry) => entry.isNotEmpty).toList(growable: false),
    );
  }

  String get headShort => head.isEmpty ? '' : qatShorten(head, 16);
}

class QatEvent {
  const QatEvent({this.topic = '', this.timestampUs = 0, this.timestampUtc = '', this.payload = const <String, dynamic>{}});

  final String topic;
  final int timestampUs;
  final String timestampUtc;
  final Map<String, dynamic> payload;

  factory QatEvent.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatEvent(
      topic: qatString(map['topic']),
      timestampUs: qatInt(map['timestamp_us']),
      timestampUtc: qatString(map['timestamp_utc']),
      payload: qatMap(map['payload']),
    );
  }
}

class QatTool {
  const QatTool({
    this.name = '',
    this.version = '',
    this.sha256 = '',
    this.status = '',
    this.testsPassed = 0,
    this.testsTotal = 0,
    this.mounted = false,
    this.description = '',
  });

  final String name;
  final String version;
  final String sha256;
  final String status;
  final int testsPassed;
  final int testsTotal;
  final bool mounted;
  final String description;

  factory QatTool.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatTool(
      name: qatString(map['name']),
      version: qatString(map['version']),
      sha256: qatString(map['sha256']),
      status: qatString(map['status']),
      testsPassed: qatInt(map['tests_passed']),
      testsTotal: qatInt(map['tests_total']),
      mounted: qatBool(map['mounted']),
      description: qatString(map['description']),
    );
  }

  double? get testRatio => testsTotal > 0 ? (testsPassed / testsTotal).clamp(0.0, 1.0).toDouble() : null;
}

class QatSkill {
  const QatSkill({this.name = '', this.path = '', this.signed = false, this.description = '', this.sha256 = ''});

  final String name;
  final String path;
  final bool signed;
  final String description;
  final String sha256;

  factory QatSkill.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatSkill(
      name: qatString(map['name']),
      path: qatString(map['path']),
      signed: qatBool(map['signed']),
      description: qatString(map['description']),
      sha256: qatString(map['sha256']),
    );
  }
}

class QatSandboxTest {
  const QatSandboxTest({this.name = '', this.ok = false, this.detail = ''});

  final String name;
  final bool ok;
  final String detail;

  factory QatSandboxTest.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatSandboxTest(
      name: qatString(map['name']),
      ok: qatBool(map['ok']),
      detail: qatString(map['detail']),
    );
  }
}

class QatSynthesisCycle {
  const QatSynthesisCycle({
    this.name = '',
    this.version = '',
    this.sourceSha256 = '',
    this.wasmSha256 = '',
    this.tests = const <QatSandboxTest>[],
    this.mounted = false,
    this.hotSwapped = false,
    this.timestampUtc = '',
    this.wasmPath = '',
  });

  final String name;
  final String version;
  final String sourceSha256;
  final String wasmSha256;
  final List<QatSandboxTest> tests;
  final bool mounted;
  final bool hotSwapped;
  final String timestampUtc;
  final String wasmPath;

  factory QatSynthesisCycle.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatSynthesisCycle(
      name: qatString(map['name']),
      version: qatString(map['version']),
      sourceSha256: qatString(map['source_sha256']),
      wasmSha256: qatString(map['wasm_sha256']),
      tests: qatList(map['tests']).map(QatSandboxTest.fromJson).toList(growable: false),
      mounted: qatBool(map['mounted']),
      hotSwapped: qatBool(map['hot_swapped']),
      timestampUtc: qatString(map['timestamp_utc']),
      wasmPath: qatString(map['wasm_path']),
    );
  }

  int get passed => tests.where((QatSandboxTest test) => test.ok).length;
  int get total => tests.length;
  bool get allTestsPass => tests.isNotEmpty && passed == total;
  double? get testRatio => total > 0 ? passed / total : null;
}

class QatRsi {
  const QatRsi({this.tools = const <QatTool>[], this.skills = const <QatSkill>[], this.last});

  final List<QatTool> tools;
  final List<QatSkill> skills;
  final QatSynthesisCycle? last;

  factory QatRsi.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    final dynamic lastRaw = map['last'];
    return QatRsi(
      tools: qatList(map['tools']).map(QatTool.fromJson).toList(growable: false),
      skills: qatList(map['skills']).map(QatSkill.fromJson).toList(growable: false),
      last: lastRaw is Map && lastRaw.isNotEmpty ? QatSynthesisCycle.fromJson(lastRaw) : null,
    );
  }

  int get mountedCount => tools.where((QatTool tool) => tool.mounted).length;
}

class QatCfgBlock {
  const QatCfgBlock({
    this.id = '',
    this.label = '',
    this.address = '',
    this.text = '',
    this.successors = const <String>[],
  });

  final String id;
  final String label;
  final String address;
  final String text;
  final List<String> successors;

  factory QatCfgBlock.fromJson(dynamic value, int index) {
    final Map<String, dynamic> map = qatMap(value);
    final String id = qatString(map['id'], fallback: 'b$index');
    return QatCfgBlock(
      id: id,
      label: qatString(map['label'], fallback: id),
      address: qatString(map['address']),
      text: qatString(map['text']),
      successors: qatList(map['successors']).map(qatString).where((String entry) => entry.isNotEmpty).toList(growable: false),
    );
  }
}

class QatCallNode {
  const QatCallNode({this.id = '', this.label = ''});

  final String id;
  final String label;

  factory QatCallNode.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    final String id = qatString(map['id']);
    return QatCallNode(id: id, label: qatString(map['label'], fallback: id));
  }
}

class QatCallEdge {
  const QatCallEdge({this.caller = '', this.callee = '', this.inferred = false});

  final String caller;
  final String callee;
  final bool inferred;

  factory QatCallEdge.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatCallEdge(
      caller: qatString(map['caller']),
      callee: qatString(map['callee']),
      inferred: qatBool(map['inferred']),
    );
  }
}

class QatCallGraph {
  const QatCallGraph({this.nodes = const <QatCallNode>[], this.edges = const <QatCallEdge>[]});

  final List<QatCallNode> nodes;
  final List<QatCallEdge> edges;

  factory QatCallGraph.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    final List<QatCallNode> nodes = qatList(map['nodes'])
        .map(QatCallNode.fromJson)
        .where((QatCallNode node) => node.id.isNotEmpty)
        .toList(growable: true);
    final Set<String> known = nodes.map((QatCallNode node) => node.id).toSet();
    final List<QatCallEdge> edges = qatList(map['edges'])
        .map(QatCallEdge.fromJson)
        .where((QatCallEdge edge) => edge.caller.isNotEmpty && edge.callee.isNotEmpty)
        .toList(growable: false);
    for (final QatCallEdge edge in edges) {
      if (known.add(edge.caller)) nodes.add(QatCallNode(id: edge.caller, label: edge.caller));
      if (known.add(edge.callee)) nodes.add(QatCallNode(id: edge.callee, label: edge.callee));
    }
    return QatCallGraph(nodes: nodes, edges: edges);
  }

  bool get isEmpty => nodes.isEmpty && edges.isEmpty;
}

class QatFuzz {
  const QatFuzz({
    this.present = false,
    this.iterations = 0,
    this.crashes = 0,
    this.uniqueCrashes = 0,
    this.seed = 0,
    this.dictionary = const <String>[],
    this.status = '',
    this.lastSignature = '',
    this.coveragePercent,
    this.coverageEdgesHit,
    this.coverageEdgesTotal,
  });

  final bool present;
  final int iterations;
  final int crashes;
  final int uniqueCrashes;
  final int seed;
  final List<String> dictionary;
  final String status;
  final String lastSignature;
  final double? coveragePercent;
  final int? coverageEdgesHit;
  final int? coverageEdgesTotal;

  factory QatFuzz.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    if (map.isEmpty) return const QatFuzz();
    double? percent;
    int? edgesHit;
    int? edgesTotal;

    double clampPercent(num raw) => raw.toDouble().clamp(0.0, 100.0).toDouble();

    void readCoverage(dynamic raw, {required bool explicitPercent}) {
      if (raw == null) return;
      if (raw is Map) {
        final Map<String, dynamic> cov = qatMap(raw);
        edgesHit = _optionalInt(cov['edges_hit'] ?? cov['hit'] ?? cov['covered']);
        edgesTotal = _optionalInt(cov['edges_total'] ?? cov['total'] ?? cov['edges']);
        final dynamic explicit = cov['percent'] ?? cov['percentage'] ?? cov['pct'] ?? cov['coverage_percent'];
        if (explicit is num) {
          percent = clampPercent(explicit);
        } else if (explicit is String) {
          percent = _parsePercentString(explicit, explicitPercent: true);
        } else if (edgesHit != null && edgesTotal != null && edgesTotal! > 0) {
          percent = clampPercent(edgesHit! * 100.0 / edgesTotal!);
        }
      } else if (raw is num) {
        percent = clampPercent(explicitPercent ? raw : (raw <= 1.0 ? raw * 100.0 : raw));
      } else if (raw is String) {
        percent = _parsePercentString(raw, explicitPercent: explicitPercent);
      }
    }

    if (map.containsKey('coverage_percent')) {
      readCoverage(map['coverage_percent'], explicitPercent: true);
    } else if (map.containsKey('coverage_pct')) {
      readCoverage(map['coverage_pct'], explicitPercent: true);
    } else if (map.containsKey('coverage')) {
      readCoverage(map['coverage'], explicitPercent: false);
    }
    edgesHit ??= _optionalInt(map['edges_hit'] ?? map['coverage_edges_hit']);
    edgesTotal ??= _optionalInt(map['edges_total'] ?? map['coverage_edges_total']);
    if (percent == null && edgesHit != null && edgesTotal != null && edgesTotal! > 0) {
      percent = clampPercent(edgesHit! * 100.0 / edgesTotal!);
    }

    return QatFuzz(
      present: true,
      iterations: qatInt(map['iterations']),
      crashes: qatInt(map['crashes']),
      uniqueCrashes: qatInt(map['unique_crashes']),
      seed: qatInt(map['seed']),
      dictionary: qatList(map['dictionary']).map(qatString).where((String entry) => entry.isNotEmpty).toList(growable: false),
      status: qatString(map['status']),
      lastSignature: qatString(map['last_signature']),
      coveragePercent: percent,
      coverageEdgesHit: edgesHit,
      coverageEdgesTotal: edgesTotal,
    );
  }

  bool get hasCoverage => coveragePercent != null;
}

int? _optionalInt(dynamic value) {
  if (value == null) return null;
  if (value is int) return value;
  if (value is num) return value.toInt();
  if (value is String) return int.tryParse(value.trim());
  return null;
}

double? _parsePercentString(String raw, {required bool explicitPercent}) {
  final String cleaned = raw.trim().replaceAll('%', '');
  final double? parsed = double.tryParse(cleaned);
  if (parsed == null) return null;
  final double value = explicitPercent || raw.contains('%') || parsed > 1.0 ? parsed : parsed * 100.0;
  return value.clamp(0.0, 100.0).toDouble();
}

class QatPatch {
  const QatPatch({
    this.status = '',
    this.unifiedDiff = '',
    this.rationale = '',
    this.originalSha256 = '',
  });

  final String status;
  final String unifiedDiff;
  final String rationale;
  final String originalSha256;

  factory QatPatch.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatPatch(
      status: qatString(map['status']),
      unifiedDiff: qatString(map['unified_diff'], fallback: qatString(map['diff'])),
      rationale: qatString(map['rationale']),
      originalSha256: qatString(map['original_sha256']),
    );
  }

  bool get hasDiff => unifiedDiff.trim().isNotEmpty;
}

class QatWorkbench {
  const QatWorkbench({
    this.path = '',
    this.name = '',
    this.sha256 = '',
    this.kind = '',
    this.architecture = '',
    this.size = 0,
    this.entry = '',
    this.function = '',
    this.functionAddress = '',
    this.hexLines = const <String>[],
    this.pseudocode = '',
    this.artifactId = '',
    this.analysisStatus = '',
    this.lineCount = 0,
    this.cfgBlocks = const <QatCfgBlock>[],
    this.callGraph = const QatCallGraph(),
    this.fuzz = const QatFuzz(),
    this.patch,
  });

  final String path;
  final String name;
  final String sha256;
  final String kind;
  final String architecture;
  final int size;
  final String entry;
  final String function;
  final String functionAddress;
  final List<String> hexLines;
  final String pseudocode;
  final String artifactId;
  final String analysisStatus;
  final int lineCount;
  final List<QatCfgBlock> cfgBlocks;
  final QatCallGraph callGraph;
  final QatFuzz fuzz;
  final QatPatch? patch;

  factory QatWorkbench.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    List<String> hexLines = _parseHexLines(map['hex_preview']);
    if (hexLines.isEmpty) hexLines = _parseHexLines(map['hex']);
    if (hexLines.isEmpty) hexLines = _parseHexLines(map['hex_window']);
    final String path = qatString(map['path']);
    final String name = qatString(map['name'], fallback: path.isEmpty ? '' : path.split(RegExp(r'[\\/]')).last);
    final dynamic patchRaw = map['patch'];
    final List<QatCfgBlock> blocks = <QatCfgBlock>[];
    final List<dynamic> rawBlocks = qatList(map['cfg_blocks']);
    for (int index = 0; index < rawBlocks.length; index++) {
      final Map<String, dynamic> raw = qatMap(rawBlocks[index]);
      if (raw.isEmpty) continue;
      blocks.add(QatCfgBlock.fromJson(raw, index));
    }
    final Map<String, dynamic> fuzzMap = qatMap(map['fuzz']);
    return QatWorkbench(
      path: path,
      name: name,
      sha256: qatString(map['sha256']),
      kind: qatString(map['kind']),
      architecture: qatString(map['architecture']),
      size: qatInt(map['size']),
      entry: qatString(map['entry']),
      function: qatString(map['function']),
      functionAddress: qatString(map['function_address']),
      hexLines: hexLines,
      pseudocode: qatString(map['pseudocode']),
      artifactId: qatString(map['artifact_id']),
      analysisStatus: qatString(map['analysis_status']),
      lineCount: qatInt(map['line_count']),
      cfgBlocks: blocks,
      callGraph: QatCallGraph.fromJson(map['call_graph']),
      fuzz: map['fuzz'] is Map ? QatFuzz.fromJson(fuzzMap) : const QatFuzz(),
      patch: patchRaw is Map && patchRaw.isNotEmpty ? QatPatch.fromJson(patchRaw) : null,
    );
  }

  bool get isEmpty =>
      path.isEmpty &&
      name.isEmpty &&
      sha256.isEmpty &&
      hexLines.isEmpty &&
      pseudocode.isEmpty &&
      cfgBlocks.isEmpty &&
      callGraph.isEmpty &&
      !fuzz.present &&
      patch == null;
}

List<String> _parseHexLines(dynamic value) {
  final List<String> output = <String>[];
  void consume(dynamic item) {
    if (item == null) return;
    if (item is String) {
      for (final String line in item.split('\n')) {
        if (line.trim().isNotEmpty) output.add(line.replaceAll(RegExp(r'\r$'), ''));
      }
      return;
    }
    if (item is List) {
      for (final dynamic nested in item) {
        consume(nested);
      }
      return;
    }
    if (item is Map) {
      final Map<String, dynamic> map = qatMap(item);
      for (final String key in <String>['line', 'text', 'raw', 'preview']) {
        if (map[key] is String) {
          consume(map[key]);
          return;
        }
      }
      final String offset = qatString(map['offset'], fallback: qatString(map['address']));
      final dynamic bytesRaw = map['bytes'] ?? map['data'];
      final String ascii = qatString(map['ascii']);
      String hex = '';
      if (bytesRaw is List) {
        hex = bytesRaw
            .map((dynamic byte) => byte is num ? byte.toInt().toRadixString(16).padLeft(2, '0') : qatString(byte))
            .join(' ');
      } else {
        hex = qatString(bytesRaw);
      }
      if (hex.isNotEmpty || ascii.isNotEmpty) {
        final StringBuffer line = StringBuffer();
        if (offset.isNotEmpty) {
          final String bareOffset = offset.startsWith('0x') || offset.startsWith('0X') ? offset.substring(2) : offset;
          line.write('${bareOffset.padLeft(8, '0')}  ');
        }
        if (hex.isNotEmpty) line.write(hex.padRight(47));
        if (ascii.isNotEmpty) line.write('  |$ascii|');
        output.add(line.toString().trimRight());
      }
      return;
    }
  }

  if (value is Map) {
    final Map<String, dynamic> map = qatMap(value);
    final dynamic nested = map['lines'] ?? map['rows'] ?? map['preview'];
    if (nested != null) {
      consume(nested);
    } else {
      consume(map);
    }
  } else {
    consume(value);
  }
  return List<String>.unmodifiable(output);
}

class QatTrap {
  const QatTrap({
    this.source = '',
    this.path = '',
    this.method = '',
    this.timestampUs = 0,
    this.severity = '',
    this.verdict = '',
    this.token = '',
    this.qname = '',
  });

  final String source;
  final String path;
  final String method;
  final int timestampUs;
  final String severity;
  final String verdict;
  final String token;
  final String qname;

  factory QatTrap.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatTrap(
      source: qatString(map['source']),
      path: qatString(map['path']),
      method: qatString(map['method']),
      timestampUs: qatInt(map['timestamp_us']),
      severity: qatString(map['severity']),
      verdict: qatString(map['verdict']),
      token: qatString(map['token']),
      qname: qatString(map['qname']),
    );
  }

  String get headline {
    if (source.isNotEmpty && method.isNotEmpty) return '$source · $method';
    if (source.isNotEmpty) return source;
    if (method.isNotEmpty) return method;
    if (path.isNotEmpty) return path;
    if (qname.isNotEmpty) return qname;
    return 'TRAP EVENT';
  }

  String get severityLabel => severity.isEmpty ? 'UNGRADED' : severity.toUpperCase();
}

class QatMeshPeer {
  const QatMeshPeer({this.name = '', this.address = '', this.status = '', this.rttMs});

  final String name;
  final String address;
  final String status;
  final double? rttMs;

  factory QatMeshPeer.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    final dynamic rtt = map['rtt_ms'];
    return QatMeshPeer(
      name: qatString(map['name'], fallback: qatString(map['address'])),
      address: qatString(map['address']),
      status: qatString(map['status']),
      rttMs: rtt is num ? rtt.toDouble() : double.tryParse(qatString(rtt)),
    );
  }

  bool get healthy => switch (status.toLowerCase()) {
        'online' || 'up' || 'healthy' || 'ok' || 'connected' => true,
        _ => false,
      };
}

class QatMesh {
  const QatMesh({this.peers = const <QatMeshPeer>[], this.localBusSequence = 0, this.endpoint = ''});

  final List<QatMeshPeer> peers;
  final int localBusSequence;
  final String endpoint;

  factory QatMesh.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatMesh(
      peers: qatList(map['peers']).map(QatMeshPeer.fromJson).toList(growable: false),
      localBusSequence: qatInt(map['local_bus_sequence']),
      endpoint: qatString(map['endpoint']),
    );
  }
}

class QatKillSwitch {
  const QatKillSwitch({
    this.present = false,
    this.armed = false,
    this.generation = 0,
    this.triggered = false,
  });

  final bool present;
  final bool armed;
  final int generation;
  final bool triggered;

  factory QatKillSwitch.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatKillSwitch(
      present: map.isNotEmpty,
      armed: qatBool(map['armed']),
      generation: qatInt(map['generation']),
      triggered: qatBool(map['triggered']),
    );
  }

  String get stateLabel {
    if (!present) return 'NO SIGNAL';
    if (triggered) return 'TRIGGERED';
    if (armed) return 'ARMED';
    return 'DISARMED';
  }
}

class QatDoctor {
  const QatDoctor({
    this.version = '',
    this.platform = '',
    this.arch = '',
    this.dataDir = '',
    this.ledgerOk = false,
    this.ledgerIssues = const <String>[],
    this.localBackend = const <String, dynamic>{},
    this.wsl2 = '',
    this.runtime = '',
  });

  final String version;
  final String platform;
  final String arch;
  final String dataDir;
  final bool ledgerOk;
  final List<String> ledgerIssues;
  final Map<String, dynamic> localBackend;
  final String wsl2;
  final String runtime;

  factory QatDoctor.fromJson(dynamic value) {
    final Map<String, dynamic> map = qatMap(value);
    return QatDoctor(
      version: qatString(map['version']),
      platform: qatString(map['platform']),
      arch: qatString(map['arch']),
      dataDir: qatString(map['data_dir']),
      ledgerOk: qatBool(map['ledger_ok']),
      ledgerIssues: qatList(map['ledger_issues']).map(qatString).toList(growable: false),
      localBackend: qatMap(map['local_backend']),
      wsl2: qatString(map['wsl2']),
      runtime: qatString(map['runtime']),
    );
  }
}

class QatSnapshot {
  const QatSnapshot({
    required this.ok,
    this.error = '',
    this.version = '',
    this.generatedUtc = '',
    this.generatedAtUs = 0,
    this.route = const QatRoute(),
    this.routeMode = '',
    this.stats = const QatStats(),
    this.scope = const QatScope(),
    this.topology = const QatTopology(),
    this.timeline = const <QatTimelineRecord>[],
    this.evidence = const QatEvidence(),
    this.events = const <QatEvent>[],
    this.rsi = const QatRsi(),
    this.workbench,
    this.traps = const <QatTrap>[],
    this.mesh = const QatMesh(),
    this.killSwitch = const QatKillSwitch(),
    this.doctor = const QatDoctor(),
    this.commands = const <String>[],
  });

  final bool ok;
  final String error;
  final String version;
  final String generatedUtc;
  final int generatedAtUs;
  final QatRoute route;
  final String routeMode;
  final QatStats stats;
  final QatScope scope;
  final QatTopology topology;
  final List<QatTimelineRecord> timeline;
  final QatEvidence evidence;
  final List<QatEvent> events;
  final QatRsi rsi;
  final QatWorkbench? workbench;
  final List<QatTrap> traps;
  final QatMesh mesh;
  final QatKillSwitch killSwitch;
  final QatDoctor doctor;
  final List<String> commands;

  factory QatSnapshot.failure(String message) => QatSnapshot(ok: false, error: message);

  factory QatSnapshot.fromJson(Map<String, dynamic> json) {
    if (json.isEmpty) return QatSnapshot.failure('The core returned an empty snapshot.');
    if (json['ok'] != true) {
      final String message = qatString(json['error'], fallback: qatString(json['output'], fallback: 'The core rejected the snapshot request.'));
      return QatSnapshot.failure(message);
    }
    final QatRoute route = QatRoute.fromJson(json['route']);
    final String routeMode = qatString(json['route_mode'], fallback: route.mode.isNotEmpty ? route.mode : route.kind);
    final Map<String, dynamic> workbenchMap = qatMap(json['workbench']);
    final QatWorkbench? workbench = workbenchMap.isEmpty ? null : QatWorkbench.fromJson(workbenchMap);
    return QatSnapshot(
      ok: true,
      version: qatString(json['version']),
      generatedUtc: qatString(json['generated_utc']),
      generatedAtUs: qatInt(json['generated_at_us']),
      route: route,
      routeMode: routeMode,
      stats: QatStats.fromJson(json['stats']),
      scope: QatScope.fromJson(json['scope']),
      topology: QatTopology.fromJson(json['topology']),
      timeline: qatList(json['timeline']).map(QatTimelineRecord.fromJson).toList(growable: false),
      evidence: QatEvidence.fromJson(json['evidence']),
      events: qatList(json['events']).map(QatEvent.fromJson).toList(growable: false),
      rsi: QatRsi.fromJson(json['rsi']),
      workbench: workbench != null && workbench.isEmpty ? null : workbench,
      traps: qatList(json['traps']).map(QatTrap.fromJson).toList(growable: false),
      mesh: QatMesh.fromJson(json['mesh']),
      killSwitch: QatKillSwitch.fromJson(json['kill_switch']),
      doctor: QatDoctor.fromJson(json['doctor']),
      commands: qatList(json['commands']).map(qatString).where((String entry) => entry.isNotEmpty).toList(growable: false),
    );
  }

  /// Parses an FFI string. A bad wire payload becomes an error snapshot.
  static QatSnapshot parse(String raw) {
    final Map<String, dynamic>? decoded = qatDecodeObject(raw);
    if (decoded == null) return QatSnapshot.failure('Malformed snapshot JSON from the core.');
    return QatSnapshot.fromJson(decoded);
  }

  int get observedCount => evidence.observed + evidence.inferred > 0 ? evidence.observed : stats.observed;
  int get inferredCount => evidence.observed + evidence.inferred > 0 ? evidence.inferred : stats.inferred;
  int get activeScopeCount => stats.activeTokens > 0 ? stats.activeTokens : scope.activeCount;
  int get scopeTokenCount => statusTokenCount;
  int get statusTokenCount => stats.scopeTokens > 0 ? stats.scopeTokens : scope.tokens.length;
  String get headShort => evidence.head.isEmpty ? '' : qatShorten(evidence.head, 16);
  String get coreVersionLabel => version.isEmpty ? 'v—' : 'v$version';
}

class QatCheckout {
  const QatCheckout({
    required this.ok,
    this.error = '',
    this.target = '',
    this.head = '',
    this.asOfUs = 0,
    this.topology = const QatTopology(),
    this.timeline = const <QatTimelineRecord>[],
    this.records = 0,
  });

  final bool ok;
  final String error;
  final String target;
  final String head;
  final int asOfUs;
  final QatTopology topology;
  final List<QatTimelineRecord> timeline;
  final int records;

  factory QatCheckout.fromJson(Map<String, dynamic> json) {
    if (json['ok'] != true) {
      return QatCheckout(ok: false, error: qatString(json['error'], fallback: 'Checkout was rejected by the ledger.'));
    }
    return QatCheckout(
      ok: true,
      target: qatString(json['target']),
      head: qatString(json['head']),
      asOfUs: qatInt(json['as_of_us']),
      topology: QatTopology.fromJson(json['topology']),
      timeline: qatList(json['timeline']).map(QatTimelineRecord.fromJson).toList(growable: false),
      records: qatInt(json['records']),
    );
  }

  static QatCheckout parse(String raw) {
    final Map<String, dynamic>? decoded = qatDecodeObject(raw);
    if (decoded == null) return const QatCheckout(ok: false, error: 'Malformed checkout JSON from the core.');
    return QatCheckout.fromJson(decoded);
  }
}

/// Generic envelope for command, analysis, RSI, kill-switch, and proof calls.
class QatEnvelope {
  const QatEnvelope({
    required this.ok,
    this.error = '',
    this.output = '',
    this.input = '',
    this.data = const <String, dynamic>{},
    this.raw = const <String, dynamic>{},
  });

  final bool ok;
  final String error;
  final String output;
  final String input;
  final Map<String, dynamic> data;
  final Map<String, dynamic> raw;

  factory QatEnvelope.fromJson(Map<String, dynamic> json) {
    final String error = qatString(json['error']);
    final String output = qatString(json['output']);
    return QatEnvelope(
      ok: json['ok'] == true,
      error: error.isNotEmpty ? error : (json['ok'] == true ? '' : (output.isNotEmpty ? output : 'The core returned an unsuccessful response.')),
      output: output,
      input: qatString(json['input']),
      data: qatMap(json['data']),
      raw: json,
    );
  }

  static QatEnvelope parse(String raw) {
    final Map<String, dynamic>? decoded = qatDecodeObject(raw);
    if (decoded == null) return const QatEnvelope(ok: false, error: 'Malformed JSON response from the core.');
    return QatEnvelope.fromJson(decoded);
  }

  String get displayText {
    if (ok) {
      if (output.trim().isNotEmpty) return output;
      return 'Operation completed.';
    }
    return error;
  }
}

class QatProofExport {
  const QatProofExport({
    required this.ok,
    this.error = '',
    this.format = '',
    this.path = '',
    this.sha256 = '',
    this.head = '',
    this.records = 0,
    this.verified = false,
    this.output = '',
  });

  final bool ok;
  final String error;
  final String format;
  final String path;
  final String sha256;
  final String head;
  final int records;
  final bool verified;
  final String output;

  factory QatProofExport.fromJson(QatEnvelope envelope) {
    if (!envelope.ok) {
      return QatProofExport(ok: false, error: envelope.error, format: qatString(envelope.data['format']), output: envelope.output);
    }
    final Map<String, dynamic> data = envelope.data;
    return QatProofExport(
      ok: true,
      format: qatString(data['format'], fallback: qatString(envelope.raw['format'])),
      path: qatString(data['path']),
      sha256: qatString(data['sha256']),
      head: qatString(data['head']),
      records: qatInt(data['records']),
      verified: qatBool(data['verified']),
      output: envelope.output,
    );
  }

  static QatProofExport parse(String raw) => QatProofExport.fromJson(QatEnvelope.parse(raw));
}
