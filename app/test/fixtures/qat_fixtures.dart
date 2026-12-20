/// Real JSON field shapes from the QAT FFI snapshot contract. These maps live
/// only under test/ and are never imported by production code.
library;

String _id(String pattern) => List<String>.filled(8, pattern).join();

final String fqHostId = _id('a1b2c3d4');
final String fqServiceId = _id('b2c3d4e5');
final String fqBinaryId = _id('c3d4e5f6');
final String fqVulnerabilityId = _id('d4e5f6a7');
final String fqDecoyId = _id('e5f6a7b8');
final String fqEdgeExposeId = _id('f6a7b8c9');
final String fqEdgeInvokeId = _id('0a1b2c3d');
final String fqEdgeReachId = _id('1b2c3d4e');
final String fqHeadId = fqEdgeReachId;
final String fqLedgerKey = _id('9a8b7c6d');
final String fqArtifactId = _id('2c3d4e5f');
final String fqToolZwordSha = _id('4e5f6a7b');
final String fqToolPcapSha = _id('5f6a7b8c');
final String fqSkillLeanreaSha = _id('6a7b8c9d');
final String fqSkillBpfSha = _id('7b8c9da0');
final String fqWasmSha = _id('8c9da0b1');
final String fqSourceSha = _id('9da0b1c2');
final String fqProofSha = _id('ad0b1c2d');
final String fqBinarySha = _id('3d4e5f6a');
final String fqArtifactSha = _id('4f5a6b7c');

String _short(String id) => id.substring(0, 12);

DateTime _stamp(int secondsAfterBase) => DateTime.utc(2026, 12, 20, 14, 6, 38).add(Duration(seconds: secondsAfterBase));

String _iso(DateTime value) => value.toUtc().toIso8601String();

Map<String, dynamic> _node({
  required String id,
  required String label,
  required String kind,
  required String evidence,
  required int sequence,
  required int secondsAfterBase,
  required List<String> parents,
  required Map<String, dynamic> attributes,
  required String hexPattern,
}) {
  final DateTime createdAt = _stamp(secondsAfterBase);
  return <String, dynamic>{
    'id': id,
    'short': _short(id),
    'label': label,
    'kind': kind,
    'evidence': evidence,
    'sequence': sequence,
    'created_at_us': createdAt.microsecondsSinceEpoch,
    'created_utc': _iso(createdAt),
    'sha256': _id(hexPattern),
    'blake3': _id(hexPattern),
    'parents': parents,
    'attributes': attributes,
  };
}

Map<String, dynamic> _edge({
  required String id,
  required String from,
  required String to,
  required String relation,
  required String evidence,
  required int sequence,
  required int secondsAfterBase,
  required String hexPattern,
}) {
  final DateTime createdAt = _stamp(secondsAfterBase);
  return <String, dynamic>{
    'id': id,
    'short': _short(id),
    'from': from,
    'to': to,
    'relation': relation,
    'evidence': evidence,
    'sequence': sequence,
    'created_at_us': createdAt.microsecondsSinceEpoch,
    'sha256': _id(hexPattern),
  };
}

Map<String, dynamic> _timeline({
  required int sequence,
  required String record,
  required String id,
  required String kind,
  required String label,
  required String evidence,
  required int secondsAfterBase,
  required String hexPattern,
}) {
  final DateTime createdAt = _stamp(secondsAfterBase);
  return <String, dynamic>{
    'sequence': sequence,
    'record': record,
    'id': id,
    'short': _short(id),
    'kind': kind,
    'label': label,
    'evidence': evidence,
    'created_at_us': createdAt.microsecondsSinceEpoch,
    'created_utc': _iso(createdAt),
    'sha256': _id(hexPattern),
  };
}

Map<String, dynamic> qatSampleWorkbench() {
  return <String, dynamic>{
    'path': 'C:\\lab\\bin\\gatekeeper.exe',
    'name': 'gatekeeper.exe',
    'sha256': fqBinarySha,
    'kind': 'pe',
    'architecture': 'x86_64',
    'size': 184320,
    'entry': '0x401000',
    'function': 'verify_token',
    'function_address': '0x4012a0',
    'hex_preview': <String>[
      '00000000  7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  |.ELF............|',
      '00000010  02 00 3e 00 01 00 00 00 a0 12 40 00 00 00 00 00  |..>.......@.....|',
      '00000020  40 00 00 00 00 00 00 00 20 13 40 00 00 00 00 00  |@....... .@.....|',
    ].join('\n'),
    'pseudocode': <String>[
      '// zword: typed-C reconstruction · verify_token',
      'int verify_token(uint8_t *buf, size_t len) {',
      '    if (buf == NULL) return -1;',
      '    uint32_t magic = read_u32(buf);',
      '    if (magic != 0x51415400) return -1;',
      '    if (len > 4096) return -1;',
      '    return parse_header(buf + 4, len - 4);',
      '}',
    ].join('\n'),
    'artifact_id': fqArtifactId,
    'analysis_status': 'complete',
    'line_count': 8,
    'cfg_blocks': <Map<String, dynamic>>[
      <String, dynamic>{'id': 'b0', 'label': 'entry', 'address': '0x4012a0', 'text': 'push rbp; mov rbp, rsp', 'successors': <String>['b1']},
      <String, dynamic>{'id': 'b1', 'label': 'magic_check', 'address': '0x4012b4', 'text': 'cmp eax, 0x51415400', 'successors': <String>['b2', 'b3']},
      <String, dynamic>{'id': 'b2', 'label': 'length_guard', 'address': '0x4012d0', 'text': 'cmp rdx, 0x1000', 'successors': <String>['b4']},
      <String, dynamic>{'id': 'b3', 'label': 'reject', 'address': '0x4012e8', 'text': 'mov eax, -1; ret', 'successors': <String>[]},
      <String, dynamic>{'id': 'b4', 'label': 'parse_header', 'address': '0x4012f4', 'text': 'call parse_header', 'successors': <String>[]},
    ],
    'call_graph': <String, dynamic>{
      'nodes': <Map<String, dynamic>>[
        <String, dynamic>{'id': 'verify_token', 'label': 'verify_token'},
        <String, dynamic>{'id': 'parse_header', 'label': 'parse_header'},
        <String, dynamic>{'id': 'hash_body', 'label': 'hash_body'},
        <String, dynamic>{'id': 'ops_audit', 'label': 'ops_audit'},
      ],
      'edges': <Map<String, dynamic>>[
        <String, dynamic>{'caller': 'verify_token', 'callee': 'parse_header', 'inferred': false},
        <String, dynamic>{'caller': 'verify_token', 'callee': 'hash_body', 'inferred': false},
        <String, dynamic>{'caller': 'hash_body', 'callee': 'ops_audit', 'inferred': true},
      ],
    },
    'fuzz': <String, dynamic>{
      'iterations': 128450,
      'crashes': 3,
      'unique_crashes': 2,
      'seed': 20261220,
      'dictionary': <String>['MAGIC', 'QAT', '%s'],
      'status': 'completed',
      'last_signature': 'SIGSEGV @ 0x4012e8 · hash_body+0x18',
      'coverage_percent': 64.5,
      'edges_hit': 129,
      'edges_total': 200,
    },
    'patch': <String, dynamic>{
      'status': 'synthesized',
      'unified_diff': <String>[
        '--- a/src/verify.c',
        '+++ b/src/verify.c',
        '@@ -12,6 +12,7 @@ int verify_token(uint8_t *buf, size_t len) {',
        '     if (buf == NULL) return -1;',
        '-    if (len > 4096) return -1;',
        '+    if (len == 0 || len > 4096) return -1;',
        '+    start_audit(buf, len);',
        '     return parse_header(buf, len);',
        ' }',
      ].join('\n'),
      'rationale': 'Reject empty frames before header parsing and open an audit span.',
      'original_sha256': fqBinarySha,
    },
  };
}

Map<String, dynamic> qatSampleRsi() {
  return <String, dynamic>{
    'tools': <Map<String, dynamic>>[
      <String, dynamic>{
        'name': 'zword-decompile',
        'version': '0.4.1',
        'sha256': fqToolZwordSha,
        'status': 'mounted',
        'tests_passed': 12,
        'tests_total': 12,
        'mounted': true,
        'description': 'Whole-binary decompiler that emits typed C and CFG blocks.',
      },
      <String, dynamic>{
        'name': 'pcap-triage',
        'version': '0.2.0',
        'sha256': fqToolPcapSha,
        'status': 'sandbox',
        'tests_passed': 8,
        'tests_total': 10,
        'mounted': false,
        'description': 'Classifies captured frames and extracts candidate indicators.',
      },
    ],
    'skills': <Map<String, dynamic>>[
      <String, dynamic>{
        'name': 'leanrea-route',
        'path': 'C:\\qat\\skills\\leanrea\\SKILL.md',
        'signed': true,
        'description': 'Routes reverse-engineering tasks to local analysis tools.',
        'sha256': fqSkillLeanreaSha,
      },
      <String, dynamic>{
        'name': 'bpf-audit',
        'path': 'C:\\qat\\skills\\bpf-audit\\SKILL.md',
        'signed': false,
        'description': 'Drafts Ring-0 policy review notes for synthesis candidates.',
        'sha256': fqSkillBpfSha,
      },
    ],
    'last': <String, dynamic>{
      'name': 'pcap-triage',
      'version': '0.2.0',
      'source_sha256': fqSourceSha,
      'wasm_sha256': fqWasmSha,
      'tests': <Map<String, dynamic>>[
        <String, dynamic>{'name': 'wasm32-wasip2 build', 'ok': true, 'detail': 'component compiled'},
        <String, dynamic>{'name': 'sandbox filesystem isolation', 'ok': true, 'detail': 'read-only fixture mounted'},
        <String, dynamic>{'name': 'fixture roundtrip', 'ok': true, 'detail': '12 frames classified'},
      ],
      'mounted': true,
      'hot_swapped': true,
      'timestamp_utc': '2026-12-20T14:05:55.000Z',
      'wasm_path': 'C:\\qat\\rsi\\tools\\pcap-triage\\0.2.0\\tool.wasm',
    },
  };
}

Map<String, dynamic> qatSampleSnapshot() {
  final DateTime base = _stamp(0);
  final List<Map<String, dynamic>> nodes = <Map<String, dynamic>>[
    _node(
      id: fqHostId,
      label: 'Sovereign host · QAT-LAB',
      kind: 'host',
      evidence: 'observed',
      sequence: 1,
      secondsAfterBase: 0,
      parents: <String>[],
      attributes: <String, dynamic>{'hostname': 'QAT-LAB', 'os': 'windows', 'arch': 'x86_64', 'source': 'qat local self-attestation'},
      hexPattern: '11aa22bb',
    ),
    _node(
      id: fqServiceId,
      label: 'gatekeeper.exe : TCP/7443',
      kind: 'service',
      evidence: 'observed',
      sequence: 2,
      secondsAfterBase: 4,
      parents: <String>[fqHostId],
      attributes: <String, dynamic>{'port': 7443, 'protocol': 'tcp'},
      hexPattern: '22bb33cc',
    ),
    _node(
      id: fqBinaryId,
      label: 'gatekeeper.exe',
      kind: 'binary',
      evidence: 'observed',
      sequence: 3,
      secondsAfterBase: 8,
      parents: <String>[fqServiceId],
      attributes: <String, dynamic>{'path': 'C:\\lab\\bin\\gatekeeper.exe', 'arch': 'x86_64'},
      hexPattern: '33cc44dd',
    ),
    _node(
      id: fqVulnerabilityId,
      label: 'Unbounded header length',
      kind: 'vulnerability',
      evidence: 'inferred',
      sequence: 4,
      secondsAfterBase: 12,
      parents: <String>[fqBinaryId],
      attributes: <String, dynamic>{'cwe': 'CWE-125', 'function': 'verify_token'},
      hexPattern: '44dd55ee',
    ),
    _node(
      id: fqDecoyId,
      label: 'Honeytoken DNS zone · probe.qat.local',
      kind: 'decoy_node',
      evidence: 'inferred',
      sequence: 5,
      secondsAfterBase: 16,
      parents: <String>[fqHostId],
      attributes: <String, dynamic>{'zone': 'probe.qat.local', 'trap': 'DNSObelisk'},
      hexPattern: '55ee66ff',
    ),
  ];
  final List<Map<String, dynamic>> edges = <Map<String, dynamic>>[
    _edge(id: fqEdgeExposeId, from: fqHostId, to: fqServiceId, relation: 'exposes', evidence: 'observed', sequence: 6, secondsAfterBase: 20, hexPattern: '66ff7700'),
    _edge(id: fqEdgeInvokeId, from: fqServiceId, to: fqBinaryId, relation: 'invokes', evidence: 'observed', sequence: 7, secondsAfterBase: 24, hexPattern: '77008811'),
    _edge(id: fqEdgeReachId, from: fqBinaryId, to: fqVulnerabilityId, relation: 'may_reach', evidence: 'inferred', sequence: 8, secondsAfterBase: 28, hexPattern: '88119922'),
  ];
  final List<Map<String, dynamic>> timeline = <Map<String, dynamic>>[
    _timeline(sequence: 1, record: 'node', id: fqHostId, kind: 'Host', label: 'Sovereign host · QAT-LAB', evidence: 'observed', secondsAfterBase: 0, hexPattern: '11aa22bb'),
    _timeline(sequence: 2, record: 'node', id: fqServiceId, kind: 'Service', label: 'gatekeeper.exe : TCP/7443', evidence: 'observed', secondsAfterBase: 4, hexPattern: '22bb33cc'),
    _timeline(sequence: 3, record: 'node', id: fqBinaryId, kind: 'Binary', label: 'gatekeeper.exe', evidence: 'observed', secondsAfterBase: 8, hexPattern: '33cc44dd'),
    _timeline(sequence: 4, record: 'node', id: fqVulnerabilityId, kind: 'Vulnerability', label: 'Unbounded header length', evidence: 'inferred', secondsAfterBase: 12, hexPattern: '44dd55ee'),
    _timeline(sequence: 5, record: 'node', id: fqDecoyId, kind: 'DecoyNode', label: 'Honeytoken DNS zone · probe.qat.local', evidence: 'inferred', secondsAfterBase: 16, hexPattern: '55ee66ff'),
    _timeline(sequence: 6, record: 'edge', id: fqEdgeExposeId, kind: 'Edge', label: 'host → service [exposes]', evidence: 'observed', secondsAfterBase: 20, hexPattern: '66ff7700'),
    _timeline(sequence: 7, record: 'edge', id: fqEdgeInvokeId, kind: 'Edge', label: 'service → binary [invokes]', evidence: 'observed', secondsAfterBase: 24, hexPattern: '77008811'),
    _timeline(sequence: 8, record: 'edge', id: fqEdgeReachId, kind: 'Edge', label: 'binary → vulnerability [may_reach]', evidence: 'inferred', secondsAfterBase: 28, hexPattern: '88119922'),
  ];
  return <String, dynamic>{
    'ok': true,
    'version': '0.1.0',
    'generated_utc': _iso(base),
    'generated_at_us': base.microsecondsSinceEpoch,
    'route': <String, dynamic>{'kind': 'local', 'mode': 'local', 'reason': 'forced_local'},
    'route_mode': 'local',
    'stats': <String, dynamic>{
      'records': 8,
      'nodes': 5,
      'edges': 3,
      'observed': 5,
      'inferred': 3,
      'scope_tokens': 2,
      'active_tokens': 1,
      'bus_sequence': 41,
    },
    'scope': <String, dynamic>{
      'issuer': fqLedgerKey,
      'tokens': <Map<String, dynamic>>[
        <String, dynamic>{
          'id': _id('aa11bb22'),
          'subject': 'operator',
          'issuer': fqLedgerKey,
          'not_before_us': base.subtract(const Duration(hours: 1)).microsecondsSinceEpoch,
          'expires_at_us': base.add(const Duration(hours: 3)).microsecondsSinceEpoch,
          'expires_utc': _iso(base.add(const Duration(hours: 3))),
          'active': true,
          'operations': <String>['recon', 'proof'],
          'cidrs': <String>['127.0.0.1/32'],
          'domains': <String>['localhost'],
          'processes': <String>[],
          'binary_sha256': <String>[],
          'signature_short': 'c0ffee1234abcdef',
        },
        <String, dynamic>{
          'id': _id('bb22cc33'),
          'subject': 'red-team',
          'issuer': fqLedgerKey,
          'not_before_us': base.subtract(const Duration(hours: 8)).microsecondsSinceEpoch,
          'expires_at_us': base.subtract(const Duration(hours: 2)).microsecondsSinceEpoch,
          'expires_utc': _iso(base.subtract(const Duration(hours: 2))),
          'active': false,
          'operations': <String>['recon'],
          'cidrs': <String>['10.42.0.0/24'],
          'domains': <String>['lab.local'],
          'processes': <String>[],
          'binary_sha256': <String>[],
          'signature_short': 'deadbeef98765432',
        },
      ],
    },
    'topology': <String, dynamic>{'nodes': nodes, 'edges': edges},
    'timeline': timeline,
    'evidence': <String, dynamic>{
      'head': fqHeadId,
      'verified': true,
      'records': 8,
      'observed': 5,
      'inferred': 3,
      'ledger_key': fqLedgerKey,
      'issues': <String>[],
    },
    'events': <Map<String, dynamic>>[
      <String, dynamic>{'topic': 'hud.runtime.started', 'timestamp_us': base.microsecondsSinceEpoch, 'timestamp_utc': _iso(base), 'payload': <String, dynamic>{'home': 'C:\\qat', 'version': '0.1.0'}},
      <String, dynamic>{'topic': 'hud.command', 'timestamp_us': base.add(const Duration(seconds: 1)).microsecondsSinceEpoch, 'timestamp_utc': _iso(base.add(const Duration(seconds: 1))), 'payload': <String, dynamic>{'input': 'status', 'ok': true}},
    ],
    'rsi': qatSampleRsi(),
    'workbench': qatSampleWorkbench(),
    'traps': <Map<String, dynamic>>[
      <String, dynamic>{
        'source': 'DNSObelisk',
        'path': '/dns/telemetry',
        'method': 'GET',
        'timestamp_us': base.subtract(const Duration(minutes: 2)).microsecondsSinceEpoch,
        'severity': 'high',
        'verdict': 'deceived',
        'token': _id('cc33dd44'),
        'qname': 'probe.qat.local',
      },
      <String, dynamic>{
        'source': 'Decepticon',
        'path': '/admin/.env',
        'method': 'POST',
        'timestamp_us': base.subtract(const Duration(minutes: 4)).microsecondsSinceEpoch,
        'severity': 'medium',
        'verdict': 'tarpit',
        'token': _id('dd44ee55'),
        'qname': '',
      },
    ],
    'mesh': <String, dynamic>{
      'peers': <Map<String, dynamic>>[
        <String, dynamic>{'name': 'jeddah-edge-01', 'address': '10.42.0.7:7443', 'status': 'online', 'rtt_ms': 12.4},
        <String, dynamic>{'name': 'amman-relay-02', 'address': '10.42.0.8:7443', 'status': 'degraded', 'rtt_ms': 88.0},
      ],
      'local_bus_sequence': 41,
      'endpoint': 'quic://127.0.0.1:7443',
    },
    'kill_switch': <String, dynamic>{'armed': true, 'generation': 7, 'triggered': false},
    'doctor': <String, dynamic>{
      'version': '0.1.0',
      'platform': 'windows',
      'arch': 'x86_64',
      'data_dir': 'C:\\Users\\example\\AppData\\Local\\qat',
      'ledger_ok': true,
      'ledger_issues': <String>[],
      'local_backend': <String, dynamic>{'backend': 'statistical:online-token-rarity'},
      'wsl2': 'unverified: Windows Subsystem for Linux is not installed on this host',
      'runtime': 'wasm32-wasip2 target installed',
    },
    'commands': <String>[
      'status',
      'ledger verify',
      'scope list',
      'scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h',
      'replay <merkle-prefix|timestamp>',
      'proof export <target> --format md',
      'analyze <binary>',
      'rsi synthesize',
    ],
  };
}

/// Honest all-empty projection: no artifacts, no topology, no proof, no tools.
Map<String, dynamic> qatEmptySnapshot() {
  final DateTime base = _stamp(120);
  return <String, dynamic>{
    'ok': true,
    'version': '0.1.0',
    'generated_utc': _iso(base),
    'generated_at_us': base.microsecondsSinceEpoch,
    'route': <String, dynamic>{'kind': 'local', 'mode': 'local', 'reason': 'forced_local'},
    'route_mode': 'local',
    'stats': <String, dynamic>{'records': 0, 'nodes': 0, 'edges': 0, 'observed': 0, 'inferred': 0, 'scope_tokens': 0, 'active_tokens': 0, 'bus_sequence': 0},
    'scope': <String, dynamic>{'issuer': '', 'tokens': <dynamic>[]},
    'topology': <String, dynamic>{'nodes': <dynamic>[], 'edges': <dynamic>[]},
    'timeline': <dynamic>[],
    'evidence': <String, dynamic>{'head': '', 'verified': false, 'records': 0, 'observed': 0, 'inferred': 0, 'ledger_key': '', 'issues': <dynamic>[]},
    'events': <dynamic>[],
    'rsi': <String, dynamic>{'tools': <dynamic>[], 'skills': <dynamic>[], 'last': null},
    'workbench': null,
    'traps': <dynamic>[],
    'mesh': <String, dynamic>{'peers': <dynamic>[], 'local_bus_sequence': 0, 'endpoint': ''},
    'kill_switch': <String, dynamic>{'armed': false, 'generation': 0, 'triggered': false},
    'doctor': <String, dynamic>{'version': '0.1.0', 'platform': 'windows', 'arch': 'x86_64', 'data_dir': 'C:\\qat', 'ledger_ok': false, 'ledger_issues': <dynamic>[]},
    'commands': <dynamic>[],
  };
}

/// A sparse snapshot exercising null or missing optional branches.
Map<String, dynamic> qatSparseSnapshot() {
  return <String, dynamic>{
    'ok': true,
    'version': '0.1.0',
    'route': null,
    'topology': null,
    'timeline': null,
    'evidence': null,
    'rsi': null,
    'workbench': null,
    'traps': null,
    'mesh': null,
    'kill_switch': null,
    'scope': null,
    'stats': null,
  };
}
