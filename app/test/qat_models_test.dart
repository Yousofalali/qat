import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:qat/src/model/qat_models.dart';

import 'fixtures/qat_fixtures.dart';

void main() {
  group('QatSnapshot parsing', () {
    test('decodes the full documented snapshot shape', () {
      final QatSnapshot snapshot = QatSnapshot.parse(jsonEncode(qatSampleSnapshot()));
      expect(snapshot.ok, isTrue);
      expect(snapshot.error, isEmpty);
      expect(snapshot.version, '0.1.0');
      expect(snapshot.routeMode, 'local');
      expect(snapshot.route.badge, 'LOCAL');
      expect(snapshot.route.isCloud, isFalse);
      expect(snapshot.route.detail, 'FORCED LOCAL');
      expect(snapshot.stats.records, 8);
      expect(snapshot.stats.nodes, 5);
      expect(snapshot.stats.edges, 3);
      expect(snapshot.stats.activeTokens, 1);
      expect(snapshot.stats.busSequence, 41);
      expect(snapshot.scope.tokens, hasLength(2));
      expect(snapshot.scope.tokens.first.active, isTrue);
      expect(snapshot.scope.tokens.first.operations, <String>['recon', 'proof']);
      expect(snapshot.activeScopeCount, 1);
      expect(snapshot.scopeTokenCount, 2);
      expect(snapshot.observedCount, 5);
      expect(snapshot.inferredCount, 3);
      expect(snapshot.topology.nodes, hasLength(5));
      expect(snapshot.topology.edges, hasLength(3));
      expect(snapshot.topology.nodes.first.label, 'Sovereign host · QAT-LAB');
      expect(snapshot.topology.nodes.first.isObserved, isTrue);
      expect(snapshot.topology.nodes[3].isInferred, isTrue);
      expect(snapshot.topology.edges.first.from, fqHostId);
      expect(snapshot.topology.edges.last.relationLabel, 'MAY REACH');
      expect(snapshot.timeline, hasLength(8));
      expect(snapshot.timeline.last.id, fqHeadId);
      expect(snapshot.timeline.last.isObserved, isFalse);
      expect(snapshot.timeline.last.typeLabel, 'EDGE');
      expect(snapshot.evidence.head, fqHeadId);
      expect(snapshot.evidence.verified, isTrue);
      expect(snapshot.evidence.records, 8);
      expect(snapshot.evidence.issues, isEmpty);
      expect(snapshot.events, hasLength(2));
      expect(snapshot.events.last.topic, 'hud.command');
      expect(snapshot.traps, hasLength(2));
      expect(snapshot.traps.first.headline, 'DNSObelisk · GET');
      expect(snapshot.traps.first.severityLabel, 'HIGH');
      expect(snapshot.mesh.peers, hasLength(2));
      expect(snapshot.mesh.peers.first.healthy, isTrue);
      expect(snapshot.mesh.peers.last.healthy, isFalse);
      expect(snapshot.mesh.peers.first.rttMs, 12.4);
      expect(snapshot.mesh.endpoint, 'quic://127.0.0.1:7443');
      expect(snapshot.killSwitch.present, isTrue);
      expect(snapshot.killSwitch.armed, isTrue);
      expect(snapshot.killSwitch.generation, 7);
      expect(snapshot.killSwitch.triggered, isFalse);
      expect(snapshot.killSwitch.stateLabel, 'ARMED');
      expect(snapshot.doctor.dataDir, 'C:\\Users\\example\\AppData\\Local\\qat');
      expect(snapshot.commands, hasLength(8));
      expect(snapshot.coreVersionLabel, 'v0.1.0');
    });

    test('decodes workbench panes without inventing missing data', () {
      final QatSnapshot snapshot = QatSnapshot.parse(jsonEncode(qatSampleSnapshot()));
      final QatWorkbench bench = snapshot.workbench!;
      expect(bench.name, 'gatekeeper.exe');
      expect(bench.kind, 'pe');
      expect(bench.architecture, 'x86_64');
      expect(bench.size, 184320);
      expect(bench.entry, '0x401000');
      expect(bench.function, 'verify_token');
      expect(bench.functionAddress, '0x4012a0');
      expect(bench.analysisStatus, 'complete');
      expect(bench.hexLines, hasLength(3));
      expect(bench.hexLines.first, startsWith('00000000  7f 45 4c 46'));
      expect(bench.pseudocode, contains('verify_token'));
      expect(bench.cfgBlocks, hasLength(5));
      expect(bench.cfgBlocks[1].successors, <String>['b2', 'b3']);
      expect(bench.callGraph.nodes, hasLength(4));
      expect(bench.callGraph.edges, hasLength(3));
      expect(bench.callGraph.edges.last.inferred, isTrue);
      expect(bench.fuzz.present, isTrue);
      expect(bench.fuzz.iterations, 128450);
      expect(bench.fuzz.crashes, 3);
      expect(bench.fuzz.uniqueCrashes, 2);
      expect(bench.fuzz.seed, 20261220);
      expect(bench.fuzz.dictionary, <String>['MAGIC', 'QAT', '%s']);
      expect(bench.fuzz.coveragePercent, 64.5);
      expect(bench.fuzz.coverageEdgesHit, 129);
      expect(bench.fuzz.coverageEdgesTotal, 200);
      expect(bench.fuzz.hasCoverage, isTrue);
      expect(bench.patch, isNotNull);
      expect(bench.patch!.status, 'synthesized');
      expect(bench.patch!.hasDiff, isTrue);
      expect(bench.patch!.rationale, contains('Reject empty frames'));
    });

    test('decodes RSI tools, skills, sandbox tests and the last cycle', () {
      final QatSnapshot snapshot = QatSnapshot.parse(jsonEncode(qatSampleSnapshot()));
      final QatRsi rsi = snapshot.rsi;
      expect(rsi.tools, hasLength(2));
      expect(rsi.mountedCount, 1);
      expect(rsi.tools.first.name, 'zword-decompile');
      expect(rsi.tools.first.testsPassed, 12);
      expect(rsi.tools.first.testsTotal, 12);
      expect(rsi.tools.first.testRatio, 1.0);
      expect(rsi.tools.last.mounted, isFalse);
      expect(rsi.tools.last.testRatio, closeTo(0.8, 0.001));
      expect(rsi.skills, hasLength(2));
      expect(rsi.skills.first.signed, isTrue);
      expect(rsi.skills.last.signed, isFalse);
      expect(rsi.last, isNotNull);
      expect(rsi.last!.name, 'pcap-triage');
      expect(rsi.last!.hotSwapped, isTrue);
      expect(rsi.last!.mounted, isTrue);
      expect(rsi.last!.tests, hasLength(3));
      expect(rsi.last!.passed, 3);
      expect(rsi.last!.total, 3);
      expect(rsi.last!.allTestsPass, isTrue);
      expect(rsi.last!.wasmPath, endsWith('tool.wasm'));
    });

    test('a non-ok envelope becomes an error snapshot with the core message', () {
      final QatSnapshot denied = QatSnapshot.parse('{"ok":false,"error":"ledger home is not writable"}');
      expect(denied.ok, isFalse);
      expect(denied.error, 'ledger home is not writable');
      final QatSnapshot noPayload = QatSnapshot.parse('{"ok":false}');
      expect(noPayload.ok, isFalse);
      expect(noPayload.error, isNotEmpty);
      final QatSnapshot emptyObject = QatSnapshot.fromJson(<String, dynamic>{});
      expect(emptyObject.ok, isFalse);
    });

    test('malformed and non-object JSON never throws', () {
      for (final String raw in <String>['', 'not json', '{', '[]', '42', 'null']) {
        final QatSnapshot parsed = QatSnapshot.parse(raw);
        expect(parsed.ok, isFalse, reason: raw);
        expect(parsed.error, isNotEmpty, reason: raw);
        expect(parsed.topology.nodes, isEmpty);
        expect(parsed.workbench, isNull);
      }
    });

    test('sparse or null optional branches decode safely with honest empties', () {
      final QatSnapshot snapshot = QatSnapshot.fromJson(qatSparseSnapshot());
      expect(snapshot.ok, isTrue);
      expect(snapshot.route.isKnown, isFalse);
      expect(snapshot.route.badge, 'UNKNOWN');
      expect(snapshot.topology.isEmpty, isTrue);
      expect(snapshot.timeline, isEmpty);
      expect(snapshot.evidence.verified, isFalse);
      expect(snapshot.evidence.head, isEmpty);
      expect(snapshot.rsi.tools, isEmpty);
      expect(snapshot.rsi.skills, isEmpty);
      expect(snapshot.rsi.last, isNull);
      expect(snapshot.workbench, isNull);
      expect(snapshot.traps, isEmpty);
      expect(snapshot.mesh.peers, isEmpty);
      expect(snapshot.killSwitch.present, isFalse);
      expect(snapshot.killSwitch.stateLabel, 'NO SIGNAL');
      expect(snapshot.scope.tokens, isEmpty);
      expect(snapshot.stats.records, 0);
      expect(snapshot.observedCount, 0);
    });

    test('a snapshot with an empty workbench object is treated as no workbench', () {
      final Map<String, dynamic> fixture = qatEmptySnapshot();
      fixture['workbench'] = <String, dynamic>{};
      final QatSnapshot snapshot = QatSnapshot.fromJson(fixture);
      expect(snapshot.workbench, isNull);
    });
  });

  group('flexible workbench decoding', () {
    test('accepts hex rows, inferred call endpoints, alternate coverage and diff key', () {
      final QatWorkbench bench = QatWorkbench.fromJson(<String, dynamic>{
        'path': 'C:\\samples\\a.bin',
        'hex': <dynamic>[
          <String, dynamic>{
            'offset': '0x0000',
            'bytes': <int>[0x7f, 0x45, 0x4c, 0x46, 1, 2],
            'ascii': '.ELF..',
          },
          '00000010 aa bb cc dd  |....|',
        ],
        'cfg_blocks': <dynamic>[
          <String, dynamic>{'id': 'entry', 'successors': <String>['exit']},
          <String, dynamic>{'label': 'exit'},
        ],
        'call_graph': <String, dynamic>{
          'edges': <dynamic>[
            <String, dynamic>{'caller': 'a', 'callee': 'b', 'inferred': true},
          ],
        },
        'fuzz': <String, dynamic>{
          'iterations': '12',
          'crashes': 1,
          'coverage': <String, dynamic>{'edges_hit': 3, 'edges_total': 4},
          'dictionary': <dynamic>['A', 5],
        },
        'patch': <String, dynamic>{
          'status': 'candidate',
          'diff': '@@ -1 +1 @@\n-old\n+new',
          'rationale': 'r',
        },
      });
      expect(bench.name, 'a.bin');
      expect(bench.hexLines, hasLength(2));
      expect(bench.hexLines.first, startsWith('00000000  7f 45 4c 46 01 02'));
      expect(bench.hexLines.first, contains('|.ELF..|'));
      expect(bench.hexLines.last, contains('|....|'));
      expect(bench.cfgBlocks, hasLength(2));
      expect(bench.cfgBlocks.first.id, 'entry');
      expect(bench.cfgBlocks.last.id, 'b1');
      expect(bench.callGraph.nodes.map((QatCallNode node) => node.id), <String>['a', 'b']);
      expect(bench.callGraph.edges, hasLength(1));
      expect(bench.callGraph.edges.first.caller, 'a');
      expect(bench.fuzz.iterations, 12);
      expect(bench.fuzz.coveragePercent, 75.0);
      expect(bench.fuzz.coverageEdgesHit, 3);
      expect(bench.fuzz.coverageEdgesTotal, 4);
      expect(bench.fuzz.dictionary, <String>['A', '5']);
      expect(bench.patch!.unifiedDiff, contains('+new'));
    });

    test('parses documented coverage variants and tolerates absence', () {
      expect(QatFuzz.fromJson(<String, dynamic>{'coverage': 0.42}).coveragePercent, 42.0);
      expect(QatFuzz.fromJson(<String, dynamic>{'coverage': 72}).coveragePercent, 72.0);
      expect(QatFuzz.fromJson(<String, dynamic>{'coverage_percent': '77.5%'}).coveragePercent, 77.5);
      expect(QatFuzz.fromJson(<String, dynamic>{'coverage': <String, dynamic>{'percent': 50, 'edges_hit': 1, 'edges_total': 2}}).coveragePercent, 50.0);
      expect(QatFuzz.fromJson(<String, dynamic>{'iterations': 5}).coveragePercent, isNull);
      expect(QatFuzz.fromJson(<String, dynamic>{}).present, isFalse);
      expect(QatFuzz.fromJson(<String, dynamic>{'iterations': 5}).present, isTrue);
      final QatFuzz ratio = QatFuzz.fromJson(<String, dynamic>{'coverage': <String, dynamic>{'edges_hit': 4, 'edges_total': 5}});
      expect(ratio.coveragePercent, 80.0);
      expect(ratio.coverageEdgesHit, 4);
      expect(ratio.coverageEdgesTotal, 5);
    });

    test('empty and non-map workbench values yield null', () {
      expect(QatSnapshot.fromJson(<String, dynamic>{'ok': true, 'workbench': null}).workbench, isNull);
      expect(QatSnapshot.fromJson(<String, dynamic>{'ok': true, 'workbench': <dynamic>[]}).workbench, isNull);
      expect(QatWorkbench.fromJson(<String, dynamic>{}).isEmpty, isTrue);
    });
  });

  group('envelopes and projections', () {
    test('command envelope keeps output, error and malformed handling', () {
      final QatEnvelope good = QatEnvelope.parse('{"ok":true,"input":"status","output":"QAT online"}');
      expect(good.ok, isTrue);
      expect(good.input, 'status');
      expect(good.displayText, 'QAT online');
      final QatEnvelope bad = QatEnvelope.parse('{"ok":false,"input":"x","error":"unknown command","output":"unknown command"}');
      expect(bad.ok, isFalse);
      expect(bad.displayText, 'unknown command');
      final QatEnvelope malformed = QatEnvelope.parse('{oops');
      expect(malformed.ok, isFalse);
      expect(malformed.error, contains('Malformed'));
    });

    test('checkout projection decodes topology and timeline', () {
      final QatCheckout parsed = QatCheckout.parse(jsonEncode(<String, dynamic>{
        'ok': true,
        'target': fqHostId,
        'head': fqHostId,
        'as_of_us': 1766239600000000,
        'topology': <String, dynamic>{
          'nodes': <dynamic>[
            <String, dynamic>{'id': fqHostId, 'label': 'host', 'evidence': 'observed', 'sequence': 1},
          ],
          'edges': <dynamic>[],
        },
        'timeline': <dynamic>[
          <String, dynamic>{'sequence': 1, 'id': fqHostId, 'kind': 'Host', 'label': 'host', 'evidence': 'observed'},
        ],
        'records': 1,
      }));
      expect(parsed.ok, isTrue);
      expect(parsed.head, fqHostId);
      expect(parsed.records, 1);
      expect(parsed.topology.nodes, hasLength(1));
      expect(parsed.timeline, hasLength(1));
      final QatCheckout bad = QatCheckout.parse('{"ok":false,"error":"unknown target"}');
      expect(bad.ok, isFalse);
      expect(bad.error, 'unknown target');
      final QatCheckout malformed = QatCheckout.parse('not-json');
      expect(malformed.ok, isFalse);
    });

    test('proof export decodes path, sha256 and verification', () {
      final QatProofExport proof = QatProofExport.parse(jsonEncode(<String, dynamic>{
        'ok': true,
        'output': 'sijill exported',
        'data': <String, dynamic>{
          'path': 'C:\\qat\\proofs\\sijill-20261220T140638Z.qat-proof',
          'sha256': fqProofSha,
          'format': 'json',
          'head': fqHeadId,
          'records': 8,
          'verified': true,
        },
      }));
      expect(proof.ok, isTrue);
      expect(proof.path, endsWith('.qat-proof'));
      expect(proof.sha256, fqProofSha);
      expect(proof.verified, isTrue);
      expect(proof.records, 8);
      expect(proof.head, fqHeadId);
      final QatProofExport failed = QatProofExport.parse('{"ok":false,"error":"proof dir denied"}');
      expect(failed.ok, isFalse);
      expect(failed.error, 'proof dir denied');
    });

    test('route, evidence and formatting helpers behave deterministically', () {
      final QatRoute cloud = QatRoute.fromJson(<String, dynamic>{'kind': 'cloud', 'mode': 'cloud', 'endpoint': 'https://example.invalid/v1', 'model': 'qat-cloud'});
      expect(cloud.isCloud, isTrue);
      expect(cloud.badge, 'CLOUD');
      expect(cloud.detail, 'qat-cloud @ https://example.invalid/v1');
      expect(qatReasonLabel('air_gap'), 'AIR GAP');
      expect(qatReasonLabel('cloud_http_error'), 'CLOUD HTTP ERROR');
      expect(qatReasonLabel('some_new_reason'), 'SOME NEW REASON');
      expect(qatEvidenceLabel('observed'), 'OBSERVED');
      expect(qatEvidenceLabel('inferred'), 'INFERRED');
      expect(qatEvidenceLabel(''), 'UNCLASSIFIED');
      expect(qatComma(128450), '128,450');
      expect(qatComma(-1234), '-1,234');
      expect(qatClockUtc('2026-12-20T14:06:38.000Z'), '14:06:38 UTC');
      expect(qatClockUtc('not-a-date'), '--:--:--');
      expect(qatBytesLabel(184320), '180.0 KB');
      expect(qatShorten('abcdefghijklmnop', 8), 'abcdefgh…');
      expect(qatShorten('abc', 8), 'abc');
      expect(qatStampFromUs(0), '—');
    });
  });
}
