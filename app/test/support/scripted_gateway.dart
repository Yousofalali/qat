import 'dart:convert';

import 'package:qat/src/services/qat_gateway.dart';

import '../fixtures/qat_fixtures.dart';

/// Test double for the FFI seam. It scripts the same JSON envelopes the native
/// layer emits and mutates a fixture snapshot so controller refresh paths can be
/// exercised without loading RustLib.
class ScriptedQatGateway implements QatGateway {
  ScriptedQatGateway(this.state);

  Map<String, dynamic> state;
  final List<String> calls = <String>[];

  String? initError;
  String? commandError;
  bool analyzeShouldFail = false;
  bool rsiShouldFail = false;
  bool armShouldFail = false;
  bool resetShouldFail = false;
  bool exportShouldFail = false;
  bool checkoutShouldFail = false;
  bool failNextSnapshot = false;
  String snapshotErrorText = 'core link temporarily unavailable';

  int get snapshotCalls => calls.where((String call) => call == 'snapshot').length;

  @override
  Future<String> init({String? home}) async {
    calls.add('init');
    if (initError != null) {
      return jsonEncode(<String, dynamic>{'ok': false, 'error': initError});
    }
    return jsonEncode(state);
  }

  @override
  Future<String> snapshot() async {
    calls.add('snapshot');
    if (failNextSnapshot) {
      failNextSnapshot = false;
      return jsonEncode(<String, dynamic>{'ok': false, 'error': snapshotErrorText});
    }
    return jsonEncode(state);
  }

  @override
  Future<String> command(String input) async {
    calls.add('command:$input');
    if (commandError != null) {
      return jsonEncode(<String, dynamic>{'ok': false, 'input': input, 'error': commandError, 'output': commandError});
    }
    final String output;
    if (input == 'help') {
      output = 'QAT command deck\n  status\n  ledger verify\n  scope list\n  analyze <binary>\n  rsi synthesize';
    } else if (input == 'status') {
      output = 'QAT ${state['version']} · route ${state['route_mode']} · ledger ${state['stats']['records']} records · ${state['stats']['nodes']} nodes / ${state['stats']['edges']} edges · ${state['stats']['active_tokens']} active scope token(s)\nhead ${state['evidence']['head']}';
    } else if (input == 'ledger verify') {
      output = 'ledger VALID · ${state['evidence']['records']} record(s) · head ${state['evidence']['head']}';
    } else if (input == 'scope list') {
      output = 'scope issuer ${state['scope']['issuer']}\nno capability tokens · default-deny active';
    } else {
      output = 'acknowledged · $input';
    }
    return jsonEncode(<String, dynamic>{'ok': true, 'input': input, 'output': output, 'data': state});
  }

  @override
  Future<String> checkout(String target) async {
    calls.add('checkout:$target');
    if (checkoutShouldFail) {
      return jsonEncode(<String, dynamic>{'ok': false, 'error': 'checkout target rejected by the ledger'});
    }
    final List<dynamic> timeline = (state['timeline'] as List<dynamic>?) ?? <dynamic>[];
    final int index = timeline.indexWhere((dynamic entry) => (entry as Map<String, dynamic>)['id'] == target);
    if (index < 0) {
      return jsonEncode(<String, dynamic>{'ok': false, 'error': 'checkout target not found: $target'});
    }
    final Map<String, dynamic> selected = timeline[index] as Map<String, dynamic>;
    final int sequence = selected['sequence'] as int;
    final List<Map<String, dynamic>> filtered = timeline
        .where((dynamic entry) => ((entry as Map<String, dynamic>)['sequence'] as int) <= sequence)
        .map((dynamic entry) => entry as Map<String, dynamic>)
        .toList(growable: false);
    final Set<String> timelineIds = filtered.map((Map<String, dynamic> entry) => entry['id'] as String).toSet();
    final Map<String, dynamic> topology = (state['topology'] as Map<String, dynamic>?) ?? <String, dynamic>{};
    final List<Map<String, dynamic>> nodes = ((topology['nodes'] as List<dynamic>?) ?? <dynamic>[])
        .where((dynamic entry) => timelineIds.contains((entry as Map<String, dynamic>)['id']))
        .map((dynamic entry) => entry as Map<String, dynamic>)
        .toList(growable: false);
    final List<Map<String, dynamic>> edges = ((topology['edges'] as List<dynamic>?) ?? <dynamic>[])
        .where((dynamic entry) => timelineIds.contains((entry as Map<String, dynamic>)['id']))
        .map((dynamic entry) => entry as Map<String, dynamic>)
        .toList(growable: false);
    return jsonEncode(<String, dynamic>{
      'ok': true,
      'target': target,
      'head': target,
      'as_of_us': selected['created_at_us'],
      'topology': <String, dynamic>{'nodes': nodes, 'edges': edges},
      'timeline': filtered,
      'records': filtered.length,
    });
  }

  @override
  Future<String> exportProof({required String target, required String format}) async {
    calls.add('exportProof:$format');
    if (exportShouldFail) {
      return jsonEncode(<String, dynamic>{'ok': false, 'error': 'sijill export failed: proof directory is not writable'});
    }
    final bool markdown = format == 'md' || format == 'markdown';
    final String extension = markdown ? 'md' : 'qat-proof';
    final String path = 'C:\\qat\\proofs\\sijill-20261220T140638Z.$extension';
    final Map<String, dynamic> evidence = (state['evidence'] as Map<String, dynamic>?) ?? <String, dynamic>{};
    return jsonEncode(<String, dynamic>{
      'ok': true,
      'output': 'sijill exported\npath: $path\nsha256: $fqProofSha\nhead: ${evidence['head']}',
      'data': <String, dynamic>{
        'path': path,
        'sha256': fqProofSha,
        'format': format,
        'head': evidence['head'],
        'records': evidence['records'] ?? 0,
        'verified': true,
      },
    });
  }

  @override
  Future<String> analyze(String path) async {
    calls.add('analyze:$path');
    if (analyzeShouldFail || path.trim().isEmpty || path.toLowerCase().contains('missing')) {
      return jsonEncode(<String, dynamic>{'ok': false, 'error': 'binary not found: $path', 'output': 'binary not found: $path'});
    }
    state['workbench'] = qatSampleWorkbench()..['path'] = path;
    return jsonEncode(<String, dynamic>{'ok': true, 'input': 'analyze "$path"', 'output': 'analyze complete\nartifact: $path'});
  }

  @override
  Future<String> rsiSynthesize() async {
    calls.add('rsiSynthesize');
    if (rsiShouldFail) {
      return jsonEncode(<String, dynamic>{'ok': false, 'error': 'RSI engine is not connected in this build'});
    }
    state['rsi'] = qatSampleRsi();
    return jsonEncode(<String, dynamic>{'ok': true, 'output': 'synthesized pcap-triage 0.2.0 · 3/3 sandbox tests · hot-swapped'});
  }

  @override
  Future<String> armKillSwitch() async {
    calls.add('armKillSwitch');
    if (armShouldFail) {
      return jsonEncode(<String, dynamic>{'ok': false, 'error': 'kill-switch hook wiring is pending the qat-hud engine'});
    }
    final Map<String, dynamic> kill = Map<String, dynamic>.from((state['kill_switch'] as Map<String, dynamic>?) ?? <String, dynamic>{});
    final int generation = ((kill['generation'] as int?) ?? 0) + 1;
    state['kill_switch'] = <String, dynamic>{'armed': true, 'generation': generation, 'triggered': false};
    return jsonEncode(<String, dynamic>{'ok': true, 'armed': true, 'generation': generation, 'triggered': false});
  }

  @override
  Future<String> resetKillSwitch() async {
    calls.add('resetKillSwitch');
    if (resetShouldFail) {
      return jsonEncode(<String, dynamic>{'ok': false, 'error': 'kill-switch reset was rejected'});
    }
    state['kill_switch'] = <String, dynamic>{'armed': true, 'generation': 0, 'triggered': false};
    return jsonEncode(<String, dynamic>{'ok': true, 'armed': true, 'generation': 0});
  }
}
