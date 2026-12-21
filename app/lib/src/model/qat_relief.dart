import 'dart:math' as math;

import 'package:flutter/painting.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/services/qat_live_events.dart';

/// Tone classes for the schematic subsea → kernel execution routes.
enum QatReliefTone { cyan, crimson, platinum, sand }

const String reliefCaption = 'STYLISED RELIEF · SCHEMATIC ROUTES';

class QatReliefNodeSeed {
  const QatReliefNodeSeed({required this.node, required this.u, required this.v, required this.lift});

  final QatNode node;
  final double u;
  final double v;
  final double lift;
}

class QatReliefStrandSeed {
  const QatReliefStrandSeed({
    required this.id,
    required this.fromKey,
    required this.toKey,
    required this.recordId,
    required this.tone,
    this.label = '',
    this.event = false,
    this.subsea = false,
    this.intrusion = false,
    this.width = 1.25,
    this.bend = 0.12,
    this.arc = 0.018,
  });

  final String id;
  final String fromKey;
  final String toKey;
  final String recordId;
  final QatReliefTone tone;
  final String label;
  final bool event;
  final bool subsea;
  final bool intrusion;
  final double width;
  final double bend;
  final double arc;
}

/// A derived, read-only projection of the current FFI snapshot into the Relief
/// vocabulary: terrain state, station anchors, and evidence strands. No value
/// here is invented; every strand points at a ledger record or an event-derived
/// execution path.
class QatReliefData {
  const QatReliefData({
    required this.hasData,
    required this.empty,
    required this.verified,
    required this.integrityInvalid,
    required this.alert,
    required this.replay,
    required this.degraded,
    required this.proofVerified,
    required this.killTriggered,
    required this.records,
    required this.observed,
    required this.inferred,
    required this.activeScope,
    required this.eventsPerMinute,
    required this.energy,
    required this.routeBadge,
    required this.head,
    required this.proofSha,
    required this.proofHead,
    required this.alertLine,
    required this.nodes,
    required this.strands,
    required this.frameRecords,
    required this.recordsById,
    required this.tools,
    required this.peers,
    required this.workbench,
    required this.alertRecords,
    required this.liveEvents,
    required this.liveBlocked,
    required this.liveProof,
  });

  final bool hasData;
  final bool empty;
  final bool verified;
  final bool integrityInvalid;
  final bool alert;
  final bool replay;
  final bool degraded;
  final bool proofVerified;
  final bool killTriggered;
  final int records;
  final int observed;
  final int inferred;
  final int activeScope;
  final int eventsPerMinute;
  final double energy;
  final String routeBadge;
  final String head;
  final String proofSha;
  final String proofHead;
  final String alertLine;
  final List<QatReliefNodeSeed> nodes;
  final List<QatReliefStrandSeed> strands;
  final List<QatTimelineRecord> frameRecords;
  final Map<String, QatTimelineRecord> recordsById;
  final List<QatTool> tools;
  final List<QatMeshPeer> peers;
  final QatWorkbench? workbench;
  final List<QatTimelineRecord> alertRecords;

  /// Recent local live-feed events (oldest → newest). Empty unless a live
  /// source is wired (see `QatLiveEventSource`); the ledger stays the source
  /// of truth for records, heads and chain verification.
  final List<QatLiveEvent> liveEvents;

  /// The newest live event is a block/denial (crimson alert + filaments).
  final bool liveBlocked;

  /// The newest live event is a non-blocked `proof` line in the unsigned
  /// local JSONL feed. This never raises the PROOF VERIFIED seal: that seal
  /// is set only after this HUD session exports a proof the core reports as
  /// verified.
  final bool liveProof;

  QatLiveEvent? get liveLatest => liveEvents.isEmpty ? null : liveEvents.last;

  QatTimelineRecord? recordById(String? id) => id == null ? null : recordsById[id];

  QatReliefNodeSeed? nodeSeedById(String? id) {
    if (id == null) return null;
    for (final QatReliefNodeSeed seed in nodes) {
      if (seed.node.id == id) return seed;
    }
    return null;
  }

  String nodeGloss(QatReliefNodeSeed seed) {
    final QatNode node = seed.node;
    return '#${node.sequence.toString().padLeft(3, '0')} · ${node.kindLabel} · ${node.evidenceLabel} · ${node.title} · ${node.handle}';
  }

  String strandGloss(QatReliefStrandSeed seed) {
    final QatTimelineRecord? record = recordById(seed.recordId);
    if (seed.subsea) {
      return 'SUBSEA FIBER · SCHEMATIC ROUTE${record == null ? '' : ' · #${record.sequence.toString().padLeft(3, '0')} ${record.evidenceLabel}'}';
    }
    if (seed.event) {
      return '${seed.label}${record == null ? '' : ' · #${record.sequence.toString().padLeft(3, '0')} · ${record.evidenceLabel} · ${record.handle}'}';
    }
    if (record != null) {
      return '#${record.sequence.toString().padLeft(3, '0')} · ${record.typeLabel} · ${record.evidenceLabel} · ${record.label} · ${record.handle}';
    }
    return seed.label;
  }

  static QatReliefData derive({
    required QatSnapshot? snapshot,
    required QatTopology topology,
    required List<QatTimelineRecord> frameRecords,
    required int displayedRecords,
    required bool replay,
    required String syncError,
    required QatProofExport? lastProof,
    List<QatLiveEvent> liveEvents = const <QatLiveEvent>[],
  }) {
    final QatLiveEvent? liveLatest = liveEvents.isEmpty ? null : liveEvents.last;
    final bool liveBlocked = liveLatest?.blocked ?? false;
    final bool liveProof = liveLatest?.seal ?? false;
    final QatEvidence evidence = snapshot?.evidence ?? const QatEvidence();
    final bool verified = evidence.verified;
    final bool degraded = syncError.isNotEmpty;
    final bool hasData = frameRecords.isNotEmpty || topology.nodes.isNotEmpty || evidence.head.isNotEmpty;
    final bool empty = !hasData;
    final bool killTriggered = snapshot?.killSwitch.triggered ?? false;
    final List<QatEvent> events = snapshot?.events ?? const <QatEvent>[];
    final List<QatTrap> traps = snapshot?.traps ?? const <QatTrap>[];

    bool denied = false;
    String deniedSource = '';
    for (final QatTrap trap in traps) {
      final String verdict = trap.verdict.toLowerCase();
      if (verdict.contains('den') || verdict.contains('block') || verdict.contains('tamper') || verdict.contains('intrus')) {
        denied = true;
        deniedSource = trap.headline;
        break;
      }
    }
    for (final QatEvent event in events) {
      final String topic = event.topic.toLowerCase();
      final bool ok = event.payload['ok'] is bool ? event.payload['ok'] as bool : true;
      if (topic.contains('denied') || topic.contains('blocked') || topic.contains('intrusion') || (topic.contains('killswitch') && !ok)) {
        denied = true;
        deniedSource = event.topic;
        break;
      }
    }
    final bool integrityInvalid = hasData && !evidence.verified;
    // A live block is shown even when the ledger is empty: the feed is an
    // independent local input, so the HUD never hides a current refusal.
    final bool alert = (hasData && (integrityInvalid || killTriggered || denied)) || liveBlocked;
    final String alertLine;
    if (integrityInvalid) {
      final String issue = evidence.issues.isNotEmpty ? evidence.issues.first : 'CHAIN VERIFICATION FAILED';
      alertLine = 'INVALID · $issue';
    } else if (killTriggered) {
      alertLine = 'KILL SWITCH TRIGGERED · HUD ANALYSIS AND SYNTHESIS GATED';
    } else if (liveBlocked) {
      final String descriptor = liveLatest!.descriptor.toUpperCase();
      final String verdict = liveLatest.verdict.isEmpty ? 'BLOCKED' : liveLatest.verdict.toUpperCase();
      alertLine = 'LIVE BLOCK · $descriptor · $verdict';
    } else if (denied) {
      alertLine = 'INTRUSION / RING-0 BLOCK${deniedSource.isEmpty ? '' : ' · $deniedSource'}';
    } else {
      alertLine = '';
    }

    final int observed;
    final int inferred;
    if (frameRecords.isNotEmpty) {
      observed = frameRecords.where((QatTimelineRecord record) => record.isObserved).length;
      inferred = frameRecords.length - observed;
    } else {
      observed = snapshot?.observedCount ?? 0;
      inferred = snapshot?.inferredCount ?? 0;
    }

    int recentEvents = 0;
    final int generatedAt = snapshot?.generatedAtUs ?? 0;
    if (generatedAt > 0) {
      for (final QatEvent event in events) {
        final int age = generatedAt - event.timestampUs;
        if (age >= -2000000 && age <= 60000000) recentEvents++;
      }
    } else {
      recentEvents = events.length;
    }
    final double energy = hasData ? (recentEvents / 8.0).clamp(0.0, 1.0).toDouble() : 0.0;
    // The unsigned local JSONL feed is operator-supplied input. A `proof`
    // line in that file must never raise PROOF VERIFIED.
    final bool manualProof = lastProof != null && lastProof.ok && lastProof.verified;
    final bool proofVerified = manualProof;
    final String proofSha = manualProof ? lastProof.sha256 : '';
    final String proofHead = manualProof ? lastProof.head : '';

    final Map<String, QatTimelineRecord> recordsById = <String, QatTimelineRecord>{
      for (final QatTimelineRecord record in [...frameRecords, ...snapshot?.timeline ?? const <QatTimelineRecord>[]])
        if (record.id.isNotEmpty) record.id: record,
    };

    // Stations: each ledger node becomes an elevated junction along the route
    // from the Jordan landing station toward the highland kernel ridge.
    final List<QatReliefNodeSeed> nodes = <QatReliefNodeSeed>[];
    final int totalNodes = topology.nodes.length;
    for (int index = 0; index < totalNodes; index++) {
      final QatNode node = topology.nodes[index];
      final double t = totalNodes == 1 ? 0.5 : (index + 1) / (totalNodes + 1);
      final int hash = _hash(node.id);
      final double jx = ((hash & 0xff) / 255.0 - 0.5) * 0.11;
      final double jy = (((hash >> 8) & 0xff) / 255.0 - 0.5) * 0.08;
      double u = _lerp(0.44, 0.85, t) + jx;
      double v = _lerp(0.36, 0.82, t) + jy;
      final String kind = node.kind.toLowerCase();
      if (kind.contains('decoy') || kind.contains('trap')) {
        u -= 0.08;
        v -= 0.06;
      } else if (kind.contains('host')) {
        u -= 0.03;
        v -= 0.02;
      } else if (kind.contains('syscall') || kind.contains('patch') || kind.contains('skill')) {
        u += 0.04;
        v += 0.04;
      }
      nodes.add(QatReliefNodeSeed(
        node: node,
        u: u.clamp(0.37, 0.92).toDouble(),
        v: v.clamp(0.3, 0.89).toDouble(),
        lift: 0.16 + 0.1 * t + (((hash >> 16) & 0xff) / 255.0 - 0.5) * 0.05,
      ));
    }

    final List<QatReliefStrandSeed> strands = <QatReliefStrandSeed>[];
    final Set<String> nodeKeys = nodes.map((QatReliefNodeSeed seed) => seed.node.id).toSet();
    final QatReliefTone trunkTone = integrityInvalid || killTriggered || liveBlocked
        ? QatReliefTone.crimson
        : (degraded ? QatReliefTone.platinum : QatReliefTone.cyan);
    final String firstRecordId = frameRecords.isNotEmpty ? frameRecords.first.id : '';

    if (hasData) {
      strands.add(QatReliefStrandSeed(
        id: 'subsea-trunk',
        fromKey: '@offshore',
        toKey: '@landing',
        recordId: firstRecordId,
        tone: trunkTone,
        subsea: true,
        width: 1.8,
        bend: 0.05,
        arc: 0.003,
      ));

      final List<QatEdge> edges = topology.edges.where((QatEdge edge) => nodeKeys.contains(edge.from) && nodeKeys.contains(edge.to)).toList(growable: false);
      final Set<String> hasIncoming = <String>{};
      final Set<String> hasOutgoing = <String>{};
      if (nodes.isNotEmpty) {
        if (edges.isNotEmpty) {
          for (int index = 0; index < edges.length; index++) {
            final QatEdge edge = edges[index];
            final QatReliefTone tone = edge.isInferred ? QatReliefTone.crimson : QatReliefTone.platinum;
            hasIncoming.add(edge.to);
            hasOutgoing.add(edge.from);
            final int hash = _hash(edge.id);
            strands.add(QatReliefStrandSeed(
              id: 'edge-${edge.id}',
              fromKey: edge.from,
              toKey: edge.to,
              recordId: edge.id,
              tone: tone,
              width: 1.35,
              bend: (((hash & 0xff) / 255.0) - 0.5) * 0.16,
              arc: 0.009 + ((hash >> 8) & 0xff) / 255.0 * 0.014,
            ));
          }
          for (final QatReliefNodeSeed seed in nodes) {
            if (!hasIncoming.contains(seed.node.id)) {
              final String tone = seed.node.isInferred ? 'crimson' : 'landing';
              strands.add(QatReliefStrandSeed(
                id: 'landing-${seed.node.id}',
                fromKey: '@landing',
                toKey: seed.node.id,
                recordId: seed.node.id,
                tone: tone == 'crimson' ? QatReliefTone.crimson : (verified ? QatReliefTone.cyan : QatReliefTone.platinum),
                width: 1.15,
                bend: 0.08,
                arc: 0.01,
              ));
            }
            if (!hasOutgoing.contains(seed.node.id)) {
              strands.add(QatReliefStrandSeed(
                id: 'kernel-${seed.node.id}',
                fromKey: seed.node.id,
                toKey: '@kernel',
                recordId: seed.node.id,
                tone: integrityInvalid ? QatReliefTone.crimson : QatReliefTone.cyan,
                width: 1.15,
                bend: -0.08,
                arc: 0.02,
              ));
            }
          }
        } else {
          String previousKey = '@landing';
          String previousRecord = firstRecordId;
          for (int index = 0; index < nodes.length; index++) {
            final QatReliefNodeSeed seed = nodes[index];
            strands.add(QatReliefStrandSeed(
              id: 'exec-${seed.node.id}',
              fromKey: previousKey,
              toKey: seed.node.id,
              recordId: seed.node.id,
              tone: seed.node.isInferred ? QatReliefTone.crimson : (index == 0 ? QatReliefTone.cyan : QatReliefTone.platinum),
              width: 1.3,
              bend: index.isEven ? 0.09 : -0.08,
              arc: 0.012 + index * 0.003,
            ));
            previousKey = seed.node.id;
            previousRecord = seed.node.id;
          }
          strands.add(QatReliefStrandSeed(
            id: 'kernel-exec',
            fromKey: previousKey,
            toKey: '@kernel',
            recordId: previousRecord,
            tone: integrityInvalid ? QatReliefTone.crimson : QatReliefTone.cyan,
            width: 1.25,
            bend: -0.12,
            arc: 0.022,
          ));
        }
      }

      // Event-derived execution threads from the landing station into the ridge.
      final int eventThreads = math.min(events.length, 4);
      for (int index = 0; index < eventThreads; index++) {
        final QatEvent event = events[index];
        final bool ok = event.payload['ok'] is bool ? event.payload['ok'] as bool : true;
        final String topic = event.topic.toLowerCase();
        final bool ember = !ok || topic.contains('denied') || topic.contains('block') || topic.contains('triggered') || topic.contains('error');
        final QatTimelineRecord? record = frameRecords.isNotEmpty ? frameRecords[(index * 3 + 1) % frameRecords.length] : null;
        strands.add(QatReliefStrandSeed(
          id: 'event-$index',
          fromKey: '@landing',
          toKey: '@kernel',
          recordId: record?.id ?? firstRecordId,
          tone: ember ? QatReliefTone.crimson : (verified ? QatReliefTone.cyan : QatReliefTone.platinum),
          label: 'EVENT · ${event.topic}',
          event: true,
          width: 0.95,
          bend: index.isEven ? 0.14 : -0.12 + index * 0.02,
          arc: 0.02 + index * 0.009,
        ));
      }

      // The execution story is still present when no events have arrived yet.
      if (events.isEmpty && liveEvents.isEmpty && frameRecords.isNotEmpty) {
        final int telemetryThreads = math.min(frameRecords.length, 3);
        for (int index = 0; index < telemetryThreads; index++) {
          final QatTimelineRecord record = frameRecords[index];
          strands.add(QatReliefStrandSeed(
            id: 'telemetry-$index',
            fromKey: '@landing',
            toKey: '@kernel',
            recordId: record.id,
            tone: record.isObserved ? QatReliefTone.cyan : QatReliefTone.crimson,
            label: 'TELEMETRY · ${record.typeLabel}',
            event: true,
            width: 0.95,
            bend: index.isEven ? 0.11 : -0.1,
            arc: 0.018 + index * 0.008,
          ));
        }
      }

      if ((integrityInvalid || denied || killTriggered) && frameRecords.isNotEmpty) {
        strands.add(QatReliefStrandSeed(
          id: 'intrusion-route',
          fromKey: '@offshore',
          toKey: '@kernel',
          recordId: frameRecords.first.id,
          tone: QatReliefTone.crimson,
          label: 'INTRUSION · RING-0 BLOCK',
          intrusion: true,
          width: 1.55,
          bend: -0.12,
          arc: 0.024,
        ));
      }

      // Live feed filaments: allowed → cyan, blocked → crimson, proof → cyan
      // (the proof seal itself is raised through proofVerified/proofSha).
      if (liveEvents.isNotEmpty) {
        final List<QatLiveEvent> recent =
            liveEvents.length > 4 ? liveEvents.sublist(liveEvents.length - 4) : liveEvents;
        for (int index = 0; index < recent.length; index++) {
          final QatLiveEvent event = recent[index];
          final QatReliefTone tone = event.blocked
              ? QatReliefTone.crimson
              : ((event.allowed || event.seal) ? QatReliefTone.cyan : QatReliefTone.platinum);
          final QatTimelineRecord? record =
              frameRecords.isNotEmpty ? frameRecords[(index * 3 + 1) % frameRecords.length] : null;
          strands.add(QatReliefStrandSeed(
            id: 'live-${event.sequence}',
            fromKey: '@landing',
            toKey: '@kernel',
            recordId: record?.id ?? firstRecordId,
            tone: tone,
            label: 'LIVE · ${event.kindLabel}${event.verdict.isEmpty ? '' : ' · ${event.verdict.toUpperCase()}'}${event.subject.isEmpty ? '' : ' · ${event.subject.toUpperCase()}'}',
            event: true,
            width: event.blocked ? 1.4 : 1.15,
            bend: index.isEven ? 0.19 : -0.17 + index * 0.02,
            arc: 0.028 + index * 0.007,
          ));
        }
      }

      if (liveBlocked) {
        final String descriptor = liveLatest!.descriptor.toUpperCase();
        strands.add(QatReliefStrandSeed(
          id: 'live-block-route',
          fromKey: '@offshore',
          toKey: '@kernel',
          recordId: firstRecordId,
          tone: QatReliefTone.crimson,
          label: 'LIVE BLOCK · $descriptor',
          intrusion: true,
          width: 1.7,
          bend: 0.16,
          arc: 0.03,
        ));
      }
    }

    return QatReliefData(
      hasData: hasData,
      empty: empty,
      verified: evidence.verified,
      integrityInvalid: integrityInvalid,
      alert: alert,
      replay: replay,
      degraded: syncError.isNotEmpty,
      proofVerified: proofVerified,
      killTriggered: killTriggered,
      records: displayedRecords > 0 ? displayedRecords : frameRecords.length,
      observed: observed,
      inferred: inferred,
      activeScope: snapshot?.activeScopeCount ?? 0,
      eventsPerMinute: recentEvents,
      energy: energy,
      routeBadge: snapshot?.route.badge ?? 'UNKNOWN',
      head: evidence.head,
      proofSha: proofSha,
      proofHead: proofHead,
      alertLine: alertLine,
      nodes: nodes,
      strands: strands,
      frameRecords: frameRecords,
      recordsById: recordsById,
      tools: snapshot?.rsi.tools ?? const <QatTool>[],
      peers: snapshot?.mesh.peers ?? const <QatMeshPeer>[],
      workbench: snapshot?.workbench,
      alertRecords: alert ? (frameRecords.isNotEmpty ? frameRecords.sublist(math.max(0, frameRecords.length - 3)) : const <QatTimelineRecord>[]) : const <QatTimelineRecord>[],
      liveEvents: List<QatLiveEvent>.unmodifiable(liveEvents),
      liveBlocked: liveBlocked,
      liveProof: liveProof,
    );
  }
}

/// Projection of the stylised Jordan / Wadi Rum / Petra terrain into the void.
/// The geography is schematic; it is not survey or live-cable data.
class QatReliefProjection {
  QatReliefProjection(this.size)
      : scale = (math.min(size.width / 1440.0, size.height / 900.0)).clamp(0.6, 3.0).toDouble();

  final Size size;
  final double scale;

  double get planeWidth => size.width * 0.92;
  double get depthSpan => size.height * 0.43;
  double get baseY => size.height * 0.72;
  double get elevationScale => size.height * 0.36;

  static double _hash2(double x, double y) {
    final double dot = x * 127.1 + y * 311.7;
    return (math.sin(dot) * 43758.5453123) % 1.0 < 0 ? 0 : (math.sin(dot) * 43758.5453123) % 1.0;
  }

  static double _noise(double x, double y) {
    final double ix = x.floorToDouble();
    final double iy = y.floorToDouble();
    final double fx = x - ix;
    final double fy = y - iy;
    final double ux = fx * fx * (3 - 2 * fx);
    final double uy = fy * fy * (3 - 2 * fy);
    final double a = _hash2(ix, iy);
    final double b = _hash2(ix + 1, iy);
    final double c = _hash2(ix, iy + 1);
    final double d = _hash2(ix + 1, iy + 1);
    return _lerp(_lerp(a, b, ux), _lerp(c, d, ux), uy);
  }

  static double _fbm(double x, double y) {
    double value = 0;
    double amplitude = 0.5;
    for (int octave = 0; octave < 4; octave++) {
      value += amplitude * _noise(x, y);
      x = x * 2.03 + 13.7;
      y = y * 2.01 + 7.1;
      amplitude *= 0.5;
    }
    return value;
  }

  /// Schematic coastline: water occupies the south-west wedge (Jordanian coast).
  double coastU(double v) {
    final double t = ((v - 0.02) / 0.56).clamp(0.0, 1.0);
    final double taper = 0.43 * math.pow(1 - t, 0.9);
    final double bay = 0.055 * math.exp(-math.pow((v - 0.278) / 0.085, 2));
    final double wiggle = 0.018 * math.sin(v * 27.0) * t * (1 - t) * 4;
    return (taper + bay + wiggle).clamp(0.0, 0.55).toDouble();
  }

  bool isWater(double u, double v) {
    if (v > 0.58) return false;
    final double warped = u + 0.009 * math.sin(v * 34.0) + 0.006 * _noise(u * 16, v * 22);
    return warped < coastU(v);
  }

  /// Stylised elevation: coastal plain rising to the Petra massif and the
  /// eastern highlands, with a canyon notch cut through the massif.
  double terrainHeight(double u, double v) {
    if (isWater(u, v)) return 0.0;
    final double c = coastU(v);
    final double inland = ((u - c) / 0.34).clamp(0.0, 1.0);
    final double rise = inland * inland * (3 - 2 * inland);
    double h = 0.035 + rise * (0.13 + 0.21 * v);
    final double ridges = _fbm(u * 4.6 + 1.7, v * 5.2 + 2.3);
    final double detail = _fbm(u * 11.0 + 5.1, v * 12.0 + 0.7);
    h += (ridges - 0.35) * 0.42 * (0.25 + 0.75 * rise);
    h += detail * 0.11 * rise;
    // Jabal al-Mubarak / Petra massif.
    final double petra = math.exp(-(math.pow((u - 0.655) / 0.17, 2) + math.pow((v - 0.77) / 0.14, 2)));
    h += 0.5 * petra;
    // The Siq-like canyon slicing the massif.
    final double canyon = math.exp(-math.pow((u - 0.675 + 0.04 * math.sin(v * 24.0)) / 0.032, 2)) *
        math.exp(-math.pow((v - 0.74) / 0.22, 2));
    h -= 0.26 * canyon;
    // Wadi Rum / eastern sandstone highlands.
    final double east = math.exp(-(math.pow((u - 0.87) / 0.14, 2) + math.pow((v - 0.55) / 0.16, 2)));
    h += 0.28 * east * (0.55 + 0.45 * _fbm(u * 8 + 3, v * 8 + 9));
    // Jordan coastal plain stays low and warm.
    final double coastalPlain = math.exp(-(math.pow((u - 0.37) / 0.13, 2) + math.pow((v - 0.31) / 0.12, 2)));
    h *= 1 - 0.42 * coastalPlain;
    return h.clamp(0.015, 1.2).toDouble();
  }

  Offset project(double u, double v, [double lift = 0]) {
    final double perspective = 0.78 + 0.30 * v;
    final double h = terrainHeight(u, v) * elevationScale * perspective + lift * elevationScale * perspective;
    final double x = size.width * 0.5 + (u - 0.5) * planeWidth * perspective + (v - 0.5) * size.width * 0.05;
    final double y = baseY - (v - 0.44) * depthSpan - h;
    return Offset(x, y);
  }
}

class QatReliefStrandPath {
  const QatReliefStrandPath({required this.seed, required this.points});

  final QatReliefStrandSeed seed;
  final List<Offset> points;
}

class QatReliefHit {
  const QatReliefHit({required this.recordId, required this.gloss, required this.position, this.nodeId});

  final String recordId;
  final String gloss;
  final Offset position;
  final String? nodeId;
}

/// Screen-space scene used for both paint and hit testing, so what is clicked
/// is exactly what was painted.
class QatReliefScene {
  QatReliefScene._({
    required this.data,
    required this.size,
    required this.projection,
    required this.offshore,
    required this.landing,
    required this.kernel,
    required this.nodeAnchors,
    required this.strands,
  });

  final QatReliefData data;
  final Size size;
  final QatReliefProjection projection;
  final Offset offshore;
  final Offset landing;
  final Offset kernel;
  final Map<String, Offset> nodeAnchors;
  final List<QatReliefStrandPath> strands;

  static const double _offshoreU = 0.035;
  static const double _offshoreV = 0.075;
  static const double _landingU = 0.315;
  static const double _landingV = 0.278;
  static const double _kernelU = 0.925;
  static const double _kernelV = 0.865;

  static QatReliefScene compute(QatReliefData data, Size size) {
    final QatReliefProjection projection = QatReliefProjection(size);
    final Offset offshore = projection.project(_offshoreU, _offshoreV, 0.01);
    final Offset landing = projection.project(_landingU, _landingV, 0.035);
    final Offset kernel = projection.project(_kernelU, _kernelV, 0.24);
    final Map<String, Offset> anchors = <String, Offset>{
      for (final QatReliefNodeSeed seed in data.nodes) seed.node.id: projection.project(seed.u, seed.v, seed.lift),
    };
    Offset resolve(String key) {
      switch (key) {
        case '@offshore':
          return offshore;
        case '@landing':
          return landing;
        case '@kernel':
          return kernel;
        default:
          return anchors[key] ?? landing;
      }
    }

    final List<QatReliefStrandPath> strands = <QatReliefStrandPath>[];
    for (final QatReliefStrandSeed seed in data.strands) {
      final Offset a = resolve(seed.fromKey);
      final Offset b = resolve(seed.toKey);
      final Offset dir = b - a;
      final double length = math.max(1.0, dir.distance);
      final Offset perp = Offset(-dir.dy, dir.dx) / length;
      final Offset c1 = Offset.lerp(a, b, 0.32)! + perp * (length * seed.bend) - Offset(0, size.height * seed.arc * 0.55);
      final Offset c2 = Offset.lerp(a, b, 0.68)! + perp * (length * seed.bend * 0.55) - Offset(0, size.height * seed.arc);
      final List<Offset> points = <Offset>[];
      for (int index = 0; index <= 34; index++) {
        points.add(_cubic(a, c1, c2, b, index / 34));
      }
      strands.add(QatReliefStrandPath(seed: seed, points: points));
    }
    return QatReliefScene._(
      data: data,
      size: size,
      projection: projection,
      offshore: offshore,
      landing: landing,
      kernel: kernel,
      nodeAnchors: anchors,
      strands: strands,
    );
  }

  static Offset _cubic(Offset a, Offset b, Offset c, Offset d, double t) {
    final double u = 1 - t;
    return a * (u * u * u) + b * (3 * u * u * t) + c * (3 * u * t * t) + d * (t * t * t);
  }

  QatReliefHit? hitTest(Offset point) {
    final double s = projection.scale;
    QatReliefNodeSeed? bestNode;
    double bestNodeDistance = 26 * s;
    for (final QatReliefNodeSeed seed in data.nodes) {
      final Offset? anchor = nodeAnchors[seed.node.id];
      if (anchor == null) continue;
      final double distance = (point - anchor).distance;
      if (distance < bestNodeDistance && data.recordById(seed.node.id) != null) {
        bestNode = seed;
        bestNodeDistance = distance;
      }
    }
    if (bestNode != null) {
      final Offset anchor = nodeAnchors[bestNode.node.id]!;
      return QatReliefHit(
        recordId: bestNode.node.id,
        nodeId: bestNode.node.id,
        gloss: data.nodeGloss(bestNode),
        position: anchor,
      );
    }
    QatReliefStrandPath? bestStrand;
    double bestDistance = 10 * s;
    for (final QatReliefStrandPath path in strands) {
      if (path.seed.recordId.isEmpty || data.recordById(path.seed.recordId) == null) continue;
      for (int index = 0; index < path.points.length - 1; index++) {
        final double distance = _distanceToSegment(point, path.points[index], path.points[index + 1]);
        if (distance < bestDistance) {
          bestDistance = distance;
          bestStrand = path;
        }
      }
    }
    if (bestStrand != null) {
      Offset nearest = bestStrand.points.first;
      double nearestDistance = double.infinity;
      for (final Offset candidate in bestStrand.points) {
        final double distance = (point - candidate).distance;
        if (distance < nearestDistance) {
          nearestDistance = distance;
          nearest = candidate;
        }
      }
      return QatReliefHit(
        recordId: bestStrand.seed.recordId,
        gloss: data.strandGloss(bestStrand.seed),
        position: nearest,
      );
    }
    return null;
  }

  static double _distanceToSegment(Offset p, Offset a, Offset b) {
    final Offset ab = b - a;
    final double lengthSquared = ab.dx * ab.dx + ab.dy * ab.dy;
    if (lengthSquared <= 0.0001) return (p - a).distance;
    final double t = (((p.dx - a.dx) * ab.dx + (p.dy - a.dy) * ab.dy) / lengthSquared).clamp(0.0, 1.0);
    return (p - (a + ab * t)).distance;
  }
}

double _lerp(double a, double b, double t) => a + (b - a) * t;

int _hash(String value) {
  int hash = 0x811c9dc5;
  for (final int unit in value.codeUnits) {
    hash ^= unit;
    hash = (hash * 0x01000193) & 0x7fffffff;
  }
  return hash & 0x7fffffff;
}
