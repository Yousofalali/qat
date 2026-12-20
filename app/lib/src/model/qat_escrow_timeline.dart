import 'package:qat/src/services/qat_live_events.dart';

/// Tone of one node in THE RELIEF's escrow → immunity timeline lane.
///
/// Mirrors the docs/verify.html "Escrow & immunity timeline" legend:
/// gold = sealed escrow / capsule, cyan = verified / released,
/// crimson = refused / revoked.
enum QatLaneTone { gold, cyan, crimson }

/// One node of the escrow → check → release → immunity-capsule timeline.
class QatEscrowLaneStep {
  const QatEscrowLaneStep({
    required this.lane,
    required this.tag,
    required this.tone,
    required this.detail,
    this.live = false,
  });

  /// `ESCROW`, `IMMUNITY` or `FEED` (the live-feed overlay node).
  final String lane;

  /// Short node tag: `LOCK`, `CHECK`, `RELEASE`, `CAPSULE`, `WASM`, `LIVE`.
  final String tag;

  final QatLaneTone tone;

  /// One-line evidence readout for the selected node.
  final String detail;

  /// True only for the node appended from the existing live feed.
  final bool live;
}

/// Deterministic escrow → immunity timeline for the Sijill plane in THE RELIEF.
///
/// The five base steps are **DEMO** data mirroring the
/// `docs/verify.html` "Escrow & immunity timeline" simulation: no escrow file
/// or immunity capsule is read. Immunity figures mirror the seed-42
/// `path_traversal` artifact recorded in `docs/IMMUNITY.md` (600 mutations,
/// 11 benign controls, wasm32-wasip2 guest agreement).
///
/// When the existing live feed has events, a sixth `LIVE` node is appended and
/// toned by the latest event: crimson when it blocked, gold for a proof seal,
/// cyan otherwise. That node is the only part of the lane driven by live data.
List<QatEscrowLaneStep> buildEscrowImmunityLane(List<QatLiveEvent> liveEvents) {
  final List<QatEscrowLaneStep> steps = <QatEscrowLaneStep>[
    const QatEscrowLaneStep(
      lane: 'ESCROW',
      tag: 'LOCK',
      tone: QatLaneTone.gold,
      detail: 'esc-demo-7f3a9c · token · locked',
    ),
    const QatEscrowLaneStep(
      lane: 'ESCROW',
      tag: 'CHECK',
      tone: QatLaneTone.cyan,
      detail: 'proof verified · 0 out-of-scope (recorded trace)',
    ),
    const QatEscrowLaneStep(
      lane: 'ESCROW',
      tag: 'RELEASE',
      tone: QatLaneTone.cyan,
      detail: 'release hash e8a4c61f39d2…e4f8d2b6',
    ),
    const QatEscrowLaneStep(
      lane: 'IMMUNITY',
      tag: 'CAPSULE',
      tone: QatLaneTone.gold,
      detail: 'path_traversal · seed 42 · 600 mutations · 11 benign',
    ),
    const QatEscrowLaneStep(
      lane: 'IMMUNITY',
      tag: 'WASM',
      tone: QatLaneTone.cyan,
      detail: 'WASM 600/600 blocked · 11/11 benign · host agrees',
    ),
  ];
  if (liveEvents.isNotEmpty) {
    final QatLiveEvent last = liveEvents.last;
    final QatLaneTone tone = last.blocked
        ? QatLaneTone.crimson
        : (last.seal ? QatLaneTone.gold : QatLaneTone.cyan);
    steps.add(
      QatEscrowLaneStep(
        lane: 'FEED',
        tag: 'LIVE',
        tone: tone,
        detail:
            '${liveEvents.length} event(s) · last ${last.statusLabel} · ${last.descriptor}',
        live: true,
      ),
    );
  }
  return steps;
}
