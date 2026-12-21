import 'dart:async';
import 'dart:math' as math;
import 'dart:ui' as ui;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/gestures.dart';
import 'package:qat/src/model/qat_diff.dart';
import 'package:qat/src/model/qat_escrow_timeline.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/model/qat_relief.dart';
import 'package:qat/src/services/qat_window.dart';
import 'package:qat/src/services/qat_live_events.dart';
import 'package:qat/src/state/qat_controller.dart';
import 'package:qat/src/theme/qat_tokens.dart';
import 'package:qat/src/widgets/hud_code.dart';
import 'package:qat/src/widgets/relief_painters.dart';
import 'package:qat/src/widgets/spatial_deck.dart';

double _uiScale(Size size) => math
    .min(size.width / 1440.0, size.height / 900.0)
    .clamp(0.6, 3.0)
    .toDouble();

class CoreView extends StatefulWidget {
  const CoreView({
    super.key,
    required this.controller,
    this.motion = true,
    this.motionPaused = false,
    this.selectedRecordId,
    this.onSelectRecord,
    required this.onNavigate,
    required this.onOpenPalette,
    required this.onOpenShortcuts,
    required this.onToggleMotion,
    required this.onVerifyAndSeal,
    required this.onReplaySelected,
    required this.onFocusCommandLine,
  });

  final QatController controller;
  final bool motion;
  final bool motionPaused;
  final String? selectedRecordId;
  final ValueChanged<String>? onSelectRecord;
  final ValueChanged<int> onNavigate;
  final VoidCallback onOpenPalette;
  final VoidCallback onOpenShortcuts;
  final VoidCallback onToggleMotion;
  final VoidCallback onVerifyAndSeal;
  final VoidCallback onReplaySelected;
  final VoidCallback onFocusCommandLine;

  @override
  State<CoreView> createState() => CoreViewState();
}

class CoreViewState extends State<CoreView>
    with SingleTickerProviderStateMixin {
  late final AnimationController _pulse;
  final ValueNotifier<Offset> _parallax = ValueNotifier<Offset>(Offset.zero);
  Size _size = Size.zero;
  QatReliefScene? _scene;

  String? _hoverRecordId;
  String? _hoverGloss;
  Offset? _hoverPosition;

  bool _leftPinned = false;
  bool _rightPinned = false;
  bool _leftHover = false;
  bool _rightHover = false;
  bool _ticksVisible = false;
  DateTime _lastWheel = DateTime.fromMillisecondsSinceEpoch(0);

  bool get _hasAnimatedData {
    final QatController c = widget.controller;
    return c.snapshot != null &&
        (c.snapshot!.stats.records > 0 ||
            c.snapshot!.topology.nodes.isNotEmpty ||
            c.displayedTimeline.isNotEmpty ||
            c.lastProof != null);
  }

  bool get _wantsTicker => widget.motion && _hasAnimatedData;

  @override
  void initState() {
    super.initState();
    _pulse = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 26),
    );
    _scheduleTicker();
  }

  @override
  void didUpdateWidget(covariant CoreView oldWidget) {
    super.didUpdateWidget(oldWidget);
    _scheduleTicker();
  }

  @override
  void dispose() {
    _pulse.dispose();
    _parallax.dispose();
    super.dispose();
  }

  void _scheduleTicker() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      final bool wants = _wantsTicker;
      if (wants && !_pulse.isAnimating) {
        _pulse.repeat();
      } else if (!wants && _pulse.isAnimating) {
        _pulse.stop();
      }
    });
  }

  // Keyboard plane toggles (called by the shell's global shortcuts).
  void toggleCDiffPlane() {
    setState(() {
      _leftPinned = !_leftPinned;
      _leftHover = _leftPinned;
      if (_leftPinned) {
        _rightPinned = false;
        _rightHover = false;
      }
    });
  }

  void toggleSijillPlane() {
    setState(() {
      _rightPinned = !_rightPinned;
      _rightHover = _rightPinned;
      if (_rightPinned) {
        _leftPinned = false;
        _leftHover = false;
      }
    });
  }

  bool closeAnyPlane() {
    if (!(_leftPinned || _leftHover || _rightPinned || _rightHover)) {
      return false;
    }
    setState(() {
      _leftPinned = false;
      _leftHover = false;
      _rightPinned = false;
      _rightHover = false;
    });
    return true;
  }

  void _closeLeft() {
    setState(() {
      _leftPinned = false;
      _leftHover = false;
    });
  }

  void _closeRight() {
    setState(() {
      _rightPinned = false;
      _rightHover = false;
    });
  }

  void _handleHover(PointerHoverEvent event) {
    final Size size = _size;
    if (size.isEmpty) return;
    final double s = _uiScale(size);
    final Offset p = event.localPosition;
    final QatReliefHit? hit = _scene?.hitTest(p - _parallax.value);
    bool changed = false;
    if (hit?.recordId != _hoverRecordId || hit?.gloss != _hoverGloss) {
      _hoverRecordId = hit?.recordId;
      _hoverGloss = hit?.gloss;
      _hoverPosition = hit?.position;
      changed = true;
    }
    final double planeW = math.min(360 * s, size.width * 0.29);
    final bool leftNow =
        _leftPinned ||
        p.dx <= 26 * s ||
        (_leftHover && p.dx <= planeW + 34 * s);
    final bool rightNow =
        _rightPinned ||
        p.dx >= size.width - 26 * s ||
        (_rightHover && p.dx >= size.width - planeW - 34 * s);
    final bool ticksNow =
        p.dy <= 86 * s && p.dx > size.width * 0.27 && p.dx < size.width * 0.73;
    if (leftNow != _leftHover ||
        rightNow != _rightHover ||
        ticksNow != _ticksVisible) {
      _leftHover = leftNow;
      _rightHover = rightNow;
      _ticksVisible = ticksNow;
      changed = true;
    }
    if (widget.motion) {
      final double nx = ((p.dx / size.width) - 0.5).clamp(-0.5, 0.5) * 2;
      final double ny = ((p.dy / size.height) - 0.5).clamp(-0.5, 0.5) * 2;
      final Offset next = Offset(-nx * 4.0 * s, -ny * 2.4 * s);
      if ((next - _parallax.value).distance > 0.25) _parallax.value = next;
    }
    if (changed) setState(() {});
  }

  void _handleExit(PointerExitEvent event) {
    if (!mounted) return;
    final bool changed =
        _hoverRecordId != null ||
        _hoverGloss != null ||
        _leftHover ||
        _rightHover ||
        _ticksVisible;
    _parallax.value = Offset.zero;
    if (!changed) return;
    setState(() {
      _hoverRecordId = null;
      _hoverGloss = null;
      _hoverPosition = null;
      _leftHover = false;
      _rightHover = false;
      _ticksVisible = false;
    });
  }

  void _handleTap(TapUpDetails details) {
    final QatReliefHit? hit = _scene?.hitTest(details.localPosition);
    if (hit != null && hit.recordId.isNotEmpty) {
      widget.onSelectRecord?.call(hit.recordId);
    }
  }

  void _handleScroll(PointerSignalEvent event) {
    if (event is! PointerScrollEvent) return;
    final Size size = _size;
    if (size.isEmpty) return;
    final double s = _uiScale(size);
    final double planeW = math.min(360 * s, size.width * 0.29);
    final Offset p = event.localPosition;
    if ((_leftHover || _leftPinned) && p.dx <= planeW + 34 * s) return;
    if ((_rightHover || _rightPinned) && p.dx >= size.width - planeW - 34 * s) {
      return;
    }
    final DateTime now = DateTime.now();
    if (now.difference(_lastWheel).inMilliseconds < 110) return;
    _lastWheel = now;
    _stepTime(event.scrollDelta.dy > 0 ? 1 : -1);
  }

  void _stepTime(int delta) {
    final QatController c = widget.controller;
    final List<QatTimelineRecord> rows = c.timeline;
    if (rows.isEmpty) return;
    final int selected = c.selectedTimelineIndex;
    final int target = (selected + delta).clamp(0, rows.length).toInt();
    if (target >= rows.length) {
      unawaited(c.returnToLive());
    } else {
      unawaited(c.checkoutAt(target));
    }
  }

  @override
  Widget build(BuildContext context) {
    final QatController c = widget.controller;
    final QatSnapshot? snapshot = c.snapshot;
    if (snapshot == null) return const SizedBox.shrink();
    _scheduleTicker();

    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final Size size = Size(constraints.maxWidth, constraints.maxHeight);
        _size = size;
        final double s = _uiScale(size);
        final QatReliefData data = QatReliefData.derive(
          snapshot: snapshot,
          topology: c.displayedTopology,
          frameRecords: c.displayedTimeline,
          displayedRecords: c.displayedRecordCount,
          replay: c.isTimeTravel,
          syncError: c.syncError,
          lastProof: c.lastProof,
          liveEvents: c.liveEvents,
        );
        final QatReliefScene scene = QatReliefScene.compute(data, size);
        _scene = scene;
        final bool animate = widget.motion && _hasAnimatedData;
        final Animation<double>? phase = animate ? _pulse : null;
        final double planeW = math.min(360 * s, size.width * 0.29);
        final double railH = (58 * s).clamp(50.0, 70.0).toDouble();
        final double railW = (size.width * 0.48).clamp(540.0, 820.0).toDouble();
        final double railBottom = (22 * s).clamp(16.0, 30.0).toDouble();
        final double planeTop = math.max(84 * s, 68.0);
        final double planeBottom = railBottom + railH + 18 * s;
        final String? hoverGloss =
            _hoverGloss ?? _glossForSelected(data, widget.selectedRecordId);
        final String replayTime = _replayTime(c.displayedAsOfUs, snapshot);
        final bool leftVisible = _leftHover || _leftPinned;
        final bool rightVisible = _rightHover || _rightPinned;

        return MouseRegion(
          cursor: _hoverRecordId != null
              ? SystemMouseCursors.click
              : SystemMouseCursors.basic,
          onHover: _handleHover,
          onExit: _handleExit,
          child: Listener(
            behavior: HitTestBehavior.translucent,
            onPointerSignal: _handleScroll,
            child: Stack(
              fit: StackFit.expand,
              children: <Widget>[
                const RepaintBoundary(
                  child: CustomPaint(painter: QatCoreBackdropPainter()),
                ),
                ValueListenableBuilder<Offset>(
                  valueListenable: _parallax,
                  builder:
                      (BuildContext context, Offset offset, Widget? child) {
                        return Transform.translate(
                          offset: offset,
                          child: Stack(
                            fit: StackFit.expand,
                            children: <Widget>[
                              RepaintBoundary(
                                child: CustomPaint(
                                  key: const ValueKey<String>('core-relief'),
                                  painter: QatReliefTerrainPainter(data: data),
                                ),
                              ),
                              RepaintBoundary(
                                child: CustomPaint(
                                  key: const ValueKey<String>(
                                    'core-spatial-deck',
                                  ),
                                  painter: SpatialDeckPainter(
                                    data: data,
                                    animation: phase,
                                  ),
                                ),
                              ),
                              IgnorePointer(
                                child: CustomPaint(
                                  key: const ValueKey<String>('core-filaments'),
                                  painter: QatReliefOverlayPainter(
                                    scene: scene,
                                    data: data,
                                    hoveredRecordId: _hoverRecordId,
                                    selectedRecordId: widget.selectedRecordId,
                                    hoverPosition: _hoverPosition,
                                    animation: phase,
                                  ),
                                ),
                              ),
                              Positioned.fill(
                                child: GestureDetector(
                                  key: const ValueKey<String>('core-canvas'),
                                  behavior: HitTestBehavior.translucent,
                                  onTapUp: _handleTap,
                                ),
                              ),
                            ],
                          ),
                        );
                      },
                ),
                Positioned(
                  left: 28 * s,
                  top: 22 * s,
                  child: _CoreBrandLockup(
                    scale: s,
                    onTap: () => widget.onNavigate(0),
                  ),
                ),
                Positioned(
                  top: 28 * s,
                  right:
                      28 * s +
                      (qatFramelessChromeEnabled
                          ? qatWindowControlsReserve
                          : 0),
                  child: _CoreTopStatus(
                    snapshot: snapshot,
                    data: data,
                    scale: s,
                    replayTime: replayTime,
                    motionPaused: widget.motionPaused,
                    liveFeedError: c.liveFeedState.error,
                    liveFeedParseErrors: c.liveFeedState.parseErrors,
                  ),
                ),
                Positioned(
                  top: 20 * s,
                  left: 0,
                  right: 0,
                  child: Center(
                    child: _ViewTicks(
                      visible: _ticksVisible,
                      scale: s,
                      onNavigate: widget.onNavigate,
                    ),
                  ),
                ),
                Positioned(
                  left: 0,
                  right: 0,
                  bottom: railBottom + railH + 12 * s,
                  child: Center(
                    child: _CoreCaption(
                      data: data,
                      controller: c,
                      scale: s,
                      replayTime: replayTime,
                      hoverGloss: hoverGloss,
                      onExitLive: () => unawaited(c.returnToLive()),
                      onRetry: () => unawaited(c.refreshSnapshot()),
                      onMint: () => unawaited(
                        c.runCommand(
                          'scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h',
                        ),
                      ),
                      onReplay: widget.onReplaySelected,
                      onOpenCommandDeck: widget.onFocusCommandLine,
                    ),
                  ),
                ),
                Positioned(
                  left: 0,
                  right: 0,
                  bottom: railBottom,
                  child: Center(
                    child: _TactileRail(
                      controller: c,
                      data: data,
                      scale: s,
                      width: railW,
                      height: railH,
                      animation: phase,
                    ),
                  ),
                ),
                Positioned(
                  left: 28 * s,
                  bottom: railBottom + 4 * s,
                  child: Text(
                    reliefCaption,
                    style: qatMono(
                      size: 7.2 * s,
                      color: QatColors.platinum.withValues(alpha: 0.42),
                      tracking: 1.45,
                      weight: FontWeight.w600,
                      height: 1.2,
                    ),
                  ),
                ),
                Positioned(
                  right: 28 * s,
                  bottom: railBottom + 4 * s,
                  child: Text(
                    'FROM JORDAN, WITH PROOF',
                    style: qatMono(
                      size: 7.2 * s,
                      color: QatColors.platinum.withValues(alpha: 0.38),
                      tracking: 1.45,
                      weight: FontWeight.w500,
                      height: 1.2,
                    ),
                  ),
                ),
                // Left glass plane — typed-C / zword diff.
                Positioned(
                  left: (16 * s).clamp(10.0, 22.0).toDouble(),
                  top: planeTop,
                  bottom: planeBottom,
                  width: planeW,
                  child: IgnorePointer(
                    ignoring: !leftVisible,
                    child: AnimatedSlide(
                      offset: leftVisible ? Offset.zero : const Offset(-1.1, 0),
                      duration: widget.motion
                          ? const Duration(milliseconds: 260)
                          : Duration.zero,
                      curve: Curves.easeOutCubic,
                      child: _LeftCDiffPlane(
                        key: const ValueKey<String>('core-c-plane'),
                        controller: c,
                        scale: s,
                        onClose: _closeLeft,
                      ),
                    ),
                  ),
                ),
                // Right glass plane — Sijill / Merkle-DAG scrubber.
                Positioned(
                  right: (16 * s).clamp(10.0, 22.0).toDouble(),
                  top: planeTop,
                  bottom: planeBottom,
                  width: planeW,
                  child: IgnorePointer(
                    ignoring: !rightVisible,
                    child: AnimatedSlide(
                      offset: rightVisible ? Offset.zero : const Offset(1.1, 0),
                      duration: widget.motion
                          ? const Duration(milliseconds: 260)
                          : Duration.zero,
                      curve: Curves.easeOutCubic,
                      child: _RightSijillPlane(
                        key: const ValueKey<String>('core-sijill-plane'),
                        controller: c,
                        data: data,
                        scale: s,
                        onClose: _closeRight,
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        );
      },
    );
  }

  String? _glossForSelected(QatReliefData data, String? selectedId) {
    if (selectedId == null) return null;
    final QatReliefNodeSeed? node = data.nodeSeedById(selectedId);
    if (node != null) return data.nodeGloss(node);
    for (final QatReliefStrandSeed seed in data.strands) {
      if (seed.recordId == selectedId) return data.strandGloss(seed);
    }
    final QatTimelineRecord? record = data.recordById(selectedId);
    if (record != null) {
      return '#${record.sequence.toString().padLeft(3, '0')} · ${record.typeLabel} · ${record.evidenceLabel} · ${record.label}';
    }
    return null;
  }

  String _replayTime(int asOfUs, QatSnapshot snapshot) {
    if (asOfUs > 0) {
      final DateTime utc = DateTime.fromMicrosecondsSinceEpoch(
        asOfUs,
        isUtc: true,
      );
      String two(int v) => v.toString().padLeft(2, '0');
      return '${two(utc.hour)}:${two(utc.minute)}:${two(utc.second)}.${utc.millisecond.toString().padLeft(3, '0')} UTC';
    }
    return qatClockUtc(snapshot.generatedUtc);
  }
}

// -----------------------------------------------------------------------------
// Brand lockup / status / hidden view ticks / caption
// -----------------------------------------------------------------------------

class _CoreBrandLockup extends StatelessWidget {
  const _CoreBrandLockup({required this.scale, this.onTap});

  final double scale;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final double s = scale;
    return MouseRegion(
      cursor: onTap == null
          ? SystemMouseCursors.basic
          : SystemMouseCursors.click,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: onTap,
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            SizedBox(
              width: 56 * s,
              height: 56 * s,
              child: Image.asset(
                'assets/brand/qat-emblem.png',
                fit: BoxFit.contain,
                filterQuality: FilterQuality.high,
                errorBuilder: (
                  BuildContext context,
                  Object error,
                  StackTrace? stackTrace,
                ) => CustomPaint(painter: _EmblemFallbackPainter()),
              ),
            ),
            SizedBox(width: 11 * s),
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Row(
                  crossAxisAlignment: CrossAxisAlignment.center,
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    Text(
                      'QAT',
                      style: qatText(
                        size: 30 * s,
                        color: QatColors.platinumBright,
                        weight: FontWeight.w700,
                        tracking: 4.2 * s,
                        height: 1.0,
                      ),
                    ),
                    Container(
                      width: 1,
                      height: 26 * s,
                      margin: EdgeInsets.symmetric(horizontal: 11 * s),
                      color: QatColors.platinum.withValues(alpha: 0.34),
                    ),
                    Text(
                      'قَطّ',
                      textDirection: TextDirection.rtl,
                      style: qatArabic(
                        size: 36 * s,
                        color: QatColors.nabataeanCrimson,
                        weight: FontWeight.w700,
                        tracking: 0,
                        height: 1.0,
                      ),
                    ),
                  ],
                ),
                SizedBox(height: 7 * s),
                Text(
                  'AGENT FLIGHT RECORDER // v1.0',
                  style: qatMono(
                    size: 8.4 * s,
                    color: QatColors.platinum.withValues(alpha: 0.58),
                    tracking: 2.0 * s,
                    weight: FontWeight.w500,
                    height: 1.1,
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _EmblemFallbackPainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final Offset c = size.center(Offset.zero);
    final double r = math.min(size.width, size.height) / 2 - 2;
    final Paint stroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.4
      ..color = QatColors.platinum.withValues(alpha: 0.8);
    for (int index = 0; index < 8; index++) {
      final double angle = index * math.pi / 4;
      final Offset dir = Offset(math.cos(angle), math.sin(angle));
      canvas.drawLine(c + dir * (r * 0.3), c + dir * r, stroke);
    }
    canvas.drawCircle(
      c,
      r * 0.28,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 3
        ..color = QatColors.nabataeanCrimson,
    );
    canvas.drawLine(
      c - Offset(r * 0.34, r * 0.34),
      c + Offset(r * 0.34, r * 0.34),
      Paint()
        ..strokeWidth = 1.8
        ..color = QatColors.redSeaCyan,
    );
  }

  @override
  bool shouldRepaint(covariant _EmblemFallbackPainter oldDelegate) => false;
}

class _CoreTopStatus extends StatelessWidget {
  const _CoreTopStatus({
    required this.snapshot,
    required this.data,
    required this.scale,
    required this.replayTime,
    required this.motionPaused,
    this.liveFeedError = '',
    this.liveFeedParseErrors = 0,
  });

  final QatSnapshot snapshot;
  final QatReliefData data;
  final double scale;
  final String replayTime;
  final bool motionPaused;

  /// Set when the optional local live feed cannot be read or has bad lines;
  /// surfaced in the status row so an error is never silently hidden.
  final String liveFeedError;
  final int liveFeedParseErrors;

  @override
  Widget build(BuildContext context) {
    final double s = scale;
    final bool replay = data.replay;
    final bool degraded = data.degraded;
    final bool alert = data.alert;
    final String label = degraded
        ? 'DEGRADED'
        : (replay ? 'REPLAY' : (alert ? 'ALERT' : 'LIVE'));
    final Color color = degraded
        ? QatColors.amber
        : (replay
              ? QatColors.amber
              : (alert ? QatColors.nabataeanHot : QatColors.redSeaCyan));
    final String time = replay
        ? replayTime
        : qatClockUtc(snapshot.generatedUtc).replaceAll(' UTC', '');
    final String route = data.routeBadge;
    TextStyle style(Color c, {double alpha = 0.75}) => qatMono(
      size: 8.8 * s,
      color: c.withValues(alpha: alpha),
      tracking: 1.55 * s,
      weight: FontWeight.w600,
      height: 1.2,
    );
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Container(
          width: 6 * s,
          height: 6 * s,
          decoration: BoxDecoration(
            color: color,
            shape: BoxShape.circle,
            boxShadow: <BoxShadow>[
              BoxShadow(color: color.withValues(alpha: 0.6), blurRadius: 7 * s),
            ],
          ),
        ),
        SizedBox(width: 7 * s),
        Text(
          label,
          key: const ValueKey<String>('core-status-label'),
          style: style(color, alpha: 0.95),
        ),
        SizedBox(width: 9 * s),
        Text(
          time,
          key: const ValueKey<String>('core-status-time'),
          style: style(QatColors.platinum, alpha: 0.7),
        ),
        SizedBox(width: 10 * s),
        Container(
          width: 1,
          height: 11 * s,
          color: QatColors.platinum.withValues(alpha: 0.22),
        ),
        SizedBox(width: 10 * s),
        Text('ROUTE ', style: style(QatColors.platinum, alpha: 0.38)),
        Text(
          route,
          key: const ValueKey<String>('core-route-badge'),
          style: style(QatColors.platinum, alpha: 0.78),
        ),
        SizedBox(width: 10 * s),
        Container(
          width: 1,
          height: 11 * s,
          color: QatColors.platinum.withValues(alpha: 0.22),
        ),
        SizedBox(width: 10 * s),
        Text('SCOPE ', style: style(QatColors.platinum, alpha: 0.38)),
        Text(
          '${data.activeScope}',
          style: style(
            data.activeScope > 0 ? QatColors.redSeaCyan : QatColors.amber,
            alpha: 0.85,
          ),
        ),
        if (data.liveEvents.isNotEmpty) ...<Widget>[
          SizedBox(width: 10 * s),
          Container(
            width: 1,
            height: 11 * s,
            color: QatColors.platinum.withValues(alpha: 0.22),
          ),
          SizedBox(width: 10 * s),
          Text('FEED ', style: style(QatColors.platinum, alpha: 0.38)),
          Text(
            '${data.liveEvents.length}',
            key: const ValueKey<String>('core-feed-count'),
            style: style(
              data.liveBlocked ? QatColors.nabataeanHot : QatColors.redSeaCyan,
              alpha: 0.9,
            ),
          ),
        ],
        if (liveFeedError.isNotEmpty || liveFeedParseErrors > 0) ...<Widget>[
          SizedBox(width: 8 * s),
          Tooltip(
            message: liveFeedError.isNotEmpty
                ? liveFeedError
                : '$liveFeedParseErrors live-feed line(s) could not be parsed',
            child: Text(
              liveFeedError.isNotEmpty
                  ? 'FEED ERR'
                  : 'FEED !$liveFeedParseErrors',
              key: const ValueKey<String>('core-feed-error'),
              style: style(QatColors.amber, alpha: 0.92),
            ),
          ),
        ],
        if (motionPaused) ...<Widget>[
          SizedBox(width: 10 * s),
          Container(
            width: 1,
            height: 11 * s,
            color: QatColors.platinum.withValues(alpha: 0.22),
          ),
          SizedBox(width: 10 * s),
          Text(
            'MOTION PAUSED',
            key: const ValueKey<String>('core-motion-paused'),
            style: style(QatColors.sandstoneWarm, alpha: 0.78),
          ),
        ],
      ],
    );
  }
}

class _ViewTicks extends StatelessWidget {
  const _ViewTicks({
    required this.visible,
    required this.scale,
    required this.onNavigate,
  });

  final bool visible;
  final double scale;
  final ValueChanged<int> onNavigate;

  @override
  Widget build(BuildContext context) {
    final double s = scale;
    const List<String> labels = <String>[
      'Core',
      'Command Deck',
      'Topology',
      'Binary & Forge',
      'RSI & Skill Forge',
      'Sijill Evidence',
    ];
    return IgnorePointer(
      ignoring: !visible,
      child: AnimatedOpacity(
        opacity: visible ? 1 : 0,
        duration: const Duration(milliseconds: 160),
        child: Container(
          key: const ValueKey<String>('core-view-ticks'),
          padding: EdgeInsets.symmetric(horizontal: 8 * s, vertical: 5 * s),
          decoration: BoxDecoration(
            color: QatColors.obsidianGlass.withValues(alpha: 0.72),
            borderRadius: BorderRadius.circular(20),
            border: Border.all(
              color: QatColors.platinum.withValues(alpha: 0.14),
            ),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              for (int index = 0; index < labels.length; index++) ...<Widget>[
                if (index > 0) SizedBox(width: 2 * s),
                Tooltip(
                  message: '${index == 0 ? '0' : '$index'} · ${labels[index]}',
                  child: Semantics(
                    button: true,
                    label: labels[index],
                    child: InkWell(
                      key: ValueKey<String>('core-tick-$index'),
                      onTap: () => onNavigate(index),
                      borderRadius: BorderRadius.circular(14),
                      child: Padding(
                        padding: EdgeInsets.symmetric(
                          horizontal: 7 * s,
                          vertical: 3 * s,
                        ),
                        child: Text(
                          index == 0 ? '✦' : '0$index',
                          style: qatMono(
                            size: 8.8 * s,
                            color: index == 0
                                ? QatColors.redSeaCyan
                                : QatColors.platinum.withValues(alpha: 0.72),
                            weight: FontWeight.w600,
                            tracking: 0.8,
                            height: 1.1,
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _CoreCaption extends StatelessWidget {
  const _CoreCaption({
    required this.data,
    required this.controller,
    required this.scale,
    required this.replayTime,
    required this.hoverGloss,
    required this.onExitLive,
    required this.onRetry,
    required this.onMint,
    required this.onReplay,
    required this.onOpenCommandDeck,
  });

  final QatReliefData data;
  final QatController controller;
  final double scale;
  final String replayTime;
  final String? hoverGloss;
  final VoidCallback onExitLive;
  final VoidCallback onRetry;
  final VoidCallback onMint;
  final VoidCallback onReplay;
  final VoidCallback onOpenCommandDeck;

  @override
  Widget build(BuildContext context) {
    final double s = scale;
    if (hoverGloss != null) {
      return ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 860),
        child: Container(
          key: const ValueKey<String>('core-gloss'),
          padding: EdgeInsets.symmetric(horizontal: 14 * s, vertical: 6 * s),
          decoration: BoxDecoration(
            color: QatColors.obsidianGlass.withValues(alpha: 0.74),
            borderRadius: BorderRadius.circular(22),
            border: Border.all(
              color: QatColors.platinum.withValues(alpha: 0.16),
            ),
          ),
          child: Text(
            hoverGloss!,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            textAlign: TextAlign.center,
            style: qatMono(
              size: 9.4 * s,
              color: QatColors.platinumBright.withValues(alpha: 0.92),
              tracking: 0.85,
              weight: FontWeight.w500,
              height: 1.3,
            ),
          ),
        ),
      );
    }
    if (data.liveBlocked) {
      final QatLiveEvent latest = data.liveLatest!;
      return _lineWithAction(
        s,
        key: const ValueKey<String>('core-live-blocked-caption'),
        text: data.alertLine,
        color: QatColors.nabataeanHot,
        secondary:
            'LIVE FEED · ${data.liveEvents.length} events · last ${latest.statusLabel}${latest.subject.isEmpty ? '' : ' · ${latest.subject}'}',
        action: _CorePillButton(
          key: const ValueKey<String>('core-live-blocked-open'),
          label: 'COMMAND DECK',
          tone: QatColors.nabataeanHot,
          onTap: onOpenCommandDeck,
        ),
      );
    }
    if (data.empty) {
      return ConstrainedBox(
        constraints: BoxConstraints(maxWidth: math.min(780, 760 * s)),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Text(
              'NO RECORDS — 0 verified',
              key: const ValueKey<String>('core-empty-caption'),
              style: qatMono(
                size: 10.5 * s,
                color: QatColors.platinum.withValues(alpha: 0.68),
                tracking: 1.8 * s,
                weight: FontWeight.w500,
                height: 1.3,
              ),
            ),
            SizedBox(height: 8 * s),
            Tooltip(
              message: 'Mint the first capability scope; the command runs on the core command line',
              child: InkWell(
                key: const ValueKey<String>('core-empty-mint'),
                onTap: onMint,
                borderRadius: BorderRadius.circular(20),
                child: Container(
                  padding: EdgeInsets.symmetric(
                    horizontal: 12 * s,
                    vertical: 6 * s,
                  ),
                  decoration: BoxDecoration(
                    color: QatColors.obsidianGlass.withValues(alpha: 0.66),
                    borderRadius: BorderRadius.circular(20),
                    border: Border.all(
                      color: QatColors.redSeaCyan.withValues(alpha: 0.26),
                    ),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Text(
                        '❯',
                        style: qatMono(
                          size: 9 * s,
                          color: QatColors.redSeaCyan,
                          weight: FontWeight.w700,
                          height: 1.2,
                        ),
                      ),
                      SizedBox(width: 7 * s),
                      Flexible(
                        child: Text(
                          'qat scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: qatMono(
                            size: 8.6 * s,
                            color: QatColors.platinum.withValues(alpha: 0.8),
                            tracking: 0.35,
                            height: 1.3,
                          ),
                        ),
                      ),
                      SizedBox(width: 8 * s),
                      Text(
                        'RUN',
                        style: qatMono(
                          size: 7.6 * s,
                          color: QatColors.redSeaCyan,
                          weight: FontWeight.w700,
                          tracking: 1.0,
                          height: 1.2,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ],
        ),
      );
    }
    if (data.alert) {
      return _lineWithAction(
        s,
        key: const ValueKey<String>('core-alert-caption'),
        text: data.alertLine,
        color: QatColors.nabataeanHot,
        secondary:
            '${data.records.toString().padLeft(2, '0')} records · head ${_short(data.head, 16)}',
        action: _CorePillButton(
          key: const ValueKey<String>('core-alert-replay'),
          label: 'REPLAY FRAME',
          tone: QatColors.nabataeanHot,
          onTap: onReplay,
        ),
      );
    }
    if (data.degraded) {
      return _lineWithAction(
        s,
        key: const ValueKey<String>('core-degraded-caption'),
        text:
            'CORE LINK DEGRADED · LAST SYNC ${qatClockUtc(controller.snapshot?.generatedUtc ?? '')}',
        color: QatColors.amber,
        secondary:
            '${data.records.toString().padLeft(2, '0')} records cached · head ${_short(data.head, 14)}',
        action: _CorePillButton(
          key: const ValueKey<String>('core-retry-sync'),
          label: 'RETRY SYNC',
          tone: QatColors.amber,
          onTap: onRetry,
        ),
      );
    }
    if (data.replay) {
      final int rows = controller.timeline.length;
      final int selected = controller.selectedTimelineIndex;
      return _lineWithAction(
        s,
        key: const ValueKey<String>('core-replay-caption'),
        text:
            'REPLAY $replayTime · FRAME ${(selected.clamp(0, math.max(0, rows - 1)) + 1).toString().padLeft(2, '0')} / ${rows.toString().padLeft(2, '0')} · HEAD ${_short(data.head, 14)}',
        color: QatColors.amber,
        secondary: 'historical checkout · live ledger remains intact',
        action: _CorePillButton(
          key: const ValueKey<String>('core-exit-live'),
          label: 'EXIT LIVE',
          tone: QatColors.redSeaCyan,
          onTap: onExitLive,
        ),
      );
    }
    final String proofSuffix = data.proofVerified ? ' · PROOF VERIFIED' : '';
    return ConstrainedBox(
      constraints: BoxConstraints(maxWidth: math.min(920, 860 * s)),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Text(
            '${data.records.toString().padLeft(2, '0')} records · ${data.observed.toString().padLeft(2, '0')} observed · ${data.inferred.toString().padLeft(2, '0')} inferred · head ${_short(data.head, 16)} · ${data.verified ? 'verified' : 'unverified'}$proofSuffix',
            key: const ValueKey<String>('core-live-caption'),
            textAlign: TextAlign.center,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: qatMono(
              size: 9.8 * s,
              color: QatColors.platinum.withValues(alpha: 0.78),
              tracking: 1.45 * s,
              weight: FontWeight.w500,
              height: 1.3,
            ),
          ),
          SizedBox(height: 6 * s),
          Text(
            '${data.eventsPerMinute} events/min · ${data.tools.length} tools · ${data.peers.length} mesh orbits · ${data.activeScope} scope active${data.liveEvents.isEmpty ? '' : ' · LIVE FEED ${data.liveEvents.length} · ${data.liveLatest!.statusLabel}'}',
            key: const ValueKey<String>('core-live-caption-sub'),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: qatMono(
              size: 7.6 * s,
              color: QatColors.platinum.withValues(alpha: 0.38),
              tracking: 1.2 * s,
              height: 1.25,
            ),
          ),
        ],
      ),
    );
  }

  Widget _lineWithAction(
    double s, {
    required Key key,
    required String text,
    required Color color,
    required String secondary,
    required Widget action,
  }) {
    return ConstrainedBox(
      constraints: BoxConstraints(maxWidth: math.min(980, 920 * s)),
      child: Column(
        key: key,
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Wrap(
            alignment: WrapAlignment.center,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 12 * s,
            runSpacing: 6 * s,
            children: <Widget>[
              ConstrainedBox(
                constraints: BoxConstraints(maxWidth: math.min(700, 640 * s)),
                child: Tooltip(
                  message: text,
                  child: Text(
                    text,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: qatMono(
                      size: 9.8 * s,
                      color: color,
                      tracking: 1.3 * s,
                      weight: FontWeight.w700,
                      height: 1.3,
                    ),
                  ),
                ),
              ),
              action,
            ],
          ),
          SizedBox(height: 4 * s),
          Text(
            secondary,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: qatMono(
              size: 7.6 * s,
              color: QatColors.platinum.withValues(alpha: 0.4),
              tracking: 1.0 * s,
              height: 1.2,
            ),
          ),
        ],
      ),
    );
  }
}

// -----------------------------------------------------------------------------
// Tactile bottom rail: telemetry silk + machined crimson kill switch
// -----------------------------------------------------------------------------

class _TactileRail extends StatelessWidget {
  const _TactileRail({
    required this.controller,
    required this.data,
    required this.scale,
    required this.width,
    required this.height,
    required this.animation,
  });

  final QatController controller;
  final QatReliefData data;
  final double scale;
  final double width;
  final double height;
  final Animation<double>? animation;

  @override
  Widget build(BuildContext context) {
    final double s = scale;
    final double pillWidth = math.min(262 * s, width * 0.41);
    return SizedBox(
      width: width,
      height: height,
      child: CustomPaint(
        key: const ValueKey<String>('core-rail'),
        painter: _HardwareRailPainter(
          alert: data.alert,
          dim: data.empty || data.degraded,
          scale: s,
        ),
        child: Padding(
          padding: EdgeInsets.symmetric(horizontal: 12 * s, vertical: 6 * s),
          child: Row(
            children: <Widget>[
              SizedBox(width: 9 * s),
              Expanded(
                child: Column(
                  mainAxisAlignment: MainAxisAlignment.center,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        Text(
                          'TELEMETRY SILK',
                          style: qatMono(
                            size: 6.9 * s,
                            color: QatColors.platinum.withValues(alpha: 0.46),
                            tracking: 1.45 * s,
                            weight: FontWeight.w600,
                            height: 1.15,
                          ),
                        ),
                        SizedBox(width: 7 * s),
                        Text(
                          data.empty
                              ? 'QUIET · NO EVENTS'
                              : '${data.eventsPerMinute} EVT/MIN',
                          style: qatMono(
                            size: 6.9 * s,
                            color:
                                (data.alert
                                        ? QatColors.nabataeanHot
                                        : QatColors.redSeaCyan)
                                    .withValues(alpha: 0.72),
                            tracking: 1.05 * s,
                            weight: FontWeight.w600,
                            height: 1.15,
                          ),
                        ),
                      ],
                    ),
                    SizedBox(height: 2 * s),
                    Expanded(
                      child: CustomPaint(
                        key: const ValueKey<String>('core-waveform'),
                        painter: QatAcousticWavePainter(
                          data: data,
                          animation: animation,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              SizedBox(width: 10 * s),
              Container(
                width: 1,
                height: height - 22 * s,
                color: QatColors.platinum.withValues(alpha: 0.12),
              ),
              SizedBox(width: 8 * s),
              _KillPill(
                controller: controller,
                scale: s,
                width: pillWidth,
                height: height - 12 * s,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _KillPill extends StatefulWidget {
  const _KillPill({
    required this.controller,
    required this.scale,
    required this.width,
    required this.height,
  });

  final QatController controller;
  final double scale;
  final double width;
  final double height;

  @override
  State<_KillPill> createState() => _KillPillState();
}

class _KillPillState extends State<_KillPill> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final QatKillSwitch kill =
        widget.controller.snapshot?.killSwitch ?? const QatKillSwitch();
    final bool busy = widget.controller.busyKill;
    final bool triggered = kill.triggered;
    final bool armed = kill.armed;
    final String state = !kill.present
        ? 'STANDBY'
        : (triggered ? 'TRIGGERED' : (armed ? 'ARMED' : 'DISARMED'));
    final Color dot = triggered
        ? QatColors.nabataeanHot
        : (armed
              ? QatColors.platinumBright
              : QatColors.platinum.withValues(alpha: 0.4));
    final double s = widget.scale;
    return Tooltip(
      message: armed
          ? 'Hardware hook armed · Esc twice within 900 ms gates HUD-initiated analysis and synthesis. Click to acknowledge / reset. Esc ×2.'
          : 'Click to arm the hardware double-Esc kill switch · Esc ×2 triggers once armed.',
      child: Semantics(
        button: true,
        label:
            'Kill switch $state. Esc twice triggers when armed. Click to ${armed ? 'reset' : 'arm'}.',
        child: MouseRegion(
          cursor: SystemMouseCursors.click,
          onEnter: (_) => setState(() => _hovered = true),
          onExit: (_) => setState(() => _hovered = false),
          child: GestureDetector(
            key: const ValueKey<String>('core-kill-pill'),
            behavior: HitTestBehavior.opaque,
            onTap: busy
                ? null
                : () {
                    if (armed) {
                      unawaited(widget.controller.resetKillSwitch());
                    } else {
                      unawaited(widget.controller.armKillSwitch());
                    }
                  },
            child: CustomPaint(
              painter: _KillPillPainter(
                armed: armed,
                triggered: triggered,
                hovered: _hovered,
                busy: busy,
                scale: s,
              ),
              child: SizedBox(
                width: widget.width,
                height: widget.height,
                child: Padding(
                  padding: EdgeInsets.symmetric(horizontal: 10 * s),
                  child: Row(
                    children: <Widget>[
                      Container(
                        width: 20 * s,
                        height: 20 * s,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          gradient: RadialGradient(
                            colors: triggered
                                ? <Color>[
                                    QatColors.platinumBright,
                                    QatColors.nabataeanHot,
                                    QatColors.nabataeanDeep,
                                  ]
                                : (armed
                                      ? <Color>[
                                          QatColors.platinumBright,
                                          QatColors.nabataeanCrimson,
                                          const Color(0xFF3D0C0A),
                                        ]
                                      : <Color>[
                                          QatColors.platinum.withValues(
                                            alpha: 0.35,
                                          ),
                                          QatColors.smokedSapphireLight,
                                          QatColors.reliefVoid,
                                        ]),
                          ),
                          border: Border.all(
                            color: QatColors.platinum.withValues(
                              alpha: armed ? 0.5 : 0.2,
                            ),
                            width: 1,
                          ),
                          boxShadow: armed
                              ? <BoxShadow>[
                                  BoxShadow(
                                    color:
                                        (triggered
                                                ? QatColors.nabataeanHot
                                                : QatColors.nabataeanCrimson)
                                            .withValues(alpha: 0.5),
                                    blurRadius: 9 * s,
                                    spreadRadius: 1,
                                  ),
                                ]
                              : null,
                        ),
                        child: Center(
                          child: Container(
                            width: 5.5 * s,
                            height: 5.5 * s,
                            decoration: BoxDecoration(
                              color: dot,
                              shape: BoxShape.circle,
                            ),
                          ),
                        ),
                      ),
                      SizedBox(width: 9 * s),
                      Expanded(
                        child: Column(
                          mainAxisAlignment: MainAxisAlignment.center,
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            FittedBox(
                              fit: BoxFit.scaleDown,
                              alignment: Alignment.centerLeft,
                              child: Text(
                                busy ? 'KILL SWITCH · …' : 'KILL SWITCH',
                                maxLines: 1,
                                style: qatText(
                                  size: 11.2 * s,
                                  color: QatColors.platinumBright,
                                  weight: FontWeight.w700,
                                  tracking: 1.55 * s,
                                  height: 1.05,
                                ),
                              ),
                            ),
                            SizedBox(height: 2.5 * s),
                            FittedBox(
                              fit: BoxFit.scaleDown,
                              alignment: Alignment.centerLeft,
                              child: Text(
                                'ESC ×2 // $state',
                                key: const ValueKey<String>('core-kill-state'),
                                maxLines: 1,
                                style: qatMono(
                                  size: 8.2 * s,
                                  color: QatColors.platinum.withValues(
                                    alpha: armed ? 0.88 : 0.62,
                                  ),
                                  weight: FontWeight.w600,
                                  tracking: 1.15 * s,
                                  height: 1.1,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _KillPillPainter extends CustomPainter {
  const _KillPillPainter({
    required this.armed,
    required this.triggered,
    required this.hovered,
    required this.busy,
    required this.scale,
  });

  final bool armed;
  final bool triggered;
  final bool hovered;
  final bool busy;
  final double scale;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = Offset.zero & size;
    final RRect shape = RRect.fromRectAndRadius(
      rect,
      Radius.circular(size.height / 2),
    );
    canvas.drawRRect(
      shape.shift(Offset(0, 2.5 * scale)),
      Paint()
        ..color = Colors.black.withValues(alpha: 0.5)
        ..maskFilter = MaskFilter.blur(BlurStyle.normal, 8 * scale),
    );
    if (armed) {
      canvas.drawRRect(
        shape,
        Paint()
          ..shader = LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            colors: triggered
                ? const <Color>[
                    Color(0xFFFF6B55),
                    Color(0xFFC8281E),
                    Color(0xFF6A110D),
                  ]
                : (hovered
                      ? const <Color>[
                          Color(0xFFE84433),
                          Color(0xFFC8281E),
                          Color(0xFF74130F),
                        ]
                      : const <Color>[
                          Color(0xFFD4382A),
                          Color(0xFFAD2118),
                          Color(0xFF5E120E),
                        ]),
          ).createShader(rect),
      );
      canvas.drawRRect(
        shape.deflate(0.7),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.1
          ..color = QatColors.platinumBright.withValues(alpha: 0.34),
      );
      canvas.drawRRect(
        shape.deflate(2.2),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.8
          ..color = QatColors.platinumBright.withValues(alpha: 0.14),
      );
      // Brushed aluminium micro-lines on the machined shell.
      canvas.save();
      canvas.clipRRect(shape);
      final Paint brushed = Paint()
        ..strokeWidth = 0.7
        ..color = QatColors.platinumBright.withValues(alpha: 0.07);
      for (double y = 3 * scale; y < size.height; y += 4.2 * scale) {
        canvas.drawLine(
          Offset(8 * scale, y),
          Offset(size.width - 8 * scale, y),
          brushed,
        );
      }
      canvas.drawRect(
        Rect.fromLTWH(0, 0, size.width, size.height * 0.36),
        Paint()
          ..shader = LinearGradient(
            colors: <Color>[
              Colors.white.withValues(alpha: 0.15),
              Colors.white.withValues(alpha: 0.0),
            ],
          ).createShader(Rect.fromLTWH(0, 0, size.width, size.height * 0.36)),
      );
      canvas.restore();
    } else {
      canvas.drawRRect(
        shape,
        Paint()
          ..shader = const LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            colors: <Color>[
              Color(0xFF1B1A1E),
              Color(0xFF111319),
              Color(0xFF0B0D12),
            ],
          ).createShader(rect),
      );
      canvas.drawRRect(
        shape.deflate(0.7),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1
          ..color = QatColors.nabataeanCrimson.withValues(
            alpha: hovered ? 0.75 : 0.4,
          ),
      );
      canvas.drawRRect(
        shape.deflate(2.2),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.7
          ..color = QatColors.platinum.withValues(alpha: 0.1),
      );
    }
  }

  @override
  bool shouldRepaint(covariant _KillPillPainter oldDelegate) =>
      oldDelegate.armed != armed ||
      oldDelegate.triggered != triggered ||
      oldDelegate.hovered != hovered ||
      oldDelegate.busy != busy;
}

class _HardwareRailPainter extends CustomPainter {
  const _HardwareRailPainter({
    required this.alert,
    required this.dim,
    required this.scale,
  });

  final bool alert;
  final bool dim;
  final double scale;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = Offset.zero & size;
    final RRect shape = RRect.fromRectAndRadius(
      rect,
      Radius.circular(size.height / 2),
    );
    canvas.drawRRect(
      shape.shift(Offset(0, 5 * scale)),
      Paint()
        ..color = Colors.black.withValues(alpha: 0.62)
        ..maskFilter = MaskFilter.blur(BlurStyle.normal, 16 * scale),
    );
    canvas.drawRRect(
      shape,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[
            const Color(0xFF172536).withValues(alpha: 0.95),
            const Color(0xFF0D1826).withValues(alpha: 0.94),
            const Color(0xFF070C14).withValues(alpha: 0.95),
          ],
          stops: const <double>[0.0, 0.52, 1.0],
        ).createShader(rect),
    );
    // Machined aluminium rim: bright top edge, dark bottom edge, hairline inner bevel.
    final Paint rim = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.2
      ..shader = LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: <Color>[
          QatColors.platinumBright.withValues(alpha: 0.55),
          QatColors.platinum.withValues(alpha: 0.18),
          QatColors.platinum.withValues(alpha: 0.06),
        ],
      ).createShader(rect);
    canvas.drawRRect(shape.deflate(0.6), rim);
    canvas.drawRRect(
      shape.deflate(3.4),
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.7
        ..color = QatColors.platinum.withValues(alpha: 0.1),
    );
    if (alert) {
      canvas.drawRRect(
        shape.deflate(1),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.2
          ..color = QatColors.nabataeanHot.withValues(alpha: 0.55),
      );
      canvas.drawRRect(
        shape,
        Paint()
          ..shader = LinearGradient(
            colors: <Color>[
              QatColors.nabataeanCrimson.withValues(alpha: 0.16),
              QatColors.nabataeanCrimson.withValues(alpha: 0.0),
            ],
          ).createShader(rect),
      );
    }
    canvas.save();
    canvas.clipRRect(shape);
    final Paint glint = Paint()
      ..strokeWidth = 0.8
      ..color = QatColors.platinum.withValues(alpha: dim ? 0.06 : 0.11);
    for (double x = 20 * scale; x < size.width * 0.63; x += 5 * scale) {
      canvas.drawLine(
        Offset(x, 4 * scale),
        Offset(x - 6 * scale, 13 * scale),
        glint,
      );
    }
    canvas.drawRect(
      Rect.fromLTWH(0, 0, size.width, size.height * 0.45),
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[
            Colors.white.withValues(alpha: 0.07),
            Colors.white.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromLTWH(0, 0, size.width, size.height * 0.45)),
    );
    canvas.restore();
  }

  @override
  bool shouldRepaint(covariant _HardwareRailPainter oldDelegate) =>
      oldDelegate.alert != alert || oldDelegate.dim != dim;
}

class _CorePillButton extends StatefulWidget {
  const _CorePillButton({
    super.key,
    required this.label,
    this.onTap,
    this.tone = QatColors.platinum,
    this.busy = false,
    this.busyLabel,
    this.leading,
  });

  final String label;
  final VoidCallback? onTap;
  final Color tone;
  final bool busy;
  final String? busyLabel;
  final String? leading;

  @override
  State<_CorePillButton> createState() => _CorePillButtonState();
}

class _CorePillButtonState extends State<_CorePillButton> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final bool enabled = widget.onTap != null && !widget.busy;
    final Color tone = enabled
        ? widget.tone
        : widget.tone.withValues(alpha: 0.4);
    return MouseRegion(
      cursor: enabled ? SystemMouseCursors.click : SystemMouseCursors.basic,
      onEnter: (_) => setState(() => _hovered = true),
      onExit: (_) => setState(() => _hovered = false),
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: enabled ? widget.onTap : null,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 140),
          padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
          decoration: BoxDecoration(
            color: tone.withValues(alpha: _hovered && enabled ? 0.2 : 0.08),
            borderRadius: BorderRadius.circular(20),
            border: Border.all(
              color: tone.withValues(alpha: _hovered && enabled ? 0.8 : 0.42),
            ),
          ),
          child: FittedBox(
            fit: BoxFit.scaleDown,
            alignment: Alignment.center,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                if (widget.leading != null) ...<Widget>[
                  Text(
                    widget.leading!,
                    style: qatMono(
                      size: 9,
                      color: tone,
                      weight: FontWeight.w700,
                      height: 1.1,
                    ),
                  ),
                  const SizedBox(width: 5),
                ],
                Text(
                  widget.busy ? (widget.busyLabel ?? 'WORKING…') : widget.label,
                  style: qatMono(
                    size: 8.3,
                    color: tone,
                    weight: FontWeight.w700,
                    tracking: 1.15,
                    height: 1.15,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

// -----------------------------------------------------------------------------
// Smoked-sapphire side planes
// -----------------------------------------------------------------------------

class _GlassPlaneShell extends StatelessWidget {
  const _GlassPlaneShell({
    required this.child,
    required this.scale,
    this.blurSigma = 24,
  });

  final Widget child;
  final double scale;
  final double blurSigma;

  @override
  Widget build(BuildContext context) {
    return ClipRRect(
      borderRadius: BorderRadius.circular(18 * scale),
      child: BackdropFilter(
        filter: ui.ImageFilter.blur(sigmaX: blurSigma, sigmaY: blurSigma),
        child: DecoratedBox(
          decoration: BoxDecoration(
            gradient: LinearGradient(
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
              colors: <Color>[
                QatColors.abyssGlassHigh.withValues(alpha: 0.90),
                QatColors.abyssGlass.withValues(alpha: 0.88),
                QatColors.abyss.withValues(alpha: 0.94),
              ],
            ),
            borderRadius: BorderRadius.circular(18 * scale),
            border: Border.all(
              color: QatColors.platinum.withValues(alpha: 0.13),
            ),
            boxShadow: <BoxShadow>[
              BoxShadow(
                color: Colors.black.withValues(alpha: 0.58),
                blurRadius: 34,
                offset: const Offset(0, 14),
              ),
              BoxShadow(
                color: QatColors.filamentCyan.withValues(alpha: 0.05),
                blurRadius: 26,
                spreadRadius: -8,
              ),
            ],
          ),
          child: Stack(
            children: <Widget>[
              Positioned(
                left: 14,
                right: 14,
                top: 0,
                child: Container(
                  height: 1,
                  decoration: BoxDecoration(
                    gradient: LinearGradient(
                      colors: <Color>[
                        QatColors.sealedGold.withValues(alpha: 0.0),
                        QatColors.sealedGold.withValues(alpha: 0.55),
                        QatColors.filamentCyan.withValues(alpha: 0.45),
                        QatColors.filamentCyan.withValues(alpha: 0.0),
                      ],
                    ),
                  ),
                ),
              ),
              Positioned(
                left: 0,
                top: 22 * scale,
                bottom: 22 * scale,
                child: Container(
                  width: 1.2,
                  decoration: BoxDecoration(
                    gradient: LinearGradient(
                      begin: Alignment.topCenter,
                      end: Alignment.bottomCenter,
                      colors: <Color>[
                        QatColors.filamentCyan.withValues(alpha: 0.0),
                        QatColors.filamentCyan.withValues(alpha: 0.55),
                        QatColors.sealedGold.withValues(alpha: 0.55),
                        QatColors.sealedGold.withValues(alpha: 0.0),
                      ],
                    ),
                  ),
                ),
              ),
              Padding(
                padding: EdgeInsets.fromLTRB(
                  14 * scale,
                  12 * scale,
                  12 * scale,
                  12 * scale,
                ),
                child: child,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _LeftCDiffPlane extends StatelessWidget {
  const _LeftCDiffPlane({
    super.key,
    required this.controller,
    required this.scale,
    required this.onClose,
  });

  final QatController controller;
  final double scale;
  final VoidCallback onClose;

  @override
  Widget build(BuildContext context) {
    final QatWorkbench? wb = controller.snapshot?.workbench;
    final QatPatch? patch = wb?.patch;
    final QatDiff diff = patch != null && patch.hasDiff
        ? parseUnifiedDiff(patch.unifiedDiff)
        : const QatDiff();
    final bool hasDiff = diff.rows.isNotEmpty;
    return _GlassPlaneShell(
      scale: scale,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Text(
                'ZWORD // TYPED-C',
                style: qatMono(
                  size: 9.2 * scale,
                  color: QatColors.platinumBright,
                  weight: FontWeight.w700,
                  tracking: 1.5,
                  height: 1.15,
                ),
              ),
              const Spacer(),
              _PlaneCloseButton(onTap: onClose, tooltip: 'Close typed-C plane'),
            ],
          ),
          SizedBox(height: 4 * scale),
          Row(
            children: <Widget>[
              Container(
                width: 4,
                height: 4,
                decoration: BoxDecoration(
                  color: hasDiff
                      ? QatColors.redSeaCyan
                      : QatColors.platinum.withValues(alpha: 0.5),
                  shape: BoxShape.circle,
                ),
              ),
              SizedBox(width: 6 * scale),
              Expanded(
                child: Text(
                  wb == null
                      ? 'NO ARTIFACT IN THIS FRAME'
                      : (hasDiff
                            ? '${wb.name} · +${diff.additions} −${diff.deletions} · CANDIDATE DIFF'
                            : '${wb.name} · BASELINE TYPED-C · NO PATCH'),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: qatMono(
                    size: 7.6 * scale,
                    color: QatColors.platinum.withValues(alpha: 0.5),
                    tracking: 1.05,
                    height: 1.2,
                  ),
                ),
              ),
            ],
          ),
          SizedBox(height: 8 * scale),
          Expanded(
            child: wb == null
                ? _PlaneEmpty(
                    scale: scale,
                    line1: 'NO DECOMPILATION IN THIS FRAME',
                    line2: 'Run zword from the Command Deck:  qat analyze <binary>',
                  )
                : hasDiff
                ? _TypedCDiffView(diff: diff, scale: scale)
                : (wb.pseudocode.trim().isEmpty
                      ? _PlaneEmpty(
                          scale: scale,
                          line1: 'NO TYPED-C RETURNED',
                          line2: 'workbench.pseudocode is empty for this artifact.',
                        )
                      : QatCView(source: wb.pseudocode)),
          ),
          SizedBox(height: 6 * scale),
          Text(
            'BASELINE  →  CANDIDATE · zword reconstruction · diff shown as signed ledger evidence',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: qatMono(
              size: 6.9 * scale,
              color: QatColors.platinum.withValues(alpha: 0.34),
              tracking: 0.85,
              height: 1.2,
            ),
          ),
        ],
      ),
    );
  }
}

class _TypedCDiffView extends StatelessWidget {
  const _TypedCDiffView({required this.diff, required this.scale});

  final QatDiff diff;
  final double scale;

  @override
  Widget build(BuildContext context) {
    final double s = scale;
    final List<Widget> rows = <Widget>[];
    for (final QatDiffRow row in diff.rows) {
      if (row.isFullWidth) {
        rows.add(
          Padding(
            padding: EdgeInsets.symmetric(vertical: 2.4 * s),
            child: Text(
              row.fullWidth,
              maxLines: 1,
              softWrap: false,
              overflow: TextOverflow.clip,
              style: qatMono(
                size: 8.5 * s,
                color: row.isHunk
                    ? QatColors.redSeaCyan.withValues(alpha: 0.82)
                    : QatColors.platinum.withValues(alpha: 0.42),
                weight: row.isHunk ? FontWeight.w600 : FontWeight.w400,
                height: 1.35,
              ),
            ),
          ),
        );
        continue;
      }
      if (row.leftKind != QatDiffKind.empty && row.left.isNotEmpty) {
        rows.add(
          _diffRow(row.left, row.leftNumber, '-', QatColors.nabataeanHot, s),
        );
      }
      if (row.rightKind != QatDiffKind.empty && row.right.isNotEmpty) {
        rows.add(
          _diffRow(row.right, row.rightNumber, '+', QatColors.redSeaCyan, s),
        );
      }
    }
    return SingleChildScrollView(
      primary: false,
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        primary: false,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: rows,
        ),
      ),
    );
  }

  Widget _diffRow(
    String text,
    int? number,
    String marker,
    Color accent,
    double s,
  ) {
    final bool isDelete = marker == '-';
    return Container(
      color: accent.withValues(alpha: isDelete ? 0.07 : 0.055),
      padding: EdgeInsets.symmetric(vertical: 1.4 * s, horizontal: 4 * s),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(
            width: 25 * s,
            child: Text(
              number?.toString() ?? '',
              textAlign: TextAlign.right,
              style: qatMono(
                size: 7.6 * s,
                color: QatColors.platinum.withValues(alpha: 0.36),
                height: 1.45,
              ),
            ),
          ),
          SizedBox(width: 6 * s),
          SizedBox(
            width: 10 * s,
            child: Text(
              marker,
              style: qatMono(
                size: 9 * s,
                color: accent,
                weight: FontWeight.w700,
                height: 1.35,
              ),
            ),
          ),
          Text.rich(
            TextSpan(
              children: qatHighlightC(text)
                  .map((InlineSpan span) {
                    final TextSpan ts = span as TextSpan;
                    return TextSpan(
                      text: ts.text,
                      style: ts.style?.copyWith(
                        fontSize: 9.0 * s,
                        height: 1.45,
                      ),
                    );
                  })
                  .toList(growable: false),
            ),
            softWrap: false,
          ),
        ],
      ),
    );
  }
}

class _RightSijillPlane extends StatelessWidget {
  const _RightSijillPlane({
    super.key,
    required this.controller,
    required this.data,
    required this.scale,
    required this.onClose,
  });

  final QatController controller;
  final QatReliefData data;
  final double scale;
  final VoidCallback onClose;

  @override
  Widget build(BuildContext context) {
    final double s = scale;
    final QatSnapshot? snap = controller.snapshot;
    final QatEvidence evidence = snap?.evidence ?? const QatEvidence();
    final List<QatTimelineRecord> rows = controller.timeline;
    final int selected = controller.selectedTimelineIndex;
    final int from = math.max(0, selected - 3);
    final int to = math.min(rows.length, from + 7);
    return _GlassPlaneShell(
      scale: s,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Text(
                'SIJILL // MERKLE-DAG',
                style: qatMono(
                  size: 9.2 * s,
                  color: QatColors.platinumBright,
                  weight: FontWeight.w700,
                  tracking: 1.5,
                  height: 1.15,
                ),
              ),
              const Spacer(),
              _PlaneCloseButton(onTap: onClose, tooltip: 'Close Sijill plane'),
            ],
          ),
          SizedBox(height: 5 * s),
          Row(
            children: <Widget>[
              Container(
                width: 4,
                height: 4,
                decoration: BoxDecoration(
                  color: evidence.verified
                      ? QatColors.redSeaCyan
                      : QatColors.nabataeanHot,
                  shape: BoxShape.circle,
                ),
              ),
              SizedBox(width: 6 * s),
              Expanded(
                child: Text(
                  evidence.verified
                      ? 'CHAIN VERIFIED · MERKLE-DAG · ED25519'
                      : 'CHAIN FAULT · CHECK EVIDENCE',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: qatMono(
                    size: 7.6 * s,
                    color: evidence.verified
                        ? QatColors.redSeaCyan.withValues(alpha: 0.82)
                        : QatColors.nabataeanHot,
                    weight: FontWeight.w600,
                    tracking: 1.0,
                    height: 1.2,
                  ),
                ),
              ),
            ],
          ),
          SizedBox(height: 9 * s),
          Text(
            'HEAD',
            style: qatMono(
              size: 7.0 * s,
              color: QatColors.platinum.withValues(alpha: 0.38),
              tracking: 1.3,
              weight: FontWeight.w600,
            ),
          ),
          SizedBox(height: 2 * s),
          SelectableText(
            evidence.head.isEmpty ? '(empty head)' : evidence.head,
            style: qatMono(
              size: 8.5 * s,
              color: evidence.head.isEmpty
                  ? QatColors.platinum.withValues(alpha: 0.4)
                  : QatColors.platinum.withValues(alpha: 0.86),
              height: 1.4,
            ),
          ),
          SizedBox(height: 6 * s),
          Row(
            children: <Widget>[
              _SheetMetric(
                label: 'OBSERVED',
                value: '${data.observed}',
                color: QatColors.platinum,
                scale: s,
              ),
              SizedBox(width: 12 * s),
              _SheetMetric(
                label: 'INFERRED',
                value: '${data.inferred}',
                color: QatColors.nabataeanHot,
                scale: s,
              ),
              SizedBox(width: 12 * s),
              _SheetMetric(
                label: 'RECORDS',
                value: '${data.records}',
                color: QatColors.redSeaCyan,
                scale: s,
              ),
            ],
          ),
          SizedBox(height: 10 * s),
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  'TIME MACHINE // SIJILL DAG',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: qatMono(
                    size: 7.0 * s,
                    color: QatColors.sealedGold.withValues(alpha: 0.78),
                    weight: FontWeight.w700,
                    tracking: 1.3,
                    height: 1.2,
                  ),
                ),
              ),
              SizedBox(width: 8 * s),
              Text(
                'DRAG · SCRUB',
                style: qatMono(
                  size: 6.2 * s,
                  color: QatColors.platinum.withValues(alpha: 0.34),
                  tracking: 0.9,
                  height: 1.2,
                ),
              ),
            ],
          ),
          SizedBox(height: 2 * s),
          _MiniScrubber(
            controller: controller,
            rows: rows,
            selectedIndex: selected,
            scale: s,
          ),
          SizedBox(height: 7 * s),
          Row(
            children: <Widget>[
              Expanded(
                child: _CorePillButton(
                  key: const ValueKey<String>('core-step-back'),
                  label: '‹ REWIND',
                  tone: QatColors.platinum,
                  onTap: rows.isEmpty ? null : () => _step(controller, -1),
                ),
              ),
              SizedBox(width: 5 * s),
              Expanded(
                child: _CorePillButton(
                  key: const ValueKey<String>('core-live'),
                  label: controller.isTimeTravel ? 'RETURN LIVE' : 'LIVE HEAD',
                  tone: QatColors.redSeaCyan,
                  onTap: controller.isTimeTravel
                      ? () => unawaited(controller.returnToLive())
                      : null,
                ),
              ),
              SizedBox(width: 5 * s),
              Expanded(
                child: _CorePillButton(
                  key: const ValueKey<String>('core-step-forward'),
                  label: 'REPLAY ›',
                  tone: QatColors.sandstoneWarm,
                  onTap: rows.isEmpty ? null : () => _step(controller, 1),
                ),
              ),
            ],
          ),
          SizedBox(height: 8 * s),
          Row(
            children: <Widget>[
              Expanded(
                child: _CorePillButton(
                  key: const ValueKey<String>('core-export-proof'),
                  label: controller.busyProof
                      ? 'SEALING PROOF…'
                      : 'VERIFY & SEAL PROOF',
                  leading: '✦',
                  tone: QatColors.redSeaCyan,
                  busy: controller.busyProof,
                  onTap: controller.busyProof
                      ? null
                      : () => unawaited(controller.exportProof('json')),
                ),
              ),
            ],
          ),
          if (data.proofVerified) ...<Widget>[
            SizedBox(height: 6 * s),
            Row(
              children: <Widget>[
                Container(
                  width: 5,
                  height: 5,
                  decoration: BoxDecoration(
                    color: QatColors.sealedGold,
                    shape: BoxShape.circle,
                    boxShadow: <BoxShadow>[
                      BoxShadow(
                        color: QatColors.sealedGold.withValues(alpha: 0.6),
                        blurRadius: 6,
                      ),
                    ],
                  ),
                ),
                SizedBox(width: 6 * s),
                Expanded(
                  child: Text(
                    'SEALED · VERIFIED · ${_short(data.proofSha, 16)}',
                    key: const ValueKey<String>('core-plane-seal'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: qatMono(
                      size: 7.7 * s,
                      color: QatColors.sealedGold,
                      weight: FontWeight.w700,
                      tracking: 1.0,
                      height: 1.2,
                    ),
                  ),
                ),
              ],
            ),
          ],
          SizedBox(height: 10 * s),
          Row(
            children: <Widget>[
              Text(
                'LEDGER FRAME',
                style: qatMono(
                  size: 7.0 * s,
                  color: QatColors.platinum.withValues(alpha: 0.38),
                  tracking: 1.25,
                  weight: FontWeight.w600,
                ),
              ),
              const Spacer(),
              Text(
                controller.isTimeTravel ? 'REPLAY · CHECKOUT' : 'LIVE · HEAD',
                style: qatMono(
                  size: 7.0 * s,
                  color: controller.isTimeTravel
                      ? QatColors.sandstoneWarm
                      : QatColors.redSeaCyan,
                  weight: FontWeight.w600,
                  tracking: 1.0,
                  height: 1.2,
                ),
              ),
            ],
          ),
          SizedBox(height: 4 * s),
          Expanded(
            child: rows.isEmpty
                ? _PlaneEmpty(
                    scale: s,
                    line1: 'NO LEDGER RECORDS',
                    line2: 'The Merkle-DAG is empty; mint a scope or run a command.',
                  )
                : SingleChildScrollView(
                    primary: false,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: <Widget>[
                        for (int index = from; index < to; index++)
                          _SijillRow(
                            key: ValueKey<String>('core-sijill-row-$index'),
                            row: rows[index],
                            index: index,
                            selected: index == selected,
                            scale: s,
                            onTap: () =>
                                unawaited(controller.checkoutAt(index)),
                          ),
                        if (rows.length > to) ...<Widget>[
                          SizedBox(height: 4 * s),
                          Text(
                            '+ ${rows.length - to} MORE RECORDS · use [ and ] to step',
                            style: qatMono(
                              size: 7.0 * s,
                              color: QatColors.platinum.withValues(alpha: 0.36),
                              tracking: 0.7,
                              height: 1.2,
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
          ),
          SizedBox(height: 8 * s),
          Container(
            height: 1,
            color: QatColors.platinum.withValues(alpha: 0.08),
          ),
          SizedBox(height: 8 * s),
          _EscrowImmunityLane(
            key: const ValueKey<String>('core-escrow-immunity-lane'),
            scale: s,
            steps: buildEscrowImmunityLane(controller.liveEvents),
          ),
          SizedBox(height: 6 * s),
          Text(
            'Scroll wheel over the relief or use [ ] to time-travel · R replay',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: qatMono(
              size: 6.8 * s,
              color: QatColors.platinum.withValues(alpha: 0.32),
              tracking: 0.7,
              height: 1.2,
            ),
          ),
        ],
      ),
    );
  }

  void _step(QatController controller, int delta) {
    final List<QatTimelineRecord> rows = controller.timeline;
    if (rows.isEmpty) return;
    final int target = (controller.selectedTimelineIndex + delta)
        .clamp(0, rows.length)
        .toInt();
    if (target >= rows.length) {
      unawaited(controller.returnToLive());
    } else {
      unawaited(controller.checkoutAt(target));
    }
  }
}

/// Compact escrow → check → release → immunity-capsule lane in the Sijill
/// plane (THE RELIEF HUD). Mirrors the docs/verify.html "Escrow & immunity
/// timeline" simulation; it is labelled DEMO because no escrow file or capsule
/// is read. When the existing live feed has events, a sixth LIVE node is
/// appended and toned by the latest event.
class _EscrowImmunityLane extends StatefulWidget {
  const _EscrowImmunityLane({
    super.key,
    required this.scale,
    required this.steps,
  });

  final double scale;
  final List<QatEscrowLaneStep> steps;

  @override
  State<_EscrowImmunityLane> createState() => _EscrowImmunityLaneState();
}

class _EscrowImmunityLaneState extends State<_EscrowImmunityLane> {
  int _selected = 0;

  Color _tone(QatLaneTone tone) => switch (tone) {
    QatLaneTone.gold => QatColors.sealedGold,
    QatLaneTone.cyan => QatColors.redSeaCyan,
    QatLaneTone.crimson => QatColors.nabataeanHot,
  };

  @override
  Widget build(BuildContext context) {
    final double s = widget.scale;
    final List<QatEscrowLaneStep> steps = widget.steps;
    if (steps.isEmpty) return const SizedBox.shrink();
    final int index = _selected.clamp(0, steps.length - 1);
    final QatEscrowLaneStep step = steps[index];
    final Color stepTone = _tone(step.tone);
    final int liveCount = steps.where((QatEscrowLaneStep e) => e.live).length;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Row(
          children: <Widget>[
            Text(
              'ESCROW · IMMUNITY // TIMELINE',
              style: qatMono(
                size: 6.9 * s,
                color: QatColors.sealedGold.withValues(alpha: 0.86),
                weight: FontWeight.w700,
                tracking: 1.1,
                height: 1.15,
              ),
            ),
            const Spacer(),
            Text(
              liveCount > 0 ? 'DEMO + LIVE $liveCount' : 'SIM · DEMO',
              style: qatMono(
                size: 6.2 * s,
                color: QatColors.sealedGold.withValues(alpha: 0.64),
                weight: FontWeight.w600,
                tracking: 0.9,
                height: 1.15,
              ),
            ),
          ],
        ),
        SizedBox(height: 6 * s),
        SizedBox(
          height: 35 * s,
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              for (int i = 0; i < steps.length; i++)
                Expanded(child: _buildNode(steps[i], i, index, s)),
            ],
          ),
        ),
        SizedBox(height: 2 * s),
        Row(
          children: <Widget>[
            Expanded(
              child: Text(
                '${step.lane} · ${step.detail}',
                key: const ValueKey<String>('core-escrow-lane-detail'),
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: qatMono(
                  size: 7.1 * s,
                  color: stepTone.withValues(alpha: 0.88),
                  tracking: 0.25,
                  height: 1.35,
                ),
              ),
            ),
            _laneArrow(
              '‹',
              index > 0,
              () => setState(() => _selected = index - 1),
              s,
              'Previous escrow timeline step',
            ),
            SizedBox(width: 2 * s),
            Text(
              '${index + 1}/${steps.length}',
              style: qatMono(
                size: 6.6 * s,
                color: QatColors.platinum.withValues(alpha: 0.42),
                height: 1.15,
              ),
            ),
            SizedBox(width: 2 * s),
            _laneArrow(
              '›',
              index < steps.length - 1,
              () => setState(() => _selected = index + 1),
              s,
              'Next escrow timeline step',
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildNode(QatEscrowLaneStep step, int i, int selected, double s) {
    final Color tone = _tone(step.tone);
    final bool active = i == selected;
    final bool past = i < selected;
    return InkWell(
      key: ValueKey<String>('core-escrow-lane-step-$i'),
      onTap: () => setState(() => _selected = i),
      borderRadius: BorderRadius.circular(4),
      child: Padding(
        padding: EdgeInsets.only(right: 3 * s),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Row(
              children: <Widget>[
                Container(
                  width: 5.5 * s,
                  height: 5.5 * s,
                  decoration: BoxDecoration(
                    color: (active || past) ? tone : QatColors.abyss,
                    shape: BoxShape.circle,
                    border: Border.all(
                      color: tone.withValues(alpha: active ? 1.0 : 0.55),
                      width: 0.8,
                    ),
                    boxShadow: active
                        ? <BoxShadow>[
                            BoxShadow(
                              color: tone.withValues(alpha: 0.55),
                              blurRadius: 7,
                            ),
                          ]
                        : null,
                  ),
                ),
                if (i < widget.steps.length - 1)
                  Expanded(
                    child: Container(
                      height: 1,
                      color: tone.withValues(alpha: 0.26),
                    ),
                  ),
              ],
            ),
            SizedBox(height: 3 * s),
            Text(
              (i + 1).toString().padLeft(2, '0'),
              style: qatMono(
                size: 6.0 * s,
                color: QatColors.platinum.withValues(alpha: 0.33),
                tracking: 0.4,
                height: 1.1,
              ),
            ),
            Text(
              step.tag,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: qatMono(
                size: 6.3 * s,
                color: tone.withValues(alpha: active ? 1.0 : 0.66),
                weight: FontWeight.w700,
                tracking: 0.7,
                height: 1.15,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _laneArrow(
    String glyph,
    bool enabled,
    VoidCallback onTap,
    double s,
    String tip,
  ) {
    return Tooltip(
      message: tip,
      child: InkWell(
        onTap: enabled ? onTap : null,
        borderRadius: BorderRadius.circular(4),
        child: Padding(
          padding: EdgeInsets.symmetric(horizontal: 4 * s, vertical: 1 * s),
          child: Text(
            glyph,
            style: qatMono(
              size: 10.5 * s,
              color: enabled
                  ? QatColors.platinum.withValues(alpha: 0.72)
                  : QatColors.platinum.withValues(alpha: 0.18),
              height: 1.0,
            ),
          ),
        ),
      ),
    );
  }
}

class _SijillRow extends StatelessWidget {
  const _SijillRow({
    super.key,
    required this.row,
    required this.index,
    required this.selected,
    required this.scale,
    required this.onTap,
  });

  final QatTimelineRecord row;
  final int index;
  final bool selected;
  final double scale;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final double s = scale;
    final Color color = row.isObserved
        ? QatColors.platinum
        : QatColors.nabataeanHot;
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(8 * s),
      child: Container(
        padding: EdgeInsets.symmetric(horizontal: 5 * s, vertical: 4.5 * s),
        decoration: BoxDecoration(
          color: selected
              ? QatColors.redSeaCyan.withValues(alpha: 0.08)
              : Colors.transparent,
          border: Border(
            left: BorderSide(
              color: selected ? QatColors.redSeaCyan : Colors.transparent,
              width: 1.5,
            ),
          ),
        ),
        child: Row(
          children: <Widget>[
            SizedBox(
              width: 25 * s,
              child: Text(
                '#${row.sequence.toString().padLeft(3, '0')}',
                style: qatMono(
                  size: 7.5 * s,
                  color: selected
                      ? QatColors.redSeaCyan
                      : QatColors.platinum.withValues(alpha: 0.42),
                  weight: FontWeight.w600,
                  height: 1.2,
                ),
              ),
            ),
            Container(
              width: 4,
              height: 4,
              decoration: BoxDecoration(
                color: color.withValues(alpha: selected ? 0.95 : 0.65),
                shape: BoxShape.circle,
              ),
            ),
            SizedBox(width: 6 * s),
            Expanded(
              child: Text(
                row.label.isEmpty ? row.typeLabel : row.label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: qatMono(
                  size: 8.0 * s,
                  color: selected
                      ? QatColors.platinumBright
                      : QatColors.platinum.withValues(alpha: 0.72),
                  height: 1.25,
                ),
              ),
            ),
            SizedBox(width: 4 * s),
            Text(
              row.isObserved ? 'OBS' : 'INF',
              style: qatMono(
                size: 6.6 * s,
                color: color.withValues(alpha: 0.7),
                weight: FontWeight.w600,
                tracking: 0.5,
                height: 1.2,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _MiniScrubber extends StatefulWidget {
  const _MiniScrubber({
    required this.controller,
    required this.rows,
    required this.selectedIndex,
    required this.scale,
  });

  final QatController controller;
  final List<QatTimelineRecord> rows;
  final int selectedIndex;
  final double scale;

  @override
  State<_MiniScrubber> createState() => _MiniScrubberState();
}

class _MiniScrubberState extends State<_MiniScrubber> {
  DateTime _lastScrub = DateTime.fromMillisecondsSinceEpoch(0);

  void _scrubTo(Offset local, {bool force = false}) {
    final List<QatTimelineRecord> rows = widget.rows;
    if (rows.isEmpty) return;
    if (!force) {
      final DateTime now = DateTime.now();
      if (now.difference(_lastScrub).inMilliseconds < 90) return;
      _lastScrub = now;
    }
    final RenderBox? box = context.findRenderObject() as RenderBox?;
    final double width = box?.size.width ?? 1;
    final int target = ((local.dx / width) * rows.length)
        .round()
        .clamp(0, rows.length)
        .toInt();
    if (target >= rows.length) {
      unawaited(widget.controller.returnToLive());
    } else {
      unawaited(widget.controller.checkoutAt(target));
    }
  }

  @override
  Widget build(BuildContext context) {
    return GestureDetector(
      key: const ValueKey<String>('core-scrubber'),
      behavior: HitTestBehavior.opaque,
      onTapUp: (TapUpDetails details) =>
          _scrubTo(details.localPosition, force: true),
      onHorizontalDragUpdate: (DragUpdateDetails details) =>
          _scrubTo(details.localPosition),
      child: SizedBox(
        height: 42 * widget.scale,
        width: double.infinity,
        child: CustomPaint(
          painter: _MiniScrubberPainter(
            rows: widget.rows,
            selectedIndex: widget.selectedIndex,
            scale: widget.scale,
          ),
        ),
      ),
    );
  }
}

/// Time machine over the Sijill Merkle-DAG.
///
/// Each ledger record is a diamond node staggered across two lanes; sequential
/// hash links and faint gold skip links (i → i+2) expose the DAG's parent
/// topology. Tap or drag the scrubber to checkout a historical frame; the gold
/// hairline is the time cursor, cyan marks the live head.
class _MiniScrubberPainter extends CustomPainter {
  const _MiniScrubberPainter({
    required this.rows,
    required this.selectedIndex,
    required this.scale,
  });

  final List<QatTimelineRecord> rows;
  final int selectedIndex;
  final double scale;

  @override
  void paint(Canvas canvas, Size size) {
    final double s = scale;
    final double top = 9 * s;
    final double baseY = size.height * 0.62;
    final double left = 8 * s;
    final double right = size.width - 10 * s;
    final double usable = math.max(1.0, right - left);
    canvas.drawLine(
      Offset(left, baseY),
      Offset(right, baseY),
      Paint()
        ..strokeWidth = 0.8
        ..color = QatColors.platinum.withValues(alpha: 0.14),
    );
    if (rows.isEmpty) {
      final TextPainter empty = TextPainter(
        text: TextSpan(
          text: 'NO LEDGER RECORDS // EMPTY DAG',
          style: qatMono(
            size: 7.4 * s,
            color: QatColors.platinum.withValues(alpha: 0.35),
            tracking: 0.8,
          ),
        ),
        textDirection: TextDirection.ltr,
      )..layout();
      empty.paint(canvas, Offset(left, baseY - empty.height - 2));
      return;
    }
    final int count = rows.length;
    final double step = usable / count;
    double xOf(int i) => left + step * (i + 0.5);
    double yOf(int i) => baseY + (i.isEven ? -5.2 : 4.4) * s;
    final List<Offset> pts = <Offset>[
      for (int i = 0; i < count; i++) Offset(xOf(i), yOf(i)),
    ];

    // Merkle skip links (i → i+2): the DAG's extra parent edges.
    final Paint skip = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 0.65
      ..color = QatColors.sealedGold.withValues(alpha: 0.20);
    for (int i = 0; i + 2 < count; i++) {
      final Offset a = pts[i];
      final Offset b = pts[i + 2];
      canvas.drawPath(
        Path()
          ..moveTo(a.dx, a.dy)
          ..quadraticBezierTo((a.dx + b.dx) / 2, baseY - 13 * s, b.dx, b.dy),
        skip,
      );
    }
    // Sequential hash links.
    for (int i = 0; i + 1 < count; i++) {
      final Offset a = pts[i];
      final Offset b = pts[i + 1];
      final bool tainted = !rows[i + 1].isObserved;
      canvas.drawPath(
        Path()
          ..moveTo(a.dx, a.dy)
          ..quadraticBezierTo((a.dx + b.dx) / 2, baseY + 4 * s, b.dx, b.dy),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.85
          ..color = (tainted ? QatColors.shockCrimson : QatColors.filamentCyan)
              .withValues(alpha: tainted ? 0.55 : 0.32),
      );
    }
    // Nodes: platinum observed, crimson inferred, gold for the selected frame.
    for (int i = 0; i < count; i++) {
      final QatTimelineRecord row = rows[i];
      final bool selected = i == selectedIndex;
      final Color color = row.isObserved
          ? QatColors.platinum
          : QatColors.shockCrimson;
      final double r = selected ? 4.6 * s : 3.0 * s;
      final Offset p = pts[i];
      if (selected) {
        canvas.drawCircle(
          p,
          10 * s,
          Paint()
            ..color = QatColors.sealedGold.withValues(alpha: 0.15)
            ..maskFilter = MaskFilter.blur(BlurStyle.normal, 7 * s),
        );
        canvas.drawCircle(
          p,
          6.6 * s,
          Paint()
            ..style = PaintingStyle.stroke
            ..strokeWidth = 1.2
            ..color = QatColors.sealedGold,
        );
      }
      final Path diamond = Path()
        ..moveTo(p.dx, p.dy - r)
        ..lineTo(p.dx + r, p.dy)
        ..lineTo(p.dx, p.dy + r)
        ..lineTo(p.dx - r, p.dy)
        ..close();
      canvas.drawPath(
        diamond,
        Paint()
          ..color = selected
              ? QatColors.sealedGold
              : color.withValues(alpha: 0.92),
      );
      canvas.drawPath(
        diamond,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.7
          ..color = QatColors.abyss.withValues(alpha: 0.8),
      );
    }
    // Live head node at the end of the DAG.
    final bool live = selectedIndex >= count;
    final double liveX = right;
    final Path head = Path()
      ..moveTo(liveX, baseY - 6 * s)
      ..lineTo(liveX + 6 * s, baseY)
      ..lineTo(liveX, baseY + 6 * s)
      ..lineTo(liveX - 6 * s, baseY)
      ..close();
    canvas.drawPath(
      head,
      Paint()..color = live ? QatColors.filamentCyan : QatColors.abyssGlass,
    );
    canvas.drawPath(
      head,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.1
        ..color = live
            ? QatColors.filamentCyan
            : QatColors.platinum.withValues(alpha: 0.55),
    );
    if (live) {
      canvas.drawCircle(
        Offset(liveX, baseY),
        13 * s,
        Paint()
          ..color = QatColors.filamentCyan.withValues(alpha: 0.12)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 8 * s),
      );
    }
    // Gold time cursor through the selected DAG node; cyan at the live head.
    final bool onHead = selectedIndex >= count;
    final double clamped = selectedIndex.clamp(0, count - 1).toDouble();
    final double cursorX = onHead
        ? liveX
        : xOf(selectedIndex.clamp(0, count - 1));
    final Color cursor = onHead ? QatColors.filamentCyan : QatColors.sealedGold;
    canvas.drawLine(
      Offset(cursorX, top + 1 * s),
      Offset(cursorX, size.height - 2 * s),
      Paint()
        ..strokeWidth = 1.15
        ..color = cursor.withValues(alpha: 0.85),
    );
    final double knobY = onHead ? baseY : yOf(clamped.toInt());
    canvas.drawCircle(Offset(cursorX, knobY), 3.0 * s, Paint()..color = cursor);
    // Time label above the cursor.
    final String label = onHead
        ? 'LIVE · HEAD'
        : 'FRAME #${rows[selectedIndex.clamp(0, count - 1)].sequence.toString().padLeft(3, '0')}';
    final TextPainter tp = TextPainter(
      text: TextSpan(
        text: label,
        style: qatMono(
          size: 6.9 * s,
          color: cursor,
          weight: FontWeight.w700,
          tracking: 0.9,
          height: 1.2,
        ),
      ),
      textDirection: TextDirection.ltr,
    )..layout();
    final double lx = (cursorX - tp.width / 2).clamp(
      left,
      math.max(left, right - tp.width),
    );
    tp.paint(canvas, Offset(lx, 0));
    // Endpoint labels.
    final TextPainter genesis = TextPainter(
      text: TextSpan(
        text: 'GENESIS',
        style: qatMono(
          size: 5.8 * s,
          color: QatColors.platinum.withValues(alpha: 0.3),
          tracking: 0.9,
        ),
      ),
      textDirection: TextDirection.ltr,
    )..layout();
    genesis.paint(canvas, Offset(left, size.height - genesis.height));
    final TextPainter liveLabel = TextPainter(
      text: TextSpan(
        text: 'LIVE',
        style: qatMono(
          size: 5.8 * s,
          color: (onHead ? QatColors.filamentCyan : QatColors.platinum)
              .withValues(alpha: 0.42),
          tracking: 0.9,
        ),
      ),
      textDirection: TextDirection.ltr,
    )..layout();
    liveLabel.paint(
      canvas,
      Offset(right - liveLabel.width, size.height - liveLabel.height),
    );
  }

  @override
  bool shouldRepaint(covariant _MiniScrubberPainter oldDelegate) =>
      oldDelegate.rows != rows ||
      oldDelegate.selectedIndex != selectedIndex ||
      oldDelegate.scale != scale;
}

class _PlaneCloseButton extends StatelessWidget {
  const _PlaneCloseButton({required this.onTap, required this.tooltip});

  final VoidCallback onTap;
  final String tooltip;

  @override
  Widget build(BuildContext context) {
    return Tooltip(
      message: tooltip,
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(12),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
          child: Text(
            '×',
            style: qatMono(
              size: 14,
              color: QatColors.platinum.withValues(alpha: 0.6),
              height: 1.0,
            ),
          ),
        ),
      ),
    );
  }
}

class _PlaneEmpty extends StatelessWidget {
  const _PlaneEmpty({
    required this.scale,
    required this.line1,
    required this.line2,
  });

  final double scale;
  final String line1;
  final String line2;

  @override
  Widget build(BuildContext context) {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Text(
            line1,
            textAlign: TextAlign.center,
            style: qatMono(
              size: 8.8 * scale,
              color: QatColors.platinum.withValues(alpha: 0.72),
              tracking: 1.2,
              weight: FontWeight.w600,
              height: 1.3,
            ),
          ),
          const SizedBox(height: 7),
          Text(
            line2,
            textAlign: TextAlign.center,
            style: qatMono(
              size: 8.0 * scale,
              color: QatColors.platinum.withValues(alpha: 0.42),
              height: 1.5,
            ),
          ),
        ],
      ),
    );
  }
}

class _SheetMetric extends StatelessWidget {
  const _SheetMetric({
    required this.label,
    required this.value,
    required this.color,
    required this.scale,
  });

  final String label;
  final String value;
  final Color color;
  final double scale;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Text(
          label,
          style: qatMono(
            size: 6.7 * scale,
            color: QatColors.platinum.withValues(alpha: 0.38),
            tracking: 1.0,
            weight: FontWeight.w600,
            height: 1.15,
          ),
        ),
        const SizedBox(height: 1),
        Text(
          value,
          style: qatText(
            size: 15 * scale,
            color: color,
            weight: FontWeight.w600,
            height: 1.05,
          ),
        ),
      ],
    );
  }
}

// -----------------------------------------------------------------------------
// Evidence sheet (overlaid by the shell on selection)
// -----------------------------------------------------------------------------

class CoreEvidenceSheet extends StatelessWidget {
  const CoreEvidenceSheet({
    super.key,
    required this.record,
    this.node,
    required this.evidence,
    required this.ledgerKey,
    required this.scale,
    required this.onReplay,
    required this.onVerify,
    required this.onClose,
    this.isReplay = false,
  });

  final QatTimelineRecord record;
  final QatNode? node;
  final QatEvidence evidence;
  final String ledgerKey;
  final double scale;
  final VoidCallback onReplay;
  final VoidCallback onVerify;
  final VoidCallback onClose;
  final bool isReplay;

  @override
  Widget build(BuildContext context) {
    final double s = scale;
    final bool observed = record.isObserved;
    final Color color = observed ? QatColors.platinum : QatColors.nabataeanHot;
    final List<MapEntry<String, dynamic>> attributes =
        node?.attributes.entries.take(5).toList(growable: false) ??
        const <MapEntry<String, dynamic>>[];
    return _GlassPlaneShell(
      scale: s,
      blurSigma: 28,
      child: SingleChildScrollView(
        key: const ValueKey<String>('core-evidence-sheet'),
        primary: false,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Row(
              children: <Widget>[
                Container(
                  width: 4,
                  height: 4,
                  decoration: BoxDecoration(
                    color: color,
                    shape: BoxShape.circle,
                  ),
                ),
                SizedBox(width: 6 * s),
                Expanded(
                  child: Text(
                    'EVIDENCE SHEET',
                    style: qatMono(
                      size: 8.4 * s,
                      color: QatColors.platinum.withValues(alpha: 0.6),
                      tracking: 1.7,
                      weight: FontWeight.w600,
                      height: 1.2,
                    ),
                  ),
                ),
                InkWell(
                  key: const ValueKey<String>('core-sheet-close'),
                  onTap: onClose,
                  borderRadius: BorderRadius.circular(12),
                  child: Padding(
                    padding: EdgeInsets.symmetric(
                      horizontal: 6 * s,
                      vertical: 2 * s,
                    ),
                    child: Text(
                      '×',
                      style: qatMono(
                        size: 15 * s,
                        color: QatColors.platinum.withValues(alpha: 0.66),
                        height: 1.0,
                      ),
                    ),
                  ),
                ),
              ],
            ),
            SizedBox(height: 8 * s),
            Text(
              '#${record.sequence.toString().padLeft(3, '0')}',
              style: qatMono(
                size: 9.0 * s,
                color: QatColors.redSeaCyan,
                weight: FontWeight.w700,
                tracking: 1.4,
                height: 1.2,
              ),
            ),
            SizedBox(height: 4 * s),
            Text(
              node?.title ?? record.label,
              style: qatText(
                size: 19 * s,
                color: QatColors.platinumBright,
                weight: FontWeight.w600,
                tracking: 0.35,
                height: 1.2,
              ),
            ),
            SizedBox(height: 7 * s),
            Wrap(
              spacing: 6 * s,
              runSpacing: 5 * s,
              children: <Widget>[
                _SheetTag(
                  label: record.typeLabel,
                  color: QatColors.platinum,
                  scale: s,
                ),
                _SheetTag(label: record.evidenceLabel, color: color, scale: s),
                _SheetTag(
                  label: isReplay ? 'HISTORICAL CHECKOUT' : 'LIVE SELECTION',
                  color: isReplay
                      ? QatColors.sandstoneWarm
                      : QatColors.redSeaCyan,
                  scale: s,
                ),
              ],
            ),
            SizedBox(height: 12 * s),
            Container(
              height: 1,
              color: QatColors.platinum.withValues(alpha: 0.12),
            ),
            SizedBox(height: 10 * s),
            _SheetField(label: 'RECORD ID', value: record.id, scale: s),
            SizedBox(height: 7 * s),
            _SheetField(
              label: 'SHA-256',
              value: record.sha256.isEmpty ? '—' : record.sha256,
              scale: s,
              color: QatColors.redSeaCyan.withValues(alpha: 0.86),
            ),
            if (node != null && node!.blake3.isNotEmpty) ...<Widget>[
              SizedBox(height: 7 * s),
              _SheetField(label: 'BLAKE3', value: node!.blake3, scale: s),
            ],
            SizedBox(height: 7 * s),
            _SheetField(
              label: 'CREATED',
              value: qatStampUtc(record.createdUtc),
              scale: s,
            ),
            if (node != null && node!.parents.isNotEmpty) ...<Widget>[
              SizedBox(height: 7 * s),
              _SheetField(
                label: 'PARENTS',
                value: node!.parents.join(' · '),
                scale: s,
              ),
            ],
            SizedBox(height: 12 * s),
            Container(
              height: 1,
              color: QatColors.platinum.withValues(alpha: 0.12),
            ),
            SizedBox(height: 10 * s),
            Row(
              children: <Widget>[
                Expanded(
                  child: Text(
                    'SIGNATURE STATE',
                    style: qatMono(
                      size: 7.1 * s,
                      color: QatColors.platinum.withValues(alpha: 0.38),
                      tracking: 1.2,
                      weight: FontWeight.w600,
                      height: 1.2,
                    ),
                  ),
                ),
                Container(
                  width: 5,
                  height: 5,
                  decoration: BoxDecoration(
                    color: evidence.verified
                        ? QatColors.sealedGold
                        : QatColors.shockCrimson,
                    shape: BoxShape.circle,
                    boxShadow: <BoxShadow>[
                      if (evidence.verified)
                        BoxShadow(
                          color: QatColors.sealedGold.withValues(alpha: 0.55),
                          blurRadius: 6,
                        ),
                    ],
                  ),
                ),
                SizedBox(width: 5 * s),
                Text(
                  evidence.verified ? 'CHAIN VERIFIED' : 'CHAIN INVALID',
                  key: const ValueKey<String>('core-sheet-signature'),
                  style: qatMono(
                    size: 8.0 * s,
                    color: evidence.verified
                        ? QatColors.sealedGold
                        : QatColors.shockCrimson,
                    weight: FontWeight.w700,
                    tracking: 0.8,
                    height: 1.2,
                  ),
                ),
              ],
            ),
            SizedBox(height: 4 * s),
            Text(
              evidence.verified
                  ? 'Ed25519 / BLAKE3 ledger signature valid · key ${_short(ledgerKey, 16)}'
                  : 'Chain verification failed · do not treat this record as trusted${evidence.issues.isEmpty ? '' : ' · ${evidence.issues.first}'}',
              style: qatMono(
                size: 7.7 * s,
                color: evidence.verified
                    ? QatColors.platinum.withValues(alpha: 0.48)
                    : QatColors.nabataeanHot.withValues(alpha: 0.86),
                height: 1.45,
              ),
            ),
            if (attributes.isNotEmpty) ...<Widget>[
              SizedBox(height: 11 * s),
              Container(
                height: 1,
                color: QatColors.platinum.withValues(alpha: 0.12),
              ),
              SizedBox(height: 8 * s),
              Text(
                'ATTRIBUTES',
                style: qatMono(
                  size: 7.1 * s,
                  color: QatColors.platinum.withValues(alpha: 0.38),
                  tracking: 1.2,
                  weight: FontWeight.w600,
                  height: 1.2,
                ),
              ),
              SizedBox(height: 4 * s),
              for (final MapEntry<String, dynamic> entry in attributes)
                Padding(
                  padding: EdgeInsets.only(bottom: 3 * s),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      SizedBox(
                        width: 76 * s,
                        child: Text(
                          entry.key,
                          style: qatMono(
                            size: 7.8 * s,
                            color: QatColors.platinum.withValues(alpha: 0.4),
                            height: 1.4,
                          ),
                        ),
                      ),
                      Expanded(
                        child: Text(
                          _attributeText(entry.value),
                          style: qatMono(
                            size: 8.2 * s,
                            color: QatColors.platinum.withValues(alpha: 0.76),
                            height: 1.4,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
            ],
            SizedBox(height: 13 * s),
            Wrap(
              spacing: 7 * s,
              runSpacing: 7 * s,
              children: <Widget>[
                _CorePillButton(
                  key: const ValueKey<String>('core-sheet-replay'),
                  label: 'REPLAY THIS FRAME',
                  leading: '↺',
                  tone: QatColors.sandstoneWarm,
                  onTap: onReplay,
                ),
                _CorePillButton(
                  key: const ValueKey<String>('core-sheet-verify'),
                  label: 'VERIFY & SEAL PROOF',
                  leading: '✦',
                  tone: QatColors.redSeaCyan,
                  onTap: onVerify,
                ),
              ],
            ),
            SizedBox(height: 8 * s),
            Text(
              'Esc closes · R replays this frame · clicking empty void closes',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: qatMono(
                size: 6.8 * s,
                color: QatColors.platinum.withValues(alpha: 0.3),
                tracking: 0.6,
                height: 1.2,
              ),
            ),
          ],
        ),
      ),
    );
  }

  static String _attributeText(dynamic value) {
    if (value == null) return '—';
    final String text = value is String ? value : value.toString();
    return text.length > 120 ? '${text.substring(0, 119)}…' : text;
  }
}

class _SheetTag extends StatelessWidget {
  const _SheetTag({
    required this.label,
    required this.color,
    required this.scale,
  });

  final String label;
  final Color color;
  final double scale;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: EdgeInsets.symmetric(horizontal: 7 * scale, vertical: 3 * scale),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Text(
        label,
        style: qatMono(
          size: 7.4 * scale,
          color: color,
          weight: FontWeight.w600,
          tracking: 0.9,
          height: 1.15,
        ),
      ),
    );
  }
}

class _SheetField extends StatelessWidget {
  const _SheetField({
    required this.label,
    required this.value,
    required this.scale,
    this.color,
  });

  final String label;
  final String value;
  final double scale;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text(
          label,
          style: qatMono(
            size: 7.0 * scale,
            color: QatColors.platinum.withValues(alpha: 0.38),
            tracking: 1.2,
            weight: FontWeight.w600,
            height: 1.2,
          ),
        ),
        SizedBox(height: 2 * scale),
        SelectableText(
          value,
          style: qatMono(
            size: 8.6 * scale,
            color: color ?? QatColors.platinum.withValues(alpha: 0.78),
            height: 1.4,
          ),
        ),
      ],
    );
  }
}

// -----------------------------------------------------------------------------
// Boot and offline states
// -----------------------------------------------------------------------------

QatReliefData _emptyReliefData({bool degraded = false}) {
  return QatReliefData.derive(
    snapshot: null,
    topology: const QatTopology(),
    frameRecords: const <QatTimelineRecord>[],
    displayedRecords: 0,
    replay: false,
    syncError: degraded ? 'offline' : '',
    lastProof: null,
  );
}

class CoreBootView extends StatelessWidget {
  const CoreBootView({super.key, this.motion = true});

  final bool motion;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final Size size = Size(constraints.maxWidth, constraints.maxHeight);
        final double s = _uiScale(size);
        final QatReliefData data = _emptyReliefData();
        return Stack(
          fit: StackFit.expand,
          children: <Widget>[
            const RepaintBoundary(
              child: CustomPaint(painter: QatCoreBackdropPainter()),
            ),
            TweenAnimationBuilder<double>(
              tween: Tween<double>(begin: 0.22, end: 1.0),
              duration: motion
                  ? const Duration(milliseconds: 1200)
                  : Duration.zero,
              curve: Curves.easeOutCubic,
              builder: (BuildContext context, double value, Widget? child) {
                final double progress = motion ? value : 0.72;
                return ClipRect(
                  key: const ValueKey<String>('core-boot'),
                  clipper: _BootRevealClipper(progress),
                  child: Opacity(
                    opacity: 0.3 + 0.7 * progress,
                    child: CustomPaint(
                      painter: QatReliefTerrainPainter(data: data),
                    ),
                  ),
                );
              },
            ),
            IgnorePointer(
              child: CustomPaint(painter: SpatialDeckPainter(data: data)),
            ),
            Positioned(
              left: 28 * s,
              top: 22 * s,
              child: _CoreBrandLockup(scale: s),
            ),
            Center(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Text(
                    'INITIALIZING TRUST CORE',
                    key: const ValueKey<String>('core-boot-label'),
                    style: qatMono(
                      size: 11.0 * s,
                      color: QatColors.platinumBright.withValues(alpha: 0.88),
                      tracking: 3.4 * s,
                      weight: FontWeight.w600,
                      height: 1.2,
                    ),
                  ),
                  SizedBox(height: 10 * s),
                  SizedBox(
                    width: 210 * s,
                    height: 1,
                    child: Stack(
                      children: <Widget>[
                        Container(
                          color: QatColors.platinum.withValues(alpha: 0.14),
                        ),
                        FractionallySizedBox(
                          widthFactor: motion ? 0.22 : 0.72,
                          child: Container(
                            color: QatColors.redSeaCyan.withValues(alpha: 0.85),
                          ),
                        ),
                      ],
                    ),
                  ),
                  SizedBox(height: 10 * s),
                  Text(
                    'AGENT FLIGHT RECORDER // v1.0',
                    style: qatMono(
                      size: 7.8 * s,
                      color: QatColors.platinum.withValues(alpha: 0.42),
                      tracking: 2.0 * s,
                      height: 1.2,
                    ),
                  ),
                ],
              ),
            ),
            Positioned(
              left: 28 * s,
              bottom: 22 * s,
              child: Text(
                reliefCaption,
                style: qatMono(
                  size: 7.2 * s,
                  color: QatColors.platinum.withValues(alpha: 0.4),
                  tracking: 1.45,
                  weight: FontWeight.w600,
                  height: 1.2,
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

class _BootRevealClipper extends CustomClipper<Rect> {
  const _BootRevealClipper(this.progress);

  final double progress;

  @override
  Rect getClip(Size size) => Rect.fromLTRB(
    0,
    size.height * (1 - progress.clamp(0.0, 1.0)),
    size.width,
    size.height,
  );

  @override
  bool shouldReclip(covariant _BootRevealClipper oldClipper) =>
      oldClipper.progress != progress;
}

class CoreOfflineView extends StatelessWidget {
  const CoreOfflineView({
    super.key,
    required this.controller,
    this.motion = true,
  });

  final QatController controller;
  final bool motion;

  @override
  Widget build(BuildContext context) {
    final String message = controller.fatalError.isEmpty
        ? 'The native core did not answer qatInit().'
        : controller.fatalError;
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final Size size = Size(constraints.maxWidth, constraints.maxHeight);
        final double s = _uiScale(size);
        final QatReliefData data = _emptyReliefData(degraded: true);
        return Stack(
          fit: StackFit.expand,
          children: <Widget>[
            const RepaintBoundary(
              child: CustomPaint(painter: QatCoreBackdropPainter()),
            ),
            Opacity(
              opacity: 0.56,
              child: CustomPaint(painter: QatReliefTerrainPainter(data: data)),
            ),
            Opacity(
              opacity: 0.7,
              child: IgnorePointer(
                child: CustomPaint(painter: SpatialDeckPainter(data: data)),
              ),
            ),
            IgnorePointer(
              child: CustomPaint(painter: const _OfflineFracturePainter()),
            ),
            Positioned(
              left: 28 * s,
              top: 22 * s,
              child: _CoreBrandLockup(scale: s),
            ),
            Positioned(
              top: 28 * s,
              right:
                  28 * s +
                  (qatFramelessChromeEnabled ? qatWindowControlsReserve : 0),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Container(
                    width: 6 * s,
                    height: 6 * s,
                    decoration: BoxDecoration(
                      color: QatColors.nabataeanHot,
                      shape: BoxShape.circle,
                      boxShadow: <BoxShadow>[
                        BoxShadow(
                          color: QatColors.nabataeanHot.withValues(alpha: 0.6),
                          blurRadius: 7 * s,
                        ),
                      ],
                    ),
                  ),
                  SizedBox(width: 7 * s),
                  Text(
                    'DEGRADED',
                    style: qatMono(
                      size: 8.8 * s,
                      color: QatColors.nabataeanHot,
                      weight: FontWeight.w600,
                      tracking: 1.55 * s,
                      height: 1.2,
                    ),
                  ),
                  SizedBox(width: 10 * s),
                  Text(
                    'ROUTE LOCAL',
                    style: qatMono(
                      size: 8.8 * s,
                      color: QatColors.platinum.withValues(alpha: 0.55),
                      weight: FontWeight.w600,
                      tracking: 1.4 * s,
                      height: 1.2,
                    ),
                  ),
                ],
              ),
            ),
            Center(
              child: ConstrainedBox(
                constraints: BoxConstraints(maxWidth: 620 * s),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    Text(
                      'QAT CORE UNREACHABLE',
                      style: qatMono(
                        size: 9.0 * s,
                        color: QatColors.nabataeanHot,
                        weight: FontWeight.w700,
                        tracking: 2.2 * s,
                        height: 1.2,
                      ),
                    ),
                    SizedBox(height: 9 * s),
                    Text(
                      'CORE LINK SEVERED',
                      textAlign: TextAlign.center,
                      style: qatText(
                        size: 30 * s,
                        color: QatColors.platinumBright,
                        weight: FontWeight.w600,
                        tracking: 2.6 * s,
                        height: 1.05,
                      ),
                    ),
                    SizedBox(height: 12 * s),
                    Text(
                      message,
                      textAlign: TextAlign.center,
                      maxLines: 4,
                      overflow: TextOverflow.ellipsis,
                      style: qatMono(
                        size: 8.8 * s,
                        color: QatColors.platinum.withValues(alpha: 0.56),
                        tracking: 0.45,
                        height: 1.55,
                      ),
                    ),
                    SizedBox(height: 18 * s),
                    _CorePillButton(
                      key: const ValueKey<String>('retry-core'),
                      label: controller.initializing
                          ? 'RELINKING CORE…'
                          : 'RETRY CORE LINK',
                      leading: '↻',
                      tone: QatColors.redSeaCyan,
                      busy: controller.initializing,
                      busyLabel: 'RELINKING CORE…',
                      onTap: controller.initializing
                          ? null
                          : () => unawaited(controller.retryInitialization()),
                    ),
                    SizedBox(height: 10 * s),
                    Text(
                      'qatInit() did not return a snapshot · retry restores the relief',
                      style: qatMono(
                        size: 7.5 * s,
                        color: QatColors.platinum.withValues(alpha: 0.34),
                        tracking: 0.8,
                        height: 1.2,
                      ),
                    ),
                  ],
                ),
              ),
            ),
            Positioned(
              left: 28 * s,
              bottom: 22 * s,
              child: Text(
                reliefCaption,
                style: qatMono(
                  size: 7.2 * s,
                  color: QatColors.platinum.withValues(alpha: 0.4),
                  tracking: 1.45,
                  weight: FontWeight.w600,
                  height: 1.2,
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

class _OfflineFracturePainter extends CustomPainter {
  const _OfflineFracturePainter();

  @override
  void paint(Canvas canvas, Size size) {
    final math.Random random = math.Random(0x0FF11E);
    final Offset origin = Offset(size.width * 0.62, size.height * 0.42);
    final Path cracks = Path();
    for (int branch = 0; branch < 3; branch++) {
      Offset p = origin + Offset((branch - 1) * 14.0, branch * 5.0);
      cracks.moveTo(p.dx, p.dy);
      for (int step = 0; step < 9; step++) {
        final double a = 0.8 + branch * 0.6 + (random.nextDouble() - 0.5) * 0.9;
        p =
            p +
            Offset(
              math.cos(a) * (24 + random.nextDouble() * 26),
              math.sin(a) * (18 + random.nextDouble() * 18),
            );
        cracks.lineTo(p.dx, p.dy);
        if (step % 3 == 0) cracks.moveTo(p.dx, p.dy);
      }
    }
    canvas.drawCircle(
      origin,
      120,
      Paint()
        ..color = QatColors.nabataeanCrimson.withValues(alpha: 0.12)
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 50),
    );
    canvas.drawPath(
      cracks,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 8
        ..color = QatColors.nabataeanHot.withValues(alpha: 0.18)
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 10),
    );
    canvas.drawPath(
      cracks,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.3
        ..strokeCap = StrokeCap.round
        ..color = QatColors.nabataeanHot.withValues(alpha: 0.8),
    );
    // Broken amber halo near the Jordan shelf.
    final Offset halo = Offset(size.width * 0.34, size.height * 0.66);
    for (int index = 0; index < 6; index++) {
      canvas.drawArc(
        Rect.fromCircle(center: halo, radius: 58.0 + index * 9),
        -0.7 + index * 0.95,
        0.44,
        false,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.2
          ..color = QatColors.amber.withValues(alpha: 0.34),
      );
    }
  }

  @override
  bool shouldRepaint(covariant _OfflineFracturePainter oldDelegate) => false;
}

String _short(String value, int length) {
  if (value.length <= length) return value;
  return '${value.substring(0, length)}…';
}
