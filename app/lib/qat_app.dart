import 'dart:async';
import 'dart:math' as math;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/services/qat_window.dart';
import 'package:qat/src/state/qat_controller.dart';
import 'package:qat/src/theme/qat_tokens.dart';
import 'package:qat/src/views/command_deck_view.dart';
import 'package:qat/src/views/core_overlays.dart';
import 'package:qat/src/views/core_view.dart';
import 'package:qat/src/views/evidence_view.dart';
import 'package:qat/src/views/rsi_view.dart';
import 'package:qat/src/views/topology_view.dart';
import 'package:qat/src/views/workbench_view.dart';
import 'package:qat/src/widgets/atmosphere.dart';
import 'package:qat/src/widgets/command_rail.dart';
import 'package:qat/src/widgets/hud_primitives.dart';
import 'package:qat/src/widgets/window_chrome.dart';

class QatApp extends StatelessWidget {
  const QatApp({
    super.key,
    required this.controller,
    this.motion = true,
    this.shaderEnabled = true,
  });

  final QatController controller;
  final bool motion;
  final bool shaderEnabled;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'QAT · قَطّ',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        brightness: Brightness.dark,
        useMaterial3: true,
        scaffoldBackgroundColor: Colors.transparent,
        canvasColor: Colors.transparent,
        fontFamily: QatFonts.display,
        splashFactory: NoSplash.splashFactory,
        highlightColor: Colors.transparent,
        hoverColor: Colors.transparent,
        textSelectionTheme: TextSelectionThemeData(
          cursorColor: QatColors.redSeaCyan,
          selectionColor: QatColors.redSeaCyan.withValues(alpha: 0.24),
          selectionHandleColor: QatColors.redSeaCyan,
        ),
        tooltipTheme: TooltipThemeData(
          waitDuration: const Duration(milliseconds: 420),
          decoration: BoxDecoration(
            color: QatColors.basaltRaised,
            border: Border.all(color: QatColors.hairlineStrong),
          ),
          textStyle: qatMono(size: 10.2, color: QatColors.bone, height: 1.4),
        ),
      ),
      home: QatShell(controller: controller, motion: motion, shaderEnabled: shaderEnabled),
    );
  }
}

class QatShell extends StatefulWidget {
  const QatShell({
    super.key,
    required this.controller,
    this.motion = true,
    this.shaderEnabled = true,
  });

  final QatController controller;
  final bool motion;
  final bool shaderEnabled;

  @override
  State<QatShell> createState() => _QatShellState();
}

class _QatShellState extends State<QatShell> with WidgetsBindingObserver {
  int _view = 0; // 0 = THE RELIEF (Core), 1..5 = the five working views
  bool _motionPaused = false;
  bool _paletteOpen = false;
  bool _shortcutsOpen = false;
  bool _appActive = true;
  String? _coreSelectionId;
  final FocusNode _commandFocusNode = FocusNode(debugLabel: 'qat-command-line');
  final GlobalKey<CoreViewState> _coreKey = GlobalKey<CoreViewState>();
  late final QatWindowController _windowController;

  @override
  void initState() {
    super.initState();
    _windowController = QatWindowController();
    _windowController.addListener(_onWindowChromeChanged);
    unawaited(_windowController.initialize());
    WidgetsBinding.instance.addObserver(this);
    HardwareKeyboard.instance.addHandler(_onKeyEvent);
  }

  @override
  void dispose() {
    HardwareKeyboard.instance.removeHandler(_onKeyEvent);
    WidgetsBinding.instance.removeObserver(this);
    _commandFocusNode.dispose();
    _windowController.removeListener(_onWindowChromeChanged);
    _windowController.dispose();
    widget.controller.dispose();
    super.dispose();
  }

  void _onWindowChromeChanged() {
    if (mounted) setState(() {});
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final bool active = state == AppLifecycleState.resumed;
    widget.controller.setPollingSuspended(
      state == AppLifecycleState.paused ||
          state == AppLifecycleState.hidden ||
          state == AppLifecycleState.detached,
    );
    if (active != _appActive && mounted) {
      setState(() => _appActive = active);
    }
  }

  bool _isEditingText() {
    final BuildContext? ctx = FocusManager.instance.primaryFocus?.context;
    if (ctx == null) return false;
    return ctx.findAncestorStateOfType<EditableTextState>() != null || ctx.findAncestorWidgetOfExactType<TextField>() != null;
  }

  bool _onKeyEvent(KeyEvent event) {
    if (event is! KeyDownEvent) return false;
    final LogicalKeyboardKey key = event.logicalKey;
    final bool ctrl = HardwareKeyboard.instance.isControlPressed || HardwareKeyboard.instance.isMetaPressed;
    final bool shift = HardwareKeyboard.instance.isShiftPressed;

    // Palette is available from anywhere, including while typing.
    if (ctrl && (key == LogicalKeyboardKey.keyK || key == LogicalKeyboardKey.keyP)) {
      if (_paletteOpen) {
        setState(() => _paletteOpen = false);
      } else {
        setState(() {
          _paletteOpen = true;
          _shortcutsOpen = false;
        });
      }
      return true;
    }
    if (_paletteOpen) {
      if (key == LogicalKeyboardKey.escape) {
        setState(() => _paletteOpen = false);
        return true;
      }
      return false;
    }
    if (_shortcutsOpen) {
      if (key == LogicalKeyboardKey.escape || event.character == '?') {
        setState(() => _shortcutsOpen = false);
        return true;
      }
      return false;
    }
    if (_isEditingText()) {
      if (key == LogicalKeyboardKey.escape) {
        FocusManager.instance.primaryFocus?.unfocus();
        return true;
      }
      return false;
    }

    if (key == LogicalKeyboardKey.escape) {
      if (_coreSelectionId != null) {
        setState(() => _coreSelectionId = null);
        return true;
      }
      if (_view == 0 && (_coreKey.currentState?.closeAnyPlane() ?? false)) return true;
      if (widget.controller.isTimeTravel) {
        unawaited(widget.controller.returnToLive());
        return true;
      }
      if (_view != 0) {
        _setView(0);
        return true;
      }
      return false;
    }
    if (key == LogicalKeyboardKey.digit1) {
      _setView(1);
      return true;
    }
    if (key == LogicalKeyboardKey.digit2) {
      _setView(2);
      return true;
    }
    if (key == LogicalKeyboardKey.digit3) {
      _setView(3);
      return true;
    }
    if (key == LogicalKeyboardKey.digit4) {
      _setView(4);
      return true;
    }
    if (key == LogicalKeyboardKey.digit5) {
      _setView(5);
      return true;
    }
    if (key == LogicalKeyboardKey.digit0 || key == LogicalKeyboardKey.home) {
      _setView(0);
      return true;
    }
    if (key == LogicalKeyboardKey.space) {
      _toggleMotion();
      return true;
    }
    if (key == LogicalKeyboardKey.slash) {
      if (shift || event.character == '?') {
        setState(() => _shortcutsOpen = true);
      } else {
        _focusCommandLine();
      }
      return true;
    }
    if (event.character == '?') {
      setState(() => _shortcutsOpen = true);
      return true;
    }
    if (key == LogicalKeyboardKey.bracketLeft) {
      _stepTime(-1);
      return true;
    }
    if (key == LogicalKeyboardKey.bracketRight) {
      _stepTime(1);
      return true;
    }
    if (key == LogicalKeyboardKey.keyV) {
      _verifyAndSeal();
      return true;
    }
    if (key == LogicalKeyboardKey.keyR) {
      _replaySelectedOrLatest();
      return true;
    }
    if (key == LogicalKeyboardKey.keyT) {
      _toggleTimeTravel();
      return true;
    }
    if (key == LogicalKeyboardKey.keyD) {
      _toggleCorePlane(left: true);
      return true;
    }
    if (key == LogicalKeyboardKey.keyS) {
      _toggleCorePlane(left: false);
      return true;
    }
    return false;
  }

  void _setView(int index) {
    final int next = index.clamp(0, 5).toInt();
    if (next == _view && _coreSelectionId == null) return;
    setState(() {
      _view = next;
      _coreSelectionId = null;
      _paletteOpen = false;
      _shortcutsOpen = false;
    });
  }

  void _toggleMotion() {
    setState(() => _motionPaused = !_motionPaused);
  }

  void _focusCommandLine() {
    _setView(1);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _commandFocusNode.requestFocus();
    });
  }

  void _toggleCorePlane({required bool left}) {
    if (_view != 0) {
      _setView(0);
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        if (left) {
          _coreKey.currentState?.toggleCDiffPlane();
        } else {
          _coreKey.currentState?.toggleSijillPlane();
        }
      });
    } else if (left) {
      _coreKey.currentState?.toggleCDiffPlane();
    } else {
      _coreKey.currentState?.toggleSijillPlane();
    }
  }

  void _stepTime(int delta) {
    final QatController c = widget.controller;
    final List<QatTimelineRecord> rows = c.timeline;
    if (rows.isEmpty) return;
    final int target = (c.selectedTimelineIndex + delta).clamp(0, rows.length).toInt();
    if (target >= rows.length) {
      unawaited(c.returnToLive());
    } else {
      unawaited(c.checkoutAt(target));
    }
  }

  void _replaySelectedOrLatest() {
    final QatController c = widget.controller;
    final List<QatTimelineRecord> rows = c.timeline;
    if (rows.isEmpty) return;
    int index = rows.length - 1;
    final String? selected = _coreSelectionId;
    if (selected != null) {
      final int found = rows.indexWhere((QatTimelineRecord row) => row.id == selected);
      if (found >= 0) index = found;
    }
    if (_view != 0 || _coreSelectionId != null) {
      setState(() {
        _view = 0;
        _coreSelectionId = null;
        _paletteOpen = false;
        _shortcutsOpen = false;
      });
    }
    unawaited(c.checkoutAt(index));
  }

  void _toggleTimeTravel() {
    final QatController c = widget.controller;
    if (c.isTimeTravel) {
      unawaited(c.returnToLive());
    } else {
      _replaySelectedOrLatest();
    }
  }

  void _verifyAndSeal() {
    final QatController c = widget.controller;
    final QatSnapshot? snap = c.snapshot;
    if (snap == null) return;
    if (!snap.evidence.verified) {
      unawaited(c.runCommand('ledger verify'));
      return;
    }
    if (_view != 0) {
      setState(() {
        _view = 0;
        _coreSelectionId = null;
        _paletteOpen = false;
        _shortcutsOpen = false;
      });
    }
    unawaited(c.exportProof('json'));
  }

  void _runLedgerVerifyFromPalette() {
    _setView(1);
    unawaited(widget.controller.runCommand('ledger verify'));
  }

  List<CorePaletteAction> _paletteActions() {
    final QatController c = widget.controller;
    final bool timeTravel = c.isTimeTravel;
    final QatKillSwitch kill = c.snapshot?.killSwitch ?? const QatKillSwitch();
    return <CorePaletteAction>[
      CorePaletteAction(id: 'core', label: 'Return to THE RELIEF', hint: 'Default home · Jordan/Petra subsea-to-kernel relief', tags: const <String>['navigation', 'home'], onSelected: () => _setView(0)),
      CorePaletteAction(id: 'command', label: 'Command Deck', hint: 'Bilingual command line, live terminal, kill switch', tags: const <String>['navigation', '1'], onSelected: () => _setView(1)),
      CorePaletteAction(id: 'topology', label: 'Topology', hint: 'Attack surface, deception traps, time-travel scrubber', tags: const <String>['navigation', '2'], onSelected: () => _setView(2)),
      CorePaletteAction(id: 'workbench', label: 'Binary & Forge Workbench', hint: 'Hex, typed-C, CFG, fuzz, patch diff', tags: const <String>['navigation', '3'], onSelected: () => _setView(3)),
      CorePaletteAction(id: 'rsi', label: 'RSI & Skill Forge', hint: 'Tools, skills, sandbox tests, hot-mount', tags: const <String>['navigation', '4'], onSelected: () => _setView(4)),
      CorePaletteAction(id: 'sijill', label: 'Sijill Evidence Capsule', hint: 'Ledger records, integrity, signed proof export', tags: const <String>['navigation', '5'], onSelected: () => _setView(5)),
      CorePaletteAction(id: 'verify', label: 'Verify & seal proof', hint: 'V · verify the chain, export a signed .qat-proof, pulse the route', tags: const <String>['proof', 'verify'], onSelected: _verifyAndSeal),
      CorePaletteAction(id: 'export-json', label: 'Export signed JSON proof', hint: 'Writes .qat-proof · returns path and SHA-256 · V also verifies', tags: const <String>['proof', 'export'], onSelected: () => unawaited(c.exportProof('json'))),
      CorePaletteAction(id: 'export-md', label: 'Export signed Markdown proof', hint: 'Sijill Markdown bundle · returns path and SHA-256', tags: const <String>['proof', 'export'], onSelected: () => unawaited(c.exportProof('md'))),
      CorePaletteAction(id: 'replay', label: timeTravel ? 'Replay current frame again' : 'Replay latest frame', hint: 'R · re-render the relief from a historical checkout; head remains intact', tags: const <String>['time', 'replay'], onSelected: _replaySelectedOrLatest),
      CorePaletteAction(id: 'live', label: timeTravel ? 'Return to LIVE head' : 'Return to LIVE head', hint: 'T / Esc · leaves replay and refreshes qatSnapshot()', tags: const <String>['time', 'live'], onSelected: () { if (c.isTimeTravel) unawaited(c.returnToLive()); _setView(0); }),
      CorePaletteAction(id: 'c-plane', label: 'Slide in typed-C diff plane', hint: 'D · zword typed-C / candidate patch diff', tags: const <String>['plane', 'zword'], onSelected: () => _toggleCorePlane(left: true)),
      CorePaletteAction(id: 's-plane', label: 'Slide in Sijill scrubber plane', hint: 'S · Merkle-DAG time-travel scrubber and seal', tags: const <String>['plane', 'sijill'], onSelected: () => _toggleCorePlane(left: false)),
      CorePaletteAction(id: 'ledger-verify', label: 'Run ledger verify', hint: 'Shows the live ledger check in the Command Deck terminal', tags: const <String>['ledger'], onSelected: _runLedgerVerifyFromPalette),
      CorePaletteAction(id: 'kill', label: kill.armed ? 'Acknowledge & reset kill switch' : 'Arm hardware kill switch (Esc ×2)', hint: kill.armed ? 'Current state: ARMED · reset clears the latch after acknowledgement' : 'Installs the hardware Esc ×2 hook · single click never triggers', tags: const <String>['hardware'], onSelected: () { if (kill.armed) { unawaited(c.resetKillSwitch()); } else { unawaited(c.armKillSwitch()); } }),
      CorePaletteAction(id: 'motion', label: _motionPaused ? 'Resume motion' : 'Pause motion', hint: 'Space · pauses relief drift, pulses and waveform', tags: const <String>['display'], onSelected: _toggleMotion),
      CorePaletteAction(id: 'command-focus', label: 'Focus command line', hint: '/ · opens the Command Deck and focuses the bilingual input', tags: const <String>['command'], onSelected: _focusCommandLine),
      CorePaletteAction(id: 'shortcuts', label: 'Keyboard flight manual', hint: '? · every shortcut in one sheet', tags: const <String>['help'], onSelected: () => setState(() => _shortcutsOpen = true)),
    ];
  }

  Widget _buildContent(BuildContext context, bool effectiveMotion) {
    final QatController controller = widget.controller;
    final QatSnapshot? snapshot = controller.snapshot;
    if (snapshot == null) {
      if (controller.initializing || !controller.initialized) {
        return CoreBootView(motion: effectiveMotion);
      }
      return CoreOfflineView(controller: controller, motion: effectiveMotion);
    }
    if (_view == 0) {
      return CoreView(
        key: _coreKey,
        controller: controller,
        motion: effectiveMotion,
        motionPaused: _motionPaused,
        selectedRecordId: _coreSelectionId,
        onSelectRecord: (String id) => setState(() => _coreSelectionId = id),
        onNavigate: _setView,
        onOpenPalette: () => setState(() => _paletteOpen = true),
        onOpenShortcuts: () => setState(() => _shortcutsOpen = true),
        onToggleMotion: _toggleMotion,
        onVerifyAndSeal: _verifyAndSeal,
        onReplaySelected: _replaySelectedOrLatest,
        onFocusCommandLine: _focusCommandLine,
      );
    }
    return _RuntimeLayout(
      controller: controller,
      snapshot: snapshot,
      selectedView: _view - 1,
      onSelectView: (int index) => _setView(index + 1),
      onHome: () => _setView(0),
      motion: effectiveMotion,
      motionPaused: _motionPaused,
      commandFocusNode: _commandFocusNode,
    );
  }

  Widget? _buildEvidenceSheet(BuildContext context) {
    if (_view != 0 || _coreSelectionId == null) return null;
    final QatController c = widget.controller;
    final String id = _coreSelectionId!;
    final List<QatTimelineRecord> rows = c.displayedTimeline;
    QatTimelineRecord? record;
    for (final QatTimelineRecord row in rows) {
      if (row.id == id) {
        record = row;
        break;
      }
    }
    if (record == null) return null;
    final QatTimelineRecord selectedRecord = record;
    final QatTopology topology = c.displayedTopology;
    QatNode? node;
    for (final QatNode candidate in topology.nodes) {
      if (candidate.id == id) {
        node = candidate;
        break;
      }
    }
    final QatEvidence evidence = c.snapshot?.evidence ?? const QatEvidence();
    return Positioned.fill(
      child: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints constraints) {
          final double s = math.min(constraints.maxWidth / 1440.0, constraints.maxHeight / 900.0).clamp(0.65, 2.2).toDouble();
          final double sheetWidth = (constraints.maxWidth * 0.31).clamp(330.0, 440.0).toDouble();
          return Stack(
            fit: StackFit.expand,
            children: <Widget>[
              GestureDetector(
                key: const ValueKey<String>('core-sheet-scrim'),
                behavior: HitTestBehavior.opaque,
                onTap: () => setState(() => _coreSelectionId = null),
                child: ColoredBox(color: Colors.black.withValues(alpha: 0.4)),
              ),
              Positioned(
                right: 20 * s,
                top: 88 * s,
                bottom: 98 * s,
                width: sheetWidth,
                child: CoreEvidenceSheet(
                  record: selectedRecord,
                  node: node,
                  evidence: evidence,
                  ledgerKey: evidence.ledgerKey,
                  scale: s,
                  isReplay: c.isTimeTravel,
                  onReplay: () {
                    final int index = c.timeline.indexWhere((QatTimelineRecord row) => row.id == id);
                    if (index >= 0) {
                      unawaited(c.checkoutAt(index));
                    }
                  },
                  onVerify: _verifyAndSeal,
                  onClose: () => setState(() => _coreSelectionId = null),
                ),
              ),
            ],
          );
        },
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final bool reduced = MediaQuery.maybeOf(context)?.disableAnimations ?? false;
    final bool effectiveMotion = widget.motion && !_motionPaused && _appActive && !reduced;
    final Widget sheet = AnimatedBuilder(
      animation: widget.controller,
      builder: (BuildContext context, Widget? child) => _buildEvidenceSheet(context) ?? const SizedBox.shrink(),
    );
    return Material(
      type: MaterialType.transparency,
      child: Stack(
        fit: StackFit.expand,
        children: <Widget>[
          Positioned.fill(
            child: QatAtmosphere(
              animate: effectiveMotion,
              shaderEnabled: widget.shaderEnabled,
            ),
          ),
          Positioned.fill(
            child: AnimatedBuilder(
              animation: widget.controller,
              builder: (BuildContext context, Widget? child) => TickerMode(
                enabled: effectiveMotion,
                child: _buildContent(context, effectiveMotion),
              ),
            ),
          ),
          sheet,
          if (qatFramelessChromeEnabled)
            QatWindowChrome(controller: _windowController),
          if (_paletteOpen)
            Positioned.fill(
              child: CorePalette(actions: _paletteActions(), onClose: () => setState(() => _paletteOpen = false)),
            ),
          if (_shortcutsOpen)
            Positioned.fill(
              child: CoreShortcutsSheet(onClose: () => setState(() => _shortcutsOpen = false)),
            ),
        ],
      ),
    );
  }
}

class _RuntimeLayout extends StatelessWidget {
  const _RuntimeLayout({
    required this.controller,
    required this.snapshot,
    required this.selectedView,
    required this.onSelectView,
    required this.onHome,
    required this.motion,
    required this.motionPaused,
    required this.commandFocusNode,
  });

  final QatController controller;
  final QatSnapshot snapshot;
  final int selectedView;
  final ValueChanged<int> onSelectView;
  final VoidCallback onHome;
  final bool motion;
  final bool motionPaused;
  final FocusNode commandFocusNode;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool compact = constraints.maxWidth < 1240 || constraints.maxHeight < 820;
        final double railWidth = compact ? 132 : 164;
        final double hPad = compact ? 20 : 24;
        final double topPad = compact ? 8 : 12;
        final double bottomPad = compact ? 10 : 16;
        final List<Widget> views = <Widget>[
          CommandDeckView(controller: controller, compact: compact, motion: motion, focusNode: commandFocusNode),
          TopologyView(controller: controller, compact: compact, motion: motion),
          WorkbenchView(controller: controller, compact: compact, motion: motion),
          RsiView(controller: controller, compact: compact, motion: motion),
          EvidenceView(controller: controller, compact: compact, motion: motion),
        ];
        return Row(
          children: <Widget>[
            QatCommandRail(
              width: railWidth,
              selectedIndex: selectedView,
              onSelect: onSelectView,
              onHome: onHome,
              compact: compact,
              snapshot: snapshot,
              connected: controller.isConnected,
            ),
            Expanded(
              child: Column(
                children: <Widget>[
                  _TopStatusBar(controller: controller, snapshot: snapshot, compact: compact, onHome: onHome, motionPaused: motionPaused),
                  Expanded(
                    child: Padding(
                      padding: EdgeInsets.fromLTRB(hPad, topPad, hPad, bottomPad),
                      child: IndexedStack(
                        index: selectedView,
                        children: <Widget>[
                          for (int index = 0; index < views.length; index++)
                            TickerMode(
                              enabled: index == selectedView,
                              child: KeyedSubtree(key: ValueKey<String>('view-$index'), child: views[index]),
                            ),
                        ],
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        );
      },
    );
  }
}

class _TopStatusBar extends StatelessWidget {
  const _TopStatusBar({required this.controller, required this.snapshot, required this.compact, required this.onHome, required this.motionPaused});

  final QatController controller;
  final QatSnapshot snapshot;
  final bool compact;
  final VoidCallback onHome;
  final bool motionPaused;

  @override
  Widget build(BuildContext context) {
    final QatRoute route = snapshot.route;
    final bool verified = snapshot.evidence.verified;
    final bool hasLedger = snapshot.evidence.head.isNotEmpty || snapshot.timeline.isNotEmpty || snapshot.evidence.records > 0;
    final QatKillSwitch kill = snapshot.killSwitch;
    final bool degraded = controller.syncError.isNotEmpty;
    final Color linkColor = degraded ? QatColors.amber : QatColors.cyan;
    final String syncLabel = degraded ? 'SYNC STALE' : 'SYNC ${qatClockUtc(snapshot.generatedUtc)}';
    final HudTone killTone = !kill.present
        ? HudTone.muted
        : kill.triggered
            ? HudTone.crimson
            : kill.armed
                ? HudTone.crimson
                : HudTone.cyan;
    return SizedBox(
      height: compact ? 54 : 62,
      child: CustomPaint(
        painter: _TopBarPainter(compact: compact),
        child: Padding(
          padding: EdgeInsets.fromLTRB(
            compact ? 20 : 24,
            0,
            (compact ? 20 : 24) +
                (qatFramelessChromeEnabled ? qatWindowControlsReserve : 0),
            0,
          ),
          child: Row(
            children: <Widget>[
              Expanded(
                child: Tooltip(
                  message: 'Return to THE RELIEF (0)',
                  child: MouseRegion(
                    cursor: SystemMouseCursors.click,
                    child: GestureDetector(
                      behavior: HitTestBehavior.opaque,
                      onTap: onHome,
                      child: Row(
                        children: <Widget>[
                          Container(
                            width: 7,
                            height: 7,
                            decoration: BoxDecoration(
                              color: linkColor,
                              shape: BoxShape.circle,
                              boxShadow: <BoxShadow>[BoxShadow(color: linkColor.withValues(alpha: 0.65), blurRadius: 7)],
                            ),
                          ),
                          const SizedBox(width: 8),
                          Tooltip(
                            message: snapshot.doctor.dataDir.isEmpty ? 'Sovereign runtime link' : 'Runtime home · ${snapshot.doctor.dataDir}',
                            child: Column(
                              mainAxisSize: MainAxisSize.min,
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  'SOVEREIGN RUNTIME',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: qatMono(size: compact ? 7.8 : 8.4, color: linkColor, weight: FontWeight.w700, tracking: 1.5, height: 1.15),
                                ),
                                const SizedBox(height: 2),
                                Text(
                                  'QAT ${snapshot.coreVersionLabel} · $syncLabel',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: qatMono(size: compact ? 8.4 : 9.0, color: QatColors.sandDim, tracking: 0.55, height: 1.2),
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
              const SizedBox(width: 8),
              if (motionPaused) ...<Widget>[
                const HudTag(label: 'MOTION PAUSED', tone: HudTone.amber, dense: true),
                const SizedBox(width: 6),
              ],
              Tooltip(
                message: route.detail,
                child: HudTag(
                  key: const ValueKey<String>('topbar-route'),
                  label: 'ROUTE · ${route.badge}',
                  tone: route.isCloud ? HudTone.amber : (route.isKnown ? HudTone.cyan : HudTone.muted),
                  dense: compact,
                ),
              ),
              const SizedBox(width: 6),
              HudTag(
                key: const ValueKey<String>('topbar-ledger'),
                label: 'LEDGER · ${verified ? 'VERIFIED' : (hasLedger ? 'FAULT' : 'EMPTY')}',
                tone: verified ? HudTone.cyan : (hasLedger ? HudTone.crimson : HudTone.sand),
                dense: compact,
              ),
              const SizedBox(width: 6),
              HudTag(
                key: const ValueKey<String>('topbar-kill'),
                label: 'KILL · ${kill.stateLabel}',
                tone: killTone,
                dense: compact,
              ),
              if (degraded) ...<Widget>[
                const SizedBox(width: 6),
                Tooltip(
                  message: controller.syncError,
                  child: HudTag(
                    key: const ValueKey<String>('topbar-degraded'),
                    label: 'LINK DEGRADED',
                    tone: HudTone.crimson,
                    dense: compact,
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

class _TopBarPainter extends CustomPainter {
  const _TopBarPainter({required this.compact});

  final bool compact;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = Offset.zero & size;
    canvas.drawRect(
      rect,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[QatColors.obsidian.withValues(alpha: 0.5), QatColors.obsidian.withValues(alpha: 0.18)],
        ).createShader(rect),
    );
    final double y = size.height - 0.5;
    canvas.drawLine(Offset(0, y), Offset(size.width, y), Paint()..strokeWidth = 1..color = QatColors.hairline.withValues(alpha: 0.85));
    canvas.drawLine(Offset(0, y), Offset(compact ? 64 : 88, y), Paint()..strokeWidth = 1.4..color = QatColors.cyan.withValues(alpha: 0.8));
    canvas.drawLine(Offset(size.width - 48, y), Offset(size.width, y), Paint()..strokeWidth = 1.2..color = QatColors.crimson.withValues(alpha: 0.55));
    final Paint tick = Paint()
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.2);
    for (double x = 96; x < size.width - 50; x += 34) {
      canvas.drawLine(Offset(x, size.height - 4), Offset(x, size.height - 1), tick);
    }
    final Path diamond = Path()
      ..moveTo(0, size.height - 6)
      ..lineTo(6, size.height - 12)
      ..lineTo(12, size.height - 6)
      ..lineTo(6, size.height)
      ..close();
    canvas.drawPath(diamond, Paint()..color = QatColors.obsidian);
    canvas.drawPath(
      diamond,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = QatColors.cyan.withValues(alpha: 0.8),
    );
  }

  @override
  bool shouldRepaint(covariant _TopBarPainter oldDelegate) => oldDelegate.compact != compact;
}
