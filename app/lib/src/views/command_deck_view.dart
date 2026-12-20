import 'dart:async';
import 'dart:math' as math;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/model/qat_models.dart';
import 'package:qat/src/state/qat_controller.dart';
import 'package:qat/src/theme/qat_tokens.dart';
import 'package:qat/src/widgets/hud_gauges.dart';
import 'package:qat/src/widgets/hud_primitives.dart';
import 'package:qat/src/widgets/view_header.dart';

class CommandDeckView extends StatefulWidget {
  const CommandDeckView({super.key, required this.controller, required this.compact, this.motion = true, this.focusNode});

  final QatController controller;
  final bool compact;
  final bool motion;
  final FocusNode? focusNode;

  @override
  State<CommandDeckView> createState() => _CommandDeckViewState();
}

class _CommandDeckViewState extends State<CommandDeckView> {
  final TextEditingController _input = TextEditingController();
  late final FocusNode _focusNode;
  late final bool _ownsFocusNode;

  @override
  void initState() {
    super.initState();
    _ownsFocusNode = widget.focusNode == null;
    _focusNode = widget.focusNode ?? FocusNode();
    _focusNode.addListener(_onFocusChanged);
  }

  void _onFocusChanged() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _focusNode.removeListener(_onFocusChanged);
    if (_ownsFocusNode) _focusNode.dispose();
    _input.dispose();
    super.dispose();
  }

  void _submit() {
    if (widget.controller.busyCommand) return;
    final String text = _input.text.trim();
    if (text.isEmpty) return;
    _input.clear();
    unawaited(widget.controller.runCommand(text));
    _focusNode.requestFocus();
  }

  @override
  Widget build(BuildContext context) {
    final QatController controller = widget.controller;
    final QatSnapshot? snapshot = controller.snapshot;
    final bool compact = widget.compact;
    final double gap = compact ? 8 : 12;
    final QatRoute route = snapshot?.route ?? const QatRoute();
    final int activeScope = snapshot?.activeScopeCount ?? 0;
    final int totalScope = snapshot?.statusTokenCount ?? 0;
    final bool verified = snapshot?.evidence.verified ?? false;
    final HudTone routeTone = route.isCloud ? HudTone.amber : (route.isKnown ? HudTone.cyan : HudTone.muted);
    final HudTone scopeTone = activeScope > 0 ? HudTone.cyan : HudTone.amber;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        QatViewHeader(
          index: '01',
          overline: 'SOVEREIGN COMMAND · BILINGUAL VOICE DECK',
          title: 'COMMAND DECK',
          arabic: 'منصة القيادة السيادية',
          compact: compact,
          trailing: <Widget>[
            Tooltip(
              message: route.detail,
              child: HudTag(
                key: const ValueKey<String>('route-badge'),
                label: 'ROUTE · ${route.badge}${route.badge == 'UNKNOWN' ? '' : ' / ${route.detail}'}',
                tone: routeTone,
                dense: compact,
              ),
            ),
            Tooltip(
              message: activeScope > 0 ? '$activeScope active of $totalScope capability token(s)' : 'No active capability token · default-deny is in force',
              child: HudTag(
                key: const ValueKey<String>('scope-badge'),
                label: activeScope > 0 ? 'SCOPE · $activeScope ACTIVE' : 'SCOPE · DEFAULT-DENY',
                tone: scopeTone,
                dense: compact,
              ),
            ),
          ],
        ),
        SizedBox(height: gap),
        Expanded(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Expanded(
                flex: 7,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    SizedBox(
                      height: compact ? 128 : 156,
                      child: _CommandInputPanel(
                        compact: compact,
                        input: _input,
                        focusNode: _focusNode,
                        busy: controller.busyCommand,
                        onSubmit: _submit,
                        onQuick: (String command) => unawaited(controller.runCommand(command)),
                      ),
                    ),
                    SizedBox(height: gap),
                    Expanded(
                      child: _TerminalPanel(
                        compact: compact,
                        terminal: controller.terminal,
                        busy: controller.busyCommand,
                      ),
                    ),
                  ],
                ),
              ),
              SizedBox(width: gap),
              Expanded(
                flex: 4,
                child: _RightColumn(
                  controller: controller,
                  compact: compact,
                  motion: widget.motion,
                  gap: gap,
                  verified: verified,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _CommandInputPanel extends StatelessWidget {
  const _CommandInputPanel({
    required this.compact,
    required this.input,
    required this.focusNode,
    required this.busy,
    required this.onSubmit,
    required this.onQuick,
  });

  final bool compact;
  final TextEditingController input;
  final FocusNode focusNode;
  final bool busy;
  final VoidCallback onSubmit;
  final ValueChanged<String> onQuick;

  @override
  Widget build(BuildContext context) {
    final List<_QuickCommandSpec> quick = const <_QuickCommandSpec>[
      _QuickCommandSpec(keyName: 'status', label: 'STATUS', arabic: 'حالة', command: 'status'),
      _QuickCommandSpec(keyName: 'verify', label: 'VERIFY', arabic: 'تحقّق', command: 'ledger verify'),
      _QuickCommandSpec(keyName: 'scope', label: 'SCOPE', arabic: 'نطاق', command: 'scope list'),
      _QuickCommandSpec(keyName: 'mint', label: 'MINT', arabic: 'إصدار', command: 'scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h'),
      _QuickCommandSpec(keyName: 'help', label: 'HELP', arabic: 'مساعدة', command: 'help'),
    ];
    return HudPanel(
      title: 'COMMAND INPUT',
      arabic: 'إدخال الأمر',
      code: 'TX-01',
      dense: compact,
      accent: QatColors.crimson,
      trailing: HudTag(label: 'AR / EN', tone: HudTone.sand, dense: true),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          SizedBox(
            height: compact ? 38 : 42,
            child: CustomPaint(
              painter: _CommandFieldPainter(focused: focusNode.hasFocus),
              child: Padding(
                padding: const EdgeInsets.only(left: 10, right: 3),
                child: Row(
                  children: <Widget>[
                    Text('❯', style: qatMono(size: 14, color: QatColors.crimsonHot, weight: FontWeight.w700, height: 1)),
                    const SizedBox(width: 7),
                    Expanded(
                      child: TextField(
                        key: const ValueKey<String>('command-input'),
                        controller: input,
                        focusNode: focusNode,
                        enabled: true,
                        style: qatMono(size: compact ? 12.4 : 13.4, color: QatColors.bone, height: 1.25),
                        cursorColor: QatColors.cyan,
                        cursorWidth: 1.5,
                        autocorrect: false,
                        enableSuggestions: false,
                        textInputAction: TextInputAction.send,
                        onSubmitted: (_) => onSubmit(),
                        decoration: InputDecoration(
                          isDense: true,
                          isCollapsed: true,
                          border: InputBorder.none,
                          enabledBorder: InputBorder.none,
                          focusedBorder: InputBorder.none,
                          disabledBorder: InputBorder.none,
                          contentPadding: const EdgeInsets.symmetric(vertical: 9),
                          hintText: compact ? 'أمر… e.g. status · ledger verify' : 'أدخل أمراً… e.g. status · ledger verify · تحليل <path>',
                          hintStyle: qatMono(size: compact ? 11.2 : 12.2, color: QatColors.sandDim.withValues(alpha: 0.65), height: 1.25),
                          hintMaxLines: 1,
                        ),
                      ),
                    ),
                    const SizedBox(width: 7),
                    HudButton(
                      key: const ValueKey<String>('command-submit'),
                      label: 'EXECUTE',
                      arabic: 'تنفيذ',
                      variant: HudButtonVariant.primary,
                      height: compact ? 30 : 34,
                      busy: busy,
                      busyLabel: 'SENDING…',
                      onTap: busy ? null : onSubmit,
                    ),
                  ],
                ),
              ),
            ),
          ),
          SizedBox(height: compact ? 5 : 7),
          SizedBox(
            height: compact ? 25 : 27,
            child: SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              primary: false,
              child: Row(
                children: <Widget>[
                  for (int index = 0; index < quick.length; index++) ...<Widget>[
                    if (index > 0) const SizedBox(width: 6),
                    _QuickCommandChip(
                      key: ValueKey<String>('quick-${quick[index].keyName}'),
                      spec: quick[index],
                      compact: compact,
                      onTap: busy ? null : () => onQuick(quick[index].command),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _QuickCommandSpec {
  const _QuickCommandSpec({required this.keyName, required this.label, required this.arabic, required this.command});

  final String keyName;
  final String label;
  final String arabic;
  final String command;
}

class _QuickCommandChip extends StatefulWidget {
  const _QuickCommandChip({super.key, required this.spec, required this.compact, required this.onTap});

  final _QuickCommandSpec spec;
  final bool compact;
  final VoidCallback? onTap;

  @override
  State<_QuickCommandChip> createState() => _QuickCommandChipState();
}

class _QuickCommandChipState extends State<_QuickCommandChip> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final bool enabled = widget.onTap != null;
    return Semantics(
      button: true,
      enabled: enabled,
      label: '${widget.spec.label} ${widget.spec.command}',
      child: MouseRegion(
        cursor: enabled ? SystemMouseCursors.click : SystemMouseCursors.basic,
        onEnter: (_) => setState(() => _hovered = true),
        onExit: (_) => setState(() => _hovered = false),
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: widget.onTap,
          child: CustomPaint(
            painter: _QuickChipPainter(hovered: _hovered && enabled, enabled: enabled),
            child: Padding(
              padding: EdgeInsets.symmetric(horizontal: widget.compact ? 7 : 9, vertical: 4),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Text('❯', style: qatMono(size: 8.6, color: enabled ? QatColors.cyan : QatColors.muted, weight: FontWeight.w700, height: 1.1)),
                  const SizedBox(width: 5),
                  Text(
                    widget.spec.label,
                    style: qatMono(
                      size: widget.compact ? 8.6 : 9.2,
                      color: enabled ? QatColors.bone.withValues(alpha: 0.9) : QatColors.muted,
                      weight: FontWeight.w600,
                      tracking: 0.6,
                      height: 1.1,
                    ),
                  ),
                  const SizedBox(width: 5),
                  Text(
                    widget.spec.arabic,
                    textDirection: TextDirection.rtl,
                    style: qatArabic(size: widget.compact ? 8.8 : 9.4, color: enabled ? QatColors.sandDim : QatColors.muted, height: 1.1),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _QuickChipPainter extends CustomPainter {
  const _QuickChipPainter({required this.hovered, required this.enabled});

  final bool hovered;
  final bool enabled;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final Path path = qatChamferPath(rect, 5);
    canvas.drawPath(path, Paint()..color = (hovered ? QatColors.cyan : QatColors.bone).withValues(alpha: enabled ? (hovered ? 0.1 : 0.025) : 0.012));
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.8
        ..color = hovered && enabled ? QatColors.cyan.withValues(alpha: 0.7) : QatColors.hairline.withValues(alpha: 0.85),
    );
  }

  @override
  bool shouldRepaint(covariant _QuickChipPainter oldDelegate) => oldDelegate.hovered != hovered || oldDelegate.enabled != enabled;
}

class _CommandFieldPainter extends CustomPainter {
  const _CommandFieldPainter({required this.focused});

  final bool focused;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = (Offset.zero & size).deflate(0.5);
    final Path path = qatChamferPath(rect, 7);
    canvas.drawPath(path, Paint()..color = QatColors.obsidian.withValues(alpha: 0.8));
    if (focused) {
      canvas.drawPath(path, Paint()..color = QatColors.cyan.withValues(alpha: 0.06));
    }
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = focused ? 1.2 : 1
        ..color = focused ? QatColors.cyan.withValues(alpha: 0.62) : QatColors.hairline.withValues(alpha: 0.9),
    );
    canvas.drawRect(Rect.fromLTWH(0.7, 7, 2, size.height - 14), Paint()..color = focused ? QatColors.cyan : QatColors.crimson.withValues(alpha: 0.72));
  }

  @override
  bool shouldRepaint(covariant _CommandFieldPainter oldDelegate) => oldDelegate.focused != focused;
}

class _TerminalPanel extends StatelessWidget {
  const _TerminalPanel({required this.compact, required this.terminal, required this.busy});

  final bool compact;
  final List<QatTerminalEntry> terminal;
  final bool busy;

  @override
  Widget build(BuildContext context) {
    return HudPanel(
      title: 'LIVE TERMINAL',
      arabic: 'الطرفية الحية',
      code: 'TTY-0',
      dense: compact,
      accent: QatColors.cyan,
      trailing: HudTag(label: busy ? 'TX' : 'LIVE', tone: busy ? HudTone.amber : HudTone.cyan, dense: true),
      child: Expanded(
        child: CustomPaint(
          painter: const _TerminalSurfacePainter(),
          child: ClipRect(
            child: ListView.builder(
              key: const ValueKey<String>('terminal-log'),
              reverse: true,
              primary: false,
              physics: const ClampingScrollPhysics(),
              padding: EdgeInsets.fromLTRB(compact ? 8 : 11, 7, compact ? 8 : 11, 5),
              itemCount: terminal.length + 1,
              itemBuilder: (BuildContext context, int index) {
                if (index == 0) return _promptLine();
                final QatTerminalEntry entry = terminal[terminal.length - index];
                return _TerminalEntryView(key: ValueKey<int>(entry.id), entry: entry, compact: compact);
              },
            ),
          ),
        ),
      ),
    );
  }

  Widget _promptLine() {
    return Padding(
      padding: const EdgeInsets.only(top: 3, bottom: 2, left: 2),
      child: Row(
        children: <Widget>[
          Text('❯', style: qatMono(size: 11.5, color: QatColors.cyan, weight: FontWeight.w700, height: 1.3)),
          const SizedBox(width: 7),
          Text(
            busy ? 'TRANSMITTING TO CORE…' : 'awaiting command · في انتظار الأمر',
            style: qatMono(size: 9.5, color: busy ? QatColors.amber : QatColors.sandDim.withValues(alpha: 0.7), height: 1.3),
          ),
          const SizedBox(width: 6),
          Container(width: 5, height: 11, color: busy ? QatColors.amber.withValues(alpha: 0.8) : QatColors.cyan.withValues(alpha: 0.8)),
        ],
      ),
    );
  }
}

class _TerminalEntryView extends StatelessWidget {
  const _TerminalEntryView({super.key, required this.entry, required this.compact});

  final QatTerminalEntry entry;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final double textSize = compact ? 10.0 : 10.8;
    if (!entry.isCommand) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 3.4),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text('[${entry.clock}]', style: qatMono(size: 8.6, color: QatColors.muted.withValues(alpha: 0.8), height: 1.45)),
            const SizedBox(width: 6),
            Text(entry.ok ? 'SYS' : 'ERR', style: qatMono(size: 8.8, color: entry.ok ? QatColors.cyanDim : QatColors.crimsonHot, weight: FontWeight.w700, tracking: 0.7, height: 1.45)),
            const SizedBox(width: 7),
            Expanded(
              child: Text(
                entry.output,
                style: qatMono(size: textSize, color: entry.ok ? QatColors.sand.withValues(alpha: 0.92) : QatColors.crimsonHot, height: 1.45),
              ),
            ),
          ],
        ),
      );
    }
    return Padding(
      padding: const EdgeInsets.only(top: 7, bottom: 4),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text('[${entry.clock}]', style: qatMono(size: 8.6, color: QatColors.muted.withValues(alpha: 0.8), height: 1.5)),
              const SizedBox(width: 6),
              Text('قَطّ', textDirection: TextDirection.rtl, style: qatArabic(size: 10.8, color: QatColors.crimsonHot, weight: FontWeight.w700, height: 1.3)),
              Text(' ❯ ', style: qatMono(size: 10.2, color: QatColors.cyan, weight: FontWeight.w700, height: 1.4)),
              Expanded(
                child: Text(
                  entry.input,
                  style: qatMono(size: compact ? 11.0 : 11.8, color: QatColors.bone, weight: FontWeight.w600, height: 1.38),
                ),
              ),
            ],
          ),
          if (entry.dispatched.isNotEmpty && entry.dispatched != entry.input)
            Padding(
              padding: const EdgeInsets.only(left: 52, top: 2),
              child: Text('↳ dispatch · ${entry.dispatched}', style: qatMono(size: 8.8, color: QatColors.sandDim, height: 1.35)),
            ),
          Padding(
            padding: const EdgeInsets.only(left: 52, top: 3),
            child: entry.pending
                ? Text('··· transmitting to core', style: qatMono(size: textSize, color: QatColors.amber, height: 1.45))
                : Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Padding(
                        padding: const EdgeInsets.only(top: 1.5),
                        child: Text(entry.ok ? 'OK' : 'ERR', style: qatMono(size: 8.4, color: entry.ok ? QatColors.cyan : QatColors.crimsonHot, weight: FontWeight.w700, tracking: 0.7, height: 1.35)),
                      ),
                      const SizedBox(width: 7),
                      Expanded(
                        child: Text(
                          entry.output,
                          style: qatMono(size: textSize, color: entry.ok ? QatColors.sand : QatColors.crimsonHot, height: 1.5),
                        ),
                      ),
                    ],
                  ),
          ),
        ],
      ),
    );
  }
}

class _TerminalSurfacePainter extends CustomPainter {
  const _TerminalSurfacePainter();

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = Offset.zero & size;
    canvas.drawRect(rect, Paint()..color = QatColors.obsidian.withValues(alpha: 0.56));
    canvas.drawRect(Rect.fromLTWH(0, 0, 1, size.height), Paint()..color = QatColors.cyan.withValues(alpha: 0.25));
    final Paint scan = Paint()
      ..strokeWidth = 1
      ..color = const Color(0xFF000000).withValues(alpha: 0.16);
    for (double y = 2.5; y < size.height; y += 3.0) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), scan);
    }
    // Gutter notches like an oscilloscope trace.
    final Paint tick = Paint()
      ..strokeWidth = 1
      ..color = QatColors.sand.withValues(alpha: 0.25);
    for (double y = 9; y < size.height; y += 18) {
      canvas.drawLine(Offset(0, y), Offset(4, y), tick);
    }
    final Paint brace = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..color = QatColors.cyan.withValues(alpha: 0.4);
    canvas.drawPath(
      Path()
        ..moveTo(size.width - 15, 1)
        ..lineTo(size.width - 1, 1)
        ..lineTo(size.width - 1, 15),
      brace,
    );
  }

  @override
  bool shouldRepaint(covariant _TerminalSurfacePainter oldDelegate) => false;
}

class _RightColumn extends StatelessWidget {
  const _RightColumn({
    required this.controller,
    required this.compact,
    required this.motion,
    required this.gap,
    required this.verified,
  });

  final QatController controller;
  final bool compact;
  final bool motion;
  final double gap;
  final bool verified;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final double height = constraints.maxHeight;
        final double voiceHeight = compact ? 114 : 134;
        final double rawKill = (height * 0.505).clamp(268.0, 366.0).toDouble();
        final double killHeight = math.min(rawKill, math.max(238.0, height - voiceHeight - gap * 2 - 104));
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            SizedBox(
              height: killHeight,
              child: _KillSwitchPanel(controller: controller, compact: compact),
            ),
            SizedBox(height: gap),
            SizedBox(
              height: voiceHeight,
              child: _VoicePanel(controller: controller, compact: compact),
            ),
            SizedBox(height: gap),
            Expanded(
              child: _VitalsPanel(controller: controller, compact: compact, motion: motion, verified: verified),
            ),
          ],
        );
      },
    );
  }
}

class _KillSwitchPanel extends StatelessWidget {
  const _KillSwitchPanel({required this.controller, required this.compact});

  final QatController controller;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final QatSnapshot? snap = controller.snapshot;
    final QatKillSwitch kill = snap?.killSwitch ?? const QatKillSwitch();
    final bool busy = controller.busyKill;
    final bool hasNotice = controller.killNotice.isNotEmpty;
    final String note = hasNotice
        ? controller.killNotice
        : 'State is read from snapshot.kill_switch. ARM requests the core latch; it changes only when a refreshed snapshot confirms it.';
    final Color noteColor = hasNotice ? (controller.killNoticeError ? QatColors.crimsonHot : QatColors.cyan) : QatColors.sandDim;
    return HudPanel(
      title: 'KILL SWITCH',
      arabic: 'مفتاح الإيقاف',
      dense: compact,
      accent: QatColors.crimson,
      trailing: HudTag(label: 'DOUBLE-ESC', tone: HudTone.crimson, dense: true),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Expanded(
            child: LayoutBuilder(
              builder: (BuildContext context, BoxConstraints box) {
                final double dialSize = math.min(box.maxWidth * 0.43, box.maxHeight).clamp(86.0, 164.0).toDouble();
                return Row(
                  crossAxisAlignment: CrossAxisAlignment.center,
                  children: <Widget>[
                    SizedBox(
                      width: dialSize,
                      height: dialSize,
                      child: QatKillSwitchDial(telemetry: kill, size: dialSize),
                    ),
                    SizedBox(width: compact ? 9 : 14),
                    Expanded(
                      child: Column(
                        mainAxisAlignment: MainAxisAlignment.center,
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          _KillReadout(label: 'ARMED', value: kill.present ? (kill.armed ? 'TRUE' : 'FALSE') : '—', hot: kill.present && kill.armed),
                          _KillReadout(label: 'GENERATION', value: kill.present ? kill.generation.toString().padLeft(3, '0') : '—', hot: false),
                          _KillReadout(label: 'TRIGGERED', value: kill.present ? (kill.triggered ? 'TRUE' : 'FALSE') : '—', hot: kill.triggered, last: true),
                        ],
                      ),
                    ),
                  ],
                );
              },
            ),
          ),
          SizedBox(height: compact ? 5 : 8),
          Row(
            children: <Widget>[
              Expanded(
                child: HudButton(
                  key: const ValueKey<String>('kill-arm'),
                  label: 'ARM KILL',
                  arabic: 'تسليح',
                  variant: HudButtonVariant.danger,
                  expand: true,
                  height: compact ? 30 : 34,
                  busy: busy,
                  busyLabel: 'REQUESTING…',
                  onTap: busy ? null : () => unawaited(controller.armKillSwitch()),
                ),
              ),
              const SizedBox(width: 7),
              Expanded(
                child: HudButton(
                  key: const ValueKey<String>('kill-reset'),
                  label: 'ACK / RESET',
                  arabic: 'تصفير',
                  variant: HudButtonVariant.ghost,
                  expand: true,
                  height: compact ? 30 : 34,
                  onTap: busy ? null : () => unawaited(controller.resetKillSwitch()),
                ),
              ),
            ],
          ),
          SizedBox(height: compact ? 4 : 6),
          Tooltip(
            message: note,
            child: Text(
              note,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: qatMono(size: compact ? 8.1 : 8.6, color: noteColor, height: 1.35),
            ),
          ),
        ],
      ),
    );
  }
}

class _KillReadout extends StatelessWidget {
  const _KillReadout({required this.label, required this.value, required this.hot, this.last = false});

  final String label;
  final String value;
  final bool hot;
  final bool last;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.only(bottom: last ? 0 : 4),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.clip,
                  style: qatMono(size: 8.1, color: QatColors.sandDim, tracking: 1.0, weight: FontWeight.w600, height: 1.2),
                ),
              ),
              Text(
                value,
                style: qatMono(
                  size: 11.6,
                  color: hot ? QatColors.crimsonHot : QatColors.bone,
                  weight: FontWeight.w700,
                  tracking: 0.8,
                  height: 1.2,
                ),
              ),
            ],
          ),
          const SizedBox(height: 2),
          Container(height: 1, color: QatColors.hairline.withValues(alpha: 0.6)),
        ],
      ),
    );
  }
}

class _VoicePanel extends StatelessWidget {
  const _VoicePanel({required this.controller, required this.compact});

  final QatController controller;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final bool armed = controller.sttPreference;
    return HudPanel(
      title: 'VOICE LINK',
      arabic: 'الصوت',
      code: 'VX',
      dense: compact,
      accent: armed ? QatColors.cyan : QatColors.sandDim,
      trailing: HudToggle(
        key: const ValueKey<String>('stt-toggle'),
        value: armed,
        onChanged: controller.setSttPreference,
        semanticLabel: 'Voice STT preference',
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 4,
                height: 4,
                decoration: BoxDecoration(color: armed ? QatColors.cyan : QatColors.muted, shape: BoxShape.circle),
              ),
              const SizedBox(width: 5),
              Expanded(
                child: Text(
                  armed ? 'PREFERENCE ON · AUDIO NOT CAPTURED' : 'PREFERENCE OFF · AUDIO NOT CAPTURED',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: qatMono(size: compact ? 8.2 : 8.8, color: armed ? QatColors.cyan : QatColors.sandDim, weight: FontWeight.w600, tracking: 0.65, height: 1.2),
                ),
              ),
            ],
          ),
          SizedBox(height: compact ? 3 : 5),
          QatVoiceWave(active: armed, height: compact ? 16 : 22),
          SizedBox(height: compact ? 3 : 5),
          Text(
            'ONNX Whisper activates when model files exist. Audio capture is not wired in this build.',
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: qatMono(size: compact ? 8.0 : 8.5, color: QatColors.sandDim, height: 1.35),
          ),
        ],
      ),
    );
  }
}

class _VitalsPanel extends StatelessWidget {
  const _VitalsPanel({
    required this.controller,
    required this.compact,
    required this.motion,
    required this.verified,
  });

  final QatController controller;
  final bool compact;
  final bool motion;
  final bool verified;

  @override
  Widget build(BuildContext context) {
    final QatSnapshot? snap = controller.snapshot;
    final QatStats stats = snap?.stats ?? const QatStats();
    final Color reactorColor = snap == null ? QatColors.muted : (verified ? QatColors.cyan : QatColors.crimsonHot);
    return HudPanel(
      title: 'CORE REACTOR',
      arabic: 'مفاعل النواة',
      code: 'RT',
      dense: compact,
      accent: reactorColor,
      child: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints box) {
          final double dial = math.min(box.maxWidth * 0.29, box.maxHeight).clamp(52.0, 96.0).toDouble();
          return Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: <Widget>[
              QatCoreReactor(
                size: dial,
                animate: motion,
                color: reactorColor,
                secondary: QatColors.crimson,
                caption: snap == null ? 'OFFLINE' : (verified ? 'ATTESTED' : 'UNSEALED'),
              ),
              SizedBox(width: compact ? 8 : 12),
              Expanded(
                child: Column(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        Expanded(child: HudMetric(label: 'RECORDS', value: qatComma(stats.records), valueSize: compact ? 13.5 : 16)),
                        Expanded(child: HudMetric(label: 'NODES', value: qatComma(stats.nodes), valueSize: compact ? 13.5 : 16)),
                        Expanded(child: HudMetric(label: 'EDGES', value: qatComma(stats.edges), valueSize: compact ? 13.5 : 16)),
                      ],
                    ),
                    SizedBox(height: compact ? 6 : 9),
                    Row(
                      children: <Widget>[
                        Expanded(child: HudMetric(label: 'ACTIVE SCOPE', value: qatComma(snap?.activeScopeCount ?? 0), valueSize: compact ? 11.5 : 13.5, color: (snap?.activeScopeCount ?? 0) > 0 ? QatColors.cyan : QatColors.sand)),
                        Expanded(child: HudMetric(label: 'OBSERVED', value: qatComma(snap?.observedCount ?? 0), valueSize: compact ? 11.5 : 13.5, color: QatColors.cyan)),
                        Expanded(child: HudMetric(label: 'BUS SEQ', value: qatComma(stats.busSequence), valueSize: compact ? 11.5 : 13.5)),
                      ],
                    ),
                  ],
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}
