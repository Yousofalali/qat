import 'dart:ui' as ui;

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:qat/src/theme/qat_tokens.dart';
import 'package:qat/src/widgets/spatial_deck.dart';

class CorePaletteAction {
  const CorePaletteAction({
    required this.id,
    required this.label,
    required this.hint,
    required this.onSelected,
    this.tags = const <String>[],
  });

  final String id;
  final String label;
  final String hint;
  final VoidCallback onSelected;
  final List<String> tags;
}

/// Command palette: a smoked-sapphire omni-search over navigation and safe
/// operator actions. No destructive action is single-click; kill-switch arming
/// and reset are the only entries and they only change the hardware latch.
class CorePalette extends StatefulWidget {
  const CorePalette({super.key, required this.actions, required this.onClose});

  final List<CorePaletteAction> actions;
  final VoidCallback onClose;

  @override
  State<CorePalette> createState() => _CorePaletteState();
}

class _CorePaletteState extends State<CorePalette> {
  final TextEditingController _query = TextEditingController();
  final FocusNode _focus = FocusNode();
  int _selected = 0;

  List<CorePaletteAction> get _filtered {
    final String q = _query.text.trim().toLowerCase();
    if (q.isEmpty) return widget.actions;
    return widget.actions
        .where((CorePaletteAction action) {
          return action.label.toLowerCase().contains(q) ||
              action.hint.toLowerCase().contains(q) ||
              action.tags.any((String tag) => tag.contains(q));
        })
        .toList(growable: false);
  }

  @override
  void dispose() {
    _query.dispose();
    _focus.dispose();
    super.dispose();
  }

  void _run(CorePaletteAction action) {
    widget.onClose();
    action.onSelected();
  }

  KeyEventResult _onKey(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent && event is! KeyRepeatEvent) {
      return KeyEventResult.ignored;
    }
    final List<CorePaletteAction> items = _filtered;
    if (event.logicalKey == LogicalKeyboardKey.arrowDown) {
      if (items.isNotEmpty) {
        setState(() => _selected = (_selected + 1).clamp(0, items.length - 1));
      }
      return KeyEventResult.handled;
    }
    if (event.logicalKey == LogicalKeyboardKey.arrowUp) {
      if (items.isNotEmpty) {
        setState(() => _selected = (_selected - 1).clamp(0, items.length - 1));
      }
      return KeyEventResult.handled;
    }
    if (event.logicalKey == LogicalKeyboardKey.enter ||
        event.logicalKey == LogicalKeyboardKey.numpadEnter) {
      if (items.isNotEmpty) _run(items[_selected.clamp(0, items.length - 1)]);
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  Widget build(BuildContext context) {
    final List<CorePaletteAction> items = _filtered;
    final int selected = items.isEmpty
        ? 0
        : _selected.clamp(0, items.length - 1);
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool compact = constraints.maxHeight < 760;
        final double panelWidth = (constraints.maxWidth * 0.46)
            .clamp(420.0, 640.0)
            .toDouble();
        return Stack(
          fit: StackFit.expand,
          children: <Widget>[
            GestureDetector(
              behavior: HitTestBehavior.opaque,
              onTap: widget.onClose,
              child: ColoredBox(color: Colors.black.withValues(alpha: 0.58)),
            ),
            Center(
              child: ConstrainedBox(
                constraints: BoxConstraints(
                  maxWidth: panelWidth,
                  maxHeight: constraints.maxHeight * 0.78,
                ),
                child: ClipRRect(
                  borderRadius: BorderRadius.circular(20),
                  child: BackdropFilter(
                    filter: ui.ImageFilter.blur(sigmaX: 28, sigmaY: 28),
                    child: Container(
                      key: const ValueKey<String>('core-palette'),
                      decoration: BoxDecoration(
                        gradient: const LinearGradient(
                          begin: Alignment.topLeft,
                          end: Alignment.bottomRight,
                          colors: <Color>[
                            Color(0xFA0A0F15),
                            Color(0xFC06090D),
                            Color(0xFE030406),
                          ],
                        ),
                        borderRadius: BorderRadius.circular(20),
                        border: Border.all(
                          color: QatColors.sealedGold.withValues(alpha: 0.22),
                        ),
                        boxShadow: <BoxShadow>[
                          BoxShadow(
                            color: Colors.black.withValues(alpha: 0.68),
                            blurRadius: 48,
                            offset: const Offset(0, 18),
                          ),
                          BoxShadow(
                            color: QatColors.filamentCyan.withValues(
                              alpha: 0.06,
                            ),
                            blurRadius: 30,
                            spreadRadius: -10,
                          ),
                        ],
                      ),
                      child: CustomPaint(
                        painter: const SpatialPaletteFieldPainter(),
                        child: Focus(
                          onKeyEvent: _onKey,
                          child: Padding(
                            padding: EdgeInsets.fromLTRB(
                              compact ? 16 : 20,
                              compact ? 14 : 18,
                              compact ? 16 : 20,
                              compact ? 12 : 16,
                            ),
                            child: Column(
                              mainAxisSize: MainAxisSize.min,
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: <Widget>[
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
                                            color: QatColors.sealedGold
                                                .withValues(alpha: 0.6),
                                            blurRadius: 6,
                                          ),
                                        ],
                                      ),
                                    ),
                                    const SizedBox(width: 8),
                                    Text(
                                      'COMMAND PALETTE',
                                      style: qatMono(
                                        size: 8.6,
                                        color: QatColors.platinum.withValues(
                                          alpha: 0.62,
                                        ),
                                        weight: FontWeight.w600,
                                        tracking: 1.7,
                                        height: 1.2,
                                      ),
                                    ),
                                    const SizedBox(width: 8),
                                    Text(
                                      'JORDAN // SPATIAL DECK',
                                      style: qatMono(
                                        size: 7.0,
                                        color: QatColors.sealedGold.withValues(
                                          alpha: 0.66,
                                        ),
                                        weight: FontWeight.w600,
                                        tracking: 1.3,
                                        height: 1.2,
                                      ),
                                    ),
                                    const Spacer(),
                                    _KeyCap('⌘ / CTRL K'),
                                    const SizedBox(width: 8),
                                    _KeyCap('ESC', onTap: widget.onClose),
                                  ],
                                ),
                                const SizedBox(height: 12),
                                Container(
                                  decoration: BoxDecoration(
                                    color: QatColors.reliefVoid.withValues(
                                      alpha: 0.55,
                                    ),
                                    borderRadius: BorderRadius.circular(12),
                                    border: Border.all(
                                      color: QatColors.platinum.withValues(
                                        alpha: 0.16,
                                      ),
                                    ),
                                  ),
                                  child: Row(
                                    children: <Widget>[
                                      const SizedBox(width: 11),
                                      Text(
                                        '❯',
                                        style: qatMono(
                                          size: 12,
                                          color: QatColors.redSeaCyan,
                                          weight: FontWeight.w700,
                                          height: 1.2,
                                        ),
                                      ),
                                      const SizedBox(width: 8),
                                      Expanded(
                                        child: TextField(
                                          key: const ValueKey<String>(
                                            'core-palette-input',
                                          ),
                                          controller: _query,
                                          focusNode: _focus,
                                          autofocus: true,
                                          style: qatMono(
                                            size: 12.2,
                                            color: QatColors.platinumBright,
                                            height: 1.3,
                                          ),
                                          cursorColor: QatColors.redSeaCyan,
                                          cursorWidth: 1.4,
                                          autocorrect: false,
                                          enableSuggestions: false,
                                          onChanged: (_) =>
                                              setState(() => _selected = 0),
                                          onSubmitted: (_) {
                                            if (items.isNotEmpty) {
                                              _run(items[selected]);
                                            }
                                          },
                                          decoration: InputDecoration(
                                            isCollapsed: true,
                                            border: InputBorder.none,
                                            enabledBorder: InputBorder.none,
                                            focusedBorder: InputBorder.none,
                                            contentPadding:
                                                const EdgeInsets.symmetric(
                                                  vertical: 11,
                                                ),
                                            hintText:
                                                'Search actions, views, proof…',
                                            hintStyle: qatMono(
                                              size: 11.2,
                                              color: QatColors.platinum
                                                  .withValues(alpha: 0.32),
                                              height: 1.3,
                                            ),
                                          ),
                                        ),
                                      ),
                                      const SizedBox(width: 8),
                                    ],
                                  ),
                                ),
                                const SizedBox(height: 10),
                                Flexible(
                                  child: items.isEmpty
                                      ? Padding(
                                          padding: const EdgeInsets.symmetric(
                                            vertical: 20,
                                          ),
                                          child: Text(
                                            'NO MATCHING COMMAND',
                                            textAlign: TextAlign.center,
                                            style: qatMono(
                                              size: 9,
                                              color: QatColors.platinum
                                                  .withValues(alpha: 0.4),
                                              tracking: 1.4,
                                            ),
                                          ),
                                        )
                                      : SingleChildScrollView(
                                          primary: false,
                                          child: Column(
                                            crossAxisAlignment:
                                                CrossAxisAlignment.stretch,
                                            children: <Widget>[
                                              for (
                                                int index = 0;
                                                index < items.length;
                                                index++
                                              )
                                                _PaletteRow(
                                                  key: ValueKey<String>(
                                                    'palette-action-${items[index].id}',
                                                  ),
                                                  action: items[index],
                                                  index: index,
                                                  selected: index == selected,
                                                  onHover: () => setState(
                                                    () => _selected = index,
                                                  ),
                                                  onTap: () =>
                                                      _run(items[index]),
                                                ),
                                            ],
                                          ),
                                        ),
                                ),
                                const SizedBox(height: 8),
                                Row(
                                  children: <Widget>[
                                    Text(
                                      '↑↓ NAVIGATE   ↵ RUN',
                                      style: qatMono(
                                        size: 7.2,
                                        color: QatColors.platinum.withValues(
                                          alpha: 0.36,
                                        ),
                                        tracking: 1.0,
                                        weight: FontWeight.w600,
                                        height: 1.2,
                                      ),
                                    ),
                                    const Spacer(),
                                    Text(
                                      'AGENT FLIGHT RECORDER // v1.0',
                                      style: qatMono(
                                        size: 7.0,
                                        color: QatColors.platinum.withValues(
                                          alpha: 0.28,
                                        ),
                                        tracking: 1.2,
                                        height: 1.2,
                                      ),
                                    ),
                                  ],
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

class _PaletteRow extends StatefulWidget {
  const _PaletteRow({
    super.key,
    required this.action,
    required this.index,
    required this.selected,
    required this.onHover,
    required this.onTap,
  });

  final CorePaletteAction action;
  final int index;
  final bool selected;
  final VoidCallback onHover;
  final VoidCallback onTap;

  @override
  State<_PaletteRow> createState() => _PaletteRowState();
}

class _PaletteRowState extends State<_PaletteRow> {
  @override
  Widget build(BuildContext context) {
    final CorePaletteAction action = widget.action;
    return MouseRegion(
      onEnter: (_) {
        if (!widget.selected) widget.onHover();
      },
      child: InkWell(
        onTap: widget.onTap,
        borderRadius: BorderRadius.circular(10),
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 7),
          margin: const EdgeInsets.only(bottom: 2),
          decoration: BoxDecoration(
            color: widget.selected
                ? QatColors.sealedGold.withValues(alpha: 0.085)
                : Colors.transparent,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: widget.selected
                  ? QatColors.sealedGold.withValues(alpha: 0.32)
                  : Colors.transparent,
            ),
          ),
          child: Row(
            children: <Widget>[
              SizedBox(
                width: 22,
                child: Text(
                  '${widget.index + 1}'.padLeft(2, '0'),
                  style: qatMono(
                    size: 7.6,
                    color: widget.selected
                        ? QatColors.sealedGold
                        : QatColors.platinum.withValues(alpha: 0.3),
                    weight: FontWeight.w600,
                    height: 1.2,
                  ),
                ),
              ),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      action.label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: qatMono(
                        size: 9.6,
                        color: QatColors.platinumBright.withValues(
                          alpha: widget.selected ? 0.95 : 0.76,
                        ),
                        weight: FontWeight.w600,
                        tracking: 0.4,
                        height: 1.25,
                      ),
                    ),
                    const SizedBox(height: 1.5),
                    Text(
                      action.hint,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: qatMono(
                        size: 7.8,
                        color: QatColors.platinum.withValues(alpha: 0.37),
                        tracking: 0.25,
                        height: 1.25,
                      ),
                    ),
                  ],
                ),
              ),
              if (action.tags.isNotEmpty) ...<Widget>[
                const SizedBox(width: 8),
                Text(
                  action.tags.first,
                  style: qatMono(
                    size: 6.8,
                    color:
                        (widget.selected
                                ? QatColors.sealedGold
                                : QatColors.filamentCyan)
                            .withValues(alpha: widget.selected ? 0.85 : 0.6),
                    weight: FontWeight.w600,
                    tracking: 0.8,
                    height: 1.2,
                  ),
                ),
              ],
              const SizedBox(width: 8),
              Text(
                '↵',
                style: qatMono(
                  size: 11,
                  color: QatColors.platinum.withValues(
                    alpha: widget.selected ? 0.7 : 0.22,
                  ),
                  height: 1.0,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _KeyCap extends StatelessWidget {
  const _KeyCap(this.label, {this.onTap});

  final String label;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(5),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 3),
        decoration: BoxDecoration(
          color: QatColors.platinum.withValues(alpha: 0.06),
          borderRadius: BorderRadius.circular(5),
          border: Border.all(color: QatColors.platinum.withValues(alpha: 0.22)),
        ),
        child: Text(
          label,
          style: qatMono(
            size: 7.2,
            color: QatColors.platinum.withValues(alpha: 0.68),
            weight: FontWeight.w600,
            tracking: 0.8,
            height: 1.15,
          ),
        ),
      ),
    );
  }
}

/// Keyboard flight manual (?) — modal, quiet, scannable.
class CoreShortcutsSheet extends StatelessWidget {
  const CoreShortcutsSheet({super.key, required this.onClose});

  final VoidCallback onClose;

  static const List<List<String>> _shortcuts = <List<String>>[
    <String>['0 / Home', 'Return to THE RELIEF (Core)'],
    <String>[
      '1 – 5',
      'Command Deck · Topology · Workbench · RSI Forge · Sijill',
    ],
    <String>['Ctrl / ⌘ + K', 'Command palette'],
    <String>['/', 'Focus the bilingual command line'],
    <String>['D / S', 'Slide in typed-C diff / Sijill scrubber plane'],
    <String>['[ / ]  ·  wheel', 'Step time-travel through the ledger'],
    <String>['R', 'Replay selected record / latest frame'],
    <String>['T', 'Toggle replay ↔ live head'],
    <String>['V', 'Verify chain & seal a signed proof'],
    <String>[
      'Space',
      'Pause / resume motion (also reduced-motion & focus aware)',
    ],
    <String>[
      'Esc',
      'Close sheet / palette / side plane / replay · Esc ×2 = hardware kill switch',
    ],
    <String>['?', 'This flight manual'],
    <String>['Ctrl + P', 'Command palette (alternate binding)'],
  ];

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool compact = constraints.maxHeight < 780;
        final double panelWidth = (constraints.maxWidth * 0.48)
            .clamp(460.0, 680.0)
            .toDouble();
        return Stack(
          fit: StackFit.expand,
          children: <Widget>[
            GestureDetector(
              behavior: HitTestBehavior.opaque,
              onTap: onClose,
              child: ColoredBox(color: Colors.black.withValues(alpha: 0.6)),
            ),
            Center(
              child: ConstrainedBox(
                constraints: BoxConstraints(
                  maxWidth: panelWidth,
                  maxHeight: constraints.maxHeight * 0.82,
                ),
                child: ClipRRect(
                  borderRadius: BorderRadius.circular(20),
                  child: BackdropFilter(
                    filter: ui.ImageFilter.blur(sigmaX: 28, sigmaY: 28),
                    child: Container(
                      key: const ValueKey<String>('core-shortcuts-sheet'),
                      decoration: BoxDecoration(
                        gradient: const LinearGradient(
                          begin: Alignment.topLeft,
                          end: Alignment.bottomRight,
                          colors: <Color>[
                            Color(0xEE0F1A29),
                            Color(0xF00A111C),
                            Color(0xF4070A10),
                          ],
                        ),
                        borderRadius: BorderRadius.circular(20),
                        border: Border.all(
                          color: QatColors.platinum.withValues(alpha: 0.16),
                        ),
                        boxShadow: <BoxShadow>[
                          BoxShadow(
                            color: Colors.black.withValues(alpha: 0.55),
                            blurRadius: 40,
                            offset: const Offset(0, 16),
                          ),
                        ],
                      ),
                      child: SingleChildScrollView(
                        primary: false,
                        padding: EdgeInsets.fromLTRB(
                          compact ? 18 : 24,
                          compact ? 15 : 20,
                          compact ? 18 : 24,
                          compact ? 14 : 18,
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: <Widget>[
                            Row(
                              children: <Widget>[
                                Container(
                                  width: 5,
                                  height: 5,
                                  decoration: BoxDecoration(
                                    color: QatColors.redSeaCyan,
                                    shape: BoxShape.circle,
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  'FLIGHT MANUAL // KEYBOARD',
                                  style: qatMono(
                                    size: 8.6,
                                    color: QatColors.platinum.withValues(
                                      alpha: 0.62,
                                    ),
                                    weight: FontWeight.w600,
                                    tracking: 1.7,
                                    height: 1.2,
                                  ),
                                ),
                                const Spacer(),
                                _KeyCap('ESC', onTap: onClose),
                              ],
                            ),
                            const SizedBox(height: 12),
                            Text(
                              'EVERYTHING, WITHIN REACH',
                              style: qatText(
                                size: compact ? 17 : 20,
                                color: QatColors.platinumBright,
                                weight: FontWeight.w600,
                                tracking: 2.0,
                                height: 1.1,
                              ),
                            ),
                            const SizedBox(height: 4),
                            Text(
                              'One home for the proof. Five rooms for the work. No chrome you did not ask for.',
                              style: qatMono(
                                size: 8.4,
                                color: QatColors.platinum.withValues(
                                  alpha: 0.42,
                                ),
                                height: 1.45,
                              ),
                            ),
                            const SizedBox(height: 13),
                            Container(
                              height: 1,
                              color: QatColors.platinum.withValues(alpha: 0.12),
                            ),
                            const SizedBox(height: 9),
                            for (final List<String> row in _shortcuts)
                              Padding(
                                padding: const EdgeInsets.symmetric(
                                  vertical: 4.4,
                                ),
                                child: Row(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    SizedBox(
                                      width: 122,
                                      child: Text(
                                        row[0],
                                        style: qatMono(
                                          size: 8.4,
                                          color: QatColors.redSeaCyan
                                              .withValues(alpha: 0.85),
                                          weight: FontWeight.w600,
                                          tracking: 0.5,
                                          height: 1.35,
                                        ),
                                      ),
                                    ),
                                    Expanded(
                                      child: Text(
                                        row[1],
                                        style: qatMono(
                                          size: 8.8,
                                          color: QatColors.platinum.withValues(
                                            alpha: 0.72,
                                          ),
                                          height: 1.4,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            const SizedBox(height: 10),
                            Container(
                              height: 1,
                              color: QatColors.platinum.withValues(alpha: 0.12),
                            ),
                            const SizedBox(height: 8),
                            Text(
                              'Destructive actions always need a second press. The hardware kill switch is Esc ×2; single-click only arms or acknowledges it.',
                              style: qatMono(
                                size: 7.6,
                                color: QatColors.platinum.withValues(
                                  alpha: 0.36,
                                ),
                                height: 1.45,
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
          ],
        );
      },
    );
  }
}
