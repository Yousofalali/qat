import 'dart:async';

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/gestures.dart';
import 'package:qat/src/services/qat_window.dart';
import 'package:qat/src/theme/qat_tokens.dart';

/// App-level chrome for the frameless Windows HUD:
///  * an invisible top-band drag sensor (drag to move, double-click to
///    maximize/restore). It never claims taps, so the brand, view ticks and
///    status content underneath stay usable;
///  * 8-DIP edge and corner sensors that start a native resize loop and show
///    the matching resize cursor. Windows routes pointer hit-testing to the
///    Flutter child window, so these mirror the native frame geometry in Dart;
///  * hover-only minimize / maximize-restore / close controls in the reserved
///    top-right corner, routed through the native `qat/window` MethodChannel.
class QatWindowChrome extends StatelessWidget {
  const QatWindowChrome({super.key, required this.controller});

  final QatWindowController controller;

  @override
  Widget build(BuildContext context) {
    final bool resizable = !controller.maximized;
    return Stack(
      fit: StackFit.expand,
      children: <Widget>[
        Positioned(
          top: qatWindowResizeBorder,
          left: qatWindowResizeBorder,
          right: qatWindowControlsReserve,
          height: qatWindowDragBandHeight - qatWindowResizeBorder,
          child: _WindowDragSensor(controller: controller),
        ),
        if (resizable) ...<Widget>[
          Positioned(
            top: 0,
            left: qatWindowResizeBorder,
            right: qatWindowResizeBorder,
            height: qatWindowResizeBorder,
            child: _WindowResizeSensor(
              controller: controller,
              edge: 'top',
              cursor: SystemMouseCursors.resizeUpDown,
            ),
          ),
          Positioned(
            bottom: 0,
            left: qatWindowResizeBorder,
            right: qatWindowResizeBorder,
            height: qatWindowResizeBorder,
            child: _WindowResizeSensor(
              controller: controller,
              edge: 'bottom',
              cursor: SystemMouseCursors.resizeUpDown,
            ),
          ),
          Positioned(
            top: qatWindowResizeBorder,
            bottom: qatWindowResizeBorder,
            left: 0,
            width: qatWindowResizeBorder,
            child: _WindowResizeSensor(
              controller: controller,
              edge: 'left',
              cursor: SystemMouseCursors.resizeLeftRight,
            ),
          ),
          Positioned(
            top: qatWindowResizeBorder,
            bottom: qatWindowResizeBorder,
            right: 0,
            width: qatWindowResizeBorder,
            child: _WindowResizeSensor(
              controller: controller,
              edge: 'right',
              cursor: SystemMouseCursors.resizeLeftRight,
            ),
          ),
          Positioned(
            top: 0,
            left: 0,
            width: qatWindowResizeBorder,
            height: qatWindowResizeBorder,
            child: _WindowResizeSensor(
              controller: controller,
              edge: 'topLeft',
              cursor: SystemMouseCursors.resizeUpLeftDownRight,
            ),
          ),
          Positioned(
            top: 0,
            right: 0,
            width: qatWindowResizeBorder,
            height: qatWindowResizeBorder,
            child: _WindowResizeSensor(
              controller: controller,
              edge: 'topRight',
              cursor: SystemMouseCursors.resizeUpRightDownLeft,
            ),
          ),
          Positioned(
            bottom: 0,
            left: 0,
            width: qatWindowResizeBorder,
            height: qatWindowResizeBorder,
            child: _WindowResizeSensor(
              controller: controller,
              edge: 'bottomLeft',
              cursor: SystemMouseCursors.resizeUpRightDownLeft,
            ),
          ),
          Positioned(
            bottom: 0,
            right: 0,
            width: qatWindowResizeBorder,
            height: qatWindowResizeBorder,
            child: _WindowResizeSensor(
              controller: controller,
              edge: 'bottomRight',
              cursor: SystemMouseCursors.resizeUpLeftDownRight,
            ),
          ),
        ],
        Positioned(
          top: qatWindowControlsTop,
          right: qatWindowControlsRight,
          width: qatWindowControlsWidth,
          height: qatWindowControlsHeight,
          child: _WindowControls(controller: controller),
        ),
      ],
    );
  }
}

/// Raw pointer tracking for one resize-border strip. Never enters the gesture
/// arena, so taps on adjacent content are unaffected; a small drag hands the
/// edge to the native resize loop through [QatWindowController.startResize].
class _WindowResizeSensor extends StatefulWidget {
  const _WindowResizeSensor({
    required this.controller,
    required this.edge,
    required this.cursor,
  });

  final QatWindowController controller;
  final String edge;
  final MouseCursor cursor;

  @override
  State<_WindowResizeSensor> createState() => _WindowResizeSensorState();
}

class _WindowResizeSensorState extends State<_WindowResizeSensor> {
  static const double _resizeThreshold = 3;

  int? _pointer;
  Offset? _downPosition;

  void _onPointerDown(PointerDownEvent event) {
    if (_pointer != null) return;
    if (event.kind != PointerDeviceKind.mouse ||
        (event.buttons & kPrimaryButton) == 0) {
      return;
    }
    if (widget.controller.maximized) return;
    _pointer = event.pointer;
    _downPosition = event.localPosition;
  }

  void _onPointerMove(PointerMoveEvent event) {
    if (event.pointer != _pointer) return;
    final Offset? down = _downPosition;
    if (down == null ||
        (event.localPosition - down).distance < _resizeThreshold) {
      return;
    }
    _pointer = null;
    _downPosition = null;
    unawaited(widget.controller.startResize(widget.edge));
  }

  void _endPointer(int pointer) {
    if (_pointer != pointer) return;
    _pointer = null;
    _downPosition = null;
  }

  @override
  Widget build(BuildContext context) {
    return MouseRegion(
      cursor: widget.cursor,
      opaque: true,
      child: Listener(
        key: ValueKey<String>('window-resize-${widget.edge}'),
        behavior: HitTestBehavior.opaque,
        onPointerDown: _onPointerDown,
        onPointerMove: _onPointerMove,
        onPointerUp: (PointerUpEvent event) => _endPointer(event.pointer),
        onPointerCancel: (PointerCancelEvent event) =>
            _endPointer(event.pointer),
        child: const SizedBox.expand(),
      ),
    );
  }
}

/// Raw pointer tracking avoids the gesture arena: a click is never consumed,
/// while a drag in the top band starts the native window move loop. Double
/// click is timed here (not via [GestureDetector.onDoubleTap]) because the
/// full-window relief canvas owns a tap recognizer that would win the arena.
class _WindowDragSensor extends StatefulWidget {
  const _WindowDragSensor({required this.controller});

  final QatWindowController controller;

  @override
  State<_WindowDragSensor> createState() => _WindowDragSensorState();
}

class _WindowDragSensorState extends State<_WindowDragSensor> {
  static const double _dragThreshold = 5;
  static const double _doubleClickSlop = 8;
  static const Duration _doubleClickWindow = Duration(milliseconds: 350);

  int? _pointer;
  Offset? _downPosition;
  Offset? _lastDownPosition;
  Timer? _doubleClickTimer;

  void _cancelDoubleClick() {
    _doubleClickTimer?.cancel();
    _doubleClickTimer = null;
    _lastDownPosition = null;
  }

  void _onPointerDown(PointerDownEvent event) {
    if (_pointer != null) return;
    if (event.kind != PointerDeviceKind.mouse ||
        (event.buttons & kPrimaryButton) == 0) {
      return;
    }
    _pointer = event.pointer;
    _downPosition = event.localPosition;
    final Offset? previous = _lastDownPosition;
    if (_doubleClickTimer != null &&
        previous != null &&
        (event.localPosition - previous).distance <= _doubleClickSlop) {
      _cancelDoubleClick();
      unawaited(widget.controller.toggleMaximize());
    } else {
      _doubleClickTimer?.cancel();
      _lastDownPosition = event.localPosition;
      _doubleClickTimer = Timer(_doubleClickWindow, _cancelDoubleClick);
    }
  }

  void _onPointerMove(PointerMoveEvent event) {
    if (event.pointer != _pointer) return;
    final Offset? down = _downPosition;
    if (down == null ||
        (event.localPosition - down).distance < _dragThreshold) {
      return;
    }
    // Hand ownership to the native move loop. Clearing the local pointer here
    // is important: Windows consumes the matching button-up inside the modal
    // loop, so Flutter may never deliver it.
    _pointer = null;
    _downPosition = null;
    _cancelDoubleClick();
    unawaited(widget.controller.startDrag());
  }

  void _endPointer(int pointer) {
    if (_pointer != pointer) return;
    _pointer = null;
    _downPosition = null;
  }

  @override
  void dispose() {
    _doubleClickTimer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Listener(
      key: const ValueKey<String>('window-drag-region'),
      behavior: HitTestBehavior.translucent,
      onPointerDown: _onPointerDown,
      onPointerMove: _onPointerMove,
      onPointerUp: (PointerUpEvent event) => _endPointer(event.pointer),
      onPointerCancel: (PointerCancelEvent event) => _endPointer(event.pointer),
      child: const SizedBox.expand(),
    );
  }
}

class _WindowControls extends StatefulWidget {
  const _WindowControls({required this.controller});

  final QatWindowController controller;

  @override
  State<_WindowControls> createState() => _WindowControlsState();
}

class _WindowControlsState extends State<_WindowControls>
    with WidgetsBindingObserver {
  bool _hovered = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if ((state == AppLifecycleState.hidden ||
            state == AppLifecycleState.paused ||
            state == AppLifecycleState.detached) &&
        _hovered) {
      setState(() => _hovered = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return MouseRegion(
      key: const ValueKey<String>('window-controls-hover'),
      opaque: true,
      onEnter: (_) {
        if (!_hovered) setState(() => _hovered = true);
      },
      onExit: (_) {
        if (_hovered) setState(() => _hovered = false);
      },
      child: AnimatedOpacity(
        key: const ValueKey<String>('window-controls-reveal'),
        opacity: _hovered ? 1 : 0,
        duration: const Duration(milliseconds: 140),
        curve: Curves.easeOut,
        child: IgnorePointer(
          ignoring: !_hovered,
          child: AnimatedBuilder(
            animation: widget.controller,
            builder: (BuildContext context, Widget? child) {
              final bool maximized = widget.controller.maximized;
              return DecoratedBox(
                key: const ValueKey<String>('window-controls'),
                decoration: BoxDecoration(
                  color: QatColors.obsidianGlass.withValues(alpha: 0.94),
                  borderRadius: BorderRadius.circular(7),
                  border: Border.all(
                    color: QatColors.platinum.withValues(alpha: 0.2),
                  ),
                  boxShadow: <BoxShadow>[
                    BoxShadow(
                      color: Colors.black.withValues(alpha: 0.48),
                      blurRadius: 14,
                      offset: const Offset(0, 5),
                    ),
                  ],
                ),
                child: Row(
                  children: <Widget>[
                    Expanded(
                      child: _WindowControlButton(
                        key: const ValueKey<String>('window-minimize'),
                        label: 'Minimize window',
                        icon: _WindowGlyph.minimize,
                        onTap: () => unawaited(widget.controller.minimize()),
                      ),
                    ),
                    Container(
                      width: 1,
                      height: 14,
                      color: QatColors.platinum.withValues(alpha: 0.13),
                    ),
                    Expanded(
                      child: _WindowControlButton(
                        key: const ValueKey<String>('window-maximize'),
                        label: maximized ? 'Restore window' : 'Maximize window',
                        icon: maximized
                            ? _WindowGlyph.restore
                            : _WindowGlyph.maximize,
                        onTap: () =>
                            unawaited(widget.controller.toggleMaximize()),
                      ),
                    ),
                    Container(
                      width: 1,
                      height: 14,
                      color: QatColors.platinum.withValues(alpha: 0.13),
                    ),
                    Expanded(
                      child: _WindowControlButton(
                        key: const ValueKey<String>('window-close'),
                        label: 'Close window',
                        icon: _WindowGlyph.close,
                        danger: true,
                        onTap: () => unawaited(widget.controller.close()),
                      ),
                    ),
                  ],
                ),
              );
            },
          ),
        ),
      ),
    );
  }
}

enum _WindowGlyph { minimize, maximize, restore, close }

class _WindowControlButton extends StatefulWidget {
  const _WindowControlButton({
    super.key,
    required this.label,
    required this.icon,
    required this.onTap,
    this.danger = false,
  });

  final String label;
  final _WindowGlyph icon;
  final VoidCallback onTap;
  final bool danger;

  @override
  State<_WindowControlButton> createState() => _WindowControlButtonState();
}

class _WindowControlButtonState extends State<_WindowControlButton> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final Color foreground = widget.danger
        ? (_hovered ? QatColors.platinumBright : QatColors.nabataeanHot)
        : (_hovered ? QatColors.platinumBright : QatColors.platinum);
    return Semantics(
      button: true,
      label: widget.label,
      child: MouseRegion(
        cursor: SystemMouseCursors.click,
        onEnter: (_) => setState(() => _hovered = true),
        onExit: (_) => setState(() => _hovered = false),
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: widget.onTap,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 90),
            decoration: BoxDecoration(
              color: _hovered
                  ? (widget.danger
                        ? QatColors.nabataeanCrimson.withValues(alpha: 0.34)
                        : QatColors.redSeaCyan.withValues(alpha: 0.11))
                  : Colors.transparent,
              borderRadius: BorderRadius.circular(6),
            ),
            child: Center(
              child: CustomPaint(
                key: ValueKey<String>('window-glyph-${widget.icon.name}'),
                size: const Size(11, 11),
                painter: _WindowGlyphPainter(
                  glyph: widget.icon,
                  color: foreground.withValues(alpha: 0.88),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _WindowGlyphPainter extends CustomPainter {
  const _WindowGlyphPainter({required this.glyph, required this.color});

  final _WindowGlyph glyph;
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final Paint stroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.15
      ..strokeCap = StrokeCap.square
      ..color = color;
    final Offset c = size.center(Offset.zero);
    switch (glyph) {
      case _WindowGlyph.minimize:
        canvas.drawLine(
          Offset(c.dx - 5, c.dy + 3),
          Offset(c.dx + 5, c.dy + 3),
          stroke,
        );
      case _WindowGlyph.maximize:
        canvas.drawRect(
          Rect.fromCenter(center: c, width: 9.2, height: 8.2),
          stroke,
        );
      case _WindowGlyph.restore:
        canvas.drawRect(
          Rect.fromLTWH(c.dx - 4.8, c.dy - 2.2, 7.6, 6.8),
          stroke,
        );
        canvas.drawPath(
          Path()
            ..moveTo(c.dx - 2.6, c.dy - 2.2)
            ..lineTo(c.dx - 2.6, c.dy - 4.6)
            ..lineTo(c.dx + 4.8, c.dy - 4.6)
            ..lineTo(c.dx + 4.8, c.dy + 2.0)
            ..lineTo(c.dx + 2.8, c.dy + 2.0),
          stroke,
        );
      case _WindowGlyph.close:
        canvas.drawLine(
          Offset(c.dx - 4.7, c.dy - 4.7),
          Offset(c.dx + 4.7, c.dy + 4.7),
          stroke,
        );
        canvas.drawLine(
          Offset(c.dx + 4.7, c.dy - 4.7),
          Offset(c.dx - 4.7, c.dy + 4.7),
          stroke,
        );
    }
  }

  @override
  bool shouldRepaint(covariant _WindowGlyphPainter oldDelegate) =>
      oldDelegate.glyph != glyph || oldDelegate.color != color;
}
