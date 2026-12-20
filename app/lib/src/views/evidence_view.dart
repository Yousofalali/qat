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

class EvidenceView extends StatelessWidget {
  const EvidenceView({super.key, required this.controller, required this.compact, this.motion = true});

  final QatController controller;
  final bool compact;
  final bool motion;

  @override
  Widget build(BuildContext context) {
    final QatSnapshot? snapshot = controller.snapshot;
    final QatEvidence evidence = snapshot?.evidence ?? const QatEvidence();
    final bool verified = evidence.verified;
    final bool hasRecords = (snapshot?.timeline.isNotEmpty ?? false) || evidence.head.isNotEmpty;
    final double gap = compact ? 8 : 12;
    final int observed = snapshot?.observedCount ?? 0;
    final int inferred = snapshot?.inferredCount ?? 0;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        QatViewHeader(
          index: '05',
          overline: 'CRYPTOGRAPHIC EVIDENCE CAPSULE · SIJILL',
          title: 'SIJILL EVIDENCE',
          arabic: 'كبسولة الأدلة السيادية',
          compact: compact,
          trailing: <Widget>[
            HudTag(
              key: const ValueKey<String>('sijill-integrity-badge'),
              label: verified ? 'INTEGRITY VERIFIED' : (hasRecords ? 'INTEGRITY FAULT' : 'NO LEDGER'),
              tone: verified ? HudTone.cyan : (hasRecords ? HudTone.crimson : HudTone.sand),
              dense: compact,
            ),
            HudTag(label: '${snapshot?.timeline.length ?? 0} RECORDS', tone: HudTone.sand, dense: compact),
          ],
        ),
        SizedBox(height: gap),
        Expanded(
          child: LayoutBuilder(
            builder: (BuildContext context, BoxConstraints constraints) {
              final double topHeight = (constraints.maxHeight * 0.43).clamp(compact ? 244.0 : 258.0, 306.0).toDouble();
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  SizedBox(
                    height: topHeight,
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: <Widget>[
                        Expanded(
                          flex: 4,
                          child: _IntegrityPanel(
                            snapshot: snapshot,
                            evidence: evidence,
                            observed: observed,
                            inferred: inferred,
                            compact: compact,
                          ),
                        ),
                        SizedBox(width: gap),
                        Expanded(
                          flex: 7,
                          child: _ProofPanel(controller: controller, compact: compact),
                        ),
                      ],
                    ),
                  ),
                  SizedBox(height: gap),
                  Expanded(
                    child: _LedgerPanel(
                      rows: snapshot?.timeline ?? const <QatTimelineRecord>[],
                      compact: compact,
                    ),
                  ),
                ],
              );
            },
          ),
        ),
      ],
    );
  }
}

class _IntegrityPanel extends StatelessWidget {
  const _IntegrityPanel({
    required this.snapshot,
    required this.evidence,
    required this.observed,
    required this.inferred,
    required this.compact,
  });

  final QatSnapshot? snapshot;
  final QatEvidence evidence;
  final int observed;
  final int inferred;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final bool verified = evidence.verified;
    final bool hasRecords = evidence.head.isNotEmpty || (snapshot?.timeline.isNotEmpty ?? false) || evidence.records > 0;
    final Color integrityColor = verified ? QatColors.cyan : (hasRecords ? QatColors.crimsonHot : QatColors.sandDim);
    final String gaugeValue = verified ? 'VALID' : (hasRecords ? 'FAULT' : 'EMPTY');
    final double? gaugeFraction = !hasRecords ? null : (verified ? 1.0 : 0.0);
    final String badge = verified ? 'VERIFIED' : (hasRecords ? 'FAULT' : 'UNSEALED');
    final List<String> issues = evidence.issues;

    return HudPanel(
      title: compact ? 'INTEGRITY' : 'CAPSULE INTEGRITY',
      arabic: 'سلامة الكبسولة',
      dense: compact,
      accent: integrityColor,
      trailing: HudTag(label: badge, tone: verified ? HudTone.cyan : (hasRecords ? HudTone.crimson : HudTone.sand), dense: true),
      child: Expanded(
        child: LayoutBuilder(
          builder: (BuildContext context, BoxConstraints box) {
            final double gaugeSize = math.min(box.maxHeight, box.maxWidth * 0.34).clamp(88.0, 132.0).toDouble();
            return Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: <Widget>[
                QatRadialGauge(
                  key: const ValueKey<String>('integrity-gauge'),
                  fraction: gaugeFraction,
                  valueText: gaugeValue,
                  caption: 'INTEGRITY',
                  color: integrityColor,
                  size: gaugeSize,
                  tickCount: 44,
                ),
                SizedBox(width: compact ? 8 : 14),
                Expanded(
                  child: Column(
                    mainAxisAlignment: MainAxisAlignment.center,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      Text(
                        verified ? 'CHAIN ATTESTED' : (hasRecords ? 'CHAIN FAULT' : 'CHAIN EMPTY'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: qatText(size: compact ? 13.5 : 16.5, color: integrityColor, weight: FontWeight.w600, tracking: 0.9, height: 1.1),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        'BLAKE3 / ED25519 LEDGER',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: qatMono(size: compact ? 7.6 : 8.1, color: QatColors.sandDim, tracking: 0.8, weight: FontWeight.w600, height: 1.2),
                      ),
                      SizedBox(height: compact ? 6 : 9),
                      Row(
                        crossAxisAlignment: CrossAxisAlignment.end,
                        children: <Widget>[
                          Expanded(
                            child: HudMetric(
                              label: 'OBSERVED',
                              arabic: 'مُشاهد',
                              value: qatComma(observed),
                              valueSize: compact ? 21 : 26,
                              color: QatColors.cyan,
                            ),
                          ),
                          Container(width: 1, height: 30, color: QatColors.hairline),
                          const SizedBox(width: 8),
                          Expanded(
                            child: HudMetric(
                              label: 'INFERRED',
                              arabic: 'مُستنتج',
                              value: qatComma(inferred),
                              valueSize: compact ? 21 : 26,
                              color: QatColors.crimsonHot,
                            ),
                          ),
                        ],
                      ),
                      SizedBox(height: compact ? 4 : 6),
                      QatSplitBar(observed: observed, inferred: inferred, height: 4),
                      SizedBox(height: compact ? 6 : 8),
                      Text('EVIDENCE HEAD', style: qatMono(size: compact ? 7.6 : 8.0, color: QatColors.sandDim, tracking: 1.0, weight: FontWeight.w600, height: 1.2)),
                      const SizedBox(height: 2),
                      Text(
                        evidence.head.isEmpty ? '(empty head)' : evidence.head,
                        style: qatMono(size: compact ? 8.6 : 9.2, color: evidence.head.isEmpty ? QatColors.muted : QatColors.sand, height: 1.38),
                      ),
                      if (evidence.ledgerKey.isNotEmpty) ...<Widget>[
                        const SizedBox(height: 3),
                        Tooltip(
                          message: evidence.ledgerKey,
                          child: Text(
                            'KEY ${qatShorten(evidence.ledgerKey, compact ? 18 : 26)}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: qatMono(size: compact ? 7.6 : 8.2, color: QatColors.sandDim, height: 1.25),
                          ),
                        ),
                      ],
                      if (issues.isNotEmpty) ...<Widget>[
                        const SizedBox(height: 3),
                        Tooltip(
                          message: issues.join('\n'),
                          child: Text(
                            '! ${issues.first}${issues.length > 1 ? ' (+${issues.length - 1})' : ''}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: qatMono(size: 7.9, color: QatColors.crimsonHot, height: 1.25),
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}

class _ProofPanel extends StatelessWidget {
  const _ProofPanel({required this.controller, required this.compact});

  final QatController controller;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final QatProofExport? proof = controller.lastProof;
    final bool busy = controller.busyProof;
    final String? busyFormat = controller.proofBusyFormat;
    final String error = controller.proofError;
    return HudPanel(
      title: compact ? 'SIGNED PROOF' : 'SIGNED PROOF EXPORT',
      arabic: 'تصدير الإثبات',
      code: 'SEAL',
      dense: compact,
      accent: proof != null && proof.verified ? QatColors.cyan : QatColors.sand,
      trailing: HudTag(
        key: const ValueKey<String>('proof-state-tag'),
        label: busy ? 'SEALING' : (proof == null ? 'AWAITING SEAL' : 'SIGNED'),
        tone: busy ? HudTone.amber : (proof == null ? HudTone.sand : HudTone.cyan),
        dense: true,
      ),
      child: Expanded(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Text(
              'Seal the current ledger head into .qat-proof (JSON) or Markdown. The core returns the written path and SHA-256.',
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: qatMono(size: compact ? 8.2 : 8.8, color: QatColors.sandDim, height: 1.35),
            ),
            SizedBox(height: compact ? 4 : 6),
            Row(
              children: <Widget>[
                Expanded(
                  child: HudButton(
                    key: const ValueKey<String>('export-json'),
                    label: 'EXPORT .QAT-PROOF',
                    arabic: 'JSON',
                    leading: '⬡',
                    variant: HudButtonVariant.primary,
                    expand: true,
                    height: compact ? 30 : 34,
                    busy: busy && busyFormat == 'json',
                    busyLabel: 'SEALING…',
                    onTap: busy ? null : () => unawaited(controller.exportProof('json')),
                  ),
                ),
                const SizedBox(width: 7),
                Expanded(
                  child: HudButton(
                    key: const ValueKey<String>('export-md'),
                    label: 'EXPORT MARKDOWN',
                    arabic: 'MD',
                    leading: '▤',
                    variant: HudButtonVariant.ghost,
                    expand: true,
                    height: compact ? 30 : 34,
                    busy: busy && busyFormat == 'md',
                    busyLabel: 'SEALING…',
                    onTap: busy ? null : () => unawaited(controller.exportProof('md')),
                  ),
                ),
              ],
            ),
            SizedBox(height: compact ? 4 : 6),
            Expanded(
              child: SingleChildScrollView(
                primary: false,
                padding: const EdgeInsets.only(right: 4, bottom: 2),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    if (error.isNotEmpty) ...<Widget>[
                      HudNotice(text: error, isError: true, dense: true),
                      const SizedBox(height: 5),
                    ],
                    if (proof == null)
                      _ProofEmpty(compact: compact)
                    else
                      _ProofReceipt(proof: proof, compact: compact),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ProofEmpty extends StatelessWidget {
  const _ProofEmpty({required this.compact});

  final bool compact;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.symmetric(vertical: compact ? 4 : 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: <Widget>[
          SizedBox(width: compact ? 40 : 52, height: compact ? 40 : 52, child: const CustomPaint(painter: _SealPainter())),
          SizedBox(width: compact ? 10 : 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Text('NO PROOF EXPORTED IN THIS SESSION', maxLines: 2, overflow: TextOverflow.ellipsis, style: qatText(size: compact ? 10.6 : 12, color: QatColors.bone, weight: FontWeight.w600, tracking: 0.8, height: 1.25)),
                const SizedBox(height: 3),
                Text(
                  'Choose JSON or Markdown to write a signed capsule. The returned path and SHA-256 will be shown here with the core verification badge.',
                  maxLines: 3,
                  overflow: TextOverflow.ellipsis,
                  style: qatMono(size: compact ? 8.1 : 8.8, color: QatColors.sandDim, height: 1.4),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _ProofReceipt extends StatelessWidget {
  const _ProofReceipt({required this.proof, required this.compact});

  final QatProofExport proof;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final bool verified = proof.verified;
    final bool markdown = proof.format == 'md' || proof.format == 'markdown';
    return Container(
      key: const ValueKey<String>('proof-receipt'),
      padding: EdgeInsets.fromLTRB(compact ? 8 : 10, compact ? 6 : 8, compact ? 8 : 10, compact ? 6 : 8),
      decoration: BoxDecoration(
        color: QatColors.obsidian.withValues(alpha: 0.55),
        border: Border.all(color: (verified ? QatColors.cyan : QatColors.amber).withValues(alpha: 0.32)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              HudTag(
                key: const ValueKey<String>('proof-format-tag'),
                label: markdown ? 'SIGNED · MARKDOWN' : 'SIGNED · .QAT-PROOF',
                tone: HudTone.sand,
                dense: true,
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Align(
                  alignment: Alignment.centerRight,
                  child: HudTag(
                    key: const ValueKey<String>('proof-verify-badge'),
                    label: verified ? 'VERIFIED' : 'UNVERIFIED',
                    tone: verified ? HudTone.cyan : HudTone.amber,
                    dense: true,
                  ),
                ),
              ),
            ],
          ),
          SizedBox(height: compact ? 5 : 7),
          _ReceiptField(label: 'PATH', value: proof.path, keyValue: const ValueKey<String>('proof-path'), color: QatColors.sand),
          SizedBox(height: compact ? 4 : 6),
          _ReceiptField(label: 'SHA-256', value: proof.sha256, keyValue: const ValueKey<String>('proof-sha256'), color: QatColors.cyan),
          SizedBox(height: compact ? 5 : 7),
          Row(
            children: <Widget>[
              Text('RECORDS ${proof.records}', style: qatMono(size: compact ? 7.9 : 8.4, color: QatColors.sandDim, weight: FontWeight.w600, tracking: 0.5, height: 1.2)),
              const SizedBox(width: 8),
              Expanded(
                child: Tooltip(
                  message: proof.head.isEmpty ? 'No head returned' : 'Proof head: ${proof.head}',
                  child: Text(
                    'HEAD ${proof.head.isEmpty ? '—' : qatShorten(proof.head, compact ? 14 : 20)}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    textAlign: TextAlign.right,
                    style: qatMono(size: compact ? 7.9 : 8.4, color: QatColors.sandDim, height: 1.2),
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _ReceiptField extends StatelessWidget {
  const _ReceiptField({required this.label, required this.value, required this.color, this.keyValue});

  final String label;
  final String value;
  final Color color;
  final Key? keyValue;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text(label, style: qatMono(size: 7.6, color: QatColors.sandDim, tracking: 1.0, weight: FontWeight.w600, height: 1.2)),
        const SizedBox(height: 1),
        Text(
          key: keyValue,
          value.isEmpty ? '—' : value,
          style: qatMono(size: 9.0, color: color, height: 1.42),
        ),
      ],
    );
  }
}

class _LedgerPanel extends StatelessWidget {
  const _LedgerPanel({required this.rows, required this.compact});

  final List<QatTimelineRecord> rows;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final double seqW = compact ? 38 : 46;
    final double typeW = compact ? 88 : 108;
    final double evidenceW = compact ? 86 : 100;
    final double timeW = compact ? 120 : 154;
    final double shaW = compact ? 88 : 114;
    return HudPanel(
      title: 'LEDGER RECORDS',
      arabic: 'سجلات الدفتر',
      code: 'CHAIN',
      dense: compact,
      accent: QatColors.cyan,
      trailing: HudTag(label: '${rows.length} ENTRIES', tone: rows.isEmpty ? HudTone.muted : HudTone.cyan, dense: true),
      child: Expanded(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            SizedBox(
              height: 20,
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 4),
                child: Row(
                  children: <Widget>[
                    SizedBox(width: seqW, child: _columnLabel('SEQ')),
                    SizedBox(width: typeW, child: _columnLabel('TYPE')),
                    SizedBox(width: evidenceW, child: _columnLabel('EVIDENCE')),
                    Expanded(child: _columnLabel('RECORD / LABEL')),
                    SizedBox(width: timeW, child: _columnLabel('CREATED UTC')),
                    SizedBox(width: shaW, child: _columnLabel('SHA-256')),
                  ],
                ),
              ),
            ),
            const HudRule(),
            Expanded(
              child: rows.isEmpty
                  ? const HudEmptyState(
                      title: 'NO LEDGER RECORDS',
                      arabic: 'السجل فارغ',
                      overline: 'CHAIN EMPTY',
                      detail: 'The ledger has no records yet. Commands, topology and runtime events will be inscribed here with their hashes and evidence class.',
                      accent: QatColors.cyan,
                      compact: true,
                    )
                  : SingleChildScrollView(
                      primary: false,
                      padding: const EdgeInsets.only(top: 2, bottom: 2),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          for (int index = 0; index < rows.length; index++)
                            _LedgerRow(
                              key: ValueKey<String>('ledger-row-${rows[index].id}'),
                              row: rows[index],
                              index: index,
                              seqWidth: seqW,
                              typeWidth: typeW,
                              evidenceWidth: evidenceW,
                              timeWidth: timeW,
                              shaWidth: shaW,
                              compact: compact,
                            ),
                        ],
                      ),
                    ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _columnLabel(String text) => Text(
        text,
        maxLines: 1,
        overflow: TextOverflow.clip,
        style: qatMono(size: 7.6, color: QatColors.sandDim, tracking: 0.95, weight: FontWeight.w600, height: 1.2),
      );
}

class _LedgerRow extends StatelessWidget {
  const _LedgerRow({
    super.key,
    required this.row,
    required this.index,
    required this.seqWidth,
    required this.typeWidth,
    required this.evidenceWidth,
    required this.timeWidth,
    required this.shaWidth,
    required this.compact,
  });

  final QatTimelineRecord row;
  final int index;
  final double seqWidth;
  final double typeWidth;
  final double evidenceWidth;
  final double timeWidth;
  final double shaWidth;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final bool observed = row.isObserved;
    final bool inferred = row.evidence.trim().toLowerCase() == 'inferred';
    final Color evidenceColor = observed ? QatColors.cyan : (inferred ? QatColors.crimsonHot : QatColors.sand);
    final double height = compact ? 28.5 : 31.0;
    return Container(
      height: height,
      padding: const EdgeInsets.symmetric(horizontal: 4),
      decoration: BoxDecoration(
        color: index.isEven ? QatColors.bone.withValues(alpha: 0.017) : Colors.transparent,
        border: Border(bottom: BorderSide(color: QatColors.hairlineSoft.withValues(alpha: 0.7))),
      ),
      child: Row(
        children: <Widget>[
          SizedBox(
            width: seqWidth,
            child: Text('#${row.sequence.toString().padLeft(3, '0')}', maxLines: 1, overflow: TextOverflow.clip, style: qatMono(size: compact ? 8.6 : 9.2, color: observed ? QatColors.cyanDim : QatColors.crimson, weight: FontWeight.w600, height: 1.2)),
          ),
          SizedBox(
            width: typeWidth,
            child: Text(row.typeLabel, maxLines: 1, overflow: TextOverflow.ellipsis, style: qatText(size: compact ? 9.8 : 10.8, color: QatColors.bone, weight: FontWeight.w600, tracking: 0.55, height: 1.2)),
          ),
          SizedBox(
            width: evidenceWidth,
            child: FittedBox(
              fit: BoxFit.scaleDown,
              alignment: Alignment.centerLeft,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Container(width: 5, height: 5, decoration: BoxDecoration(color: evidenceColor, shape: BoxShape.circle)),
                  const SizedBox(width: 5),
                  Text(row.evidenceLabel, maxLines: 1, style: qatMono(size: compact ? 8.0 : 8.6, color: evidenceColor, weight: FontWeight.w600, tracking: 0.55, height: 1.2)),
                ],
              ),
            ),
          ),
          Expanded(
            child: Text(
              row.label.isEmpty ? '—' : row.label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: qatMono(size: compact ? 9.4 : 10.2, color: row.label.isEmpty ? QatColors.muted : QatColors.sand, height: 1.25),
            ),
          ),
          SizedBox(
            width: timeWidth,
            child: Text(
              qatStampUtc(row.createdUtc),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: qatMono(size: compact ? 7.9 : 8.5, color: QatColors.sandDim, height: 1.2),
            ),
          ),
          SizedBox(
            width: shaWidth,
            child: Tooltip(
              message: row.sha256.isEmpty ? 'No SHA-256 recorded' : row.sha256,
              child: Text(
                row.sha256.isEmpty ? '—' : qatShorten(row.sha256, compact ? 14 : 18),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: qatMono(size: compact ? 7.7 : 8.2, color: QatColors.cyanDim, height: 1.2),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _SealPainter extends CustomPainter {
  const _SealPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final Offset c = size.center(Offset.zero);
    final double r = math.min(size.width, size.height) / 2 - 1;
    canvas.drawCircle(c, r, Paint()..color = QatColors.cyan.withValues(alpha: 0.06));
    canvas.drawCircle(
      c,
      r * 0.96,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = QatColors.cyan.withValues(alpha: 0.5),
    );
    for (int index = 0; index < 24; index++) {
      final double angle = index * math.pi / 12;
      final Offset dir = Offset(math.cos(angle), math.sin(angle));
      canvas.drawLine(c + dir * (r * 0.76), c + dir * (r * 0.9), Paint()..strokeWidth = index % 6 == 0 ? 1.4 : 1..color = QatColors.cyan.withValues(alpha: index % 6 == 0 ? 0.65 : 0.26));
    }
    final Path hex = Path();
    for (int index = 0; index < 6; index++) {
      final double angle = math.pi / 6 + index * math.pi / 3;
      final Offset p = c + Offset(math.cos(angle), math.sin(angle)) * (r * 0.48);
      if (index == 0) {
        hex.moveTo(p.dx, p.dy);
      } else {
        hex.lineTo(p.dx, p.dy);
      }
    }
    hex.close();
    canvas.drawPath(hex, Paint()..color = QatColors.cyan.withValues(alpha: 0.1));
    canvas.drawPath(
      hex,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.2
        ..color = QatColors.cyan.withValues(alpha: 0.82),
    );
    // Key glyph.
    final Paint key = Paint()
      ..strokeWidth = 1.6
      ..strokeCap = StrokeCap.round
      ..color = QatColors.bone.withValues(alpha: 0.86);
    canvas.drawLine(Offset(c.dx - r * 0.18, c.dy), Offset(c.dx + r * 0.2, c.dy), key);
    canvas.drawLine(Offset(c.dx + r * 0.1, c.dy), Offset(c.dx + r * 0.1, c.dy + r * 0.14), key);
    canvas.drawLine(Offset(c.dx + r * 0.2, c.dy), Offset(c.dx + r * 0.2, c.dy + r * 0.2), key);
    canvas.drawCircle(Offset(c.dx - r * 0.22, c.dy), r * 0.09, Paint()..style = PaintingStyle.stroke..strokeWidth = 1.5..color = QatColors.bone.withValues(alpha: 0.86));
  }

  @override
  bool shouldRepaint(covariant _SealPainter oldDelegate) => false;
}
