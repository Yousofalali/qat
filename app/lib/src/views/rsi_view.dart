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

class RsiView extends StatelessWidget {
  const RsiView({super.key, required this.controller, required this.compact, this.motion = true});

  final QatController controller;
  final bool compact;
  final bool motion;

  @override
  Widget build(BuildContext context) {
    final QatSnapshot? snapshot = controller.snapshot;
    final QatRsi rsi = snapshot?.rsi ?? const QatRsi();
    final double gap = compact ? 8 : 12;
    final String notice = controller.rsiNotice;
    final bool noticeError = controller.rsiNoticeError;
    final int mounted = rsi.mountedCount;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        QatViewHeader(
          index: '04',
              overline: 'RSI & SKILL FORGE · QAT LABS PREVIEW',
          title: 'RSI & SKILL FORGE',
          arabic: 'مصهر التطور والمهارات',
          compact: compact,
          trailing: <Widget>[
            HudTag(
              key: const ValueKey<String>('rsi-summary-tag'),
              label: 'TOOLS ${rsi.tools.length} · MOUNTED $mounted · SKILLS ${rsi.skills.length}',
              tone: mounted > 0 ? HudTone.cyan : HudTone.sand,
              dense: compact,
            ),
          ],
        ),
        SizedBox(height: gap),
        if (notice.isNotEmpty) ...<Widget>[
          SizedBox(
            height: compact ? 36 : 40,
            child: HudNotice(text: notice, isError: noticeError, dense: true),
          ),
          SizedBox(height: gap),
        ],
        Expanded(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Expanded(
                flex: 5,
                child: _ToolsPanel(controller: controller, tools: rsi.tools, compact: compact),
              ),
              SizedBox(width: gap),
              Expanded(
                flex: 6,
                child: LayoutBuilder(
                  builder: (BuildContext context, BoxConstraints constraints) {
                    final double forgeHeight = math.min(compact ? 204.0 : 248.0, constraints.maxHeight * 0.58);
                    return Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: <Widget>[
                        SizedBox(
                          height: forgeHeight,
                          child: _ForgePanel(
                            controller: controller,
                            last: rsi.last,
                            compact: compact,
                            motion: motion,
                          ),
                        ),
                        SizedBox(height: gap),
                        Expanded(
                          child: _SkillsPanel(skills: rsi.skills, compact: compact),
                        ),
                      ],
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _ToolsPanel extends StatelessWidget {
  const _ToolsPanel({required this.controller, required this.tools, required this.compact});

  final QatController controller;
  final List<QatTool> tools;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    return HudPanel(
      title: compact ? 'WASM TOOLS' : 'HOT-MOUNTED TOOLS',
      arabic: 'الأدوات',
      dense: compact,
      accent: QatColors.cyan,
      trailing: HudTag(label: '${tools.length} TOOLS', tone: tools.isEmpty ? HudTone.muted : HudTone.cyan, dense: true),
      child: Expanded(
        child: tools.isEmpty
            ? const HudEmptyState(
                title: 'NO TOOLS HOT-MOUNTED',
                arabic: 'لا أدوات مثبتة بعد',
                overline: 'REGISTRY EMPTY',
                detail: 'No synthesized Wasm tools are registered in snapshot.rsi.tools. Run a synthesis cycle to compile, sandbox-test and hot-mount a tool into the router.',
                accent: QatColors.cyan,
                compact: true,
              )
            : SingleChildScrollView(
                primary: false,
                padding: const EdgeInsets.only(right: 4, bottom: 2),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    for (int index = 0; index < tools.length; index++) ...<Widget>[
                      _ToolEntry(key: ValueKey<String>('tool-${tools[index].name}'), tool: tools[index], index: index, compact: compact),
                      if (index < tools.length - 1) const HudRule(color: QatColors.hairlineSoft),
                    ],
                  ],
                ),
              ),
      ),
    );
  }
}

class _ToolEntry extends StatelessWidget {
  const _ToolEntry({super.key, required this.tool, required this.index, required this.compact});

  final QatTool tool;
  final int index;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final bool mounted = tool.mounted;
    final Color stateColor = mounted ? QatColors.cyan : (tool.status.toLowerCase().contains('fail') ? QatColors.crimsonHot : QatColors.amber);
    final String stateLabel = mounted ? 'HOT-MOUNTED' : (tool.status.isEmpty ? 'REGISTERED' : tool.status.toUpperCase());
    final double? ratio = tool.testRatio;
    return Padding(
      padding: EdgeInsets.symmetric(vertical: compact ? 7 : 9),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(
            width: compact ? 25 : 30,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text('T${(index + 1).toString().padLeft(2, '0')}', style: qatMono(size: compact ? 8.2 : 8.8, color: QatColors.crimsonHot, weight: FontWeight.w700, tracking: 0.6, height: 1.2)),
                const SizedBox(height: 4),
                Text(mounted ? '●' : '○', style: qatMono(size: 9.5, color: stateColor, height: 1.0)),
              ],
            ),
          ),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Row(
                  crossAxisAlignment: CrossAxisAlignment.center,
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        tool.name.isEmpty ? 'UNNAMED TOOL' : tool.name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: qatText(size: compact ? 12.2 : 13.5, color: QatColors.bone, weight: FontWeight.w600, tracking: 0.5, height: 1.2),
                      ),
                    ),
                    if (tool.version.isNotEmpty) ...<Widget>[
                      const SizedBox(width: 6),
                      HudTag(label: 'v${tool.version}', tone: HudTone.sand, dense: true, dot: false),
                    ],
                  ],
                ),
                if (tool.description.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 2),
                  Text(
                    tool.description,
                    maxLines: compact ? 2 : 3,
                    overflow: TextOverflow.ellipsis,
                    style: qatMono(size: compact ? 8.8 : 9.3, color: QatColors.sandDim, height: 1.4),
                  ),
                ],
                const SizedBox(height: 5),
                Wrap(
                  spacing: 6,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: <Widget>[
                    HudTag(label: stateLabel, tone: mounted ? HudTone.cyan : HudTone.amber, dense: true),
                    if (tool.sha256.isNotEmpty)
                      Tooltip(
                        message: tool.sha256,
                        child: Text('SHA ${qatShorten(tool.sha256, 12)}', style: qatMono(size: compact ? 8.1 : 8.6, color: QatColors.sandDim, height: 1.25)),
                      ),
                    Text(
                      tool.testsTotal > 0 ? 'SANDBOX ${tool.testsPassed}/${tool.testsTotal}' : 'SANDBOX —',
                      style: qatMono(
                        size: compact ? 8.1 : 8.6,
                        color: ratio == null ? QatColors.sandDim : (ratio >= 1 ? QatColors.cyan : QatColors.amber),
                        weight: FontWeight.w600,
                        height: 1.25,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 5),
                HudMeter(value: ratio, color: ratio != null && ratio >= 1 ? QatColors.cyan : QatColors.amber, height: 3),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _ForgePanel extends StatelessWidget {
  const _ForgePanel({required this.controller, required this.last, required this.compact, required this.motion});

  final QatController controller;
  final QatSynthesisCycle? last;
  final bool compact;
  final bool motion;

  @override
  Widget build(BuildContext context) {
    final bool busy = controller.busyRsi;
    final QatSynthesisCycle? cycle = last;
    final bool failed = cycle != null && cycle.total > 0 && cycle.passed < cycle.total;
    final Color forgeColor = cycle == null
        ? QatColors.sandDim
        : failed
            ? QatColors.crimsonHot
            : (cycle.mounted ? QatColors.cyan : QatColors.amber);
    final String caption = cycle == null
        ? 'IDLE'
        : failed
            ? 'TEST FAULT'
            : (cycle.hotSwapped ? 'HOT-SWAPPED' : (cycle.mounted ? 'MOUNTED' : 'UNMOUNTED'));
    return HudPanel(
      title: compact ? 'FORGE CORE' : 'SYNTHESIS CORE',
      arabic: 'بوتقة التوليد',
      dense: compact,
      accent: forgeColor,
      trailing: HudButton(
        key: const ValueKey<String>('rsi-synthesize'),
        label: compact ? 'SYNTHESIZE' : 'SYNTHESIZE + HOT-MOUNT',
        leading: '✦',
        variant: HudButtonVariant.primary,
        height: compact ? 28 : 32,
        busy: busy,
        busyLabel: 'SYNTHESIZING…',
        onTap: busy ? null : () => unawaited(controller.synthesizeRsi()),
      ),
      child: Expanded(
        child: LayoutBuilder(
          builder: (BuildContext context, BoxConstraints box) {
            final double reactorSize = math.min(box.maxHeight, compact ? 108.0 : 138.0);
            return Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: <Widget>[
                SizedBox(
                  width: reactorSize,
                  height: reactorSize,
                  child: QatCoreReactor(
                    size: reactorSize,
                    animate: motion,
                    color: forgeColor,
                    secondary: QatColors.crimson,
                    centerText: 'RSI',
                    caption: caption,
                  ),
                ),
                SizedBox(width: compact ? 10 : 16),
                Expanded(
                  child: cycle == null
                      ? Column(
                          mainAxisAlignment: MainAxisAlignment.center,
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text('NO CYCLE RECORDED', style: qatMono(size: 8.2, color: QatColors.sandDim, tracking: 1.05, weight: FontWeight.w600, height: 1.2)),
                            const SizedBox(height: 4),
                            Text('AWAITING SYNTHESIS', style: qatText(size: compact ? 13 : 15, color: QatColors.bone, weight: FontWeight.w600, tracking: 1.0, height: 1.2)),
                            const SizedBox(height: 4),
                            Text(
                              'HUD synthesize always requests the built-in hex-decode tool. snapshot.rsi.last is null until that real engine cycle runs.',
                              maxLines: 3,
                              overflow: TextOverflow.ellipsis,
                              style: qatMono(size: compact ? 8.7 : 9.3, color: QatColors.sandDim, height: 1.45),
                            ),
                          ],
                        )
                      : SingleChildScrollView(
                          primary: false,
                          padding: const EdgeInsets.only(right: 4),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: <Widget>[
                              Row(
                                children: <Widget>[
                                  Expanded(
                                    child: Text(
                                      cycle.name.isEmpty ? 'UNNAMED SYNTHESIS' : cycle.name,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: qatText(size: compact ? 12.5 : 14, color: QatColors.bone, weight: FontWeight.w600, tracking: 0.5, height: 1.2),
                                    ),
                                  ),
                                  if (cycle.version.isNotEmpty) ...<Widget>[
                                    const SizedBox(width: 6),
                                    HudTag(label: 'v${cycle.version}', tone: HudTone.sand, dense: true, dot: false),
                                  ],
                                ],
                              ),
                              const SizedBox(height: 5),
                              Wrap(
                                spacing: 5,
                                runSpacing: 4,
                                crossAxisAlignment: WrapCrossAlignment.center,
                                children: <Widget>[
                                  HudTag(label: failed ? 'SANDBOX FAULT' : 'SANDBOX ${cycle.passed}/${cycle.total}', tone: failed ? HudTone.crimson : (cycle.total > 0 && cycle.passed == cycle.total ? HudTone.cyan : HudTone.sand), dense: true),
                                  HudTag(label: cycle.mounted ? 'MOUNTED' : 'NOT MOUNTED', tone: cycle.mounted ? HudTone.cyan : HudTone.amber, dense: true),
                                  HudTag(label: cycle.hotSwapped ? 'HOT-SWAPPED' : 'NO SWAP', tone: cycle.hotSwapped ? HudTone.cyan : HudTone.sand, dense: true),
                                ],
                              ),
                              const SizedBox(height: 5),
                              HudMeter(value: cycle.testRatio, color: failed ? QatColors.crimsonHot : QatColors.cyan, height: 3),
                              const SizedBox(height: 5),
                              if (cycle.tests.isEmpty)
                                const HudInlineEmpty(text: 'No sandbox test rows were returned for this cycle.', dense: true)
                              else
                                for (final QatSandboxTest test in cycle.tests.take(5))
                                  _SandboxTestRow(test: test, compact: compact),
                              if (cycle.tests.length > 5)
                                Padding(
                                  padding: const EdgeInsets.only(top: 2),
                                  child: Text('+ ${cycle.tests.length - 5} MORE TESTS', style: qatMono(size: 7.8, color: QatColors.sandDim, tracking: 0.7)),
                                ),
                              const SizedBox(height: 4),
                              if (cycle.wasmSha256.isNotEmpty || cycle.sourceSha256.isNotEmpty)
                                Tooltip(
                                  message: 'source ${cycle.sourceSha256.isEmpty ? '—' : cycle.sourceSha256}\nwasm ${cycle.wasmSha256.isEmpty ? '—' : cycle.wasmSha256}',
                                  child: Text(
                                    'WASM ${cycle.wasmSha256.isEmpty ? '—' : qatShorten(cycle.wasmSha256, 14)} · SRC ${cycle.sourceSha256.isEmpty ? '—' : qatShorten(cycle.sourceSha256, 10)}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: qatMono(size: compact ? 8.0 : 8.6, color: QatColors.sandDim, height: 1.3),
                                  ),
                                ),
                              if (cycle.wasmPath.isNotEmpty)
                                Tooltip(
                                  message: cycle.wasmPath,
                                  child: Text(
                                    'WASM ${cycle.wasmPath}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: qatMono(size: compact ? 8.0 : 8.6, color: QatColors.sandDim, height: 1.35),
                                  ),
                                ),
                              if (cycle.timestampUtc.isNotEmpty)
                                Text('CYCLE ${qatStampUtc(cycle.timestampUtc)}', style: qatMono(size: compact ? 7.8 : 8.3, color: QatColors.sandDim.withValues(alpha: 0.8), height: 1.35)),
                            ],
                          ),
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

class _SandboxTestRow extends StatelessWidget {
  const _SandboxTestRow({required this.test, required this.compact});

  final QatSandboxTest test;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final Color color = test.ok ? QatColors.cyan : QatColors.crimsonHot;
    return Tooltip(
      message: test.detail.isEmpty ? test.name : '${test.name}\n${test.detail}',
      child: Padding(
        padding: EdgeInsets.symmetric(vertical: compact ? 1.6 : 2.2),
        child: Row(
          children: <Widget>[
            SizedBox(
              width: 30,
              child: Text(test.ok ? 'OK' : 'FAIL', style: qatMono(size: compact ? 7.4 : 7.9, color: color, weight: FontWeight.w700, tracking: 0.45, height: 1.25)),
            ),
            const SizedBox(width: 5),
            Expanded(
              child: Text(
                test.name.isEmpty ? 'unnamed test' : test.name,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: qatMono(size: compact ? 8.6 : 9.2, color: test.ok ? QatColors.sand : QatColors.bone, height: 1.3),
              ),
            ),
            if (test.detail.isNotEmpty) ...<Widget>[
              const SizedBox(width: 5),
              Flexible(
                child: Text(
                  test.detail,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  textAlign: TextAlign.right,
                  style: qatMono(size: compact ? 7.7 : 8.2, color: QatColors.sandDim, height: 1.25),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _SkillsPanel extends StatelessWidget {
  const _SkillsPanel({required this.skills, required this.compact});

  final List<QatSkill> skills;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    return HudPanel(
      title: compact ? 'SKILLS' : 'SKILL REGISTRY',
      arabic: 'المهارات',
      dense: compact,
      accent: QatColors.amber,
      trailing: HudTag(label: '${skills.length} MANIFESTS', tone: skills.isEmpty ? HudTone.muted : HudTone.amber, dense: true),
      child: Expanded(
        child: skills.isEmpty
            ? const HudEmptyState(
                title: 'NO SKILLS REGISTERED',
                arabic: 'لا توجد مهارات مسجلة',
                overline: 'REGISTRY EMPTY',
                detail: 'No skill manifests are registered in snapshot.rsi.skills. Signed skills will appear here with their path and SHA-256.',
                accent: QatColors.amber,
                compact: true,
              )
            : SingleChildScrollView(
                primary: false,
                padding: const EdgeInsets.only(right: 4, bottom: 2),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    for (int index = 0; index < skills.length; index++) ...<Widget>[
                      _SkillEntry(key: ValueKey<String>('skill-${skills[index].name}'), skill: skills[index], index: index, compact: compact),
                      if (index < skills.length - 1) const HudRule(color: QatColors.hairlineSoft),
                    ],
                  ],
                ),
              ),
      ),
    );
  }
}

class _SkillEntry extends StatelessWidget {
  const _SkillEntry({super.key, required this.skill, required this.index, required this.compact});

  final QatSkill skill;
  final int index;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.symmetric(vertical: compact ? 6 : 8),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(
            width: compact ? 25 : 30,
            child: Text('S${(index + 1).toString().padLeft(2, '0')}', style: qatMono(size: compact ? 8.2 : 8.8, color: QatColors.amber, weight: FontWeight.w700, tracking: 0.6, height: 1.2)),
          ),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        skill.name.isEmpty ? 'UNNAMED SKILL' : skill.name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: qatText(size: compact ? 11.8 : 13, color: QatColors.bone, weight: FontWeight.w600, tracking: 0.45, height: 1.2),
                      ),
                    ),
                    const SizedBox(width: 6),
                    HudTag(label: skill.signed ? 'SIGNED' : 'UNSIGNED', tone: skill.signed ? HudTone.cyan : HudTone.amber, dense: true),
                  ],
                ),
                if (skill.description.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 2),
                  Text(
                    skill.description,
                    maxLines: compact ? 2 : 3,
                    overflow: TextOverflow.ellipsis,
                    style: qatMono(size: compact ? 8.7 : 9.2, color: QatColors.sandDim, height: 1.4),
                  ),
                ],
                if (skill.path.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 3),
                  Tooltip(
                    message: skill.path,
                    child: Text(skill.path, maxLines: 1, overflow: TextOverflow.ellipsis, style: qatMono(size: compact ? 8.0 : 8.6, color: QatColors.sandDim, height: 1.3)),
                  ),
                ],
                if (skill.sha256.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 1),
                  Tooltip(
                    message: skill.sha256,
                    child: Text('SHA ${qatShorten(skill.sha256, 20)}', maxLines: 1, overflow: TextOverflow.ellipsis, style: qatMono(size: compact ? 7.9 : 8.4, color: QatColors.sandDim.withValues(alpha: 0.8), height: 1.3)),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}
