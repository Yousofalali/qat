// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:qat/src/theme/qat_tokens.dart';

/// Shared editorial masthead for every view: index, overline, large title,
/// Arabic echo, and a scrollable strip of live tags on the right.
class QatViewHeader extends StatelessWidget {
  const QatViewHeader({
    super.key,
    required this.index,
    required this.overline,
    required this.title,
    required this.arabic,
    required this.compact,
    this.trailing = const <Widget>[],
  });

  final String index;
  final String overline;
  final String title;
  final String arabic;
  final bool compact;
  final List<Widget> trailing;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: compact ? 54 : 72,
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: <Widget>[
          Expanded(
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Container(width: 18, height: 1.4, color: QatColors.cyan.withValues(alpha: 0.85)),
                    const SizedBox(width: 7),
                    Flexible(
                      child: Text(
                        '$index / $overline',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: qatMono(
                          size: compact ? 8.2 : 9.0,
                          color: QatColors.cyanDim,
                          tracking: 1.5,
                          weight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ),
                SizedBox(height: compact ? 2 : 4),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  children: <Widget>[
                    Flexible(
                      child: Text(
                        title,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: qatText(
                          size: compact ? 25 : 35,
                          color: QatColors.bone,
                          weight: FontWeight.w600,
                          tracking: compact ? 1.35 : 2.0,
                          height: 1.02,
                        ),
                      ),
                    ),
                    SizedBox(width: compact ? 9 : 14),
                    Flexible(
                      child: Padding(
                        padding: EdgeInsets.only(bottom: compact ? 1 : 3),
                        child: Text(
                          arabic,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          textDirection: TextDirection.rtl,
                          style: qatArabic(
                            size: compact ? 14 : 18,
                            color: QatColors.sand.withValues(alpha: 0.78),
                            weight: FontWeight.w500,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
          if (trailing.isNotEmpty) ...<Widget>[
            const SizedBox(width: 12),
            ConstrainedBox(
              constraints: BoxConstraints(maxWidth: compact ? 305 : 470),
              child: SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                reverse: true,
                primary: false,
                child: Row(
                  children: <Widget>[
                    for (int index = 0; index < trailing.length; index++) ...<Widget>[
                      if (index > 0) const SizedBox(width: 7),
                      trailing[index],
                    ],
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
