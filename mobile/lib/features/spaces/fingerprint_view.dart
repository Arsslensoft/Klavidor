// The widget every screen of the spaces plan shows a fingerprint with
// (docs/plans/add-server-spaces.md, design 1; `add-account-crypto`, design 5):
// the 12 groups of 5 digits in three rows of four, to read out, and a QR code of
// the 64 bytes, to scan. The web vault, the server's own pages and Amethystora
// Vault show the same digits.

import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../crypto/account/bundle.dart';
import '../../i18n/messages.dart';
import '../../ui/ui.dart';
import '../keys/key_widgets.dart' show PublicKeyQr;
import 'fingerprint.dart';

/// The key of the digit group [index] (0 to 11), for tests.
ValueKey<String> fingerprintGroupKey(int index) => ValueKey('fingerprint-group-$index');

/// The groups of a fingerprint in rows of four, or of two or one where large text leaves no room for four. They read left to
/// right, top to bottom either way. No group is cut: on a screen too narrow for its column, one is drawn a little smaller.
class FingerprintGroupRows extends StatelessWidget {
  const FingerprintGroupRows({super.key, required this.count, required this.group});

  final int count;

  /// The group at an index from 0.
  final Widget Function(int index) group;

  @override
  Widget build(BuildContext context) {
    final scale = MediaQuery.textScalerOf(context).scale(18) / 18;
    final columns = scale <= 1.3 ? fingerprintGroupsPerRow : (scale <= 2.2 ? 2 : 1);
    return Column(
      spacing: 10,
      children: [
        for (var start = 0; start < count; start += columns)
          Row(
            spacing: 8,
            mainAxisAlignment: columns == 1 ? MainAxisAlignment.center : MainAxisAlignment.spaceBetween,
            children: [
              for (var index = start; index < start + columns && index < count; index++)
                Flexible(
                  child: FittedBox(fit: BoxFit.scaleDown, child: group(index)),
                ),
            ],
          ),
      ],
    );
  }
}

/// A fingerprint as 12 groups of 5 digits in rows of four, and, unless [showQr] is false, as a QR code.
class FingerprintView extends StatelessWidget {
  const FingerprintView({super.key, required this.fingerprint, this.showQr = true, this.numbered = false});

  /// The 64 bytes of the fingerprint ([KeyBundle.fingerprint]).
  final Uint8List fingerprint;
  final bool showQr;

  /// Whether each group shows its number, 1 to 12, for a device that asks for some of them by number.
  final bool numbered;

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final groups = fingerprintDigitsOf(fingerprint).split(' ');
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 16,
      children: [
        // One label for a screen reader, which reads the digits as they are read out, not group by group
        Semantics(
          container: true,
          label: numbered
              ? [
                  for (final (index, group) in fingerprintDigitsOf(fingerprint).split(' ').indexed)
                    '${context.t('klavidor.compare.group', {'number': index + 1})}: $group',
                ].join(', ')
              : fingerprintDigitsOf(fingerprint),
          child: ExcludeSemantics(
            child: FingerprintGroupRows(
              count: groups.length,
              group: (index) => Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (numbered) Text('${index + 1}', style: AppType.mono(fontSize: 11, color: p.textSecondary)),
                  Text(
                    groups[index],
                    key: fingerprintGroupKey(index),
                    style: AppType.mono(fontSize: 18, fontWeight: FontWeight.w500, color: p.text),
                  ),
                ],
              ),
            ),
          ),
        ),
        if (showQr)
          Center(
            child: PublicKeyQr(data: fingerprintQrText(fingerprint), caption: context.t('fingerprint.qr')),
          ),
      ],
    );
  }
}
