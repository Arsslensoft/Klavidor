// The one question for the items of the vault's own that carry no signature: how many and their names, each one openable,
// that nothing shows they are current or all there is, what settles it, and "Keep all" or "Not now". A new device of an old
// vault can hold hundreds of them.
import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../ui/ui.dart';

class KlavidorHeldAll extends StatelessWidget {
  const KlavidorHeldAll({
    super.key,
    required this.items,
    required this.opened,
    required this.detail,
    required this.unexpected,
    required this.disabled,
    required this.onOpen,
    required this.onKeepAll,
    required this.onLater,
  });

  /// The id of each item and its name, null where it has none.
  final List<({String id, String? name})> items;

  /// The items whose name was tapped, and what is shown under each.
  final Set<String> opened;
  final List<Widget> Function(String id) detail;

  /// Items without a signature are not expected in this vault.
  final bool unexpected;

  final bool disabled;
  final void Function(String id) onOpen;
  final VoidCallback onKeepAll;
  final VoidCallback onLater;

  static const keepKey = ValueKey('klavidor-held-keep-all');
  static const laterKey = ValueKey('klavidor-held-later');

  static ValueKey<String> openKey(String id) => ValueKey('klavidor-held-open-$id');

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        Text(context.t('klavidor.held.all.count', {'count': items.length})),
        for (final (:id, :name) in items) ...[
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: TextButton.icon(
              key: openKey(id),
              onPressed: () => onOpen(id),
              icon: Icon(opened.contains(id) ? Icons.expand_less_rounded : Icons.expand_more_rounded),
              label: Text(context.t('space.held.item', {'named': name == null ? 'no' : 'yes', 'name': name ?? ''})),
            ),
          ),
          if (opened.contains(id)) ...detail(id),
        ],
        Text(context.t('klavidor.held.all.body')),
        Text(context.t('klavidor.held.all.settle')),
        if (unexpected) AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.held.all.unexpected'))),
        OverflowBar(
          alignment: MainAxisAlignment.end,
          spacing: 8,
          overflowSpacing: 8,
          children: [
            TextButton(key: laterKey, onPressed: onLater, child: Text(context.t('accept.notNow'))),
            // Nothing checked these: keeping them is never the default
            OutlinedButton(key: keepKey, onPressed: disabled ? null : onKeepAll, child: Text(context.t('klavidor.held.all.keep'))),
          ],
        ),
      ],
    );
  }
}
