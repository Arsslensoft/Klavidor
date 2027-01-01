// The items of a shared space that don't open although this device holds their key: no run applies them, and they are in
// no other list. Someone who may edit the collection deletes one here, over the revision it was read at
// (`KmSpaceSync.deleteUnreadable`), which reads it again and refuses one that changed or opens after all.
import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../ui/ui.dart';
import '../sync/klavidor/km_cache.dart';
import '../sync/klavidor/km_kinds.dart' show kmKnowsKind;
import '../sync/klavidor/km_unreadable.dart';

typedef UnopenedSpaceItem = ({String id, String kind, int revision, String hash, String collection});

/// The items [cache], a space's, was tried with the key on and could not open. Held ones have their own list, and a kind of
/// a later version is not damaged. The marks `triedKey` and `plain` are Klavidor-core's (`server_spaces.dart`).
List<UnopenedSpaceItem> unopenedSpaceItems(KmCache cache) => [
  for (final MapEntry(key: id, value: item) in cache.items.entries)
    if (item.opaque &&
        item.entry == null &&
        !item.deleted &&
        item.heldSince == null &&
        item.extra['triedKey'] == true &&
        item.extra['plain'] == null &&
        kmKnowsKind(item.kind))
      if (item.extra['collection'] case final String collection)
        (id: id, kind: item.kind, revision: item.revision, hash: item.hash, collection: collection),
];

/// The key of the button that deletes the unopened item with [id], for tests.
ValueKey<String> deleteUnopenedKey(String id) => ValueKey('space-unopened-delete-$id');

/// The unopened items of a space, in its sheet. Nothing shows while there are none this person may delete.
class SpaceUnopenedItems extends StatefulWidget {
  const SpaceUnopenedItems({super.key, required this.load, required this.delete, required this.mayEdit});

  final Future<List<UnopenedSpaceItem>> Function() load;

  /// Deletes the item shown: over its revision, and the content its hash names.
  final Future<void> Function(String id, int revision, String hash) delete;

  /// Whether this person may edit [collection].
  final bool Function(String collection) mayEdit;

  @override
  State<SpaceUnopenedItems> createState() => _SpaceUnopenedItemsState();
}

class _SpaceUnopenedItemsState extends State<SpaceUnopenedItems> {
  List<UnopenedSpaceItem> _items = const [];

  /// Deleted from here: the device's copy says nothing of it until the next run.
  final _deleted = <String>{};

  /// The message of why the last deletion was not made.
  String? _problem;
  var _busy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_read());
  }

  Future<void> _read() async {
    try {
      final items = await widget.load();
      if (mounted) setState(() => _items = items);
    } catch (_) {
      // A copy that can't be read stops the run too, which says so: nothing is offered
    }
  }

  String _name(UnopenedSpaceItem item) => context.t('klavidor.rotate.unreadable.unnamed', {'kind': context.t('links.kind.${item.kind}')});

  Future<void> _delete(UnopenedSpaceItem item) async {
    final sure = await showConfirmDialog(
      context,
      title: context.t('klavidor.rotate.unreadable.confirm.title'),
      body: Text(context.t('klavidor.rotate.unreadable.confirm.body', {'name': _name(item)})),
      confirmLabel: context.t('klavidor.rotate.unreadable.delete'),
      cancelLabel: context.t('changePw.cancel'),
    );
    if (!sure || !mounted) return;
    setState(() {
      _busy = true;
      _problem = null;
    });
    try {
      await widget.delete(item.id, item.revision, item.hash);
      _deleted.add(item.id);
    } on KmUnreadableError catch (e) {
      _problem = 'klavidor.rotate.unreadable.problem.${e.problem.name}';
    } catch (_) {
      _problem = 'space.held.sendFailed';
    }
    await _read();
    if (mounted) setState(() => _busy = false);
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final items = [
      for (final item in _items)
        if (!_deleted.contains(item.id) && widget.mayEdit(item.collection)) item,
    ];
    if (items.isEmpty) return const SizedBox.shrink();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        Text(
          context.t('space.unopened.title'),
          style: AppType.body1.copyWith(color: p.text, fontWeight: FontWeight.w600),
        ),
        Text(context.t('space.unopened.body'), style: AppType.caption.copyWith(color: p.textSecondary)),
        if (_problem case final problem?) AppAlert(severity: AlertSeverity.warning, child: Text(context.t(problem))),
        for (final item in items)
          Row(
            children: [
              Expanded(child: Text(_name(item))),
              TextButton(
                key: deleteUnopenedKey(item.id),
                onPressed: _busy ? null : () => unawaited(_delete(item)),
                child: Text(context.t('klavidor.rotate.unreadable.delete')),
              ),
            ],
          ),
      ],
    );
  }
}
