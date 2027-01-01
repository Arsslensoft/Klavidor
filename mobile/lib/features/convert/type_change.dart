// An item being changed into another type, as the target's create form holds it: the draft klavidor-core made of the item, the
// notice the form shows on top of it, and the save that takes the form's Add's place.
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../crypto/background.dart';
import '../../i18n/messages.dart';
import '../../models/backup_service.dart';
import '../../models/contact.dart';
import '../../models/vault_entry.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../spaces/hidden_passwords.dart' show CollectionPick;
import 'convert.dart';

/// [source] being changed into a [to], under the new item's [id].
class TypeChange {
  TypeChange({required this.source, required this.to, required this.id, required this.now, required this.label, this.reopen});

  final VaultEntry<Object?> source;
  final ConvertKind to;
  final String id;
  final int now;

  /// What a value without a place in the new type is called.
  final ConvertLabel label;

  /// Closes the form, whose context and ref it takes, and opens it again on the item as the vault holds it now.
  final Future<void> Function(BuildContext form, WidgetRef ref)? reopen;

  /// What the form is filled with; null only for a key that still needs its passphrase.
  Converted? converted;

  /// Makes the draft, with [passphrase] for a key that has one. Throws [ConvertException].
  Future<Converted> convert({String? passphrase}) async => converted = passphrase == null
      ? await convertEntry(source, to, id: id, now: now, label: label)
      : await _convertInBackground(
          source,
          to,
          id: id,
          now: now,
          labels: {for (final key in convertLabelKeys) key: label(key)},
          passphrase: passphrase,
        );

  /// The draft as the [T] its form edits.
  T draft<T>() => converted!.entry as T;

  Set<ConvertNotice> get notices => converted?.notices ?? const {};

  /// Recovery codes and contacts have no Trash, so the person says what happens to them.
  bool get hasNoTrash => source is BackupService || source is Contact;

  /// What happens to the original, or null where the person is asked. A note with files is kept: only a note can hold them.
  OldItem? get old => notices.contains(ConvertNotice.filesStay) ? OldItem.keep : (hasNoTrash ? null : OldItem.trash);
}

/// [convertEntry] of an encrypted key off the UI isolate, since opening it runs a key derivation. A function of its own, so that
/// only what it takes crosses to the other isolate.
Future<Converted> _convertInBackground(
  VaultEntry<Object?> source,
  ConvertKind to, {
  required String id,
  required int now,
  required Map<String, String> labels,
  required String passphrase,
}) => runInBackground(
  () => convertEntry(source, to, id: id, now: now, label: (key) => labels[key] ?? key, passphrase: passphrase),
  debugName: 'convertKey',
);

/// Saves [edited], what the form of [change] made, in place of an add: asks what to do with an original that has no Trash, then
/// hands both to the vault. True once the type is changed; false leaves the form as it is, unless the item has changed since the
/// draft was made of it, when the form is opened anew.
Future<bool> saveTypeChange(
  BuildContext context,
  WidgetRef ref,
  TypeChange change,
  VaultEntry<Object?> edited, {
  CollectionPick? collection,
}) async {
  var old = change.old;
  if (old == null) {
    // Null when the dialog is dismissed, which is neither answer: nothing is saved
    final delete = await showAppDialog<bool>(context, builder: (_) => const _DeleteOriginalDialog());
    if (delete == null || !context.mounted) return false;
    old = delete ? OldItem.delete : OldItem.keep;
  }
  var changed = false;
  final saved = await ref
      .read(vaultControllerProvider.notifier)
      .changeType(change.source, edited, old: old, collection: collection, onSourceChanged: () => changed = true);
  if (changed && context.mounted) await change.reopen?.call(context, ref);
  return saved;
}

/// What a form opened by [change] says above its fields.
class TypeChangeNotice extends StatelessWidget {
  const TypeChangeNotice({super.key, required this.change});

  final TypeChange change;

  @override
  Widget build(BuildContext context) {
    final notices = change.notices;
    return AppAlert(
      key: const ValueKey('convert-notice'),
      severity: AlertSeverity.info,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: 6,
        children: [
          Text(
            context.t(
              notices.contains(ConvertNotice.filesStay)
                  ? 'convert.notice.files'
                  : change.hasNoTrash
                  ? 'convert.notice.noTrash'
                  : 'convert.notice',
            ),
          ),
          // Recovery codes and contacts have no Trash for them to stay in: the original may be deleted
          if (notices.contains(ConvertNotice.historyStays) && !change.hasNoTrash) Text(context.t('convert.notice.history')),
          if (notices.contains(ConvertNotice.codesUnsure)) Text(context.t('convert.notice.codesUnsure')),
        ],
      ),
    );
  }
}

/// Asks whether the original, which has no Trash, is deleted for good or kept beside the new item.
class _DeleteOriginalDialog extends StatelessWidget {
  const _DeleteOriginalDialog();

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    return AppDialog(
      semanticLabel: context.t('convert.delete.title'),
      heading: DialogHeading(
        icon: const Icon(Icons.delete_outline_rounded),
        title: context.t('convert.delete.title'),
        tone: DialogTone.danger,
      ),
      content: const SizedBox.shrink(),
      actions: [
        TextButton(
          style: TextButton.styleFrom(foregroundColor: p.text),
          onPressed: () => Navigator.of(context).pop(false),
          child: Text(context.t('convert.delete.keep')),
        ),
        FilledButton(
          style: filledButtonColors(background: p.error, foreground: p.onError),
          onPressed: () => Navigator.of(context).pop(true),
          child: Text(context.t('convert.delete.confirm')),
        ),
      ],
    );
  }
}
