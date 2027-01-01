// The changes made on other servers that could not be kept after the account's keys were replaced (`KmHost.notKept`), as
// the last sync read them, in the sync sheet. An item this vault still holds can be saved again: that is an edit, newer
// than what was lost, so it syncs. The notice stays until the person closes it. Nothing shows while there are none.
import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/providers.dart';
import '../../i18n/messages.dart';
import '../../models/backup_service.dart';
import '../../models/contact.dart';
import '../../models/identity.dart';
import '../../models/key_account.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/passkey.dart';
import '../../models/payment_card.dart';
import '../../models/secure_note.dart';
import '../../models/vault_entry.dart';
import '../../models/vault_file.dart';
import '../../models/vault_key.dart';
import '../../ui/ui.dart';
import '../../vault/item_links.dart' show entriesOf;
import '../../vault/vault_controller.dart';
import 'klavidor/km_sync.dart' show KmNotKept, KmNotKeptItem;
import 'sync.dart';
import 'sync_store.dart';

/// [entry] marked as changed [at], or null for a kind this version doesn't know.
VaultEntry<Object?>? _stamped(VaultEntry<Object?> entry, int at) => switch (entry) {
  final OtpAccount entry => entry.stamped(at),
  final BackupService entry => entry.stamped(at),
  final VaultKey entry => entry.stamped(at),
  final SecureNote entry => entry.stamped(at),
  final Passkey entry => entry.stamped(at),
  final KeyAccount entry => entry.stamped(at),
  final Contact entry => entry.stamped(at),
  final Login entry => entry.stamped(at),
  final PaymentCard entry => entry.stamped(at),
  final Identity entry => entry.stamped(at),
  final VaultFile entry => entry.stamped(at),
  _ => null,
};

class KlavidorNotKeptSection extends ConsumerStatefulWidget {
  const KlavidorNotKeptSection({super.key});

  static ValueKey<String> saveKey(String id) => ValueKey('klavidor-not-kept-save-$id');

  static const closeKey = ValueKey('klavidor-not-kept-close');

  @override
  ConsumerState<KlavidorNotKeptSection> createState() => _KlavidorNotKeptSectionState();
}

class _KlavidorNotKeptSectionState extends ConsumerState<KlavidorNotKeptSection> {
  var _servers = const <KmNotKept>[];
  final _saved = <String>{};
  var _failed = false;
  var _busy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_read());
  }

  Future<void> _read() async {
    final host = ref.read(klavidorHostProvider);
    if (host == null) return;
    try {
      final servers = await host.notKept();
      if (mounted) setState(() => _servers = servers);
    } catch (_) {
      // What stops the cache from being read stops sync too, which the sheet says; read again after the next run
    }
  }

  /// The person has seen what is shown: it is not shown again, and a later change that can't be kept is.
  Future<void> _close() async {
    final host = ref.read(klavidorHostProvider);
    if (host == null) return;
    try {
      await host.forgetNotKept(_servers);
    } catch (_) {
      // The notice stays
    }
    await _read();
  }

  Future<void> _save(KmNotKeptItem item) async {
    final controller = ref.read(vaultControllerProvider.notifier);
    final entry = entriesOf(ref.read(vaultControllerProvider).liveLists).where((e) => e.id == item.entryId).firstOrNull;
    // Newer than the copy it is made from, also with this phone's clock behind the one that dated it
    final again = entry == null ? null : _stamped(entry, changeStamp(ref.read(clockProvider)().millisecondsSinceEpoch, entry.changedAt));
    if (again == null) return;
    setState(() {
      _busy = true;
      _failed = false;
    });
    final saved = await controller.saveEntries([again]);
    if (!mounted) return;
    setState(() {
      _busy = false;
      _failed = !saved;
      if (saved) _saved.add(item.id);
    });
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    // Each run reads the list again
    ref.listen(syncProvider.select((state) => state.status[klavidorScope]), (_, _) => unawaited(_read()));
    if (_servers.isEmpty) return const SizedBox.shrink();
    final held = {for (final entry in entriesOf(ref.watch(vaultControllerProvider).liveLists)) entry.id};
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        Text(
          context.t('klavidor.notKept.title'),
          style: AppType.body1.copyWith(color: p.text, fontWeight: FontWeight.w600),
        ),
        if (_failed) AppAlert(severity: AlertSeverity.error, child: Text(context.t('klavidor.notKept.failed'))),
        for (final server in _servers) ...[
          AppAlert(
            severity: AlertSeverity.warning,
            child: Text(
              context.t('klavidor.notKept.body', {
                'count': server.count,
                'server': server.address ?? context.t('klavidor.notKept.otherServer'),
              }),
            ),
          ),
          for (final item in server.items)
            if (item.entryId != null)
              Wrap(
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                spacing: 8,
                children: [
                  Text(item.name ?? context.t('klavidor.notKept.unnamed')),
                  if (_saved.contains(item.id))
                    Text(context.t('klavidor.notKept.saved'), style: AppType.caption.copyWith(color: p.textSecondary))
                  else if (held.contains(item.entryId))
                    TextButton(
                      key: KlavidorNotKeptSection.saveKey(item.id),
                      onPressed: _busy ? null : () => unawaited(_save(item)),
                      child: Text(context.t('klavidor.notKept.save')),
                    ),
                ],
              ),
        ],
        Align(
          alignment: AlignmentDirectional.centerEnd,
          child: TextButton(
            key: KlavidorNotKeptSection.closeKey,
            // A run writes the cache too
            onPressed: _busy || ref.watch(syncProvider.select((state) => state.running)) ? null : () => unawaited(_close()),
            child: Text(context.t('klavidor.notKept.close')),
          ),
        ),
      ],
    );
  }
}
