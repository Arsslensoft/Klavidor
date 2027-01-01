/// The offers to replace the vault key: right after a sign-in in which an old passkey copy of it opened the vault, and,
/// quietly, for as long as that replacement is owed (`klavidor_replace_note.dart`). Either way it makes a new Secret Key.
/// Neither offers it on a server that has to be updated first ([klavidorReplacesSafely]); both say that instead.
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../i18n/messages.dart';
import '../../../ui/ui.dart';
import '../sync_store.dart' show klavidorHostProvider, syncProvider;
import 'account_rotation.dart';

/// What follows a sign-in, over [host], which outlives the sheet that signed in: what must be read, in a dialog that stays
/// until closed, then the offer to replace the vault key. Neither goes on once [vaultOpen] says the vault the sign-in was
/// for is not open any more: a lock takes the dialog away, and nothing is offered over the lock screen. The note of what is
/// owed keeps the offer for later.
Future<void> showKlavidorAfterSignIn(
  BuildContext host, {
  required String? mustRead,
  required bool replaceVaultKey,
  required bool Function() vaultOpen,
}) async {
  if (mustRead != null && host.mounted && vaultOpen()) {
    await showDialog<void>(
      context: host,
      builder: (context) => AlertDialog(
        scrollable: true,
        content: Text(mustRead),
        actions: [
          FilledButton(
            key: const ValueKey('klavidor-notice-ok'),
            onPressed: () => Navigator.of(context).pop(),
            child: Text(context.t('klavidor.continue')),
          ),
        ],
      ),
    );
  }
  if (!replaceVaultKey || !host.mounted || !vaultOpen()) return;
  final providers = ProviderScope.containerOf(host, listen: false);
  final safely = await klavidorReplacesSafely(providers.read(klavidorHostProvider), providers.read(syncProvider).settings?.klavidor);
  // Not known: the notice of what is owed offers it once the server answers
  if (safely == null || !host.mounted || !vaultOpen()) return;
  if (!safely) {
    await showDialog<void>(
      context: host,
      builder: (context) => AlertDialog(
        scrollable: true,
        content: Text(context.t('klavidor.replaceVaultKey.serverFirst')),
        actions: [
          FilledButton(
            key: const ValueKey('klavidor-replace-server-ok'),
            onPressed: () => Navigator.of(context).pop(),
            child: Text(context.t('klavidor.continue')),
          ),
        ],
      ),
    );
    return;
  }
  final replace = await showDialog<bool>(
    context: host,
    builder: (context) => AlertDialog(
      scrollable: true,
      title: Text(context.t('klavidor.replaceVaultKey.title')),
      content: Text(context.t('klavidor.replaceVaultKey.body')),
      actions: [
        TextButton(
          key: const ValueKey('klavidor-replace-later'),
          onPressed: () => Navigator.of(context).pop(false),
          child: Text(context.t('klavidor.replaceVaultKey.later')),
        ),
        FilledButton(
          key: const ValueKey('klavidor-replace-now'),
          onPressed: () => Navigator.of(context).pop(true),
          child: Text(context.t('klavidor.replaceVaultKey.now')),
        ),
      ],
    ),
  );
  if (replace == true && host.mounted && vaultOpen()) await showKlavidorRotation(host, newSecretKeyRequired: true);
}

/// Shown while the account still owes a replacement, after "Later" or a lock; nothing otherwise.
class KlavidorReplaceOwed extends ConsumerWidget {
  const KlavidorReplaceOwed({super.key});

  Future<void> _replace(BuildContext context, WidgetRef ref) async {
    // Read now: one made since the notice came up is not made again, and the server may have changed
    ref
      ..invalidate(klavidorReplaceOwedProvider)
      ..invalidate(klavidorReplacesSafelyProvider);
    final owed = await ref.read(klavidorReplaceOwedProvider.future);
    if (!owed || !context.mounted) return;
    if (await ref.read(klavidorReplacesSafelyProvider.future) == false) return;
    // The sheet reads the note itself, and then makes a new Secret Key
    if (context.mounted) await showKlavidorRotation(context);
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    if (!(ref.watch(klavidorReplaceOwedProvider).value ?? false)) return const SizedBox.shrink();
    final serverFirst = ref.watch(klavidorReplacesSafelyProvider).value == false;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        AppAlert(
          severity: AlertSeverity.warning,
          child: Text(context.t(serverFirst ? 'klavidor.replaceVaultKey.serverFirst' : 'klavidor.replaceVaultKey.owed')),
        ),
        if (!serverFirst)
          TextButton(
            key: const ValueKey('klavidor-replace-owed'),
            onPressed: () => unawaited(_replace(context, ref)),
            child: Text(context.t('klavidor.replaceVaultKey.now')),
          ),
      ],
    );
  }
}
