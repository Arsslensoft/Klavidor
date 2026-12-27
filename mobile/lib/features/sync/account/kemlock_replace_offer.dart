/// The offers to replace the vault key: right after a sign-in in which an old passkey copy of it opened the vault, and,
/// quietly, for as long as that replacement is owed (`kemlock_replace_note.dart`). Either way it makes a new Secret Key.
/// Neither offers it on a server that has to be updated first ([kemlockReplacesSafely]); both say that instead.
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../i18n/messages.dart';
import '../../../ui/ui.dart';
import '../sync_store.dart' show kemlockHostProvider, syncProvider;
import 'account_rotation.dart';

/// What follows a sign-in, over [host], which outlives the sheet that signed in: what must be read, in a dialog that stays
/// until closed, then the offer to replace the vault key. Neither goes on once [vaultOpen] says the vault the sign-in was
/// for is not open any more: a lock takes the dialog away, and nothing is offered over the lock screen. The note of what is
/// owed keeps the offer for later.
Future<void> showKemlockAfterSignIn(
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
            key: const ValueKey('kemlock-notice-ok'),
            onPressed: () => Navigator.of(context).pop(),
            child: Text(context.t('kemlock.continue')),
          ),
        ],
      ),
    );
  }
  if (!replaceVaultKey || !host.mounted || !vaultOpen()) return;
  final providers = ProviderScope.containerOf(host, listen: false);
  final safely = await kemlockReplacesSafely(providers.read(kemlockHostProvider), providers.read(syncProvider).settings?.kemlock);
  // Not known: the notice of what is owed offers it once the server answers
  if (safely == null || !host.mounted || !vaultOpen()) return;
  if (!safely) {
    await showDialog<void>(
      context: host,
      builder: (context) => AlertDialog(
        scrollable: true,
        content: Text(context.t('kemlock.replaceVaultKey.serverFirst')),
        actions: [
          FilledButton(
            key: const ValueKey('kemlock-replace-server-ok'),
            onPressed: () => Navigator.of(context).pop(),
            child: Text(context.t('kemlock.continue')),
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
      title: Text(context.t('kemlock.replaceVaultKey.title')),
      content: Text(context.t('kemlock.replaceVaultKey.body')),
      actions: [
        TextButton(
          key: const ValueKey('kemlock-replace-later'),
          onPressed: () => Navigator.of(context).pop(false),
          child: Text(context.t('kemlock.replaceVaultKey.later')),
        ),
        FilledButton(
          key: const ValueKey('kemlock-replace-now'),
          onPressed: () => Navigator.of(context).pop(true),
          child: Text(context.t('kemlock.replaceVaultKey.now')),
        ),
      ],
    ),
  );
  if (replace == true && host.mounted && vaultOpen()) await showKemlockRotation(host, newSecretKeyRequired: true);
}

/// Shown while the account still owes a replacement, after "Later" or a lock; nothing otherwise.
class KemlockReplaceOwed extends ConsumerWidget {
  const KemlockReplaceOwed({super.key});

  Future<void> _replace(BuildContext context, WidgetRef ref) async {
    // Read now: one made since the notice came up is not made again, and the server may have changed
    ref
      ..invalidate(kemlockReplaceOwedProvider)
      ..invalidate(kemlockReplacesSafelyProvider);
    final owed = await ref.read(kemlockReplaceOwedProvider.future);
    if (!owed || !context.mounted) return;
    if (await ref.read(kemlockReplacesSafelyProvider.future) == false) return;
    // The sheet reads the note itself, and then makes a new Secret Key
    if (context.mounted) await showKemlockRotation(context);
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    if (!(ref.watch(kemlockReplaceOwedProvider).value ?? false)) return const SizedBox.shrink();
    final serverFirst = ref.watch(kemlockReplacesSafelyProvider).value == false;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        AppAlert(
          severity: AlertSeverity.warning,
          child: Text(context.t(serverFirst ? 'kemlock.replaceVaultKey.serverFirst' : 'kemlock.replaceVaultKey.owed')),
        ),
        if (!serverFirst)
          TextButton(
            key: const ValueKey('kemlock-replace-owed'),
            onPressed: () => unawaited(_replace(context, ref)),
            child: Text(context.t('kemlock.replaceVaultKey.now')),
          ),
      ],
    );
  }
}
