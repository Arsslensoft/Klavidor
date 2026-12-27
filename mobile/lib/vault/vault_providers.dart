import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/providers.dart';
import '../platform/unlock_keys.dart';
import 'biometrics.dart';
import 'lock_safe_vault_store.dart';
import 'vault_registry.dart';
import 'vault_store.dart';

/// The vaults on this device and which one is active.
final vaultRegistryProvider = Provider<VaultRegistry>((ref) => VaultRegistry(ref.watch(keyValueStoreProvider)));

/// The vault registry, rebuilding the calling provider whenever another
/// vault becomes the active one, so it reads that vault's keys.
///
/// ```dart
/// final notesProvider = Provider<String?>((ref) {
///   final key = watchActiveVault(ref).vaultKey('backmycodes_notes');
///   watchKeys(ref, [key]);
///   return ref.watch(keyValueStoreProvider).getItem(key);
/// });
/// ```
VaultRegistry watchActiveVault(Ref ref) {
  final vaults = ref.watch(vaultRegistryProvider);
  ref.onDispose(vaults.listen(ref.invalidateSelf));
  return vaults;
}

/// The vault's store, on the app's storage and registry and the phone's
/// hardware keys. Tests override it with one that derives keys cheaply.
final vaultStoreProvider = Provider<VaultStore>(
  (ref) => LockSafeVaultStore(
    ref.watch(keyValueStoreProvider),
    ref.watch(vaultRegistryProvider),
    unlockKeys: ref.watch(unlockKeysProvider),
    clock: ref.watch(clockProvider),
  ),
);

/// The system's biometric prompt. Tests override it with a fake.
final biometricsProvider = Provider<Biometrics>((ref) => LocalAuthBiometrics());

/// The vaults whose biometric entry of an earlier version the app's start deleted, leaving them no biometric unlock
/// (`VaultStore.dropOldBiometricEntries`): the lock screen says why the button is gone, until the vault opens.
final droppedBiometricsProvider = Provider<Set<String>>((ref) => <String>{});

/// The vaults an older version of the app, put back for a while, saved where this one no longer looks
/// (`FilePreferences.olderVaults`): the lock screen says so, until the person closes it.
final olderVaultsProvider = Provider<Set<String>>((ref) => <String>{});

/// Removes what such an older version saved (`FilePreferences.eraseEarlier`), with every vault; nothing where this
/// phone has no old place.
final eraseOlderVaultsProvider = Provider<Future<void> Function()>((ref) => () async {});

/// What a lock calls before it wipes the open vault's key, for work already out that has to seal its answer with it.
final beforeLockProvider = Provider<Set<void Function()>>((ref) => {});

/// Whether an erase or a deletion left something of a vault on the phone, which is tried again: the setup screen says so.
final removalFailedProvider = NotifierProvider<RemovalFailed, bool>(RemovalFailed.new);

class RemovalFailed extends Notifier<bool> {
  @override
  bool build() => false;

  void report(bool failed) => state = failed;
}
