import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/storage/key_value_store.dart';
import '../vault/vault_registry.dart';
import '../vault/vault_store.dart' show keyHardwareBio;
import 'unlock_keys_interface.dart';

/// The open vault's enrolled hardware biometric unlock entry (`keyHardwareBio`): its vault id
/// and (on Android) its Base64-encoded wrapped seal key (`''` on iOS, where the Keychain holds
/// the seal key under the vault id).
typedef HardwareBiometricEntry = ({String vault, String wrap});

/// Reads the active vault's hardware biometric unlock entry from [store], or null when the
/// vault has no enrolled hardware biometric unlock key (including legacy `keyNativeBio`-only vaults).
HardwareBiometricEntry? readHardwareBiometricEntry(KeyValueStore store, VaultRegistry vaults) {
  final vault = vaults.active;
  final raw = store.getItem(vaults.vaultKey(keyHardwareBio, vault));
  if (raw == null || raw.isEmpty) return null;
  try {
    final decoded = jsonDecode(raw);
    if (decoded is! Map<String, Object?>) return null;
    final wrap = decoded['wrap'];
    return (vault: vault, wrap: wrap is String ? wrap : '');
  } on FormatException {
    return null;
  }
}

/// A check that whoever holds the open phone is its owner, made by the phone's hardware against
/// the open vault's existing hardware unlock key (never an ephemeral key): on Android a
/// `BiometricPrompt` with a `CryptoObject`, Class 3 only, decrypting and zeroing the vault's
/// wrapped seal key natively; on iOS Face ID or Touch ID opening the vault's `.biometryCurrentSet`
/// Keychain item and zeroing it natively. Any biometric-enrollment change triggers
/// [UnlockKeyInvalidated], falling back to the master password.
abstract interface class OwnerBiometrics {
  /// Shows the prompt with [reason] verified against [vault]'s existing hardware unlock key
  /// (with [wrap] on Android). True when the person passed it, false when they cancelled it.
  /// Throws an [UnlockKeyError] when it can't run (no Class 3 biometrics, a lockout, biometrics
  /// that changed, no enrolled hardware key, or a build with no native side): the owner check
  /// then asks for the master password instead.
  Future<bool> confirm(String reason, {required String vault, String wrap = ''});
}

/// [OwnerBiometrics] over the unlock channel, which both platforms answer `confirm` on.
class ChannelOwnerBiometrics implements OwnerBiometrics {
  const ChannelOwnerBiometrics([this.channel = const MethodChannel('com.klavidor.app/unlock')]);

  /// The channel it asks on; a test passes one of its own.
  final MethodChannel channel;

  @override
  Future<bool> confirm(String reason, {required String vault, String wrap = ''}) async {
    if (vault.isEmpty) throw const UnlockKeyUnavailable();
    try {
      return await channel.invokeMethod<bool>('confirm', {'reason': reason, 'vault': vault, 'wrap': wrap}) ?? false;
    } on MissingPluginException {
      throw const UnlockKeyUnavailable();
    } on PlatformException catch (error) {
      final problem = unlockKeyError(error.code, error.message);
      // The person closing the prompt is a no, not a failure to fall back from
      if (problem is UnlockKeyCancelled) {
        return false;
      }
      throw problem;
    }
  }
}

/// The owner check's strong prompt; tests put a fake in its place.
final ownerBiometricsProvider = Provider<OwnerBiometrics>((ref) => const ChannelOwnerBiometrics());
