import 'dart:convert';

import 'package:klavidor/core/storage/key_value_store.dart';
import 'package:klavidor/crypto/aes_gcm.dart';
import 'package:klavidor/crypto/bytes.dart';
import 'package:klavidor/vault/vault_registry.dart';
import 'package:klavidor/vault/vault_store.dart';

/// Writes the biometric entry versions before the hardware key wrote, as the
/// Capacitor plugin's flow did: a random seal key beside the private key it
/// seals, under `backmycodes_native_bio` of the active vault, or [vault].
Future<void> writeOldBiometricEntry(KeyValueStore store, VaultRegistry vaults, VaultSession session, [String? vault]) async {
  final sealKey = randomBytes(32);
  final sealed = await aesGcmEncrypt(sealKey, session.secretKey);
  store.setItem(
    vaults.vaultKey(keyNativeBio, vault),
    jsonEncode({'sealKey': b64(sealKey), 'nativeSkNonce': b64(sealed.nonce), 'nativeSkEnc': b64(sealed.ct)}),
  );
}

/// Writes a hardware-backed biometric unlock entry (`keyHardwareBio`) for the
/// active vault, or [vault], so tests can exercise vault-bound `OwnerBiometrics`.
Future<void> writeHardwareBiometricEntry(
  KeyValueStore store,
  VaultRegistry vaults,
  VaultSession session, {
  String? vault,
  String wrap = 'dGVzdC13cmFw',
}) async {
  final sealKey = randomBytes(32);
  final sealed = await aesGcmEncrypt(sealKey, session.secretKey);
  store.setItem(
    vaults.vaultKey(keyHardwareBio, vault),
    jsonEncode({'v': 1, 'nonce': b64(sealed.nonce), 'ct': b64(sealed.ct), if (wrap.isNotEmpty) 'wrap': wrap}),
  );
}
