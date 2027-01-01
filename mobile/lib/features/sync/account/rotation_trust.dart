/// What a replacement of the vault key keeps about a trusted phone's keys, and settles once it is over. The rotation
/// sheet writes it; whatever else touches those keys reads it first.
library;

import '../klavidor/km_account.dart' show KmAccount;
import '../klavidor/km_host.dart' show KmVaultValues;
import '../klavidor/km_session.dart' show keyKlavidorAccount;
import '../klavidor/km_trust.dart' show KmKeyWrapper;

/// The trusted phone's wrapping keys as a replacement left them, sealed in the vault: which one it made (`made`), which
/// were here before (`spare`), and the key version the new copy is of. It says which the server's copy needs once the
/// replacement is over, without asking the person to open any.
const keyRotationTrust = 'backmycodes_kemlock_rotation_trust';

/// Whether no replacement of the vault key may still need one of the trusted phone's keys: none is unfinished ([pending]
/// answers null), and no note of one is left. Core asks it before it moves the phone's copy to another key.
Future<bool> rotationTrustFree(KmVaultValues values, Future<Object?> Function() pending) async =>
    await pending() == null && await values.load(keyRotationTrust) == null;

/// Deletes the wrapping keys that nothing needs: the one a replacement made while the server still has the old copy, or
/// those from before it once it has the new one. While a run is unfinished any may be needed, unless [running]: the
/// engine asks for a copy only while the server still has the old key. [pending] says whether a run is unfinished.
/// Answers whether there was a record, now settled and forgotten.
Future<bool> settleRotationTrustKeys(
  KmVaultValues values,
  KmKeyWrapper wrapper, {
  required Future<Object?> Function() pending,
  bool running = false,
}) async {
  final record = await values.load(keyRotationTrust);
  if (record is! Map<String, Object?>) return false;
  final made = record['made'];
  var unused = <String>[];
  if (running) {
    if (made is String) unused = [made];
  } else {
    if (await pending() != null) return false;
    final stored = await values.load(keyKlavidorAccount);
    if (made is String && stored is Map<String, Object?> && stored['accountId'] == record['accountId']) {
      final account = KmAccount.fromJson(stored);
      final installed = account.keyVersion >= (record['keyVersion']! as int);
      account.wipeSecrets();
      if (!installed) {
        unused = [made];
      } else if (await wrapper.usable(made)) {
        // Only while the key it made is here: whatever has taken its place since may need one of the others
        unused = switch (record['spare']) {
          final String spare => [spare], // an earlier version kept one
          final List<Object?> spare => [...spare.whereType<String>()],
          _ => [],
        };
      }
    }
  }
  for (final tag in unused) {
    await wrapper.delete(tag);
  }
  values.remove(keyRotationTrust);
  return true;
}
