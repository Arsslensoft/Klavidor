/// Whether a vault key replacement is still owed because an old passkey copy of the vault key opened the vault: someone may
/// have a copy. It is written down as a sealed value of the open vault, by account id and with the key version the account
/// had, so it stays through "Later", a move, a lock and a restart, and follows the account to a new address of its server.
/// The new key version of a finished replacement ends it. Removing the account from the phone removes it.
library;

import '../klavidor/km_account.dart' show KmAccount;
import '../klavidor/km_host.dart' show KmFlushedValues, KmVaultValues;
import '../klavidor/km_session.dart' show keyKlavidorAccount;

/// Where the note is kept.
const keyKlavidorReplaceNote = 'backmycodes_kemlock_replace_note';

Future<Map<String, Object?>> _notes(KmVaultValues values) async {
  final stored = await values.load(keyKlavidorReplaceNote);
  return stored is Map<String, Object?> ? Map<String, Object?>.of(stored) : <String, Object?>{};
}

/// Writes down that the account [accountId], whose keys are at [keyVersion], owes a replacement.
Future<void> kmNoteReplaceKey(KmVaultValues values, String accountId, int keyVersion) async {
  await values.save(
    keyKlavidorReplaceNote,
    await _notes(values)
      ..[accountId] = keyVersion,
  );
  if (values case final KmFlushedValues store) await store.flush();
}

/// Whether the account this phone is signed in to still owes that replacement: every way to start one then makes a new
/// Secret Key and new space keys.
Future<bool> kmReplaceKeyOwed(KmVaultValues values) async {
  final stored = await values.load(keyKlavidorAccount);
  if (stored is! Map<String, Object?>) return false;
  final KmAccount account;
  try {
    account = KmAccount.fromJson(stored);
  } on FormatException {
    return false;
  }
  try {
    final noted = (await _notes(values))[account.accountId];
    return noted is int && account.keyVersion <= noted;
  } finally {
    account.wipeSecrets();
  }
}
