/// The newest keys this phone has seen of each Klavidor Server account (`km_marks.dart`), kept as a sealed value of the
/// open vault. "Turn off" leaves it, so a later sign-in still refuses a server that answers with older keys.
library;

import 'dart:async';
import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import '../klavidor/km_account.dart' show KmAccount;
import '../klavidor/km_approvals.dart' show KmApprovalMemory, KmApprovalSeen;
import '../klavidor/km_host.dart' show KmVaultValues;
import '../klavidor/km_marks.dart';
import '../klavidor/km_session.dart' show keyKlavidorAccount;

/// Where the marks are kept.
const keyKlavidorMarks = 'backmycodes_kemlock_marks';

/// The write of the record under way: every part of it is one value, read, changed and written back whole.
Future<void>? _writing;

/// Runs [write] after those begun before it, or one could drop what another just wrote. The kept Secret Keys and pins
/// (`klavidor_secret_keys.dart`) are written in the same turn.
Future<void> kmInTurn(Future<void> Function() write) async {
  while (_writing != null) {
    await _writing;
  }
  final done = Completer<void>();
  _writing = done.future;
  try {
    await write();
  } finally {
    _writing = null;
    done.complete();
  }
}

/// Raises the mark of the account this phone is signed in as to that of its stored keys. A phone signed in before marks were
/// kept has none, and the stored keys go with "Turn off": called when the vault opens, and before they are removed.
Future<void> kmKeepStoredMark(KmVaultValues values) async {
  final stored = await values.load(keyKlavidorAccount);
  if (stored is! Map<String, Object?>) return;
  final KmAccount account;
  try {
    account = KmAccount.fromJson(stored);
  } on FormatException {
    return;
  }
  try {
    await kmRaiseKeyMark(VaultKmMarks(values), account.accountId, account.publicBundle);
  } finally {
    account.wipeSecrets();
  }
}

/// [KmMarks] over the open vault's sealed values.
class VaultKmMarks implements KmMarks {
  VaultKmMarks(this.values);

  final KmVaultValues values;

  Future<Map<String, Object?>> _section(String name) async {
    final record = await values.load(keyKlavidorMarks);
    final section = record is Map<String, Object?> ? record[name] : null;
    return section is Map<String, Object?> ? Map<String, Object?>.of(section) : <String, Object?>{};
  }

  Future<void> _put(String name, String key, Object value) => kmInTurn(() async {
    final section = await _section(name)
      ..[key] = value;
    final record = await values.load(keyKlavidorMarks);
    await values.save(keyKlavidorMarks, {if (record is Map<String, Object?>) ...record, name: section});
  });

  @override
  Future<KmKeyMark?> keyMark(String accountId) async {
    final mark = (await _section('keys'))[accountId];
    if (mark is! Map<String, Object?>) return null;
    try {
      return KmKeyMark.fromJson(mark);
    } on FormatException {
      return null;
    }
  }

  @override
  Future<void> saveKeyMark(String accountId, KmKeyMark mark) => _put('keys', accountId, mark.toJson());

  @override
  Future<bool> sawPrfWrap2(Uint8List credentialId) async => (await _section('prf'))[b64urlEncode(credentialId)] == true;

  @override
  Future<void> notePrfWrap2(Uint8List credentialId) => _put('prf', b64urlEncode(credentialId), true);
}

/// The sign-in requests this phone has seen, over the open vault's sealed values: the wrong answers given to each and
/// the key it first came with outlast the app, so a request gets no new tries, nor another key, by waiting for a
/// restart.
class VaultKmApprovalMemory implements KmApprovalMemory {
  VaultKmApprovalMemory(this.values);

  final KmVaultValues values;

  /// A request lives 15 minutes: what is a day older than the newest is dropped.
  static const _kept = Duration(days: 1);

  Future<Map<String, Object?>> _record() async {
    final record = await values.load(keyKlavidorMarks);
    return record is Map<String, Object?> ? Map<String, Object?>.of(record) : <String, Object?>{};
  }

  static KmApprovalSeen? _read(Object? entry) {
    if (entry is! Map<String, Object?>) return null;
    try {
      return KmApprovalSeen.fromJson(entry);
    } on FormatException {
      return null;
    }
  }

  @override
  Future<KmApprovalSeen?> read(String accountId, String requestId) async {
    final section = (await _record())['approvals'];
    return section is Map<String, Object?> ? _read(section['$accountId $requestId']) : null;
  }

  @override
  Future<void> write(String accountId, String requestId, KmApprovalSeen seen) => kmInTurn(() async {
    final record = await _record();
    final section = record['approvals'];
    await values.save(keyKlavidorMarks, {
      ...record,
      'approvals': {
        if (section is Map<String, Object?>)
          for (final MapEntry(:key, :value) in section.entries)
            if (_read(value) case final other? when seen.seenAt.difference(other.seenAt) <= _kept) key: value,
        '$accountId $requestId': seen.toJson(),
      },
    });
  });
}
