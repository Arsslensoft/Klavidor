/// The Secret Key of a Klavidor Server account on this phone (`km_secret_key_store.dart`), kept as a sealed value of the
/// open vault, beside the account's own keys (`keyKlavidorAccount`): the vault's key protects both, and both go with the
/// vault. The server never has the Secret Key, so a phone that signs in again needs it, and the Emergency Sheet is how a
/// person keeps a copy of their own.
///
/// A key is kept once, by the account's id, with the account key version it belongs to. A new sign-in knows only the
/// address, which names the id. A key made for an account or a change the server has not answered yet is kept apart as
/// pending, by address, and every such key stays until a sign-in shows which one the account has: none takes another's
/// place. An account whose server moves to another address takes its keys and pins along ([VaultKmSecretKeyStore.carry]).
///
/// "Turn off" removes the keys ([keyKlavidorSecretKeys]) but leaves the downgrade pins ([keyKlavidorPins]), so a server that
/// later answers with a weaker protocol than this phone saw for the account is still refused. The pins include the `sig2`
/// identity key of the server's `opaque2` handshake, which the first verified sign-in leaves ([pinOpaque2ServerKey]): a server
/// that later advertises another identity is refused, in a sign-in and in a password change alike. Nothing drops a pin by
/// itself. The person does: [VaultKmSecretKeyStore.forgetServerProof] after a server was restored from a backup, and
/// [VaultKmSecretKeyStore.forgetServerIdentity] after one was set up again.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../crypto/account/sig2.dart';
import '../klavidor/km_account_changes.dart' show KmHeldSecretKey;
import '../klavidor/km_host.dart' show KmVaultValues;
import '../klavidor/km_models.dart' show KlavidorServer;
import '../klavidor/km_secret_key_store.dart';
import 'klavidor_marks.dart' show kmInTurn;

/// Where the Secret Keys are kept.
const keyKlavidorSecretKeys = 'backmycodes_kemlock_secret_keys';

/// Where the downgrade pins are kept.
const keyKlavidorPins = 'backmycodes_kemlock_pins';

/// [KmSecretKeyStore] over the open vault's sealed values.
class VaultKmSecretKeyStore implements KmSecretKeyStore {
  VaultKmSecretKeyStore(this.values);

  final KmVaultValues values;

  String _slot(Uri server, String id) => '${server.origin}|$id';
  String _pinSlot(Uri server, String email) => '${server.origin}|${email.trim().toLowerCase()}';

  Future<Map<String, Object?>> _read(String key) async {
    final stored = await values.load(key);
    return stored is Map<String, Object?> ? Map<String, Object?>.of(stored) : <String, Object?>{};
  }

  Map<String, Object?> _section(Map<String, Object?> record, String name) {
    final section = record[name];
    return section is Map<String, Object?> ? Map<String, Object?>.of(section) : <String, Object?>{};
  }

  /// Reads [key]'s record, lets [edit] change it and writes it back when it says so, after the writes begun before it.
  Future<void> _change(String key, bool Function(Map<String, Object?> record) edit) => kmInTurn(() async {
    final record = await _read(key);
    if (edit(record)) await values.save(key, record);
  });

  Future<String?> _loadText(String section, Uri server, String userId) async {
    final value = _section(await _read(keyKlavidorSecretKeys), section)[_slot(server, userId)];
    return value is String ? value : null;
  }

  Future<void> _deleteText(String section, Uri server, String userId) => _change(keyKlavidorSecretKeys, (record) {
    record[section] = _section(record, section)..remove(_slot(server, userId));
    return true;
  });

  /// Writes [text] as the account's key of [section]. The key version kept with the account describes the key that was
  /// there: another one takes its place with no version, until [saveSecretKeyKeyVersion] names it.
  Future<void> _saveKey(String section, Uri server, String userId, String text) => _change(keyKlavidorSecretKeys, (record) {
    final slot = _slot(server, userId);
    final keys = _section(record, section);
    if (keys[slot] != text) record['version'] = _section(record, 'version')..remove(slot);
    record[section] = keys..[slot] = text;
    return true;
  });

  @override
  Future<KmSecretKey?> loadSecretKey(Uri server, String userId) => _loadKey('v1', server, userId);

  /// The account's 128-bit key that [setAsideSecretKey] moved aside, if any.
  Future<KmSecretKey?> asideSecretKey(Uri server, String userId) => _loadKey('aside', server, userId);

  /// Moves the account's 128-bit key aside, for an account the password alone opens, as one on a restored server may: the key
  /// stays on this phone, where a sign-in after a restore still tries it, but no proof of the password uses it.
  Future<void> setAsideSecretKey(Uri server, String userId) => _change(keyKlavidorSecretKeys, (record) {
    final slot = _slot(server, userId);
    final keys = _section(record, 'v1');
    final text = keys.remove(slot);
    if (text == null) return false;
    record['v1'] = keys;
    record['aside'] = _section(record, 'aside')..[slot] = text;
    return true;
  });

  Future<KmSecretKey?> _loadKey(String section, Uri server, String userId) async {
    final text = await _loadText(section, server, userId);
    if (text == null) return null;
    try {
      return KmSecretKey.parse(text);
    } on Sk1Exception {
      return null;
    }
  }

  @override
  Future<void> saveSecretKey(Uri server, String userId, KmSecretKey key) => _saveKey('v1', server, userId, key.format());

  @override
  Future<void> deleteSecretKey(Uri server, String userId) => _deleteText('v1', server, userId);

  @override
  Future<KmSecretKeyV2?> loadSecretKeyV2(Uri server, String userId) async {
    final text = await _loadText('v2', server, userId);
    if (text == null) return null;
    try {
      return KmSecretKeyV2.parse(text);
    } on Sk2Exception {
      return null;
    }
  }

  @override
  Future<void> saveSecretKeyV2(Uri server, String userId, KmSecretKeyV2 key) => _saveKey('v2', server, userId, key.format());

  @override
  Future<void> deleteSecretKeyV2(Uri server, String userId) => _deleteText('v2', server, userId);

  /// The account key version kept with the account's `KL2-` key; 0, older than any, for a key kept without one (by an
  /// earlier version of the app, or between the two writes of a replacement), and null when no key is kept.
  @override
  Future<int?> secretKeyKeyVersion(Uri server, String userId) async {
    final record = await _read(keyKlavidorSecretKeys);
    final slot = _slot(server, userId);
    final version = _section(record, 'version')[slot];
    if (version is int) return version;
    return _section(record, 'v2')[slot] == null ? null : 0;
  }

  @override
  Future<void> saveSecretKeyKeyVersion(Uri server, String userId, int keyVersion) => _change(keyKlavidorSecretKeys, (record) {
    record['version'] = _section(record, 'version')..[_slot(server, userId)] = keyVersion;
    return true;
  });

  Future<int> _pin(String section, Uri server, String email, int fallback) async =>
      switch (_section(await _read(keyKlavidorPins), section)[_pinSlot(server, email)]) {
        final int version => version,
        _ => fallback,
      };

  Future<void> _setPin(String section, Uri server, String email, int version, int fallback) => _change(keyKlavidorPins, (record) {
    final pins = _section(record, section);
    final current = switch (pins[_pinSlot(server, email)]) {
      final int known => known,
      _ => fallback,
    };
    if (version <= current) return false;
    pins[_pinSlot(server, email)] = version;
    record[section] = pins;
    return true;
  });

  /// The higher of the address's own pin and the one an address change waits on.
  @override
  Future<int> minSecretKeyVersion(Uri server, String email) async =>
      math.max(await _pin('secretKey', server, email, 0), await _pin('secretKeyChange', server, email, 0));

  @override
  Future<void> pinSecretKeyVersion(Uri server, String email, int version) => _setPin('secretKey', server, email, version, 0);

  @override
  Future<int> minAuthProtocolVersion(Uri server, String email) async =>
      math.max(await _pin('auth', server, email, 1), await _pin('authChange', server, email, 1));

  @override
  Future<void> pinAuthProtocolVersion(Uri server, String email, int version) => _setPin('auth', server, email, version, 1);

  @override
  Future<void> pinAddressChange(Uri server, String email, {required int secretKeyVersion, required int authProtocolVersion}) =>
      _change(keyKlavidorPins, (record) {
        final slot = _pinSlot(server, email);
        record['secretKeyChange'] = _section(record, 'secretKeyChange')..[slot] = secretKeyVersion;
        record['authChange'] = _section(record, 'authChange')..[slot] = authProtocolVersion;
        return true;
      });

  @override
  Future<void> dropAddressChangePins(Uri server, String email) => _change(keyKlavidorPins, (record) {
    final slot = _pinSlot(server, email);
    record['secretKeyChange'] = _section(record, 'secretKeyChange')..remove(slot);
    record['authChange'] = _section(record, 'authChange')..remove(slot);
    return true;
  });

  /// Drops what this phone requires of a sign-in of [email] at [server], for a person who said the server was restored from
  /// a backup: the protocol pin and the Secret Key version pin, those waiting on a change of address too, and those kept
  /// under the account's other addresses ([listed] and where its keys are), which [carry] would bring back. The identity key
  /// and the Secret Keys stay. The address is noted as [restored].
  Future<void> forgetServerProof(Uri server, String email, {Iterable<KlavidorServer> listed = const []}) async {
    final mail = email.trim().toLowerCase();
    final origins = {server.origin, for (final other in listed) ?Uri.tryParse(other.url)?.origin};
    final ids = _section(await _read(keyKlavidorSecretKeys), 'ids');
    final id = ids[_pinSlot(server, email)];
    if (id != null) {
      for (final MapEntry(:key, :value) in ids.entries) {
        if (value == id && key.endsWith('|$mail')) origins.add(key.substring(0, key.lastIndexOf('|')));
      }
    }
    await _change(keyKlavidorPins, (record) {
      for (final name in const ['secretKey', 'auth', 'secretKeyChange', 'authChange']) {
        record[name] = _section(record, name)..removeWhere((slot, _) => origins.any((origin) => slot == '$origin|$mail'));
      }
      record['restored'] = _section(record, 'restored')..[_pinSlot(server, email)] = true;
      return true;
    });
  }

  /// Whether the person said [server] was restored from a backup and [email] has not signed in with its newest Secret Key
  /// since: a sign-in then also tries the older key this phone holds, and the password alone.
  Future<bool> restored(Uri server, String email) async =>
      _section(await _read(keyKlavidorPins), 'restored')[_pinSlot(server, email)] == true;

  Future<void> clearRestored(Uri server, String email) => _change(keyKlavidorPins, (record) {
    final entries = _section(record, 'restored');
    if (entries.remove(_pinSlot(server, email)) == null) return false;
    record['restored'] = entries;
    return true;
  });

  /// Forgets the identity key of [server], for every account on it, for a person who said the server was set up again. The
  /// one the vault's list of servers names is not taken in its place ([identityKey]). Nothing else is dropped.
  Future<void> forgetServerIdentity(Uri server) => _change(keyKlavidorPins, (record) {
    record['opaque2Key'] = _section(record, 'opaque2Key')..remove(server.origin);
    record['setUpAgain'] = _section(record, 'setUpAgain')..[server.origin] = true;
    return true;
  });

  /// The identity key a server at [server] has to prove: the one a sign-in left, else the one the vault's own list of
  /// servers, [listed], names, unless the person said the server was set up again.
  Future<Uint8List?> identityKey(Uri server, Iterable<KlavidorServer> listed) async {
    final pinned = await opaque2ServerKey(server);
    if (pinned != null) return pinned;
    if (_section(await _read(keyKlavidorPins), 'setUpAgain')[server.origin] == true) return null;
    return listedIdentityKey(listed, server);
  }

  /// The server's `opaque2` identity key (2,624 bytes) the first verified sign-in saw, or null when none was seen.
  Future<Uint8List?> opaque2ServerKey(Uri server) async {
    final text = _section(await _read(keyKlavidorPins), 'opaque2Key')[server.origin];
    if (text is! String) return null;
    try {
      return b64urlDecode(text);
    } on FormatException {
      return null;
    }
  }

  /// Keeps [key] as the server's `opaque2` identity key. The first one stays: another is a changed identity, which a sign-in
  /// refuses, never a key to replace the pin with.
  Future<void> pinOpaque2ServerKey(Uri server, Uint8List key) => _change(keyKlavidorPins, (record) {
    final keys = _section(record, 'opaque2Key');
    if (keys.containsKey(server.origin)) return false;
    keys[server.origin] = b64urlEncode(key);
    record['opaque2Key'] = keys;
    return true;
  });

  /// The `sig2` identity key the vault's list of servers keeps for [server], which vouches for its `opaque2` key as the pin
  /// does, or null.
  static Uint8List? listedIdentityKey(Iterable<KlavidorServer> servers, Uri server) {
    for (final listed in servers) {
      final text = listed.identityKey;
      if (text == null || Uri.tryParse(listed.url)?.origin != server.origin) continue;
      try {
        final key = b64urlDecode(text);
        if (key.length == Sig2.publicKeyLength) return key;
      } on FormatException {
        continue;
      }
    }
    return null;
  }

  /// Both versions of the key held for the account, for the work that needs it (a password proof, the Emergency Sheet).
  Future<KmHeldSecretKey> held(Uri server, String userId) async =>
      KmHeldSecretKey(v1: await loadSecretKey(server, userId), v2: await loadSecretKeyV2(server, userId));

  KmSecretKeyV2? _v2(Object? text) {
    if (text is! String) return null;
    try {
      return KmSecretKeyV2.parse(text);
    } on Sk2Exception {
      return null;
    }
  }

  /// The id of the account that signs in with [email] here, or null when this phone keeps no key of it.
  Future<String?> accountIdFor(Uri server, String email) async =>
      switch (_section(await _read(keyKlavidorSecretKeys), 'ids')[_pinSlot(server, email)]) {
        final String id => id,
        _ => null,
      };

  Future<List<String>> _pendingTexts(Uri server, String email) async {
    final texts = _section(await _read(keyKlavidorSecretKeys), 'pending')[_pinSlot(server, email)];
    return texts is List ? texts.whereType<String>().toList() : const [];
  }

  /// The keys made for [email] that the server may or may not have taken, oldest first. A sign-in tries them.
  Future<List<KmSecretKeyV2>> pending(Uri server, String email) async => [
    for (final text in await _pendingTexts(server, email)) ?_v2(text),
  ];

  Future<void> _setByAddress(String section, Uri server, String email, Object? value) => _change(keyKlavidorSecretKeys, (record) {
    final slot = _pinSlot(server, email);
    final entries = _section(record, section)..remove(slot);
    if (value != null) entries[slot] = value;
    record[section] = entries;
    return true;
  });

  /// Changes the keys kept aside for [email] as [edit] makes them.
  Future<void> _changePending(Uri server, String email, List<String> Function(List<String> texts) edit) =>
      _change(keyKlavidorSecretKeys, (record) {
        final slot = _pinSlot(server, email);
        final entries = _section(record, 'pending');
        final texts = entries[slot];
        final left = edit(texts is List ? texts.whereType<String>().toList() : const []);
        entries.remove(slot);
        if (left.isNotEmpty) entries[slot] = left;
        record['pending'] = entries;
        return true;
      });

  /// Keeps [key] aside, beside any made before for this address.
  Future<void> savePending(Uri server, String email, KmSecretKeyV2 key) {
    final text = key.format();
    return _changePending(server, email, (texts) => texts.contains(text) ? texts : [...texts, text]);
  }

  /// Forgets the keys kept aside for [email], or [only] that one.
  Future<void> forgetPending(Uri server, String email, {KmSecretKeyV2? only}) {
    final text = only?.format();
    return _changePending(server, email, (texts) => text == null ? const [] : [...texts.where((kept) => kept != text)]);
  }

  /// Notes that [email] signs in to the account [userId] here, and keeps the keys given, the `KL2-` one with the account
  /// key version it belongs to. [keyVersion] is null when nothing showed it: a key that was there keeps its own. A
  /// [confirmed] `KL2-` key is the account's, so none is pending any more; one the person only typed confirms nothing.
  Future<void> keep(
    Uri server, {
    required String userId,
    required String email,
    KmSecretKey? v1,
    KmSecretKeyV2? v2,
    int? keyVersion,
    bool confirmed = true,
  }) async {
    await _setByAddress('ids', server, email, userId);
    if (v1 != null) await saveSecretKey(server, userId, v1);
    if (v2 != null) await saveSecretKeyV2(server, userId, v2);
    if (v1 == null && v2 == null) return;
    if (v2 != null && keyVersion != null) await saveSecretKeyKeyVersion(server, userId, keyVersion);
    await _setRemoved(server, userId, false);
    if (v2 != null && confirmed) await forgetPending(server, email);
  }

  /// Whether the person removed the account's key from this phone, which then doesn't take the server's copy by itself.
  Future<bool> removed(Uri server, String userId) async =>
      _section(await _read(keyKlavidorSecretKeys), 'removed')[_slot(server, userId)] == true;

  Future<void> _setRemoved(Uri server, String userId, bool removed) => _change(keyKlavidorSecretKeys, (record) {
    final slot = _slot(server, userId);
    final entries = _section(record, 'removed')..remove(slot);
    if (removed) entries[slot] = true;
    record['removed'] = entries;
    return true;
  });

  /// [email] is no longer the address of an account here (it moved to another one).
  Future<void> forgetAddress(Uri server, String email) async {
    await _setByAddress('ids', server, email, null);
    await forgetPending(server, email);
  }

  /// The account [userId] signs in with [to] now: the address names it, and what was kept aside for [from] goes along.
  Future<void> moveAddress(Uri server, {required String userId, required String from, required String to}) async {
    final aside = await pending(server, from);
    await forgetAddress(server, from);
    await _setByAddress('ids', server, to, userId);
    for (final key in aside) {
      await savePending(server, to, key);
      key.wipeKey();
    }
  }

  /// Forgets the account's keys on this phone, those still kept under an address it had before too; the pins stay.
  Future<void> forget(Uri server, {required String userId, required String email}) async {
    await _change(keyKlavidorSecretKeys, (record) {
      for (final name in const ['v1', 'v2', 'version', 'aside']) {
        record[name] = _section(record, name)..removeWhere((slot, _) => slot.endsWith('|$userId'));
      }
      // What was noted as brought from an older address holds keys of the account too
      record['carried'] = _section(record, 'carried')..removeWhere((note, _) => note.contains('|$userId|'));
      return true;
    });
    await _setRemoved(server, userId, true);
    await forgetAddress(server, email);
  }

  /// Brings under [server] what this phone keeps of the account under an address it had before, for an account whose server
  /// moved: the key with its version, the keys kept aside, and the pins of [email], which only go up. Nothing is taken from
  /// the old address, so what was there stays readable until the new one is. What waits on an answer, the keys kept aside and
  /// the pins of an address change, is brought once and noted: dropped at [server] since, it doesn't come back. Only for an
  /// address the person agreed to: the vault's own list of servers, [listed], names it. A listed address this phone keeps no
  /// key under, but pins of [email], has its pins brought along.
  Future<void> carry(Uri server, {required String userId, required String email, Iterable<KlavidorServer> listed = const []}) async {
    final mail = email.trim().toLowerCase();
    final slot = _slot(server, userId);
    final address = _pinSlot(server, email);
    final origins = <String>{};
    await _change(keyKlavidorSecretKeys, (record) {
      final keys = {
        for (final name in const ['v1', 'v2', 'version', 'removed', 'ids', 'pending', 'carried']) name: _section(record, name),
      };
      origins.addAll({
        for (final name in const ['v1', 'v2', 'removed'])
          for (final slot in keys[name]!.keys)
            if (slot.endsWith('|$userId')) slot.substring(0, slot.lastIndexOf('|')),
        for (final MapEntry(:key, :value) in keys['ids']!.entries)
          if (value == userId && key.endsWith('|$mail')) key.substring(0, key.lastIndexOf('|')),
      });
      origins.remove(server.origin);
      if (origins.isEmpty) return false;

      var changed = false;
      void put(String name, String slot, Object value) {
        if (jsonEncode(keys[name]![slot]) == jsonEncode(value)) return;
        keys[name]![slot] = value;
        changed = true;
      }

      if (keys['removed']![slot] != true) {
        // The newest of the account's keys wins; a key kept without a version counts as older than any
        int versionAt(String at) => switch (keys['version']!['$at|$userId']) {
          final int version => version,
          _ => 0,
        };
        var newest = keys['v2']![slot] == null ? -1 : versionAt(server.origin);
        String? from;
        for (final origin in origins) {
          if (keys['v2']!['$origin|$userId'] != null && versionAt(origin) > newest) {
            newest = versionAt(origin);
            from = origin;
          }
        }
        if (from != null) {
          put('v2', slot, keys['v2']!['$from|$userId']!);
          if (keys['version']!['$from|$userId'] case final Object version) {
            put('version', slot, version);
          } else if (keys['version']!.remove(slot) != null) {
            changed = true;
          }
        }
        for (final origin in origins) {
          if (keys['v1']![slot] == null) {
            if (keys['v1']!['$origin|$userId'] case final Object key) put('v1', slot, key);
          }
          final note = '$slot|$origin';
          if (keys['pending']!['$origin|$mail'] case final List<Object?> aside) {
            final taken = keys['carried']![note];
            final fresh = [
              for (final text in aside)
                if (taken is! List || !taken.contains(text)) text,
            ];
            if (fresh.isNotEmpty) {
              final here = keys['pending']![address];
              put('pending', address, <Object?>{if (here is List<Object?>) ...here, ...fresh}.toList());
            }
            put('carried', note, aside);
          } else if (keys['carried']!.remove(note) != null) {
            changed = true;
          }
        }
        // Removed from the phone under the old address: the server's copy isn't taken back by itself at the new one either
        if (keys['v1']![slot] == null && keys['v2']![slot] == null && origins.any((at) => keys['removed']!['$at|$userId'] == true)) {
          put('removed', slot, true);
        }
      }
      // The address names the account here only where it did before
      if (keys['ids']![address] == null && origins.any((at) => keys['ids']!['$at|$mail'] == userId)) put('ids', address, userId);
      if (changed) record.addAll(keys);
      return changed;
    });

    final pinned = {...origins, for (final other in listed) ?Uri.tryParse(other.url)?.origin}..remove(server.origin);
    if (pinned.isEmpty) return;
    await _change(keyKlavidorPins, (pins) {
      var changed = false;
      final carried = _section(pins, 'carried');
      for (final name in const ['secretKey', 'auth', 'secretKeyChange', 'authChange']) {
        final section = _section(pins, name);
        for (final origin in pinned) {
          final old = section['$origin|$mail'];
          if (name.endsWith('Change')) {
            final note = '$slot|$origin|$name';
            if (old == null) {
              if (carried.remove(note) != null) changed = true;
              continue;
            }
            if (carried[note] == old) continue;
            carried[note] = old;
            changed = true;
          }
          final here = section[address];
          if (old is int && (here is! int || old > here)) {
            section[address] = old;
            changed = true;
          }
        }
        pins[name] = section;
      }
      pins['carried'] = carried;
      return changed;
    });
  }

  /// Forgets every Secret Key, as "Turn off" does; the pins stay.
  void clearKeys() => unawaited(kmInTurn(() async => values.remove(keyKlavidorSecretKeys)));
}
