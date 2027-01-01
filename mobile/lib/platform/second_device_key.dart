/// Where the phone keeps the second device key (ML-DSA-87, core's `km_device_proof.dart`): in the Secure Enclave from
/// iOS 26, in the Keystore from Android 17 where that is secure hardware ([SecondDeviceKeys]), and on every other phone
/// as a seed sealed in the vault with the session, signed with by the native library.
///
/// Either way it is named by the session's key reference, under `second`, beside the P-256 key it belongs to, and saved
/// with the session. A key that is there stays where it is until a sign-in makes both keys anew.
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:klavidor_core/crypto/ml_dsa_provider.dart';

import '../crypto/account/encoding.dart';
import '../crypto/bytes.dart' show randomBytes;
import '../features/sync/klavidor/km_device_key.dart';
import '../features/sync/klavidor/km_device_proof.dart';
import '../features/sync/klavidor/km_host.dart' show KmFlushedValues, KmVaultValues;
import '../features/sync/klavidor/km_session.dart' show keyKlavidorSession;
import 'device_keys.dart';

/// The member of a session's key reference that names the second key.
const kmSecondKeyEntry = 'second';

const _dpopTag = 'dpop.';

/// The tag of the second key that goes with the DPoP key of the vault [vaultId] (`dpop.<vault>`).
String kmSecondKeyTag(String vaultId) => 'dpop2.$vaultId';

/// The second key of the DPoP key [reference] names.
class PhoneSecondKeyStore implements KmSecondKeyStore {
  PhoneSecondKeyStore(this.keys, this.reference, {this.values, this.load});

  final DeviceKeys keys;

  /// The session's key reference, or the one the sign-in under way will save.
  final Map<String, Object?> reference;

  /// The vault's values, for a session that is stored already; null for a sign-in, whose session is saved with
  /// [reference] once the server answers.
  final KmVaultValues? values;

  /// How the stored session is read, where [KmVaultValues.load] would wait for another renewal.
  final Future<Object?> Function(String key)? load;

  /// One key at a time is looked up or made, whoever asks.
  static Future<void>? _turn;

  static Future<T> _inTurn<T>(Future<T> Function() action) async {
    while (_turn != null) {
      await _turn;
    }
    final done = Completer<void>();
    _turn = done.future;
    try {
      return await action();
    } finally {
      _turn = null;
      done.complete();
    }
  }

  @override
  Future<KmPqDeviceKey?> read() => _inTurn(() async {
    final entry = await _entry();
    return entry == null ? null : _open(entry);
  });

  @override
  Future<KmPqDeviceKey?> readOrMake() => _inTurn(() async {
    final entry = await _entry();
    if (entry != null) return _open(entry);
    final made = await _make();
    // A key that can't be saved is not used
    if (!await _save(made.entry)) {
      if (made.key case final KmSoftwarePqDeviceKey key) key.wipe();
      return null;
    }
    reference[kmSecondKeyEntry] = made.entry;
    return made.key;
  });

  /// What names the key: in the reference at hand, else what another connection has saved since.
  Future<Object?> _entry() async {
    final held = reference[kmSecondKeyEntry];
    if (held != null || values == null) return held;
    final entry = (await _stored())?.deviceKey[kmSecondKeyEntry];
    // Who saved it may not have seen it reach the disk yet, and nothing is sent of a key that isn't kept
    if (entry != null) await _flush();
    return entry;
  }

  Future<void> _flush() async {
    final values = this.values;
    if (values is KmFlushedValues) await values.flush();
  }

  /// The stored session and its key reference, when they are of this DPoP key.
  Future<({Map<String, Object?> session, Map<String, Object?> deviceKey})?> _stored() async {
    final session = await (load ?? values!.load)(keyKlavidorSession);
    if (session is! Map<String, Object?>) return null;
    final deviceKey = session['deviceKey'];
    if (deviceKey is! Map<String, Object?> || deviceKey['tag'] != reference['tag'] || deviceKey['scalar'] != reference['scalar']) {
      return null;
    }
    return (session: session, deviceKey: deviceKey);
  }

  Future<bool> _save(Map<String, Object?> entry) async {
    final values = this.values;
    if (values == null) return true;
    final stored = await _stored();
    if (stored == null) return false;
    await values.save(keyKlavidorSession, {
      ...stored.session,
      'deviceKey': {...stored.deviceKey, kmSecondKeyEntry: entry},
    });
    await _flush();
    return true;
  }

  Future<({KmPqDeviceKey key, Map<String, Object?> entry})> _make() async {
    final Object hardware = keys;
    final dpop = reference['tag'];
    if (hardware is SecondDeviceKeys && dpop is String && dpop.startsWith(_dpopTag)) {
      final tag = kmSecondKeyTag(dpop.substring(_dpopTag.length));
      try {
        final made = await hardware.createSecond(tag);
        final key = _HardwarePqDeviceKey(hardware, made.entry, made.publicKey);
        if (await _signsRight(key)) return (key: key, entry: made.entry);
        await _discard(tag);
      } on DeviceKeyError catch (e) {
        if (e.problem != DeviceKeyProblem.unavailable) rethrow;
      }
    }
    final seed = KmSoftwarePqDeviceKey.newSeed();
    return (
      key: KmSoftwarePqDeviceKey(seed),
      entry: <String, Object?>{'protection': DeviceKeyProtection.software, 'seed': b64urlEncode(seed)},
    );
  }

  /// Whether [key] signs as its public half says. The server would refuse every request of a phone whose chip signs
  /// wrongly, so such a key is never kept, saved or sent.
  static Future<bool> _signsRight(KmPqDeviceKey key) async {
    final message = randomBytes(88);
    try {
      return mlDsa.verify(MlDsaLevel.l87, await key.publicKey(), message, await key.sign(message));
    } catch (_) {
      return false;
    }
  }

  Future<void> _discard(String tag) async {
    try {
      await keys.delete(tag);
    } on DeviceKeyError {
      // It stays in the chip, named by nothing; the next one made under this tag replaces it
    }
  }

  /// The key [entry] names; null when it is gone for good, or is of a kind this version doesn't know.
  Future<KmPqDeviceKey?> _open(Object entry) async {
    if (entry is! Map<String, Object?>) return null;
    final protection = entry['protection'];
    if (protection == DeviceKeyProtection.software) {
      final seed = entry['seed'];
      if (seed is! String) return null;
      try {
        return KmSoftwarePqDeviceKey(b64urlDecode(seed));
      } on MalformedException {
        return null;
      }
    }
    final Object hardware = keys;
    if (hardware is! SecondDeviceKeys) return null;
    try {
      final publicKey = await hardware.secondPublicKey(entry);
      return publicKey == null ? null : _HardwarePqDeviceKey(hardware, entry, publicKey);
    } on DeviceKeyError catch (e) {
      if (e.problem == DeviceKeyProblem.missing || e.problem == DeviceKeyProblem.unavailable) return null;
      throw KmSecondKeyBusy(e.message);
    }
  }
}

class _HardwarePqDeviceKey implements KmPqDeviceKey {
  _HardwarePqDeviceKey(this._keys, this._entry, this._publicKey);

  final SecondDeviceKeys _keys;
  final Map<String, Object?> _entry;
  final Uint8List _publicKey;

  @override
  String get protection => '${_entry['protection']}';

  @override
  Future<Uint8List> publicKey() async => _publicKey;

  @override
  Future<Uint8List> sign(Uint8List message) async {
    try {
      return await _keys.secondSign(_entry, message);
    } on DeviceKeyError catch (e) {
      if (e.problem == DeviceKeyProblem.missing) throw KmSecondKeyGone(e.message);
      throw KmSecondKeyBusy(e.message);
    }
  }
}
