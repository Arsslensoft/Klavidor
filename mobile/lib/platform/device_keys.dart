import 'dart:io' show Platform;

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../crypto/account/encoding.dart';
import '../features/sync/klavidor/km_device_key.dart';
import '../features/sync/klavidor/km_trust.dart' show KmKeyWrapper, KmTrustCancelled, KmTrustUnavailable, kmTrustTags;

/// Why the phone's hardware key didn't give or keep what was asked of it.
enum DeviceKeyProblem {
  /// The phone has no hardware key to hold it (a simulator, some older phones), or a build without
  /// the native side. The software key takes its place and the sheet says so.
  unavailable,

  /// There is no key under that tag: it was never made, or the phone lost it.
  missing,

  /// The Keychain or the Keystore failed.
  failed,

  /// The person didn't confirm it's them, or there was no screen to ask on.
  cancelled,
}

/// The hardware key didn't do what was asked.
class DeviceKeyError implements Exception {
  const DeviceKeyError(this.problem, [this.message]);

  final DeviceKeyProblem problem;
  final String? message;

  @override
  String toString() => 'DeviceKeyError(${problem.name}${message != null ? ': $message' : ''})';
}

/// What a key is for: a P-256 key that signs DPoP proofs, or a key that wraps the trusted-device key
/// (`crypto/account/trusted_device.dart`'s K_td). The same tag may not hold both.
enum DeviceKeyUse { signing, wrapping }

/// A key the phone's hardware made: its public point when it has one, and where it lives.
class DeviceKeyInfo {
  const DeviceKeyInfo({required this.protection, this.point, this.madeAt});

  /// One of [DeviceKeyProtection].
  final String protection;

  /// The public point, 65 bytes (0x04, x, y), of a signing key; null for a wrapping key.
  final Uint8List? point;

  /// When a `trust3.` key was made; null for every other key, or when the phone doesn't say.
  final DateTime? madeAt;
}

/// The phone's side of the device keys the Klavidor Server session uses: a Secure Enclave P-256 key on
/// iOS (`ios/Runner/DeviceKeyChannel.swift`, this device only) and an Android Keystore key
/// (`android/.../devicekeys/DeviceKeyChannel.kt`, in StrongBox where the phone has one). The private half
/// never leaves the hardware. A signing key asks for nothing, so a sync needs no prompt; a wrapping key of
/// a trusted phone (a `trust2.` or `trust3.` tag, `km_trust.dart`) unwraps only once the person has confirmed
/// it's them on an unlocked phone. On iOS a `trust3.` key's wrap also needs a secret kept in the Keychain.
/// Keys are tagged by vault and account, so vaults stay apart.
abstract interface class DeviceKeys {
  /// Whether the phone has a hardware key to hold these.
  Future<bool> hardware();

  /// Makes the key for [tag], replacing any earlier one. Throws a [DeviceKeyError]; `unavailable`
  /// when the phone has no hardware key.
  Future<DeviceKeyInfo> create(String tag, DeviceKeyUse use);

  /// The key under [tag], or null when there is none.
  Future<DeviceKeyInfo?> info(String tag);

  /// Whether the key under [tag] is there and can still be used, asked of the hardware with no prompt. A key that asks
  /// for the person dies with the phone's screen lock, though its name may stay. With [wrapped], what [wrap] returned for
  /// a copy, also false when the phone knows a `trust3.` key sealed another one; only the iPhone keeps that.
  Future<bool> usable(String tag, {Uint8List? wrapped});

  /// An ECDSA P-256 signature over SHA-256 of [message] by the signing key under [tag], DER encoded.
  Future<Uint8List> sign(String tag, Uint8List message);

  /// Wraps [key] under the wrapping key under [tag]: ECIES on iOS, AES-256-GCM on Android. Only this
  /// phone's hardware opens it again.
  Future<Uint8List> wrap(String tag, Uint8List key);

  /// Opens what [wrap] returned. A key that asks for the person shows the system's prompt, with [reason].
  Future<Uint8List> unwrap(String tag, Uint8List wrapped, {String? reason});

  /// Deletes the key under [tag], if there is one.
  Future<void> delete(String tag);

  /// Deletes every Klavidor device key held in the phone's hardware.
  Future<void> deleteAll();
}

/// A second device key the phone's hardware made: what the session keeps to find it, and its public half.
class SecondKeyInfo {
  const SecondKeyInfo({required this.entry, required this.publicKey});

  /// `{protection, tag}`, and on iOS the `blob` only this phone's Secure Enclave opens (base64url).
  final Map<String, Object?> entry;

  /// The ML-DSA-87 public key, 2592 bytes.
  final Uint8List publicKey;
}

/// The hardware side of the second device key, ML-DSA-87 (`second_device_key.dart`): the Secure Enclave from iOS 26, and
/// from Android 17 a Keystore that keeps it in secure hardware. A Keystore entry goes by [DeviceKeys.delete].
abstract interface class SecondDeviceKeys {
  /// Makes the key for [tag], replacing any earlier one. Throws a [DeviceKeyError]; `unavailable` where the phone's
  /// hardware can't hold one.
  Future<SecondKeyInfo> createSecond(String tag);

  /// The public half of the key [entry] names, or null when there is none.
  Future<Uint8List?> secondPublicKey(Map<String, Object?> entry);

  /// A pure ML-DSA-87 signature of [message], with an empty context.
  Future<Uint8List> secondSign(Map<String, Object?> entry, Uint8List message);
}

/// [DeviceKeys] over the app's method channel. A build without the native side, such as the tests', has
/// no hardware key.
class ChannelDeviceKeys implements DeviceKeys, SecondDeviceKeys {
  const ChannelDeviceKeys();

  static const _channel = MethodChannel('com.klavidor.app/device_keys');

  @override
  Future<bool> hardware() async {
    try {
      return await _channel.invokeMethod<bool>('hardware') ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<DeviceKeyInfo> create(String tag, DeviceKeyUse use) async {
    final answer = await _call<Map<Object?, Object?>>('create', {'tag': tag, 'use': use.name});
    final info = _info(answer);
    if (info == null) throw const DeviceKeyError(DeviceKeyProblem.failed, 'The phone gave back no key.');
    return info;
  }

  @override
  Future<DeviceKeyInfo?> info(String tag) async => _info(await _call<Map<Object?, Object?>>('info', {'tag': tag}));

  @override
  Future<bool> usable(String tag, {Uint8List? wrapped}) async => await _call<bool>('usable', {'tag': tag, 'data': ?wrapped}) ?? false;

  @override
  Future<Uint8List> sign(String tag, Uint8List message) async {
    final signature = await _call<Uint8List>('sign', {'tag': tag, 'message': message});
    if (signature == null || signature.isEmpty) throw const DeviceKeyError(DeviceKeyProblem.failed, 'The phone gave back no signature.');
    return signature;
  }

  @override
  Future<Uint8List> wrap(String tag, Uint8List key) async {
    final wrapped = await _call<Uint8List>('wrap', {'tag': tag, 'data': key});
    if (wrapped == null || wrapped.isEmpty) throw const DeviceKeyError(DeviceKeyProblem.failed, 'The phone wrapped nothing.');
    return wrapped;
  }

  @override
  Future<Uint8List> unwrap(String tag, Uint8List wrapped, {String? reason}) async {
    final key = await _call<Uint8List>('unwrap', {'tag': tag, 'data': wrapped, 'reason': ?reason});
    if (key == null) throw const DeviceKeyError(DeviceKeyProblem.failed, 'The phone gave back no key.');
    return key;
  }

  @override
  Future<void> delete(String tag) async {
    try {
      await _channel.invokeMethod<void>('delete', {'tag': tag});
    } on MissingPluginException {
      // No native side: no key to delete.
    } on PlatformException catch (e) {
      throw _error(e);
    }
  }

  @override
  Future<void> deleteAll() async {
    try {
      await _channel.invokeMethod<void>('deleteAll');
    } on MissingPluginException {
      // No native side: no keys to delete.
    } on PlatformException catch (e) {
      throw _error(e);
    }
  }

  @override
  Future<SecondKeyInfo> createSecond(String tag) async {
    final answer = await _call<Map<Object?, Object?>>('createSecond', {'tag': tag});
    final protection = answer?['protection'];
    final publicKey = answer?['publicKey'];
    final blob = answer?['blob'];
    if (protection is! String || publicKey is! Uint8List) {
      throw const DeviceKeyError(DeviceKeyProblem.failed, 'The phone gave back no key.');
    }
    return SecondKeyInfo(
      entry: {'protection': protection, 'tag': tag, if (blob is Uint8List) 'blob': b64urlEncode(blob)},
      publicKey: publicKey,
    );
  }

  @override
  Future<Uint8List?> secondPublicKey(Map<String, Object?> entry) async => await _call<Uint8List>('secondInfo', _second(entry));

  @override
  Future<Uint8List> secondSign(Map<String, Object?> entry, Uint8List message) async {
    final signature = await _call<Uint8List>('secondSign', {..._second(entry), 'message': message});
    if (signature == null || signature.isEmpty) throw const DeviceKeyError(DeviceKeyProblem.failed, 'The phone gave back no signature.');
    return signature;
  }

  /// What the native side takes to find a second key again.
  Map<String, Object?> _second(Map<String, Object?> entry) {
    final tag = entry['tag'];
    final blob = entry['blob'];
    if (tag is! String) throw const DeviceKeyError(DeviceKeyProblem.missing);
    try {
      return {'tag': tag, if (blob is String) 'blob': b64urlDecode(blob)};
    } on MalformedException {
      throw const DeviceKeyError(DeviceKeyProblem.missing);
    }
  }

  DeviceKeyInfo? _info(Map<Object?, Object?>? answer) {
    if (answer == null) return null;
    final protection = answer['protection'];
    if (protection is! String) return null;
    final point = answer['point'];
    final madeAt = answer['madeAt'];
    return DeviceKeyInfo(
      protection: protection,
      point: point is Uint8List && point.isNotEmpty ? point : null,
      madeAt: madeAt is int ? DateTime.fromMillisecondsSinceEpoch(madeAt) : null,
    );
  }

  Future<T?> _call<T>(String method, Map<String, Object?> arguments) async {
    try {
      return await _channel.invokeMethod<T>(method, arguments);
    } on MissingPluginException {
      throw const DeviceKeyError(DeviceKeyProblem.unavailable);
    } on PlatformException catch (e) {
      throw _error(e);
    }
  }

  DeviceKeyError _error(PlatformException e) => switch (e.code) {
    'unavailable' => DeviceKeyError(DeviceKeyProblem.unavailable, e.message),
    'missing' => DeviceKeyError(DeviceKeyProblem.missing, e.message),
    'cancelled' => DeviceKeyError(DeviceKeyProblem.cancelled, e.message),
    _ => DeviceKeyError(DeviceKeyProblem.failed, e.message),
  };
}

/// The phone's hardware keys for Klavidor Server; tests put a fake in its place.
final deviceKeysProvider = Provider<DeviceKeys>((ref) => const ChannelDeviceKeys());

/// A signing key in the phone's hardware, as a [DeviceKey] that signs DPoP proofs: the private half stays
/// there, and each signature is DER from the hardware, made the 64 raw bytes a JWS carries.
class HardwareDeviceKey implements DeviceKey {
  HardwareDeviceKey(this._keys, this.tag, DeviceKeyInfo info)
    : protection = info.protection,
      publicJwk = p256Jwk(info.point ?? (throw ArgumentError('a signing key has a public point')));

  final DeviceKeys _keys;

  /// The tag the hardware keeps the key under.
  final String tag;

  @override
  final String protection;

  @override
  final Map<String, String> publicJwk;

  @override
  Future<Uint8List> sign(Uint8List message) async => derToRawEs256(await _keys.sign(tag, message));
}

/// A device key and how it is kept.
class DeviceKeyChoice {
  const DeviceKeyChoice(this.key, this.reference);

  final DeviceKey key;

  /// What the sealed session keeps to find the key again: `{protection, tag}` for a hardware key, and for
  /// the software key, which is sealed in the vault with the session, `{protection: software, scalar}`.
  final Map<String, Object?> reference;

  /// Whether the phone has no hardware key and a software one signs instead: the sign-in sheet says so
  /// (`klavidor.deviceKey.software`), as a token bound to it is only as safe as the vault is.
  bool get software => key.protection == DeviceKeyProtection.software;
}

/// Makes the device key for [tag]: in the phone's hardware when it has any, else a software P-256 key
/// (owner decision 6). Any other failure of the hardware is rethrown, not hidden by a weaker key.
Future<DeviceKeyChoice> createDeviceKey(DeviceKeys keys, String tag) async {
  try {
    final info = await keys.create(tag, DeviceKeyUse.signing);
    return DeviceKeyChoice(HardwareDeviceKey(keys, tag, info), {'protection': info.protection, 'tag': tag});
  } on DeviceKeyError catch (e) {
    if (e.problem != DeviceKeyProblem.unavailable) rethrow;
    final key = SoftwareDeviceKey.generate();
    return DeviceKeyChoice(key, {'protection': DeviceKeyProtection.software, 'scalar': b64urlEncode(key.scalar)});
  }
}

/// The device key a session's [reference] names, or null when there is none to find: no reference, a key
/// the phone lost, or a reference this version can't read.
Future<DeviceKeyChoice?> openDeviceKey(DeviceKeys keys, Map<String, Object?>? reference) async {
  if (reference == null) return null;
  if (reference['protection'] == DeviceKeyProtection.software) {
    final scalar = reference['scalar'];
    if (scalar is! String) return null;
    try {
      return DeviceKeyChoice(SoftwareDeviceKey.fromScalar(b64urlDecode(scalar)), reference);
    } on Object {
      return null;
    }
  }
  final tag = reference['tag'];
  if (tag is! String) return null;
  final info = await keys.info(tag);
  if (info == null || info.point == null) return null;
  return DeviceKeyChoice(HardwareDeviceKey(keys, tag, info), reference);
}

/// Whether this phone still has a key for the trust [tag] names ([kmTrustTags]) that can be used: with none, the copy
/// of the account key the server keeps for it opens nowhere. With a dead key beside a working one the answer is no too:
/// only opening the copy would say which of the two it is under, so the trust is made again.
Future<bool> kmTrustKeyUsable(DeviceKeys keys, String tag) async {
  var works = false;
  for (final candidate in kmTrustTags(tag)) {
    if (await keys.usable(candidate)) {
      works = true;
    } else if (await keys.info(candidate) != null) {
      return false;
    }
  }
  return works;
}

/// [DeviceKeys] as the hardware side of "Trust this phone" (`km_trust.dart`): a wrapping key per tag.
class DeviceKeysWrapper implements KmKeyWrapper {
  DeviceKeysWrapper(this._keys, {required this.protection, this.reason, this.hold});

  /// The wrapper for the phone this runs on: the Secure Enclave on iOS, the Keystore on Android.
  factory DeviceKeysWrapper.forPlatform(
    DeviceKeys keys, {
    String Function()? reason,
    Future<Uint8List> Function(Future<Uint8List> Function())? hold,
  }) => DeviceKeysWrapper(
    keys,
    protection: Platform.isIOS ? DeviceKeyProtection.secureEnclave : DeviceKeyProtection.keystore,
    reason: reason,
    hold: hold,
  );

  final DeviceKeys _keys;

  /// What the system's prompt says when a key asks for the person.
  final String Function()? reason;

  /// Keeps the vault open while that prompt covers the app.
  final Future<Uint8List> Function(Future<Uint8List> Function())? hold;

  @override
  final String protection;

  /// The iPhone makes `trust3.` keys. The Keystore doesn't yet: phones there keep making and using `trust2.` ones.
  @override
  bool get makesTrust3 => protection == DeviceKeyProtection.secureEnclave;

  @override
  Future<Uint8List> createAndWrap(String tag, Uint8List key) async {
    // The phone's side refuses it too
    if (!makesTrust3 && tag.startsWith('trust3.')) throw const KmTrustUnavailable();
    try {
      await _keys.create(tag, DeviceKeyUse.wrapping);
    } on DeviceKeyError catch (e) {
      if (e.problem == DeviceKeyProblem.unavailable) throw const KmTrustUnavailable();
      rethrow;
    }
    return _keys.wrap(tag, key);
  }

  @override
  Future<bool> exists(String tag) async => await _keys.info(tag) != null;

  @override
  Future<bool> usable(String tag, {Uint8List? wrapped}) => _keys.usable(tag, wrapped: wrapped);

  @override
  Future<DateTime?> madeAt(String tag) async => (await _keys.info(tag))?.madeAt;

  @override
  Future<Uint8List> unwrap(String tag, Uint8List wrapped) async {
    Future<Uint8List> open() => _keys.unwrap(tag, wrapped, reason: reason?.call());
    try {
      return await (hold == null ? open() : hold!(open));
    } on DeviceKeyError catch (e) {
      if (e.problem == DeviceKeyProblem.cancelled) throw const KmTrustCancelled();
      rethrow;
    }
  }

  @override
  Future<void> delete(String tag) => _keys.delete(tag);
}
