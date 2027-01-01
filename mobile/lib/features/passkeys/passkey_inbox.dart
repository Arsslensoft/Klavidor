/// The inbox a passkey made while the vault is locked waits in.
///
/// The passkey provider can't open the vault, so it seals each new passkey
/// to the vault's *inbox key*, a P-256 key pair whose private half is in
/// the vault (`backmycodes_passkey_inbox`) and whose public half the app
/// hands the phone with the autofill copy, and to the phone's *binder key*,
/// which stays in its hardware or Keychain ([SealBinder]). One inbox file per
/// passkey:
///
/// ```text
/// {"v": 2, "bid": base64(8 bytes, which binder key),
///  "epk": base64(ephemeral public point, 65 bytes),
///  "nonce": base64(12 bytes), "ct": base64(AES-256-GCM ciphertext || tag)}
/// binder = HMAC-SHA-256(binder key, "kemlock-seal-binder-v1" || epk)
/// key = HKDF-SHA-256(ikm = ECDH(ephemeral, inbox key) || binder, 32 bytes each,
///                    salt = epk || inbox public point,
///                    info = "kemlock-passkey-inbox-v2", 32 bytes)
/// plaintext = the passkey record's JSON, see [InboxRecord]
/// ```
///
/// A version 1 file, from before the binder, has no `bid`, takes the ECDH
/// secret alone and the info "kemlock-passkey-inbox-v1"; it is still opened.
///
/// The app opens the files when the vault is next open, adds the passkeys
/// and only then asks the phone to delete them. Swift and Kotlin seal the
/// same way; the fixtures in test/fixtures/passkeys pin it.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../../crypto/aes_gcm.dart';
import '../../crypto/bytes.dart';
import '../../crypto/p256.dart';
import '../../models/passkey.dart';

/// The HKDF info of an inbox file's key.
const inboxInfo = 'kemlock-passkey-inbox-v1';

/// The version of an inbox file sealed to the inbox key alone, as earlier versions wrote them.
const inboxVersion = 1;

/// The version of an inbox file that takes the phone's binder key too.
const boundInboxVersion = 2;

/// The HKDF info of a bound inbox file's key.
const boundInboxInfo = 'kemlock-passkey-inbox-v2';

/// The phone's part of the key of a bound inbox file: which binder key it holds, and HMAC-SHA-256 under it of the file's
/// ephemeral point. Only the phone that wrote the file holds that key.
typedef SealBinder = ({Uint8List id, Uint8List binder});

/// A passkey as the provider seals it: what the site registered, and its key.
class InboxRecord {
  const InboxRecord({
    required this.credentialId,
    required this.rpId,
    this.rpName,
    required this.userHandle,
    required this.userName,
    this.userDisplayName,
    required this.privateKey,
    this.algorithm = coseEs256,
    required this.createdAt,
  });

  factory InboxRecord.fromJson(Map<String, Object?> json) {
    String text(String key) =>
        json[key] is String && (json[key]! as String).isNotEmpty ? json[key]! as String : throw FormatException('no $key');
    String? optional(String key) => json[key] is String && (json[key]! as String).isNotEmpty ? json[key]! as String : null;
    return InboxRecord(
      credentialId: text('credentialId'),
      rpId: text('rpId'),
      rpName: optional('rpName'),
      userHandle: text('userHandle'),
      userName: json['userName'] is String ? json['userName']! as String : '',
      userDisplayName: optional('userDisplayName'),
      privateKey: text('privateKey'),
      algorithm: (json['algorithm'] as num?)?.toInt() ?? coseEs256,
      createdAt: (json['createdAt'] as num?)?.toInt() ?? 0,
    );
  }

  /// base64url, no padding.
  final String credentialId;
  final String rpId;
  final String? rpName;

  /// base64url, no padding.
  final String userHandle;
  final String userName;
  final String? userDisplayName;

  /// PKCS#8 DER, base64.
  final String privateKey;

  /// The key's COSE algorithm. A record without the member is ES256, as every record before it, and an ES256 record is written
  /// without it.
  final int algorithm;

  /// Epoch ms the passkey was made.
  final int createdAt;

  Map<String, Object?> toJson() => {
    'credentialId': credentialId,
    'rpId': rpId,
    'rpName': ?rpName,
    'userHandle': userHandle,
    'userName': userName,
    'userDisplayName': ?userDisplayName,
    'privateKey': privateKey,
    if (algorithm != coseEs256) 'algorithm': algorithm,
    'createdAt': createdAt,
  };

  /// The passkey the vault keeps, under the new [id].
  Passkey toPasskey(String id) => Passkey(
    id: id,
    credentialId: credentialId,
    rpId: rpId,
    rpName: rpName,
    userHandle: userHandle,
    userName: userName,
    userDisplayName: userDisplayName,
    privateKey: privateKey,
    algorithm: algorithm,
    addedAt: createdAt,
  );
}

/// The ephemeral point and the binder key a bound inbox [file], of any kind, names; null for a version 1 file or
/// anything else.
({Uint8List epk, Uint8List bid})? boundInboxFile(String file) {
  try {
    if (jsonDecode(file) case {'v': boundInboxVersion, 'epk': final String epk, 'bid': final String bid}) {
      return (epk: unb64(epk), bid: unb64(bid));
    }
  } catch (_) {
    // Not an inbox file
  }
  return null;
}

/// An inbox file that doesn't open with the inbox key, or holds no record.
class InboxFileError implements Exception {
  const InboxFileError(this.reason);

  final String reason;

  @override
  String toString() => 'InboxFileError: $reason';
}

/// HKDF-SHA-256 (RFC 5869) of [ikm], 32 bytes.
Uint8List hkdfSha256(Uint8List ikm, {required Uint8List salt, required Uint8List info, int length = 32}) {
  final prk = Hmac(sha256, salt).convert(ikm).bytes;
  final out = BytesBuilder(copy: false);
  var block = <int>[];
  for (var i = 1; out.length < length; i++) {
    block = Hmac(sha256, prk).convert([...block, ...info, i]).bytes;
    out.add(block);
  }
  return Uint8List.sublistView(out.takeBytes(), 0, length);
}

/// The AES key of a bound file, from the ECDH [shared] secret and the phone's [binder].
Uint8List _boundKey(Uint8List shared, Uint8List binder, {required Uint8List salt, required String info}) {
  // Both 32 bytes, so where one ends and the other starts is fixed
  if (shared.length != 32 || binder.length != 32) throw const InboxFileError('not 32 bytes each');
  return hkdfSha256(Uint8List.fromList([...shared, ...binder]), salt: salt, info: utf8.encode(info));
}

/// The AES key of the inbox file [json] for the [inbox] key: from the inbox key alone under [info] for version 1, and
/// with the phone's [binder] too under [boundInfo] for version 2.
Uint8List inboxFileKey(
  Map<String, Object?> json,
  P256KeyPair inbox,
  SealBinder? binder, {
  required String info,
  required String boundInfo,
}) {
  final epk = unb64(json['epk']! as String);
  final shared = p256SharedSecret(inbox.d, epk);
  final salt = Uint8List.fromList([...epk, ...inbox.point]);
  if (json['v'] == inboxVersion) return hkdfSha256(shared, salt: salt, info: utf8.encode(info));
  if (binder == null) throw const InboxFileError('needs the phone’s binder');
  return _boundKey(shared, binder.binder, salt: salt, info: boundInfo);
}

/// [plain] as an inbox file of [kind] for the inbox key whose public point is [recipient]: bound, with what [bind]
/// gives for the ephemeral point, as the phones write them; of version 1 without. The app only opens: tests seal.
Future<String> sealInboxFile(
  Map<String, Object?> plain,
  Uint8List recipient, {
  String? kind,
  required String info,
  required String boundInfo,
  P256KeyPair? ephemeral,
  Uint8List? nonce,
  SealBinder Function(Uint8List epk)? bind,
}) async {
  final eph = ephemeral ?? newP256KeyPair();
  final shared = p256SharedSecret(eph.d, recipient);
  final salt = Uint8List.fromList([...eph.point, ...recipient]);
  final binder = bind?.call(eph.point);
  final key = binder == null
      ? hkdfSha256(shared, salt: salt, info: utf8.encode(info))
      : _boundKey(shared, binder.binder, salt: salt, info: boundInfo);
  final sealed = await aesGcmEncrypt(key, utf8.encode(jsonEncode(plain)), nonce: nonce);
  return jsonEncode({
    'v': binder == null ? inboxVersion : boundInboxVersion,
    'kind': ?kind,
    if (binder != null) 'bid': b64(binder.id),
    'epk': b64(eph.point),
    'nonce': b64(sealed.nonce),
    'ct': b64(sealed.ct),
  });
}

/// [record] sealed to the inbox key whose public point is [recipient] ([sealInboxFile]). The
/// [ephemeral] key and [nonce] are fresh unless given, as the fixtures do.
Future<String> sealInboxRecord(
  InboxRecord record,
  Uint8List recipient, {
  P256KeyPair? ephemeral,
  Uint8List? nonce,
  SealBinder Function(Uint8List epk)? bind,
}) => sealInboxFile(record.toJson(), recipient, info: inboxInfo, boundInfo: boundInboxInfo, ephemeral: ephemeral, nonce: nonce, bind: bind);

/// Opens an inbox [file] with the [inbox] key, and the phone's [binder] for a
/// bound one. Throws [InboxFileError] for one that isn't an inbox file of a
/// known version, doesn't open, or holds no passkey record.
Future<InboxRecord> openInboxRecord(String file, P256KeyPair inbox, {SealBinder? binder}) async {
  final Map<String, Object?> json;
  try {
    json = jsonDecode(file) as Map<String, Object?>;
  } catch (_) {
    throw const InboxFileError('not JSON');
  }
  if (json['v'] != inboxVersion && json['v'] != boundInboxVersion) throw const InboxFileError('another version');
  try {
    final key = inboxFileKey(json, inbox, binder, info: inboxInfo, boundInfo: boundInboxInfo);
    final plain = await aesGcmDecrypt(key, unb64(json['nonce']! as String), unb64(json['ct']! as String));
    return InboxRecord.fromJson(jsonDecode(utf8.decode(plain)) as Map<String, Object?>);
  } on InboxFileError {
    rethrow;
  } catch (_) {
    throw const InboxFileError('does not open');
  }
}
