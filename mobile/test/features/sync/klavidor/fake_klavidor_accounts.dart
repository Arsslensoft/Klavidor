import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:klavidor/crypto/account/argon2id.dart';
import 'package:klavidor/crypto/account/bundle.dart';
import 'package:klavidor/crypto/account/encoding.dart';
import 'package:klavidor/crypto/account/keys.dart';
import 'package:klavidor/crypto/account/kx1.dart';
import 'package:klavidor/crypto/account/password_wrap.dart';
import 'package:klavidor/crypto/account/private_keys.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/crypto/account/sig1.dart';
import 'package:klavidor/crypto/account/sig2.dart';
import 'package:klavidor/crypto/bytes.dart';
import 'package:klavidor/crypto/opaque/opaque_client.dart';
import 'package:klavidor/features/sync/klavidor/km_phrase.dart';
import 'package:klavidor/features/sync/klavidor/km_signin.dart';
import 'package:klavidor_core/crypto/opaque/opaque2_client.dart' show opaque2ServerKeySigningInput;
import 'package:klavidor_core/crypto/opaque/sign_in_macs.dart';

import 'fake_klavidor_server.dart';

/// Argon2id for tests: a SHA-256 in its place, so a sign-in takes no time. The settings still reach it.
Future<Uint8List> cheapArgon2(Uint8List password, Uint8List salt, Argon2idSettings settings) async =>
    Uint8List.fromList(sha256.convert([...password, ...salt, settings.iterations]).bytes);

/// The 16-byte salt the fake server keeps.
final fakeSalt = Uint8List.fromList(List.generate(16, (i) => i + 1));

/// The members of the server's `DeviceDto`.
const _deviceMembers = {'id', 'name', 'kind', 'clientFeatures'};

/// OPAQUE as bytes with no group arithmetic: the server's record is a hash of the master key, and the messages are hashes of
/// the record, so a wrong password fails at the phone's check of the server's proof, as the real client's does, and a server
/// that doesn't hold the record gives an answer nothing verifies.
class FakeKmOpaque implements KmOpaque {
  static Uint8List _hash(String label, List<int> data) => Uint8List.fromList(sha256.convert([...utf8.encode(label), ...data]).bytes);

  /// The session key of a sign-in against [record], 64 bytes: the client and the server both make it.
  static Uint8List sessionKey(Uint8List record) => Uint8List.fromList(sha512.convert([...utf8.encode('session1'), ...record]).bytes);

  /// What the server stores for [masterKey].
  static Uint8List record(Uint8List masterKey) => _hash('record', masterKey);

  /// The server's answer to a login for [record].
  static Uint8List response(Uint8List record) => _hash('response', record);

  /// The client's last message for [record].
  static Uint8List finalization(Uint8List record) => _hash('finalization', record);

  /// The export key of [masterKey]: 64 bytes.
  static Uint8List exportKey(Uint8List masterKey) => Uint8List.fromList(sha512.convert([...utf8.encode('export'), ...masterKey]).bytes);

  @override
  ({Uint8List request, Object state}) start(Uint8List masterKey) => (request: record(masterKey), state: Uint8List.fromList(masterKey));

  @override
  ({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey}) finish(Object state, Uint8List response) {
    final master = state as Uint8List;
    if (!constantTimeEquals(response, FakeKmOpaque.response(record(master)))) {
      throw const OpaqueException(OpaqueFailure.authentication, 'the server proof does not verify');
    }
    return (finalization: finalization(record(master)), exportKey: exportKey(master), sessionKey: sessionKey(record(master)));
  }

  @override
  ({Uint8List request, Object state}) registerStart(Uint8List masterKey) =>
      (request: record(masterKey), state: Uint8List.fromList(masterKey));

  @override
  ({Uint8List upload, Uint8List exportKey}) registerFinish(Object state, Uint8List response) {
    final master = state as Uint8List;
    return (upload: record(master), exportKey: exportKey(master));
  }
}

/// `opaque2` over hashes, as [FakeKmOpaque] is for `opaque1`: a login request is the epoch and nothing of the password, and
/// the server answers with a hash of its record, so a wrong password or a part of another epoch fails at the client's check.
class FakeKmOpaque2 implements KmOpaque2 {
  static Uint8List _hash(String label, List<int> data) => Uint8List.fromList(sha512.convert([...utf8.encode(label), ...data]).bytes);

  static Uint8List _stretch(Uint8List hash, int length) => Uint8List.fromList([for (var i = 0; i < length; i++) hash[i % hash.length]]);

  static Uint8List record(Uint8List authSecret) => _hash('record2', authSecret);

  /// The server's 3,608-byte login response for [record].
  static Uint8List response(Uint8List record) => _stretch(_hash('response2', record), 3608);

  static Uint8List finalization(Uint8List record) => _hash('finalization2', record);

  static Uint8List sessionKey(Uint8List record) => _hash('session2', record);

  static Uint8List exportKey(Uint8List authSecret) => _hash('export2', authSecret);

  static Uint8List _request(int epoch, int length) => Uint8List(length)..buffer.asByteData().setUint32(0, epoch);

  @override
  Future<({Uint8List request, Object state})> start(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    return (request: _request(epoch, 3296), state: Uint8List.fromList(authSecret));
  }

  @override
  Future<({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey})> finish(
    Object state,
    Uint8List authSecret,
    Uint8List response,
  ) async {
    final secret = state as Uint8List;
    if (!constantTimeEquals(response, FakeKmOpaque2.response(record(secret)))) {
      throw const OpaqueException(OpaqueFailure.authentication, 'the server proof does not verify');
    }
    return (finalization: finalization(record(secret)), exportKey: exportKey(secret), sessionKey: sessionKey(record(secret)));
  }

  @override
  Future<({Uint8List request, Object state})> registerStart(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    return (request: _request(epoch, 1664), state: Uint8List.fromList(authSecret));
  }

  @override
  Future<({Uint8List upload, Uint8List exportKey})> registerFinish(Object state, Uint8List authSecret, Uint8List response) async {
    final secret = state as Uint8List;
    return (upload: record(secret), exportKey: exportKey(secret));
  }
}

/// A server's identity key and the keys of its live epochs, newest first, signed by it.
class FakeServerKeys {
  FakeServerKeys._(this.identity, this.entries);

  static Future<FakeServerKeys> create({List<int> epochs = const [1], int seed = 1}) async {
    final identity = await Sig2.generate(Uint8List(Sig2.privateKeyLength)..fillRange(0, Sig2.privateKeyLength, seed));
    final entries = <({int epoch, Uint8List kx1Public, Uint8List signature})>[];
    for (final epoch in epochs) {
      final kx1Public = Uint8List(Kx1.publicKeyLength)..fillRange(0, Kx1.publicKeyLength, epoch);
      final signature = await Sig2.sign(
        identity.privateKey,
        opaque2ServerKeySigningInput(epoch, kx1Public),
        context: SignContext.opaque2ServerKey,
      );
      entries.add((epoch: epoch, kx1Public: kx1Public, signature: signature));
    }
    return FakeServerKeys._(identity, entries);
  }

  final ({Uint8List publicKey, Uint8List privateKey}) identity;
  final List<({int epoch, Uint8List kx1Public, Uint8List signature})> entries;

  int get active => entries.first.epoch;

  Map<String, Object?> prelogin() => {
    'opaqueEpoch': active,
    'authProtocolVersion': 1,
    'oprfSuite': 1,
    'serverKx1Public': b64urlEncode(entries.first.kx1Public),
    'serverKx1Sig': b64urlEncode(entries.first.signature),
    'serverIdentityPublic': b64urlEncode(identity.publicKey),
    'signIn': 2,
    'serverKeys': [
      for (final entry in entries)
        {'epoch': entry.epoch, 'kx1Public': b64urlEncode(entry.kx1Public), 'signature': b64urlEncode(entry.signature)},
    ],
  };
}

/// An account with real keys: its root key, `kx1` and `sig1` pairs, bundle, signature and sealed private keys, as registration
/// uploads them. Made once, as `sig1` is slow in pure Dart.
class KmTestAccount {
  KmTestAccount._(this.userId, this.root, this.keyVersion, this.kx1, this.sig1, this.bundle, this.signature, this.sealed);

  static Future<KmTestAccount> create(String userId, {Uint8List? root, int keyVersion = 1}) async {
    final rootKey = root ?? newRootKey();
    final kx1 = await Kx1.generate();
    final sig1 = await Sig1.generate();
    final bundle = KeyBundle(
      accountId: uuidBytes(userId),
      keyVersion: keyVersion,
      kx1PublicKey: kx1.publicKey,
      sig1PublicKey: sig1.publicKey,
    );
    final keys = AccountKeys.fromRoot(rootKey);
    final sealed = await sealPrivateKeys(
      privateKeysKey: keys.privateKeysKey,
      accountId: uuidBytes(userId),
      keyVersion: keyVersion,
      kx1PrivateKey: kx1.privateKey,
      sig1PrivateKey: sig1.privateKey,
    );
    keys.dispose();
    return KmTestAccount._(userId, rootKey, keyVersion, kx1, sig1, bundle, await signBundle(bundle, sig1.privateKey), sealed);
  }

  final String userId;
  final Uint8List root;
  final int keyVersion;
  final ({Uint8List publicKey, Uint8List privateKey}) kx1;
  final ({Uint8List publicKey, Uint8List privateKey}) sig1;
  final KeyBundle bundle;
  final Uint8List signature;
  final Uint8List sealed;

  /// What `GET /account/keys` answers, with the root key wrapped as [wrappedRoot] says.
  Map<String, Object?> material({Uint8List? wrappedRoot}) => {
    'keyVersion': keyVersion,
    if (wrappedRoot != null) 'wrappedRootKey': b64urlEncode(wrappedRoot),
    'publicBundle': b64urlEncode(bundle.bytes),
    'bundleSignature': b64urlEncode(signature),
    'sealedPrivateKeys': b64urlEncode(sealed),
  };

  /// The root key wrapped under [password] as the server stores it for an OPAQUE account.
  Future<Uint8List> wrapFor(String password) async {
    final master = await deriveMasterKey(password, fakeSalt, runner: cheapArgon2);
    return wrapRootWithPassword(
      masterKey: master,
      exportKey: FakeKmOpaque.exportKey(master),
      accountId: uuidBytes(userId),
      keyVersion: keyVersion,
      rootKey: root,
    );
  }
}

/// A request for approval as the fake server holds it.
class FakeApproval {
  FakeApproval({
    required this.id,
    required this.publicKey,
    required this.jkt,
    required this.deviceName,
    required this.createdAt,
    required this.phrase,
    this.email,
  });

  final String id;

  /// The address whose devices are asked.
  final String? email;
  final Uint8List publicKey;
  final String jkt;
  final String deviceName;
  final DateTime createdAt;
  final String phrase;

  /// `pending`, `approved`, `denied`, or `used` once the device signed in.
  String status = 'pending';
  Uint8List? sealedKey;

  DateTime get expiresAt => createdAt.add(const Duration(minutes: 15));
}

/// [FakeKlavidorServer] with the sign-in routes: the ways in, prelogin, OPAQUE (the fake's), the second step and the
/// account's keys. It keeps what it saw, so a test can check what was sent: the devices that signed in, and how many
/// OPAQUE starts there were.
class FakeKlavidorAccountServer extends FakeKlavidorServer {
  FakeKlavidorAccountServer({super.userId});

  /// The keys of a server as it is now, with `signIn: 2`: prelogin lists them, the combined sign-in of `/kem/v2/auth/` is
  /// served and the profile says `devicesSupport`. Null plays an older server, which leaves all of those out.
  FakeServerKeys? serverKeys;

  /// The account's protocol and, for `opaque2`, its epoch and record.
  var accountProtocol = 1;
  var accountEpoch = 1;
  Uint8List? opaque2Record;
  final _signIns = <String, String>{};

  /// Whether a password sign-in of an `opaque1` account, or of one on an older epoch, answers a `moveGrant`.
  var offerMove = false;
  Uint8List? _moveSession;
  Map<String, Object?>? _proved;

  /// What `/auth/methods` answers.
  Map<String, Object?> methods = {
    'methods': ['password'],
  };

  /// The OPAQUE record the server holds, or null for an account that has none.
  Uint8List? opaqueRecord;

  /// The Argon2id settings prelogin answers.
  var memoryKib = 65536;
  var iterations = 3;
  var parallelism = 4;

  /// The `secretKeyVersion` prelogin answers: 0 for a password-only account, 1 or 2 for one that uses a Secret Key.
  var secretKeyVersion = 0;

  /// What `GET /account/keys` answers.
  Map<String, Object?> material = {};

  /// The account has no keys yet, as one that single sign-on made does: `GET /account/keys` answers [noKeysAnswer], or
  /// 404 (what the server's code does) when that is null, and `POST /account/keys/enrol` takes the first keys.
  var noKeys = false;
  Map<String, Object?>? noKeysAnswer;

  /// Another device enrols first: the next enrolment is a 409 (`already-exists`), and the account has keys from
  /// then on.
  var enrolConflict = false;

  /// The bodies `POST /account/keys/enrol` accepted, and how many it refused.
  final keyEnrolments = <Map<String, Object?>>[];
  var enrolRefusals = 0;

  /// The space whose Require SSO binds the account: each sign-in answers it with a 403 `sso-required` naming the space,
  /// once the caller's proof is right (the server's order). Null for an account no space binds.
  String? ssoRequiredSpace;

  /// The reason a password sign-in with the right password is refused for (403), or null.
  String? refusal;

  /// The second-step methods owed after the first step, or null for none.
  List<String>? secondStep;
  var totpCode = '123456';

  /// The code `/auth/two-factor/email` takes once `/auth/two-factor/email/send` mailed one (how many times it did is
  /// [emailsSent]), the account's recovery code, and the credential id its security key answers with.
  var emailCode = '654321';
  var emailsSent = 0;

  /// How many of the next requests to mail the code the server refuses (a mail that can't be sent), with a 503.
  var emailsRefused = 0;
  var recoveryCode = 'RECOVERY-CODE';
  static const securityKeyId = 'BAUG';
  final securityKeyAnswers = <Map<String, Object?>>[];

  /// What was seen.
  final devicesSeen = <Map<String, Object?>>[];
  var opaqueStarts = 0;
  var preloginCalls = 0;
  final signedOut = <String>[];

  /// What `POST` and `DELETE /devices/push-token` were given, in order: the kind and token, or null for a delete.
  final pushTokens = <({String kind, String token, ({String p256dh, String auth})? keys})?>[];

  /// The device ids this server knows, which it signs in on a replica with their key and no password.
  final knownDevices = <String>{};
  final replicaJkts = <String, String>{};

  /// What `GET /devices` lists, as the server's contract words each device.
  var deviceList = <Map<String, Object?>>[];

  /// The address `GET /account/profile` names for the account.
  var profileEmail = 'me@example.com';

  /// The devices that are signed out already, which signing out again answers 404 for.
  final goneDevices = <String>{};
  final ssoStarts = <Map<String, Object?>>[];

  /// Refuses an approval with no proof while set.
  bool wantsProof = false;

  /// Loses a denial on its way while set.
  bool failDeny = false;

  /// Approval requests by id, and the answers posted for them.
  final approvals = <String, FakeApproval>{};

  /// The account's second steps, as `GET /account/two-step` lists them.
  var twoStepMethods = <Map<String, Object?>>[];

  /// The second step `/auth/device/verify` owes before any token, or null for none.
  List<String>? deviceSecondStep;

  /// Whether the account takes sign-in requests, as the profile says it; null for a server that doesn't say. What
  /// `PATCH /account/profile` was sent is kept in [profilePatches].
  bool? allowDeviceRequests;
  final profilePatches = <Map<String, Object?>>[];

  /// The refusal `PATCH /account/profile` answers with while set.
  String? profileRefusal;
  final answers = <Map<String, Object?>>[];
  var polls = 0;
  var _approvalCount = 0;

  /// EFF's large word list, for the server's own phrase, and a phrase to send instead of it.
  List<String> approvalWords = const [];
  String? phraseOverride;

  /// The server's list leaves out each request's public key, as the server's list does today.
  var hidePublicKey = false;

  /// What time a new request is made at, and the age of the ones listed is counted from.
  DateTime Function() approvalNow = DateTime.now;

  /// The passkey the account has registered, its PRF copy of the root key as the server answers it (`{wrappedKey,
  /// keyVersion}`, or null for a passkey made without one), and the verifications and PRF copies received.
  final passkeyId = 'a1000000-0000-4000-8000-000000000001';
  Map<String, Object?>? passkeyWrap;
  final passkeyPrfPuts = <Map<String, Object?>>[];
  final passkeyOptionBodies = <String>[];

  var passkeyCredential = Uint8List.fromList(List.generate(16, (i) => 100 + i));
  final passkeyVerifies = <Map<String, Object?>>[];

  /// The one-time code the SSO redirect carries.
  var ssoCode = 'code-1';

  /// The provider address SSO start hands out.
  var ssoUrl = 'https://idp.example.com/authorize?state=server-state';

  final _loginStates = <String, String>{};
  var _states = 0;

  /// Registers [password] for [account] over OPAQUE, as the fake client would.
  /// Registers [password] and [key] for [account], as an account with a Secret Key is.
  Future<void> registerWithSecretKey(String password, KmTestAccount account, KmSecretKeyV2 key) async {
    secretKeyVersion = 2;
    final master = await deriveMasterKey(password, fakeSalt, runner: cheapArgon2);
    final authSecret = derive2skdAuthSecretV3(passwordKey: master, secretKey: key.bytes, salt: fakeSalt);
    opaqueRecord = FakeKmOpaque.record(authSecret);
    material = account.material(
      wrappedRoot: await wrapRootWithPasswordV3(
        passwordKey: master,
        secretKey: key.bytes,
        exportKey: FakeKmOpaque.exportKey(authSecret),
        accountId: uuidBytes(account.userId),
        keyVersion: account.keyVersion,
        rootKey: account.root,
      ),
    );
  }

  /// [registerWithSecretKey] for an account still on a 128-bit key.
  Future<void> registerWithOldSecretKey(String password, KmTestAccount account, KmSecretKey key) async {
    secretKeyVersion = 1;
    final master = await deriveMasterKey(password, fakeSalt, runner: cheapArgon2);
    final authSecret = derive2skdAuthSecret(passwordKey: master, secretKey: key.bytes, salt: fakeSalt);
    opaqueRecord = FakeKmOpaque.record(authSecret);
    material = account.material(
      wrappedRoot: await wrapRootWithPasswordV2(
        passwordKey: master,
        secretKey: key.bytes,
        exportKey: FakeKmOpaque.exportKey(authSecret),
        accountId: uuidBytes(account.userId),
        keyVersion: account.keyVersion,
        rootKey: account.root,
      ),
    );
  }

  Future<void> registerOpaque(String password, KmTestAccount account) async {
    final master = await deriveMasterKey(password, fakeSalt, runner: cheapArgon2);
    opaqueRecord = FakeKmOpaque.record(master);
    material = account.material(wrappedRoot: await account.wrapFor(password));
  }

  @override
  Future<http.Response?> openRoute(http.Request request, String route) async {
    if (route == '/auth/methods') return answer(methods);
    preloginCalls++;
    return answer({
      'kdf': {'memoryKib': memoryKib, 'iterations': iterations, 'parallelism': parallelism, 'salt': b64urlEncode(fakeSalt)},
      'secretKeyVersion': secretKeyVersion,
      'opaqueEpoch': 1,
      'authProtocolVersion': 1,
      'oprfSuite': 1,
      ...?serverKeys?.prelogin(),
    });
  }

  /// Registers [password] for [account] over `opaque2` at [epoch], as a move or a sign-up would.
  Future<void> registerOpaque2(String password, KmTestAccount account, {int epoch = 1}) async {
    final master = await deriveMasterKey(password, fakeSalt, runner: cheapArgon2);
    opaque2Record = FakeKmOpaque2.record(master);
    accountProtocol = 2;
    accountEpoch = epoch;
    final wrapped = await wrapRootWithPassword(
      masterKey: master,
      exportKey: FakeKmOpaque2.exportKey(master),
      accountId: uuidBytes(account.userId),
      keyVersion: account.keyVersion,
      rootKey: account.root,
    );
    material = {...account.material(wrappedRoot: wrapped), 'authProtocolVersion': 2, 'opaqueEpoch': epoch};
  }

  http.Response _signInStart(Map<String, Object?> body, String jkt) {
    final keys = serverKeys!;
    final attempts = (body['attempts']! as List<Object?>).cast<Map<String, Object?>>();
    final offered = {for (final entry in keys.entries) entry.epoch};
    final asked = [for (final attempt in attempts) attempt['epoch']! as int];
    if (asked.length != offered.length || !offered.containsAll(asked)) return problem(409, 'sign-in-keys-changed');
    final state = handedOut('sign-in-state-${++_states}');
    _signIns[state] = jkt;
    final standIn = Uint8List(64);
    return answer({
      'loginState': state,
      if (body.containsKey('opaque1Request'))
        'opaque1Response': b64urlEncode(FakeKmOpaque.response(accountProtocol == 1 ? opaqueRecord ?? standIn : standIn)),
      'answers': [
        for (final epoch in asked)
          _part(epoch, FakeKmOpaque2.response(accountProtocol == 2 && epoch == accountEpoch ? opaque2Record ?? standIn : standIn)),
      ],
    });
  }

  static Map<String, Object?> _part(int epoch, Uint8List response) => {
    'epoch': epoch,
    'serverNonce': b64urlEncode(response.sublist(0, 32)),
    'ctE': b64urlEncode(response.sublist(32, 1632)),
    'ctC': b64urlEncode(response.sublist(1632, 3232)),
    'sealedOprfAndEnvelope': b64urlEncode(response.sublist(3232, 3544)),
    'serverMac': b64urlEncode(response.sublist(3544)),
  };

  http.Response _signInFinish(Map<String, Object?> body, String jkt) {
    if (_signIns.remove(body['loginState']) != jkt) return problem(400, 'invalid-request');
    final protocol = body['protocol']! as int;
    final record = protocol == 2 ? opaque2Record : opaqueRecord;
    if (record == null || protocol != accountProtocol || (protocol == 2 && body['epoch'] != accountEpoch)) {
      return problem(401, 'unauthorized');
    }
    final sessionKey = protocol == 2 ? FakeKmOpaque2.sessionKey(record) : FakeKmOpaque.sessionKey(record);
    final finalization = protocol == 2 ? FakeKmOpaque2.finalization(record) : FakeKmOpaque.finalization(record);
    if (!constantTimeEquals(b64urlDecode(body['finalization']! as String), finalization) ||
        !constantTimeEquals(b64urlDecode(body['deviceMac']! as String), kmDeviceMac(sessionKey, jkt))) {
      return problem(401, 'unauthorized');
    }
    if (refusal case final slug?) return problem(403, slug);
    devicesSeen.add(body['device']! as Map<String, Object?>);
    final named = serverKeys!.identity.publicKey;
    final grant = offerMove && (protocol == 1 || accountEpoch < serverKeys!.active) ? 'move-grant' : null;
    if (grant != null) _moveSession = sessionKey;
    return _signedIn(
      jkt,
      extra: {
        'moveGrant': ?grant,
        'identity': {'publicKey': b64urlEncode(named), 'mac': b64urlEncode(kmIdentityMac(protocol, sessionKey, named))},
      },
    );
  }

  /// The routes of a move (`/kem/v2/account/sign-in/*`): the new record is proved against the sign-in's session key, and
  /// kept by the commit.
  http.Response _move(http.Request request, String route) {
    final proof = proofOf(request);
    if (proof is http.Response) return proof;
    if (boundKey(request) != proof) return problem(401, 'unauthorized');
    final body = jsonDecode(request.body) as Map<String, Object?>;
    switch (route) {
      case 'start':
        if (body['grant'] != 'move-grant') return problem(400, 'invalid-request');
        return answer({'epoch': serverKeys!.active, 'response': b64urlEncode(Uint8List(60)), 'ticket': 'ticket-1'});
      case 'prove':
        final upload = b64urlDecode(body['upload']! as String);
        final expected = kmRecordMac(
          moveKey: kmMoveKey(_moveSession!),
          epoch: serverKeys!.active,
          keyVersion: body['keyVersion']! as int,
          upload: upload,
          wrappedRootKey: b64urlDecode(body['wrappedRootKey']! as String),
        );
        if (!constantTimeEquals(b64urlDecode(body['recordMac']! as String), expected)) return problem(400, 'invalid-request');
        _proved = body;
        return answer({'pending': 'pending-1', 'loginResponse': b64urlEncode(FakeKmOpaque2.response(upload))});
      case 'commit':
        final proved = _proved;
        if (proved == null || body['pending'] != 'pending-1') return problem(400, 'invalid-request');
        final upload = b64urlDecode(proved['upload']! as String);
        if (!constantTimeEquals(b64urlDecode(body['finalization']! as String), FakeKmOpaque2.finalization(upload))) {
          return problem(400, 'invalid-request');
        }
        opaque2Record = upload;
        accountProtocol = 2;
        accountEpoch = serverKeys!.active;
        material = {...material, 'wrappedRootKey': proved['wrappedRootKey'], 'authProtocolVersion': 2, 'opaqueEpoch': accountEpoch};
        return answer(const {}, status: 204);
      default:
        return problem(404, 'not-found');
    }
  }

  /// The routes of an `opaque2` sign-up (`/kem/v2/auth/register/*`), which take no proof.
  http.Response _register(http.Request request, String route) {
    final body = jsonDecode(request.body) as Map<String, Object?>;
    switch (route) {
      case 'start':
        final made = b64urlEncode(Uint8List(60));
        return answer({'epoch': body['epoch'], 'response': made, 'sealedOprfResp': made});
      case 'finish':
        return answer({'userId': body['userId'], 'admin': false}, status: 201);
      default:
        return problem(404, 'not-found');
    }
  }

  /// The `/kem/v2/` routes, which a server with [serverKeys] serves: the combined sign-in, `opaque2`'s own first step, the
  /// sign-up and the move.
  @override
  Future<http.Response?> otherRoute(http.Request request, String path) async {
    if (serverKeys == null) return null;
    const move = '/kem/v2/account/sign-in/';
    if (path.startsWith(move)) return _move(request, path.substring(move.length));
    const register = '/kem/v2/auth/register/';
    if (path.startsWith(register)) return _register(request, path.substring(register.length));
    const auth = '/kem/v2/auth/';
    if (!path.startsWith(auth)) return null;
    final proof = proofOf(request);
    if (proof is http.Response) return proof;
    final jkt = proof as String;
    final body = jsonDecode(request.body) as Map<String, Object?>;
    final device = body['device'];
    if (device is Map<String, Object?> && !_deviceMembers.containsAll(device.keys)) return problem(400, 'invalid-request');
    switch (path.substring(auth.length)) {
      case 'sign-in/start':
        return _signInStart(body, jkt);
      case 'sign-in/finish':
        return _signInFinish(body, jkt);
      case 'login/start':
        final state = handedOut('login2-state-${++_states}');
        _signIns[state] = jkt;
        final asked = b64urlDecode(body['request']! as String).buffer.asByteData().getUint32(0);
        final standIn = Uint8List(64);
        final response = FakeKmOpaque2.response(asked == accountEpoch ? opaque2Record ?? standIn : standIn);
        // As the server: the response whole and in its parts, and the state under both names
        return answer(
          {..._part(asked, response), 'response': b64urlEncode(response), 'loginState': state, 'loginStateToken': state}..remove('epoch'),
        );
      default:
        return problem(404, 'not-found');
    }
  }

  http.Response _signedIn(String jkt, {Map<String, Object?> extra = const {}}) {
    final owed = secondStep;
    if (owed != null) {
      return answer({'status': 'two_factor_required', 'challenge': handedOut('challenge-1'), 'methods': owed, ...extra});
    }
    return answer({'status': 'signed_in', 'tokens': issueTokens(jkt), ...extra});
  }

  @override
  Future<http.Response?> signInRoute(http.Request request, String route, String jkt) async {
    final body = request.body.isEmpty ? const <String, Object?>{} : jsonDecode(request.body) as Map<String, Object?>;
    // As the server's `DeviceDto` (`deny_unknown_fields`): a device body with a member it doesn't list is a 400
    final device = body['device'];
    if (device is Map<String, Object?> && !_deviceMembers.containsAll(device.keys)) {
      return problem(400, 'invalid-request', extra: {'detail': 'unknown field in device'});
    }
    if (request.method == 'GET' && route.startsWith('/auth/device/request/')) {
      final asked = approvals[route.substring('/auth/device/request/'.length)];
      if (asked == null || asked.jkt != jkt) return problem(404, 'not-found');
      polls++;
      // As the server's poll: the account the key opens comes with `approved` only, as `accountId`
      return answer({
        'status': asked.status,
        if (asked.status == 'approved') ...{'sealedKey': b64urlEncode(asked.sealedKey!), 'accountId': userId},
      });
    }
    switch (route) {
      case '/auth/opaque/start':
        opaqueStarts++;
        final record = opaqueRecord ?? Uint8List(32);
        final state = handedOut('login-state-${++_states}');
        _loginStates[state] = jkt;
        return answer({'response': b64urlEncode(FakeKmOpaque.response(record)), 'loginState': state});
      case '/auth/opaque/finish':
        final state = body['loginState'];
        final record = opaqueRecord;
        if (record == null || _loginStates.remove(state) != jkt) return problem(401, 'unauthorized');
        if (!constantTimeEquals(b64urlDecode(body['finalization']! as String), FakeKmOpaque.finalization(record))) {
          return problem(401, 'unauthorized');
        }
        final space = ssoRequiredSpace;
        if (space != null) return problem(403, 'sso-required', extra: {'spaceId': space});
        if (refusal case final slug?) return problem(403, slug);
        devicesSeen.add(body['device']! as Map<String, Object?>);
        return _signedIn(jkt);
      case '/auth/sso/start':
        final state = body['state'];
        if (state is! String || state.length < 16) return problem(400, 'invalid-request');
        ssoStarts.add({'challenge': body['challenge'], 'state': state, 'jkt': jkt});
        return answer({'authorizationUrl': ssoUrl, 'providerName': 'Example Co'});
      case '/auth/sso/finish':
        final started = ssoStarts.isEmpty ? null : ssoStarts.last;
        final verifier = body['verifier'];
        if (started == null || verifier is! String || body['code'] != ssoCode) return problem(400, 'sso-state-invalid');
        // PKCE: the verifier must hash to the challenge, and the key that finishes is the one that started
        final challenge = b64urlEncode(sha256.convert(utf8.encode(verifier)).bytes);
        if (challenge != started['challenge'] || started['jkt'] != jkt) return problem(401, 'unauthorized');
        devicesSeen.add(body['device']! as Map<String, Object?>);
        return _signedIn(jkt, extra: {'newAccount': false, 'mfaViaSso': false});
      case '/auth/passkey/options':
        passkeyOptionBodies.add(request.body);
        return answer({
          'options': {
            'challenge': b64urlEncode(List.generate(32, (i) => 255 - i)),
            'timeout': 300000,
            'rpId': 'kem.example.com',
            'allowCredentials': <Object?>[],
            'userVerification': 'required',
          },
          'challenge': handedOut('sealed-challenge-1'),
        });
      case '/auth/passkey/verify':
        if (body['challenge'] != handedOut('sealed-challenge-1') || body['credential'] is! Map<String, Object?>) {
          return problem(400, 'invalid-request');
        }
        passkeyVerifies.add(body);
        devicesSeen.add(body['device']! as Map<String, Object?>);
        return answer({'tokens': issueTokens(jkt), 'passkeyId': passkeyId, 'prf': passkeyWrap, 'keyVersion': 1});
      case '/auth/device/request':
        final publicKey = b64urlDecode(body['publicKey']! as String);
        final id = 'a0000000-0000-4000-8000-${(++_approvalCount).toString().padLeft(12, '0')}';
        final created = approvalNow();
        final request = FakeApproval(
          id: id,
          publicKey: publicKey,
          jkt: jkt,
          deviceName: (body['device']! as Map<String, Object?>)['name']! as String,
          createdAt: created,
          phrase: phraseOverride ?? approvalPhrase(publicKey, approvalWords),
          email: body['email'] as String?,
        );
        approvals[id] = request;
        return answer({'requestId': id, 'phrase': request.phrase, 'expiresAt': request.expiresAt.toIso8601String()}, status: 201);
      case '/auth/device/challenge':
        final asked = approvals[body['requestId']];
        if (asked == null || asked.jkt != jkt || asked.status != 'approved') return problem(400, 'invalid-request');
        return answer({'challenge': handedOut('device-challenge-${asked.id}')});
      case '/auth/device/verify':
        final answered = approvals.values.where((asked) => handedOut('device-challenge-${asked.id}') == body['challenge']).firstOrNull;
        if (answered == null || answered.jkt != jkt) return problem(401, 'unauthorized');
        answered.status = 'used';
        if (deviceSecondStep case final owed?) {
          return answer({'status': 'two_factor_required', 'challenge': handedOut('challenge-1'), 'methods': owed});
        }
        return answer(issueTokens(jkt));
      case '/auth/device-key/challenge':
        if (!knownDevices.contains(body['deviceId'])) return problem(401, 'unauthorized');
        replicaJkts[handedOut('replica-challenge-1')] = jkt;
        return answer({'challenge': handedOut('replica-challenge-1')});
      case '/auth/device-key/verify':
        if (replicaJkts[body['challenge']] != jkt) return problem(401, 'unauthorized');
        return answer(issueTokens(jkt));
      case '/auth/two-factor':
        if (body['challenge'] != handedOut('challenge-1') || body['method'] != 'totp' || body['code'] != totpCode) {
          return problem(401, 'unauthorized');
        }
        return answer(issueTokens(jkt));
      case '/auth/two-factor/email/send':
        if (body['challenge'] != handedOut('challenge-1')) return problem(401, 'unauthorized');
        if (emailsRefused > 0) {
          emailsRefused--;
          return problem(503, 'unavailable');
        }
        emailsSent++;
        return answer({}, status: 204);
      case '/auth/two-factor/email':
        // As the server: the code only counts once it was mailed
        if (body['challenge'] != handedOut('challenge-1') || emailsSent == 0 || body['code'] != emailCode) {
          return problem(401, 'unauthorized');
        }
        return answer(issueTokens(jkt));
      case '/auth/two-factor/recovery':
        if (body['challenge'] != handedOut('challenge-1') || body['code'] != recoveryCode) return problem(401, 'unauthorized');
        return answer(issueTokens(jkt));
      case '/auth/two-factor/webauthn/options':
        if (body['challenge'] != handedOut('challenge-1')) return problem(401, 'unauthorized');
        return answer({
          'options': {
            'publicKey': {
              'challenge': 'AQID',
              'rpId': 'kem.example.com',
              'userVerification': 'discouraged',
              'allowCredentials': [
                {'type': 'public-key', 'id': securityKeyId},
              ],
            },
          },
        });
      case '/auth/two-factor/webauthn':
        final credential = body['credential'];
        if (body['challenge'] != handedOut('challenge-1') || credential is! Map<String, Object?> || credential['id'] != securityKeyId) {
          return problem(401, 'unauthorized');
        }
        securityKeyAnswers.add(credential);
        return answer(issueTokens(jkt));
    }
    return null;
  }

  /// As the server's `handle_enrol_keys`: `EnrolKeysRequest` with `deny_unknown_fields`, a bundle for this account
  /// at key version 1 that its own `sig1` key signed, sealed private keys and a device copy of 1 to 1,024 bytes
  /// under one of the four protections; 409 once the account has keys. The keys are stored, and the copy as the
  /// device's key copy.
  Future<http.Response> _enrolKeys(http.Request request) async {
    if (enrolConflict || !noKeys) {
      noKeys = false;
      enrolConflict = false;
      return problem(409, 'already-exists');
    }
    final Map<String, Object?> body;
    try {
      body = jsonDecode(request.body) as Map<String, Object?>;
    } on FormatException {
      return _refuseEnrol();
    }
    const members = {'publicBundle', 'bundleSignature', 'sealedPrivateKeys', 'deviceCopy'};
    final copy = body['deviceCopy'];
    if (!members.containsAll(body.keys) || !body.keys.toSet().containsAll(members) || copy is! Map<String, Object?>) {
      return _refuseEnrol();
    }
    if (copy.keys.length != 2 ||
        !{'wrappedKey', 'protection'}.containsAll(copy.keys) ||
        !const {'secure-enclave', 'keystore', 'web-crypto', 'software'}.contains(copy['protection'])) {
      return _refuseEnrol();
    }
    try {
      final bundle = KeyBundle.parse(b64urlDecode(body['publicBundle']! as String));
      final signature = b64urlDecode(body['bundleSignature']! as String);
      final sealed = b64urlDecode(body['sealedPrivateKeys']! as String);
      final wrapped = b64urlDecode(copy['wrappedKey']! as String);
      final ok =
          uuidText(bundle.accountId) == userId &&
          bundle.keyVersion == 1 &&
          signature.length == 3309 + 64 &&
          sealed.length >= 28 &&
          wrapped.isNotEmpty &&
          wrapped.length <= 1024 &&
          await verifyBundle(bundle, signature);
      if (!ok) return _refuseEnrol();
    } on MalformedException {
      return _refuseEnrol();
    } on TypeError {
      return _refuseEnrol();
    }
    keyEnrolments.add(body);
    keyCopy = {'wrappedKey': copy['wrappedKey']! as String, 'protection': copy['protection']! as String};
    material = {
      'keyVersion': 1,
      'wrappedRootKey': '',
      'publicBundle': body['publicBundle'],
      'bundleSignature': body['bundleSignature'],
      'sealedPrivateKeys': body['sealedPrivateKeys'],
    };
    noKeys = false;
    return answer({'keyVersion': 1});
  }

  http.Response _refuseEnrol() {
    enrolRefusals++;
    return problem(400, 'invalid-request');
  }

  /// What `GET` and `PATCH /account/profile` answer.
  Map<String, Object?> get _profile => {
    'userId': userId,
    'email': profileEmail,
    'allowDeviceRequests': ?allowDeviceRequests,
    if (serverKeys != null) 'devicesSupport': ['opaque2'],
  };

  @override
  Future<http.Response?> tokenRoute(http.Request request, String route) async {
    if (route == '/devices/push-token') {
      if (request.method == 'DELETE') {
        pushTokens.add(null);
        return answer({}, status: 204);
      }
      if (request.method == 'POST') {
        final body = jsonDecode(request.body) as Map<String, Object?>;
        final token = body['token'];
        // As the server's `PushTokenRequest`: kind and token, apns or unifiedpush (fcm is refused), 1 to 512
        // characters, no whitespace; a UnifiedPush endpoint is an https URL on port 443 or 8443, with no user info,
        // and only it takes p256dh and auth, both or neither
        final p256dh = body['p256dh'];
        final auth = body['auth'];
        final keyed = p256dh is String && auth is String;
        if (!{'kind', 'token', 'p256dh', 'auth'}.containsAll(body.keys) ||
            (p256dh == null) != (auth == null) ||
            (keyed && body['kind'] != 'unifiedpush') ||
            !{'apns', 'unifiedpush'}.contains(body['kind']) ||
            token is! String ||
            token.isEmpty ||
            token.length > 512 ||
            token.contains(RegExp(r'\s')) ||
            (body['kind'] == 'unifiedpush' && !_usableEndpoint(token))) {
          return problem(400, 'invalid-request');
        }
        pushTokens.add((kind: body['kind']! as String, token: token, keys: keyed ? (p256dh: p256dh, auth: auth) : null));
        return answer({}, status: 204);
      }
    }
    if (request.method == 'POST' && route.startsWith('/devices/approvals/')) {
      final asked = approvals[route.substring('/devices/approvals/'.length)];
      final body = jsonDecode(request.body) as Map<String, Object?>;
      if (asked == null || asked.status != 'pending') return problem(404, 'not-found');
      if (failDeny && body['decision'] == 'deny') return problem(503, 'unavailable');
      if (wantsProof && body['decision'] == 'approve' && body['proof'] == null) return problem(403, 'proof-required');
      answers.add(body);
      if (body['decision'] == 'approve') {
        asked
          ..status = 'approved'
          ..sealedKey = b64urlDecode(body['sealedKey']! as String);
      } else {
        asked.status = 'denied';
      }
      return answer({}, status: 204);
    }
    if (request.method == 'PUT' && route == '/account/passkeys/$passkeyId/prf') {
      final put = jsonDecode(request.body) as Map<String, Object?>;
      // As the server: 92 bytes, and the account's current key version
      if (b64urlDecode(put['wrappedKey']! as String).length != 92 || put['keyVersion'] != 1) {
        return problem(400, 'invalid-request');
      }
      passkeyPrfPuts.add(put);
      passkeyWrap = {'wrappedKey': put['wrappedKey'], 'keyVersion': put['keyVersion']};
      return answer({}, status: 204);
    }
    switch ('${request.method} $route') {
      case 'GET /devices/approvals':
        return answer({
          'approvals': [
            for (final request in approvals.values)
              if (request.status == 'pending')
                {
                  'id': request.id,
                  'deviceName': request.deviceName,
                  'deviceKind': 'kemlock-android',
                  'ip': '203.0.113.0/24',
                  'phrase': request.phrase,
                  if (!hidePublicKey) 'publicKey': b64urlEncode(request.publicKey),
                  'createdAt': request.createdAt.toIso8601String(),
                  'expiresAt': request.expiresAt.toIso8601String(),
                  'ageSeconds': approvalNow().difference(request.createdAt).inSeconds,
                },
          ],
        });
      case 'GET /account/two-step':
        return answer({'methods': twoStepMethods, 'recoveryCodes': false});
      case 'GET /account/two-step/setup':
        return answer({'emailOffered': false});
      case 'GET /devices':
        return answer({'devices': deviceList});
      case 'GET /account/profile':
        return answer(_profile);
      case 'PATCH /account/profile':
        final patch = jsonDecode(request.body) as Map<String, Object?>;
        if (profileRefusal case final slug?) return problem(403, slug);
        profilePatches.add(patch);
        allowDeviceRequests = patch['allowDeviceRequests'] as bool?;
        return answer(_profile);
      case 'GET /account/passkeys':
        return answer({
          'passkeys': [
            {
              'id': passkeyId,
              'name': 'Laptop',
              'prf': passkeyWrap != null,
              'prfKeyVersion': passkeyWrap?['keyVersion'],
              'createdAt': '2026-11-21T00:00:00Z',
              'lastUsedAt': null,
            },
          ],
        });
      case 'GET /account/keys':
        if (noKeys) {
          final bare = noKeysAnswer;
          return bare == null ? problem(404, 'not-found') : answer(bare);
        }
        // The spec's AccountKeysResponse always names the password wrap and the KDF, empty and the prelogin's for an
        // account that has no wrap (one that single sign-on made)
        return answer({
          'wrappedRootKey': '',
          'kdf': {'memoryKib': memoryKib, 'iterations': iterations, 'parallelism': parallelism, 'salt': b64urlEncode(fakeSalt)},
          ...material,
        });
      case 'POST /account/keys/enrol':
        return _enrolKeys(request);
      case 'POST /devices/sign-out':
        final id = (jsonDecode(request.body) as Map<String, Object?>)['deviceId']! as String;
        if (goneDevices.contains(id)) return answer({'type': 'urn:kemlock:problem:not-found'}, status: 404);
        signedOut.add(id);
        return answer({}, status: 204);
    }
    return null;
  }
}

/// Whether [endpoint] is a UnifiedPush endpoint the server takes: https, a host, no user info, port 443 or 8443.
bool _usableEndpoint(String endpoint) {
  final uri = Uri.tryParse(endpoint);
  return uri != null && uri.scheme == 'https' && uri.host.isNotEmpty && uri.userInfo.isEmpty && {443, 8443}.contains(uri.port);
}
