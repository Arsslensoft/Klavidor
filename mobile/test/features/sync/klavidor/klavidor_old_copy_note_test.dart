// An old passkey copy of the vault key that opens the vault is written down as a replacement owed, whatever became of the
// copy and whatever the sign-in then says about it.
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:klavidor/crypto/account/encoding.dart';
import 'package:klavidor/crypto/account/fingerprint_check.dart';
import 'package:klavidor/crypto/account/prf_wrap.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/features/sync/account/klavidor_marks.dart';
import 'package:klavidor/features/sync/account/klavidor_replace_note.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/klavidor/km_auth_api.dart' show KmPasskeyOptions;
import 'package:klavidor/features/sync/klavidor/km_passkey.dart';
import 'package:klavidor/features/sync/klavidor/km_signin.dart';
import 'package:klavidor/features/sync/klavidor/km_sso.dart' show KmBrowserAuth;
import 'package:klavidor/features/sync/klavidor/km_trust.dart';
import 'package:klavidor/features/sync/klavidor_flow.dart';
import 'package:klavidor/platform/device_keys.dart';
import 'package:klavidor_core/crypto/account/secret_key_copy.dart';
import 'package:klavidor_core/features/sync/klavidor/km_marks.dart' show KmKeyMark;

import '../../../fakes/fake_device_keys.dart';
import 'fake_klavidor_accounts.dart';
import 'km_phone_kit.dart';

const _user = '00000000-0000-4000-8000-000000000001';

final _prf = Uint8List.fromList(List.filled(32, 7));
final _credential = Uint8List(16);

class _Asserter implements KmPasskeyAsserter {
  @override
  Future<KmPasskeyAssertion> assertion(KmPasskeyOptions options, Uint8List prfInput, Uri server) async => KmPasskeyAssertion(
    credentialId: _credential,
    authenticatorData: Uint8List(37),
    clientData: Uint8List(1),
    signature: Uint8List(1),
    userHandle: uuidBytes(_user),
    prfOutput: Uint8List.fromList(_prf),
  );
}

/// The person who keeps the sheet of a new Secret Key when asked.
class _Keeps implements KmPasskeyPrompts {
  @override
  Future<KmSecretKeyV2?> secretKey() async => null;

  @override
  Future<KmFingerprintAnswer?> fingerprint(KmFingerprintCheck check, {required bool mayHaveNothing}) async => null;

  @override
  Future<bool> takeBackRefusal() async => false;

  @override
  Future<bool> keepNewSecretKey(KmSecretKeyV2 key) async => true;
}

class _NoBrowser implements KmBrowserAuth {
  @override
  Future<Uri?> authenticate(Uri url, {required String state}) async => null;

  @override
  Future<void> cancel() async {}
}

http.Response _json(Object body) => http.Response(jsonEncode(body), 200, headers: {'content-type': 'application/json'});

http.Response _away() => http.Response(
  jsonEncode({'type': 'urn:kemlock:problem:unavailable', 'title': 'unavailable', 'status': 503}),
  503,
  headers: {'content-type': 'application/problem+json'},
);

http.Response _refused() => http.Response(
  jsonEncode({'type': 'urn:kemlock:problem:bad-request', 'title': 'bad request', 'status': 400}),
  400,
  headers: {'content-type': 'application/problem+json'},
);

void main() {
  late KmTestAccount account;
  late FakeKlavidorAccountServer server;
  late KmMemoryValues values;

  setUp(() async {
    account = await KmTestAccount.create(_user);
    server = FakeKlavidorAccountServer(userId: _user)
      ..material = account.material()
      ..passkeyWrap = {
        'wrappedKey': b64urlEncode(
          await wrapRootWithPrf(
            prfOutput: _prf,
            credentialId: _credential,
            accountId: uuidBytes(_user),
            keyVersion: 1,
            rootKey: account.root,
          ),
        ),
        'keyVersion': 1,
      };
    server.features = [...server.features, 'prf-wrap-2', 'secret-key'];
    values = KmMemoryValues();
    // The keys this phone already knows, so the old copy is taken with no comparison
    await VaultKmMarks(values).saveKeyMark(_user, KmKeyMark.of(account.bundle));
  });

  Future<KmSignedIn> signIn() async {
    final flow = KmSetupFlow(
      vaultId: 'main',
      values: values,
      clientFor: (pin) => server.client,
      deviceKeys: FakeDeviceKeys(hasHardware: false),
      trust: KmTrust(wrapper: DeviceKeysWrapper(FakeDeviceKeys(), protection: 'keystore')),
      parts: KmSetupParts(opaque: FakeKmOpaque(), deviceName: 'Klavidor on Pixel 9', deviceKind: 'kemlock-android', argon2: cheapArgon2),
      browser: _NoBrowser(),
      secretKeys: VaultKmSecretKeyStore(values),
    );
    await flow.connect('https://kem.example.com', 'me@example.com');
    return await flow.passkey(_Asserter(), prompts: _Keeps()) as KmSignedIn;
  }

  /// The server answers [route] ("METHOD /path") with [answer]; a null answer leaves it to the fake.
  void answer(Map<String, http.Response? Function()> routes) =>
      server.respond = (request) async =>
          routes['${request.method} ${request.url.path.replaceFirst('/kem/v1', '')}']?.call() ?? await server.handle(request);

  Future<void> expectNoted(KmPasskeyNotice? notice) async {
    final step = await signIn();

    expect(step.account, isNotNull);
    expect(step.passkeyNotice, notice);
    expect(step.replaceVaultKey, isTrue);
    expect(await values.load(keyKlavidorReplaceNote), {_user: 1});
  }

  test('noted when the server takes no new copy, with nothing to say about it', () async {
    server.features = [...server.features]..remove('prf-wrap-2');

    await expectNoted(null);
  });

  test('noted when the account has no Secret Key yet', () => expectNoted(KmPasskeyNotice.upgradeNeedsSecretKey));

  test('noted when the new copy could not be sent', () async {
    server.material = {
      ...server.material,
      'sealedSecretKey': b64urlEncode(
        await sealSecretKey(rootKey: account.root, accountId: uuidBytes(_user), keyVersion: 1, secretKey: KmSecretKeyV2.generate()),
      ),
    };
    answer({
      'GET /account/profile': () => _json({'userId': _user, 'email': 'me@example.com', 'hasPassword': true, 'secretKeyVersion': 2}),
      'PUT /account/passkeys/${server.passkeyId}/prf': _away,
    });

    await expectNoted(KmPasskeyNotice.copyNotReplaced);
  });

  Map<String, Object?> passwordless() => {'userId': _user, 'email': 'me@example.com', 'hasPassword': false, 'secretKeyVersion': 0};

  test('noted when the server refused the new Secret Key', () async {
    answer({'GET /account/profile': () => _json(passwordless()), 'PUT /account/secret-key': _refused});

    await expectNoted(KmPasskeyNotice.newSecretKeyNotSaved);
  });

  test('noted when the server holds no new Secret Key yet, but may still be writing it', () async {
    answer({'GET /account/profile': () => _json(passwordless()), 'PUT /account/secret-key': _away});

    await expectNoted(KmPasskeyNotice.newSecretKeyUnconfirmed);
  });

  test('noted when there is no telling whether the server took the new Secret Key', () async {
    var sent = false;
    answer({
      'GET /account/profile': () => _json(passwordless()),
      'PUT /account/secret-key': () {
        sent = true;
        return _away();
      },
      'GET /account/keys': () => sent ? _away() : null,
    });

    await expectNoted(KmPasskeyNotice.newSecretKeyUnconfirmed);
  });
}
