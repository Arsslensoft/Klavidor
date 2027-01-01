// Which Secret Key a sign-in from this phone uses and keeps: after the vault key was replaced, when the kept key is old,
// when the server took a key whose answer was lost, and that a key which opened nothing is never kept.
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/account/encoding.dart';
import 'package:klavidor/crypto/account/prf_wrap.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/klavidor/km_auth_api.dart' show KmPasskeyOptions;
import 'package:klavidor/features/sync/klavidor/km_models.dart' show KlavidorServer;
import 'package:klavidor/features/sync/klavidor/km_passkey.dart';
import 'package:klavidor/features/sync/klavidor/km_rotation.dart' show keyKlavidorRotation;
import 'package:klavidor/features/sync/klavidor/km_secret_key_entry.dart';
import 'package:klavidor/features/sync/klavidor/km_signin.dart';
import 'package:klavidor/features/sync/klavidor/km_sso.dart' show KmBrowserAuth;
import 'package:klavidor/features/sync/klavidor/km_trust.dart';
import 'package:klavidor/features/sync/klavidor_flow.dart';
import 'package:klavidor/platform/device_keys.dart';
import 'package:klavidor_core/features/sync/klavidor/km_rotation_state.dart';

import '../../../fakes/fake_device_keys.dart';
import 'fake_klavidor_accounts.dart';
import 'km_phone_kit.dart';

const _password = 'correct horse battery staple';
const _email = 'me@example.com';
const _address = 'https://kem.example.com';
const _user = '00000000-0000-4000-8000-000000000001';
final _server = Uri.parse(_address);

KmSetupFlow _flow(FakeKlavidorAccountServer server, KmMemoryValues values, {Set<String>? missed}) => KmSetupFlow(
  missedPendingKeys: missed,
  vaultId: 'main',
  values: values,
  clientFor: (pin) => server.client,
  deviceKeys: FakeDeviceKeys(hasHardware: false),
  trust: KmTrust(wrapper: DeviceKeysWrapper(FakeDeviceKeys(), protection: 'keystore')),
  parts: KmSetupParts(opaque: FakeKmOpaque(), deviceName: 'Klavidor on Pixel 9', deviceKind: 'kemlock-android', argon2: cheapArgon2),
  browser: _NoBrowser(),
  secretKeys: VaultKmSecretKeyStore(values),
);

KmSecretKeyEntry _typed(KmSecretKeyV2 key) => parseKmSecretKeyEntry(key.format(), expectedVersion: 2);

/// Signs in with the password (and [typed]), and keeps the sign-in as the setup sheet does.
Future<void> _signIn(KmSetupFlow flow, {KmSecretKeyV2? typed}) async {
  await flow.connect(_address, _email);
  final step = await flow.password(_password, secretKey: typed == null ? null : _typed(typed)) as KmSignedIn;
  await flow.finish(step.session, step.account!, trustPhone: false, signed: step);
}

void main() {
  late KmTestAccount account;
  late FakeKlavidorAccountServer server;
  late KmMemoryValues values;
  late VaultKmSecretKeyStore store;

  setUp(() async {
    account = await KmTestAccount.create(_user);
    server = FakeKlavidorAccountServer(userId: _user);
    values = KmMemoryValues();
    store = VaultKmSecretKeyStore(values);
  });

  test('the key typed at a sign-in that went through is kept, with its version, and opens the next one', () async {
    final key = KmSecretKeyV2.generate();
    await server.registerWithSecretKey(_password, account, key);

    await _signIn(_flow(server, values), typed: key);

    expect(await store.accountIdFor(_server, _email), _user);
    expect((await store.loadSecretKeyV2(_server, _user))!.format(), key.format());
    expect(await store.secretKeyKeyVersion(_server, _user), 1);
    expect(await store.minSecretKeyVersion(_server, _email), 2);

    await _signIn(_flow(server, values));
  });

  test('after the vault key was replaced on this phone, the next password sign-in uses the new key', () async {
    final old = KmSecretKeyV2.generate();
    await server.registerWithSecretKey(_password, account, old);
    await _signIn(_flow(server, values), typed: old);

    // A replacement keeps its new key by account id, with the new key version, and the server then holds the account under it
    final next = KmSecretKeyV2.generate();
    await store.keep(_server, userId: _user, email: _email, v2: next, keyVersion: 2);
    await store.pinSecretKeyVersion(_server, _email, 2);
    final replaced = await KmTestAccount.create(_user, keyVersion: 2);
    await server.registerWithSecretKey(_password, replaced, next);

    await _signIn(_flow(server, values));

    expect((await store.loadSecretKeyV2(_server, _user))!.format(), next.format());
    expect(await store.secretKeyKeyVersion(_server, _user), 2);
  });

  test('a kept key replaced elsewhere is said, and the typed new one signs in and replaces it', () async {
    final old = KmSecretKeyV2.generate();
    await server.registerWithSecretKey(_password, account, old);
    await _signIn(_flow(server, values), typed: old);
    final next = KmSecretKeyV2.generate();
    await server.registerWithSecretKey(_password, await KmTestAccount.create(_user, keyVersion: 2), next);

    final flow = _flow(server, values);
    await flow.connect(_address, _email);
    expect(flow.holdsSecretKey, isTrue);
    await expectLater(
      flow.password(_password),
      throwsA(isA<KmSignInError>().having((e) => e.usedHeldSecretKey, 'usedHeldSecretKey', isTrue)),
    );
    expect((await store.loadSecretKeyV2(_server, _user))!.format(), old.format(), reason: 'nothing proved another');

    await _signIn(_flow(server, values), typed: next);

    expect((await store.loadSecretKeyV2(_server, _user))!.format(), next.format());
    expect(await store.secretKeyKeyVersion(_server, _user), 2);
  });

  test('a key kept aside that the server did take signs in and becomes the kept one', () async {
    final key = KmSecretKeyV2.generate();
    await store.savePending(_server, _email, KmSecretKeyV2.generate());
    await store.savePending(_server, _email, key);
    await store.savePending(_server, _email, KmSecretKeyV2.generate());
    await server.registerWithSecretKey(_password, account, key);

    await _signIn(_flow(server, values));

    expect((await store.loadSecretKeyV2(_server, _user))!.format(), key.format());
    expect(await store.pending(_server, _email), isEmpty);
  });

  test('the key of a replacement that never got its answer is tried first at a sign-in', () async {
    final old = KmSecretKeyV2.generate();
    await server.registerWithSecretKey(_password, account, old);
    final flow = _flow(server, values);
    await flow.connect(_address, _email);
    final step = await flow.password(_password, secretKey: _typed(old)) as KmSignedIn;
    final next = KmSecretKeyV2.generate();
    await values.save(
      keyKlavidorRotation,
      KmRotationJournal(
        rotationId: 'b1000000-0000-4000-8000-000000000001',
        createdAt: DateTime.utc(2026, 12, 26),
        oldAccount: step.account!,
        newAccount: step.account!,
        newSecretKey: next,
        email: _email,
      ).toJson(),
    );
    await flow.finish(step.session, step.account!, trustPhone: false, signed: step);
    // The server did take the replacement
    await server.registerWithSecretKey(_password, await KmTestAccount.create(_user, keyVersion: 2), next);
    final starts = server.opaqueStarts;

    await _signIn(_flow(server, values));

    expect(server.opaqueStarts, starts + 1, reason: 'the first key tried opened it');
    expect((await store.loadSecretKeyV2(_server, _user))!.format(), next.format());
  });

  /// A phone that keeps the old key of an unfinished replacement, whose new key is [next]; the server took it, and the
  /// account's passkey copy is under [next].
  Future<({KmSetupFlow flow, Uint8List prf, Uint8List credential})> replaced(KmSecretKeyV2 next) async {
    final old = KmSecretKeyV2.generate();
    await server.registerWithSecretKey(_password, account, old);
    final first = _flow(server, values);
    await first.connect(_address, _email);
    final step = await first.password(_password, secretKey: _typed(old)) as KmSignedIn;
    await values.save(
      keyKlavidorRotation,
      KmRotationJournal(
        rotationId: 'b1000000-0000-4000-8000-000000000001',
        createdAt: DateTime.utc(2026, 12, 26),
        oldAccount: step.account!,
        newAccount: step.account!,
        newSecretKey: next,
        email: _email,
      ).toJson(),
    );
    await first.finish(step.session, step.account!, trustPhone: false, signed: step);
    await server.registerWithSecretKey(_password, account, next);
    final prf = Uint8List.fromList(List.filled(32, 7));
    final credential = Uint8List(16);
    final flow = _flow(server, values);
    await flow.connect(_address, _email);
    return (flow: flow, prf: prf, credential: credential);
  }

  Future<void> copyUnder(KmSecretKeyV2 key, Uint8List prf, Uint8List credential) async {
    server.passkeyWrap = {
      'wrappedKey': b64urlEncode(
        await wrapRootWithPrfV2(
          prfOutput: prf,
          secretKey: key.bytes,
          credentialId: credential,
          accountId: uuidBytes(_user),
          keyVersion: 1,
          rootKey: account.root,
        ),
      ),
      'keyVersion': 1,
      'wrapVersion': 2,
    };
  }

  test('a passkey’s copy is opened with the key of an unfinished replacement, and the person isn’t asked', () async {
    final next = KmSecretKeyV2.generate();
    final (:flow, :prf, :credential) = await replaced(next);
    await copyUnder(next, prf, credential);
    final prompts = _Prompts();

    final step = await flow.passkey(_Passkey(credential, prf), prompts: prompts) as KmSignedIn;

    expect(step.account, isNotNull);
    expect(prompts.asked, 0);
    await flow.finish(step.session, step.account!, trustPhone: false, signed: step);
    expect((await store.loadSecretKeyV2(_server, _user))!.format(), next.format());
  });

  test('when that key doesn’t open the copy either, the next try asks the person', () async {
    final typed = KmSecretKeyV2.generate();
    final (:flow, :prf, :credential) = await replaced(KmSecretKeyV2.generate());
    await copyUnder(typed, prf, credential);
    final prompts = _Prompts(KmSecretKeyV2.fromBytes(typed.bytes));

    final first = await flow.passkey(_Passkey(credential, prf), prompts: prompts) as KmSignedIn;
    expect(first.account, isNull);
    expect(prompts.asked, 0);
    expect(flow.pendingKeyMissed, isTrue);

    final second = await flow.passkey(_Passkey(credential, prf), prompts: prompts) as KmSignedIn;
    expect(second.account, isNotNull);
    expect(prompts.asked, 1);
    expect(flow.pendingKeyMissed, isFalse);

    // A sheet opened again asks at once too
    final again = _flow(server, values, missed: flow.missedPendingKeys);
    await again.connect(_address, _email);
    final third = await again.passkey(_Passkey(credential, prf), prompts: prompts) as KmSignedIn;
    expect(third.account, isNotNull);
    expect(prompts.asked, 2);
  });

  test('a passkey of another account leaves a password sign-in of the typed address its own key', () async {
    final key = KmSecretKeyV2.generate();
    await server.registerWithSecretKey(_password, account, key);
    await _signIn(_flow(server, values), typed: key);

    final flow = _flow(server, values);
    await flow.connect(_address, _email);
    await expectLater(flow.passkey(_OtherPasskey()), throwsA(isA<KmPasskeyOfAnotherAccount>()));
    expect(server.passkeyVerifies, isEmpty);
    await flow.password(_password);
  });

  test('the sign-in is told whose address was typed, whether or not a key is held for that account', () async {
    final flow = _flow(server, values);

    await flow.connect(_address, _email, accountId: _user);

    expect(flow.holdsSecretKey, isFalse);
    expect(flow.signIn.secretKeyAccountId, _user);
  });

  test('after "Turn off", a refusal says that a Secret Key may be wanted', () async {
    await server.registerWithSecretKey(_password, account, KmSecretKeyV2.generate());
    await store.pinSecretKeyVersion(_server, _email, 2);
    await store.savePending(_server, _email, KmSecretKeyV2.generate());
    final flow = _flow(server, values);
    await flow.connect(_address, _email);

    await expectLater(
      flow.password(_password),
      throwsA(isA<KmSignInError>().having((e) => e.secretKeyMayBeMissing, 'secretKeyMayBeMissing', isTrue)),
    );
  });

  test('signing in again after the server moved finds the key under its new address, only for a listed one', () async {
    final key = KmSecretKeyV2.generate();
    await server.registerWithSecretKey(_password, account, key);
    await _signIn(_flow(server, values), typed: key);
    const moved = 'https://kem.example.net';

    final unlisted = _flow(server, values);
    await unlisted.connect(moved, _email, accountId: _user);
    expect(unlisted.holdsSecretKey, isFalse);

    final flow = _flow(server, values);
    await flow.connect(
      moved,
      _email,
      accountId: _user,
      servers: const [KlavidorServer(url: moved)],
    );
    expect(flow.holdsSecretKey, isTrue);
  });

  test('a typed key that opened nothing is not kept by a later way in', () async {
    await server.registerOpaque(_password, account);
    final flow = _flow(server, values);
    await flow.connect(_address, _email);
    await expectLater(flow.password(_password, secretKey: _typed(KmSecretKeyV2.generate())), throwsA(anything));

    final step = await flow.password(_password) as KmSignedIn;
    await flow.finish(step.session, step.account!, trustPhone: false, signed: step);

    expect(await store.loadSecretKeyV2(_server, _user), isNull);
    expect(await store.minSecretKeyVersion(_server, _email), 0);
  });

  group('after a server was restored from a backup', () {
    final older = KmSecretKey.generate();
    final newer = KmSecretKeyV2.generate();

    /// The phone held both keys and had pinned the newer, and the person said the server was restored.
    Future<void> restored() async {
      await store.keep(_server, userId: _user, email: _email, v1: older, v2: newer, keyVersion: 1);
      await store.pinSecretKeyVersion(_server, _email, 2);
      await store.forgetServerProof(_server, _email);
    }

    test('the older key this phone holds opens an account that was on it, and the newer one is set aside', () async {
      await server.registerWithOldSecretKey(_password, account, older);
      await restored();

      await _signIn(_flow(server, values));

      expect((await store.loadSecretKey(_server, _user))!.format(), older.format());
      expect(await store.loadSecretKeyV2(_server, _user), isNull);
      expect(await store.pending(_server, _email), [newer]);
    });

    test('the password alone opens an account with no key, and the phone’s keys are set aside, never dropped', () async {
      await server.registerOpaque(_password, account);
      await restored();

      await _signIn(_flow(server, values));

      expect(await store.loadSecretKey(_server, _user), isNull);
      expect(await store.loadSecretKeyV2(_server, _user), isNull);
      expect((await store.asideSecretKey(_server, _user))!.format(), older.format());
      expect(await store.pending(_server, _email), [newer]);

      // Restored again, from a later backup: the key set aside still opens it, and is held again
      await server.registerWithOldSecretKey(_password, account, older);
      await _signIn(_flow(server, values));

      expect((await store.loadSecretKey(_server, _user))!.format(), older.format());
    });

    test('a 128-bit key typed by hand sets the newer one aside', () async {
      await server.registerWithOldSecretKey(_password, account, older);
      await store.keep(_server, userId: _user, email: _email, v2: newer, keyVersion: 1);
      await store.forgetServerProof(_server, _email);
      final flow = _flow(server, values);
      await flow.connect(_address, _email);

      final step = await flow.password(_password, secretKey: parseKmSecretKeyEntry(older.format(), expectedVersion: 1)) as KmSignedIn;
      await flow.finish(step.session, step.account!, trustPhone: false, signed: step);

      expect(await store.loadSecretKeyV2(_server, _user), isNull);
      expect(await store.pending(_server, _email), [newer]);
    });

    test('a password typed wrong is not called a missing key, also once a key was added', () async {
      await server.registerWithSecretKey(_password, account, newer);
      await restored();
      Future<void> refused() async {
        final flow = _flow(server, values);
        await flow.connect(_address, _email);
        await expectLater(
          flow.password('not the password'),
          throwsA(
            isA<KmSignInError>()
                .having((e) => e.issue, 'issue', KmSignInIssue.wrongPassword)
                .having((e) => e.secretKeyMayBeMissing, 'secretKeyMayBeMissing', isFalse),
          ),
        );
      }

      // No version is pinned: the older key and the password alone are tried too
      server.opaqueStarts = 0;
      await refused();
      expect(server.opaqueStarts, 3);

      // A key added since pins it again
      await store.pinSecretKeyVersion(_server, _email, 2);
      server.opaqueStarts = 0;
      await refused();
      expect(server.opaqueStarts, 1);
    });
  });
}

class _NoBrowser implements KmBrowserAuth {
  @override
  Future<Uri?> authenticate(Uri url, {required String state}) async => null;

  @override
  Future<void> cancel() async {}
}

/// The account's own passkey, which gives [prf].
class _Passkey implements KmPasskeyAsserter {
  _Passkey(this.credential, this.prf);

  final Uint8List credential;
  final Uint8List prf;

  @override
  Future<KmPasskeyAssertion> assertion(KmPasskeyOptions options, Uint8List prfInput, Uri server) async => KmPasskeyAssertion(
    credentialId: credential,
    authenticatorData: Uint8List(37),
    clientData: Uint8List(1),
    signature: Uint8List(1),
    userHandle: uuidBytes(_user),
    prfOutput: Uint8List.fromList(prf),
  );
}

/// A person who gives [key] when asked for the Secret Key, counted.
class _Prompts implements KmPasskeyPrompts {
  _Prompts([this.key]);

  final KmSecretKeyV2? key;
  var asked = 0;

  @override
  Future<KmSecretKeyV2?> secretKey() async {
    asked++;
    final held = key;
    return held == null ? null : KmSecretKeyV2.fromBytes(held.bytes);
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

/// A passkey whose user handle names another account than the one typed.
class _OtherPasskey implements KmPasskeyAsserter {
  @override
  Future<KmPasskeyAssertion> assertion(KmPasskeyOptions options, Uint8List prfInput, Uri server) async => KmPasskeyAssertion(
    credentialId: Uint8List(16),
    authenticatorData: Uint8List(37),
    clientData: Uint8List(1),
    signature: Uint8List(1),
    userHandle: uuidBytes('00000000-0000-4000-8000-000000000002'),
    prfOutput: Uint8List(32),
  );
}
