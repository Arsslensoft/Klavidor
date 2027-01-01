// The setup sheet of Klavidor Server sync (add-klavidor-server-sync, task 5.2):
// the ways in as the server lists them, the password through OPAQUE against the
// fake server, the second step, what a refused address or downgrade says, and
// that nothing is sent while offline mode is on.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:klavidor/crypto/account/encoding.dart';
import 'package:klavidor/crypto/account/kx1.dart';
import 'package:klavidor/crypto/account/prf_wrap.dart';
import 'package:klavidor/crypto/account/sealed_box.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/crypto/account/sig1.dart' show SignContext;
import 'package:klavidor/crypto/account/sig2.dart';
import 'package:klavidor/crypto/opaque/opaque_client.dart' show OpaqueException, OpaqueFailure;
import 'package:klavidor/features/generator/word_list.dart';
import 'package:klavidor/features/settings/auto_lock.dart';
import 'package:klavidor/features/spaces/space_policies.dart';
import 'package:klavidor/features/spaces/space_policies_provider.dart';
import 'package:klavidor/features/spaces/space_state.dart';
import 'package:klavidor/features/sync/account/klavidor_marks.dart';
import 'package:klavidor/features/sync/account/klavidor_replace_note.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/klavidor/km_approvals.dart';
import 'package:klavidor/features/sync/klavidor/km_marks.dart';
import 'package:klavidor/features/sync/klavidor/km_platform_passkey.dart';
import 'package:klavidor/features/sync/klavidor/km_register.dart' show KmRegisterIssue;
import 'package:klavidor/features/sync/klavidor/km_session.dart';
import 'package:klavidor/features/sync/klavidor/km_signin.dart';
import 'package:klavidor/features/sync/klavidor/km_sso.dart';
import 'package:klavidor/features/sync/klavidor/km_trust.dart';
import 'package:klavidor/features/sync/klavidor_flow.dart';
import 'package:klavidor/features/sync/klavidor_host_factory.dart' show VaultKmValues;
import 'package:klavidor/features/sync/sync_sheet.dart';
import 'package:klavidor/features/sync/sync_store.dart';
import 'package:klavidor/platform/browser_auth.dart';
import 'package:klavidor/platform/device_keys.dart';
import 'package:klavidor/platform/platform_passkeys.dart';
import 'package:klavidor/platform/push.dart';
import 'package:klavidor/platform/security_keys.dart';
import 'package:klavidor/ui/ui.dart' show AlertSeverity, AppAlert;
import 'package:klavidor/vault/vault_controller.dart';
import 'package:klavidor_core/crypto/opaque/opaque2_client.dart' show opaque2ServerKeySigningInput;
import 'package:material_ui/material_ui.dart' show ChoiceChip, Navigator, Text, TextField, ValueKey;

import '../../../fakes/fake_device_keys.dart';
import '../../../fakes/fake_push_tokens.dart';
import '../../../fakes/fake_security_keys.dart';
import '../../../flows/flow_kit.dart' show tapOn;
import '../../../helpers/test_app.dart';
import '../../../security_key/soft_key.dart';
import '../../spaces/chain_kit.dart';
import '../sync_screen_kit.dart';
import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

const _password = 'correct horse battery staple';
const _email = 'me@example.com';
const _address = 'https://kem.example.com';

late KmTestAccount _account;

final _words = parseWordList(File('assets/data/eff_large_wordlist.txt').readAsStringSync());

/// A browser sheet where the person signs in at once.
class _Browser implements KmBrowserAuth {
  @override
  Future<Uri?> authenticate(Uri url, {required String state}) async => Uri.parse('kemlock://sso?code=code-1&state=$state');

  @override
  Future<void> cancel() async {}
}

/// Signs in with SSO on a phone with no trusted copy and asks the other devices. The sheet is left waiting.
Future<({SyncSheetKit kit, FakeKlavidorAccountServer server})> _asking(WidgetTester tester, {String? signedInAs}) async {
  final server = await _opaqueServer();
  if (signedInAs != null) server.profileEmail = signedInAs;
  server
    ..approvalWords = _words
    ..methods = {
      'methods': ['sso'],
      'sso': {'providerName': 'Example Co'},
    };
  final kit = await _open(
    tester,
    server,
    overrides: [browserAuthProvider.overrideWithValue(_Browser()), wordListProvider.overrideWith((ref) => _words)],
  );
  await _connect(tester);
  await tapButton(tester, t('klavidor.ways.sso', {'provider': 'Example Co'}));
  await tester.tap(find.text(t('klavidor.open.approval')));
  await tester.pump(const Duration(seconds: 1));
  return (kit: kit, server: server);
}

/// [_asking], and another device approves. The sheet is left on whatever follows the answer.
Future<({SyncSheetKit kit, FakeKlavidorAccountServer server})> _approved(
  WidgetTester tester, {
  String? signedInAs,
  List<String>? secondStep,
}) async {
  final (:kit, :server) = await _asking(tester, signedInAs: signedInAs);
  server.deviceSecondStep = secondStep;
  final request = server.approvals.values.single;
  final sealed = await tester.runAsync(
    () => sealBox(request.publicKey, _account.root, context: SealContext.deviceApproval, aad: approvalAad(_account.userId, request.id)),
  );
  request
    ..status = 'approved'
    ..sealedKey = sealed;
  for (var i = 0; i < 5; i++) {
    await tester.pump(const Duration(seconds: 1));
  }
  return (kit: kit, server: server);
}

/// The numbers, from 1, of the groups the sheet asks for: the ones it hides.
List<int> _asked(WidgetTester tester) => [
  for (var number = 1; number <= 12; number++)
    if (tester.widget<Text>(find.byKey(ValueKey('klavidor-compare-shown-$number'))).data == '•••••') number,
];

String _listed(List<int> numbers) =>
    t('klavidor.compare.list', {'head': numbers.sublist(0, numbers.length - 1).join(', '), 'last': numbers.last});

/// Types [groups] into the asked inputs, in order, and continues.
Future<void> _typeGroups(WidgetTester tester, List<String> groups) async {
  for (final (index, group) in groups.indexed) {
    await tester.enterText(find.byKey(ValueKey('klavidor-compare-group-$index')), group);
  }
  await tester.pump();
  await tapButton(tester, t('klavidor.continue'));
}

Future<FakeKlavidorAccountServer> _opaqueServer() async {
  final server = FakeKlavidorAccountServer(userId: _account.userId);
  await server.registerOpaque(_password, _account);
  return server;
}

/// A phone whose person closes the prompt while [refuse] is on.
class _Refusing extends FakeDeviceKeys {
  var refuse = true;

  @override
  Future<Uint8List> unwrap(String tag, Uint8List wrapped, {String? reason}) =>
      refuse ? Future.error(const DeviceKeyError(DeviceKeyProblem.cancelled)) : super.unwrap(tag, wrapped, reason: reason);
}

/// `opaque2` whose server proof never verifies, as for a password typed wrong.
class _RefusingOpaque2 implements KmOpaque2 {
  @override
  Future<({Uint8List request, Object state})> start(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async => (request: Uint8List(32), state: Object());

  @override
  Future<({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey})> finish(
    Object state,
    Uint8List authSecret,
    Uint8List response,
  ) => throw const OpaqueException(OpaqueFailure.authentication, 'the server proof does not verify');

  @override
  Future<({Uint8List request, Object state})> registerStart(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) => throw UnimplementedError();

  @override
  Future<({Uint8List upload, Uint8List exportKey})> registerFinish(Object state, Uint8List authSecret, Uint8List response) =>
      throw UnimplementedError();
}

/// The sync sheet of a vault with sync off, over [server], on the Klavidor Server choice.
Future<SyncSheetKit> _open(
  WidgetTester tester,
  FakeKlavidorAccountServer server, {
  FakeSecurityKeys? phone,
  bool hardware = false,
  PushTokens? push,
  List<Override> overrides = const [],
  Future<void> Function(SyncSheetKit kit)? before,
  KmOpaque2 opaque2 = const Opaque2KmOpaque2(),
}) async {
  final kit = SyncSheetKit(phone: phone);
  await kit.pump(
    tester,
    showSyncSheet,
    // The fake server checks each proof's time against the real clock
    clock: DateTime.now,
    overrides: [
      pushTokensProvider.overrideWithValue(push ?? FakePushTokens.none()),
      ...overrides,
      klavidorClientFactoryProvider.overrideWithValue((pin) => server.client),
      deviceKeysProvider.overrideWithValue(FakeDeviceKeys(hasHardware: hardware)),
      klavidorSetupPartsProvider.overrideWithValue(
        KmSetupParts(
          opaque: FakeKmOpaque(),
          opaque2: opaque2,
          deviceName: 'Klavidor on Pixel 9',
          deviceKind: 'kemlock-android',
          argon2: cheapArgon2,
        ),
      ),
    ],
  );
  await before?.call(kit);
  await kit.open(tester);
  await tester.tap(find.text(t('sync.where.klavidor')));
  await tester.pumpAndSettle();
  return kit;
}

/// Types the address and email and goes on to the ways in.
Future<void> _connect(WidgetTester tester, {String address = _address}) async {
  await tester.enterText(field(t('klavidor.field.server')), address);
  await tester.enterText(field(t('klavidor.field.email')), _email);
  await tester.pump();
  await tapButton(tester, t('klavidor.continue'));
}

void main() {
  setUpAll(() async {
    _account = await KmTestAccount.create('00000000-0000-4000-8000-000000000001');
  });

  testWidgets('an approved phone keeps nothing until the digits of the fingerprint are typed', (tester) async {
    final (:kit, server: _) = await _approved(tester);

    final own = _account.bundle.fingerprintDigits.split(' ');
    final asked = _asked(tester);
    expect(asked, hasLength(kmApprovalGroups));
    expect(find.text(t('klavidor.compare.body', {'groups': _listed(asked)})), findsOneWidget);
    // Every asked group has its own field, the other groups are shown and the asked ones are not
    expect(find.byKey(ValueKey('klavidor-compare-group-${asked.length - 1}')), findsOneWidget);
    expect(find.byKey(ValueKey('klavidor-compare-group-${asked.length}')), findsNothing);
    for (var number = 1; number <= 12; number++) {
      final shown = tester.widget<Text>(find.byKey(ValueKey('klavidor-compare-shown-$number'))).data;
      expect(shown, asked.contains(number) ? '•••••' : own[number - 1]);
    }
    expect(kit.settings?.klavidor, isNull);
    expect(await kit.vaultStore.loadEncryptedValue(keyKlavidorAccount, kit.session), isNull);

    await _typeGroups(tester, [for (final number in asked) own[number - 1]]);

    expect(kit.settings?.klavidor, isNotNull);
    expect(await kit.vaultStore.loadEncryptedValue(keyKlavidorAccount, kit.session), isNotNull);
  });

  testWidgets('signing in with the phone’s trusted copy leaves that copy and its key as they are', (tester) async {
    final server = await _opaqueServer();
    server.methods = {
      'methods': ['sso'],
      'sso': {'providerName': 'Example Co'},
    };
    final keys = FakeDeviceKeys();
    final trust = KmTrust(wrapper: DeviceKeysWrapper(keys, protection: 'secure-enclave'));
    final kit = await _open(
      tester,
      server,
      overrides: [browserAuthProvider.overrideWithValue(_Browser()), klavidorTrustProvider.overrideWithValue(trust)],
    );
    final blob = await tester.runAsync(
      () => trust.seal(
        // A key of the kind an iPhone makes now: an earlier one would be moved once the account is open
        tag: kmTrustTags(kmTrustTag(kit.container.read(vaultControllerProvider).vault.id, _account.userId)).first,
        rootKey: _account.root,
        accountId: uuidBytes(_account.userId),
        deviceId: uuidBytes(FakeKlavidorServer.deviceId),
        keyVersion: 1,
      ),
    );
    server.keyCopy = {'wrappedKey': b64urlEncode(blob!), 'protection': 'secure-enclave'};
    keys.calls.clear();

    await _connect(tester);
    await tapButton(tester, t('klavidor.ways.sso', {'provider': 'Example Co'}));

    expect(kit.settings?.klavidor, isNotNull);
    expect(keys.calls.where((call) => call.startsWith('create')), isEmpty);
  });

  testWidgets('closing the prompt of the trusted copy offers to try again with this phone', (tester) async {
    final server = await _opaqueServer();
    server.methods = {
      'methods': ['sso'],
      'sso': {'providerName': 'Example Co'},
    };
    final keys = _Refusing();
    final trust = KmTrust(wrapper: DeviceKeysWrapper(keys, protection: 'secure-enclave'));
    final kit = await _open(
      tester,
      server,
      overrides: [browserAuthProvider.overrideWithValue(_Browser()), klavidorTrustProvider.overrideWithValue(trust)],
    );
    final blob = await tester.runAsync(
      () => trust.seal(
        tag: kmTrustTag(kit.container.read(vaultControllerProvider).vault.id, _account.userId),
        rootKey: _account.root,
        accountId: uuidBytes(_account.userId),
        deviceId: uuidBytes(FakeKlavidorServer.deviceId),
        keyVersion: 1,
      ),
    );
    server.keyCopy = {'wrappedKey': b64urlEncode(blob!), 'protection': 'secure-enclave'};

    await _connect(tester);
    await tapButton(tester, t('klavidor.ways.sso', {'provider': 'Example Co'}));
    expect(kit.settings?.klavidor, isNull);

    keys.refuse = false;
    await tapButton(tester, t('klavidor.trust.again'));

    expect(kit.settings?.klavidor, isNotNull);
  });

  testWidgets('the account the browser signed in is asked and kept, not the address that was typed', (tester) async {
    final (:kit, :server) = await _approved(tester, signedInAs: 'ada@example.com');
    expect(server.approvals.values.single.email, 'ada@example.com');

    final own = _account.bundle.fingerprintDigits.split(' ');
    await _typeGroups(tester, [for (final number in _asked(tester)) own[number - 1]]);
    expect(kit.settings?.klavidor?.email, 'ada@example.com');
  });

  testWidgets('an approval of an account with a second step opens nothing until it is answered', (tester) async {
    final (:kit, :server) = await _approved(tester, secondStep: ['totp']);

    expect(find.text(t('klavidor.step.title')), findsOneWidget);
    expect(find.byKey(const ValueKey('klavidor-compare-confirm')), findsNothing);
    expect(await kit.vaultStore.loadEncryptedValue(keyKlavidorAccount, kit.session), isNull);

    await tester.enterText(find.byType(TextField), server.totpCode);
    await tester.pump();
    await tapButton(tester, t('klavidor.continue'));

    final own = _account.bundle.fingerprintDigits.split(' ');
    await _typeGroups(tester, [for (final number in _asked(tester)) own[number - 1]]);
    expect(kit.settings?.klavidor, isNotNull);
  });

  testWidgets('an approval whose second step went through and whose account then didn’t open is left', (tester) async {
    final (:kit, :server) = await _approved(tester, secondStep: ['totp']);
    server.respond = (request) async =>
        request.url.path.endsWith('/auth/two-factor') ? server.handle(request) : server.problem(503, 'unavailable');

    await tester.enterText(find.byType(TextField), server.totpCode);
    await tester.pump();
    await tapButton(tester, t('klavidor.continue'));
    await tapButton(tester, t('klavidor.continue'));

    expect(find.text(t('klavidor.approval.spent')), findsOneWidget);
    expect(find.text(t('klavidor.step.title')), findsNothing);
    expect(kit.settings?.klavidor, isNull);
  });

  testWidgets('one wrong group ends the sign-in and saves nothing', (tester) async {
    final (:kit, :server) = await _approved(tester);
    final own = _account.bundle.fingerprintDigits.split(' ');
    final asked = _asked(tester);
    final wrong = own[asked.last - 1] == '00000' ? '00001' : '00000';

    await _typeGroups(tester, [for (final number in asked.take(asked.length - 1)) own[number - 1], wrong]);

    expect(find.text(t('klavidor.approval.problem.fingerprintMismatch')), findsOneWidget);
    expect(server.signedOut, hasLength(1));
    expect(kit.settings?.klavidor, isNull);
    expect(await kit.vaultStore.loadEncryptedValue(keyKlavidorAccount, kit.session), isNull);
  });

  testWidgets('closing the sheet while waiting for an approval stops asking for it', (tester) async {
    final (kit: _, :server) = await _asking(tester);

    Navigator.of(tester.element(find.text(t('klavidor.open.approval')))).pop();
    // The wait ends at its next turn
    for (var i = 0; i < 4; i++) {
      await tester.pump(const Duration(seconds: 1));
    }
    final polled = server.polls;
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(seconds: 1));
    }

    expect(server.polls, polled);
  });

  testWidgets('an approval that matched but can’t be kept ends its session', (tester) async {
    final (:kit, :server) = await _approved(tester);
    final own = _account.bundle.fingerprintDigits.split(' ');
    final asked = _asked(tester);
    // The vault's key is gone, as once it locked: nothing can be sealed with it
    kit.session.secretKey.fillRange(0, kit.session.secretKey.length, 0);

    await _typeGroups(tester, [for (final number in asked) own[number - 1]]);

    expect(server.signedOut, hasLength(1));
    expect(kit.settings?.klavidor, isNull);
  });

  testWidgets('an approval whose fingerprint does not match is dropped and its session ended', (tester) async {
    final (:kit, :server) = await _approved(tester);

    await tapButton(tester, t('klavidor.compare.differ'));

    expect(find.text(t('klavidor.compare.rejected')), findsOneWidget);
    expect(server.signedOut, hasLength(1));
    expect(kit.settings?.klavidor, isNull);
    expect(await kit.vaultStore.loadEncryptedValue(keyKlavidorAccount, kit.session), isNull);
  });

  testWidgets('signs in with the master password, seals the session and turns sync on', (tester) async {
    final server = await _opaqueServer();
    final kit = await _open(tester, server);

    await _connect(tester);
    expect(find.text(t('klavidor.ways.title')), findsOneWidget);
    await tester.enterText(field(t('klavidor.field.password')), _password);
    await tester.pump();
    await tapButton(tester, t('klavidor.signIn'));

    final target = kit.settings?.klavidor;
    expect(target, isNotNull);
    expect(target!.email, _email);
    expect(target.accountId, _account.userId);
    expect(target.home.url, _address);
    final session = await kit.vaultStore.loadEncryptedValue(keyKlavidorSession, kit.session);
    expect(session, isA<Map<String, Object?>>());
    final account = await kit.vaultStore.loadEncryptedValue(keyKlavidorAccount, kit.session);
    expect((account! as Map<String, Object?>)['opaqueEnrolled'], isTrue);
    expect(find.text(t('klavidor.on.body', {'host': 'kem.example.com', 'email': _email})), findsOneWidget);
    for (final request in server.requests) {
      expect(request.body, isNot(contains(_password)));
    }
  });

  testWidgets('a push channel that never gives its token holds nothing up', (tester) async {
    await _open(tester, await _opaqueServer(), push: FakePushTokens(silent: true));

    await _connect(tester);
    expect(find.text(t('klavidor.ways.title')), findsOneWidget);
  });

  testWidgets('a key made on this phone that the server never took does not lock the account out', (tester) async {
    final server = await _opaqueServer();
    final kit = await _open(
      tester,
      server,
      before: (kit) =>
          VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session))
              .savePending(Uri.parse(_address), _email, KmSecretKeyV2.generate()),
    );

    await _connect(tester);
    await tester.enterText(field(t('klavidor.field.password')), _password);
    await tester.pump();
    await tapButton(tester, t('klavidor.signIn'));

    expect(server.opaqueStarts, 2, reason: 'with the key first, then the password alone');
    expect(kit.settings?.klavidor?.accountId, _account.userId);
  });

  testWidgets('a wrong password says it may be that or a missing Secret Key, and turns nothing on', (tester) async {
    final kit = await _open(tester, await _opaqueServer());

    await _connect(tester);
    await tester.enterText(field(t('klavidor.field.password')), 'not the password');
    await tester.pump();
    // Offered to a phone that holds no key for the account, and left empty here
    expect(field(t('klavidor.field.secretKeyOptional')), findsOneWidget);
    await tapButton(tester, t('klavidor.signIn'));

    expect(find.text(t('klavidor.signin.wrongPasswordOrSecretKey')), findsOneWidget);
    expect(kit.settings?.klavidor, isNull);
  });

  // A phone that only signs in with `opaque2` here: a server that refuses it may have been restored, and one that shows
  // another identity than the pinned one may have been set up again
  for (final (wayOut, sameIdentity) in const [('serverRestored', true), ('setUpAgain', false)]) {
    testWidgets('the way out "$wayOut" does nothing before its second button', (tester) async {
      final server = await _opaqueServer();
      final identity = (await tester.runAsync(Sig2.generate))!;
      final kx1 = (await tester.runAsync(Kx1.generate))!;
      final signature = (await tester.runAsync(
        () => Sig2.sign(identity.privateKey, opaque2ServerKeySigningInput(1, kx1.publicKey), context: SignContext.opaque2ServerKey),
      ))!;
      server.respond = (request) async => switch (request.url.path) {
        final path when path.endsWith('/auth/prelogin') => server.answer({
          'kdf': {'memoryKib': 65536, 'iterations': 3, 'parallelism': 4, 'salt': b64urlEncode(fakeSalt)},
          'authProtocolVersion': 2,
          'opaqueEpoch': 1,
          'serverIdentityPublic': b64urlEncode(identity.publicKey),
          'serverKx1Public': b64urlEncode(kx1.publicKey),
          'serverKx1Sig': b64urlEncode(signature),
        }),
        '/kem/v2/auth/login/start' => server.answer({'loginState': 'LS', 'response': b64urlEncode(Uint8List(32))}),
        _ => await server.handle(request),
      };
      final url = Uri.parse(_address);
      late VaultKmSecretKeyStore store;
      await _open(
        tester,
        server,
        opaque2: _RefusingOpaque2(),
        before: (kit) async {
          store = VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session));
          await store.pinAuthProtocolVersion(url, _email, 2);
          await store.pinOpaque2ServerKey(url, sameIdentity ? identity.publicKey : Uint8List(Sig2.publicKeyLength));
        },
      );
      await _connect(tester);
      await tester.enterText(field(t('klavidor.field.password')), _password);
      await tester.pump();
      await tapButton(tester, t('klavidor.signIn'));

      Future<void> press(String key) async {
        final finder = find.byKey(ValueKey(key));
        await tester.ensureVisible(finder);
        await tester.tap(finder);
        await tester.pumpAndSettle();
      }

      Future<(int, bool, bool)> held() async => (
        await store.minAuthProtocolVersion(url, _email),
        await store.restored(url, _email),
        await store.identityKey(url, const []) != null,
      );

      await press('klavidor-$wayOut');
      await press('klavidor-$wayOut-cancel');
      await press('klavidor-$wayOut');
      expect(find.text(t('klavidor.$wayOut.warning')), findsOneWidget);
      expect(await held(), (2, false, true));

      await press('klavidor-$wayOut-confirm');
      expect(await held(), sameIdentity ? (1, true, true) : (2, false, false));
    });
  }

  testWidgets('a phone that keeps a Secret Key still takes another one, typed', (tester) async {
    final server = await _opaqueServer();
    // The account's key was replaced on another device since this phone kept its own
    final next = KmSecretKeyV2.generate();
    await server.registerWithSecretKey(_password, _account, next);
    final kit = await _open(
      tester,
      server,
      before: (kit) =>
          VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session))
              .keep(Uri.parse(_address), userId: _account.userId, email: _email, v2: KmSecretKeyV2.generate(), keyVersion: 1),
    );

    await _connect(tester);
    expect(field(t('klavidor.field.secretKeyOptional')), findsNothing, reason: 'the kept one is used unless another is typed');
    await tester.ensureVisible(find.byKey(const ValueKey('klavidor-other-secret-key')));
    await tester.tap(find.byKey(const ValueKey('klavidor-other-secret-key')));
    await tester.pumpAndSettle();
    await tester.enterText(field(t('klavidor.field.password')), _password);
    await tester.enterText(field(t('klavidor.field.secretKeyOther')), next.format());
    await tester.pump();
    await tapButton(tester, t('klavidor.signIn'));

    expect(kit.settings?.klavidor?.accountId, _account.userId);
    final store = VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session));
    expect((await store.loadSecretKeyV2(Uri.parse(_address), _account.userId))!.format(), next.format());
  });

  testWidgets('older keys than this phone saw turn nothing on until the person takes them', (tester) async {
    final kit = await _open(tester, await _opaqueServer());
    final marks = VaultKmMarks(VaultKmValues(kit.vaultStore, kit.session));
    await marks.saveKeyMark(_account.userId, const KmKeyMark(keyVersion: 99, fingerprint: 'newer keys'));

    await _connect(tester);
    await tester.enterText(field(t('klavidor.field.password')), _password);
    await tester.pump();
    await tapButton(tester, t('klavidor.signIn'));

    expect(find.text(t('klavidor.keysWentBack.body')), findsOneWidget);
    expect(kit.settings?.klavidor, isNull);
    expect((await marks.keyMark(_account.userId))!.keyVersion, 99);

    await tapOn(tester, find.byKey(const ValueKey('klavidor-take-server-keys')));
    await tapButton(tester, t('klavidor.signIn'));

    expect(kit.settings?.klavidor, isNotNull);
    expect((await marks.keyMark(_account.userId))!.keyVersion, lessThan(99));
  });

  testWidgets('a phone signed in before marks were kept takes its stored keys as seen', (tester) async {
    final kit = await _open(tester, await _opaqueServer());
    // What an earlier version left: the account's keys, and no mark
    await kit.vaultStore.saveEncryptedValue(keyKlavidorAccount, {
      'accountId': _account.userId,
      'keyVersion': 99,
      'rootKey': b64urlEncode(_account.root),
      'kx1PrivateKey': b64urlEncode(_account.kx1.privateKey),
      'sig1PrivateKey': b64urlEncode(_account.sig1.privateKey),
      'kx1PublicKey': b64urlEncode(_account.kx1.publicKey),
      'sig1PublicKey': b64urlEncode(_account.sig1.publicKey),
    }, kit.session);
    await kit.sync.load(kit.session);

    final marks = VaultKmMarks(VaultKmValues(kit.vaultStore, kit.session));
    expect((await marks.keyMark(_account.userId))!.keyVersion, 99);

    await _connect(tester);
    await tester.enterText(field(t('klavidor.field.password')), _password);
    await tester.pump();
    await tapButton(tester, t('klavidor.signIn'));
    expect(find.text(t('klavidor.keysWentBack.body')), findsOneWidget);
    expect(kit.settings?.klavidor, isNull);
  });

  testWidgets('a second step answered too late says so and goes back to the password', (tester) async {
    final server = await _opaqueServer();
    server.secondStep = ['totp'];
    final kit = await _open(tester, server);
    await _connect(tester);
    await tester.enterText(field(t('klavidor.field.password')), _password);
    await tester.pump();
    await tapButton(tester, t('klavidor.signIn'));
    server.respond = (request) async =>
        request.url.path.endsWith('/auth/two-factor') ? server.problem(400, 'challenge-expired') : server.handle(request);

    await tester.enterText(field(t('klavidor.step.code')), server.totpCode);
    await tester.pump();
    await tapButton(tester, t('klavidor.continue'));

    expect(find.text(t('klavidor.signin.challengeExpired')), findsOneWidget);
    expect(field(t('klavidor.field.password')), findsOneWidget);
    expect(kit.settings?.klavidor, isNull);
  });

  testWidgets('a second step is a code, and the sign-in finishes with it', (tester) async {
    final server = await _opaqueServer();
    server.secondStep = ['totp'];
    final kit = await _open(tester, server);

    await _connect(tester);
    await tester.enterText(field(t('klavidor.field.password')), _password);
    await tester.pump();
    await tapButton(tester, t('klavidor.signIn'));
    expect(find.text(t('klavidor.step.title')), findsOneWidget);

    await tester.enterText(field(t('klavidor.step.code')), server.totpCode);
    await tester.pump();
    await tapButton(tester, t('klavidor.continue'));

    expect(kit.settings?.klavidor, isNotNull);
  });

  group('a second step', () {
    /// Signs in with the password against [server], which then owes its second step.
    Future<SyncSheetKit> toSecondStep(WidgetTester tester, FakeKlavidorAccountServer server, {FakeSecurityKeys? phone}) async {
      final kit = await _open(
        tester,
        server,
        phone: phone,
        overrides: [platformPasskeysProvider.overrideWithValue(_Passkeys(supported: false))],
      );
      await _connect(tester);
      await tester.enterText(field(t('klavidor.field.password')), _password);
      await tester.pump();
      await tapButton(tester, t('klavidor.signIn'));
      return kit;
    }

    Finder chip(String label) => find.widgetWithText(ChoiceChip, label);

    testWidgets('an emailed code is asked of the server once, when email is the only method, and can be asked again', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = ['email'];
      final kit = await toSecondStep(tester, server);

      expect(find.text(t('klavidor.step.title')), findsOneWidget);
      expect(server.emailsSent, 1);
      expect(find.text(t('klavidor.step.emailSent')), findsOneWidget);
      await tapButton(tester, t('klavidor.step.sendAgain'));
      expect(server.emailsSent, 2);

      await tester.enterText(field(t('klavidor.step.code')), server.emailCode);
      await tester.pump();
      await tapButton(tester, t('klavidor.continue'));
      expect(kit.settings?.klavidor, isNotNull);
    });

    testWidgets('choosing email among other methods asks for the code then, and only then', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = ['totp', 'email'];
      final kit = await toSecondStep(tester, server);

      expect(server.emailsSent, 0, reason: 'the authenticator comes first, and nothing is mailed for it');
      expect(chip(t('klavidor.step.totp')), findsOneWidget);
      await tester.tap(chip(t('klavidor.step.email')));
      await tester.pumpAndSettle();
      expect(server.emailsSent, 1);
      // Going away and back doesn't mail a second code on its own
      await tester.tap(chip(t('klavidor.step.totp')));
      await tester.pumpAndSettle();
      await tester.tap(chip(t('klavidor.step.email')));
      await tester.pumpAndSettle();
      expect(server.emailsSent, 1);

      await tester.enterText(field(t('klavidor.step.code')), server.emailCode);
      await tester.pump();
      await tapButton(tester, t('klavidor.continue'));
      expect(kit.settings?.klavidor, isNotNull);
    });

    testWidgets('a mail the server refuses is said, and Send the code tries again', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = ['email'];
      server.emailsRefused = 1;
      await toSecondStep(tester, server);

      expect(server.emailsSent, 0);
      expect(find.text(t('klavidor.step.emailSent')), findsNothing);
      expect(find.byType(AppAlert), findsOneWidget);
      await tapButton(tester, t('klavidor.step.send'));
      expect(server.emailsSent, 1);
      expect(find.text(t('klavidor.step.emailSent')), findsOneWidget);
    });

    testWidgets('"Use the recovery code" is always there, and its code signs the account in', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = ['totp'];
      final kit = await toSecondStep(tester, server);

      await tapButton(tester, t('klavidor.step.useRecovery'));
      expect(find.text(t('klavidor.step.recoveryTitle')), findsOneWidget);
      expect(find.text(t('klavidor.step.recoveryBody')), findsOneWidget);
      await tester.enterText(field(t('klavidor.step.recoveryCode')), ' ${server.recoveryCode} ');
      await tester.pump();
      await tapButton(tester, t('klavidor.continue'));
      expect(kit.settings?.klavidor, isNotNull);
    });

    testWidgets('the recovery code can be left for the other methods', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = ['totp'];
      await toSecondStep(tester, server);

      await tapButton(tester, t('klavidor.step.useRecovery'));
      await tapButton(tester, t('klavidor.step.otherMethod'));
      expect(field(t('klavidor.step.code')), findsOneWidget);
      expect(find.text(t('klavidor.step.useRecovery')), findsOneWidget);
    });

    testWidgets('a wrong recovery code is refused and nothing is turned on', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = ['totp'];
      final kit = await toSecondStep(tester, server);

      await tapButton(tester, t('klavidor.step.useRecovery'));
      await tester.enterText(field(t('klavidor.step.recoveryCode')), 'not the code');
      await tester.pump();
      await tapButton(tester, t('klavidor.continue'));
      expect(kit.settings?.klavidor, isNull);
      expect(find.byType(AppAlert), findsOneWidget);
      // Not "wrong email or password": both were taken
      expect(find.text(t('klavidor.step.notAccepted')), findsOneWidget);
    });

    testWidgets('an account that offers only methods the phone can\'t answer still gets the recovery code', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = ['duo'];
      final kit = await toSecondStep(tester, server);

      expect(find.text(t('klavidor.step.recoveryTitle')), findsOneWidget);
      expect(find.text(t('klavidor.step.unsupported', {'methods': 'duo'})), findsOneWidget);
      expect(find.text(t('klavidor.step.otherMethod')), findsNothing, reason: 'there is no other method to go back to');
      await tester.enterText(field(t('klavidor.step.recoveryCode')), server.recoveryCode);
      await tester.pump();
      await tapButton(tester, t('klavidor.continue'));
      expect(kit.settings?.klavidor, isNotNull);
    });

    testWidgets('a server that lists no method at all (mail off) shows the recovery code', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = [];
      final kit = await toSecondStep(tester, server);

      expect(find.text(t('klavidor.step.noMethods')), findsOneWidget);
      await tester.enterText(field(t('klavidor.step.recoveryCode')), server.recoveryCode);
      await tester.pump();
      await tapButton(tester, t('klavidor.continue'));
      expect(kit.settings?.klavidor, isNotNull);
    });

    testWidgets('a security key is a choice where the phone reaches keys, with its own button', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = ['totp', 'webauthn'];
      await toSecondStep(tester, server, phone: FakeSecurityKeys());

      await tester.tap(chip(t('klavidor.step.securityKey')));
      await tester.pumpAndSettle();
      expect(find.text(t('klavidor.key.use')), findsOneWidget);
      expect(find.text(t('klavidor.continue')), findsNothing, reason: 'a key has no code to type');
      expect(find.text(t('klavidor.step.useRecovery')), findsOneWidget);
    });

    testWidgets('the security key button signs the answer with the key alone and signs in', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = ['totp', 'webauthn'];
      final phone = FakeSecurityKeys();
      // A key with no PIN, holding the credential the server lists, for the server's own name
      final soft = SoftKey()
        ..made.add(
          SoftCredential(
            id: b64urlDecode(FakeKlavidorAccountServer.securityKeyId),
            rpId: 'kem.example.com',
            withUv: Uint8List.fromList(List.generate(32, (i) => i + 1)),
            withoutUv: Uint8List.fromList(List.generate(32, (i) => i + 90)),
            hmacSecret: true,
          ),
        );
      final kit = await toSecondStep(tester, server, phone: phone);

      await tester.tap(chip(t('klavidor.step.securityKey')));
      await tester.pumpAndSettle();
      phone.arrive(FakeKey(productName: 'Example Key', ctap: soft).device(kinds: {SecurityKeyLinkKind.nfc}));
      await tapButton(tester, t('klavidor.key.use'));

      expect(server.securityKeyAnswers.single['id'], FakeKlavidorAccountServer.securityKeyId);
      expect(soft.assertRequests, isNotEmpty);
      expect(soft.assertRequests.every((request) => !request.containsKey(4)), isTrue, reason: 'a second step asks for no PRF');
      expect(kit.settings?.klavidor, isNotNull);
    });

    testWidgets('a security key a phone can\'t read is named as unanswered, with the other methods still on', (tester) async {
      final server = await _opaqueServer();
      server.secondStep = ['totp', 'webauthn'];
      await toSecondStep(tester, server);

      expect(chip(t('klavidor.step.securityKey')), findsNothing);
      expect(find.text(t('klavidor.step.unsupported', {'methods': 'webauthn'})), findsOneWidget);
      expect(field(t('klavidor.step.code')), findsOneWidget);
    });
  });

  testWidgets('SSO comes first with the provider\'s name, and the password is still below it', (tester) async {
    final server = await _opaqueServer();
    server.methods = {
      'methods': ['sso', 'password'],
      'sso': {'providerName': 'Example Co'},
    };
    await _open(tester, server);

    await _connect(tester);

    final sso = find.text(t('klavidor.ways.sso', {'provider': 'Example Co'}));
    expect(sso, findsOneWidget);
    expect(field(t('klavidor.field.password')), findsOneWidget);
    expect(tester.getTopLeft(sso).dy, lessThan(tester.getTopLeft(field(t('klavidor.field.password'))).dy));
  });

  testWidgets('SSO holds auto-lock while the browser is up, and lets go when it closes', (tester) async {
    final server = await _opaqueServer();
    server.methods = {
      'methods': ['sso', 'password'],
      'sso': {'providerName': 'Example Co'},
    };
    final browser = _ClosingBrowser();
    final kit = await _open(tester, server, overrides: [browserAuthProvider.overrideWithValue(browser)]);
    final holds = kit.container.read(autoLockHoldsProvider);
    bool? held;
    browser.onOpen = () => held = holds.isHeld;

    await _connect(tester);
    await tapButton(tester, t('klavidor.ways.sso', {'provider': 'Example Co'}));

    expect(held, isTrue);
    expect(holds.isHeld, isFalse);
    // Closing the browser is the person's own choice, not a fault
    final said = tester.widget<AppAlert>(find.widgetWithText(AppAlert, t('klavidor.signin.cancelled')));
    expect(said.severity, AlertSeverity.info);
    expect(find.text(t('klavidor.ways.ssoWaiting')), findsNothing);
  });

  /// What the phone holds of one verified space where Sam is Owner, Ana an Admin and Theo a Member, with Require SSO on:
  /// [who]'s own place in it, read for the account that signed in with [email].
  SpacePolicies requiringSso(Person who, {String email = _email}) {
    final sam = Person(1);
    final ana = Person(2);
    final theo = Person(3);
    final chain = ChainBuilder(uuid(0x5a))
      ..create(sam, collection: uuid(0xe0))
      ..invite(sam, ana, role: SpaceRole.admin)
      ..confirm(sam, ana)
      ..invite(sam, theo)
      ..confirm(sam, theo)
      ..policies(sam, {'requireSso': true});
    return const SpacePolicies().remembering(uuid(0x5a), who.id, chain.state, email: email);
  }

  /// A server that lists SSO for the email, with the policies the phone holds, on the ways in.
  Future<void> openWith(WidgetTester tester, SpacePolicies held, {bool serverFlag = false}) async {
    final server = await _opaqueServer();
    server.methods = {
      'methods': ['sso', 'password', 'passkey'],
      'sso': {'providerName': 'Example Co'},
      if (serverFlag) 'ssoRequired': true,
    };
    await _open(
      tester,
      server,
      phone: FakeSecurityKeys(),
      overrides: [
        platformPasskeysProvider.overrideWithValue(_Passkeys(supported: false)),
        spacePoliciesProvider.overrideWith(() => _HeldPolicies(held)),
      ],
    );
    await _connect(tester);
  }

  testWidgets('where a space the account is a Member of requires SSO, the chain makes it the only way in, with the reason', (tester) async {
    await openWith(tester, requiringSso(Person(3)));

    expect(find.text(t('klavidor.ways.sso', {'provider': 'Example Co'})), findsOneWidget);
    expect(find.text(t('klavidor.ways.ssoRequired')), findsOneWidget);
    expect(field(t('klavidor.field.password')), findsNothing);
    expect(find.text(t('klavidor.ways.key')), findsNothing);
  });

  testWidgets('a space held for another account’s email forces nothing on a person who signs in with theirs', (tester) async {
    await openWith(tester, requiringSso(Person(3), email: 'someone.else@example.com'));

    expect(find.text(t('klavidor.ways.ssoRequired')), findsNothing);
    expect(field(t('klavidor.field.password')), findsOneWidget);
    expect(find.text(t('klavidor.ways.key')), findsOneWidget);
  });

  for (final (role, who) in [('Owner', Person(1)), ('Admin', Person(2))]) {
    testWidgets('the $role of that space keeps every way in', (tester) async {
      await openWith(tester, requiringSso(who));

      expect(find.text(t('klavidor.ways.ssoRequired')), findsNothing);
      expect(field(t('klavidor.field.password')), findsOneWidget);
      expect(find.text(t('klavidor.ways.key')), findsOneWidget);
    });
  }

  testWidgets('a server that says SSO is required, with no chain saying it, is not believed before the sign-in', (tester) async {
    await openWith(tester, const SpacePolicies(), serverFlag: true);

    expect(find.text(t('klavidor.ways.ssoRequired')), findsNothing);
    expect(field(t('klavidor.field.password')), findsOneWidget);
    expect(find.text(t('klavidor.ways.key')), findsOneWidget);
  });

  testWidgets('a disabled account is not told its password is wrong', (tester) async {
    final server = await _opaqueServer()
      ..refusal = 'account-disabled';
    final kit = await _open(tester, server);

    await _connect(tester);
    await tester.enterText(field(t('klavidor.field.password')), _password);
    await tester.pump();
    await tapButton(tester, t('klavidor.signIn'));

    expect(find.text(t('klavidor.signin.accountDisabled')), findsOneWidget);
    expect(find.text(t('klavidor.signin.wrongPassword')), findsNothing);
    expect(kit.settings?.klavidor, isNull);
  });

  test('both languages have words for whatever stops a sign-in', () {
    for (final language in ['en', 'fr']) {
      final words = jsonDecode(File('assets/i18n/$language.json').readAsStringSync()) as Map<String, Object?>;
      for (final issue in KmSignInIssue.values) {
        expect(words, contains('klavidor.signin.${issue.name}'), reason: language);
      }
    }
  });

  test('both languages have words for every notice about a passkey or a Secret Key, and for whatever stops a sign-up', () {
    for (final language in ['en', 'fr']) {
      final words = jsonDecode(File('assets/i18n/$language.json').readAsStringSync()) as Map<String, Object?>;
      for (final id in [
        for (final notice in KmPasskeyNotice.values) 'klavidor.passkeyNotice.${notice.name}',
        for (final notice in KmSecretKeyNotice.values) 'klavidor.secretKeyNotice.${notice.name}',
        for (final issue in KmRegisterIssue.values) 'klavidor.acct.register.problem.${issue.name}',
      ]) {
        expect(words, contains(id), reason: language);
      }
    }
  });

  testWidgets("a password the server accepts but a space's Require SSO refuses says so, and offers SSO only", (tester) async {
    final server = await _opaqueServer();
    server.methods = {
      'methods': ['sso', 'password', 'passkey'],
      'sso': {'providerName': 'Example Co'},
    };
    server.ssoRequiredSpace = '5c9d0e1f-1111-4222-8333-444455556666';
    final kit = await _open(tester, server, phone: FakeSecurityKeys());

    await _connect(tester);
    expect(field(t('klavidor.field.password')), findsOneWidget);
    await tester.enterText(field(t('klavidor.field.password')), _password);
    await tester.pump();
    await tapButton(tester, t('klavidor.signIn'));

    expect(find.text(t('klavidor.signin.ssoRequired')), findsOneWidget);
    expect(find.text(t('klavidor.signin.wrongPassword')), findsNothing);
    expect(find.text(t('klavidor.ways.sso', {'provider': 'Example Co'})), findsOneWidget);
    expect(field(t('klavidor.field.password')), findsNothing);
    expect(find.text(t('klavidor.ways.key')), findsNothing);
    expect(kit.settings?.klavidor, isNull);
  });

  testWidgets('a security key is offered on every server when the phone reaches keys', (tester) async {
    final server = await _opaqueServer();
    server.methods = {
      'methods': ['passkey', 'password'],
    };
    await _open(
      tester,
      server,
      phone: FakeSecurityKeys(),
      overrides: [platformPasskeysProvider.overrideWithValue(_Passkeys(supported: false))],
    );
    await _connect(tester);
    expect(find.text(t('klavidor.ways.key')), findsOneWidget);
  });

  testWidgets('no security key is offered to a phone that reaches none', (tester) async {
    final server = await _opaqueServer();
    server.methods = {
      'methods': ['passkey', 'password'],
    };
    await _open(tester, server, overrides: [platformPasskeysProvider.overrideWithValue(_Passkeys(supported: false))]);
    await _connect(tester);
    expect(find.text(t('klavidor.ways.key')), findsNothing);
    expect(field(t('klavidor.field.password')), findsOneWidget);
  });

  testWidgets('a phone with no hardware key says its tokens are bound to a software one', (tester) async {
    await _open(tester, await _opaqueServer());
    await _connect(tester);
    expect(find.text(t('klavidor.deviceKey.software')), findsOneWidget);
  });

  testWidgets('a phone with a hardware key says nothing of the kind', (tester) async {
    await _open(tester, await _opaqueServer(), hardware: true);
    await _connect(tester);
    expect(find.text(t('klavidor.deviceKey.software')), findsNothing);
  });

  testWidgets('"Trust this phone" is not offered to a phone with no hardware key', (tester) async {
    await _open(tester, await _opaqueServer());
    await _connect(tester);
    expect(find.text(t('klavidor.ways.trust')), findsNothing);
  });

  testWidgets('"Trust this phone" is on by default, and explains what it keeps', (tester) async {
    await _open(tester, await _opaqueServer(), hardware: true);
    await _connect(tester);
    expect(find.text(t('klavidor.ways.trust')), findsOneWidget);
    expect(find.text(t('klavidor.ways.trustHint')), findsOneWidget);
    expect(find.text(t('klavidor.push.hint')), findsOneWidget);
  });

  testWidgets('plain http is refused and nothing is sent', (tester) async {
    final server = await _opaqueServer();
    await _open(tester, server);

    await _connect(tester, address: 'http://kem.example.com');

    expect(find.text(t('sync.problem.insecure')), findsOneWidget);
    expect(server.requests, isEmpty);
  });

  testWidgets('an address that is not a Klavidor Server is said so, and the email is never sent', (tester) async {
    final server = await _opaqueServer();
    server.respond = (request) async => http.Response('{"hello":"world"}', 200, headers: {'content-type': 'application/json'});
    await _open(tester, server);

    await _connect(tester);

    expect(find.text(t('sync.problem.klavidorAddress')), findsOneWidget);
    expect(server.requests.map((r) => r.url.path), ['/kem/v1/config']);
  });

  testWidgets('offline mode pauses setup: nothing is offered to connect, nothing is sent', (tester) async {
    final server = await _opaqueServer();
    final kit = await _open(tester, server);

    await kit.setOffline(tester, true);

    expect(offlineAlert(t('sync.offline.setup')), findsOneWidget);
    expect(button(tester, t('klavidor.continue')).onPressed, isNull);
    expect(server.requests, isEmpty);
  });

  group('the phone\'s own passkey', () {
    final named = [
      {
        'relation': ['delegate_permission/common.get_login_creds'],
        'target': {'namespace': 'android_app', 'package_name': 'com.arsslensoft.klavidor'},
      },
    ];

    Future<FakeKlavidorAccountServer> serverNaming(List<Object?>? links) async {
      final server = await _opaqueServer();
      server.methods = {
        'methods': ['passkey', 'password'],
      };
      server.respond = (request) async => request.url.path == '/.well-known/assetlinks.json'
          ? (links == null ? http.Response('', 404) : http.Response(jsonEncode(links), 200, headers: {'content-type': 'application/json'}))
          : server.handle(request);
      return server;
    }

    testWidgets('is offered when the phone supports it and the server names the app, as it is on every server', (tester) async {
      final server = await serverNaming(named);
      await _open(tester, server, overrides: [platformPasskeysProvider.overrideWithValue(_Passkeys(supported: true))]);

      await _connect(tester);

      expect(find.text(t('klavidor.ways.passkey')), findsOneWidget);
    });

    testWidgets('is not offered where the server does not name the app', (tester) async {
      final server = await serverNaming(null);
      await _open(tester, server, overrides: [platformPasskeysProvider.overrideWithValue(_Passkeys(supported: true))]);

      await _connect(tester);

      expect(find.text(t('klavidor.ways.passkey')), findsNothing);
      expect(field(t('klavidor.field.password')), findsOneWidget);
    });

    testWidgets('is not offered where the phone has none to give, as on iOS', (tester) async {
      final server = await serverNaming(named);
      await _open(tester, server, overrides: [platformPasskeysProvider.overrideWithValue(_Passkeys(supported: false))]);

      await _connect(tester);

      expect(find.text(t('klavidor.ways.passkey')), findsNothing);
    });

    testWidgets('holds auto-lock while the prompt is up', (tester) async {
      final server = await serverNaming(named);
      final passkeys = _Passkeys(supported: true, error: const KmPlatformPasskeyError('noCredential'));
      final kit = await _open(tester, server, overrides: [platformPasskeysProvider.overrideWithValue(passkeys)]);
      final holds = kit.container.read(autoLockHoldsProvider);
      bool? held;
      passkeys.onGet = () => held = holds.isHeld;

      await _connect(tester);
      await tapButton(tester, t('klavidor.ways.passkey'));

      expect(held, isTrue);
      expect(holds.isHeld, isFalse);
    });

    testWidgets('a phone with no passkey for the account says so and stays signed out', (tester) async {
      final server = await serverNaming(named);
      final kit = await _open(
        tester,
        server,
        overrides: [
          platformPasskeysProvider.overrideWithValue(_Passkeys(supported: true, error: const KmPlatformPasskeyError('noCredential'))),
        ],
      );

      await _connect(tester);
      await tapButton(tester, t('klavidor.ways.passkey'));

      expect(find.text(t('klavidor.passkey.noCredential')), findsOneWidget);
      expect(kit.settings?.klavidor, isNull);
    });

    testWidgets('an old copy of an account with no Secret Key yet is noted, and the key is asked for before the offer', (tester) async {
      final prf = Uint8List.fromList(List.filled(32, 7));
      final credential = Uint8List(16);
      final server = await serverNaming(named);
      server.passkeyWrap = {
        'wrappedKey': b64urlEncode(
          (await tester.runAsync(
            () => wrapRootWithPrf(
              prfOutput: prf,
              credentialId: credential,
              accountId: uuidBytes(_account.userId),
              keyVersion: 1,
              rootKey: _account.root,
            ),
          ))!,
        ),
        'keyVersion': 1,
      };
      server.features = [...server.features, 'prf-wrap-2', 'secret-key'];
      final passkeys = _Passkeys(
        supported: true,
        answer: jsonEncode({
          'id': b64urlEncode(credential),
          'rawId': b64urlEncode(credential),
          'type': 'public-key',
          'response': {
            'clientDataJSON': b64urlEncode([1]),
            'authenticatorData': b64urlEncode(Uint8List(37)),
            'signature': b64urlEncode([2]),
            'userHandle': b64urlEncode(uuidBytes(_account.userId)),
          },
          'clientExtensionResults': {
            'prf': {
              'results': {'first': b64urlEncode(prf)},
            },
          },
        }),
      );
      final kit = await _open(
        tester,
        server,
        overrides: [platformPasskeysProvider.overrideWithValue(passkeys)],
        // The keys this phone already knows, so the old copy is taken with no comparison
        before: (kit) =>
            VaultKmMarks(VaultKmValues(kit.vaultStore, kit.session)).saveKeyMark(_account.userId, KmKeyMark.of(_account.bundle)),
      );

      await _connect(tester);
      await tapButton(tester, t('klavidor.ways.passkey'));

      expect(find.text('${t('klavidor.passkeyNotice.upgradeNeedsSecretKey')} ${t('klavidor.replaceVaultKey.owed')}'), findsOneWidget);
      expect(await kit.vaultStore.loadEncryptedValue(keyKlavidorReplaceNote, kit.session), {_account.userId: 1});
      await tester.tap(find.byKey(const ValueKey('klavidor-notice-ok')));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('klavidor-replace-now')), findsNothing);
    });
  });
}

/// A browser sheet the person closes without signing in.
class _ClosingBrowser implements KmBrowserAuth {
  /// Runs while the browser would be up.
  void Function()? onOpen;

  @override
  Future<Uri?> authenticate(Uri url, {required String state}) async {
    onOpen?.call();
    return null;
  }

  @override
  Future<void> cancel() async {}
}

class _Passkeys implements KmPlatformPasskeys {
  _Passkeys({required this.supported, this.error, this.answer});

  final bool supported;
  final KmPlatformPasskeyError? error;

  /// What the phone's credential provider answers, or null for a failure.
  final String? answer;

  /// Runs while the prompt would be up.
  void Function()? onGet;

  @override
  Future<KmPlatformPasskeyInfo> info() async => KmPlatformPasskeyInfo(supported: supported, package: 'com.arsslensoft.klavidor');

  @override
  Future<String> get(String requestJson) async {
    onGet?.call();
    return answer ?? (throw error ?? const KmPlatformPasskeyError('failed'));
  }
}

/// The policies the phone holds of its verified spaces, set in place of the reports a run would make.
class _HeldPolicies extends SpacePoliciesNotifier {
  _HeldPolicies(this._held);

  final SpacePolicies _held;

  @override
  SpacePolicies build() => _held;
}
