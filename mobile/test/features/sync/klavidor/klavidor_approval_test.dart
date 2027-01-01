// The approving phone's sheet (add-klavidor-server-sync, task 9.2): all five words
// of the request's one-time key typed from the new device, never shown here,
// Approve sealing the root key to that key after the owner check and with the
// proof the server asks for, Deny sending none, and the warning when the words
// can't be trusted.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/account/sealed_box.dart';
import 'package:klavidor/features/generator/word_list.dart';
import 'package:klavidor/features/spaces/fingerprint_view.dart' show fingerprintGroupKey;
import 'package:klavidor/features/sync/klavidor/km_account.dart';
import 'package:klavidor/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor/features/sync/klavidor/km_host.dart';
import 'package:klavidor/features/sync/klavidor/km_models.dart';
import 'package:klavidor/features/sync/klavidor/km_phrase.dart';
import 'package:klavidor/features/sync/klavidor/km_session.dart';
import 'package:klavidor/features/sync/klavidor_approval.dart';
import 'package:klavidor/features/sync/sync.dart';
import 'package:klavidor/features/sync/sync_store.dart';
import 'package:klavidor/features/vault/owner_check.dart';
import 'package:material_ui/material_ui.dart' show TextField, TextSelection, ValueKey;

import '../../../flows/flow_kit.dart' show tapOn;
import '../../../helpers/test_app.dart';
import '../sync_screen_kit.dart';
import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

final _words = parseWordList(File('assets/data/eff_large_wordlist.txt').readAsStringSync());

const _target = KlavidorTarget(
  accountId: '00000000-0000-4000-8000-000000000001',
  email: 'me@example.com',
  servers: [KlavidorServer(url: 'https://kem.example.com')],
  deviceId: FakeKlavidorServer.deviceId,
);

class _Values implements KmVaultValues {
  final values = <String, Object?>{};

  @override
  Future<Object?> load(String key) async => values[key] == null ? null : jsonDecode(jsonEncode(values[key]));

  @override
  Future<void> save(String key, Object? value) async => values[key] = jsonDecode(jsonEncode(value));

  @override
  void remove(String key) => values.remove(key);
}

class _Holder extends KlavidorHostHolder {
  _Holder(this.host);

  final KmHost host;

  @override
  KmHost? build() => host;
}

late KmTestAccount _test;
var _requests = 0;

Uint8List _key(int value) => Uint8List.fromList(List.filled(1600, value));

/// A phone whose account has a request from another device with the one-time key [publicKey], its sheet's page open.
Future<({SyncSheetKit kit, FakeKlavidorAccountServer server, List<String> asked})> _open(
  WidgetTester tester, {
  required Uint8List publicKey,
  String? serverPhrase,
  bool owner = true,
  bool hideKey = false,
  List<Map<String, Object?>> twoStep = const [],
  bool approvalProof = false,
  String deviceName = 'Firefox on Linux',
}) async {
  // An id of its own: the tries and the key of a request are remembered for as long as the app runs
  final id = 'b0000000-0000-4000-8000-${(++_requests).toString().padLeft(12, '0')}';
  final server = FakeKlavidorAccountServer(userId: _test.userId)
    ..approvalWords = _words
    ..hidePublicKey = hideKey
    ..twoStepMethods = twoStep;
  if (approvalProof) server.features = [...server.features, 'approval-proof'];
  server.approvals[id] = FakeApproval(
    id: id,
    publicKey: publicKey,
    jkt: 'other-device',
    deviceName: deviceName,
    createdAt: DateTime.now(),
    phrase: serverPhrase ?? approvalPhrase(publicKey, _words),
  );
  final key = SoftwareDeviceKey.generate();
  final tokens = server.issueTokens(FakeKlavidorServer.thumbprint(key.publicJwk));
  final values = _Values();
  await values.save(
    keyKlavidorSession,
    KmSession(
      userId: _test.userId,
      deviceId: FakeKlavidorServer.deviceId,
      tokens: KmTokens(
        access: tokens['accessToken']! as String,
        refresh: tokens['refreshToken']! as String,
        accessExpiresAt: 1 << 50,
        refreshExpiresAt: 1 << 50,
      ),
      deviceKey: const {'protection': 'software'},
    ).toJson(),
  );
  await values.save(
    keyKlavidorAccount,
    KmAccount(
      accountId: _test.userId,
      keyVersion: 1,
      rootKey: _test.root,
      kx1PrivateKey: _test.kx1.privateKey,
      sig1PrivateKey: _test.sig1.privateKey,
      kx1PublicKey: _test.kx1.publicKey,
      sig1PublicKey: _test.sig1.publicKey,
      opaqueEnrolled: true,
    ).toJson(),
  );
  final host = KmHost(values: values, clientFor: (pin) => server.client, proofsFor: (session) async => KmDpop(key));
  final asked = <String>[];
  final kit = SyncSheetKit();
  await kit.pump(
    tester,
    (context) => showKlavidorApproval(context, kit.container.read(klavidorApprovalsProvider).first),
    overrides: [
      klavidorHostProvider.overrideWith(() => _Holder(host)),
      wordListProvider.overrideWith((ref) => _words),
      ownerCheckProvider.overrideWithValue((context, ref, reason) async {
        asked.add(reason);
        return owner;
      }),
    ],
  );
  await kit.save(const SyncSettings(klavidor: _target));
  await kit.container.read(klavidorApprovalsProvider.notifier).refresh();
  await kit.open(tester);
  return (kit: kit, server: server, asked: asked);
}

final _wordsField = find.byKey(const ValueKey('approval-words'));

/// Types [text] in the words' field.
Future<void> _type(WidgetTester tester, String text) async {
  await tester.ensureVisible(_wordsField);
  await tester.enterText(_wordsField, text);
  await tester.pumpAndSettle();
}

/// Types all five words as the new device shows them.
Future<void> _typeWords(WidgetTester tester) => _type(tester, approvalPhrase(_key(1), _words));

void main() {
  setUpAll(() async {
    _test = await KmTestAccount.create('00000000-0000-4000-8000-000000000001');
  });

  test('a network address the server cut is written in plain form', () {
    expect(plainNetwork('203.0.113.0/24'), '203.0.113.x');
    expect(plainNetwork('2001:db8:1::/48'), '2001:db8:1:x');
    for (final other in ['::/48', '203.0.113.7', '2001:db8::1', '']) {
      expect(plainNetwork(other), other);
    }
  });

  testWidgets('shows who asks and from where, asks for all five words, and shows none of them', (tester) async {
    await _open(tester, publicKey: _key(1));

    // The kind of app heads it; the name the device gave itself is a line under it
    expect(find.text(t('klavidor.approval.from.android')), findsOneWidget);
    expect(find.text(t('klavidor.approval.calls', {'name': 'Firefox on Linux'})), findsOneWidget);
    for (final word in 'slurp series primary ruined afraid'.split(' ')) {
      expect(find.textContaining(word), findsNothing, reason: word);
    }
    expect(find.byType(TextField), findsOneWidget);
    final field = tester.widget<TextField>(_wordsField);
    expect((field.autocorrect, field.enableSuggestions, field.enableIMEPersonalizedLearning), (false, false, false));
    expect(find.text(t('klavidor.approval.differ')), findsOneWidget);
    expect(button(tester, t('klavidor.approval.approve')).onPressed, isNull, reason: 'no words typed');

    await _type(tester, 'slurp series primary ruined');
    expect(button(tester, t('klavidor.approval.approve')).onPressed, isNull, reason: 'four words');

    await _typeWords(tester);

    expect(button(tester, t('klavidor.approval.approve')).onPressed, isNotNull);
  });

  testWidgets('a device with no name is still asked about, by its kind', (tester) async {
    await _open(tester, publicKey: _key(1), deviceName: '');

    expect(find.text(t('klavidor.approval.from.android')), findsOneWidget);
    expect(find.textContaining(t('klavidor.approval.calls', {'name': ''}).split('“').first), findsNothing);
    expect(find.byType(TextField), findsOneWidget);
  });

  test('a device name is kept to one line, and a missing one is none', () {
    expect(klavidorDeviceName('Pixel\nType: slurp\u202e'), 'Pixel Type: slurp');
    expect(klavidorDeviceName('  '), isNull);
    expect(klavidorDeviceName(null), isNull);
  });

  testWidgets('a word is completed from the list once three letters are typed', (tester) async {
    await _open(tester, publicKey: _key(1));

    await _type(tester, 'sl');
    expect(find.byKey(const ValueKey('approval-completion-slurp')), findsNothing);
    await _type(tester, 'slu');
    await tapOn(tester, find.byKey(const ValueKey('approval-completion-slurp')));

    expect(tester.widget<TextField>(_wordsField).controller!.text, 'slurp ');
    expect(find.text(t('klavidor.approval.count', {'count': 1})), findsOneWidget);
  });

  testWidgets('a pasted phrase is taken whatever its case and spacing', (tester) async {
    final opened = await _open(tester, publicKey: _key(1));

    await _type(tester, ' Slurp,  SERIES\nprimary ruined afraid ');
    await tapButton(tester, t('klavidor.approval.approve'));

    expect(opened.server.answers.single['decision'], 'approve');
  });

  testWidgets('three wrong answers deny the request, and it is never approved', (tester) async {
    final opened = await _open(tester, publicKey: _key(1));

    for (var attempt = 0; attempt < 3; attempt++) {
      await _type(tester, 'slurp series primary ruined zebra');
      await tapButton(tester, t('klavidor.approval.approve'));
    }

    expect(opened.server.answers.single, {'decision': 'deny'});
    expect(find.text(t('klavidor.approval.problem.tooManyTries')), findsOneWidget);
    expect(find.byType(TextField), findsNothing);
  });

  testWidgets('tries already used are still used when the sheet is closed and opened again', (tester) async {
    final opened = await _open(tester, publicKey: _key(1));
    for (var attempt = 0; attempt < 2; attempt++) {
      await _type(tester, 'slurp series primary ruined zebra');
      await tapButton(tester, t('klavidor.approval.approve'));
    }
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();

    await opened.kit.open(tester);
    await _type(tester, 'slurp series primary ruined zebra');
    await tapButton(tester, t('klavidor.approval.approve'));

    expect(opened.server.answers.single, {'decision': 'deny'});
    expect(find.text(t('klavidor.approval.problem.tooManyTries')), findsOneWidget);
  });

  testWidgets('a request that came back with another key while the sheet was open says so at Approve', (tester) async {
    final opened = await _open(tester, publicKey: _key(1));
    final first = opened.server.approvals.values.single;
    opened.server.approvals[first.id] = FakeApproval(
      id: first.id,
      publicKey: _key(2),
      jkt: first.jkt,
      deviceName: first.deviceName,
      createdAt: first.createdAt,
      phrase: approvalPhrase(_key(2), _words),
    );

    // A later read of the list is what notices it and denies the request
    await opened.kit.container.read(klavidorApprovalsProvider.notifier).refresh();
    await tester.pumpAndSettle();
    await _typeWords(tester);
    await tapButton(tester, t('klavidor.approval.approve'));

    expect(find.text(t('klavidor.approval.problem.keyChanged')), findsOneWidget);
    expect(find.text(t('klavidor.approval.problem.tooManyTries')), findsNothing);
    expect(_wordsField, findsNothing);
    expect(opened.server.answers.single, {'decision': 'deny'});
  });

  testWidgets('a completion is offered only with the caret after what was typed', (tester) async {
    await _open(tester, publicKey: _key(1));
    await _type(tester, 'slurp ser');
    expect(find.byKey(const ValueKey('approval-completion-series')), findsOneWidget);

    tester.widget<TextField>(_wordsField).controller!.selection = const TextSelection.collapsed(offset: 2);
    await tester.pumpAndSettle();

    expect(find.byKey(const ValueKey('approval-completion-series')), findsNothing);
  });

  testWidgets('a phone whose clock is far from the server’s is told so', (tester) async {
    final opened = await _open(tester, publicKey: _key(1));
    expect(find.text(t('klavidor.approval.clock')), findsNothing);
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    opened.kit.container.read(klavidorApprovalsProvider.notifier).clockWrong = true;

    await opened.kit.open(tester);

    expect(find.text(t('klavidor.approval.clock')), findsOneWidget);
  });

  testWidgets('a denial the server didn’t get is not called one, and Deny stays', (tester) async {
    final opened = await _open(tester, publicKey: _key(1));
    opened.server.failDeny = true;

    for (var attempt = 0; attempt < 3; attempt++) {
      await _type(tester, 'slurp series primary ruined zebra');
      await tapButton(tester, t('klavidor.approval.approve'));
    }

    expect(find.text(t('klavidor.approval.denyUnsent')), findsOneWidget);
    expect(find.text(t('klavidor.approval.problem.tooManyTries')), findsNothing);
    opened.server.failDeny = false;
    await tapButton(tester, t('klavidor.approval.deny'));

    expect(opened.server.answers.single, {'decision': 'deny'});
  });

  testWidgets('a server that asks for a proof only once Approve is pressed gets the field for it', (tester) async {
    final opened = await _open(
      tester,
      publicKey: _key(1),
      twoStep: const [
        {'method': 'totp', 'enabled': true},
      ],
    );
    expect(find.byKey(const ValueKey('account-proof')), findsNothing);
    opened.server
      ..features = [...opened.server.features, 'approval-proof']
      ..wantsProof = true;

    await _typeWords(tester);
    await tapButton(tester, t('klavidor.approval.approve'));

    expect(find.byKey(const ValueKey('account-proof')), findsOneWidget);
    expect(opened.server.answers, isEmpty);
  });

  testWidgets('a server that asks for proof gets the code with the approval', (tester) async {
    final opened = await _open(
      tester,
      publicKey: _key(1),
      approvalProof: true,
      twoStep: const [
        {'method': 'totp', 'enabled': true},
      ],
    );

    await _typeWords(tester);
    expect(button(tester, t('klavidor.approval.approve')).onPressed, isNull, reason: 'no proof given');
    final code = find.byKey(const ValueKey('account-proof'));
    await tester.ensureVisible(code);
    await tester.enterText(code, '123456');
    await tester.pumpAndSettle();
    await tapButton(tester, t('klavidor.approval.approve'));

    final answer = opened.server.answers.single;
    expect(answer['proof'], '123456');
    expect(answer.keys.toSet(), {'decision', 'sealedKey', 'proof'});
  });

  testWidgets('Approve asks the owner, then sends only the root key sealed to the request\'s key', (tester) async {
    final opened = await _open(tester, publicKey: _key(1));

    await _typeWords(tester);
    await tapButton(tester, t('klavidor.approval.approve'));

    expect(opened.asked, [t('klavidor.approval.reason')]);
    final answer = opened.server.answers.single;
    expect(answer['decision'], 'approve');
    expect(answer.keys.toSet(), {'decision', 'sealedKey'});
    expect(find.text(t('klavidor.approval.sent')), findsOneWidget, reason: 'the new device asks for the digits next');
    expect(find.byKey(fingerprintGroupKey(11)), findsOneWidget);
    expect(opened.kit.container.read(klavidorApprovalsProvider), isEmpty);
    expect(sealedBoxMinimumLengthOf(answer['sealedKey']! as String), greaterThan(0));
  });

  testWidgets('Approve does nothing when the owner doesn\'t show it is them', (tester) async {
    final opened = await _open(tester, publicKey: _key(1), owner: false);

    await _typeWords(tester);
    await tapButton(tester, t('klavidor.approval.approve'));

    expect(opened.server.answers, isEmpty);
    expect(find.text(t('klavidor.approval.problem.ownerCheck')), findsOneWidget);
  });

  testWidgets('Deny sends a refusal that carries no key', (tester) async {
    final opened = await _open(tester, publicKey: _key(1));

    await tapButton(tester, t('klavidor.approval.deny'));

    expect(opened.server.answers.single, {'decision': 'deny'});
    expect(opened.asked, isEmpty, reason: 'a refusal needs no owner check');
  });

  testWidgets('words from the server that differ from the computed ones say to deny, and Approve is off', (tester) async {
    await _open(tester, publicKey: _key(1), serverPhrase: 'alpha bravo charlie delta echo');

    expect(find.text(t('klavidor.approval.problem.phraseMismatch')), findsOneWidget);
    expect(button(tester, t('klavidor.approval.approve')).onPressed, isNull);
    expect(button(tester, t('klavidor.approval.deny')).onPressed, isNotNull);
    expect(find.textContaining('alpha bravo'), findsNothing, reason: 'the server\'s words are never shown');
  });

  testWidgets('a server that sends no key can\'t be approved from here yet, and can be denied', (tester) async {
    await _open(tester, publicKey: _key(1), hideKey: true);

    expect(find.text(t('klavidor.approval.problem.noKey')), findsOneWidget);
    expect(button(tester, t('klavidor.approval.approve')).onPressed, isNull);
    expect(button(tester, t('klavidor.approval.deny')).onPressed, isNotNull);
  });
}

/// The length of the sealed box [text] decodes to, to see something real was sent.
int sealedBoxMinimumLengthOf(String text) => base64Url.decode(base64Url.normalize(text)).length - sealedBoxMinimumLength;
