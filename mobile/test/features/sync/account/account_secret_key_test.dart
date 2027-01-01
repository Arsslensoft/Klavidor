// The Secret Key on this phone and the Emergency Sheet: entered typed or scanned, kept sealed in the vault, shown with its QR,
// saved and printed, and removed.
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:klavidor/crypto/account/encoding.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/features/lock/password_strength.dart' show useStrengthData;
import 'package:klavidor/features/settings/auto_lock.dart';
import 'package:klavidor/features/sync/account/account_secret_key.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/klavidor/km_account_changes.dart';
import 'package:klavidor/features/sync/klavidor/km_secret_key_entry.dart' show KmEmergencySheetText;
import 'package:klavidor/features/sync/klavidor_host_factory.dart';
import 'package:klavidor/platform/secret_selection.dart';
import 'package:klavidor_core/crypto/account/secret_key_copy.dart';
import 'package:material_ui/material_ui.dart' show Text, TextField, ValueKey;
import 'package:qr_flutter/qr_flutter.dart';

import '../../../fakes/fake_clipboard.dart';
import '../../../fakes/fake_files.dart';
import '../../../fakes/fake_owner_check.dart';
import '../../../fakes/fake_printer.dart';
import '../../../helpers/test_app.dart';
import '../../recovery/pdf_text.dart';
import '../klavidor/fake_klavidor_accounts.dart';
import '../sync_screen_kit.dart';
import 'account_kit.dart';

final _server = Uri.parse('https://kem.example.com');
const _profile = KmProfile(userId: accountUserId, email: accountEmail, secretKeyVersion: 1);

VaultKmSecretKeyStore _store(SyncSheetKit kit) => VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session));

Future<void> _tap(WidgetTester tester, String key) async {
  final finder = find.byKey(ValueKey(key));
  await tester.ensureVisible(finder);
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

void main() {
  setUpAll(makeAccountOwner);
  setUpAll(() => useStrengthData(testStrengthData));

  for (final (version, offered) in [(0, true), (1, true), (2, false)]) {
    testWidgets('a stronger Secret Key is offered for versions 0 and 1: version $version', (tester) async {
      await openAccountWidget(
        tester,
        AccountRoutes(),
        () => KlavidorSecretKeySheet(
          profile: KmProfile(userId: accountUserId, email: accountEmail, secretKeyVersion: version),
        ),
      );

      expect(find.text(t('klavidor.acct.secretKey.stronger')), offered ? findsOneWidget : findsNothing);
    });
  }

  testWidgets('an account with no Secret Key has nothing to enter or show', (tester) async {
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => const KlavidorSecretKeySheet(
        profile: KmProfile(userId: accountUserId, email: accountEmail),
      ),
    );

    expect(find.text(t('klavidor.acct.secretKey.none')), findsOneWidget);
    expect(find.byKey(const ValueKey('secret-key-field')), findsNothing);
  });

  testWidgets('an account with no password adds a Secret Key once its last group is typed', (tester) async {
    final routes = AccountRoutes()
      ..on('GET /account/keys', {'keyVersion': 1})
      ..on('GET /config', {
        'server': 'kemlock-server',
        'apiVersions': ['v1'],
        'features': ['secret-key'],
      })
      ..on('PUT /account/secret-key', <String, Object?>{});
    final kit = await openAccountWidget(
      tester,
      routes,
      () => const KlavidorSecretKeySheet(
        profile: KmProfile(userId: accountUserId, email: accountEmail, hasPassword: false),
      ),
    );

    await _tap(tester, 'secret-key-add');
    await _tap(tester, 'secret-key-add-continue');
    final key = tester.widget<Text>(find.byKey(const ValueKey('emergency-sheet-key'))).data!;
    expect(routes.count('PUT /account/secret-key'), 0, reason: 'the sheet comes first');
    await tester.enterText(find.byKey(const ValueKey('emergency-sheet-group')), key.split('-').last);
    await tester.pump();
    await _tap(tester, 'emergency-sheet-done');

    expect(routes.count('PUT /account/secret-key'), 1);
    expect((await _store(kit).loadSecretKeyV2(_server, accountUserId))!.format(), key);
    expect(find.text(t('klavidor.acct.secretKey.added')), findsOneWidget);
  });

  const noPassword = KlavidorSecretKeySheet(
    profile: KmProfile(userId: accountUserId, email: accountEmail, hasPassword: false),
  );

  /// Gives the account with no password a Secret Key, up to the request that sends its copy. Returns the key.
  Future<String> addKey(WidgetTester tester) async {
    await _tap(tester, 'secret-key-add');
    await _tap(tester, 'secret-key-add-continue');
    final key = tester.widget<Text>(find.byKey(const ValueKey('emergency-sheet-key'))).data!;
    await tester.enterText(find.byKey(const ValueKey('emergency-sheet-group')), key.split('-').last);
    await tester.pump();
    await _tap(tester, 'emergency-sheet-done');
    return key;
  }

  AccountRoutes takingKeys() => AccountRoutes()
    ..on('GET /account/keys', {'keyVersion': 1})
    ..on('GET /config', {
      'server': 'kemlock-server',
      'apiVersions': ['v1'],
      'features': ['secret-key'],
    });

  Future<List<String>> keptAside(SyncSheetKit kit) async => [
    for (final key in await _store(kit).pending(_server, accountEmail)) key.format(),
  ];

  testWidgets('a key whose first try got no clear answer is kept when a second try is refused', (tester) async {
    var tries = 0;
    final routes = takingKeys()
      ..on('PUT /account/secret-key', (_) => ++tries == 1 ? problemResponse(500, 'internal') : problemResponse(403, 'sign-in-again'));
    final kit = await openAccountWidget(tester, routes, () => noPassword);
    final key = await addKey(tester);

    await _tap(tester, 'secret-key-add-continue');

    expect(tries, 2);
    expect(await keptAside(kit), [key]);
  });

  testWidgets('a key whose only try was refused is not kept aside', (tester) async {
    final routes = takingKeys()..on('PUT /account/secret-key', problemResponse(403, 'sign-in-again'));
    final kit = await openAccountWidget(tester, routes, () => noPassword);

    await addKey(tester);

    expect(await keptAside(kit), isEmpty);
    expect(find.text(t('klavidor.acct.secretKey.added')), findsNothing);
  });

  testWidgets('a “the account moved on” answer is settled by reading the keys: the copy there is the key sent', (tester) async {
    Object? sent;
    final routes = takingKeys()
      ..on('GET /account/keys', (_) => {'keyVersion': 1, 'sealedSecretKey': ?sent})
      ..on('PUT /account/secret-key', (http.Request request) {
        sent = (jsonDecode(request.body) as Map<String, Object?>)['sealedSecretKey'];
        return problemResponse(409, 'rotation-stale-version');
      });
    final kit = await openAccountWidget(tester, routes, () => noPassword);

    final key = await addKey(tester);

    expect(find.text(t('klavidor.acct.secretKey.added')), findsOneWidget);
    expect((await _store(kit).loadSecretKeyV2(_server, accountUserId))!.format(), key);
  });

  testWidgets('a server still writing another change is said to be, and nothing is given up', (tester) async {
    final routes = takingKeys()..on('GET /account/keys', (_) => problemResponse(503, 'account-busy'));
    await openAccountWidget(tester, routes, () => noPassword);

    await _tap(tester, 'secret-key-add');
    await _tap(tester, 'secret-key-add-continue');

    expect(find.text(t('klavidor.problem.accountBusy')), findsOneWidget);
    expect(find.byKey(const ValueKey('emergency-sheet-key')), findsNothing, reason: 'no sheet of a key that is not sent');
    expect(routes.count('PUT /account/secret-key'), 0);
  });

  testWidgets('a phone without the key takes it typed, checks it and keeps it sealed in the vault', (tester) async {
    final key = KmSecretKey.generate();
    final kit = await openAccountWidget(tester, AccountRoutes(), () => const KlavidorSecretKeySheet(profile: _profile));
    expect(find.text(t('klavidor.acct.secretKey.missing')), findsOneWidget);

    await tester.enterText(find.byKey(const ValueKey('secret-key-field')), 'KL1-nonsense');
    await tester.pump();
    await _tap(tester, 'secret-key-store');
    expect(find.text(t('klavidor.acct.secretKey.problem.format')), findsOneWidget);
    expect(await _store(kit).loadSecretKey(_server, accountUserId), isNull);

    await tester.enterText(find.byKey(const ValueKey('secret-key-field')), key.format());
    await tester.pump();
    await _tap(tester, 'secret-key-store');

    expect((await _store(kit).loadSecretKey(_server, accountUserId))!.format(), key.format());
    expect(find.text(t('klavidor.acct.secretKey.stored')), findsOneWidget);
    expect(find.byKey(const ValueKey('secret-key-text')), findsOneWidget);
  });

  testWidgets('a scanned sheet of another account or server is refused and nothing is kept (L1)', (tester) async {
    final key = KmSecretKey.generate();
    final kit = await openAccountWidget(tester, AccountRoutes(), () => const KlavidorSecretKeySheet(profile: _profile));
    String sheet({String server = 'https://kem.example.com', String email = accountEmail}) => KmEmergencySheetText(
      serverUrl: server,
      email: email,
      formattedSecretKey: key.format(),
      createdAt: DateTime.utc(2026, 12, 7),
    ).toQrUri().toString();

    await tester.enterText(find.byKey(const ValueKey('secret-key-field')), sheet(email: 'someone.else@example.com'));
    await tester.pump();
    await _tap(tester, 'secret-key-store');
    expect(find.text(t('klavidor.acct.secretKey.problem.mismatch')), findsOneWidget);
    expect(await _store(kit).loadSecretKey(_server, accountUserId), isNull);

    await tester.enterText(find.byKey(const ValueKey('secret-key-field')), sheet(server: 'https://other.example.com'));
    await tester.pump();
    await _tap(tester, 'secret-key-store');
    expect(find.text(t('klavidor.acct.secretKey.problem.mismatch')), findsOneWidget);
    expect(await _store(kit).loadSecretKey(_server, accountUserId), isNull);

    await tester.enterText(find.byKey(const ValueKey('secret-key-field')), sheet());
    await tester.pump();
    await _tap(tester, 'secret-key-store');
    expect((await _store(kit).loadSecretKey(_server, accountUserId))!.format(), key.format());
  });

  testWidgets('a key of the other version than the account has is refused', (tester) async {
    final kit = await openAccountWidget(tester, AccountRoutes(), () => const KlavidorSecretKeySheet(profile: _profile));

    await tester.enterText(find.byKey(const ValueKey('secret-key-field')), KmSecretKeyV2.generate().format());
    await tester.pump();
    await _tap(tester, 'secret-key-store');

    expect(find.text(t('klavidor.acct.secretKey.problem.version')), findsOneWidget);
    expect(await _store(kit).loadSecretKeyV2(_server, accountUserId), isNull);
  });

  testWidgets('a held key is hidden until shown, then shown with the QR of the Emergency Sheet', (tester) async {
    final key = KmSecretKey.generate();
    final ownerCheck = FakeOwnerCheck();
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => const KlavidorSecretKeySheet(profile: _profile),
      overrides: [ownerCheck.asOverride],
      before: (kit) => _store(kit).saveSecretKey(_server, accountUserId, key),
    );

    expect(find.text(key.format()), findsNothing);
    expect(find.byType(QrImageView), findsNothing);
    await _tap(tester, 'secret-key-toggle');

    expect(ownerCheck.reasons, [t('klavidor.acct.secretKey.show.confirm')]);
    expect(find.text(key.format()), findsOneWidget);
    // QrImageView keeps its data private: the payload itself is KmSecretKeySheet.toQrUri's, which klavidor-core tests
    expect(find.byKey(const ValueKey('secret-key-qr')), findsOneWidget);

    // Hiding again needs no owner check
    await _tap(tester, 'secret-key-toggle');
    expect(ownerCheck.reasons, [t('klavidor.acct.secretKey.show.confirm')]);
    expect(find.text(key.format()), findsNothing);
  });

  testWidgets('copying asks the owner first, then writes the key to the sensitive clipboard', (tester) async {
    final key = KmSecretKey.generate();
    final ownerCheck = FakeOwnerCheck();
    final clipboard = FakeSensitiveClipboard();
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => const KlavidorSecretKeySheet(profile: _profile),
      overrides: [ownerCheck.asOverride],
      clipboard: clipboard,
      before: (kit) => _store(kit).saveSecretKey(_server, accountUserId, key),
    );

    await _tap(tester, 'secret-key-copy');

    expect(ownerCheck.reasons, [t('klavidor.acct.secretKey.copy.confirm')]);
    expect(clipboard.copies.single.text, key.format());
  });

  testWidgets('saving writes the sheet as a PDF through the file service', (tester) async {
    final key = KmSecretKey.generate();
    final files = FakeFiles();
    final ownerCheck = FakeOwnerCheck();
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => const KlavidorSecretKeySheet(profile: _profile),
      overrides: [files.asOverride, ownerCheck.asOverride],
      before: (kit) => _store(kit).saveSecretKey(_server, accountUserId, key),
    );

    await tester.ensureVisible(find.byKey(const ValueKey('secret-key-save')));
    await tester.pumpAndSettle();
    await tester.runAsync(() async {
      await tester.tap(find.byKey(const ValueKey('secret-key-save')));
      // The fonts load from the asset bundle on the real event loop
      for (var i = 0; i < 100 && files.saved.isEmpty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
    });
    await tester.pumpAndSettle();

    expect(ownerCheck.reasons, [t('klavidor.acct.secretKey.save.confirm')]);
    final saved = files.saved.single;
    expect(saved.name, 'klavidor-emergency-sheet.pdf');
    final text = PdfText(saved.bytes).pages.single.text;
    expect(text.replaceAll('\n', ''), contains(key.format()));
    expect(text, contains(accountEmail));
    expect(find.text(t('klavidor.acct.secretKey.saved')), findsOneWidget);
  });

  testWidgets('printing lays the sheet out with the key, the account and the server, holding auto-lock', (tester) async {
    final key = KmSecretKey.generate();
    final printer = FakePrinter(holds: AutoLockHolds());
    final ownerCheck = FakeOwnerCheck();
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => const KlavidorSecretKeySheet(profile: _profile),
      overrides: [autoLockHoldsProvider.overrideWithValue(printer.holds!), printer.asOverride, ownerCheck.asOverride],
      before: (kit) => _store(kit).saveSecretKey(_server, accountUserId, key),
    );

    await tester.ensureVisible(find.byKey(const ValueKey('secret-key-print')));
    await tester.pumpAndSettle();
    await tester.runAsync(() async {
      await tester.tap(find.byKey(const ValueKey('secret-key-print')));
      // The fonts load from the asset bundle on the real event loop
      for (var i = 0; i < 100 && printer.jobs.isEmpty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
    });
    await tester.pumpAndSettle();

    expect(ownerCheck.reasons, [t('klavidor.acct.secretKey.print.confirm')]);
    final job = printer.jobs.single;
    expect(job.held, isTrue);
    final text = PdfText(job.pdf).pages.single.text;
    expect(text, contains(t('klavidor.acct.secretKey.sheet.title')));
    expect(text.replaceAll('\n', ''), contains(key.format()));
    expect(text, contains(accountEmail));
  });

  testWidgets('refusing the owner check prevents showing, copying, saving and printing the key', (tester) async {
    final key = KmSecretKey.generate();
    final ownerCheck = FakeOwnerCheck(passes: false);
    final clipboard = FakeSensitiveClipboard();
    final files = FakeFiles();
    final printer = FakePrinter(holds: AutoLockHolds());
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => const KlavidorSecretKeySheet(profile: _profile),
      overrides: [ownerCheck.asOverride, files.asOverride, autoLockHoldsProvider.overrideWithValue(printer.holds!), printer.asOverride],
      clipboard: clipboard,
      before: (kit) => _store(kit).saveSecretKey(_server, accountUserId, key),
    );

    await _tap(tester, 'secret-key-toggle');
    expect(find.text(key.format()), findsNothing);
    expect(find.byType(QrImageView), findsNothing);

    await _tap(tester, 'secret-key-copy');
    expect(clipboard.copies, isEmpty);

    await _tap(tester, 'secret-key-save');
    expect(files.saved, isEmpty);
    expect(find.text(t('klavidor.acct.secretKey.saved')), findsNothing);

    await _tap(tester, 'secret-key-print');
    expect(printer.jobs, isEmpty);
    expect(files.saved, isEmpty);

    expect(ownerCheck.reasons, [
      t('klavidor.acct.secretKey.show.confirm'),
      t('klavidor.acct.secretKey.copy.confirm'),
      t('klavidor.acct.secretKey.save.confirm'),
      t('klavidor.acct.secretKey.print.confirm'),
    ]);
  });

  testWidgets('removing the key asks first, then forgets it on this phone', (tester) async {
    final key = KmSecretKey.generate();
    final kit = await openAccountWidget(
      tester,
      AccountRoutes(),
      () => const KlavidorSecretKeySheet(profile: _profile),
      before: (kit) => _store(kit).saveSecretKey(_server, accountUserId, key),
    );

    await _tap(tester, 'secret-key-remove');
    expect(await _store(kit).loadSecretKey(_server, accountUserId), isNotNull, reason: 'asked first');
    await _tap(tester, 'secret-key-remove-confirm');

    expect(await _store(kit).loadSecretKey(_server, accountUserId), isNull);
    expect(find.text(t('klavidor.acct.secretKey.removed')), findsOneWidget);
    expect(find.text(t('klavidor.acct.secretKey.missing')), findsOneWidget);
  });

  testWidgets('secret key entry routes selection through the secret clipboard', (tester) async {
    await openAccountWidget(tester, AccountRoutes(), () => const KlavidorSecretKeySheet(profile: _profile));

    final field = find.byKey(const ValueKey('secret-key-field'));
    expect(find.ancestor(of: field, matching: find.byType(SecretSelection)), findsOneWidget);
    expect(tester.widget<TextField>(field).contextMenuBuilder, secretTextMenu);
  });

  /// What `GET /account/keys` answers when the server keeps [copy] sealed for the account.
  Future<Map<String, Object?>> materialWith(KmSecretKeyV2 copy) async => {
    ...accountOwner.material(),
    'sealedSecretKey': b64urlEncode(
      await sealSecretKey(rootKey: accountOwner.root, accountId: uuidBytes(accountUserId), keyVersion: 1, secretKey: copy),
    ),
  };

  const newProfile = KmProfile(userId: accountUserId, email: accountEmail, secretKeyVersion: 2);

  Future<SyncSheetKit> typeKey(WidgetTester tester, {required KmSecretKeyV2 typed, required KmSecretKeyV2? served}) async {
    final routes = AccountRoutes();
    final kit = await openAccountWidget(tester, routes, () => const KlavidorSecretKeySheet(profile: newProfile));
    // The server answers only from now on: with a copy at the start, the sheet would keep that one
    if (served != null) routes.on('GET /account/keys', await materialWith(served));
    await tester.enterText(find.byKey(const ValueKey('secret-key-field')), typed.format());
    await tester.pump();
    await _tap(tester, 'secret-key-store');
    return kit;
  }

  testWidgets('a typed key that is not the one the server keeps is refused', (tester) async {
    final kit = await typeKey(tester, typed: KmSecretKeyV2.generate(), served: KmSecretKeyV2.generate());

    expect(find.text(t('klavidor.acct.problem.otherSecretKey')), findsOneWidget);
    expect(await _store(kit).loadSecretKeyV2(_server, accountUserId), isNull);
  });

  testWidgets('a typed key the server keeps too is kept with the key version', (tester) async {
    final key = KmSecretKeyV2.generate();
    final kit = await typeKey(tester, typed: key, served: key);

    expect((await _store(kit).loadSecretKeyV2(_server, accountUserId))!.format(), key.format());
    expect(await _store(kit).secretKeyKeyVersion(_server, accountUserId), 1);
  });

  testWidgets('a typed key nothing could check is kept as unproven', (tester) async {
    final key = KmSecretKeyV2.generate();
    final kit = await typeKey(tester, typed: key, served: null);

    expect((await _store(kit).loadSecretKeyV2(_server, accountUserId))!.format(), key.format());
    expect(await _store(kit).secretKeyKeyVersion(_server, accountUserId), 0);
  });

  testWidgets('another key on the server at the same version is said, and the held one stays', (tester) async {
    final held = KmSecretKeyV2.generate();
    final routes = AccountRoutes()..on('GET /account/keys', await materialWith(KmSecretKeyV2.generate()));
    final kit = await openAccountWidget(
      tester,
      routes,
      () => const KlavidorSecretKeySheet(profile: newProfile),
      before: (kit) => _store(kit).keep(_server, userId: accountUserId, email: accountEmail, v2: held, keyVersion: 1),
    );

    expect(find.text(t('klavidor.secretKeyNotice.copyDiffers')), findsOneWidget);
    expect((await _store(kit).loadSecretKeyV2(_server, accountUserId))!.format(), held.format());
  });

  testWidgets('a key replaced on another device takes the place of the unproven one, and is said', (tester) async {
    final copy = KmSecretKeyV2.generate();
    final routes = AccountRoutes()..on('GET /account/keys', await materialWith(copy));
    final kit = await openAccountWidget(
      tester,
      routes,
      () => const KlavidorSecretKeySheet(profile: newProfile),
      before: (kit) => _store(kit).saveSecretKeyV2(_server, accountUserId, KmSecretKeyV2.generate()),
    );

    expect(find.text(t('klavidor.secretKeyNotice.replaced')), findsOneWidget);
    expect((await _store(kit).loadSecretKeyV2(_server, accountUserId))!.format(), copy.format());
  });

  for (final taken in [true, false]) {
    testWidgets('a 128-bit key replaced with a lost answer, which the server ${taken ? 'had' : 'had not'} taken', (tester) async {
      final older = KmSecretKey.generate();
      Object? sent;
      final routes = takingKeys()
        ..on('GET /account/profile', (_) => profileJson({'secretKeyVersion': taken && sent != null ? 2 : 1}))
        ..on('GET /account/keys', (_) => {...accountOwner.material(), 'sealedSecretKey': ?(taken ? sent : null)})
        ..on('POST /auth/prelogin', {
          'kdf': {'memoryKib': 65536, 'iterations': 3, 'parallelism': 4, 'salt': b64urlEncode(fakeSalt)},
          'secretKeyVersion': 1,
          'authProtocolVersion': 1,
          'opaqueEpoch': 1,
        })
        ..on('POST /auth/opaque/start', (http.Request request) {
          final asked = (jsonDecode(request.body) as Map<String, Object?>)['request']! as String;
          return {'loginState': 'LS', 'response': b64urlEncode(FakeKmOpaque.response(b64urlDecode(asked)))};
        })
        ..on('POST /account/credentials/start', {'response': b64urlEncode(Uint8List(32)), 'ticket': 'AQID'})
        ..on('PUT /account/password', (http.Request request) {
          sent = (jsonDecode(request.body) as Map<String, Object?>)['sealedSecretKey'];
          return problemResponse(500, 'internal');
        });
      final kit = await openAccountWidget(
        tester,
        routes,
        () => const KlavidorSecretKeySheet(profile: _profile),
        before: (kit) async {
          await _store(kit).saveSecretKey(_server, accountUserId, older);
          await _store(kit).forgetServerProof(_server, accountEmail);
        },
      );

      await _tap(tester, 'secret-key-add');
      await tester.enterText(find.byKey(const ValueKey('secret-key-add-password')), 'a long enough password');
      await tester.pump();
      await _tap(tester, 'secret-key-add-continue');
      final key = tester.widget<Text>(find.byKey(const ValueKey('emergency-sheet-key'))).data!;
      await tester.enterText(find.byKey(const ValueKey('emergency-sheet-group')), key.split('-').last);
      await tester.pump();
      await _tap(tester, 'emergency-sheet-done');

      expect(routes.count('PUT /account/password'), 1);
      expect((await _store(kit).loadSecretKey(_server, accountUserId))!.format(), older.format(), reason: 'never dropped');
      expect((await _store(kit).loadSecretKeyV2(_server, accountUserId))?.format(), taken ? key : null);
      expect(await keptAside(kit), taken ? isEmpty : [key]);
      expect(await _store(kit).restored(_server, accountEmail), !taken);
      expect(await _store(kit).minSecretKeyVersion(_server, accountEmail), taken ? 2 : 1);
    });
  }
}
