// The sync sheet's first steps with the account features: the Secret Key an account asks for at sign-in, and making an account.
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:klavidor/crypto/account/encoding.dart' show b64urlEncode;
import 'package:klavidor/crypto/account/kx1.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/crypto/account/sig2.dart';
import 'package:klavidor/features/sync/account/account_signup.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/klavidor_flow.dart';
import 'package:klavidor/features/sync/klavidor_host_factory.dart' show VaultKmValues;
import 'package:klavidor/features/sync/sync_sheet.dart';
import 'package:klavidor/features/sync/sync_store.dart';
import 'package:klavidor/platform/device_keys.dart';
import 'package:klavidor/platform/push.dart';
import 'package:material_ui/material_ui.dart' show ButtonStyleButton, Text, TextField, ValueKey;

import '../../../fakes/fake_device_keys.dart';
import '../../../fakes/fake_push_tokens.dart';
import '../../../helpers/test_app.dart';
import '../klavidor/fake_klavidor_accounts.dart';
import '../sync_screen_kit.dart';
import 'account_kit.dart';

const _password = 'correct horse battery staple';
const _address = 'https://kem.example.com';

/// With [usedKey], the phone once used a Secret Key of that version for the account, so it won't try the password alone.
Future<SyncSheetKit> _open(WidgetTester tester, FakeKlavidorAccountServer server, {int? usedKey}) async {
  final kit = SyncSheetKit();
  await kit.pump(
    tester,
    showSyncSheet,
    clock: DateTime.now,
    overrides: [
      pushTokensProvider.overrideWithValue(FakePushTokens.none()),
      klavidorClientFactoryProvider.overrideWithValue((pin) => server.client),
      deviceKeysProvider.overrideWithValue(FakeDeviceKeys()),
      klavidorSetupPartsProvider.overrideWithValue(
        KmSetupParts(opaque: FakeKmOpaque(), deviceName: 'Klavidor on Pixel 9', deviceKind: 'kemlock-android', argon2: cheapArgon2),
      ),
    ],
  );
  if (usedKey != null) {
    await VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session)).pinSecretKeyVersion(Uri.parse(_address), accountEmail, usedKey);
  }
  await kit.open(tester);
  await tester.tap(find.text(t('sync.where.klavidor')));
  await tester.pumpAndSettle();
  return kit;
}

Future<void> _connect(WidgetTester tester) async {
  await tester.enterText(field(t('klavidor.field.server')), _address);
  await tester.enterText(field(t('klavidor.field.email')), accountEmail);
  await tester.pump();
  await tapButton(tester, t('klavidor.continue'));
}

void main() {
  setUpAll(makeAccountOwner);

  group('an account that uses a Secret Key', () {
    Future<FakeKlavidorAccountServer> signInAsksForTheKey(WidgetTester tester, {int usedKey = 1}) async {
      // What the server says about the account doesn't decide it: this phone used a key for it before
      final server = FakeKlavidorAccountServer(userId: accountUserId);
      await server.registerOpaque(_password, accountOwner);
      await _open(tester, server, usedKey: usedKey);
      await _connect(tester);
      await tester.enterText(field(t('klavidor.field.password')), _password);
      await tester.pump();
      await tapButton(tester, t('klavidor.signIn'));
      return server;
    }

    testWidgets('asks for it after the password, typed or scanned, and sends nothing derived from the password yet', (tester) async {
      final server = await signInAsksForTheKey(tester);

      expect(find.text(t('klavidor.signin.secretKeyRequired')), findsOneWidget);
      expect(find.byKey(const ValueKey('secret-key-scan')), findsOneWidget);
      expect(find.byKey(const ValueKey('secret-key-field')), findsOneWidget);
      expect(server.opaqueStarts, 0, reason: 'the sign-in stopped before OPAQUE');
      for (final request in server.requests) {
        expect(request.body, isNot(contains(_password)));
      }
    });

    testWidgets('a key that is not one says what is wrong, and the continue button waits for text', (tester) async {
      await signInAsksForTheKey(tester);
      expect(button(tester, t('klavidor.signIn')).onPressed, isNull);

      await tester.enterText(find.byKey(const ValueKey('secret-key-field')), 'not a key');
      await tester.pump();
      await tapButton(tester, t('klavidor.signIn'));

      expect(find.text(t('klavidor.acct.secretKey.problem.format')), findsOneWidget);
    });

    testWidgets('a key of an older version than this phone used for the account is refused', (tester) async {
      await signInAsksForTheKey(tester, usedKey: 2);

      await tester.enterText(find.byKey(const ValueKey('secret-key-field')), KmSecretKey.generate().format());
      await tester.pump();
      await tapButton(tester, t('klavidor.signIn'));

      expect(find.text(t('klavidor.acct.secretKey.problem.version')), findsOneWidget);
      expect(find.text(t('klavidor.signin.secretKeyRequired')), findsOneWidget);
    });

    testWidgets('a typo in the key is caught by its check', (tester) async {
      await signInAsksForTheKey(tester);
      final good = KmSecretKey.generate().format();
      // One character inside the first group, which no padding rule constrains
      final typo = '${good.substring(0, 6)}${good[6] == '2' ? '3' : '2'}${good.substring(7)}';

      await tester.enterText(find.byKey(const ValueKey('secret-key-field')), typo);
      await tester.pump();
      await tapButton(tester, t('klavidor.signIn'));

      expect(find.text(t('klavidor.acct.secretKey.problem.checksum')), findsOneWidget);
    });
  });

  group('making an account', () {
    FakeKlavidorAccountServer registering(AccountRoutes routes) =>
        FakeKlavidorAccountServer(userId: accountUserId)..respond = routes.respond;

    Future<SyncSheetKit> openSignUp(WidgetTester tester, AccountRoutes routes) async {
      final kit = await _open(tester, registering(routes));
      await tester.enterText(field(t('klavidor.field.server')), _address);
      await tester.enterText(field(t('klavidor.field.email')), accountEmail);
      await tester.pump();
      await tapButton(tester, t('klavidor.acct.register.entry'));
      return kit;
    }

    const token = 'Zm9vYmFyYmF6cXV4LV8wMTIzNDU2Nzg5';
    Finder invite() => find.byKey(const ValueKey('signup-invite'));
    ButtonStyleButton create(WidgetTester tester) => button(tester, t('klavidor.acct.register.create'));

    Future<void> fill(WidgetTester tester, String invitation) async {
      await tester.enterText(invite(), invitation);
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const ValueKey('signup-password')), _password);
      await tester.enterText(find.byKey(const ValueKey('signup-again')), _password);
      await tester.pump();
    }

    /// Taps Create, keeps the Emergency Sheet by typing the last group of its key, and waits until [call] was made.
    /// Returns the key the sheet showed.
    Future<String> register(WidgetTester tester, AccountRoutes routes, {String call = 'POST /accounts/register/finish'}) async {
      await tester.ensureVisible(find.byKey(const ValueKey('signup-create')));
      await tester.tap(find.byKey(const ValueKey('signup-create')));
      await tester.pumpAndSettle();
      final key = tester.widget<Text>(find.byKey(const ValueKey('emergency-sheet-key'))).data!;
      await tester.enterText(find.byKey(const ValueKey('emergency-sheet-group')), key.split('-').last);
      await tester.pump();
      await tester.ensureVisible(find.byKey(const ValueKey('emergency-sheet-done')));
      await tester.runAsync(() async {
        await tester.tap(find.byKey(const ValueKey('emergency-sheet-done')));
        for (var i = 0; i < 600 && routes.count(call) == 0; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
        // The request is counted as it starts: the answer, and the sheet leaving its busy state, need real time too, or the
        // progress bar the pump below finds never stops
        await Future<void>.delayed(const Duration(milliseconds: 250));
      });
      await tester.pumpAndSettle();
      return key;
    }

    AccountRoutes closed() => AccountRoutes()
      ..on('GET /config', {'signupsAllowed': false})
      ..on('POST /accounts/register/start', {'response': base64Url.encode(List.filled(32, 7)).replaceAll('=', '')})
      ..on('POST /accounts/register/finish', {'userId': accountUserId, 'admin': false, 'emailConfirmationRequired': false});

    test('the invitation is a token or the mailed link', () {
      expect(parseKmInvitation(' $token '), (token: token, server: null));
      expect(parseKmInvitation('https://kem.example.com/invite?token=$token'), (
        token: token,
        server: Uri.parse('https://kem.example.com'),
      ));
      expect(parseKmInvitation('https://kem.example.com:8443/vault/invite?token=$token&utm_source=mail'), (
        token: token,
        server: Uri.parse('https://kem.example.com:8443/vault'),
      ));
      for (final link in [
        'https://kem.example.com/invite?token=',
        'https://kem.example.com/invite',
        'https://kem.example.com/invite?token=a%20b',
        'https://kem.example.com/invite?token=a.b',
        'https://kem.example.com/elsewhere?token=$token',
        'http://kem.example.com/invite?token=$token',
        'kem.example.com/invite?token=$token',
        'https://someone@kem.example.com/invite?token=$token',
      ]) {
        expect(parseKmInvitation(link), isNull, reason: link);
      }
    });

    testWidgets('with no address typed, the invitation link gives the server', (tester) async {
      final routes = closed();
      await _open(tester, registering(routes));
      await tester.enterText(field(t('klavidor.field.email')), accountEmail);
      await tester.pump();
      await tapButton(tester, t('klavidor.acct.register.entry'));

      expect(find.text(t('klavidor.acct.register.bodyByLink')), findsOneWidget);
      expect(routes.calls, isEmpty, reason: 'no server to ask yet');
      expect(create(tester).onPressed, isNull);

      await fill(tester, '$_address/invite?token=$token');
      expect(find.text(t('klavidor.acct.register.body', {'host': 'kem.example.com'})), findsOneWidget);
      expect(routes.count('GET /config'), 1);
      await register(tester, routes);

      expect(routes.bodies['POST /accounts/register/finish'], containsPair('inviteToken', token));
      await tapButton(tester, t('klavidor.acct.register.toSignIn'));
      expect(tester.widget<TextField>(field(t('klavidor.field.server'))).controller!.text, _address);
    });

    testWidgets('a link for the typed server sends its token alone', (tester) async {
      final routes = closed();
      await openSignUp(tester, routes);
      await fill(tester, '$_address/invite?token=$token');

      expect(find.byKey(const ValueKey('signup-invite')), findsOneWidget);
      await register(tester, routes);

      expect(routes.bodies['POST /accounts/register/start'], containsPair('inviteToken', token));
    });

    testWidgets('a link for another server is said to differ and its token is not sent', (tester) async {
      await openSignUp(tester, closed());
      await fill(tester, 'https://other.example.org/invite?token=$token');

      expect(
        find.text(t('klavidor.acct.register.inviteOtherServer', {'link': 'other.example.org', 'server': 'kem.example.com'})),
        findsOneWidget,
      );
      expect(find.text(t('klavidor.acct.register.body', {'host': 'kem.example.com'})), findsOneWidget, reason: 'the typed server stays');
      expect(create(tester).onPressed, isNull);
    });

    testWidgets('a link with no usable token is refused in words', (tester) async {
      await openSignUp(tester, closed());
      await fill(tester, '$_address/invite?token=');

      expect(find.text(t('klavidor.acct.register.inviteBad')), findsOneWidget);
      expect(create(tester).onPressed, isNull);
    });

    testWidgets('a server with sign-ups closed asks for the invitation token', (tester) async {
      final routes = AccountRoutes()..on('GET /config', {'signupsAllowed': false});
      await openSignUp(tester, routes);

      expect(find.text(t('klavidor.acct.register.closed')), findsOneWidget);
      expect(find.byKey(const ValueKey('signup-invite')), findsOneWidget);
      expect(button(tester, t('klavidor.acct.register.create')).onPressed, isNull);
    });

    testWidgets('an open server takes no token, and the password is checked on the phone', (tester) async {
      final routes = AccountRoutes()..on('GET /config', {'signupsAllowed': true});
      await openSignUp(tester, routes);

      expect(find.byKey(const ValueKey('signup-invite')), findsNothing);
      await tester.enterText(find.byKey(const ValueKey('signup-password')), 'short');
      await tester.enterText(find.byKey(const ValueKey('signup-again')), 'short');
      await tester.pump();
      expect(find.byKey(const ValueKey('signup-problem')), findsOneWidget);
      expect(button(tester, t('klavidor.acct.register.create')).onPressed, isNull);

      await tester.enterText(find.byKey(const ValueKey('signup-password')), _password);
      await tester.enterText(find.byKey(const ValueKey('signup-again')), _password);
      await tester.pump();
      expect(button(tester, t('klavidor.acct.register.create')).onPressed, isNotNull);
    });

    testWidgets('nothing is sent until the last group of the new Secret Key was typed', (tester) async {
      final routes = AccountRoutes()..on('GET /config', {'signupsAllowed': true});
      await openSignUp(tester, routes);
      await tester.enterText(find.byKey(const ValueKey('signup-password')), _password);
      await tester.enterText(find.byKey(const ValueKey('signup-again')), _password);
      await tester.pump();
      await tapButton(tester, t('klavidor.acct.register.create'));

      expect(find.text(t('klavidor.acct.secretKey.new.title')), findsOneWidget);
      expect(find.text(t('klavidor.acct.secretKey.nobody')), findsOneWidget);
      expect(button(tester, t('klavidor.continue')).onPressed, isNull);

      final key = tester.widget<Text>(find.byKey(const ValueKey('emergency-sheet-key'))).data!;
      expect(key, startsWith('KL2-'));
      await tester.enterText(find.byKey(const ValueKey('emergency-sheet-group')), key.split('-')[1]);
      await tester.pump();
      expect(button(tester, t('klavidor.continue')).onPressed, isNull);
      expect(routes.count('POST /accounts/register/start'), 0);
    });

    testWidgets('registers over OPAQUE, never sends the password, and says to open the mailed link', (tester) async {
      final routes = AccountRoutes()
        ..on('GET /config', {'signupsAllowed': true})
        ..on('POST /accounts/register/start', {'response': base64Url.encode(List.filled(32, 7)).replaceAll('=', '')})
        ..on('POST /accounts/register/finish', {'userId': accountUserId, 'admin': false, 'emailConfirmationRequired': true})
        ..on('POST /accounts/confirm-email/resend', <String, Object?>{});
      await openSignUp(tester, routes);
      await tester.enterText(find.byKey(const ValueKey('signup-password')), _password);
      await tester.enterText(find.byKey(const ValueKey('signup-again')), _password);
      await tester.pump();

      final key = await register(tester, routes);

      expect(routes.bodies['POST /accounts/register/start'], containsPair('email', accountEmail));
      expect(routes.bodies['POST /accounts/register/finish'], containsPair('secretKeyVersion', 2));
      expect(jsonEncode(routes.bodies), isNot(contains(_password)));
      expect(jsonEncode(routes.bodies), isNot(contains(key)));
      expect(find.text(t('klavidor.acct.register.confirmMail', {'email': accountEmail})), findsOneWidget);

      await tapButton(tester, t('klavidor.acct.register.resend'));
      expect(routes.bodies['POST /accounts/confirm-email/resend'], {'email': accountEmail});

      final asked = routes.count('GET /config');
      await tapButton(tester, t('klavidor.acct.register.toSignIn'));
      expect(routes.count('GET /config'), greaterThan(asked), reason: 'it goes on to the sign-in, not back to typing');
      expect(
        tester.widget<TextField>(field(t('klavidor.field.email'))).controller!.text,
        accountEmail,
        reason: 'the address is carried back',
      );
    });

    testWidgets('a second try at a sign-up that got no answer uses the same Secret Key', (tester) async {
      final routes = closed()
        ..on('GET /config', {'signupsAllowed': true})
        ..on('POST /accounts/register/finish', problemResponse(500, 'internal'));
      final kit = await openSignUp(tester, routes);
      await tester.enterText(find.byKey(const ValueKey('signup-password')), _password);
      await tester.enterText(find.byKey(const ValueKey('signup-again')), _password);
      await tester.pump();
      final key = await register(tester, routes);
      Future<List<String>> keptAside() async => [
        for (final kept in await VaultKmSecretKeyStore(
          VaultKmValues(kit.vaultStore, kit.session),
        ).pending(Uri.parse(_address), accountEmail))
          kept.format(),
      ];

      // On the same screen the sheet was kept already: the next try goes straight to the server, with that key
      await tester.ensureVisible(find.byKey(const ValueKey('signup-create')));
      await tester.runAsync(() async {
        await tester.tap(find.byKey(const ValueKey('signup-create')));
        for (var i = 0; i < 600 && routes.count('POST /accounts/register/finish') < 2; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
        await Future<void>.delayed(const Duration(milliseconds: 250));
      });
      await tester.pumpAndSettle();
      expect(routes.count('POST /accounts/register/finish'), 2);
      expect(await keptAside(), [key]);

      // Left and opened again, it shows the same key
      await tapButton(tester, t('klavidor.back'));
      await tapButton(tester, t('klavidor.acct.register.entry'));
      await tester.enterText(find.byKey(const ValueKey('signup-password')), _password);
      await tester.enterText(find.byKey(const ValueKey('signup-again')), _password);
      await tester.pump();
      await tester.ensureVisible(find.byKey(const ValueKey('signup-create')));
      await tester.tap(find.byKey(const ValueKey('signup-create')));
      await tester.pumpAndSettle();

      expect(tester.widget<Text>(find.byKey(const ValueKey('emergency-sheet-key'))).data, key);
    });

    for (final (name, status, kept) in const [
      ('keeps the Secret Key where the request that makes the account finds the address taken: it may be its own', 409, true),
      ('forgets the Secret Key where the first request that makes the account is refused', 400, false),
    ]) {
      testWidgets(name, (tester) async {
        final routes = closed()
          ..on('GET /config', {'signupsAllowed': true})
          ..on('POST /accounts/register/finish', problemResponse(status, status == 409 ? 'conflict' : 'invalid-request'));
        final kit = await openSignUp(tester, routes);
        await tester.enterText(find.byKey(const ValueKey('signup-password')), _password);
        await tester.enterText(find.byKey(const ValueKey('signup-again')), _password);
        await tester.pump();

        final key = await register(tester, routes);

        final pending = await VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session)).pending(Uri.parse(_address), accountEmail);
        expect([for (final left in pending) left.format()], kept ? [key] : isEmpty);
        expect(find.text(t('klavidor.acct.register.signInInstead')), kept ? findsOneWidget : findsNothing);
      });
    }

    testWidgets('a server set up again is said, and only the second button accepts it and asks for the account again', (tester) async {
      final routes = closed()
        ..on('GET /config', {
          'signupsAllowed': true,
          'features': ['opaque2'],
        })
        // Another identity than the one the phone holds the address to
        ..on('POST /auth/prelogin', {
          'opaqueEpoch': 1,
          'authProtocolVersion': 2,
          'signIn': 2,
          'serverIdentityPublic': b64urlEncode(Uint8List(Sig2.publicKeyLength)..[0] = 1),
          'serverKeys': [
            {
              'epoch': 1,
              'kx1Public': b64urlEncode(Uint8List(Kx1.publicKeyLength)),
              'signature': b64urlEncode(Uint8List(Sig2.signatureLength)),
            },
          ],
        });
      final kit = await openSignUp(tester, routes);
      final store = VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session));
      final server = Uri.parse(_address);
      await store.pinOpaque2ServerKey(server, Uint8List(Sig2.publicKeyLength));
      await tester.enterText(find.byKey(const ValueKey('signup-password')), _password);
      await tester.enterText(find.byKey(const ValueKey('signup-again')), _password);
      await tester.pump();
      await register(tester, routes, call: 'POST /auth/prelogin');

      expect(find.text(t('klavidor.acct.register.problem.serverChanged')), findsOneWidget);
      expect(routes.count('POST /accounts/register/start'), 0);
      await tester.ensureVisible(find.byKey(const ValueKey('klavidor-setUpAgain')));
      await tester.tap(find.byKey(const ValueKey('klavidor-setUpAgain')));
      await tester.pumpAndSettle();
      expect(await store.identityKey(server, const []), isNotNull, reason: 'the first button only asks');

      // The server it is now signs in the older way, which the fake registration answers
      routes.on('POST /auth/prelogin', {'opaqueEpoch': 1});
      await tester.ensureVisible(find.byKey(const ValueKey('klavidor-setUpAgain-confirm')));
      await tester.runAsync(() async {
        await tester.tap(find.byKey(const ValueKey('klavidor-setUpAgain-confirm')));
        for (var i = 0; i < 600 && routes.count('POST /accounts/register/finish') == 0; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
        await Future<void>.delayed(const Duration(milliseconds: 250));
      });
      await tester.pumpAndSettle();

      expect(await store.identityKey(server, const []), isNull);
      expect(routes.count('POST /accounts/register/finish'), 1);
      expect(find.text(t('klavidor.acct.register.ready', {'email': accountEmail})), findsOneWidget);
    });

    testWidgets('an address that has an account says so', (tester) async {
      final routes = AccountRoutes()
        ..on('GET /config', {'signupsAllowed': true})
        ..on(
          'POST /accounts/register/start',
          (_) => http.Response(
            jsonEncode({'type': 'urn:kemlock:problem:conflict', 'status': 409}),
            409,
            headers: {'content-type': 'application/problem+json'},
          ),
        );
      await openSignUp(tester, routes);
      await tester.enterText(find.byKey(const ValueKey('signup-password')), _password);
      await tester.enterText(find.byKey(const ValueKey('signup-again')), _password);
      await tester.pump();

      await register(tester, routes, call: 'POST /accounts/register/start');

      expect(find.text(t('klavidor.acct.register.problem.accountExists')), findsOneWidget);
    });
  });
}
