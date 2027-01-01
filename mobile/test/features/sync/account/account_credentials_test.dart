// The password and address sheets: what they check on the phone before anything is sent, and the address change's steps.
import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/account/encoding.dart' show b64urlEncode;
import 'package:klavidor/features/lock/password_strength.dart' show useStrengthData;
import 'package:klavidor/features/sync/account/account_credentials.dart';
import 'package:klavidor/features/sync/account/account_support.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/klavidor/km_account_changes.dart';
import 'package:klavidor/features/sync/klavidor/km_api.dart';
import 'package:klavidor/features/sync/klavidor_host_factory.dart' show VaultKmValues;
import 'package:klavidor/vault/vault_store.dart';
import 'package:material_ui/material_ui.dart' show Builder, Navigator, SizedBox, Text, ValueKey;

import '../../../helpers/test_app.dart';
import '../../../vault/fast_kdf.dart';
import '../sync_screen_kit.dart';
import 'account_kit.dart';

const _profile = KmProfile(userId: accountUserId, email: accountEmail);

/// A vault whose sealed values are read once [gate] completes.
class _GatedStore extends VaultStore {
  _GatedStore(super.store, super.vaults) : super(deriveKey: fastKdf);

  Completer<void>? gate;

  @override
  Future<Object?> loadEncryptedValue(String base, VaultSession session) async {
    await gate?.future;
    return super.loadEncryptedValue(base, session);
  }
}

class _GatedKit extends SyncSheetKit {
  @override
  // ignore: overridden_fields, the kit makes its store once and the gate must be the same object
  late final _GatedStore vaultStore = _GatedStore(kv, vaults);
}

void main() {
  setUpAll(makeAccountOwner);
  setUpAll(() => useStrengthData(testStrengthData));

  test('a new password that is long and easy to guess is refused', () {
    expect(passwordProblem('old password here', 'passwordpassword', 'passwordpassword'), 'weak');
    expect(passwordProblem('old password here', 'Password1234', 'Password1234'), 'weak');
  });

  test('a new password needs 12 characters, twice the same, and a change', () {
    expect(passwordProblem('old password here', 'short', 'short'), 'short');
    expect(passwordProblem('old password here', 'a long enough one', 'a long enough ONE'), 'mismatch');
    expect(passwordProblem('a long enough one', 'a long enough one', 'a long enough one'), 'same');
    expect(passwordProblem('old password here', 'a long enough one', 'a long enough one'), isNull);
  });

  test('an email is something@something.tld', () {
    expect(looksLikeEmail(' me@example.com '), isTrue);
    expect(looksLikeEmail('me@example'), isFalse);
    expect(looksLikeEmail('me example@x.io'), isFalse);
  });

  test('the token is read out of the link of the mail, or taken as it is', () {
    expect(emailTokenOf(' https://kem.example.com/confirm-email?token=abc123&x=1 '), 'abc123');
    expect(emailTokenOf('abc123'), 'abc123');
  });

  testWidgets('the change button waits for a valid new password and says what is wrong', (tester) async {
    await openAccountWidget(tester, AccountRoutes(), () => const KlavidorPasswordSheet(profile: _profile));
    final change = t('klavidor.acct.password.change');
    expect(button(tester, change).onPressed, isNull);

    await tester.enterText(field(t('klavidor.acct.password.current')), 'the old password');
    await tester.enterText(field(t('klavidor.acct.password.next')), 'short');
    await tester.enterText(field(t('klavidor.acct.password.again')), 'short');
    await tester.pump();
    expect(find.text(t('klavidor.acct.password.problem.short', {'min': 12})), findsOneWidget);
    expect(button(tester, change).onPressed, isNull);

    await tester.enterText(field(t('klavidor.acct.password.next')), 'a much longer new password');
    await tester.enterText(field(t('klavidor.acct.password.again')), 'a much longer new passwordX');
    await tester.pump();
    expect(find.text(t('klavidor.acct.password.problem.mismatch')), findsOneWidget);

    await tester.enterText(field(t('klavidor.acct.password.again')), 'a much longer new password');
    await tester.pump();
    expect(button(tester, change).onPressed, isNotNull);
  });

  testWidgets('while the estimator can\'t be read, the form says so instead of calling a password easy to guess', (tester) async {
    testStrengthDataFails = true;
    addTearDown(() => testStrengthDataFails = false);
    await openAccountWidget(tester, AccountRoutes(), () => const KlavidorPasswordSheet(profile: _profile));
    // Opening the page put the data in use for the meters, as a phone that read it would
    useStrengthData(null);
    addTearDown(() => useStrengthData(testStrengthData));
    await tester.enterText(field(t('klavidor.acct.password.current')), 'the old password');
    await tester.enterText(field(t('klavidor.acct.password.next')), 'a much longer new password');
    await tester.enterText(field(t('klavidor.acct.password.again')), 'a much longer new password');
    await tester.pumpAndSettle();

    expect(find.text(t('setup.strength.unavailable')), findsOneWidget);
    expect(find.byKey(const ValueKey('strength-retry')), findsOneWidget);
    expect(find.text(t('klavidor.acct.password.problem.weak', {'min': 12})), findsNothing);
    expect(button(tester, t('klavidor.acct.password.change')).onPressed, isNull);
  });

  testWidgets('an account with a second step also asks for a code before it changes anything', (tester) async {
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => const KlavidorPasswordSheet(
        profile: KmProfile(userId: accountUserId, email: accountEmail, twoStep: true, mail: true),
      ),
    );
    await tester.enterText(field(t('klavidor.acct.password.current')), 'the old password');
    await tester.enterText(field(t('klavidor.acct.password.next')), 'a much longer new password');
    await tester.enterText(field(t('klavidor.acct.password.again')), 'a much longer new password');
    await tester.pump();
    expect(button(tester, t('klavidor.acct.password.change')).onPressed, isNull);

    await tester.enterText(field(t('klavidor.acct.proof.field')), '123456');
    await tester.pump();
    expect(button(tester, t('klavidor.acct.password.change')).onPressed, isNotNull);
  });

  testWidgets('an account a server took over without a password sets its first, proved by its signing key', (tester) async {
    final routes = AccountRoutes()
      ..on('POST /account/password/first/start', {
        'response': b64urlEncode(Uint8List(32)),
        'ticket': b64urlEncode([1, 2, 3]),
      })
      ..on('POST /account/password/first', <String, Object?>{})
      ..on('GET /account/profile', profileJson({'hasPassword': false, 'canSetFirstPassword': true}))
      ..on('GET /account/keys', {'keyVersion': 1})
      ..on('GET /config', {
        'server': 'kemlock-server',
        'apiVersions': ['v1'],
        'features': ['secret-key'],
      });
    await openAccountWidget(
      tester,
      routes,
      () => const KlavidorPasswordSheet(
        profile: KmProfile(userId: accountUserId, email: accountEmail, hasPassword: false, canSetFirstPassword: true),
      ),
    );
    expect(field(t('klavidor.acct.password.current')), findsNothing);

    await tester.enterText(field(t('klavidor.acct.password.next')), 'a first long password');
    await tester.enterText(field(t('klavidor.acct.password.again')), 'a first long password');
    await tester.pump();
    await tester.tap(find.byKey(const ValueKey('account-password-change')));
    await tester.pumpAndSettle();

    // The Secret Key the account gets with its password, shown before anything is sent
    expect(routes.count('POST /account/password/first/start'), 0);
    final key = tester.widget<Text>(find.byKey(const ValueKey('emergency-sheet-key'))).data!;
    expect(key, startsWith('KL2-'));
    await tester.enterText(find.byKey(const ValueKey('emergency-sheet-group')), key.split('-').last);
    await tester.pump();
    await tester.ensureVisible(find.byKey(const ValueKey('emergency-sheet-done')));
    await tester.tap(find.byKey(const ValueKey('emergency-sheet-done')));
    await tester.pumpAndSettle();

    expect(find.text(t('klavidor.acct.password.first.done')), findsOneWidget);
    expect(routes.count('PUT /account/password'), 0);
    final sent = routes.bodies['POST /account/password/first']! as Map<String, Object?>;
    expect(sent.containsKey('keyProof'), isTrue);
    expect(sent.containsKey('proof'), isFalse);
    expect(sent['secretKeyVersion'], 2);
    expect(sent['sealedSecretKey'], isA<String>());
  });

  testWidgets('a first password’s key is kept when the try after an unclear answer is refused', (tester) async {
    var tries = 0;
    final routes = AccountRoutes()
      ..on('POST /account/password/first/start', {
        'response': b64urlEncode(Uint8List(32)),
        'ticket': b64urlEncode([1, 2, 3]),
      })
      ..on('POST /account/password/first', (_) => ++tries == 1 ? problemResponse(500, 'internal') : problemResponse(403, 'sign-in-again'))
      ..on('GET /account/profile', profileJson({'hasPassword': false, 'canSetFirstPassword': true}))
      ..on('GET /account/keys', {'keyVersion': 1})
      ..on('GET /config', {
        'server': 'kemlock-server',
        'apiVersions': ['v1'],
        'features': ['secret-key'],
      });
    final kit = await openAccountWidget(
      tester,
      routes,
      () => const KlavidorPasswordSheet(
        profile: KmProfile(userId: accountUserId, email: accountEmail, hasPassword: false, canSetFirstPassword: true),
      ),
    );
    await tester.enterText(field(t('klavidor.acct.password.next')), 'a first long password');
    await tester.enterText(field(t('klavidor.acct.password.again')), 'a first long password');
    await tester.pump();
    await tester.tap(find.byKey(const ValueKey('account-password-change')));
    await tester.pumpAndSettle();
    final key = tester.widget<Text>(find.byKey(const ValueKey('emergency-sheet-key'))).data!;
    await tester.enterText(find.byKey(const ValueKey('emergency-sheet-group')), key.split('-').last);
    await tester.pump();
    await tester.ensureVisible(find.byKey(const ValueKey('emergency-sheet-done')));
    await tester.tap(find.byKey(const ValueKey('emergency-sheet-done')));
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const ValueKey('account-password-change')));
    await tester.tap(find.byKey(const ValueKey('account-password-change')));
    await tester.pumpAndSettle();

    expect(tries, 2);
    final pending = await VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session))
        .pending(Uri.parse('https://kem.example.com'), accountEmail);
    expect([for (final kept in pending) kept.format()], [key]);
  });

  testWidgets('a sheet closed while the phone\'s keys are read sends nothing and fails at nothing', (tester) async {
    final routes = AccountRoutes();
    final kit = _GatedKit();
    await openAccountWidget(
      tester,
      routes,
      () => const KlavidorPasswordSheet(
        profile: KmProfile(userId: accountUserId, email: accountEmail, hasPassword: false, canSetFirstPassword: true),
      ),
      kit: kit,
    );
    await tester.enterText(field(t('klavidor.acct.password.next')), 'a first long password');
    await tester.enterText(field(t('klavidor.acct.password.again')), 'a first long password');
    await tester.pump();

    final gate = kit.vaultStore.gate = Completer<void>();
    await tester.tap(find.byKey(const ValueKey('account-password-change')));
    await tester.pump();
    Navigator.of(tester.element(find.byType(KlavidorPasswordSheet))).pop();
    await tester.pumpAndSettle();
    gate.complete();
    await tester.pumpAndSettle();

    expect(tester.takeException(), isNull);
    expect(routes.count('POST /account/password/first'), 0);
  });

  testWidgets('a pending address change can be cancelled', (tester) async {
    final routes = AccountRoutes()..on('DELETE /account/email', <String, Object?>{});
    await openAccountWidget(
      tester,
      routes,
      () => const KlavidorEmailSheet(
        profile: KmProfile(userId: accountUserId, email: accountEmail, pendingEmail: 'new@example.com'),
      ),
    );
    expect(find.text(t('klavidor.acct.email.pending', {'email': 'new@example.com'})), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('account-email-cancel')));
    await tester.pumpAndSettle();

    expect(routes.count('DELETE /account/email'), 1);
    expect(find.text(t('klavidor.acct.email.pending', {'email': 'new@example.com'})), findsNothing);
  });

  testWidgets('the link of the mail confirms the new address without a session', (tester) async {
    final routes = AccountRoutes()..on('POST /account/email/confirm', {'email': 'new@example.com'});
    await openAccountWidget(
      tester,
      routes,
      () => const KlavidorEmailSheet(
        profile: KmProfile(userId: accountUserId, email: accountEmail, pendingEmail: 'new@example.com'),
      ),
    );

    await tester.enterText(field(t('klavidor.acct.email.token')), 'https://kem.example.com/confirm?token=tok-1');
    await tester.pump();
    await tapButton(tester, t('klavidor.acct.email.confirm'));

    expect(routes.bodies['POST /account/email/confirm'], {'token': 'tok-1'});
    expect(find.text(t('klavidor.acct.email.confirmedSignIn', {'email': 'new@example.com'})), findsOneWidget);
  });

  testWidgets('a confirmed address carries the downgrade pins to it and is the stored sign-in address (M4)', (tester) async {
    final routes = AccountRoutes()..on('POST /account/email/confirm', {'email': 'new@example.com'});
    final kit = await openAccountWidget(
      tester,
      routes,
      () => const KlavidorEmailSheet(
        profile: KmProfile(userId: accountUserId, email: accountEmail, pendingEmail: 'new@example.com'),
      ),
      before: (kit) async {
        final keys = VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session));
        await keys.pinSecretKeyVersion(Uri.parse('https://kem.example.com'), accountEmail, 2);
        await keys.pinAuthProtocolVersion(Uri.parse('https://kem.example.com'), accountEmail, 2);
      },
    );

    await tester.enterText(field(t('klavidor.acct.email.token')), 'tok-1');
    await tester.pump();
    await tapButton(tester, t('klavidor.acct.email.confirm'));

    final keys = VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session));
    final server = Uri.parse('https://kem.example.com');
    expect(await keys.minSecretKeyVersion(server, 'new@example.com'), 2, reason: 'the pin is not lost with the old address');
    expect(await keys.minAuthProtocolVersion(server, 'new@example.com'), 2);
    expect(kit.settings!.klavidor!.email, 'new@example.com');
  });

  testWidgets('the server\'s refusals are told by their slug, whatever problem the answer was filed under (M2)', (tester) async {
    final slugs = {
      'sso-managed': 'ssoManaged',
      'no-password': 'noPassword',
      'email-taken': 'emailTaken',
      'mail-off': 'mailOff',
      'account-changed': 'accountChanged',
      'passwordless-not-ready': 'passwordlessNotReady',
      'key-version-stale': 'keyVersionStale',
      'last-way-in': 'lastWayIn',
      'email-change-stale': 'emailChangeStale',
    };
    final words = <String, String>{};
    String? proof;
    String? stale409;
    String? other403;
    await pumpScreen(
      tester,
      Builder(
        builder: (context) {
          for (final entry in slugs.entries) {
            // KmApi files a 403 as auth and a 409 as stale: the slug is what tells them
            final problem = entry.key == 'email-taken' || entry.key == 'account-changed' || entry.key == 'mail-off'
                ? KmProblem.stale
                : KmProblem.auth;
            words[entry.key] = accountProblemText(
              context,
              KmError(problem, status: problem == KmProblem.stale ? 409 : 403, slug: entry.key),
            );
          }
          proof = accountProblemText(context, const KmError(KmProblem.stale, status: 409, slug: 'email-proof-required'));
          stale409 = accountProblemText(context, const KmError(KmProblem.stale, status: 409, slug: 'something-else'));
          other403 = accountProblemText(context, const KmError(KmProblem.auth, status: 403, slug: 'something-else'));
          return const SizedBox();
        },
      ),
    );

    for (final entry in slugs.entries) {
      expect(words[entry.key], t('klavidor.acct.problem.${entry.value}'), reason: entry.key);
    }
    expect(proof, t('klavidor.acct.breach.proofFirst'), reason: 'the server answers it 409, which is not matched on the status');
    expect(stale409, t('klavidor.acct.problem.refused'));
    expect(other403, t('klavidor.acct.problem.refused'));
  });

  testWidgets('every account issue has its words, and a downgraded server is told apart from an unsupported one', (tester) async {
    final words = <KmAccountIssue, String>{};
    await pumpScreen(
      tester,
      Builder(
        builder: (context) {
          for (final issue in KmAccountIssue.values) {
            words[issue] = accountProblemText(context, KmAccountError(issue));
          }
          return const SizedBox();
        },
      ),
    );

    for (final issue in KmAccountIssue.values) {
      expect(words[issue], t('klavidor.acct.problem.${issue.name}'), reason: '${issue.name} has a message in the catalog');
    }
    expect(words[KmAccountIssue.downgrade], isNot(words[KmAccountIssue.unsupported]));
    expect(words[KmAccountIssue.unsupported], isNot(contains('web vault')));
  });
}
