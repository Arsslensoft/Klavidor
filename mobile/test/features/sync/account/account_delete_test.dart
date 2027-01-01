// Erasing the account: the four things the sheet asks before it sends anything (Google Play asks for deletion in the app).
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/account/account_delete.dart';
import 'package:klavidor/features/sync/klavidor/km_account_changes.dart';
import 'package:klavidor/features/sync/klavidor/km_rotation.dart' show keyKlavidorRotation;
import 'package:material_ui/material_ui.dart' show ValueKey;

import '../../../helpers/test_app.dart';
import '../sync_screen_kit.dart';
import 'account_kit.dart';

Future<void> _tick(WidgetTester tester) async {
  final box = find.byKey(const ValueKey('account-delete-understood'));
  await tester.ensureVisible(box);
  await tester.tap(box);
  await tester.pump();
}

void main() {
  setUpAll(makeAccountOwner);

  test('the address typed back counts in any case and with spaces around it', () {
    expect(confirmsEmail(' ME@Example.com ', 'me@example.com'), isTrue);
    expect(confirmsEmail('someone@example.com', 'me@example.com'), isFalse);
    expect(confirmsEmail('', ''), isFalse);
  });

  testWidgets('the button stays off until the box is ticked, the address typed and the password given', (tester) async {
    const profile = KmProfile(userId: accountUserId, email: accountEmail);
    final routes = AccountRoutes();
    await openAccountWidget(tester, routes, () => const KlavidorDeleteSheet(profile: profile));
    final confirm = t('klavidor.acct.delete.confirm');
    expect(button(tester, confirm).onPressed, isNull);

    await _tick(tester);
    await tester.enterText(field(t('klavidor.acct.delete.typed', {'email': accountEmail})), 'wrong@example.com');
    await tester.enterText(field(t('klavidor.acct.password.current')), 'the password');
    await tester.pump();
    expect(button(tester, confirm).onPressed, isNull, reason: 'the address does not match');

    await tester.enterText(field(t('klavidor.acct.delete.typed', {'email': accountEmail})), accountEmail);
    await tester.pump();
    expect(button(tester, confirm).onPressed, isNotNull);
    expect(routes.calls, isEmpty, reason: 'nothing is sent before the person confirms');
  });

  testWidgets('an account with a second step also needs its code', (tester) async {
    const profile = KmProfile(userId: accountUserId, email: accountEmail, twoStep: true, mail: true);
    await openAccountWidget(tester, AccountRoutes(), () => const KlavidorDeleteSheet(profile: profile));

    await _tick(tester);
    await tester.enterText(field(t('klavidor.acct.delete.typed', {'email': accountEmail})), accountEmail);
    await tester.enterText(field(t('klavidor.acct.password.current')), 'the password');
    await tester.pump();
    expect(button(tester, t('klavidor.acct.delete.confirm')).onPressed, isNull);

    await tester.enterText(field(t('klavidor.acct.proof.field')), '123456');
    await tester.pump();
    expect(button(tester, t('klavidor.acct.delete.confirm')).onPressed, isNotNull);
  });

  const passwordless = KmProfile(userId: accountUserId, email: accountEmail, hasPassword: false, sso: true);

  Future<void> confirmPasswordless(WidgetTester tester) async {
    await _tick(tester);
    await tester.enterText(field(t('klavidor.acct.delete.typed', {'email': accountEmail})), accountEmail);
    await tester.pump();
    await tapButton(tester, t('klavidor.acct.delete.confirm'));
  }

  testWidgets('an account with no master password is erased with the answer of its passkey', (tester) async {
    final routes = AccountRoutes()..on('DELETE /account', <String, Object?>{});
    answerPasskeyProofOptions(routes);
    final passkeys = FakePlatformPasskeys();
    await openAccountWidget(tester, routes, () => const KlavidorDeleteSheet(profile: passwordless), passkeys: passkeys);
    expect(find.text(t('klavidor.acct.delete.noPassword')), findsOneWidget);

    await confirmPasswordless(tester);

    expect(routes.bodies['DELETE /account'], {
      'proof': {'webauthn': passkeys.expectedCredential},
    });
  });

  testWidgets('an unfinished replacement of the vault key goes with the account', (tester) async {
    final routes = AccountRoutes()..on('DELETE /account', <String, Object?>{});
    answerPasskeyProofOptions(routes);
    final kit = await openAccountWidget(tester, routes, () => const KlavidorDeleteSheet(profile: passwordless));
    await tester.runAsync(() => kit.vaultStore.saveEncryptedValue(keyKlavidorRotation, {'v': 1}, kit.session));
    expect(kit.kv.getItem(keyKlavidorRotation), isNotNull);

    await confirmPasswordless(tester);
    await tester.pumpAndSettle();

    expect(kit.kv.getItem(keyKlavidorRotation), isNull);
  });

  testWidgets('one with no passkey either is told to sign in again when the server says the sign-in is old', (tester) async {
    final routes = AccountRoutes()..on('DELETE /account', (request) => problemResponse(400, 'sign-in-again'));
    await openAccountWidget(tester, routes, () => const KlavidorDeleteSheet(profile: passwordless));

    await confirmPasswordless(tester);

    expect(routes.bodies['DELETE /account'], <String, Object?>{});
    expect(find.text(t('klavidor.acct.delete.signInFirst')), findsOneWidget);
  });
}
