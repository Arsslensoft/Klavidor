// At twice the usual text size on a phone, every digit group of a fingerprint stays on the screen, rows of buttons wrap and
// dialogs scroll. A row that overflows fails a test by itself.
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/features/spaces/fingerprint_check.dart';
import 'package:klavidor/features/spaces/fingerprint_view.dart';
import 'package:klavidor/features/sync/account/account_passkeys.dart';
import 'package:klavidor/features/sync/account/account_secret_key.dart';
import 'package:klavidor/features/sync/account/klavidor_replace_offer.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/klavidor/km_account_changes.dart' show KmProfile;
import 'package:klavidor/features/sync/klavidor_host_factory.dart' show VaultKmValues;
import 'package:material_ui/material_ui.dart';

import '../../../helpers/test_app.dart';
import '../sync_screen_kit.dart';
import 'account_kit.dart';

const _width = 360.0;

void _largeText(WidgetTester tester) {
  tester.view.devicePixelRatio = 3;
  tester.view.physicalSize = const Size(_width, 760) * 3;
  tester.platformDispatcher.textScaleFactorTestValue = 2;
  addTearDown(tester.view.reset);
  addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
}

void _expectGroupsOnScreen(WidgetTester tester) {
  for (var index = 0; index < 12; index++) {
    final group = tester.getRect(find.byKey(fingerprintGroupKey(index)));
    expect(group.left, greaterThanOrEqualTo(0), reason: 'group ${index + 1}');
    expect(group.right, lessThanOrEqualTo(_width), reason: 'group ${index + 1}');
  }
  // Two to a row, read left to right, top to bottom
  double top(int index) => tester.getTopLeft(find.byKey(fingerprintGroupKey(index))).dy;
  expect(top(1), top(0));
  expect(top(2), greaterThan(top(0)));
}

Future<void> _tap(WidgetTester tester, String key) async {
  final found = find.byKey(ValueKey(key));
  await tester.ensureVisible(found);
  await tester.pumpAndSettle();
  await tester.tap(found);
  await tester.pumpAndSettle();
}

void main() {
  setUpAll(makeAccountOwner);

  testWidgets('every group of a fingerprint that is read out stays on the screen', (tester) async {
    _largeText(tester);
    await pumpOnPage(tester, SingleChildScrollView(child: FingerprintView(fingerprint: Uint8List(64), showQr: false, numbered: true)));

    _expectGroupsOnScreen(tester);
  });

  testWidgets('every group of a fingerprint that is compared stays on the screen', (tester) async {
    _largeText(tester);
    await pumpOnPage(
      tester,
      SingleChildScrollView(
        child: FingerprintCheckFields(digits: List.filled(12, '00000').join(' '), onChecked: (_) {}),
      ),
    );

    _expectGroupsOnScreen(tester);
  });

  testWidgets('what must be read after a sign-in, and the offer after it, scroll', (tester) async {
    _largeText(tester);
    final kit = SyncSheetKit();
    await openAccountPage(
      tester,
      AccountRoutes()..on('GET /config', configJson()),
      (context) => showKlavidorAfterSignIn(
        context,
        mustRead: List.filled(12, t('klavidor.passkeyNotice.newSecretKeyUnconfirmed')).join(' '),
        replaceVaultKey: true,
        vaultOpen: () => kit.vault.stillOpen(kit.session),
      ),
      kit: kit,
    );

    await _tap(tester, 'klavidor-notice-ok');
    await _tap(tester, 'klavidor-replace-later');

    expect(find.byKey(const ValueKey('klavidor-replace-later')), findsNothing);
  });

  testWidgets('the buttons of a passkey being renamed wrap', (tester) async {
    _largeText(tester);
    final routes = AccountRoutes()
      ..on('GET /account/passkeys', (_) {
        return {
          'passkeys': [
            {'id': 'pk-1', 'name': 'The security key on my other keyring', 'prf': true},
          ],
        };
      });
    await openAccountWidget(tester, routes, () => const KlavidorPasskeysSheet());

    await _tap(tester, 'passkey-rename-pk-1');

    expect(find.byKey(const ValueKey('passkey-rename-save')), findsOneWidget);
  });

  testWidgets('the buttons that remove the Secret Key wrap', (tester) async {
    _largeText(tester);
    final server = Uri.parse('https://kem.example.com');
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => const KlavidorSecretKeySheet(
        profile: KmProfile(userId: accountUserId, email: accountEmail, secretKeyVersion: 1),
      ),
      before: (kit) =>
          VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session)).saveSecretKey(server, accountUserId, KmSecretKey.generate()),
    );

    await _tap(tester, 'secret-key-remove');

    expect(find.byKey(const ValueKey('secret-key-remove-confirm')), findsOneWidget);
  });
}
