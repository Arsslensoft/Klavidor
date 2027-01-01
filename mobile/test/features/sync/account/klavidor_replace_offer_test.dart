// The offers to replace the vault key after an old passkey copy of it opened the vault: right after the sign-in, never over a
// lock screen, and quietly for as long as the replacement is owed.
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/account/account_rotation.dart';
import 'package:klavidor/features/sync/account/klavidor_replace_note.dart';
import 'package:klavidor/features/sync/account/klavidor_replace_offer.dart';
import 'package:klavidor/features/sync/klavidor/km_host.dart' show KmVaultValues;
import 'package:klavidor/features/sync/klavidor/km_rotation.dart' show KmRotationPending;
import 'package:klavidor/features/sync/klavidor/km_session.dart' show keyKlavidorAccount;
import 'package:klavidor/features/sync/klavidor_host_factory.dart' show VaultKmValues;
import 'package:klavidor/features/sync/klavidor_setup.dart' show KlavidorSetup;
import 'package:klavidor/features/sync/sync_store.dart' show klavidorHostProvider;
import 'package:material_ui/material_ui.dart' show Navigator, ValueKey;

import '../../../helpers/test_app.dart';
import '../sync_screen_kit.dart';
import 'account_kit.dart';

Future<void> _tap(WidgetTester tester, String key) async {
  await tester.tap(find.byKey(ValueKey(key)));
  await tester.pumpAndSettle();
}

/// What follows a sign-in with an old passkey copy, with something that must be read first, on a server whose `/config` is
/// [config]; null for one that doesn't answer it.
Future<SyncSheetKit> _afterSignIn(WidgetTester tester, {Map<String, Object?>? config}) async {
  final kit = SyncSheetKit();
  final routes = AccountRoutes();
  if (config != null) routes.on('GET /config', config);
  await openAccountPage(
    tester,
    routes,
    (context) =>
        showKlavidorAfterSignIn(context, mustRead: 'Read this', replaceVaultKey: true, vaultOpen: () => kit.vault.stillOpen(kit.session)),
    kit: kit,
  );
  return kit;
}

/// Writes down that the signed-in account owes a replacement made at version [noted], with the account in the open vault,
/// where the app keeps it and the notice reads it.
Future<void> _owe(SyncSheetKit kit, {required int noted}) async {
  final vault = VaultKmValues(kit.vaultStore, kit.session);
  await vault.save(keyKlavidorAccount, (await kit.container.read(klavidorHostProvider)!.values.load(keyKlavidorAccount))!);
  await kmNoteReplaceKey(vault, accountUserId, noted);
}

class _Unfinished extends KlavidorRotations {
  const _Unfinished(this.run);

  final KmRotationPending run;

  @override
  Future<KmRotationPending?> pending(KmVaultValues values) async => run;
}

void main() {
  setUpAll(makeAccountOwner);

  testWidgets('the offer comes after what must be read, and makes a new Secret Key', (tester) async {
    await _afterSignIn(tester, config: configJson());
    expect(find.byKey(const ValueKey('klavidor-replace-now')), findsNothing);

    await _tap(tester, 'klavidor-notice-ok');
    await _tap(tester, 'klavidor-replace-now');

    expect(tester.widget<KlavidorRotationSheet>(find.byType(KlavidorRotationSheet)).newSecretKeyRequired, isTrue);
  });

  testWidgets('a server that has to be updated first is said to be, and no replacement is offered', (tester) async {
    // It takes a new vault key, but not yet a passkey's new copy of one
    await _afterSignIn(tester, config: configJson(const ['rotation-2', 'secret-key']));

    await _tap(tester, 'klavidor-notice-ok');

    expect(find.text(t('klavidor.replaceVaultKey.serverFirst')), findsOneWidget);
    expect(find.byKey(const ValueKey('klavidor-replace-now')), findsNothing);
    await _tap(tester, 'klavidor-replace-server-ok');
    expect(find.byType(KlavidorRotationSheet), findsNothing);
  });

  testWidgets('a server that can’t be asked gets no offer, and nothing is said of it', (tester) async {
    await _afterSignIn(tester);

    await _tap(tester, 'klavidor-notice-ok');

    expect(find.byKey(const ValueKey('klavidor-replace-now')), findsNothing);
    expect(find.byKey(const ValueKey('klavidor-replace-server-ok')), findsNothing);
  });

  testWidgets('what is owed is kept while the server has to be updated, and offered once it is', (tester) async {
    final routes = AccountRoutes()..on('GET /config', configJson(const []));
    final kit = await openAccountWidget(tester, routes, () => const KlavidorReplaceOwed(), before: (kit) => _owe(kit, noted: 1));

    expect(find.text(t('klavidor.replaceVaultKey.serverFirst')), findsOneWidget);
    expect(find.byKey(const ValueKey('klavidor-replace-owed')), findsNothing);
    expect(await kmReplaceKeyOwed(VaultKmValues(kit.vaultStore, kit.session)), isTrue);

    routes.on('GET /config', configJson());
    Navigator.of(tester.element(find.byType(KlavidorReplaceOwed))).pop();
    await tester.pumpAndSettle();
    await kit.open(tester);

    expect(find.text(t('klavidor.replaceVaultKey.owed')), findsOneWidget);
    expect(find.byKey(const ValueKey('klavidor-replace-owed')), findsOneWidget);
  });

  testWidgets('the sign-in page says to keep both sheets and kits while a replacement may not be over', (tester) async {
    final KmRotationPending unfinished = (fromVersion: 1, toVersion: 2, createdAt: DateTime(2026), unreadable: false, otherAccount: false);
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => KlavidorSetup(onClose: () {}),
      signedIn: false,
      overrides: [klavidorRotationsProvider.overrideWithValue(_Unfinished(unfinished))],
    );

    expect(find.text(t('klavidor.rotate.signInKeepBoth')), findsOneWidget);
  });

  testWidgets('the sign-in page says nothing of a replacement where none is unfinished', (tester) async {
    await openAccountWidget(tester, AccountRoutes(), () => KlavidorSetup(onClose: () {}), signedIn: false);

    expect(find.text(t('klavidor.rotate.signInKeepBoth')), findsNothing);
  });

  testWidgets('a vault that locked meanwhile is offered nothing over the lock screen', (tester) async {
    final kit = await _afterSignIn(tester, config: configJson());

    kit.vault.lock();
    await tester.pumpAndSettle();
    await _tap(tester, 'klavidor-notice-ok');

    expect(find.byKey(const ValueKey('klavidor-replace-now')), findsNothing);
  });

  testWidgets('a replacement that is owed stays offered', (tester) async {
    await openAccountWidget(tester, AccountRoutes(), () => const KlavidorReplaceOwed(), before: (kit) => _owe(kit, noted: 1));

    expect(find.text(t('klavidor.replaceVaultKey.owed')), findsOneWidget);
    expect(find.byKey(const ValueKey('klavidor-replace-owed')), findsOneWidget);
  });

  testWidgets('the new key version of a finished replacement ends it', (tester) async {
    final kit = await openAccountWidget(
      tester,
      AccountRoutes(),
      () => const KlavidorReplaceOwed(),
      // The phone's account is at version 1: the note was made at the version before
      before: (kit) => _owe(kit, noted: 0),
    );

    expect(find.text(t('klavidor.replaceVaultKey.owed')), findsNothing);
    expect(await kmReplaceKeyOwed(VaultKmValues(kit.vaultStore, kit.session)), isFalse);
  });
}
