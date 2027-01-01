import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/app/call_verify_host.dart';
import 'package:klavidor/features/export/qr_items.dart';
import 'package:klavidor/features/export/space_export.dart';
import 'package:klavidor/features/spaces/hidden_passwords.dart';
import 'package:klavidor/models/safe_code.dart';
import 'package:klavidor/models/secure_note.dart';
import 'package:klavidor/platform/call_verify.dart';
import 'package:klavidor/vault/vault_registry.dart';

import '../helpers/app_harness.dart';

typedef Json = Map<String, Object?>;

class _FixedHiddenPasswords extends HiddenPasswordsNotifier {
  _FixedHiddenPasswords(this._value);

  final HiddenPasswords _value;

  @override
  HiddenPasswords build() => _value;
}

SafeCode safeCode(String id, {String name = 'Family', String? spaceId, int period = 300}) => SafeCode(
  id: id,
  name: name,
  secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
  period: period,
  wordlist: 'eff_en',
  addedAt: 1,
  spaceId: spaceId,
);

List<Object?> entryIds(Json? doc) => [for (final e in doc!['entries']! as List<Object?>) (e! as Json)['id']];

void main() {
  late TestApp app;

  Future<void> setUpApp(
    WidgetTester tester, {
    String prefs = '{"callVerify":true}',
    List<SafeCode>? codes,
    List<dynamic> extraOverrides = const [],
  }) async {
    app = TestApp();
    final session = await app.createVault('pw');
    await app.vaultStore.saveSafeCodes(codes ?? [safeCode('sc1', name: 'Family')], session);
    app.store.setItem('backmycodes_prefs', prefs);
    await app.pump(tester, overrides: extraOverrides.cast());
  }

  testWidgets('writes opted-in vault Safe Codes on unlock and does nothing while locked', (tester) async {
    await setUpApp(tester);
    expect(app.callVerify.calls, isEmpty, reason: 'nothing while locked');

    await app.unlock(tester, 'pw');

    expect(app.callVerify.calls, ['write $mainVault instant=false']);
    expect(app.callVerify.activeVaultId, mainVault);
    expect(entryIds(app.callVerify.activeCopy), ['sc1']);
    expect(entryIds(app.callVerify.activeIndex), ['sc1']);
    expect(((app.callVerify.activeIndex!['entries']! as List).first as Json).containsKey('key'), isFalse);
  });

  testWidgets('tells the widgets the language chosen in the app, without waiting for an unlock', (tester) async {
    await setUpApp(tester);
    expect(app.callVerify.language, 'en');

    app.store.setItem(keyLocale, 'fr');
    await tester.pumpAndSettle();
    expect(app.callVerify.language, 'fr');
    expect(app.callVerify.calls, isEmpty, reason: 'the copy of the Safe Codes is not written for it');
  });

  testWidgets('short-circuits on unrelated vault edits and updates on Safe Code changes', (tester) async {
    await setUpApp(tester);
    await app.unlock(tester, 'pw');
    app.callVerify.calls.clear();

    await app.controller.addNote(const SecureNote(id: 'n1', title: 'Grocery list', addedAt: 2));
    await tester.pumpAndSettle();
    expect(app.callVerify.calls, isEmpty, reason: 'unrelated items must not rewrite call_verify.copy');

    await app.controller.addSafeCode(safeCode('sc2', name: 'Mom'));
    await tester.pumpAndSettle();
    expect(app.callVerify.calls, ['write $mainVault instant=false']);
    expect(entryIds(app.callVerify.activeCopy), ['sc1', 'sc2']);

    await app.controller.deleteSafeCode(app.state.safeCodes.firstWhere((c) => c.id == 'sc1'));
    await tester.pumpAndSettle();
    expect(entryIds(app.callVerify.activeCopy), ['sc2']);
  });

  testWidgets('tries a failed widget write once more, a little later, and then leaves it', (tester) async {
    await setUpApp(tester);
    await app.unlock(tester, 'pw');
    app.callVerify.calls.clear();

    app.callVerify.failingWrites = 1;
    await app.controller.addSafeCode(safeCode('sc2', name: 'Mom'));
    await tester.pumpAndSettle();
    expect(app.callVerify.calls, ['write $mainVault instant=false']);
    expect(entryIds(app.callVerify.activeCopy), ['sc1']);

    await tester.pump(callVerifyRetryDelay);
    await tester.pumpAndSettle();
    expect(app.callVerify.calls, hasLength(2));
    expect(entryIds(app.callVerify.activeCopy), ['sc1', 'sc2']);

    app.callVerify.calls.clear();
    app.callVerify.failingWrites = 9;
    await app.controller.addSafeCode(safeCode('sc3', name: 'Dad'));
    await tester.pumpAndSettle();
    await tester.pump(callVerifyRetryDelay);
    await tester.pumpAndSettle();
    await tester.pump(callVerifyRetryDelay * 3);
    await tester.pumpAndSettle();
    expect(app.callVerify.calls, hasLength(2));
  });

  testWidgets('removes copy when opted out and re-writes when opted back in', (tester) async {
    await setUpApp(tester);
    await app.unlock(tester, 'pw');
    expect(app.callVerify.activeVaultId, mainVault);

    app.store.setItem('backmycodes_prefs', '{"callVerify":false}');
    await tester.pumpAndSettle();
    expect(app.callVerify.calls.last, 'remove $mainVault');
    expect(app.callVerify.activeVaultId, isNull);

    app.store.setItem('backmycodes_prefs', '{"callVerify":true,"callVerifyInstant":true}');
    await tester.pumpAndSettle();
    expect(app.callVerify.calls.last, 'write $mainVault instant=true');
    expect(app.callVerify.activeInstantReveal, isTrue);
  });

  testWidgets('strictly excludes hidden vaults even if callVerify pref was set', (tester) async {
    await setUpApp(tester, prefs: '{}');
    final hidden = await app.vaultStore.createVault('Secret', 'pw2', listed: false);
    app.store.setItem(app.vaults.vaultKey('backmycodes_prefs', hidden), '{"callVerify":true}');
    app = await app.restart(tester);

    await app.unlock(tester, 'pw2');

    expect(app.state.vault.id, hidden);
    expect(app.callVerify.activeVaultId, isNull);
    expect(app.callVerify.calls, ['remove $hidden']);
  });

  testWidgets('unlocking a non-opted-in second vault does not wipe the first vault’s copy', (tester) async {
    await setUpApp(tester);
    final second = await app.vaultStore.createVault('Work', 'pw2', listed: true);
    await app.unlock(tester, 'pw');
    expect(app.callVerify.activeVaultId, mainVault);

    app = await app.restart(tester);
    await app.controller.open(await app.vaultStore.unlockAnyVault('pw2', second));
    await tester.pumpAndSettle();

    expect(app.state.vault.id, second);
    expect(app.callVerify.calls.last, 'remove $second');
    expect(app.callVerify.activeVaultId, mainVault, reason: 'vault A copy stays intact');
  });

  testWidgets('excludes Safe Codes in noExport spaces and spaces with hidden secrets', (tester) async {
    final codes = [
      safeCode('local', name: 'Personal'),
      safeCode('blocked', name: 'Corp Blocked', spaceId: 'sp-blocked'),
      safeCode('hidden', name: 'Corp Hidden', spaceId: 'sp-hidden'),
      safeCode('allowed', name: 'Family Space', spaceId: 'sp-ok'),
    ];
    await setUpApp(
      tester,
      codes: codes,
      extraOverrides: [
        spaceExportRuleProvider.overrideWithValue(
          SpaceExportRule(
            blocked: const {'sp-blocked'},
            known: const {'sp-blocked', 'sp-hidden', 'sp-ok'},
            isServerSpace: (id) => id != 'sp-ok',
          ),
        ),
        // sp-ok and sp-blocked are not hidden by HiddenPasswords; sp-hidden fails closed (not in webDavSpaces or verified chains).
        hiddenPasswordsProvider.overrideWith(() => _FixedHiddenPasswords(const HiddenPasswords({}, {'sp-ok', 'sp-blocked'}))),
      ],
    );
    await app.unlock(tester, 'pw');

    expect(entryIds(app.callVerify.activeCopy), unorderedEquals(['local', 'allowed']));
    expect(entryIds(app.callVerify.activeIndex), unorderedEquals(['local', 'allowed']));
  });

  testWidgets('drains persistent pending Call Verify removal markers on launch even while locked', (tester) async {
    app = TestApp();
    await app.createVault('pw');
    app.callVerify.activeVaultId = mainVault;
    markCallVerifyRemoval(app.store, mainVault);

    await app.pump(tester);

    expect(app.callVerify.calls, contains('remove $mainVault'));
    expect(app.callVerify.activeVaultId, isNull);
    expect(pendingCallVerifyRemovals(app.store), isEmpty);
  });

  testWidgets('excludes hidden-secret Safe Codes from QR transfers and blocks leaving restricted spaces or rotating', (tester) async {
    final codes = [
      safeCode('local', name: 'Personal'),
      safeCode('noexp', name: 'NoExport', spaceId: 'sp-noexp'),
      safeCode('hidden', name: 'Hidden', spaceId: 'sp-hidden'),
    ];
    final rule = SpaceExportRule(blocked: const {'sp-noexp'}, known: const {'sp-noexp', 'sp-hidden'}, isServerSpace: (_) => true);
    const hidden = HiddenPasswords({}, {'sp-noexp'});
    await setUpApp(
      tester,
      codes: codes,
      extraOverrides: [
        spaceExportRuleProvider.overrideWithValue(rule),
        hiddenPasswordsProvider.overrideWith(() => _FixedHiddenPasswords(hidden)),
      ],
    );
    await app.unlock(tester, 'pw');

    // QR transfer filtering excludes both noExport and hidesSecrets Safe Codes.
    final exportable = ExportableVault.of(app.state, rule);
    final qr = qrItemsOf(exportable, app.state.contacts, hidden);
    expect(qr.safeCodes.map((c) => c.id), ['local']);
    expect(QrItemKind.safeCodes.countIn(exportable, hidden, app.state.contacts), 1);

    // Moving a Safe Code out of a noExport space to Just me is refused.
    final noExp = app.state.safeCodes.firstWhere((c) => c.id == 'noexp');
    final moved = await app.controller.updateSafeCode(noExp.copyWith(spaceId: null), from: noExp);
    expect(moved, isFalse);
    expect(app.state.safeCodes.firstWhere((c) => c.id == 'noexp').spaceId, 'sp-noexp');

    // Rotating a Safe Code under hidesSecrets is refused.
    final hid = app.state.safeCodes.firstWhere((c) => c.id == 'hidden');
    final rotated = await app.controller.rotateSafeCode(hid, 'MFRGGZDFMZTWQ2LKNNWG23QAAAAAAAAA');
    expect(rotated, isFalse);
  });

  testWidgets('PendingCallVerifyCode expires after 60-second TTL', (tester) async {
    var clock = DateTime.utc(2026, 12, 27, 12, 0, 0);
    app = TestApp(now: () => clock);
    await app.createVault('pw');
    await app.pump(tester);

    app.callVerify.sendLaunchCodeId('sc1');
    await tester.pump();
    clock = clock.add(const Duration(seconds: 61));

    expect(app.container.read(pendingCallVerifyCodeProvider.notifier).take(), isNull);
  });

  testWidgets('removeCallVerifyVaultReliably keeps revision bump safe after container disposal and isolates onDone errors', (tester) async {
    await setUpApp(tester);
    await app.unlock(tester, 'pw');
    final revision = app.container.read(callVerifySyncRevisionProvider.notifier);

    // onDone throwing must not be misreported as native removal failure.
    await expectLater(
      removeCallVerifyVaultReliably(app.callVerify, app.store, mainVault, onDone: () => throw StateError('disposed')),
      throwsStateError,
    );
    expect(pendingCallVerifyRemovals(app.store), isEmpty);

    // Capturing the notifier before async completion remains safe even if bumped after disposal.
    final ok = await removeCallVerifyVaultReliably(app.callVerify, app.store, mainVault, onDone: revision.bump);
    expect(ok, isTrue);
    expect(app.container.read(callVerifySyncRevisionProvider), greaterThan(0));
  });
}
