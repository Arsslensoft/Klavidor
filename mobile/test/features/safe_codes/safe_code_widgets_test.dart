import 'dart:async';

import 'package:flutter/rendering.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/export/space_export.dart';
import 'package:klavidor/features/generator/word_list.dart';
import 'package:klavidor/features/safe_codes/safe_code_edit_sheet.dart';
import 'package:klavidor/features/safe_codes/safe_code_otp.dart';
import 'package:klavidor/features/safe_codes/safe_code_sheet.dart';
import 'package:klavidor/features/settings/prefs.dart';
import 'package:klavidor/models/safe_code.dart';
import 'package:klavidor/router.dart';
import 'package:klavidor/ui/ui.dart';
import 'package:klavidor/vault/vault_registry.dart';
import 'package:material_ui/material_ui.dart';

import '../../fakes/fake_call_verify.dart';
import '../../helpers/app_harness.dart';
import '../../helpers/test_app.dart';

const _rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // "12345678901234567890"

SafeCode _code({String id = 'sc1', String name = 'Family', int period = 300, String? spaceId, String secret = _rfcSecret}) =>
    SafeCode(id: id, name: name, secret: secret, period: period, wordlist: 'eff_en', addedAt: 1, spaceId: spaceId);

void main() {
  group('SafeCodeSheet', () {
    testWidgets('shows live 6-digit code and rollover previous hint during first 45s of 5-min window', (tester) async {
      tester.view.physicalSize = const Size(800, 2400);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);

      // T = 310s => 10s into second 300s window (< 45s grace).
      final app = TestApp(now: () => DateTime.fromMillisecondsSinceEpoch(310 * 1000, isUtc: true));
      final session = await app.createVault('pw');
      final code = _code();
      await app.vaultStore.saveSafeCodes([code], session);
      await app.pump(tester);
      await app.unlock(tester, 'pw');

      final context = tester.element(find.byType(Navigator).first);
      unawaited(showSafeCodeSheet(context, code));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));

      final expected = safeCodeSnapshotAt(code, 310, const []);
      expect(find.text(expected.formattedDigits), findsOneWidget);
      expect(find.textContaining(expected.formattedPreviousDigits!), findsOneWidget);

      // Close sheet so internal 1s ticker disposes cleanly before test ends.
      Navigator.of(context).pop();
      await tester.pumpAndSettle();
    });

    testWidgets('hides rollover previous hint after 45s in 5-min window', (tester) async {
      tester.view.physicalSize = const Size(800, 2400);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);

      // T = 360s => 60s into second 300s window (>= 45s).
      final app = TestApp(now: () => DateTime.fromMillisecondsSinceEpoch(360 * 1000, isUtc: true));
      final session = await app.createVault('pw');
      final code = _code();
      await app.vaultStore.saveSafeCodes([code], session);
      await app.pump(tester);
      await app.unlock(tester, 'pw');

      final context = tester.element(find.byType(Navigator).first);
      unawaited(showSafeCodeSheet(context, code));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));

      final expected = safeCodeSnapshotAt(code, 360, const []);
      expect(expected.previousDigits, isNull);
      expect(find.text(expected.formattedDigits), findsOneWidget);
      expect(find.textContaining('Just changed'), findsNothing);

      Navigator.of(context).pop();
      await tester.pumpAndSettle();
    });

    testWidgets('keeps the mode and the countdown apart, and the words on one line, at a larger text size', (tester) async {
      tester.view.physicalSize = const Size(360, 1600);
      tester.view.devicePixelRatio = 1;
      tester.platformDispatcher.textScaleFactorTestValue = 1.3;
      addTearDown(tester.view.reset);
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);

      final app = TestApp(now: () => DateTime.fromMillisecondsSinceEpoch(361 * 1000, isUtc: true));
      final session = await app.createVault('pw');
      final code = _code(period: 30);
      await app.vaultStore.saveSafeCodes([code], session);
      await app.pump(
        tester,
        overrides: [
          wordListProvider.overrideWith((ref) async => ['unquestionable', 'straightforward', 'extraordinarily', 'embarrassment']),
        ],
      );
      await app.unlock(tester, 'pw');

      final context = tester.element(find.byType(Navigator).first);
      unawaited(showSafeCodeSheet(context, code));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 600));

      final mode = tester.getRect(find.text(t('safeCodes.mode.compat')));
      final renews = tester.getRect(find.textContaining(RegExp('^${t('safeCodes.renewsIn', {'time': ''}).trim()}')));
      expect(mode.right + 8 <= renews.left || mode.bottom <= renews.top, isTrue, reason: '$mode $renews');
      final words = safeCodeSnapshotAt(code, 361, const ['unquestionable', 'straightforward', 'extraordinarily', 'embarrassment']);
      final paragraph = tester.renderObject<RenderParagraph>(
        find.descendant(of: find.text(words.formattedWords!), matching: find.byType(RichText)),
      );
      expect(paragraph.size.height, lessThan(paragraph.text.style!.fontSize! * 1.3 * 2));

      Navigator.of(context).pop();
      await tester.pumpAndSettle();
    });

    testWidgets('hides Share QR action when space forbids export', (tester) async {
      tester.view.physicalSize = const Size(800, 2400);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);

      final app = TestApp(now: () => DateTime.fromMillisecondsSinceEpoch(360 * 1000, isUtc: true));
      final session = await app.createVault('pw');
      final code = _code(spaceId: 'sp-noexport');
      await app.vaultStore.saveSafeCodes([code], session);
      await app.pump(
        tester,
        overrides: [
          spaceExportRuleProvider.overrideWithValue(
            SpaceExportRule(blocked: const {'sp-noexport'}, known: const {'sp-noexport'}, isServerSpace: (_) => true),
          ),
        ],
      );
      await app.unlock(tester, 'pw');

      final context = tester.element(find.byType(Navigator).first);
      unawaited(showSafeCodeSheet(context, code));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));

      expect(find.text(t('safeCodes.share')), findsNothing);
      expect(find.text(t('safeCodes.share.blocked')), findsOneWidget);

      Navigator.of(context).pop();
      await tester.pumpAndSettle();
    });
  });

  group('SafeCodeEditSheet', () {
    testWidgets('imported QR requires live match confirmation and refuses invalid secret', (tester) async {
      tester.view.physicalSize = const Size(800, 2400);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);

      final app = TestApp();
      await app.createVault('pw');
      await app.pump(tester);
      await app.unlock(tester, 'pw');

      final context = tester.element(find.byType(Navigator).first);
      // 1. Invalid imported secret is refused.
      unawaited(showSafeCodeEditSheet(context, imported: _code(secret: 'NOT-VALID-BASE32!!!')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));

      expect(find.text(t('safeCodes.import.invalidSecret')), findsOneWidget);
      final invalidSave = tester.widget<FilledButton>(find.widgetWithText(FilledButton, t('safeCodes.import.save')));
      expect(invalidSave.onPressed, isNull);
      Navigator.of(context).pop();
      await tester.pumpAndSettle();

      // 2. Valid imported secret requires ticking match confirmation checkbox.
      unawaited(showSafeCodeEditSheet(context, imported: _code()));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));

      final beforeCheck = tester.widget<FilledButton>(find.widgetWithText(FilledButton, t('safeCodes.import.save')));
      expect(beforeCheck.onPressed, isNull);

      await tester.tap(find.byType(Checkbox));
      await tester.pump();

      final afterCheck = tester.widget<FilledButton>(find.widgetWithText(FilledButton, t('safeCodes.import.save')));
      expect(afterCheck.onPressed, isNotNull);

      Navigator.of(context).pop();
      await tester.pumpAndSettle();
    });

    const otherSecret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

    /// The import sheet for [imported] over a vault that holds [held].
    Future<TestApp> importing(WidgetTester tester, SafeCode held, SafeCode imported, {SafeCode? also}) async {
      tester.view.physicalSize = const Size(800, 2400);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final app = TestApp();
      final session = await app.createVault('pw');
      await app.vaultStore.saveSafeCodes([held, ?also], session);
      await app.pump(tester);
      await app.unlock(tester, 'pw');
      unawaited(showSafeCodeEditSheet(tester.element(find.byType(Navigator).first), imported: imported));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));
      return app;
    }

    testWidgets('a scanned code the vault holds already is not saved a second time', (tester) async {
      final app = await importing(tester, _code(name: 'Mum'), _code(id: '', name: 'Family'));

      expect(find.text(t('safeCodes.import.held', {'name': 'Mum'})), findsOneWidget);
      expect(find.text(t('safeCodes.import.save')), findsNothing);

      await tester.tap(find.text(t('safeCodes.import.openHeld')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 600));
      expect(find.byType(SafeCodeSheet), findsOneWidget);
      expect(app.state.safeCodes, hasLength(1));

      Navigator.of(tester.element(find.byType(SafeCodeSheet))).pop();
      await tester.pumpAndSettle();
    });

    testWidgets('a scanned code with the name of one here can replace its secret', (tester) async {
      final app = await importing(
        tester,
        _code().copyWith(note: 'Mum and Dad'),
        _code(id: '', name: 'family', secret: otherSecret, period: 30),
      );
      expect(find.text(t('safeCodes.import.namesake', {'name': 'Family'})), findsOneWidget);
      final replace = find.widgetWithText(FilledButton, t('safeCodes.import.replace', {'name': 'Family'}));
      expect(tester.widget<FilledButton>(replace).onPressed, isNull, reason: 'both screens are compared first');

      await tester.tap(find.byType(Checkbox));
      await tester.pump();
      await tester.tap(replace);
      await tester.pumpAndSettle();

      final code = app.state.safeCodes.single;
      expect((code.id, code.secret, code.period, code.name, code.note), ('sc1', otherSecret, 30, 'Family', 'Mum and Dad'));
      expect(code.rotatedAt, isNotNull);
    });

    testWidgets('a scanned code with the name of one here can be kept beside it', (tester) async {
      final app = await importing(tester, _code(), _code(id: '', secret: otherSecret));
      await tester.tap(find.byType(Checkbox));
      await tester.pump();
      await tester.tap(find.text(t('safeCodes.import.keepBoth')));
      await tester.pumpAndSettle();
      expect({for (final code in app.state.safeCodes) code.secret}, {_rfcSecret, otherSecret});
    });

    testWidgets('a scanned code that now changes at another pace can replace the one held', (tester) async {
      final app = await importing(tester, _code(name: 'Mum'), _code(id: '', name: 'Family', period: 30));
      expect(find.text(t('safeCodes.import.held', {'name': 'Mum'})), findsNothing);
      expect(find.text(t('safeCodes.import.changed', {'name': 'Mum'})), findsOneWidget);

      await tester.tap(find.byType(Checkbox));
      await tester.pump();
      await tester.tap(find.widgetWithText(FilledButton, t('safeCodes.import.replace', {'name': 'Mum'})));
      await tester.pumpAndSettle();
      expect((app.state.safeCodes.single.id, app.state.safeCodes.single.period, app.state.safeCodes.single.name), ('sc1', 30, 'Mum'));
    });

    testWidgets('no code is replaced when two here have the scanned name', (tester) async {
      await importing(
        tester,
        _code(),
        _code(id: '', secret: otherSecret),
        also: _code(id: 'sc2', secret: 'MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK'),
      );
      expect(find.text(t('safeCodes.import.replace', {'name': 'Family'})), findsNothing);
      expect(find.text(t('safeCodes.import.save')), findsOneWidget);
      Navigator.of(tester.element(find.byType(SafeCodeEditSheet))).pop();
      await tester.pumpAndSettle();
    });

    testWidgets('replacing asks before it drops what was typed in the form', (tester) async {
      final app = await importing(tester, _code(), _code(id: '', secret: otherSecret));
      await tester.enterText(find.widgetWithText(TextField, t('safeCodes.field.note')), 'Typed here');
      await tester.tap(find.byType(Checkbox));
      await tester.pump();
      final replace = find.widgetWithText(FilledButton, t('safeCodes.import.replace', {'name': 'Family'}));
      await tester.tap(replace);
      await tester.pump(const Duration(milliseconds: 500));
      expect(find.text(t('app.unsaved.title')), findsOneWidget);
      await tester.tap(find.text(t('app.unsaved.keep')));
      await tester.pump(const Duration(milliseconds: 500));
      expect(app.state.safeCodes.single.secret, _rfcSecret);

      await tester.tap(replace);
      await tester.pump(const Duration(milliseconds: 500));
      await tester.tap(find.text(t('app.unsaved.discard')));
      await tester.pumpAndSettle();
      expect(app.state.safeCodes.single.secret, otherSecret);
      expect(find.byType(SafeCodeEditSheet), findsNothing);
    });

    testWidgets('a shared space’s code of the same name is never replaced from a scan', (tester) async {
      await importing(tester, _code(spaceId: 'sp1'), _code(id: '', secret: otherSecret));
      expect(find.text(t('safeCodes.import.namesake', {'name': 'Family'})), findsNothing);
      expect(find.text(t('safeCodes.import.save')), findsOneWidget);
      Navigator.of(tester.element(find.byType(SafeCodeEditSheet))).pop();
      await tester.pumpAndSettle();
    });

    testWidgets('edit mode disables Save until a field actually changes', (tester) async {
      tester.view.physicalSize = const Size(800, 2400);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);

      final app = TestApp();
      final session = await app.createVault('pw');
      final code = _code();
      await app.vaultStore.saveSafeCodes([code], session);
      await app.pump(tester);
      await app.unlock(tester, 'pw');

      final context = tester.element(find.byType(Navigator).first);
      unawaited(showSafeCodeEditSheet(context, safeCode: code));
      await tester.pumpAndSettle();

      final initialSave = tester.widget<FilledButton>(find.widgetWithText(FilledButton, t('safeCodes.save')));
      expect(initialSave.onPressed, isNull);

      final nameField = find.descendant(of: find.byType(SafeCodeEditSheet), matching: find.byType(TextField)).first;
      await tester.enterText(nameField, 'Family Updated');
      await tester.pump();

      final dirtySave = tester.widget<FilledButton>(find.widgetWithText(FilledButton, t('safeCodes.save')));
      expect(dirtySave.onPressed, isNotNull);

      await tester.tap(find.widgetWithText(FilledButton, t('safeCodes.save')));
      await tester.pumpAndSettle();

      expect(app.state.safeCodes.single.name, 'Family Updated');
    });

    testWidgets('keeps a period of neither mode until the compatibility switch is flipped', (tester) async {
      tester.view.physicalSize = const Size(800, 2400);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);

      final app = TestApp();
      final session = await app.createVault('pw');
      await app.vaultStore.saveSafeCodes([_code(period: 60)], session);
      await app.pump(tester);
      await app.unlock(tester, 'pw');

      final context = tester.element(find.byType(Navigator).first);
      Future<void> edit({required String name, int flips = 0}) async {
        unawaited(showSafeCodeEditSheet(context, safeCode: app.state.safeCodes.single));
        await tester.pumpAndSettle();
        final sheet = find.byType(SafeCodeEditSheet);
        await tester.enterText(find.descendant(of: sheet, matching: find.byType(TextField)).first, name);
        await tester.pump();
        for (var i = 0; i < flips; i++) {
          await tester.tap(find.descendant(of: sheet, matching: find.byType(Switch)).first);
          await tester.pump();
        }
        await tester.tap(find.widgetWithText(FilledButton, t('safeCodes.save')));
        await tester.pumpAndSettle();
      }

      await edit(name: 'Renamed');
      expect(app.state.safeCodes.single.name, 'Renamed');
      expect(app.state.safeCodes.single.period, 60);

      await edit(name: 'Flipped back', flips: 2);
      expect(app.state.safeCodes.single.period, 60);

      await edit(name: 'Compatible', flips: 1);
      expect(app.state.safeCodes.single.period, 30);
      await tester.pump(const Duration(seconds: 10));
    });
  });

  group('CallVerifySettingsSheet', () {
    Future<TestApp> openSettings(
      WidgetTester tester, {
      required FakeCallVerify callVerify,
      bool hidden = false,
      bool secondVaultEnabled = false,
    }) async {
      tester.view.physicalSize = const Size(800, 3000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);

      final app = TestApp(callVerify: callVerify);
      await tester.runAsync(() async {
        final session = await app.createVault('pw');
        await app.vaultStore.saveSafeCodes([_code()], session);
        if (hidden) app.vaults.setListed(mainVault, false);
        if (secondVaultEnabled) {
          final v2 = await app.vaultStore.createVault('Other', 'pw2', listed: true);
          app.store.setItem(app.vaults.vaultKey(prefsKey, v2), '{"callVerify":true,"callVerifyInstant":true}');
          callVerify.activeVaultId = v2;
        }
      });
      await app.pump(tester);
      await app.unlock(tester, 'pw');
      app.container.read(routerProvider).go('/settings');
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(GroupRow, t('settings.callVerify')));
      await tester.pumpAndSettle();
      return app;
    }

    testWidgets('blocks hidden vaults', (tester) async {
      await openSettings(tester, callVerify: FakeCallVerify(), hidden: true);
      expect(find.text(t('callVerify.hiddenBlocked')), findsOneWidget);
      expect(find.text(t('callVerify.enable')), findsNothing);
    });

    testWidgets('shows PIN fallback notice when biometrics absent but device lock present', (tester) async {
      await openSettings(tester, callVerify: FakeCallVerify(biometrics: false, deviceCredential: true));
      expect(find.text(t('callVerify.pinFallback')), findsOneWidget);
      expect(find.text(t('callVerify.noDeviceLock')), findsNothing);
    });

    testWidgets('says on iPhone that a tap opens the app, with no reveal sheet to unlock', (tester) async {
      await openSettings(tester, callVerify: FakeCallVerify(biometrics: false, deviceCredential: true));
      expect(find.text(t('callVerify.intro.ios')), findsOneWidget);
      await tester.tap(find.descendant(of: find.widgetWithText(GroupRow, t('callVerify.enable')), matching: find.byType(Switch)));
      await tester.pumpAndSettle();
      expect(find.text(t('callVerify.securityBiometric.ios')), findsOneWidget);
      expect(find.text(t('callVerify.securityBiometric')), findsNothing);
      expect(find.text(t('callVerify.pinFallback')), findsNothing);
    }, variant: TargetPlatformVariant.only(TargetPlatform.iOS));

    testWidgets('warns when device has no screen lock at all', (tester) async {
      await openSettings(tester, callVerify: FakeCallVerify(biometrics: false, deviceCredential: false));
      expect(find.text(t('callVerify.noDeviceLock')), findsOneWidget);
    });

    testWidgets('enabling clears callVerify on other vaults so two vaults never ping-pong', (tester) async {
      final fake = FakeCallVerify();
      final app = await openSettings(tester, callVerify: fake, secondVaultEnabled: true);
      expect(find.text(t('callVerify.replacesOtherVault')), findsOneWidget);

      final enableSwitch = find.descendant(of: find.widgetWithText(GroupRow, t('callVerify.enable')), matching: find.byType(Switch));
      await tester.tap(enableSwitch);
      await tester.pumpAndSettle();

      expect(Prefs.parse(app.store.getItem(prefsKey)).callVerify, isTrue);
      for (final id in app.vaults.allVaultIds()) {
        if (id == mainVault) continue;
        final other = Prefs.parse(app.store.getItem(app.vaults.vaultKey(prefsKey, id)));
        expect(other.callVerify, isFalse);
        expect(other.callVerifyInstant, isFalse);
      }
    });
  });
}
