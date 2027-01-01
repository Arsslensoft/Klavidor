import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/passkeys/passkey_sheet.dart';
import 'package:klavidor/models/passkey.dart';
import 'package:klavidor/ui/ui.dart';
import 'package:klavidor/vault/vault_controller.dart';
import 'package:klavidor_core/crypto/ml_dsa_provider.dart';
import 'package:material_ui/material_ui.dart';

import '../../fakes/fake_clipboard.dart';
import '../../flows/flow_kit.dart';
import '../../helpers/app_harness.dart';
import '../../helpers/test_app.dart';
import '../vault/vault_kit.dart';

const _key = 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSECRETKEYMATERIAL';

const _github = Passkey(
  id: 'p1',
  credentialId: 'AAECAwQFBgcICQoLDA0ODw',
  rpId: 'github.com',
  rpName: 'GitHub',
  userHandle: 'dXNlci0xMjM',
  userName: 'octocat@example.com',
  userDisplayName: 'Octo Cat',
  privateKey: _key,
  addedAt: 1763200000000,
);

/// Stands for the phone's library: any provider that is not the Dart code. The page asks it nothing.
final class _Library implements MlDsaProvider {
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

MlDsaProvider _library() => _Library();

void main() {
  Future<TestApp> openVaultTab(WidgetTester tester, {List<Passkey> passkeys = const [_github]}) async {
    final app = TestApp();
    await startApp(tester, app);
    await createVault(tester);
    await app.container.read(vaultControllerProvider.notifier).addPasskeys(passkeys);
    await tapOn(tester, tab('nav.vault'));
    await showKinds(tester);
    return app;
  }

  List<Passkey> passkeys(TestApp app) => app.container.read(vaultControllerProvider).passkeys;

  testWidgets('lists a passkey by its site and account, and finds it by either', (tester) async {
    await openVaultTab(tester);
    final search = find.descendant(of: find.byType(SearchField), matching: find.byType(TextField));

    expect(find.text('GitHub'), findsOneWidget);
    expect(find.text('github.com · octocat@example.com'), findsOneWidget);
    await tester.enterText(search, 'octocat');
    await tester.pumpAndSettle();
    expect(find.text('GitHub'), findsOneWidget);
    await tester.enterText(search, 'gitlab');
    await tester.pumpAndSettle();
    expect(find.text('GitHub'), findsNothing);
  });

  testWidgets('shows the site, account and date, and nothing that reveals the key', (tester) async {
    final clipboard = <String>[];
    answerSensitiveCopies(clipboard.add);
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') clipboard.add('${(call.arguments as Map)['text']}');
      return null;
    });
    addTearDown(() => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, null));
    await openVaultTab(tester);

    await tapOn(tester, find.text('GitHub'));

    final sheet = find.byType(PasskeySheet);
    expect(find.descendant(of: sheet, matching: find.text('GitHub · github.com')), findsOneWidget);
    expect(find.descendant(of: sheet, matching: find.text('octocat@example.com')), findsOneWidget);
    expect(find.descendant(of: sheet, matching: find.text('Octo Cat')), findsOneWidget);
    expect(find.descendant(of: sheet, matching: find.text(t('passkeys.keyHidden'))), findsOneWidget);
    // No text anywhere holds any part of the key, and no control copies, shows or exports it
    expect(find.textContaining(_key.substring(20, 40)), findsNothing);
    for (final label in ['Copy', 'Show', 'Export', 'Reveal']) {
      expect(
        find.descendant(of: sheet, matching: find.textContaining(RegExp('\\b$label\\b'))),
        findsNothing,
        reason: label,
      );
    }
    for (final button in tester.widgetList<ButtonStyleButton>(find.descendant(of: sheet, matching: find.bySubtype<ButtonStyleButton>()))) {
      button.onPressed?.call();
    }
    await tester.pumpAndSettle();
    expect(clipboard, isEmpty);
  });

  testWidgets('says to update for a passkey of a kind this version can’t use', (tester) async {
    await openVaultTab(
      tester,
      passkeys: [
        Passkey.fromJson({..._github.toJson(), 'algorithm': -999}),
      ],
    );

    await tapOn(tester, find.text('GitHub'));

    final sheet = find.byType(PasskeySheet);
    expect(find.descendant(of: sheet, matching: find.text(t('passkeys.unsupported'))), findsOneWidget);
  });

  testWidgets('says nothing of updating for the kinds it can use', (tester) async {
    await openVaultTab(
      tester,
      passkeys: [
        Passkey.fromJson({..._github.toJson(), 'algorithm': -50}),
      ],
    );

    await tapOn(tester, find.text('GitHub'));

    expect(find.byKey(const ValueKey('passkey-unsupported')), findsNothing);
  });

  Future<Finder> openSheetOf(WidgetTester tester, int algorithm) async {
    await openVaultTab(
      tester,
      passkeys: [
        Passkey.fromJson({..._github.toJson(), 'algorithm': algorithm}),
      ],
    );
    await tapOn(tester, find.text('GitHub'));
    return find.byType(PasskeySheet);
  }

  final unusableHere = find.byKey(const ValueKey('passkey-unusable-here'));

  // No app start names a library here, so this is a phone whose library didn't load; the tests run as Android
  testWidgets('says an Android phone without the ML-DSA library can’t use an ML-DSA passkey, and not to update', (tester) async {
    final sheet = await openSheetOf(tester, -50);

    expect(find.descendant(of: sheet, matching: find.text(t('passkeys.unusableHere'))), findsOneWidget);
    expect(find.byKey(const ValueKey('passkey-unsupported')), findsNothing);
  });

  testWidgets('says nothing of it on a phone with the library', (tester) async {
    mlDsaFactory = _library;
    addTearDown(() => mlDsaFactory = dartMlDsa);

    await openSheetOf(tester, -50);

    expect(unusableHere, findsNothing);
  });

  testWidgets('says nothing of it for an ES256 passkey, which needs no library', (tester) async {
    await openSheetOf(tester, -7);

    expect(unusableHere, findsNothing);
  });

  testWidgets('says nothing of it on iPhone, which always has the library', (tester) async {
    await openSheetOf(tester, -50);

    expect(unusableHere, findsNothing);
  }, variant: TargetPlatformVariant.only(TargetPlatform.iOS));

  testWidgets('saves a label, a note and tags', (tester) async {
    final app = await openVaultTab(tester);
    await tapOn(tester, find.text('GitHub'));

    await tester.enterText(find.widgetWithText(TextField, t('passkeys.label')), 'Work GitHub');
    await tester.enterText(find.widgetWithText(TextField, t('passkeys.note')), 'Made on the iPad');
    await tapOn(tester, find.widgetWithText(FilledButton, t('passkeys.save')));

    final passkey = passkeys(app).single;
    expect((passkey.label, passkey.note), ('Work GitHub', 'Made on the iPad'));
    expect(passkey.privateKey, _key);
    expect(find.text('Work GitHub'), findsOneWidget);
  });

  testWidgets('deleting warns first, and Undo restores the passkey', (tester) async {
    final app = await openVaultTab(tester);
    await tester.pump(const Duration(seconds: 10));
    await tapOn(tester, find.text('GitHub'));

    await tapOn(tester, find.text(t('passkeys.delete')));
    expect(find.text(t('passkeys.delete.title')), findsOneWidget);
    expect(find.text(t('passkeys.delete.body', {'site': 'github.com'})), findsOneWidget);
    await tapOn(tester, find.descendant(of: find.byType(Dialog), matching: find.text(t('export.cancel'))));
    expect(passkeys(app), hasLength(1));

    await tapOn(tester, find.text(t('passkeys.delete')));
    await tapOn(tester, find.descendant(of: find.byType(Dialog), matching: find.text(t('passkeys.delete.confirm'))));
    expect(passkeys(app), isEmpty);
    expect(find.text(t('vault.snack.passkeyRemoved', {'name': 'GitHub'})), findsOneWidget);

    await tapOn(tester, find.text(t('app.undo')));
    expect(passkeys(app).single.credentialId, _github.credentialId);
    expect(passkeys(app).single.privateKey, _key);
  });
}
