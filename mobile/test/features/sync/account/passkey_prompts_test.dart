// What a passkey sign-in asks: the Secret Key, which a sheet of another account can't give; and, when its copy of the
// vault key is an old one, the typed fingerprint groups, "nothing to compare with" behind a warning and only for an
// account with no password, and taking back the refusal of an older copy. The less safe way is never the default button.
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:klavidor/crypto/account/fingerprint_check.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/account/passkey_prompts.dart';
import 'package:klavidor/features/sync/klavidor/km_passkey.dart';
import 'package:klavidor/features/sync/klavidor/km_secret_key_entry.dart' show KmEmergencySheetText;
import 'package:klavidor/features/sync/klavidor/km_sso.dart' show KmBrowserAuth;
import 'package:klavidor/features/sync/klavidor/km_trust.dart';
import 'package:klavidor/features/sync/klavidor_flow.dart';
import 'package:klavidor/platform/device_keys.dart';
import 'package:material_ui/material_ui.dart' show FilledButton, ValueKey;

import '../../../fakes/fake_device_keys.dart';
import '../../../helpers/test_app.dart';
import '../klavidor/fake_klavidor_accounts.dart';
import '../klavidor/km_phone_kit.dart';
import 'account_kit.dart';

const _address = 'https://kem.example.com';

/// A flow that answers with its server and address once connected to [client]; the other questions ask it nothing.
KmSetupFlow _flow([http.Client? client, VaultKmSecretKeyStore? secretKeys]) => KmSetupFlow(
  secretKeys: secretKeys,
  vaultId: 'main',
  values: KmMemoryValues(),
  clientFor: (pin) => client ?? MockClient((request) => throw StateError('no request is made')),
  deviceKeys: FakeDeviceKeys(hasHardware: false),
  trust: KmTrust(wrapper: DeviceKeysWrapper(FakeDeviceKeys(), protection: 'keystore')),
  parts: KmSetupParts(opaque: FakeKmOpaque(), deviceName: 'Klavidor on Pixel 9', deviceKind: 'kemlock-android', argon2: cheapArgon2),
  browser: _NoBrowser(),
);

class _NoBrowser implements KmBrowserAuth {
  @override
  Future<Uri?> authenticate(Uri url, {required String state}) async => null;

  @override
  Future<void> cancel() async {}
}

final _check = KmFingerprintCheck(List.generate(12, (group) => '${10000 + group}').join(' '));

void main() {
  setUpAll(makeAccountOwner);

  Future<List<Object?>> ask(WidgetTester tester, Future<Object?> Function(AppPasskeyPrompts prompts) question, {KmSetupFlow? flow}) async {
    final answers = <Object?>[];
    await openAccountPage(tester, AccountRoutes(), (context) async {
      answers.add(await question(AppPasskeyPrompts(context: context, flow: flow ?? _flow(), now: DateTime.now)));
    });
    return answers;
  }

  for (final keeps in [true, false]) {
    testWidgets(keeps ? 'a new Secret Key whose sheet was kept is kept aside before it is sent' : 'a sheet left keeps no key', (
      tester,
    ) async {
      final store = VaultKmSecretKeyStore(KmMemoryValues());
      final flow = _flow(FakeKlavidorAccountServer(userId: accountUserId).client, store);
      await tester.runAsync(() => flow.connect(_address, accountEmail));
      final key = KmSecretKeyV2.generate();
      final text = key.format();
      final answers = await ask(tester, (prompts) => prompts.keepNewSecretKey(key), flow: flow);

      if (keeps) {
        await tester.enterText(find.byKey(const ValueKey('emergency-sheet-group')), text.split('-').last);
        await tester.pump();
      }
      final button = find.byKey(ValueKey(keeps ? 'emergency-sheet-done' : 'emergency-sheet-cancel'));
      await tester.ensureVisible(button);
      await tester.tap(button);
      await tester.pumpAndSettle();
      // As the core does when no answer comes
      key.wipeKey();

      expect(answers, [keeps]);
      final pending = await store.pending(Uri.parse(_address), accountEmail);
      expect([for (final kept in pending) kept.format()], keeps ? [text] : isEmpty);
    });
  }

  testWidgets('a sheet of another account is refused, and the key of this one is handed over', (tester) async {
    final flow = _flow(FakeKlavidorAccountServer(userId: accountUserId).client);
    await tester.runAsync(() => flow.connect(_address, accountEmail));
    final key = KmSecretKeyV2.generate();
    String sheet(String email) => KmEmergencySheetText(
      serverUrl: _address,
      email: email,
      formattedSecretKey: key.format(),
      createdAt: DateTime.utc(2026, 12, 26),
    ).qrText;
    final answers = await ask(tester, (prompts) => prompts.secretKey(), flow: flow);
    Future<void> use(String typed) async {
      await tester.enterText(find.byKey(const ValueKey('secret-key-field')), typed);
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey('passkey-secret-key-use')));
      await tester.pumpAndSettle();
    }

    await use(sheet('someone.else@example.com'));
    expect(answers, isEmpty);
    await use(sheet(accountEmail));
    expect(answers.single == key, isTrue);
  });

  testWidgets('a person with nothing to compare with goes on only past the warning', (tester) async {
    final answers = await ask(tester, (prompts) => prompts.fingerprint(_check, mayHaveNothing: true));
    final nothing = find.byKey(const ValueKey('passkey-fingerprint-nothing'));
    // Not the button the sheet leads to
    expect(tester.widget(nothing), isNot(isA<FilledButton>()));

    await tester.ensureVisible(nothing);
    await tester.tap(nothing);
    await tester.pumpAndSettle();
    expect(find.text(t('klavidor.passkeyPrompt.nothingWarning')), findsOneWidget);
    expect(answers, isEmpty);
    expect(tester.widget(find.byKey(const ValueKey('passkey-warning-go-on'))), isNot(isA<FilledButton>()));

    await tester.tap(find.byKey(const ValueKey('passkey-warning-back')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('passkey-fingerprint-continue')), findsOneWidget);
    expect(answers, isEmpty);

    await tester.ensureVisible(nothing);
    await tester.tap(nothing);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('passkey-warning-go-on')));
    await tester.pumpAndSettle();
    expect(answers.single, isA<KmNothingToCompare>());
  });

  testWidgets('an account with a password is only offered the comparison', (tester) async {
    final answers = await ask(tester, (prompts) => prompts.fingerprint(_check, mayHaveNothing: false));
    expect(find.byKey(const ValueKey('passkey-fingerprint-nothing')), findsNothing);

    for (final number in _check.asked) {
      await tester.enterText(find.byKey(ValueKey('passkey-fingerprint-$number')), '${9999 + number}');
    }
    await tester.pump();
    await tester.tap(find.byKey(const ValueKey('passkey-fingerprint-continue')));
    await tester.pumpAndSettle();
    final typed = answers.single! as KmTypedGroups;
    expect(_check.matches(typed.groups), isTrue);
  });

  testWidgets('an older copy stays refused unless the person goes past the warning', (tester) async {
    final answers = await ask(tester, (prompts) => prompts.takeBackRefusal());
    expect(find.text(t('klavidor.passkeyPrompt.takeBack.body')), findsOneWidget);
    expect(tester.widget(find.byKey(const ValueKey('passkey-warning-go-on'))), isNot(isA<FilledButton>()));

    await tester.tap(find.byKey(const ValueKey('passkey-warning-back')));
    await tester.pumpAndSettle();
    expect(answers, [false]);
  });
}
