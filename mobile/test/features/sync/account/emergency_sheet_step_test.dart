// The Emergency Sheet shown when a Secret Key is made: the person goes on only once they typed the key's last group, and is
// told when the sheet was neither printed nor saved.
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/features/sync/account/emergency_sheet_step.dart';
import 'package:klavidor/features/sync/klavidor/km_secret_key_entry.dart' show KmEmergencySheetText;
import 'package:material_ui/material_ui.dart' show FilledButton, ValueKey;

import '../../../fakes/fake_printer.dart';
import '../../../helpers/test_app.dart';
import 'account_kit.dart';

void main() {
  setUpAll(makeAccountOwner);

  testWidgets('only the last group of the key lets the person go on, however it is typed', (tester) async {
    final key = KmSecretKeyV2.generate().format();
    final last = key.split('-').last;
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => EmergencySheetStep(
        sheet: KmEmergencySheetText(
          serverUrl: 'https://kem.example.com',
          email: accountEmail,
          formattedSecretKey: key,
          createdAt: DateTime.utc(2026, 12, 26),
        ),
        onDone: () {},
      ),
    );
    Future<bool> goesOn(String typed) async {
      await tester.enterText(find.byKey(const ValueKey('emergency-sheet-group')), typed);
      await tester.pump();
      return tester.widget<FilledButton>(find.byKey(const ValueKey('emergency-sheet-done'))).onPressed != null;
    }

    expect(await goesOn(last.substring(1)), isFalse);
    expect(await goesOn(key), isFalse);
    expect(find.text(t('klavidor.acct.secretKey.new.notKept')), findsNothing);
    for (final typed in [last, ' ${last.toLowerCase()} ', last.replaceAll('0', 'o').replaceAll('1', 'l')]) {
      expect(await goesOn(typed), isTrue, reason: typed);
    }
    expect(find.text(t('klavidor.acct.secretKey.new.notKept')), findsOneWidget);
  });

  testWidgets('a print the person cancelled keeps nothing', (tester) async {
    final printer = FakePrinter(printed: false);
    final key = KmSecretKeyV2.generate().format();
    await openAccountWidget(
      tester,
      AccountRoutes(),
      () => EmergencySheetStep(
        sheet: KmEmergencySheetText(
          serverUrl: 'https://kem.example.com',
          email: accountEmail,
          formattedSecretKey: key,
          createdAt: DateTime.utc(2026, 12, 26),
        ),
        onDone: () {},
      ),
      overrides: [printer.asOverride],
    );
    await tester.ensureVisible(find.byKey(const ValueKey('emergency-sheet-print')));
    await tester.runAsync(() async {
      await tester.tap(find.byKey(const ValueKey('emergency-sheet-print')));
      // The fonts load from the asset bundle on the real event loop
      for (var i = 0; i < 100 && printer.jobs.isEmpty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
    });
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const ValueKey('emergency-sheet-group')), key.split('-').last);
    await tester.pump();

    expect(printer.jobs, hasLength(1));
    expect(find.text(t('klavidor.acct.secretKey.noPrinter')), findsNothing);
    expect(find.text(t('klavidor.acct.secretKey.new.notKept')), findsOneWidget);
  });

  test('a screen reader is given the key a character at a time', () {
    expect(spelledSecretKey('KL2-ABC-D9'), 'K L 2, A B C, D 9');
  });
}
