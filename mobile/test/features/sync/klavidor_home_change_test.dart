// A new address of the person's server is taken only once they agree: the question shows the old and the new address,
// keeping the current one says no, and a change said no to is not asked about again before the next unlock.

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/klavidor/km_failover.dart' show KmHomeChange;
import 'package:klavidor/features/sync/klavidor_home_change.dart';

import '../../helpers/test_app.dart';
import 'sync_screen_kit.dart';

final _change = KmHomeChange(
  oldHome: Uri.parse('https://kem.example.com'),
  newHome: Uri.parse('https://kem2.example.com'),
  added: [Uri.parse('https://kem2.example.com')],
  epoch: 2,
);

void main() {
  testWidgets('shows both addresses, and keeping the current one takes nothing', (tester) async {
    bool? agreed;
    final kit = SyncSheetKit();
    await kit.pump(tester, (context) async => agreed = await showKlavidorHomeChange(context, _change));
    await kit.open(tester);

    expect(find.text(t('klavidor.home.change.current', {'address': 'https://kem.example.com'})), findsOneWidget);
    expect(find.text(t('klavidor.home.change.moves', {'address': 'https://kem2.example.com'})), findsOneWidget);
    expect(find.text(t('klavidor.home.change.missed')), findsNothing);
    expect(agreed, isNull);
    await tapButton(tester, t('klavidor.home.change.keep'));

    expect(agreed, isFalse);
  });

  testWidgets('says so when an earlier change of server was missed', (tester) async {
    final missed = KmHomeChange(oldHome: _change.oldHome, newHome: _change.newHome, added: _change.added, epoch: 4, unbrokenChain: false);
    final kit = SyncSheetKit();
    await kit.pump(tester, (context) async => showKlavidorHomeChange(context, missed));
    await kit.open(tester);

    expect(find.text(t('klavidor.home.change.missed')), findsOneWidget);
  });

  testWidgets('a question the app’s own host shows and the person closes is a no', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(tester, (context) async {}, syncHost: true);
    final asked = kit.container.read(klavidorHomeChangeProvider.notifier).ask(_change);
    await tester.pumpAndSettle();
    expect(find.text(t('klavidor.home.change.title')), findsOneWidget);

    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();

    expect(await asked, isFalse);
    expect(find.text(t('klavidor.home.change.title')), findsNothing);
  });

  testWidgets('a vault that locks while the question is open answers no', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(tester, (context) async {}, syncHost: true);
    final asked = kit.container.read(klavidorHomeChangeProvider.notifier).ask(_change);
    await tester.pumpAndSettle();
    expect(find.text(t('klavidor.home.change.title')), findsOneWidget);

    kit.vault.lock();
    await tester.pumpAndSettle();

    expect(await asked, isFalse);
    expect(kit.container.read(klavidorHomeChangeProvider), isNull);
  });

  testWidgets('a change said no to is not asked about again', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(tester, (context) async {});
    final homes = kit.container.read(klavidorHomeChangeProvider.notifier);

    final first = homes.ask(_change);
    homes.answer(kit.container.read(klavidorHomeChangeProvider)!, false);
    expect(await first, isFalse);

    final second = homes.ask(_change);
    expect(kit.container.read(klavidorHomeChangeProvider), isNull);
    expect(await second, isFalse);
  });
}
