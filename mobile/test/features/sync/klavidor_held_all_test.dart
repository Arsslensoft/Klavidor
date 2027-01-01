// The one question for the own vault's items that carry no signature: how many, their names, each openable, that nothing
// shows they are current or all there is, what settles it, and "Keep all" or "Not now", in both languages.
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/klavidor_held_all.dart';
import 'package:klavidor/i18n/messages.dart';
import 'package:material_ui/material_ui.dart';

import '../../helpers/test_app.dart';

void main() {
  const items = [(id: 'a', name: 'Door code'), (id: 'b', name: null)];

  for (final locale in AppLocale.values) {
    final messages = testCatalog.of(locale);

    for (final unexpected in [false, true]) {
      testWidgets('asks once for all of them in ${locale.name} (not expected: $unexpected)', (tester) async {
        var kept = 0;
        var later = 0;
        final asked = <String>[];
        await pumpScreen(
          tester,
          Scaffold(
            body: KlavidorHeldAll(
              items: items,
              opened: const {'a'},
              detail: (id) => [Text('what $id holds')],
              unexpected: unexpected,
              disabled: false,
              onOpen: asked.add,
              onKeepAll: () => kept++,
              onLater: () => later++,
            ),
          ),
          locale: locale,
        );
        await tester.pumpAndSettle();

        expect(find.text(messages.t('klavidor.held.all.count', {'count': 2})), findsOneWidget);
        expect(find.text(messages.t('space.held.item', {'named': 'yes', 'name': 'Door code'})), findsOneWidget);
        expect(find.text(messages.t('space.held.item', {'named': 'no', 'name': ''})), findsOneWidget);
        expect(find.text('what a holds'), findsOneWidget);
        expect(find.text('what b holds'), findsNothing);
        expect(find.text(messages.t('klavidor.held.all.body')), findsOneWidget);
        expect(find.text(messages.t('klavidor.held.all.settle')), findsOneWidget);
        expect(find.text(messages.t('klavidor.held.all.unexpected')), unexpected ? findsOneWidget : findsNothing);
        expect(tester.widget(find.byKey(KlavidorHeldAll.keepKey)), isA<OutlinedButton>(), reason: 'never the default');

        await tester.tap(find.byKey(KlavidorHeldAll.openKey('b')));
        await tester.tap(find.byKey(KlavidorHeldAll.laterKey));
        await tester.tap(find.byKey(KlavidorHeldAll.keepKey));

        expect(asked, ['b']);
        expect((later, kept), (1, 1));
      });
    }
  }

  testWidgets('keeps nothing while the vault is busy', (tester) async {
    var kept = 0;
    await pumpScreen(
      tester,
      Scaffold(
        body: KlavidorHeldAll(
          items: items,
          opened: const {},
          detail: (_) => const [],
          unexpected: false,
          disabled: true,
          onOpen: (_) {},
          onKeepAll: () => kept++,
          onLater: () {},
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(KlavidorHeldAll.keepKey));

    expect(kept, 0);
  });
}
