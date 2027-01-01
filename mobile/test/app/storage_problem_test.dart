// The screen shown when the app can't read its data: it says nothing was deleted and offers a way on.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/app/storage_problem.dart';
import 'package:klavidor/i18n/messages.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  final english = Messages(AppLocale.en, MessageCatalog.decode(File('assets/i18n/en.json').readAsStringSync()));

  testWidgets('offers to try again, and to set a damaged file aside only when there is one', (tester) async {
    var tries = 0;
    var asides = 0;
    await tester.pumpWidget(StorageProblemApp(key: UniqueKey(), messages: english, retry: () async => tries++));

    expect(find.text(english.t('start.unreadable.title')), findsOneWidget);
    expect(find.text(english.t('start.unreadable.body')), findsOneWidget);
    expect(find.text(english.t('start.unreadable.setAside')), findsNothing);
    await tester.tap(find.text(english.t('start.unreadable.retry')));
    await tester.pump();
    expect(tries, 1);

    await tester.pumpWidget(
      StorageProblemApp(key: UniqueKey(), messages: english, retry: () async => tries++, setAside: () async => asides++),
    );
    await tester.tap(find.text(english.t('start.unreadable.setAside')));
    await tester.pump();
    expect(asides, 1);
  });
}
