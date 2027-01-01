// A version a key replacement displaced: a code's secret and recovery codes can be shown, one that can't be saved says so and
// its button stays off.
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/spaces/held_content_view.dart';
import 'package:klavidor/features/sync/klavidor/km_cache.dart' show KmLostVersion;
import 'package:material_ui/material_ui.dart';

import '../../helpers/test_app.dart';

const _code = (
  id: 'code',
  kind: 'otp',
  revision: 2,
  name: 'Mail',
  entry: <String, Object?>{'id': 'a', 'issuer': 'Mail', 'label': 'sam', 'secret': 'JBSWY3DPEHPK3PXP', 'addedAt': 1},
);

const _recovery = (
  id: 'recovery',
  kind: 'backup-codes',
  revision: 2,
  name: 'Bank',
  entry: <String, Object?>{
    'id': 'b',
    'serviceName': 'Bank',
    'codes': [
      {'code': '1111-2222'},
      {'code': '3333-4444'},
    ],
    'addedAt': 1,
  },
);

/// Of a kind this version of the app doesn't know.
const _unknown = (id: 'unknown', kind: 'hologram', revision: 2, name: 'Thing', entry: <String, Object?>{'id': 'c', 'name': 'Thing'});

Future<List<String>> _show(WidgetTester tester, List<KmLostVersion> lost, {required bool saves}) async {
  final saved = <String>[];
  await pumpOnPage(
    tester,
    SingleChildScrollView(
      child: LostVersions(
        lost: lost,
        busy: false,
        canSave: (version) => saves && lostEntry(version) != null,
        onSave: (version) => saved.add(version.id),
        onForget: (_) {},
        hidden: false,
        mayReveal: () async => true,
      ),
    ),
    center: false,
  );
  await tester.pumpAndSettle();
  return saved;
}

Future<void> _tapOn(WidgetTester tester, Finder found) async {
  await tester.ensureVisible(found);
  await tester.tap(found);
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('the secret of a code and recovery codes are masked, shown on request, and saved', (tester) async {
    final saved = await _show(tester, [_code, _recovery], saves: true);
    expect(find.text('JBSWY3DPEHPK3PXP'), findsNothing);
    expect(find.text('1111-2222\n3333-4444'), findsNothing);
    expect(find.text(t('held.lost.writeDown')), findsNothing);

    await _tapOn(tester, find.byType(IconButton).first);
    await _tapOn(tester, find.byType(IconButton).last);

    expect(find.text('JBSWY3DPEHPK3PXP'), findsOneWidget);
    expect(find.text('1111-2222\n3333-4444'), findsOneWidget);
    await _tapOn(tester, find.byKey(LostVersions.saveKey('code')));
    expect(saved, ['code']);
  });

  testWidgets('one that can’t be saved asks to write down what shows, and only that', (tester) async {
    await _show(tester, [_code, _unknown], saves: false);

    expect(tester.widget<FilledButton>(find.byKey(LostVersions.saveKey('code'))).onPressed, isNull);
    expect(find.text(t('held.lost.writeDown')), findsOneWidget);
    expect(find.text(t('held.lost.kept')), findsOneWidget);
  });
}
