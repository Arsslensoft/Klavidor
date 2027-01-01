// "Signed changes only": each state of the switch, the agreement it asks for before turning on, what a refusal says, and
// its place on the account screen.
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/account/account_sheet.dart';
import 'package:klavidor/features/sync/klavidor/km_api.dart' show KmError, KmProblem;
import 'package:klavidor/features/sync/klavidor/km_signed_writes.dart' show KmUnsignedLeft;
import 'package:klavidor/features/sync/klavidor_signed_changes.dart';
import 'package:klavidor/i18n/messages.dart';
import 'package:material_ui/material_ui.dart';

import '../../helpers/test_app.dart';
import 'account/account_kit.dart';

Finder get _switch => find.byKey(const ValueKey('signed-only'));

SwitchListTile _tile(WidgetTester tester) => tester.widget<SwitchListTile>(_switch);

void main() {
  setUpAll(makeAccountOwner);

  Future<void> pump(
    WidgetTester tester, {
    required Future<bool?> Function() read,
    Future<void> Function()? require,
    bool space = false,
    bool enabled = true,
    AppLocale locale = AppLocale.en,
    List<String> Function(String? collection)? editors,
  }) async {
    await pumpScreen(
      tester,
      Scaffold(
        body: SingleChildScrollView(
          child: KlavidorSignedChanges(read: read, require: require ?? () async {}, space: space, enabled: enabled, editors: editors),
        ),
      ),
      locale: locale,
    );
    await tester.pumpAndSettle();
  }

  Future<void> answer(WidgetTester tester, String button) async {
    await tester.tap(_switch);
    await tester.pumpAndSettle();
    await tester.tap(find.text(t(button)));
    await tester.pumpAndSettle();
  }

  for (final space in [false, true]) {
    testWidgets('says who needs the current version before turning it on (${space ? 'space' : 'own vault'})', (tester) async {
      var asked = 0;
      await pump(tester, read: () async => false, require: () async => asked++, space: space);
      expect(find.text(t('klavidor.signedOnly.off')), findsOneWidget);
      expect(_tile(tester).value, isFalse);

      await tester.tap(_switch);
      await tester.pumpAndSettle();
      expect(find.text(t('klavidor.signedOnly.confirm.${space ? 'space' : 'own'}')), findsOneWidget);
      expect(asked, 0);

      await tester.tap(find.text(t('export.cancel')));
      await tester.pumpAndSettle();
      expect(asked, 0);
      expect(_tile(tester).value, isFalse);

      await answer(tester, 'klavidor.signedOnly.confirm.turnOn');
      expect(asked, 1);
      expect(_tile(tester).value, isTrue);
      expect(_tile(tester).onChanged, isNull);
      expect(find.text(t('klavidor.signedOnly.on')), findsOneWidget);
    });
  }

  testWidgets('is shown on and can’t be changed where it is already on', (tester) async {
    await pump(tester, read: () async => true);
    expect(_tile(tester).value, isTrue);
    expect(_tile(tester).onChanged, isNull);
    expect(find.text(t('klavidor.signedOnly.on')), findsOneWidget);
  });

  testWidgets('can’t be turned on where the server doesn’t say', (tester) async {
    await pump(tester, read: () async => null);
    expect(_tile(tester).onChanged, isNull);
    expect(find.text(t('klavidor.signedOnly.unknown')), findsOneWidget);
  });

  testWidgets('can’t be turned on while the home is away', (tester) async {
    await pump(tester, read: () async => false, enabled: false);
    expect(_tile(tester).onChanged, isNull);
  });

  testWidgets('says the server can’t be reached, and reads again when asked', (tester) async {
    var reachable = false;
    await pump(tester, read: () async => reachable ? false : throw const KmError(KmProblem.network));
    expect(find.text(t('klavidor.signedOnly.offline')), findsOneWidget);
    expect(_tile(tester).onChanged, isNull);

    reachable = true;
    await tester.tap(find.byKey(const ValueKey('signed-only-retry')));
    await tester.pumpAndSettle();
    expect(find.text(t('klavidor.signedOnly.offline')), findsNothing);
    expect(_tile(tester).onChanged, isNotNull);
  });

  for (final (error, text) in const [
    (KmError(KmProblem.auth, status: 403), 'klavidor.signedOnly.forbidden'),
    (KmError(KmProblem.server, status: 404), 'klavidor.signedOnly.unsupported'),
    (KmError(KmProblem.network), 'klavidor.signedOnly.offline'),
    (KmError(KmProblem.server, status: 500), 'klavidor.signedOnly.failed'),
  ]) {
    testWidgets('stays off and says why when turning it on fails ($text)', (tester) async {
      await pump(tester, read: () async => false, require: () async => throw error);
      await answer(tester, 'klavidor.signedOnly.confirm.turnOn');
      expect(find.text(t(text)), findsOneWidget);
      expect(_tile(tester).value, isFalse);
      expect(_tile(tester).onChanged, isNotNull);
    });
  }

  for (final space in [false, true]) {
    testWidgets('names what can’t be signed and stays off (${space ? 'space' : 'own vault'})', (tester) async {
      final left = KmUnsignedLeft([
        (id: 'item-1', kind: 'login', name: 'Bank', collection: space ? 'collection-1' : null),
        (id: 'item-2', kind: 'note', name: null, collection: null),
      ], space: space ? 'space-1' : null);
      await pump(
        tester,
        read: () async => false,
        require: () async => throw left,
        space: space,
        editors: space ? (collection) => [if (collection != null) 'Robin'] : null,
      );

      await answer(tester, 'klavidor.signedOnly.confirm.turnOn');

      expect(find.text(t('klavidor.signedOnly.left')), findsOneWidget);
      expect(find.text(t('klavidor.signedOnly.left.item', {'named': 'yes', 'name': 'Bank'})), findsOneWidget);
      expect(find.text(t('klavidor.signedOnly.left.item', {'named': 'no', 'name': ''})), findsOneWidget);
      expect(find.text(t('klavidor.signedOnly.left.by', {'names': 'Robin'})), space ? findsOneWidget : findsNothing);
      expect(find.text(t('klavidor.signedOnly.left.${space ? 'space' : 'own'}')), findsOneWidget);
      expect(find.text(t('klavidor.signedOnly.failed')), findsNothing);
      expect(_tile(tester).value, isFalse);
      expect(_tile(tester).onChanged, isNotNull);
    });
  }

  testWidgets('is worded in French', (tester) async {
    final messages = testCatalog.of(AppLocale.fr);
    await pump(tester, read: () async => false, locale: AppLocale.fr);
    expect(find.text(messages.t('klavidor.signedOnly.title')), findsOneWidget);
    expect(find.text(messages.t('klavidor.signedOnly.off')), findsOneWidget);
  });

  testWidgets('the account screen turns it on for the person’s own vault', (tester) async {
    const flag = '/owners/user:$accountUserId/signed-writes';
    var required = false;
    final routes = AccountRoutes()
      ..on('GET /account/profile', profileJson())
      // The older changes of the vault are read and signed first: an empty one here
      ..on('GET /sync', {'items': <Object?>[], 'cursor': 'c1', 'more': false})
      ..on('PUT /manifests/user:$accountUserId', <String, Object?>{})
      ..on('GET $flag', (_) => {'required': required})
      ..on('PUT $flag', (_) {
        required = true;
        return <String, Object?>{};
      });
    await openAccountPage(tester, routes, showKlavidorAccount);

    await tester.ensureVisible(_switch);
    await tester.pumpAndSettle();
    await answer(tester, 'klavidor.signedOnly.confirm.turnOn');

    expect(routes.count('PUT $flag'), 1);
    expect(_tile(tester).value, isTrue);
  });
}
