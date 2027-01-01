// The items of a shared space that don't open: listed in its sheet for who may edit their collection, and deleted over the
// revision they were read at. The deletion itself is the engine's, tested in Klavidor-core.
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/spaces/server_space_sheet.dart';
import 'package:klavidor/features/spaces/space_unopened.dart';
import 'package:klavidor/features/sync/klavidor/km_cache.dart';
import 'package:klavidor/features/sync/klavidor/km_unreadable.dart';
import 'package:material_ui/material_ui.dart';

import '../../helpers/test_app.dart';
import 'chain_kit.dart';

void main() {
  final space = uuid(0x5a);
  final alice = Person(1);
  final chain = ChainBuilder(space)..create(alice, collection: uuid(0xe0));
  final item = (id: uuid(0x11), kind: 'login', revision: 4, hash: 'h4', collection: uuid(0xe0));
  final elsewhere = (id: uuid(0x12), kind: 'note', revision: 1, hash: 'h1', collection: uuid(0xe1));

  late List<(String, int, String)> deleted;
  KmUnreadableProblem? refuse;

  setUp(() {
    deleted = [];
    refuse = null;
  });

  Widget sheet() => Scaffold(
    body: ServerSpaceSheet(
      state: chain.state,
      account: alice.id,
      load: () async => const [],
      approve: (change, record) async {},
      drop: (change) async {},
      sign: (entry) async => throw StateError('nothing is signed here'),
      reloadState: () async => chain.state,
      now: () => 1700000100,
      loadUnopened: () async => [item, elsewhere],
      deleteUnopened: (id, revision, hash) async {
        if (refuse case final problem?) throw KmUnreadableError(problem);
        deleted.add((id, revision, hash));
      },
    ),
  );

  Future<void> delete(WidgetTester tester) async {
    await tester.ensureVisible(find.byKey(deleteUnopenedKey(item.id)));
    await tester.tap(find.byKey(deleteUnopenedKey(item.id)));
    await tester.pumpAndSettle();
    expect(deleted, isEmpty);
    await tester.tap(find.widgetWithText(FilledButton, t('klavidor.rotate.unreadable.delete')));
    await tester.pumpAndSettle();
  }

  testWidgets('one who may edit the collection deletes an item over the revision shown, once they agreed', (tester) async {
    await pumpScreen(tester, sheet());
    await tester.pump(const Duration(seconds: 10));
    expect(find.byKey(deleteUnopenedKey(elsewhere.id)), findsNothing);

    await delete(tester);

    expect(deleted, [(item.id, 4, 'h4')]);
    expect(find.byKey(deleteUnopenedKey(item.id)), findsNothing);
  });

  testWidgets('an item that changed meanwhile stays, and it is said', (tester) async {
    refuse = KmUnreadableProblem.changed;
    await pumpScreen(tester, sheet());
    await tester.pump(const Duration(seconds: 10));

    await delete(tester);

    expect(find.text(t('klavidor.rotate.unreadable.problem.changed')), findsOneWidget);
    expect(find.byKey(deleteUnopenedKey(item.id)), findsOneWidget);
  });

  test('only items that were tried with their key and did not open are listed', () {
    KmCachedItem unopened({bool tried = true, int? heldSince, String kind = 'login'}) => KmCachedItem(
      revision: 3,
      kind: kind,
      keyVersion: 1,
      hash: 'h',
      opaque: true,
      heldSince: heldSince,
      extra: {'collection': uuid(0xe0), if (tried) 'triedKey': true},
    );
    final cache = KmCache(
      cursor: '1',
      items: {
        'bad': unopened(),
        'waiting': unopened(tried: false),
        'held': unopened(heldSince: 5),
        'newer': unopened(kind: 'later'),
      },
    );

    expect(unopenedSpaceItems(cache), [(id: 'bad', kind: 'login', revision: 3, hash: 'h', collection: uuid(0xe0))]);
  });
}
