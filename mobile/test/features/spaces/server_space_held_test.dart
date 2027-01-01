import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/spaces/held_content_view.dart';
import 'package:klavidor/features/spaces/server_space_sheet.dart';
import 'package:klavidor/features/spaces/server_spaces.dart';
import 'package:klavidor/features/sync/klavidor/km_cache.dart' show KmHeldWhy, KmLostVersion;
import 'package:klavidor/i18n/messages.dart';
import 'package:material_ui/material_ui.dart';

import '../../helpers/test_app.dart';
import 'chain_kit.dart';

// The held list on a space's sheet: what is held back and why, going back to the accepted version of an item that has one,
// keeping a change only after it was shown, and Delete for any; and the newer versions a key replacement displaced. The sheet takes its actions as functions, so these tests give it plain ones.
void main() {
  final space = uuid(0x5a);
  final alice = Person(1);
  final chain = ChainBuilder(space)..create(alice, collection: uuid(0xe0));

  HeldSpaceItem item(String id, {String? name, bool canKeep = true}) =>
      (id: id, kind: 'login', revision: 2, keyVersion: 1, collection: uuid(0xe0), name: name, canKeep: canKeep, why: KmHeldWhy.noSignature);

  for (final locale in AppLocale.values) {
    group('the held list in ${locale.name}', () {
      final messages = testCatalog.of(locale);
      late List<HeldSpaceItem> held;
      final kept = <String>[];
      final deleted = <String>[];
      HeldItemProblem? refuse;

      setUp(() {
        held = [item(uuid(0x11), name: 'Site l1'), item(uuid(0x12), canKeep: false)];
        kept.clear();
        deleted.clear();
        refuse = null;
      });

      Widget sheet({
        Future<HeldSpaceContent?> Function(String id)? heldContent,
        Future<void> Function(String id, String seen)? keepSeen,
        List<KmLostVersion>? lost,
        bool forgetFails = false,
        List<String>? forgotten,
      }) => Scaffold(
        body: ServerSpaceSheet(
          state: chain.state,
          account: alice.id,
          load: () async => const [],
          approve: (change, record) async {},
          drop: (change) async {},
          sign: (entry) async => throw StateError('nothing is signed here'),
          reloadState: () async => chain.state,
          now: () => 1700000100,
          loadHeld: () async => [...held],
          keepHeld: (id) async {
            final problem = refuse;
            if (problem != null) {
              throw HeldItemError(problem);
            }
            kept.add(id);
            held.removeWhere((entry) => entry.id == id);
          },
          deleteHeld: (id) async {
            deleted.add(id);
            held.removeWhere((entry) => entry.id == id);
          },
          heldContent: heldContent,
          keepSeen: keepSeen,
          loadLost: lost == null ? null : () async => [...lost],
          forgetLost: (id) async {
            if (forgetFails) throw StateError('the cache can’t be written');
            forgotten?.add(id);
            lost?.removeWhere((version) => version.id == id);
          },
          saveLost: (version) async => true,
        ),
      );

      Future<HeldSpaceContent?> content(String id) async => (
        id: id,
        kind: 'login',
        entry: <String, Object?>{'id': 'l2', 'name': 'Bank', 'username': 'sam', 'password': 'hunter2', 'addedAt': 1},
        accepted: null,
        writer: alice.id,
        why: KmHeldWhy.noSignature,
        seen: 'digest',
      );

      testWidgets('shows each held item and why, with a way back only where a version was accepted', (tester) async {
        await pumpScreen(tester, sheet(), locale: locale);
        await tester.pump(const Duration(seconds: 10));

        expect(find.text(messages.t('space.held.title')), findsOneWidget);
        expect(find.text('Site l1'), findsOneWidget);
        expect(find.text(messages.t('space.held.item', {'named': 'no', 'name': ''})), findsOneWidget);
        expect(find.text(messages.t('held.why.noSignature')), findsNWidgets(2));
        expect(find.text(messages.t('space.held.cantKeep')), findsOneWidget);
        expect(find.byKey(goBackKey(uuid(0x11))), findsOneWidget);
        expect(find.byKey(goBackKey(uuid(0x12))), findsNothing);
        expect(tester.widget<FilledButton>(find.byKey(keepKey(uuid(0x11)))).onPressed, isNull, reason: 'not looked at');
        expect(tester.widget<FilledButton>(find.byKey(keepKey(uuid(0x12)))).onPressed, isNull);
        expect(tester.widget<TextButton>(find.byKey(deleteKey(uuid(0x12)))).onPressed, isNotNull);
      });

      testWidgets('going back writes the accepted version and the list is read again', (tester) async {
        await pumpScreen(tester, sheet(), locale: locale);
        await tester.pump(const Duration(seconds: 10));

        await _tapOn(tester, find.byKey(goBackKey(uuid(0x11))));
        await tester.pump(const Duration(seconds: 10));

        expect(kept, [uuid(0x11)]);
        expect(find.byKey(goBackKey(uuid(0x11))), findsNothing);
        expect(find.byKey(deleteKey(uuid(0x12))), findsOneWidget);
      });

      for (final (which, canKeep) in [(0x11, true), (0x12, false)]) {
        testWidgets('a change is shown before it can be kept, and kept as it was shown (accepted before: $canKeep)', (tester) async {
          final seen = <(String, String)>[];
          await pumpScreen(
            tester,
            sheet(heldContent: content, keepSeen: (id, digest) async => seen.add((id, digest))),
            locale: locale,
          );
          await tester.pump(const Duration(seconds: 10));

          await _tapOn(tester, find.byKey(showHeldKey(uuid(which))));

          expect(find.text('Bank'), findsOneWidget);
          expect(find.text('hunter2'), findsNothing, reason: 'a secret is masked');
          expect(find.text(messages.t('space.held.notChecked')), findsOneWidget);
          expect(seen, isEmpty);

          await _tapOn(tester, find.byKey(keepKey(uuid(which))));
          await tester.pump(const Duration(seconds: 10));

          expect(seen, [(uuid(which), 'digest')]);
          expect(kept, isEmpty);
        });
      }

      testWidgets('an item that can’t be opened can only be deleted', (tester) async {
        await pumpScreen(
          tester,
          sheet(heldContent: (id) async => null, keepSeen: (id, digest) async {}),
          locale: locale,
        );
        await tester.pump(const Duration(seconds: 10));

        await _tapOn(tester, find.byKey(showHeldKey(uuid(0x12))));

        expect(find.text(messages.t('space.held.cantKeep')), findsOneWidget);
        expect(tester.widget<FilledButton>(find.byKey(keepKey(uuid(0x12)))).onPressed, isNull);
      });

      testWidgets('a displaced newer version is shown and can be dismissed', (tester) async {
        final forgotten = <String>[];
        final lost = <KmLostVersion>[
          (id: 'lost-1', kind: 'login', revision: 3, name: 'Router', entry: <String, Object?>{'id': 'l3', 'name': 'Router', 'addedAt': 1}),
        ];
        await pumpScreen(
          tester,
          sheet(lost: lost, forgotten: forgotten),
          locale: locale,
        );
        await tester.pump(const Duration(seconds: 10));

        expect(find.text(messages.t('held.lost.body', {'named': 'yes', 'name': 'Router'})), findsOneWidget);
        await _tapOn(tester, find.byKey(LostVersions.forgetKey('lost-1')));
        await tester.pump(const Duration(seconds: 10));

        expect(forgotten, ['lost-1']);
        expect(find.byKey(LostVersions.forgetKey('lost-1')), findsNothing);
      });

      testWidgets('a dismissal that fails says so, and the version stays', (tester) async {
        final lost = <KmLostVersion>[
          (id: 'lost-1', kind: 'login', revision: 3, name: 'Router', entry: <String, Object?>{'id': 'l3', 'name': 'Router', 'addedAt': 1}),
        ];
        await pumpScreen(tester, sheet(lost: lost, forgetFails: true), locale: locale);
        await tester.pump(const Duration(seconds: 10));

        await _tapOn(tester, find.byKey(LostVersions.forgetKey('lost-1')));
        await tester.pump(const Duration(seconds: 10));

        expect(find.text(messages.t('held.lost.cantForget')), findsOneWidget);
        expect(find.text(messages.t('held.lost.cantSave')), findsNothing);
        expect(find.byKey(LostVersions.forgetKey('lost-1')), findsOneWidget);
      });

      testWidgets('Delete releases an item that can’t be kept', (tester) async {
        await pumpScreen(tester, sheet(), locale: locale);
        await tester.pump(const Duration(seconds: 10));

        await _tapOn(tester, find.byKey(deleteKey(uuid(0x12))));
        await tester.pump(const Duration(seconds: 10));

        expect(deleted, [uuid(0x12)]);
        expect(find.byKey(deleteKey(uuid(0x12))), findsNothing);
      });

      testWidgets('a refusal is shown with its reason and the item stays', (tester) async {
        refuse = HeldItemProblem.keysPending;
        await pumpScreen(tester, sheet(), locale: locale);
        await tester.pump(const Duration(seconds: 10));

        await _tapOn(tester, find.byKey(goBackKey(uuid(0x11))));
        await tester.pump(const Duration(seconds: 10));

        expect(find.text(messages.t('space.held.problem', {'problem': 'keysPending'})), findsOneWidget);
        expect(find.byKey(goBackKey(uuid(0x11))), findsOneWidget);
      });

      testWidgets('says so when nothing is held', (tester) async {
        held = [];
        await pumpScreen(tester, sheet(), locale: locale);
        await tester.pump(const Duration(seconds: 10));

        expect(find.text(messages.t('space.held.none')), findsOneWidget);
      });
    });
  }
}

/// Scrolls [finder] into view, taps it and lets the screen settle.
Future<void> _tapOn(WidgetTester tester, Finder finder) async {
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}
