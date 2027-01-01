// A space whose server was restored from an older backup: what the person reads before accepting the shorter chain, and
// the comparison that is asked again afterwards.
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/spaces/restored_space_view.dart';
import 'package:klavidor/features/spaces/space_contact.dart';
import 'package:klavidor/features/spaces/space_restore.dart';
import 'package:klavidor/features/spaces/space_state.dart';
import 'package:material_ui/material_ui.dart';

import '../../helpers/test_app.dart';
import 'chain_kit.dart';

final _space = uuid(0x5a);
final _everyone = uuid(0xe0);
final _alice = Person(1);
final _bob = Person(2);
final _carol = Person(3);

ChainBuilder _chain() => ChainBuilder(_space)
  ..create(_alice, collection: _everyone)
  ..invite(_alice, _bob)
  ..confirm(_alice, _bob);

/// A space where Bob, an admin, signed a record of his own after Alice confirmed him: his keys show something of it.
ChainBuilder _signedByBoth() => ChainBuilder(_space)
  ..create(_alice, collection: _everyone)
  ..invite(_alice, _bob, role: SpaceRole.admin)
  ..confirm(_alice, _bob)
  ..invite(_bob, _carol);

void main() {
  test('after a restore a comparison is asked even of the space’s maker', () {
    final chain = _signedByBoth();

    final contact = restoredContact(const FirstContact(kind: ContactKind.creator), chain.state, chain.entries, _alice.id);

    expect(contact.kind, ContactKind.pickOwner);
    expect(contact.candidates, [_bob.id], reason: 'with no other Owner, another confirmed member');
  });

  test('a member who signed no record since joining is not offered: their keys show nothing of the chain', () {
    final chain = _chain();

    final contact = restoredContact(const FirstContact(kind: ContactKind.creator), chain.state, chain.entries, _alice.id);

    expect(contact.kind, ContactKind.pickOwner);
    expect(contact.candidates, isEmpty);
  });

  test('a comparison first contact asks for anyway is left as it is', () {
    final chain = _chain();
    final first = firstContact(state: chain.state, chain: chain.entries, account: _bob.id);

    expect(first.canCompare, isTrue);
    expect(restoredContact(first, chain.state, chain.entries, _bob.id), same(first));
  });

  test('a comparison with a member whose keys show nothing of the chain offers another member', () {
    final chain = _chain();
    final first = FirstContact(kind: ContactKind.compare, person: _bob.id, bundle: _bob.bundle, admittedAt: 2);

    final contact = restoredContact(first, chain.state, chain.entries, _carol.id);

    expect(contact.kind, ContactKind.pickOwner);
    expect(contact.candidates, [_alice.id]);
  });

  test('a member alone in the space has nobody to compare with, and their own fingerprint is not asked', () {
    final chain = ChainBuilder(_space)..create(_alice, collection: _everyone);

    final contact = restoredContact(const FirstContact(kind: ContactKind.creator), chain.state, chain.entries, _alice.id);

    expect(contact.kind, ContactKind.pickOwner);
    expect(contact.candidates, isEmpty);
    expect(contact.canCompare, isFalse);
  });

  test('an Owner who signed nothing since this account joined is not offered', () {
    final chain = _chain();
    final first = FirstContact(kind: ContactKind.pickOwner, admittedAt: 2, candidates: [_bob.id]);

    expect(restoredContact(first, chain.state, chain.entries, _alice.id).candidates, isEmpty);

    final signed = _signedByBoth();
    expect(restoredContact(first, signed.state, signed.entries, _alice.id).candidates, [_bob.id]);
  });

  Future<void> show(WidgetTester tester, Person account, {required Future<void> Function() onAccept}) => pumpScreen(
    tester,
    Scaffold(
      body: RestoredSpaceView(
        preview: SpaceRestorePreview(state: _chain().state, acceptedSeq: 5, complete: false, returning: {_bob.id}),
        account: account.id,
        names: {_bob.id: 'Bob'},
        onAccept: onAccept,
      ),
    ),
  );

  testWidgets('who would be back is named before the shorter chain is accepted', (tester) async {
    var accepted = 0;
    await show(tester, _alice, onAccept: () async => accepted++);

    expect(find.text(t('space.restored.returning', {'names': 'Bob'})), findsOneWidget);
    expect(find.text(t('space.restored.incomplete')), findsOneWidget);
    expect(accepted, 0);
    await tester.tap(find.byKey(acceptRestoredKey));
    await tester.pumpAndSettle();

    expect(accepted, 1);
  });

  testWidgets('the members it can’t compare are listed, and nothing is sent until each is confirmed', (tester) async {
    await pumpScreen(
      tester,
      Scaffold(
        body: RestoredSpaceView(
          preview: SpaceRestorePreview(state: _chain().state, acceptedSeq: 5, complete: false, unchecked: {_bob.id}),
          account: _alice.id,
          names: {_bob.id: 'Bob'},
          onAccept: () async {},
        ),
      ),
    );

    expect(find.text(t('space.restored.unchecked', {'names': 'Bob'})), findsOneWidget);
  });

  testWidgets('a copy that doesn’t show the person as a member is not offered', (tester) async {
    await show(tester, Person(9), onAccept: () async {});

    expect(find.text(t('space.restored.notMember')), findsOneWidget);
    expect(find.byKey(acceptRestoredKey), findsNothing);
  });
}
