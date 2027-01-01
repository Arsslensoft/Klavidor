// The sheet of a vault that syncs with Klavidor Server (add-klavidor-server-sync,
// task 8.7): what it shows, what it asks after a run the removal guard stopped,
// and that Turn off signs out and keeps every entry.
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/features/spaces/hidden_passwords.dart';
import 'package:klavidor/features/spaces/km_server_spaces.dart' show kmSpaceCacheKey;
import 'package:klavidor/features/spaces/space_types.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/klavidor/km_cache.dart';
import 'package:klavidor/features/sync/klavidor/km_host.dart';
import 'package:klavidor/features/sync/klavidor/km_models.dart';
import 'package:klavidor/features/sync/klavidor/km_move_record.dart';
import 'package:klavidor/features/sync/klavidor/km_session.dart';
import 'package:klavidor/features/sync/klavidor/km_sync.dart' show KmHeldContent, KmHeldItem, KmNotKept;
import 'package:klavidor/features/sync/klavidor_held.dart';
import 'package:klavidor/features/sync/klavidor_held_all.dart';
import 'package:klavidor/features/sync/klavidor_host_factory.dart';
import 'package:klavidor/features/sync/klavidor_move.dart';
import 'package:klavidor/features/sync/klavidor_not_kept.dart';
import 'package:klavidor/features/sync/klavidor_setup.dart';
import 'package:klavidor/features/sync/removal_guard.dart';
import 'package:klavidor/features/sync/sync.dart';
import 'package:klavidor/features/sync/sync_messages.dart';
import 'package:klavidor/features/sync/sync_sheet.dart';
import 'package:klavidor/features/sync/sync_store.dart';
import 'package:klavidor/models/login.dart';
import 'package:klavidor/models/secure_note.dart';
import 'package:klavidor/platform/push.dart';
import 'package:klavidor/vault/vault_controller.dart';
import 'package:material_ui/material_ui.dart';

import '../../../fakes/fake_push_tokens.dart';
import '../../../helpers/test_app.dart';
import '../../spaces/chain_kit.dart';
import '../sync_screen_kit.dart';

const _target = KlavidorTarget(
  accountId: '00000000-0000-4000-8000-000000000001',
  email: 'me@example.com',
  servers: [KlavidorServer(url: 'https://kem.example.com:8443')],
  deviceId: '00000000-0000-4000-8000-0000000000d1',
);

class _HeldHost extends Fake implements KmHost {
  var held = <KmHeldItem>[
    (id: 'item-1', kind: 'note', revision: 2, deleted: false, name: 'Door code', canKeep: true, why: KmHeldWhy.notEditor),
  ];
  final kept = <String>[];

  /// What each keep was asked for: the copy that was looked at, or null for the accepted version.
  final seen = <String?>[];

  @override
  Future<List<KmHeldItem>> heldItems() async => held;

  @override
  Future<KmHeldContent?> heldContent(String id) async => (
    id: id,
    kind: 'note',
    entry: <String, Object?>{'id': 'n1', 'title': 'Door code', 'text': '2222', 'addedAt': 1},
    accepted: null,
    why: KmHeldWhy.notEditor,
    seen: 'digest',
  );

  @override
  Future<List<KmLostVersion>> lostVersions() async => const [];

  /// What "Keep all" was asked to keep, and whether unsigned items are expected here.
  final keptAll = <Map<String, String?>>[];
  var unexpected = false;

  @override
  Future<bool> heldUnsignedUnexpected() async => unexpected;

  @override
  Future<List<String>> keepAllHeld(KlavidorTarget target, Map<String, String?> shown, {int? now, int? lastSyncAt}) async {
    keptAll.add(shown);
    held = [];
    return const [];
  }

  @override
  Future<void> keepHeld(KlavidorTarget target, String id, {String? seen, int? now, int? lastSyncAt}) async {
    kept.add(id);
    this.seen.add(seen);
    held = [];
  }
}

class _NotKeptHost extends Fake implements KmHost {
  _NotKeptHost(this.entryId);

  final String entryId;

  /// The notices the person closed.
  final closed = <KmNotKept>[];

  @override
  Future<void> forgetNotKept(Iterable<KmNotKept> shown) async => closed.addAll(shown);

  @override
  Future<List<KmNotKept>> notKept() async => closed.isNotEmpty
      ? const []
      : [
          (
            serverId: 'r1',
            address: 'https://replica.example.com',
            count: 1,
            latest: '2026-12-26T10:00:00Z',
            items: [(id: 's1', entryId: entryId, name: 'Door code')],
          ),
        ];

  @override
  Future<List<KmHeldItem>> heldItems() async => const [];
}

class _Values extends Fake implements KmVaultValues {
  final removed = <String>[];
  final stored = <String, Object?>{};

  @override
  void remove(String key) => removed.add(key);

  @override
  Future<Object?> load(String key) async => stored[key];

  @override
  Future<void> save(String key, Object? value) async => stored[key] = value;
}

class _RestoredHost extends Fake implements KmHost {
  final accepted = <String>[];

  @override
  final _Values values = _Values();

  @override
  Future<void> acceptRestored([String scope = klavidorScope]) async => accepted.add(scope);
}

/// A vault that syncs with Klavidor Server, its sheet open. [signedOut] records each sign-out the host is asked for.
Future<SyncSheetKit> _open(WidgetTester tester, {List<KlavidorTarget>? signedOut, bool unreachable = false, FakePushTokens? phone}) async {
  final push = phone ?? FakePushTokens.apns();
  addTearDown(push.close);
  final kit = SyncSheetKit();
  await kit.pump(
    tester,
    showSyncSheet,
    overrides: [
      pushTokensProvider.overrideWithValue(push),
      // A server that can't be reached is asked about its certificate: without opening a socket
      klavidorCertificateProbeProvider.overrideWithValue((server) async => null),
      klavidorSignOutProvider.overrideWithValue((target) async {
        signedOut?.add(target);
        if (unreachable) throw StateError('no route to host');
      }),
    ],
  );
  await kit.save(const SyncSettings(klavidor: _target));
  await kit.open(tester);
  return kit;
}

/// Counts the sign-outs asked of the host that syncs.
class _SignOutHost extends Fake implements KmHost {
  final signedOut = <KlavidorTarget>[];

  @override
  Future<void> signOut(KlavidorTarget target) async => signedOut.add(target);
}

void main() {
  testWidgets('signing out goes through the host that syncs, so that their renewals are one', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(tester, (context) => Future<void>.value());
    final host = _SignOutHost();
    kit.container.read(klavidorHostProvider.notifier).set(host);

    await kit.container.read(klavidorSignOutProvider)(_target);

    expect(host.signedOut, [_target]);
  });

  testWidgets('says who is signed in and where, and that nothing has synced yet', (tester) async {
    await _open(tester);

    expect(find.text(t('klavidor.on.body', {'host': 'kem.example.com:8443', 'email': 'me@example.com'})), findsOneWidget);
    expect(find.text(t('sync.status.never')), findsOneWidget);
    expect(button(tester, t('sync.now')).onPressed, isNotNull);
    expect(find.text(t('klavidor.on.hint')), findsOneWidget);
  });

  testWidgets('shows when the last sync went through, and how many items it left alone', (tester) async {
    final kit = await _open(tester);

    kit.sync.setScopeStatus(klavidorScope, ScopeStatus(lastSyncAt: testNow.millisecondsSinceEpoch, count: 3));
    await tester.pumpAndSettle();

    final when = syncTime(tester.element(find.byType(SyncSheet)), testNow.millisecondsSinceEpoch);
    expect(find.text(t('sync.status.synced', {'when': when})), findsOneWidget);
    expect(find.text(t('klavidor.on.left', {'count': 3})), findsOneWidget);
  });

  testWidgets('says that attached files the server refused are still only on this phone', (tester) async {
    final kit = await _open(tester);

    kit.sync.setScopeStatus(klavidorScope, ScopeStatus(lastSyncAt: testNow.millisecondsSinceEpoch, unsent: 2));
    await tester.pumpAndSettle();

    expect(find.text(t('sync.unsent', {'count': 2})), findsOneWidget);
  });

  testWidgets('names a space whose changes wait for new keys, and leads its Owner to them', (tester) async {
    final kit = await _open(tester);
    final space = uuid(0x5a);
    final everyone = uuid(0xe0);
    final alice = Person(1);
    final bob = Person(2);
    final chain = ChainBuilder(space)
      ..create(alice, collection: everyone)
      ..invite(alice, bob, grants: {everyone: CollectionPermission.edit})
      ..confirm(alice, bob)
      ..seal(alice, [const KeyRef.space(), KeyRef.collection(everyone)]);
    void hold() => kit.container.read(hiddenPasswordsProvider.notifier).remember(space, SpaceHold(chain: chain.state, account: alice.id));
    hold();
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('space-keys-wait')), findsNothing);

    chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);
    hold();
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('space-keys-wait')), findsOneWidget);
    expect(find.byKey(const ValueKey('space-keys-wait-open')), findsOneWidget);
    expect(find.text(t('space.keysWait.ask')), findsNothing);
  });

  testWidgets('says why a sync stopped, in words, and that the session ended', (tester) async {
    final kit = await _open(tester);

    kit.sync.setScopeStatus(klavidorScope, const ScopeStatus(problem: SyncProblem.sessionEnded));
    await tester.pumpAndSettle();

    expect(find.text(t('sync.problem.sessionEnded')), findsOneWidget);
    expect(find.text(t('klavidor.on.left', {'count': 0})), findsNothing);
  });

  testWidgets('asks before many removals, and passes the answer on', (tester) async {
    final kit = await _open(tester);
    kit.sync.setScopeStatus(klavidorScope, const ScopeStatus(problem: SyncProblem.removals, count: 7));
    await tester.pumpAndSettle();

    expect(find.text(t('sync.removals.body', {'count': 7})), findsOneWidget);
    await tapButton(tester, t('sync.removals.keep'));

    expect(kit.sync.removalChoice, RemovalChoice.keep);
  });

  testWidgets('with offline mode on, says sync is paused, keeps the last sync on show and cannot sync now', (tester) async {
    final kit = await _open(tester);
    kit.sync.setScopeStatus(klavidorScope, ScopeStatus(lastSyncAt: testNow.millisecondsSinceEpoch));
    await kit.setOffline(tester, true);

    expect(offlineAlert(t('sync.offline')), findsOneWidget);
    expect(button(tester, t('sync.now')).onPressed, isNull);
    expect(button(tester, t('sync.off')).onPressed, isNotNull, reason: 'turning sync off needs no network here');
    expect(kit.container.read(syncProvider).status[klavidorScope]?.problem, isNull);
  });

  testWidgets('the push switch starts on, and turning it off is kept in the settings', (tester) async {
    final kit = await _open(tester);
    expect(tester.widget<SwitchListTile>(find.widgetWithText(SwitchListTile, t('klavidor.push'))).value, isTrue);

    await tester.ensureVisible(find.text(t('klavidor.push')));
    await tester.pumpAndSettle();
    await tester.tap(find.text(t('klavidor.push')));
    await tester.pumpAndSettle();

    expect(tester.widget<SwitchListTile>(find.widgetWithText(SwitchListTile, t('klavidor.push'))).value, isFalse);
    expect(kit.settings?.klavidor?.push, isFalse);
    expect(kit.settings?.klavidor?.toJson()['push'], false);
    expect(
      const SyncSettings(klavidor: _target).toJson()['kemlock'],
      isNot(contains('push')),
      reason: 'on is the default, and not written',
    );
  });

  testWidgets('shows the items sync holds back and why, and keeps one only after it was shown', (tester) async {
    final kit = await _open(tester);
    final host = _HeldHost();
    kit.container.read(klavidorHostProvider.notifier).set(host);
    kit.sync.setScopeStatus(klavidorScope, const ScopeStatus(count: 1));
    await tester.pumpAndSettle();

    expect(find.text(t('space.held.item', {'named': 'yes', 'name': 'Door code'})), findsOneWidget);
    expect(find.text(t('held.why.notEditor')), findsOneWidget);
    expect(find.byKey(KlavidorHeldSection.keepKey('item-1')), findsNothing);
    await tester.ensureVisible(find.byKey(KlavidorHeldSection.showKey('item-1')));
    await tester.tap(find.byKey(KlavidorHeldSection.showKey('item-1')));
    await tester.pumpAndSettle();
    expect(find.text(t('space.held.notChecked')), findsOneWidget);
    await tester.ensureVisible(find.byKey(KlavidorHeldSection.keepKey('item-1')));
    await tester.tap(find.byKey(KlavidorHeldSection.keepKey('item-1')));
    await tester.pumpAndSettle();

    expect(host.kept, ['item-1']);
    expect(host.seen, ['digest']);
    expect(find.byKey(KlavidorHeldSection.keepKey('item-1')), findsNothing);
  });

  testWidgets('asks once about the items that carry no signature: each opens, and all are kept in one go', (tester) async {
    final kit = await _open(tester);
    final host = _HeldHost()
      ..unexpected = true
      ..held = [
        for (final (id, name) in [('item-1', 'Door code'), ('item-2', 'Alarm')])
          (id: id, kind: 'note', revision: 1, deleted: false, name: name, canKeep: false, why: KmHeldWhy.noSignature),
      ];
    kit.container.read(klavidorHostProvider.notifier).set(host);
    kit.sync.setScopeStatus(klavidorScope, const ScopeStatus(count: 1));
    await tester.pumpAndSettle();

    expect(find.text(t('klavidor.held.all.count', {'count': 2})), findsOneWidget);
    expect(find.text(t('klavidor.held.all.unexpected')), findsOneWidget);
    expect(find.byKey(KlavidorHeldSection.deleteKey('item-1')), findsNothing);
    await tester.ensureVisible(find.byKey(KlavidorHeldAll.openKey('item-1')));
    await tester.tap(find.byKey(KlavidorHeldAll.openKey('item-1')));
    await tester.pumpAndSettle();
    expect(find.text(t('space.held.notChecked')), findsOneWidget);
    expect(find.byKey(KlavidorHeldSection.deleteKey('item-1')), findsOneWidget);
    await tester.ensureVisible(find.byKey(KlavidorHeldAll.keepKey));
    await tester.tap(find.byKey(KlavidorHeldAll.keepKey));
    await tester.pumpAndSettle();

    expect(host.keptAll, [
      {'item-1': 'digest', 'item-2': 'digest'},
    ]);
    expect(host.kept, isEmpty);
    expect(find.byKey(KlavidorHeldAll.keepKey), findsNothing);
  });

  testWidgets('offers to save again an item whose change a server could not keep', (tester) async {
    final kit = await _open(tester);
    await kit.container.read(vaultControllerProvider.notifier).addNote(const SecureNote(id: 'n1', title: 'Door code', addedAt: 1000));
    final note = kit.container.read(vaultControllerProvider).notes.single;
    final host = _NotKeptHost(note.id);
    kit.container.read(klavidorHostProvider.notifier).set(host);
    kit.sync.setScopeStatus(klavidorScope, const ScopeStatus(count: 1));
    await tester.pumpAndSettle();
    expect(find.text(t('klavidor.notKept.body', {'count': 1, 'server': 'https://replica.example.com'})), findsOneWidget);

    await tester.ensureVisible(find.byKey(KlavidorNotKeptSection.saveKey('s1')));
    await tester.tap(find.byKey(KlavidorNotKeptSection.saveKey('s1')));
    await tester.pumpAndSettle();

    expect(find.text(t('klavidor.notKept.saved')), findsOneWidget);
    expect(kit.container.read(vaultControllerProvider).notes.single.changedAt, greaterThan(note.changedAt));

    await tester.ensureVisible(find.byKey(KlavidorNotKeptSection.closeKey));
    await tester.tap(find.byKey(KlavidorNotKeptSection.closeKey));
    await tester.pumpAndSettle();

    expect(host.closed.single.serverId, 'r1');
    expect(find.text(t('klavidor.notKept.title')), findsNothing);
  });

  group('a server that gave back an older copy', () {
    testWidgets('is taken as restored only once the person says so', (tester) async {
      final kit = await _open(tester);
      final host = _RestoredHost();
      kit.container.read(klavidorHostProvider.notifier).set(host);
      kit.sync.setScopeStatus(klavidorScope, const ScopeStatus(problem: SyncProblem.klavidorOlder));
      await tester.pumpAndSettle();

      await tapButton(tester, t('klavidor.restored.choose'));
      await tapButton(tester, t('changePw.cancel'));
      expect(host.accepted, isEmpty);

      await tapButton(tester, t('klavidor.restored.choose'));
      await tapButton(tester, t('klavidor.restored.confirm'));
      expect(host.accepted, [klavidorScope]);
    });

    testWidgets('of a space, keeps what that space’s cache saw deleted and nothing else of it', (tester) async {
      const space = '5a5a5a5a-0000-4000-8000-000000000001';
      const item = '00000000-0000-4000-8000-0000000000aa';
      final kit = await _open(tester);
      final host = _RestoredHost();
      host.values.stored[kmSentKey(kmSpaceCacheKey(space))] = {
        item: [
          [4, ''],
        ],
      };
      host.values.stored[kmSpaceCacheKey(space)] = KmCache(
        cursor: '7',
        items: {item: const KmCachedItem(revision: 3, kind: 'otp', keyVersion: 1, hash: '', deletedAt: 1000)},
      ).toJson();
      kit.container.read(klavidorHostProvider.notifier).set(host);
      kit.sync.setScopeStatus(space, const ScopeStatus(problem: SyncProblem.klavidorOlder));
      await tester.pumpAndSettle();

      await tapButton(tester, t('klavidor.restored.choose'));
      await tapButton(tester, t('klavidor.restored.confirm'));

      final kept = KmCache.fromJson(host.values.stored[kmSpaceCacheKey(space)]);
      expect(kept.cursor, isNull);
      expect(kept.items, isEmpty);
      expect(kept.restoredDeletions, {item: 1000});
      expect(host.values.stored[kmSentKey(kmSpaceCacheKey(space))], isNull, reason: 'what was sent before the restore');
      expect(host.values.removed, isEmpty);
      expect(host.accepted, isEmpty);
    });

    testWidgets('a space whose chain was cut says what is left to do', (tester) async {
      const space = '5a5a5a5a-0000-4000-8000-000000000001';
      final kit = await _open(tester);
      kit.sync.setScopeStatus(space, const ScopeStatus(problem: SyncProblem.spaceCantBeChecked));
      await tester.pumpAndSettle();

      expect(find.textContaining('has to make the space again'), findsOneWidget);
    });

    testWidgets('is not offered for a space a former editor signed last, which it says what to do about', (tester) async {
      const space = '5a5a5a5a-0000-4000-8000-000000000001';
      final kit = await _open(tester);
      kit.sync.setScopeStatus(space, const ScopeStatus(problem: SyncProblem.klavidorOlder, formerSigner: true));
      await tester.pumpAndSettle();

      expect(find.byKey(const ValueKey('klavidor-restored')), findsNothing);
      expect(find.text(t('sync.problem.spaceFormerSigner')), findsOneWidget);
    });

    testWidgets('is not offered for a server that only can’t be reached', (tester) async {
      final kit = await _open(tester);
      kit.sync.setScopeStatus(klavidorScope, const ScopeStatus(problem: SyncProblem.network));
      await tester.pumpAndSettle();

      expect(find.byKey(const ValueKey('klavidor-restored')), findsNothing);
    });
  });

  group('Turn off', () {
    testWidgets('drops an unfinished move, so the vault’s own entries don’t wait for it', (tester) async {
      final kit = await _open(tester, signedOut: []);
      final record = KmMoveStore(VaultKmValues(kit.vaultStore, kit.session));
      await record.save(
        const KmMoveRecord(source: 'vaultwarden', server: 'https://vault.example.com', home: 'home-1', mode: 'sealed', startedAt: 1),
      );

      await tapButton(tester, t('sync.off'));
      await tapButton(tester, t('sync.off.confirm'));

      expect(await record.load(), isNull);
      expect(kit.container.read(klavidorMoveProvider).unfinished, isFalse);
    });

    testWidgets('signs this phone out, deletes the session, the account and the cache, removes the target and keeps every entry', (
      tester,
    ) async {
      final signedOut = <KlavidorTarget>[];
      final kit = await _open(tester, signedOut: signedOut);
      for (final (i, name) in ['Larkspur Mail', 'Bank'].indexed) {
        await kit.vault.addLogin(Login(id: 'l$i', name: name, password: 'p$i', addedAt: 0));
      }
      for (final key in [keyKlavidorSession, keyKlavidorAccount, keyKlavidorCache]) {
        await kit.vaultStore.saveEncryptedValue(key, {'sealed': key}, kit.session);
      }
      kit.sync.setScopeStatus(klavidorScope, ScopeStatus(lastSyncAt: testNow.millisecondsSinceEpoch));
      await tester.pumpAndSettle();

      await tapButton(tester, t('sync.off'));
      await tapButton(tester, t('sync.off.confirm'));

      expect(signedOut, [_target]);
      expect(kit.settings?.klavidor, isNull);
      for (final key in [keyKlavidorSession, keyKlavidorAccount, keyKlavidorCache]) {
        expect(await kit.vaultStore.loadEncryptedValue(key, kit.session), isNull, reason: key);
      }
      expect(kit.vaultState.logins.map((login) => login.name), ['Larkspur Mail', 'Bank']);
      expect(kit.container.read(syncProvider).status, isNot(contains(klavidorScope)));
      expect(find.text(t('sync.connect')), findsOneWidget, reason: 'the setup is back');
    });

    testWidgets('says that the Secret Key leaves the phone, and offers to show it first', (tester) async {
      final kit = await _open(tester, signedOut: []);
      await VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session))
          .saveSecretKeyV2(Uri.parse(_target.home.url), _target.accountId, KmSecretKeyV2.generate());

      await tapButton(tester, t('sync.off'));

      expect(find.text(t('sync.off.secretKeyBody')), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('sync-off-show-secret-key')));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('secret-key-text')), findsOneWidget);
      expect(kit.settings?.klavidor, isNotNull, reason: 'nothing is turned off by looking');
    });

    testWidgets('says that a Secret Key it never heard back about leaves the phone too', (tester) async {
      final kit = await _open(tester, signedOut: []);
      await VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session))
          .savePending(Uri.parse(_target.home.url), _target.email, KmSecretKeyV2.generate());

      await tapButton(tester, t('sync.off'));

      expect(find.text(t('sync.off.pendingKeyBody')), findsOneWidget);
      expect(find.text(t('sync.off.secretKeyBody')), findsNothing);
      expect(find.byKey(const ValueKey('sync-off-show-secret-key')), findsNothing);
    });

    testWidgets('goes on when the server can’t be reached: the phone signs out anyway', (tester) async {
      final signedOut = <KlavidorTarget>[];
      final push = FakePushTokens.apns();
      final kit = await _open(tester, signedOut: signedOut, unreachable: true, phone: push);
      await kit.vaultStore.saveEncryptedValue(keyKlavidorSession, {'tokens': 'x'}, kit.session);

      await tapButton(tester, t('sync.off'));
      await tapButton(tester, t('sync.off.confirm'));

      expect(signedOut, hasLength(1));
      expect(kit.settings?.klavidor, isNull);
      expect(await kit.vaultStore.loadEncryptedValue(keyKlavidorSession, kit.session), isNull);
      expect(push.calls, contains('stop'), reason: 'the server that was not told would go on waking the phone');
    });

    testWidgets('leaves the push address to the phone’s other vaults', (tester) async {
      final push = FakePushTokens.apns();
      final kit = await _open(tester, phone: push);
      kit.kv.setItem('backmycodes_vault_config::other', '{}');

      await tapButton(tester, t('sync.off'));
      await tapButton(tester, t('sync.off.confirm'));

      expect(kit.settings?.klavidor, isNull);
      expect(push.calls, isNot(contains('stop')));
    });

    testWidgets('asks first, and Cancel leaves sync and the session as they are', (tester) async {
      final signedOut = <KlavidorTarget>[];
      final kit = await _open(tester, signedOut: signedOut);
      await kit.vaultStore.saveEncryptedValue(keyKlavidorSession, {'tokens': 'x'}, kit.session);

      await tapButton(tester, t('sync.off'));
      expect(find.text(t('sync.off.title')), findsOneWidget);
      await tapButton(tester, t('changePw.cancel'));

      expect(signedOut, isEmpty);
      expect(kit.settings?.klavidor, _target);
      expect(await kit.vaultStore.loadEncryptedValue(keyKlavidorSession, kit.session), {'tokens': 'x'});
    });

    testWidgets('leaves WebDAV spaces and the other sealed values alone', (tester) async {
      final kit = await _open(tester);
      await kit.vaultStore.saveEncryptedValue(keyOtherSealed, {'a': 1}, kit.session);

      await tapButton(tester, t('sync.off'));
      await tapButton(tester, t('sync.off.confirm'));

      expect(await kit.vaultStore.loadEncryptedValue(keyOtherSealed, kit.session), {'a': 1});
    });
  });
}

/// A sealed value of another feature, which turning Klavidor Server sync off must not touch.
const keyOtherSealed = 'backmycodes_another_feature';
