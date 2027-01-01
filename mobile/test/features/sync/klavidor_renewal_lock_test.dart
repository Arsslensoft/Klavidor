// A renewal of the server's token that is still out when the vault locks.
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/klavidor/km_session.dart';
import 'package:klavidor/features/sync/klavidor_host_factory.dart';
import 'package:klavidor/features/sync/sync.dart' show SyncSettings;
import 'package:klavidor/features/sync/sync_sheet.dart';
import 'package:klavidor/features/sync/sync_store.dart';
import 'package:klavidor/vault/lock_safe_vault_store.dart';
import 'package:klavidor/vault/vault_providers.dart';

import 'account/account_kit.dart' show accountTarget;
import 'klavidor/km_signed_in_vault.dart';
import 'sync_screen_kit.dart';

void main() {
  testWidgets('what a renewal gets after the lock is sealed, and nothing else is', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(tester, showSyncSheet);
    await tester.runAsync(() async {
      final values = VaultKmValues(kit.vaultStore, kit.session, sameVault: () => true);
      final renewal = Completer<void>();
      values.keepForRenewal(renewal.future);
      kit.session.wipe();

      await values.save(keyKlavidorSession, {'token': 'next'});
      await expectLater(values.save('backmycodes_test_value', 1), throwsStateError);
      renewal.complete();
      await Future<void>.delayed(Duration.zero);
      await expectLater(values.save(keyKlavidorSession, {'token': 'late'}), throwsStateError);

      final opened = await kit.vaultStore.unlockVault('pw');
      expect(await kit.vaultStore.loadEncryptedValue(keyKlavidorSession, opened), {'token': 'next'});
    });
  });

  testWidgets('a lock calls what waits for the key before it is wiped, the sync’s host among it', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(tester, showSyncSheet, syncHost: true);
    final hooks = kit.container.read(beforeLockProvider);
    expect(hooks, hasLength(1));
    expect(kit.container.read(klavidorHostProvider)?.values, isA<VaultKmValues>().having((v) => v.sameVault?.call(), 'same vault', isTrue));
    bool? live;
    hooks.add(() => live = !sessionWiped(kit.session));

    kit.vault.lock();
    await tester.pumpAndSettle();

    expect(live, isTrue);
  });

  testWidgets('a host that replaces another reads the session once the other’s renewal is saved', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(tester, showSyncSheet);
    await tester.runAsync(() async {
      final server = await SignedInVault.on(kit);
      final old = server.host();
      final next = server.host();
      final out = server.signOut(old);
      await server.asked();

      Object? read;
      final reading = next.values.load(keyKlavidorSession).then((value) => read = value);
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(read, isNull);

      server.answer();
      await reading;
      expect(KmSession.fromJson(read! as Map<String, Object?>).tokens.refresh, isNot(server.refresh));
      await out;
    });
  });

  testWidgets('a retired host is held until its renewal is saved, and no longer', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(tester, showSyncSheet);
    await tester.runAsync(() async {
      final server = await SignedInVault.on(kit);
      final renewing = server.host();
      final idle = server.host();
      final out = server.signOut(renewing);
      await server.asked();

      kmRetire(renewing);
      kmRetire(idle);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(kmHostsOf(kit.session), [renewing]);

      server.answer();
      await out;
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(kmHostsOf(kit.session), isEmpty);
    });
  });

  testWidgets('a lock saves what a host that offline mode stopped is still renewing', (tester) async {
    final kit = SyncSheetKit();
    late final SignedInVault server;
    await kit.pump(
      tester,
      showSyncSheet,
      syncHost: true,
      overrides: [klavidorClientFactoryProvider.overrideWithValue((pin) => server.server.client)],
    );
    await tester.runAsync(() async => server = await SignedInVault.on(kit, account: true));
    await kit.save(const SyncSettings(klavidor: accountTarget));
    Future<void> until(bool Function() done) async {
      for (var i = 0; i < 300 && !done(); i++) {
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        await tester.pump(const Duration(milliseconds: 10));
      }
      expect(done(), isTrue);
    }

    await until(() => server.renewals == 1);
    await kit.setOffline(tester, true);
    kit.vault.lock();
    await tester.pumpAndSettle();
    server.answer();
    await until(() => kmHostsOf(kit.session).isEmpty);

    final kept = await tester.runAsync(() async {
      final opened = await kit.vaultStore.unlockVault('pw');
      return kit.vaultStore.loadEncryptedValue(keyKlavidorSession, opened);
    });
    expect(KmSession.fromJson(kept! as Map<String, Object?>).tokens.refresh, isNot(server.refresh));
  });

  testWidgets('a lock leaves no host, and its tokens, behind', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(tester, showSyncSheet, syncHost: true);
    expect(kmHostsOf(kit.session), hasLength(1));

    kit.vault.lock();
    await tester.pumpAndSettle();

    expect(kmHostsOf(kit.session), isEmpty);
  });
}
