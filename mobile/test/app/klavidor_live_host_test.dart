// The live socket of Klavidor Server opens while the app is in front, also when the host was built under a system prompt.
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/app/klavidor_live_host.dart';
import 'package:klavidor/features/sync/account/account_rotation.dart';
import 'package:klavidor/features/sync/klavidor/km_host.dart';
import 'package:klavidor/features/sync/klavidor/km_live.dart';
import 'package:klavidor/features/sync/klavidor/km_models.dart';
import 'package:klavidor/features/sync/klavidor/km_rotation.dart';
import 'package:klavidor/features/sync/klavidor/km_trust.dart';
import 'package:klavidor/features/sync/klavidor_flow.dart';
import 'package:klavidor/features/sync/sync.dart';
import 'package:klavidor/features/sync/sync_store.dart';
import 'package:klavidor/platform/device_keys.dart';
import 'package:material_ui/material_ui.dart';

import '../fakes/fake_device_keys.dart';
import '../features/sync/klavidor/fake_klavidor_accounts.dart';
import '../features/sync/klavidor/km_phone_kit.dart';
import '../features/sync/sync_screen_kit.dart';

const _target = KlavidorTarget(
  accountId: '00000000-0000-4000-8000-000000000001',
  email: 'me@example.com',
  servers: [KlavidorServer(url: 'https://kem.example.com')],
  deviceId: '00000000-0000-4000-8000-0000000000d1',
);

/// Counts the upgrades asked for, and never answers one.
class _Host extends Fake implements KmHost {
  var asked = 0;

  @override
  Future<KmLiveUpgrade> liveUpgrade(KlavidorTarget target) {
    asked++;
    return Completer<KmLiveUpgrade>().future;
  }
}

/// Answers every upgrade, so what happens next is up to the connector.
class _ReadyHost extends Fake implements KmHost {
  @override
  Future<KmLiveUpgrade> liveUpgrade(KlavidorTarget target) async =>
      KmLiveUpgrade(url: Uri.parse('wss://kem.example.com/kem/v1/live'), headers: const {});
}

/// A replacement of the vault key that isn't over.
class _Unfinished extends KlavidorRotations {
  const _Unfinished();

  @override
  Future<KmRotationPending?> pending(KmVaultValues values) async =>
      (fromVersion: 1, toVersion: 2, createdAt: DateTime(2027), unreadable: false, otherAccount: false);
}

void main() {
  testWidgets('a trust key that stopped working is made again, with a new copy for the server', (tester) async {
    final account = (await tester.runAsync(() => KmTestAccount.create(_target.accountId)))!;
    final server = FakeKlavidorAccountServer(userId: account.userId)..keyCopy = {'wrappedKey': 'AAAA', 'protection': 'keystore'};
    final host = await signedInHost(server, account);
    final keys = FakeDeviceKeys(protection: 'keystore');
    final tag = 'trust2.main.${_target.accountId}';
    await keys.create(tag, DeviceKeyUse.wrapping);
    keys.dead.add(tag);
    final kit = SyncSheetKit();
    await kit.pump(
      tester,
      (context) => showDialog<void>(
        context: context,
        builder: (_) => const KlavidorLiveHost(child: SizedBox()),
      ),
      overrides: [
        deviceKeysProvider.overrideWithValue(keys),
        klavidorTrustProvider.overrideWithValue(KmTrust(wrapper: DeviceKeysWrapper(keys, protection: 'keystore'))),
      ],
    );
    await kit.save(const SyncSettings(klavidor: _target));
    kit.container.read(klavidorHostProvider.notifier).set(host);

    await kit.open(tester);
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 100)));
    await tester.pump();

    expect(server.keyCopy!['wrappedKey'], isNot('AAAA'));
    expect(await keys.usable('$tag.2'), isTrue);
  });

  for (final unfinished in [false, true]) {
    testWidgets(
      unfinished
          ? 'no trusted key is moved while a replacement of the vault key is unfinished'
          : 'an iPhone trusted with an earlier key is moved to a trust3 one, asking nothing',
      (tester) async {
        final account = (await tester.runAsync(() => KmTestAccount.create(_target.accountId)))!;
        final server = FakeKlavidorAccountServer(userId: account.userId)..keyCopy = {'wrappedKey': 'AAAA', 'protection': 'secure-enclave'};
        final host = await signedInHost(server, account);
        final keys = FakeDeviceKeys();
        final tag = 'trust2.main.${_target.accountId}';
        final newest = 'trust3.main.${_target.accountId}';
        await keys.create(tag, DeviceKeyUse.wrapping);
        final kit = SyncSheetKit();
        await kit.pump(
          tester,
          (context) => showDialog<void>(
            context: context,
            builder: (_) => const KlavidorLiveHost(child: SizedBox()),
          ),
          overrides: [
            deviceKeysProvider.overrideWithValue(keys),
            klavidorTrustProvider.overrideWithValue(KmTrust(wrapper: DeviceKeysWrapper(keys, protection: 'secure-enclave'))),
            if (unfinished) klavidorRotationsProvider.overrideWithValue(const _Unfinished()),
          ],
        );
        await kit.save(const SyncSettings(klavidor: _target));
        kit.container.read(klavidorHostProvider.notifier).set(host);

        await kit.open(tester);
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 200)));
        await tester.pump();

        expect(await keys.usable(newest), !unfinished);
        expect(await keys.usable(tag), unfinished);
        expect(server.keyCopy!['wrappedKey'] == 'AAAA', unfinished);
        expect(keys.calls.where((call) => call.startsWith('unwrap')), isEmpty);
      },
    );
  }

  testWidgets('an iPhone whose stored copy no key here opens gets a new one', (tester) async {
    final account = (await tester.runAsync(() => KmTestAccount.create(_target.accountId)))!;
    // As a server restored from an older backup holds one
    final server = FakeKlavidorAccountServer(userId: account.userId)..keyCopy = {'wrappedKey': 'AAAA', 'protection': 'secure-enclave'};
    final host = await signedInHost(server, account);
    final keys = FakeDeviceKeys();
    final first = 'trust3.main.${_target.accountId}';
    await keys.create(first, DeviceKeyUse.wrapping);
    final kit = SyncSheetKit();
    await kit.pump(
      tester,
      (context) => showDialog<void>(
        context: context,
        builder: (_) => const KlavidorLiveHost(child: SizedBox()),
      ),
      overrides: [
        deviceKeysProvider.overrideWithValue(keys),
        klavidorTrustProvider.overrideWithValue(KmTrust(wrapper: DeviceKeysWrapper(keys, protection: 'secure-enclave'))),
      ],
    );
    await kit.save(const SyncSettings(klavidor: _target));
    kit.container.read(klavidorHostProvider.notifier).set(host);

    await kit.open(tester);
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 200)));
    await tester.pump();

    expect(server.keyCopy!['wrappedKey'], isNot('AAAA'));
    expect(await keys.usable('$first.2'), isTrue);
    expect(keys.calls.where((call) => call.startsWith('unwrap')), isEmpty);
  });

  testWidgets('opens the socket on a resume that follows no show', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(
      tester,
      (context) => showDialog<void>(
        context: context,
        builder: (_) => const KlavidorLiveHost(child: SizedBox()),
      ),
    );
    await kit.save(const SyncSettings(klavidor: _target));
    final host = _Host();
    kit.container.read(klavidorHostProvider.notifier).set(host);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);

    await kit.open(tester);
    expect(host.asked, 0);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(host.asked, 1);
  });

  testWidgets('signing in again opens a new socket at once', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(
      tester,
      (context) => showDialog<void>(
        context: context,
        builder: (_) => const KlavidorLiveHost(child: SizedBox()),
      ),
    );
    await kit.save(const SyncSettings(klavidor: _target));
    final host = _Host();
    kit.container.read(klavidorHostProvider.notifier).set(host);
    await kit.open(tester);
    expect(host.asked, 1);

    await kit.save(SyncSettings(klavidor: _target.copyWith(deviceId: '00000000-0000-4000-8000-0000000000d2')));
    await tester.pumpAndSettle();

    expect(host.asked, 2);
  });

  testWidgets('a sync runs once the server can not be reached, and again when the socket opens', (tester) async {
    final kit = SyncSheetKit()..live.refuse = true;
    await kit.pump(
      tester,
      (context) => showDialog<void>(
        context: context,
        builder: (_) => const KlavidorLiveHost(child: SizedBox()),
      ),
    );
    await kit.save(const SyncSettings(klavidor: _target));
    var asked = 0;
    kit.container.read(syncProvider.notifier).onSyncRequest(({changed = false}) => asked++);
    kit.container.read(klavidorHostProvider.notifier).set(_ReadyHost());
    await kit.open(tester);
    expect(asked, 0, reason: 'one failure may be nothing');

    await tester.pump(KmLive.firstDelay);
    await tester.pumpAndSettle();
    expect(asked, 1, reason: 'the second in a row lets a sync find the next server');

    await tester.pump(KmLive.firstDelay * 2);
    await tester.pumpAndSettle();
    expect(asked, 1, reason: 'once for each outage');

    kit.live.refuse = false;
    await tester.pump(KmLive.firstDelay * 4);
    await tester.pumpAndSettle();
    expect(asked, 2, reason: 'what changed while no socket was open');
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('a sync that reaches the server again opens the socket at once, whatever it backed off by', (tester) async {
    final kit = SyncSheetKit()..live.refuse = true;
    await kit.pump(
      tester,
      (context) => showDialog<void>(
        context: context,
        builder: (_) => const KlavidorLiveHost(child: SizedBox()),
      ),
    );
    await kit.save(const SyncSettings(klavidor: _target));
    final sync = kit.container.read(syncProvider.notifier);
    var asked = 0;
    sync.onSyncRequest(({changed = false}) => asked++);
    kit.container.read(klavidorHostProvider.notifier).set(_ReadyHost());
    await kit.open(tester);
    for (var i = 0; i < 5; i++) {
      await tester.pump(KmLive.firstDelay * (1 << i));
      await tester.pumpAndSettle();
    }
    sync.setScopeStatus(klavidorScope, const ScopeStatus(problem: SyncProblem.network));
    await tester.pumpAndSettle();
    asked = 0;

    kit.live.refuse = false;
    sync.setScopeStatus(klavidorScope, const ScopeStatus(lastSyncAt: 1));
    await tester.pumpAndSettle();
    expect(asked, 1, reason: 'the socket opened, and a sync follows');
    await tester.pumpWidget(const SizedBox());
  });
}
