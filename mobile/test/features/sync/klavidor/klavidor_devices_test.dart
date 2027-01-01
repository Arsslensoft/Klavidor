// The devices list (add-klavidor-server-sync, task 9.4): each device's last use,
// this phone marked, a device or all the others signed out, and this phone's trust removed.
// A sign-in request that waits is listed over them.
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/generator/word_list.dart';
import 'package:klavidor/features/sync/klavidor/km_models.dart';
import 'package:klavidor/features/sync/klavidor/km_phrase.dart';
import 'package:klavidor/features/sync/klavidor/km_trust.dart';
import 'package:klavidor/features/sync/klavidor_devices.dart';
import 'package:klavidor/features/sync/klavidor_flow.dart';
import 'package:klavidor/features/sync/sync.dart';
import 'package:klavidor/features/sync/sync_messages.dart';
import 'package:klavidor/features/sync/sync_store.dart';
import 'package:klavidor/platform/device_keys.dart';
import 'package:material_ui/material_ui.dart' show TextButton, ValueKey;

import '../../../fakes/fake_device_keys.dart';
import '../../../flows/flow_kit.dart' show tapOn;
import '../../../helpers/test_app.dart';
import '../sync_screen_kit.dart';
import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';
import 'km_phone_kit.dart';

const _target = KlavidorTarget(
  accountId: '00000000-0000-4000-8000-000000000001',
  email: 'me@example.com',
  servers: [KlavidorServer(url: 'https://kem.example.com')],
  deviceId: FakeKlavidorServer.deviceId,
);

late KmTestAccount _test;

final _words = parseWordList(File('assets/data/eff_large_wordlist.txt').readAsStringSync());

final Map<String, Object?> _phone = {
  'id': 'dev-1',
  'name': 'Klavidor on Pixel 9',
  'kind': 'kemlock-android',
  'createdAt': '2026-11-01T08:00:00Z',
  'lastSeenAt': '2026-11-22T09:00:00Z',
  'current': true,
  'trusted': false,
};

final Map<String, Object?> _extension = {
  'id': 'dev-2',
  'name': 'Klavidor extension',
  'kind': 'kemlock-browser',
  'createdAt': '2026-10-01T08:00:00Z',
  'lastSeenAt': '2026-11-20T09:00:00Z',
  'current': false,
  'trusted': false,
};

final Map<String, Object?> _laptop = {
  'id': 'dev-3',
  'name': 'Firefox on Linux',
  'kind': 'kemlock-web',
  'createdAt': '2026-10-05T08:00:00Z',
  'lastSeenAt': '2026-11-21T09:00:00Z',
  'current': false,
  'trusted': false,
};

typedef _Opened = ({SyncSheetKit kit, FakeKlavidorAccountServer server, FakeDeviceKeys keys});

Future<_Opened> _open(
  WidgetTester tester,
  List<Map<String, Object?>> devices, {
  bool unreachable = false,
  List<FakeApproval> requests = const [],
  bool? allowRequests,
  FakeDeviceKeys? keys,
}) async {
  final server = FakeKlavidorAccountServer(userId: _test.userId)
    ..allowDeviceRequests = allowRequests
    ..deviceList = devices
    ..approvalWords = _words;
  for (final request in requests) {
    server.approvals[request.id] = request;
  }
  final host = await signedInHost(server, _test);
  final held = keys ?? FakeDeviceKeys();
  final kit = SyncSheetKit();
  await kit.pump(
    tester,
    showKlavidorDevices,
    overrides: [
      klavidorHostProvider.overrideWith(() => KmHostHolder(host)),
      wordListProvider.overrideWith((ref) => _words),
      deviceKeysProvider.overrideWithValue(held),
      klavidorTrustProvider.overrideWithValue(KmTrust(wrapper: DeviceKeysWrapper(held, protection: 'secure-enclave'))),
    ],
  );
  await kit.save(const SyncSettings(klavidor: _target));
  if (unreachable) server.respond = (request) async => throw StateError('no route to host');
  await kit.open(tester);
  return (kit: kit, server: server, keys: held);
}

String _when(WidgetTester tester, String iso) =>
    syncTime(tester.element(find.byType(KlavidorDevicesSheet)), DateTime.parse(iso).millisecondsSinceEpoch);

void main() {
  setUpAll(() async {
    _test = await KmTestAccount.create('00000000-0000-4000-8000-000000000001');
  });

  testWidgets('a sign-in request that waits is listed, and opens in the approval sheet again', (tester) async {
    final publicKey = Uint8List.fromList(List.filled(1600, 1));
    final request = FakeApproval(
      id: 'b0000000-0000-4000-8000-000000000001',
      publicKey: publicKey,
      jkt: 'other-device',
      deviceName: 'Firefox on Linux',
      createdAt: DateTime.now(),
      phrase: approvalPhrase(publicKey, _words),
    );
    final opened = await _open(tester, [_phone], requests: [request]);

    expect(find.text(t('klavidor.approval.from.android')), findsOneWidget);
    expect(find.text(t('klavidor.approval.calls', {'name': 'Firefox on Linux'})), findsOneWidget);
    await tapButton(tester, t('klavidor.devices.request.open'));

    expect(find.byKey(const ValueKey('approval-words')), findsOneWidget);
    expect(opened.server.answers, isEmpty, reason: 'looking answers nothing');
  });

  testWidgets('one row for a phone, with its date, and this phone marked', (tester) async {
    await _open(tester, [_phone]);

    expect(find.text('Klavidor on Pixel 9'), findsOneWidget);
    expect(find.text(t('klavidor.devices.thisPhone')), findsOneWidget);
    expect(find.text(t('klavidor.devices.lastSeen', {'when': _when(tester, '2026-11-22T09:00:00Z')})), findsOneWidget);
    expect(find.text(t('klavidor.devices.signOut')), findsNothing, reason: 'this phone is signed out by turning sync off');
  });

  testWidgets('a device never seen shows "never"', (tester) async {
    await _open(tester, [
      _phone,
      {..._extension, 'lastSeenAt': null},
    ]);

    expect(find.text('Klavidor extension'), findsOneWidget);
    expect(find.text(t('klavidor.devices.lastSeen', {'when': t('klavidor.devices.never')})), findsOneWidget);
  });

  testWidgets('"Sign out" stands at the end of its device\'s own row', (tester) async {
    await _open(tester, [_phone, _extension]);

    final name = tester.getRect(find.text('Klavidor extension'));
    final button = tester.getRect(find.widgetWithText(TextButton, t('klavidor.devices.signOut')));
    final seen = tester.getRect(find.text(t('klavidor.devices.lastSeen', {'when': _when(tester, _extension['lastSeenAt']! as String)})));
    expect(button.left, greaterThan(name.left));
    expect(button.center.dy, inInclusiveRange(name.top, seen.bottom));
    // Its words end where "This phone" does
    expect(
      tester.getRect(find.text(t('klavidor.devices.signOut'))).right,
      moreOrLessEquals(tester.getRect(find.text(t('klavidor.devices.thisPhone'))).right, epsilon: 1),
    );
  });

  testWidgets('nothing is signed out until the person confirms', (tester) async {
    final opened = await _open(tester, [_phone, _extension]);

    await tapButton(tester, t('klavidor.devices.signOut'));

    expect(opened.server.signedOut, isEmpty);
  });

  testWidgets('signing out a device ends it by its id', (tester) async {
    final opened = await _open(tester, [_phone, _extension]);

    await tapButton(tester, t('klavidor.devices.signOut'));
    await tapButton(tester, t('klavidor.devices.confirm'));

    expect(opened.server.signedOut, ['dev-2']);
  });

  testWidgets('"Sign out everywhere else" ends every other device and never this phone', (tester) async {
    final opened = await _open(tester, [_phone, _extension, _laptop]);

    await tapButton(tester, t('klavidor.devices.signOutOthers'));
    await tapButton(tester, t('klavidor.devices.confirm'));

    expect(opened.server.signedOut, ['dev-2', 'dev-3']);
  });

  testWidgets('sign-in requests are turned off without a proof', (tester) async {
    final opened = await _open(tester, [_phone], allowRequests: true);
    // A server that has the setting says so
    opened.server.features = [...opened.server.features, 'approval-proof'];

    await tester.tap(find.text(t('klavidor.devices.requests.allow')));
    await tester.pumpAndSettle();

    expect(opened.server.profilePatches, [
      {'allowDeviceRequests': false},
    ]);
    expect(find.byKey(const ValueKey('requests-allow-confirm')), findsNothing);
  });

  testWidgets('sign-in requests are turned on with a proof of the account', (tester) async {
    final opened = await _open(tester, [_phone], allowRequests: false);
    opened.server
      ..features = [...opened.server.features, 'approval-proof']
      ..twoStepMethods = const [
        {'method': 'totp', 'enabled': true},
      ];

    await tapOn(tester, find.text(t('klavidor.devices.requests.allow')));
    await tester.enterText(find.byKey(const ValueKey('account-proof')), '123456');
    await tester.pump();
    await tapOn(tester, find.byKey(const ValueKey('requests-allow-confirm')));

    expect(opened.server.profilePatches, [
      {'allowDeviceRequests': true, 'proof': '123456'},
    ]);
  });

  testWidgets('turning them on with a sign-in too old says to sign in again, not to add a passkey', (tester) async {
    final opened = await _open(tester, [_phone], allowRequests: false);
    opened.server
      ..features = [...opened.server.features, 'approval-proof']
      ..twoStepMethods = const [
        {'method': 'totp', 'enabled': true},
      ]
      ..profileRefusal = 'sign-in-again';

    await tapOn(tester, find.text(t('klavidor.devices.requests.allow')));
    await tester.enterText(find.byKey(const ValueKey('account-proof')), '123456');
    await tester.pump();
    await tapOn(tester, find.byKey(const ValueKey('requests-allow-confirm')));

    expect(find.text(t('klavidor.devices.requests.signInAgain')), findsOneWidget);
  });

  testWidgets('a device names the one that approved it, and both can be signed out at once', (tester) async {
    final opened = await _open(tester, [
      _phone,
      _extension,
      {..._laptop, 'approvedBy': 'dev-2'},
    ]);

    expect(find.text(t('klavidor.devices.approvedBy', {'name': 'Klavidor extension'})), findsOneWidget);
    await tapButton(tester, t('klavidor.devices.signOutBoth'));
    await tapButton(tester, t('klavidor.devices.confirm'));

    expect(opened.server.signedOut, ['dev-3', 'dev-2']);
  });

  testWidgets('a device this phone approved says so, with its own sign out only', (tester) async {
    await _open(tester, [
      _phone,
      {..._extension, 'approvedBy': 'dev-1'},
    ]);

    expect(find.text(t('klavidor.devices.approvedByThis')), findsOneWidget);
    expect(find.text(t('klavidor.devices.signOutBoth')), findsNothing);
  });

  testWidgets('a device that is already signed out doesn’t keep the others signed in', (tester) async {
    final opened = await _open(tester, [_phone, _extension, _laptop]);
    opened.server.goneDevices.add('dev-2');

    await tapButton(tester, t('klavidor.devices.signOutOthers'));
    await tapButton(tester, t('klavidor.devices.confirm'));

    expect(opened.server.signedOut, ['dev-3']);
  });

  testWidgets('removing trust deletes the hardware key and the copy on the server', (tester) async {
    final opened = await _open(tester, [
      {..._phone, 'trusted': true},
    ]);
    opened.server.keyCopy = {'wrappedKey': 'AAAA', 'protection': 'secure-enclave'};
    final tag = kmTrustTag(opened.kit.vaultState.vault.id, _target.accountId);

    await tapButton(tester, t('klavidor.devices.removeTrust'));

    expect(opened.keys.calls, contains('delete $tag'));
    expect(opened.server.keyCopy, isNull);
    expect(find.text(t('klavidor.devices.trustRemoved')), findsOneWidget);
  });

  testWidgets('says trusted only while this phone’s key still works', (tester) async {
    final keys = FakeDeviceKeys();
    await keys.create('trust2.main.${_target.accountId}', DeviceKeyUse.wrapping);
    await _open(tester, [
      {..._phone, 'trusted': true},
    ], keys: keys);

    expect(find.text(t('klavidor.devices.trusted')), findsOneWidget);
    expect(find.text(t('klavidor.devices.trustDead')), findsNothing);
  });

  testWidgets('a key that died with the screen lock is said, and the phone is not called trusted', (tester) async {
    final keys = FakeDeviceKeys();
    await keys.create('trust2.main.${_target.accountId}', DeviceKeyUse.wrapping);
    keys.dead.add('trust2.main.${_target.accountId}');
    await _open(tester, [
      {..._phone, 'trusted': true},
    ], keys: keys);

    expect(find.text(t('klavidor.devices.trusted')), findsNothing);
    expect(find.text(t('klavidor.devices.trustDead')), findsOneWidget);
    expect(find.text(t('klavidor.devices.removeTrust')), findsOneWidget);
  });

  testWidgets('a phone that is not trusted has no trust to remove', (tester) async {
    await _open(tester, [_phone]);

    expect(find.text(t('klavidor.devices.removeTrust')), findsNothing);
  });

  testWidgets('says so when the list cannot be read', (tester) async {
    await _open(tester, [_phone], unreachable: true);

    expect(find.text(t('klavidor.devices.failed')), findsOneWidget);
  });
}
