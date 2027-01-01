// What a replacement of the vault key left of a trusted phone's keys: settled from the account kept on this phone, never
// while a run is unfinished.
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/account/rotation_trust.dart';
import 'package:klavidor/features/sync/klavidor/km_account.dart';
import 'package:klavidor/features/sync/klavidor/km_session.dart';
import 'package:klavidor/platform/device_keys.dart';

import '../../../fakes/fake_device_keys.dart';
import '../klavidor/fake_klavidor_accounts.dart';
import '../klavidor/km_phone_kit.dart';

const _accountId = '00000000-0000-4000-8000-000000000001';
const _old = 'trust2.main.$_accountId';
const _made = 'trust3.main.$_accountId';

void main() {
  late FakeDeviceKeys keys;
  late DeviceKeysWrapper wrapper;
  late KmMemoryValues values;
  late KmTestAccount account;

  setUpAll(() async => account = await KmTestAccount.create(_accountId));

  /// A record of a run that made [_made] for version 2, on a phone whose account is at [at].
  Future<void> noted({Object spare = const [_old], int at = 2}) async {
    await values.save(
      keyKlavidorAccount,
      KmAccount(
        accountId: _accountId,
        keyVersion: at,
        rootKey: account.root,
        kx1PrivateKey: account.kx1.privateKey,
        sig1PrivateKey: account.sig1.privateKey,
        kx1PublicKey: account.kx1.publicKey,
        sig1PublicKey: account.sig1.publicKey,
        opaqueEnrolled: true,
      ).toJson(),
    );
    await values.save(keyRotationTrust, {'made': _made, 'spare': spare, 'keyVersion': 2, 'accountId': _accountId});
  }

  setUp(() async {
    keys = FakeDeviceKeys();
    wrapper = DeviceKeysWrapper(keys, protection: 'secure-enclave');
    values = KmMemoryValues();
    for (final tag in [_old, _made]) {
      await wrapper.createAndWrap(tag, Uint8List(32));
    }
  });

  Future<bool> settle({Object? pending, bool running = false}) =>
      settleRotationTrustKeys(values, wrapper, pending: () async => pending, running: running);

  test('nothing is settled while a run is unfinished', () async {
    await noted();

    expect(await settle(pending: 'a run'), isFalse);

    expect(keys.wrapping.keys, unorderedEquals([_old, _made]));
    expect(values.values[keyRotationTrust], isNotNull);
  });

  test('asking for a copy again drops the key the last try made, and only that one', () async {
    await noted();

    expect(await settle(pending: 'a run', running: true), isTrue);

    expect(keys.wrapping.keys, [_old]);
    expect(values.values[keyRotationTrust], isNull);
  });

  test('once the account has the new keys, the keys from before go', () async {
    await noted();

    expect(await settle(), isTrue);

    expect(keys.wrapping.keys, [_made]);
  });

  test('a record an earlier version wrote, with one spare, is settled too', () async {
    await noted(spare: _old);

    expect(await settle(), isTrue);

    expect(keys.wrapping.keys, [_made]);
  });

  test('a run that installed nothing loses only the key it made', () async {
    await noted(at: 1);

    expect(await settle(), isTrue);

    expect(keys.wrapping.keys, [_old]);
  });

  test('the keys from before stay when the one the run made is gone or dead', () async {
    await noted();
    keys.dead.add(_made);

    expect(await settle(), isTrue);

    expect(keys.wrapping.keys, contains(_old));
  });

  test('with no record there is nothing to do', () async {
    expect(await settle(), isFalse);
    expect(keys.wrapping, hasLength(2));
  });
}
