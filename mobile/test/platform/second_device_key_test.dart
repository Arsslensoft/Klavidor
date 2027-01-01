import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/account/encoding.dart';
import 'package:klavidor/features/sync/klavidor/km_device_proof.dart';
import 'package:klavidor/features/sync/klavidor/km_host.dart' show KmFlushedValues, KmVaultValues;
import 'package:klavidor/features/sync/klavidor/km_session.dart' show keyKlavidorSession;
import 'package:klavidor/platform/device_keys.dart';
import 'package:klavidor/platform/second_device_key.dart';
import 'package:klavidor_core/crypto/ml_dsa_provider.dart';

import '../fakes/fake_device_keys.dart';

/// A phone whose hardware holds the second key too: the public half and a signature by a seed it keeps to itself.
class _SecondKeys extends FakeDeviceKeys implements SecondDeviceKeys {
  final seeds = <String, Uint8List>{};
  DeviceKeyProblem? refuses;

  /// A chip that signs with another key than the one it shows.
  var faulty = false;

  /// What the next signatures are refused with, once the key is made.
  DeviceKeyProblem? signRefuses;

  @override
  Future<SecondKeyInfo> createSecond(String tag) async {
    final seed = seeds[tag] = KmSoftwarePqDeviceKey.newSeed();
    return SecondKeyInfo(entry: {'protection': 'keystore', 'tag': tag}, publicKey: mlDsa.publicKeyFromSeed(MlDsaLevel.l87, seed));
  }

  @override
  Future<Uint8List?> secondPublicKey(Map<String, Object?> entry) async {
    if (refuses case final problem?) throw DeviceKeyError(problem);
    final seed = seeds[entry['tag']];
    return seed == null ? null : mlDsa.publicKeyFromSeed(MlDsaLevel.l87, seed);
  }

  @override
  Future<Uint8List> secondSign(Map<String, Object?> entry, Uint8List message) async {
    if (signRefuses case final problem?) throw DeviceKeyError(problem);
    return mlDsa.sign(MlDsaLevel.l87, faulty ? KmSoftwarePqDeviceKey.newSeed() : seeds[entry['tag']]!, message);
  }
}

/// The vault's values, each read a copy as a sealed store gives.
class _Values implements KmVaultValues {
  Map<String, Object?>? session;

  @override
  Future<Object?> load(String key) async => key == keyKlavidorSession && session != null ? _copy(session!) : null;

  @override
  Future<void> save(String key, Object? value) async => session = _copy(value! as Map<String, Object?>);

  @override
  void remove(String key) => session = null;

  static Map<String, Object?> _copy(Map<String, Object?> map) => {
    for (final entry in map.entries)
      entry.key: entry.value is Map<String, Object?> ? _copy(entry.value! as Map<String, Object?>) : entry.value,
  };
}

class _Flushed extends _Values implements KmFlushedValues {
  var flushes = 0;

  @override
  Future<void> flush() async => flushes++;
}

Map<String, Object?> _reference() => {'protection': 'secure-enclave', 'tag': 'dpop.main'};

Future<void> _signs(KmPqDeviceKey key) async {
  final message = Uint8List.fromList(List.filled(88, 5));
  expect(mlDsa.verify(MlDsaLevel.l87, await key.publicKey(), message, await key.sign(message)), isTrue);
}

void main() {
  test('a phone whose hardware holds none keeps a seed beside the P-256 key, and finds it again', () async {
    final reference = _reference();
    final made = (await PhoneSecondKeyStore(FakeDeviceKeys(), reference).readOrMake())!;

    expect(made.protection, 'software');
    expect(reference, containsPair('protection', 'secure-enclave'));
    expect(reference, containsPair('tag', 'dpop.main'));
    expect(b64urlDecode((reference['second']! as Map<String, Object?>)['seed']! as String), hasLength(32));
    await _signs(made);

    // After a restart the reference is what was saved
    final again = (await PhoneSecondKeyStore(FakeDeviceKeys(), {...reference}).read())!;
    expect(await again.publicKey(), await made.publicKey());
  });

  test('a phone whose hardware holds one keeps it there under its own tag', () async {
    final keys = _SecondKeys();
    final reference = _reference();
    final made = (await PhoneSecondKeyStore(keys, reference).readOrMake())!;

    expect(reference['second'], {'protection': 'keystore', 'tag': kmSecondKeyTag('main')});
    await _signs(made);
    expect(await (await PhoneSecondKeyStore(keys, reference).read())!.publicKey(), await made.publicKey());
  });

  test('a chip whose signature does not verify is left for a seed, and its key is deleted', () async {
    final keys = _SecondKeys()..faulty = true;
    final reference = _reference();
    final made = (await PhoneSecondKeyStore(keys, reference).readOrMake())!;

    expect(made.protection, 'software');
    expect(reference['second'], containsPair('protection', 'software'));
    expect(keys.calls, contains('delete ${kmSecondKeyTag('main')}'));
    await _signs(made);
  });

  test('a key the phone lost is none, and none is made by looking', () async {
    final keys = _SecondKeys();
    final reference = _reference();
    await PhoneSecondKeyStore(keys, reference).readOrMake();
    keys.seeds.clear();

    expect(await PhoneSecondKeyStore(keys, reference).read(), isNull);
    expect(await PhoneSecondKeyStore(keys, reference).readOrMake(), isNull);
    expect(await PhoneSecondKeyStore(keys, _reference()).read(), isNull);
    expect(keys.seeds, isEmpty);
  });

  test('a key that can not be used just now is not taken for lost', () async {
    final keys = _SecondKeys();
    final reference = _reference();
    await PhoneSecondKeyStore(keys, reference).readOrMake();
    keys.refuses = DeviceKeyProblem.failed;

    await expectLater(PhoneSecondKeyStore(keys, reference).read(), throwsA(isA<KmSecondKeyBusy>()));
  });

  test('a key found gone only when it signs is said to be gone, and a failing chip to be busy', () async {
    final keys = _SecondKeys();
    final key = (await PhoneSecondKeyStore(keys, _reference()).readOrMake())!;

    keys.signRefuses = DeviceKeyProblem.missing;
    await expectLater(key.sign(Uint8List(88)), throwsA(isA<KmSecondKeyGone>()));

    keys.signRefuses = DeviceKeyProblem.failed;
    await expectLater(key.sign(Uint8List(88)), throwsA(isA<KmSecondKeyBusy>()));
  });

  test('for a stored session the key is saved before it is used, and two at once end with one', () async {
    final values = _Values()..session = {'userId': 'u', 'deviceKey': _reference()};
    final keys = FakeDeviceKeys();

    final both = await Future.wait([
      PhoneSecondKeyStore(keys, _reference(), values: values).readOrMake(),
      PhoneSecondKeyStore(keys, _reference(), values: values).readOrMake(),
    ]);

    expect(await both.first!.publicKey(), await both.last!.publicKey());
    final saved = values.session!['deviceKey']! as Map<String, Object?>;
    expect(saved['second'], isNotNull);
    expect(saved['tag'], 'dpop.main');
  });

  test('a key read from the stored session is flushed before it is used', () async {
    final values = _Flushed()..session = {'userId': 'u', 'deviceKey': _reference()};
    await PhoneSecondKeyStore(FakeDeviceKeys(), _reference(), values: values).readOrMake();
    values.flushes = 0;

    expect(await PhoneSecondKeyStore(FakeDeviceKeys(), _reference(), values: values).read(), isNotNull);
    expect(values.flushes, 1);
  });

  test('a key that can not be saved with its session is not used', () async {
    // The stored session is of another DPoP key
    final values = _Values()
      ..session = {
        'userId': 'u',
        'deviceKey': {'protection': 'software', 'scalar': 'AQ'},
      };

    expect(await PhoneSecondKeyStore(FakeDeviceKeys(), _reference(), values: values).readOrMake(), isNull);
    expect((values.session!['deviceKey']! as Map<String, Object?>)['second'], isNull);
  });
}
