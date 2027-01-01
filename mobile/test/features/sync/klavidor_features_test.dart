// What the phone tells a server it supports (`clientFeatures`).
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/klavidor_host_factory.dart';
import 'package:klavidor_core/crypto/ml_dsa_provider.dart';

/// Stands for the phone's library: any signer that isn't the Dart code.
class _Library implements MlDsaProvider {
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

MlDsaProvider _library() => _Library();

void main() {
  tearDown(() => mlDsaFactory = dartMlDsa);

  test('the phone names opaque2, ML-DSA passkeys and the second key', () {
    mlDsaFactory = _library;

    expect(kmPhoneClientFeatures, ['opaque2', 'passkey-mldsa', 'device-proof-2']);
  });

  test('a phone whose signing library did not load does not say it takes ML-DSA passkeys', () {
    mlDsaFactory = dartMlDsa;

    expect(kmPhoneClientFeatures, ['opaque2', 'device-proof-2']);
  });
}
