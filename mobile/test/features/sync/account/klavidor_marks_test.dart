// What the open vault remembers of its server account: the newest keys seen, the passkeys seen with the newer wrap and
// the sign-in requests answered wrongly, each kept when another is written.
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/account/klavidor_marks.dart';
import 'package:klavidor/features/sync/klavidor/km_approvals.dart';
import 'package:klavidor/features/sync/klavidor/km_host.dart';
import 'package:klavidor/features/sync/klavidor/km_marks.dart';

class _Values implements KmVaultValues {
  final values = <String, Object?>{};

  @override
  Future<Object?> load(String key) async => values[key] == null ? null : jsonDecode(jsonEncode(values[key]));

  @override
  Future<void> save(String key, Object? value) async => values[key] = jsonDecode(jsonEncode(value));

  @override
  void remove(String key) => values.remove(key);
}

KmApprovalSeen _seen(DateTime at, {int wrong = 0}) => KmApprovalSeen(keyHash: 'hash', seenAt: at, wrong: wrong);

void main() {
  final fingerprint = List.filled(12, '12345').join(' ');
  final credential = Uint8List.fromList([1, 2, 3]);
  final now = DateTime.utc(2026, 11, 22, 9);

  test('the key marks, the passkey notes and the sign-in requests are kept beside each other', () async {
    final values = _Values();
    final marks = VaultKmMarks(values);
    final requests = VaultKmApprovalMemory(values);

    await marks.saveKeyMark('account', KmKeyMark(keyVersion: 2, fingerprint: fingerprint));
    await requests.write('account', 'request', _seen(now, wrong: 2));
    await marks.notePrfWrap2(credential);

    expect((await marks.keyMark('account'))!.keyVersion, 2);
    expect(await marks.sawPrfWrap2(credential), isTrue);
    expect((await VaultKmApprovalMemory(values).read('account', 'request'))!.wrong, 2);
  });

  test('what is written at the same moment is all kept', () async {
    final values = _Values();
    final marks = VaultKmMarks(values);
    final requests = VaultKmApprovalMemory(values);

    await Future.wait([
      requests.write('account', 'first', _seen(now, wrong: 1)),
      marks.saveKeyMark('account', KmKeyMark(keyVersion: 3, fingerprint: fingerprint)),
      requests.write('account', 'second', _seen(now, wrong: 2)),
      marks.notePrfWrap2(credential),
    ]);

    expect((await requests.read('account', 'first'))!.wrong, 1);
    expect((await requests.read('account', 'second'))!.wrong, 2);
    expect((await marks.keyMark('account'))!.keyVersion, 3);
    expect(await marks.sawPrfWrap2(credential), isTrue);
  });

  test('a request a day older than the newest is dropped', () async {
    final requests = VaultKmApprovalMemory(_Values());

    await requests.write('account', 'old', _seen(now));
    await requests.write('account', 'recent', _seen(now.add(const Duration(hours: 20))));
    await requests.write('account', 'new', _seen(now.add(const Duration(hours: 30))));

    expect(await requests.read('account', 'old'), isNull);
    expect(await requests.read('account', 'recent'), isNotNull);
    expect(await requests.read('account', 'new'), isNotNull);
  });
}
