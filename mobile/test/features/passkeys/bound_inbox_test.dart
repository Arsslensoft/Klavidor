@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/bytes.dart';
import 'package:klavidor/crypto/p256.dart';
import 'package:klavidor/features/autofill/form_inbox.dart';
import 'package:klavidor/features/logins/login_inbox.dart';
import 'package:klavidor/features/passkeys/passkey_inbox.dart';

import '../../fakes/fake_autofill.dart' show phoneBinder;

Map<String, Object?> _json(String name) => jsonDecode(File('test/fixtures/passkeys/$name').readAsStringSync()) as Map<String, Object?>;

/// The bound files of test/fixtures/passkeys/bound.json, which an independent implementation sealed and Kotlin and
/// Swift write byte for byte.
void main() {
  final bound = _json('bound.json');
  final cases = {for (final item in (bound['cases']! as List<Object?>).cast<Map<String, Object?>>()) item['name']! as String: item};
  final inbox = _json('passkeys.json')['inbox']! as Map<String, Object?>;
  final binderKey = unb64(bound['binderKey']! as String);
  SealBinder bind(Uint8List epk) => phoneBinder(binderKey, epk);
  String file(String name) => cases[name]!['file']! as String;
  Uint8List nonce(String name) => unb64(cases[name]!['nonce']! as String);
  Future<P256KeyPair> keyOf(String name) => P256KeyPair.fromPkcs8(unb64((inbox[name]! as Map<String, Object?>)['privateKey']! as String));

  SealBinder binderOf(String name) => bind(boundInboxFile(file(name))!.epk);

  test('names the binder key, and the point its binder is of', () {
    final named = boundInboxFile(file('passkey'))!;

    expect(named.bid, unb64(bound['binderId']! as String));
    expect(bind(named.epk).id, named.bid);
    expect(bind(named.epk).binder, unb64(bound['binder']! as String));
    expect(boundInboxFile(inbox['file']! as String), isNull, reason: 'a version 1 file names none');
  });

  test('opens a passkey with the binder it was sealed with, and no other', () async {
    final key = await keyOf('key');

    final record = await openInboxRecord(file('passkey'), key, binder: binderOf('passkey'));

    expect(jsonEncode(record.toJson()), cases['passkey']!['plaintext']);
    await expectLater(openInboxRecord(file('passkey'), key), throwsA(isA<InboxFileError>()));
    final other = phoneBinder(Uint8List(32), boundInboxFile(file('passkey'))!.epk);
    await expectLater(openInboxRecord(file('passkey'), key, binder: other), throwsA(isA<InboxFileError>()));
  });

  test('opens the bound login, card and identity, each sealed to its fixed file', () async {
    final key = await keyOf('key');
    final ephemeral = await keyOf('ephemeral');

    final login = await openLoginRecord(file('login'), key, binder: binderOf('login'));
    final card = await openFormRecord(file('card'), key, binder: binderOf('card'));
    final identity = await openFormRecord(file('identity'), key, binder: binderOf('identity'));

    expect(jsonEncode(login.toJson()), cases['login']!['plaintext']);
    expect(jsonEncode(card.toJson()), cases['card']!['plaintext']);
    expect(jsonEncode(identity.toJson()), cases['identity']!['plaintext']);
    expect(await sealLoginRecord(login, key.point, ephemeral: ephemeral, nonce: nonce('login'), bind: bind), file('login'));
    expect(await sealFormRecord(card, key.point, ephemeral: ephemeral, nonce: nonce('card'), bind: bind), file('card'));
    expect(await sealFormRecord(identity, key.point, ephemeral: ephemeral, nonce: nonce('identity'), bind: bind), file('identity'));
    final passkey = await openInboxRecord(file('passkey'), key, binder: binderOf('passkey'));
    expect(await sealInboxRecord(passkey, key.point, ephemeral: ephemeral, nonce: nonce('passkey'), bind: bind), file('passkey'));
  });
}
