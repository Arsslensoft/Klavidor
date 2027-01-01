// The Secret Keys and downgrade pins kept in the vault's sealed values.
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/account/encoding.dart' show b64urlEncode;
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/klavidor/km_models.dart' show KlavidorServer;

import '../klavidor/km_phone_kit.dart';

final _server = Uri.parse('https://kem.example.com');
const _user = '00000000-0000-4000-8000-000000000001';

void main() {
  test('keeps both versions of the key by server and account, and gives them back', () async {
    final values = KmMemoryValues();
    final store = VaultKmSecretKeyStore(values);
    final v1 = KmSecretKey.generate();
    final v2 = KmSecretKeyV2.generate();

    await store.saveSecretKey(_server, _user, v1);
    await store.saveSecretKeyV2(_server, _user, v2);

    expect((await store.loadSecretKey(_server, _user))!.format(), v1.format());
    expect((await store.loadSecretKeyV2(_server, _user))!.format(), v2.format());
    expect(await store.loadSecretKey(_server, '00000000-0000-4000-8000-000000000002'), isNull);
    expect(await store.loadSecretKey(Uri.parse('https://other.example.com'), _user), isNull);
    final held = await store.held(_server, _user);
    expect(held.v1, isNotNull);
    expect(held.v2, isNotNull);
  });

  test('a key is stored as text in one sealed value, never as raw bytes elsewhere', () async {
    final values = KmMemoryValues();
    final key = KmSecretKey.generate();
    await VaultKmSecretKeyStore(values).saveSecretKey(_server, _user, key);

    expect(values.values.keys, [keyKlavidorSecretKeys]);
    expect(values.values.toString(), contains(key.format()));
  });

  test('deleting forgets one version and leaves the other', () async {
    final store = VaultKmSecretKeyStore(KmMemoryValues());
    await store.saveSecretKey(_server, _user, KmSecretKey.generate());
    await store.saveSecretKeyV2(_server, _user, KmSecretKeyV2.generate());

    await store.deleteSecretKey(_server, _user);

    expect(await store.loadSecretKey(_server, _user), isNull);
    expect(await store.loadSecretKeyV2(_server, _user), isNotNull);
  });

  test('a stored key that no longer parses reads as none', () async {
    final values = KmMemoryValues();
    await values.save(keyKlavidorSecretKeys, {
      'v1': {'${_server.origin}|$_user': 'KL1-garbage'},
    });

    expect(await VaultKmSecretKeyStore(values).loadSecretKey(_server, _user), isNull);
  });

  test('an address leads to the account, and a kept key is no longer aside', () async {
    final store = VaultKmSecretKeyStore(KmMemoryValues());
    final key = KmSecretKeyV2.generate();
    final other = KmSecretKeyV2.generate();

    await store.savePending(_server, 'Me@Example.com', key);
    await store.savePending(_server, 'me@example.com', other);
    await store.savePending(_server, 'me@example.com', key);
    expect((await store.pending(_server, 'me@example.com')).map((k) => k.format()), [key.format(), other.format()]);
    expect(await store.accountIdFor(_server, 'me@example.com'), isNull, reason: 'no sign-in said whose it is');

    await store.keep(_server, userId: _user, email: 'me@example.com', v2: key, keyVersion: 3);
    expect(await store.pending(_server, 'me@example.com'), isEmpty);
    expect(await store.accountIdFor(_server, ' ME@example.com'), _user);
    expect((await store.held(_server, _user)).v2!.format(), key.format());
    expect(await store.secretKeyKeyVersion(_server, _user), 3);

    await store.pinSecretKeyVersion(_server, 'me@example.com', 2);
    await store.forget(_server, userId: _user, email: 'me@example.com');
    expect(await store.accountIdFor(_server, 'me@example.com'), isNull);
    expect(await store.loadSecretKeyV2(_server, _user), isNull);
    expect(await store.removed(_server, _user), isTrue);
    expect(await store.minSecretKeyVersion(_server, 'me@example.com'), 2);
  });

  test('a key kept without its account key version counts as older than any', () async {
    final values = KmMemoryValues();
    final store = VaultKmSecretKeyStore(values);
    final key = KmSecretKeyV2.generate();
    // As an earlier release stored it
    await values.save(keyKlavidorSecretKeys, {
      'v2': {'${_server.origin}|$_user': key.format()},
    });

    expect((await store.held(_server, _user)).v2!.format(), key.format());
    expect(await store.secretKeyKeyVersion(_server, _user), 0);
    await store.saveSecretKeyKeyVersion(_server, _user, 2);
    expect(await store.secretKeyKeyVersion(_server, _user), 2);
    // Another key is of a version not known yet
    await store.saveSecretKeyV2(_server, _user, KmSecretKeyV2.generate());
    expect(await store.secretKeyKeyVersion(_server, _user), 0);
    expect(await store.secretKeyKeyVersion(_server, '00000000-0000-4000-8000-000000000002'), isNull);
  });

  test('pins only go up, and removing the keys leaves them', () async {
    final values = KmMemoryValues();
    final store = VaultKmSecretKeyStore(values);
    expect(await store.minSecretKeyVersion(_server, 'Me@Example.com'), 0);
    expect(await store.minAuthProtocolVersion(_server, 'me@example.com'), 1);

    await store.pinSecretKeyVersion(_server, 'me@example.com', 2);
    await store.pinSecretKeyVersion(_server, 'me@example.com', 1);
    await store.pinAuthProtocolVersion(_server, 'me@example.com', 2);
    await store.saveSecretKeyV2(_server, _user, KmSecretKeyV2.generate());
    store.clearKeys();

    expect(await store.minSecretKeyVersion(_server, 'ME@example.com'), 2);
    expect(await store.minAuthProtocolVersion(_server, 'me@example.com'), 2);
    expect(await store.loadSecretKeyV2(_server, _user), isNull);
  });

  test('the pins of an address change count while it waits, and only they are dropped with it', () async {
    final store = VaultKmSecretKeyStore(KmMemoryValues());
    await store.pinAuthProtocolVersion(_server, 'new@example.com', 2);
    await store.pinAddressChange(_server, 'New@example.com', secretKeyVersion: 2, authProtocolVersion: 1);
    expect(await store.minSecretKeyVersion(_server, 'new@example.com'), 2);
    expect(await store.minAuthProtocolVersion(_server, 'new@example.com'), 2);

    await store.dropAddressChangePins(_server, 'new@example.com');
    expect(await store.minSecretKeyVersion(_server, 'new@example.com'), 0);
    expect(await store.minAuthProtocolVersion(_server, 'new@example.com'), 2);
  });

  group('an account whose server moved', () {
    final moved = Uri.parse('https://kem.example.net:8443');
    const mail = 'me@example.com';

    Future<({KmMemoryValues values, VaultKmSecretKeyStore store, KmSecretKeyV2 key})> kept() async {
      final values = KmMemoryValues();
      final store = VaultKmSecretKeyStore(values);
      final key = KmSecretKeyV2.generate();
      await store.keep(_server, userId: _user, email: mail, v2: key, keyVersion: 2);
      await store.pinSecretKeyVersion(_server, mail, 2);
      await store.pinAuthProtocolVersion(_server, mail, 2);
      return (values: values, store: store, key: key);
    }

    test('has its key and pins found at the new address, and still at the old one', () async {
      final (:values, :store, :key) = await kept();

      await store.carry(moved, userId: _user, email: 'Me@Example.com');

      for (final server in [moved, _server]) {
        expect((await store.held(server, _user)).v2!.format(), key.format(), reason: '$server');
        expect(await store.secretKeyKeyVersion(server, _user), 2);
        expect(await store.accountIdFor(server, mail), _user);
        expect(await store.minSecretKeyVersion(server, mail), 2);
        expect(await store.minAuthProtocolVersion(server, mail), 2);
      }
      // Once: nothing is written the second time
      final saved = values.values.toString();
      await store.carry(moved, userId: _user, email: mail);
      expect(values.values.toString(), saved);
    });

    test('takes the newer key over an older one the new address held, never the other way', () async {
      final (values: _, :store, :key) = await kept();
      final newer = KmSecretKeyV2.generate();
      await store.keep(moved, userId: _user, email: mail, v2: newer, keyVersion: 3);

      await store.carry(moved, userId: _user, email: mail);
      expect((await store.held(moved, _user)).v2!.format(), newer.format());

      await store.carry(_server, userId: _user, email: mail);
      expect((await store.held(_server, _user)).v2!.format(), newer.format());
      expect(key.format(), isNot(newer.format()));
    });

    test('brings the keys kept aside, and nothing of another account', () async {
      final (values: _, :store, key: _) = await kept();
      final aside = KmSecretKeyV2.generate();
      await store.savePending(_server, mail, aside);

      await store.carry(moved, userId: '00000000-0000-4000-8000-000000000002', email: 'other@example.com');
      expect((await store.held(moved, _user)).v2, isNull);
      expect(await store.minSecretKeyVersion(moved, mail), 0);

      await store.carry(moved, userId: _user, email: mail);
      expect((await store.pending(moved, mail)).map((k) => k.format()), [aside.format()]);
      expect((await store.pending(_server, mail)).map((k) => k.format()), [aside.format()]);
    });

    test('removed from the phone, leaves no copy at an older address to come back', () async {
      final (values: _, :store, key: _) = await kept();
      await store.carry(moved, userId: _user, email: mail);

      await store.forget(moved, userId: _user, email: mail);
      await store.carry(moved, userId: _user, email: mail);

      expect((await store.held(moved, _user)).v2, isNull);
      expect((await store.held(_server, _user)).v2, isNull);
      expect(await store.removed(moved, _user), isTrue);
    });

    test('brings what waits on an answer once: dropped at the new address, it stays dropped', () async {
      final (values: _, :store, key: _) = await kept();
      final aside = KmSecretKeyV2.generate();
      await store.savePending(_server, mail, aside);
      await store.pinAddressChange(_server, mail, secretKeyVersion: 2, authProtocolVersion: 2);
      await store.carry(moved, userId: _user, email: mail);
      expect((await store.pending(moved, mail)).map((k) => k.format()), [aside.format()]);

      await store.forgetPending(moved, mail);
      await store.dropAddressChangePins(moved, mail);
      await store.carry(moved, userId: _user, email: mail);

      expect(await store.pending(moved, mail), isEmpty);
      expect((await store.pending(_server, mail)).map((k) => k.format()), [aside.format()]);

      // One kept aside at the old address since is brought, the dropped one still not
      final later = KmSecretKeyV2.generate();
      await store.savePending(_server, mail, later);
      await store.carry(moved, userId: _user, email: mail);
      expect((await store.pending(moved, mail)).map((k) => k.format()), [later.format()]);
    });

    test('has the pins found under a listed address this phone keeps no key under', () async {
      final values = KmMemoryValues();
      final store = VaultKmSecretKeyStore(values);
      await store.pinSecretKeyVersion(_server, mail, 2);
      await store.pinAuthProtocolVersion(_server, mail, 2);

      await store.carry(moved, userId: _user, email: mail);
      expect(await store.minSecretKeyVersion(moved, mail), 0, reason: 'the address is not known to be the account’s');

      await store.carry(
        moved,
        userId: _user,
        email: mail,
        listed: [KlavidorServer(url: _server.toString())],
      );

      expect(await store.minSecretKeyVersion(moved, mail), 2);
      expect(await store.minAuthProtocolVersion(moved, mail), 2);
    });

    test('keeps every one of the writes made at once', () async {
      final store = VaultKmSecretKeyStore(KmMemoryValues());
      final other = VaultKmSecretKeyStore(store.values);
      final keys = [for (var i = 0; i < 3; i++) KmSecretKeyV2.generate()];

      await Future.wait([
        store.savePending(_server, mail, keys[0]),
        other.savePending(_server, mail, keys[1]),
        store.savePending(moved, mail, keys[2]),
        store.pinSecretKeyVersion(_server, mail, 2),
        other.pinAuthProtocolVersion(_server, mail, 2),
      ]);

      expect(await store.pending(_server, mail), hasLength(2));
      expect(await store.pending(moved, mail), hasLength(1));
      expect(await store.minSecretKeyVersion(_server, mail), 2);
      expect(await store.minAuthProtocolVersion(_server, mail), 2);
    });
  });

  test('a restored server drops only what a sign-in of that account requires', () async {
    final store = VaultKmSecretKeyStore(KmMemoryValues());
    final older = Uri.parse('https://old.example.com');
    final other = Uri.parse('https://other.example.com');
    final key = KmSecretKeyV2.generate();
    final identity = Uint8List(2624);
    await store.keep(_server, userId: _user, email: 'me@example.com', v2: key, keyVersion: 1);
    for (final server in [_server, older, other]) {
      await store.pinAuthProtocolVersion(server, 'me@example.com', 2);
      await store.pinSecretKeyVersion(server, 'me@example.com', 2);
    }
    await store.pinAddressChange(_server, 'me@example.com', secretKeyVersion: 2, authProtocolVersion: 2);
    await store.pinAuthProtocolVersion(_server, 'someone@example.com', 2);
    await store.pinOpaque2ServerKey(_server, identity);
    expect(await store.restored(_server, 'me@example.com'), isFalse);

    await store.forgetServerProof(
      _server,
      'Me@example.com',
      listed: [KlavidorServer(url: older.toString(), role: KlavidorServer.home)],
    );

    for (final server in [_server, older]) {
      expect(await store.minAuthProtocolVersion(server, 'me@example.com'), 1, reason: server.host);
      expect(await store.minSecretKeyVersion(server, 'me@example.com'), 0, reason: server.host);
    }
    expect(await store.minAuthProtocolVersion(other, 'me@example.com'), 2, reason: 'another server’s account');
    expect(await store.minAuthProtocolVersion(_server, 'someone@example.com'), 2);
    expect(await store.opaque2ServerKey(_server), identity);
    expect(await store.loadSecretKeyV2(_server, _user), key);
    expect(await store.restored(_server, 'me@example.com'), isTrue);
    await store.clearRestored(_server, 'me@example.com');
    expect(await store.restored(_server, 'me@example.com'), isFalse);
  });

  test('a server set up again loses its identity key, the listed one too, and nothing else', () async {
    final store = VaultKmSecretKeyStore(KmMemoryValues());
    final identity = Uint8List(2624);
    final listed = [KlavidorServer(url: _server.toString(), role: KlavidorServer.home, identityKey: b64urlEncode(identity))];
    await store.pinOpaque2ServerKey(_server, identity);
    await store.pinAuthProtocolVersion(_server, 'me@example.com', 2);
    expect(await store.identityKey(_server, listed), identity);

    await store.forgetServerIdentity(_server);

    expect(await store.identityKey(_server, listed), isNull);
    expect(await store.minAuthProtocolVersion(_server, 'me@example.com'), 2);
    final next = Uint8List(2624)..[0] = 1;
    await store.pinOpaque2ServerKey(_server, next);
    expect(await store.identityKey(_server, listed), next);
  });
}
