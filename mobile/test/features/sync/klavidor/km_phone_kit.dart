// A signed-in phone for widget tests of the Klavidor Server sheets: the vault's
// sealed values in memory, and a host over a fake server with a session bound
// to a software device key.
import 'dart:convert';

import 'package:klavidor/features/sync/klavidor/km_account.dart';
import 'package:klavidor/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor/features/sync/klavidor/km_host.dart';
import 'package:klavidor/features/sync/klavidor/km_session.dart';
import 'package:klavidor/features/sync/klavidor/km_sync.dart' show KmAnchors;
import 'package:klavidor/features/sync/sync_store.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

/// The vault's sealed values, in memory as JSON, as the vault keeps them.
class KmMemoryValues implements KmVaultValues {
  final values = <String, Object?>{};

  @override
  Future<Object?> load(String key) async => values[key] == null ? null : jsonDecode(jsonEncode(values[key]));

  @override
  Future<void> save(String key, Object? value) async => values[key] = jsonDecode(jsonEncode(value));

  @override
  void remove(String key) => values.remove(key);
}

/// The holder of the open vault's host, with [host] in it, for a provider override.
class KmHostHolder extends KlavidorHostHolder {
  KmHostHolder(this.host);

  final KmHost host;

  @override
  KmHost? build() => host;
}

/// A host over [server] for an account that signed in with a software key, keeping its spaces' [anchors] when given.
Future<KmHost> signedInHost(FakeKlavidorServer server, KmTestAccount account, {KmAnchors? anchors}) async {
  final key = SoftwareDeviceKey.generate();
  final tokens = server.issueTokens(FakeKlavidorServer.thumbprint(key.publicJwk));
  final values = KmMemoryValues();
  await values.save(
    keyKlavidorSession,
    KmSession(
      userId: account.userId,
      deviceId: FakeKlavidorServer.deviceId,
      tokens: KmTokens(
        access: tokens['accessToken']! as String,
        refresh: tokens['refreshToken']! as String,
        accessExpiresAt: 1 << 50,
        refreshExpiresAt: 1 << 50,
      ),
      deviceKey: const {'protection': 'software'},
    ).toJson(),
  );
  await values.save(
    keyKlavidorAccount,
    KmAccount(
      accountId: account.userId,
      keyVersion: 1,
      rootKey: account.root,
      kx1PrivateKey: account.kx1.privateKey,
      sig1PrivateKey: account.sig1.privateKey,
      kx1PublicKey: account.kx1.publicKey,
      sig1PublicKey: account.sig1.publicKey,
      opaqueEnrolled: true,
    ).toJson(),
  );
  return KmHost(values: values, clientFor: (pin) => server.client, proofsFor: (session) async => KmDpop(key), anchors: anchors);
}
