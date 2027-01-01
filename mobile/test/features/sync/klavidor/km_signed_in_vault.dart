// A sync kit's vault signed in to the fake server as `accountTarget` names it, with a device key in software, so that
// the hosts the app itself makes (`makeKmHost`) can run.
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/account/encoding.dart' show b64urlEncode;
import 'package:klavidor/features/sync/klavidor/km_account.dart' show KmAccount;
import 'package:klavidor/features/sync/klavidor/km_device_key.dart' show SoftwareDeviceKey;
import 'package:klavidor/features/sync/klavidor/km_host.dart' show KmHost;
import 'package:klavidor/features/sync/klavidor/km_session.dart';
import 'package:klavidor/features/sync/klavidor_host_factory.dart';

import '../../../fakes/fake_device_keys.dart';
import '../account/account_kit.dart' show accountTarget, accountUserId;
import '../sync_screen_kit.dart';
import 'fake_klavidor_accounts.dart' show KmTestAccount;
import 'fake_klavidor_server.dart';

/// Stores a session of [server] in [kit]'s vault, its access token over when [ended], and gives its refresh token.
/// With [account], the account's keys too, which a sync needs.
Future<String> signInVault(SyncSheetKit kit, FakeKlavidorServer server, {bool ended = false, bool account = false}) async {
  final key = SoftwareDeviceKey.generate();
  final tokens = server.issueTokens(FakeKlavidorServer.thumbprint(key.publicJwk));
  final refresh = tokens['refreshToken']! as String;
  await kit.vaultStore.saveEncryptedValue(
    keyKlavidorSession,
    KmSession(
      userId: accountUserId,
      deviceId: FakeKlavidorServer.deviceId,
      tokens: KmTokens(
        access: tokens['accessToken']! as String,
        refresh: refresh,
        accessExpiresAt: ended ? 0 : 1 << 50,
        refreshExpiresAt: 1 << 50,
      ),
      deviceKey: {'protection': 'software', 'scalar': b64urlEncode(key.scalar)},
    ).toJson(),
    kit.session,
  );
  if (account) {
    final keys = await KmTestAccount.create(accountUserId);
    await kit.vaultStore.saveEncryptedValue(
      keyKlavidorAccount,
      KmAccount(
        accountId: keys.userId,
        keyVersion: 1,
        rootKey: keys.root,
        kx1PrivateKey: keys.kx1.privateKey,
        kx1PublicKey: keys.kx1.publicKey,
        sig1PrivateKey: keys.sig1.privateKey,
        sig1PublicKey: keys.sig1.publicKey,
        opaqueEnrolled: true,
      ).toJson(),
      kit.session,
    );
  }
  return refresh;
}

/// The kit's vault signed in to a server that holds back its answer to a renewal, with an access token that ended.
class SignedInVault {
  SignedInVault._(this.kit, this.server, this.refresh);

  /// With [account], the account's keys are stored too, so that the app's own sync runs as far as the renewal.
  static Future<SignedInVault> on(SyncSheetKit kit, {bool account = false}) async {
    final server = FakeKlavidorServer(userId: accountUserId)..checkTokens = false;
    final signedIn = SignedInVault._(kit, server, await signInVault(kit, server, ended: true, account: account));
    server.respond = (request) async {
      if (request.url.path.endsWith('/auth/token')) {
        signedIn.renewals++;
        await signedIn._answered.future;
      }
      return server.handle(request);
    };
    return signedIn;
  }

  final SyncSheetKit kit;
  final FakeKlavidorServer server;

  /// The refresh token the session starts with.
  final String refresh;

  /// How many renewals reached the server.
  var renewals = 0;
  final _answered = Completer<void>();

  KmHost host() => makeKmHost(vault: kit.vaultStore, session: kit.session, clientFor: (_) => server.client, deviceKeys: FakeDeviceKeys());

  /// Turns the connection off, which renews first. Only the renewal matters here, not what the server then says.
  Future<void> signOut(KmHost host) => host.signOut(accountTarget).catchError((Object _) {});

  /// Completes once the first renewal reached the server.
  Future<void> asked() async {
    for (var i = 0; i < 400 && renewals == 0; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    expect(renewals, 1);
  }

  void answer() => _answered.complete();
}
