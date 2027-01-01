/// Signing in again to the Klavidor Server account a vault syncs with, after its session ended: the vault, the address,
/// the settings and what sync knows of the entries stay.
library;

import 'klavidor/km_api.dart' show kmServerUrl;
import 'klavidor/km_models.dart' show KlavidorTarget;
import 'sync.dart' show SyncProblem;

/// Whether sync stopped because this phone's session is over, or the server refuses the key that confirms the phone:
/// only a new sign-in mends either.
bool needsSignIn(SyncProblem? problem) => switch (problem) {
  SyncProblem.sessionEnded || SyncProblem.sessionReused || SyncProblem.deviceKeyRefused => true,
  _ => false,
};

/// Whether [accountId], signed in on [server], is the account [before] syncs with, on its home. Signing in again renews
/// that sign-in only: any other account would be sent everything this vault holds, and would bring its own into it.
bool resumesAccount(KlavidorTarget before, String accountId, Uri server) =>
    before.accountId == accountId && kmServerUrl(before.home.url) == server;

/// [before] after [signedIn], a new sign-in to the same account: its settings and its list of servers, with the new
/// device and the home as it was just reached. Null when another account or server signed in.
KlavidorTarget? resumedTarget(KlavidorTarget before, KlavidorTarget signedIn) {
  if (!resumesAccount(before, signedIn.accountId, kmServerUrl(signedIn.home.url))) return null;
  final home = before.home.url;
  return before.copyWith(
    email: signedIn.email,
    deviceId: signedIn.deviceId,
    servers: [for (final server in before.servers) server.url == home ? signedIn.home : server],
  );
}

/// Signing in again ended in another account, or on another server, than the one the vault syncs with. Nothing of it
/// was kept, and its session was ended.
class KmOtherAccount implements Exception {
  const KmOtherAccount({required this.email, required this.host, required this.ownEmail, required this.ownHost});

  /// The address of the account that signed in, or null when its server didn't say.
  final String? email;
  final String host;

  /// The account the vault syncs with.
  final String ownEmail;
  final String ownHost;

  @override
  String toString() => 'KmOtherAccount($host, not $ownHost)';
}
