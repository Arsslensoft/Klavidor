// A real Klavidor Server for the tests in this folder, which only run when KLAVIDOR_URL is set
// (add-klavidor-server-sync, task 13.3), e.g.
//
//   KLAVIDOR_URL=https://localhost:8443 KLAVIDOR_PIN=AB:CD:… \
//   KLAVIDOR_EMAIL=me@example.com KLAVIDOR_PASSWORD='correct horse battery' \
//     flutter test test/klavidor_server
//
// The server is the development build of klavidor-server, with an account that signs in with its master password,
// its Secret Key where it has one (KLAVIDOR_SECRET_KEY) and no second step, made beforehand through the server's own tooling: this folder registers none, since the
// phone has no registration of its own. Every test adds entries under random ids and deletes them again.
//
// - KLAVIDOR_PIN: the SHA-256 fingerprint of a self-signed certificate, when the system doesn't trust it.
// - KLAVIDOR_REPLICA_URL and KLAVIDOR_REPLICA_PIN: a replica holding a copy of the account, for the failover test, which is
//   skipped without one: a phone never fails over to its home's own address, and a home refuses the device-key route for
//   its own accounts.
//
// The files share one account and the server's per-address sign-in limit, so run them one at a time
// (`--concurrency=1`) against a server whose KLAVIDOR_RATE_SIGN_IN_PER_MINUTE is raised (100 at most).
// - The server's approval words are the phone's own, from assets/data/eff_large_wordlist.txt.
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:http/http.dart' as http;
import 'package:klavidor/core/ids.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/features/sync/klavidor/km_api.dart';
import 'package:klavidor/features/sync/klavidor/km_auth_api.dart';
import 'package:klavidor/features/sync/klavidor/km_backend.dart';
import 'package:klavidor/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor/features/sync/klavidor/km_failover.dart';
import 'package:klavidor/features/sync/klavidor/km_host.dart';
import 'package:klavidor/features/sync/klavidor/km_models.dart';
import 'package:klavidor/features/sync/klavidor/km_signin.dart';
import 'package:klavidor/features/sync/sync.dart';
import 'package:klavidor/features/sync/sync_merge.dart';
import 'package:klavidor/models/otp_account.dart';
import 'package:klavidor/platform/pinned_http.dart';

/// The server's address, or null when these tests should be skipped.
Uri? get serverUrl => switch (Platform.environment['KLAVIDOR_URL']) {
  final url? when url.isNotEmpty => Uri.parse(url.endsWith('/') ? url.substring(0, url.length - 1) : url),
  _ => null,
};

/// Why these tests are skipped, or null when they run.
String? get skipServer => serverUrl == null
    ? 'Set KLAVIDOR_URL (and KLAVIDOR_EMAIL and KLAVIDOR_PASSWORD) to run against a real Klavidor Server'
    : (email.isEmpty || password.isEmpty ? 'Set KLAVIDOR_EMAIL and KLAVIDOR_PASSWORD to an account of the server' : null);

String? get serverPin => Platform.environment['KLAVIDOR_PIN'];
String get email => Platform.environment['KLAVIDOR_EMAIL'] ?? '';
String get password => Platform.environment['KLAVIDOR_PASSWORD'] ?? '';

/// The account's Secret Key, or null for an account without one.
KmSecretKeyV2? get secretKey => switch (Platform.environment['KLAVIDOR_SECRET_KEY']) {
  final text? when text.isNotEmpty => KmSecretKeyV2.parse(text),
  _ => null,
};

/// The replica's address and pin, or the server itself.
Uri get replicaUrl => switch (Platform.environment['KLAVIDOR_REPLICA_URL']) {
  final url? when url.isNotEmpty => Uri.parse(url),
  _ => serverUrl!,
};

/// Why the failover test is skipped: it needs a replica of its own, at another address.
String? get skipReplica =>
    skipServer ??
    switch (Platform.environment['KLAVIDOR_REPLICA_URL']) {
      final url? when url.isNotEmpty && Uri.parse(url) != serverUrl => null,
      _ => 'Set KLAVIDOR_REPLICA_URL to a replica that holds a copy of the account',
    };

String? get replicaPin => Platform.environment['KLAVIDOR_REPLICA_URL'] == null ? serverPin : Platform.environment['KLAVIDOR_REPLICA_PIN'];

/// A client for the server that pins its certificate when [pin] is given.
http.Client clientFor(String? pin) => pinnedHttpClient(pin: pin);

/// The vault's sealed values, in memory as JSON, as the vault keeps them.
class MemoryValues implements KmVaultValues {
  final values = <String, Object?>{};

  @override
  Future<Object?> load(String key) async => values[key] == null ? null : jsonDecode(jsonEncode(values[key]));

  @override
  Future<void> save(String key, Object? value) async => values[key] = jsonDecode(jsonEncode(value));

  @override
  void remove(String key) => values.remove(key);
}

/// One simulated phone of the account: its own device key, session and entries, signed in with the master password.
class LivePhone {
  LivePhone._(this.key, this.proofs, this.values, this.signedIn);

  final SoftwareDeviceKey key;
  final KmDpop proofs;
  final MemoryValues values;
  final KmSignedIn signedIn;

  /// This phone's entries and what its last run kept, as the scheduler holds them.
  Lists lists = const Lists();
  ScopeState state = const ScopeState(known: []);

  /// The target this phone syncs: the server itself, as the home.
  KlavidorTarget get target => KlavidorTarget(
    accountId: signedIn.session.userId,
    email: email,
    servers: [KlavidorServer(url: serverUrl.toString(), pin: serverPin)],
    deviceId: signedIn.session.deviceId,
  );

  /// A host over the real server, with [clientFor] making its clients, and [onAway] told where the phone is.
  KmHost host({http.Client Function(String? pin)? clients, void Function(KmAway? away)? onAway}) =>
      KmHost(values: values, clientFor: clients ?? clientFor, proofsFor: (_) async => proofs, onAway: onAway);

  /// Runs one sync against [target] and takes the merged document, as the scheduler does.
  Future<KmSyncResult> sync({KlavidorTarget? to, KmHost? through}) async {
    final now = DateTime.now().millisecondsSinceEpoch;
    final result = await (through ?? host()).sync(to ?? target, lists, state, now: now);
    lists = result.doc;
    state = ScopeState(known: result.known, lastSyncAt: now, extra: result.state);
    return result;
  }

  /// The ids of this phone's accounts.
  List<String> get accountIds => [for (final account in lists.accounts) account.id];
}

/// Signs a new phone in to the server with the account's master password, or [withPassword].
Future<LivePhone> signInPhone({String? withPassword}) async {
  final key = SoftwareDeviceKey.generate();
  final proofs = KmDpop(key);
  final client = clientFor(serverPin);
  try {
    final signIn = KmSignIn(
      api: KmApi(client, proofs: proofs),
      server: serverUrl!,
      device: KmDeviceInfo(name: 'Klavidor tests', kind: 'kemlock-android', id: newUuid()),
      opaque: OpaqueKmOpaque(),
      deviceKey: const {'protection': 'software'},
      secretKeyV2: secretKey,
    );
    await signIn.ways(email);
    final step = await signIn.password(email, withPassword ?? password);
    if (step is! KmSignedIn) throw StateError('the account asks for more than its password: $step');
    final values = MemoryValues();
    await kmKeepSignIn(values, step);
    return LivePhone._(key, proofs, values, step);
  } finally {
    client.close();
  }
}

/// An entry with a random id and secret, so a run never meets another run's: the merge takes two entries with the same
/// issuer and secret for one, and keeps the newer.
OtpAccount testAccount(String label, {int? updatedAt}) => OtpAccount(
  id: newUuid(),
  issuer: 'Klavidor server test',
  label: label,
  secret: _randomSecret(),
  addedAt: DateTime.now().millisecondsSinceEpoch,
  updatedAt: updatedAt,
);

String _randomSecret() {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  final random = Random.secure();
  return String.fromCharCodes([for (var i = 0; i < 32; i++) alphabet.codeUnitAt(random.nextInt(alphabet.length))]);
}

/// A client that fails every request as a server that is down does.
class DownClient extends http.BaseClient {
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) => Future.error(http.ClientException('the server is down', request.url));
}
