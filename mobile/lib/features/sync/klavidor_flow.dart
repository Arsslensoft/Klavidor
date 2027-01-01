/// What the Klavidor Server setup sheet drives: one sign-in attempt, from the
/// typed address to a sealed session and the target the settings keep
/// (add-klavidor-server-sync, task 5.2). It makes the device key and the
/// proofs it signs, [KmSignIn] over them, and keeps the finished sign-in
/// sealed in the open vault. The sheet is a plain view of its steps.
///
/// The master password and the keys derived from it live in [KmSignIn] and
/// are wiped when its sign-in ends; nothing here keeps either.
library;

import 'dart:io' show Platform;
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:http/http.dart' as http;

import '../../crypto/account/argon2id.dart';
import '../../crypto/account/encoding.dart' show uuidBytes, uuidText;
import '../../crypto/account/fingerprint_check.dart' show KmFingerprintCheck;
import '../../crypto/account/prf_wrap.dart' show prfEvalInput;
import '../../crypto/account/secret_key.dart';
import '../../i18n/messages.dart';
import '../../platform/device_keys.dart';
import '../../platform/second_device_key.dart';
import '../settings/auto_lock.dart';
import 'account/klavidor_marks.dart';
import 'account/klavidor_replace_note.dart';
import 'account/klavidor_secret_keys.dart';
import 'account/rotation_trust.dart';
import 'klavidor/km_account.dart';
import 'klavidor/km_account_changes.dart' show KmHeldSecretKey;
import 'klavidor/km_api.dart';
import 'klavidor/km_approvals.dart';
import 'klavidor/km_auth_api.dart';
import 'klavidor/km_dpop.dart';
import 'klavidor/km_host.dart';
import 'klavidor/km_models.dart';
import 'klavidor/km_passkey.dart';
import 'klavidor/km_platform_passkey.dart';
import 'klavidor/km_rotation.dart';
import 'klavidor/km_secret_key_entry.dart';
import 'klavidor/km_session.dart';
import 'klavidor/km_signin.dart';
import 'klavidor/km_sso.dart';
import 'klavidor/km_trust.dart';
import 'klavidor_host_factory.dart' show kmPhoneClientFeatures;

/// What setup needs beside the vault: OPAQUE and the key derivations (tests give cheap ones), and how this
/// phone names itself to the server.
class KmSetupParts {
  const KmSetupParts({
    required this.opaque,
    required this.deviceName,
    required this.deviceKind,
    this.opaque2 = const Opaque2KmOpaque2(),
    this.argon2 = isolateArgon2id,
  });

  final KmOpaque opaque;

  /// The post-quantum exchange of an account with `authProtocolVersion` 2.
  final KmOpaque2 opaque2;

  /// "Klavidor on Android": the phone's model isn't read, as no plugin gives it.
  final String deviceName;

  /// `kemlock-ios` or `kemlock-android`.
  final String deviceKind;
  final Argon2idRunner argon2;
}

/// What setup uses beside the vault; tests put cheap key derivations and a fake OPAQUE in its place.
final klavidorSetupPartsProvider = Provider<KmSetupParts>(
  (ref) => KmSetupParts(
    opaque: OpaqueKmOpaque(),
    deviceName: Platform.isIOS ? 'Klavidor on iPhone' : 'Klavidor on Android',
    deviceKind: Platform.isIOS ? 'kemlock-ios' : 'kemlock-android',
  ),
);

/// "Trust this phone" over the phone's hardware keys; tests put a fake wrapper in its place.
final klavidorTrustProvider = Provider<KmTrust>(
  (ref) => KmTrust(
    wrapper: DeviceKeysWrapper.forPlatform(
      ref.watch(deviceKeysProvider),
      reason: () => ref.read(messagesProvider).t('klavidor.trust.prompt'),
      hold: (open) => ref.read(autoLockHoldsProvider).withHeld(open),
    ),
  ),
);

/// The tag of the vault's device key. Keys are tagged by vault; the account isn't known before the first
/// sign-in, so a later sign-in of the same vault replaces the key of the one before.
String kmDeviceKeyTag(String vaultId) => 'dpop.$vaultId';

/// One sign-in attempt for the open vault.
/// [KmSetupFlow.missedPendingKeys] of every sign-in sheet while the app runs, so that one opened again asks the person.
final klavidorMissedPendingKeysProvider = Provider<Set<String>>((ref) => {});

class KmSetupFlow {
  KmSetupFlow({
    required this.vaultId,
    required this.values,
    required this.clientFor,
    required this.deviceKeys,
    required this.trust,
    required this.parts,
    required this.browser,
    this.secretKeys,
    this.clock = DateTime.now,
    Set<String>? missedPendingKeys,
  }) : missedPendingKeys = missedPendingKeys ?? {};

  /// The servers and addresses where a passkey's copy didn't open with the Secret Key of an unfinished replacement: the
  /// next passkey there asks the person at once.
  final Set<String> missedPendingKeys;

  final String vaultId;
  final KmVaultValues values;
  final http.Client Function(String? pin) clientFor;
  final DeviceKeys deviceKeys;
  final KmTrust trust;
  final KmSetupParts parts;
  final KmBrowserAuth browser;

  /// Where an account's Secret Key and the downgrade pins are kept, when the vault has somewhere to keep them.
  final VaultKmSecretKeyStore? secretKeys;

  final DateTime Function() clock;

  http.Client? _client;
  KmSignIn? _signIn;
  DeviceKeyChoice? _choice;
  Uri? _server;
  String? _pin;
  var _email = '';

  /// Whether SSO or a passkey said who signs in, which may be another account than the address typed.
  var _namedByServer = false;

  /// The Secret Key the person typed, pasted or scanned, once an attempt with it went through.
  KmSecretKeyEntry? _entry;

  /// The keys this phone keeps, and the account they are of.
  KmHeldSecretKey? _held;
  String? _heldAccount;

  /// The 128-bit key this phone set aside, which a sign-in after a restore tries too.
  KmSecretKey? _aside;

  /// Keys the server may or may not have taken: an unfinished replacement's, and those kept aside for the address.
  KmSecretKeyV2? _replacing;

  /// Whether the last passkey sign-in was given [_replacing] in the person's place, and it didn't open the copy: the next
  /// one asks them.
  bool get pendingKeyMissed => _pendingKeyMissed;
  var _pendingKeyMissed = false;
  var _pending = const <KmSecretKeyV2>[];

  /// The password alone went through, with no Secret Key.
  var _passwordAlone = false;

  /// The server was restored from a backup, by the person's word ([VaultKmSecretKeyStore.restored]).
  var _restored = false;

  /// The password went through without the newest Secret Key this phone holds: with the older one, or with none.
  var _olderKey = false;

  /// The pinned Secret Key version of the address: above 0, the password alone is never sent.
  var _pinnedSecretKey = 0;

  /// The account being signed in to again, and the vault's list of its servers.
  String? _accountId;
  var _servers = const <KlavidorServer>[];

  /// The attempt holds the key of the account a passkey named, not necessarily the one of the address.
  var _keyOfPasskey = false;

  /// The sign-in attempt, once [connect] ran.
  KmSignIn get signIn => _signIn!;
  Uri get server => _server!;
  String get email => _email;

  /// The certificate the person trusted for [address], when the last [connect] was to that server: what a sign-up to it goes over too,
  /// or a server with a certificate of its own would be reached by the system's trust, which it fails.
  String? pinFor(String address) {
    final known = _server;
    if (known == null) return null;
    try {
      return kmServerUrl(address) == known ? _pin : null;
    } on KmError {
      return null;
    }
  }

  /// Whether a software key, sealed in the vault, binds the tokens because the phone has no hardware key: the
  /// sheet says so.
  bool get softwareKey => _choice?.software ?? false;

  /// Reads the server's config and the ways [email] has in. Throws an `insecure` [KmError] for a plain http
  /// address and an `address` one for a server that isn't a Klavidor Server, before anything else is sent.
  /// [pin] is the certificate the person compared and trusted, when the system doesn't. [accountId] is the account being
  /// signed in to again, and [servers] the vault's list of servers.
  Future<KmMethods> connect(String address, String email, {String? pin, String? accountId, List<KlavidorServer> servers = const []}) async {
    close();
    final url = kmServerUrl(address);
    final client = _client = clientFor(pin);
    final choice = _choice = await createDeviceKey(deviceKeys, kmDeviceKeyTag(vaultId));
    _server = url;
    _pin = pin;
    _email = email.trim();
    _namedByServer = false;
    final keys = secretKeys;
    _accountId = accountId;
    _keyOfPasskey = false;
    _servers = servers;
    // Signing in again to an account whose server moved: what this phone keeps under the address it had comes along. Only for
    // an address the vault's own list of servers names, which the person agreed to
    if (keys != null && accountId != null && servers.any((listed) => Uri.tryParse(listed.url)?.origin == url.origin)) {
      await keys.carry(url, userId: accountId, email: _email, listed: servers);
    }
    final pinnedIdentity = keys == null ? null : await keys.identityKey(url, servers);
    _restored = keys != null && await keys.restored(url, _email);
    final id = keys == null ? null : accountId ?? await keys.accountIdFor(url, _email);
    final held = keys == null || id == null ? null : await keys.held(url, id);
    _held = held;
    _heldAccount = held?.v1 != null || held?.v2 != null ? id : null;
    _aside = !_restored || keys == null || id == null ? null : await keys.asideSecretKey(url, id);
    _replacing = keys == null ? null : await KmRotation.pendingSecretKey(keys.values, email: _email);
    _pending = keys == null ? const [] : await keys.pending(url, _email);
    _pinnedSecretKey = keys == null ? 0 : await keys.minSecretKeyVersion(url, _email);
    final signIn = _signIn = KmSignIn(
      api: KmApi(
        client,
        proofs: KmDpop(choice.key, clock: clock, second: PhoneSecondKeyStore(deviceKeys, choice.reference)),
        clock: clock,
        clientFeatures: kmPhoneClientFeatures,
      ),
      server: url,
      // What this phone has seen of the account: a server that answers with older keys is refused
      marks: VaultKmMarks(values),
      device: KmDeviceInfo(name: parts.deviceName, kind: parts.deviceKind),
      opaque: parts.opaque,
      opaque2: parts.opaque2,
      deviceKey: choice.reference,
      // This phone decides which derivation a sign-in uses, from the keys it holds
      secretKey: held?.v1,
      secretKeyV2: held?.v2,
      secretKeyKeyVersion: keys == null || id == null ? null : await keys.secretKeyKeyVersion(url, id),
      // The typed address's account: a passkey or SSO may sign in another, which neither its held key nor what this phone
      // pinned of its sign-ins says anything about
      secretKeyAccountId: id,
      minSecretKeyVersion: _pinnedSecretKey,
      rememberSecretKeyVersion: keys == null ? null : (version) => keys.pinSecretKeyVersion(url, email, version),
      minAuthProtocolVersion: keys == null ? 1 : await keys.minAuthProtocolVersion(url, _email),
      rememberAuthProtocolVersion: keys == null ? null : (version) => keys.pinAuthProtocolVersion(url, email, version),
      pinnedOpaque2ServerKey: pinnedIdentity,
      rememberOpaque2ServerKey: keys == null ? null : (key) => keys.pinOpaque2ServerKey(url, key),
      argon2: parts.argon2,
      clock: clock,
    );
    return signIn.ways(_email);
  }

  /// The person said the server was restored from a backup: what this phone requires of the account's sign-ins there is
  /// dropped ([VaultKmSecretKeyStore.forgetServerProof]), and the attempt starts over.
  Future<void> serverRestored() async {
    final keys = secretKeys;
    final url = _server;
    if (keys == null || url == null) return;
    await keys.forgetServerProof(url, _email, listed: _servers);
    await connect(url.toString(), _email, pin: _pin, accountId: _accountId, servers: _servers);
  }

  /// The person said the server was set up again: its identity key is forgotten, and the attempt starts over.
  Future<void> serverSetUpAgain() async {
    final keys = secretKeys;
    final url = _server;
    if (keys == null || url == null) return;
    await keys.forgetServerIdentity(url);
    await connect(url.toString(), _email, pin: _pin, accountId: _accountId, servers: _servers);
  }

  /// Whether this phone keeps a Secret Key for the address, so the sheet asks for one only when the person has another.
  bool get holdsSecretKey => _held?.v1 != null || _held?.v2 != null;

  /// The master password through OPAQUE. An account with a Secret Key also needs it: [secretKey], what the person typed,
  /// pasted or scanned, wins over what this phone keeps, and is kept here once it has opened the account. Without one,
  /// the keys this phone has are tried: an unfinished replacement's, the kept one, those kept aside, and the password
  /// alone for an account that never had one.
  Future<KmSignInStep> password(String password, {KmSecretKeyEntry? secretKey}) async {
    // The address came from the server: what this phone remembers of that account's sign-ins is read for it first
    if (_namedByServer || _keyOfPasskey) {
      await connect(server.toString(), _email, pin: _pin, accountId: _accountId, servers: _servers);
    }
    _passwordAlone = false;
    _olderKey = false;
    if (secretKey != null) {
      _dropEntry();
      _entry = secretKey;
    }
    if (_entry case final typed?) {
      try {
        final step = await signIn.password(_email, password, secretKey: typed.v1, secretKeyV2: typed.v2);
        // A 128-bit key opened it: a newer one held here isn't what the account uses
        _olderKey = typed.v1 != null;
        return step;
      } catch (_) {
        // It opened nothing, so it is never kept
        _dropEntry();
        rethrow;
      }
    }

    // Null stands for what the sign-in was built with: the kept key, or none
    final pending = _pending.reversed.where((key) => key != _held?.v2 && key != _replacing).toList();
    final attempts = <({KmSecretKey? v1, KmSecretKeyV2? v2, bool alone})>[
      if (_replacing case final replacing?) (v1: null, v2: replacing, alone: false),
      if (holdsSecretKey) (v1: null, v2: null, alone: false),
      for (final key in pending) (v1: null, v2: key, alone: false),
      if (!holdsSecretKey && (_pinnedSecretKey == 0 || (_replacing == null && pending.isEmpty))) (v1: null, v2: null, alone: false),
      // A restored server may have the account as it was: with an older key this phone holds, or with none. Never once a
      // version is pinned that such a try falls short of: a sign-in or a key added since has shown the account has one
      if (_restored) ...[
        if (_held case KmHeldSecretKey(:final v1?, v2: _?) when _pinnedSecretKey <= 1) (v1: v1, v2: null, alone: false),
        if (holdsSecretKey && _pinnedSecretKey == 0) (v1: null, v2: null, alone: true),
        if (_aside case final aside? when _pinnedSecretKey <= 1) (v1: aside, v2: null, alone: false),
      ],
    ];
    // Keys the person never typed and this phone never kept: a refusal has to say that a Secret Key may be wanted
    final unseen = !holdsSecretKey && !attempts.any((attempt) => attempt.v2 == null);
    // What the kept key was refused with, which is what is said when nothing else goes through either
    KmSignInError? keptRefused;
    for (var i = 0; ; i++) {
      final (:v1, :v2, :alone) = attempts[i];
      final last = i == attempts.length - 1;
      try {
        final step = await signIn.password(_email, password, secretKey: v1, secretKeyV2: v2, withoutSecretKey: alone);
        _passwordAlone = alone || (v1 == null && v2 == null && !holdsSecretKey);
        _olderKey = alone || v1 != null;
        if (v1 != null && identical(v1, _aside)) {
          // The account has it after all: it is held again
          _held = KmHeldSecretKey(v1: v1, v2: _held?.v2);
          _aside = null;
        }
        return step;
      } on KmSignInError catch (e) {
        if (e.issue != KmSignInIssue.wrongPassword) rethrow;
        if (e.usedHeldSecretKey) keptRefused = e;
        if (last) {
          if (!unseen) throw keptRefused ?? e;
          throw KmSignInError(KmSignInIssue.wrongPassword, secretKeyMayBeMissing: true, offerServerRestored: e.offerServerRestored);
        }
      } on KmError catch (e) {
        if (e.problem != KmProblem.auth) rethrow;
        if (last) throw unseen ? const KmSignInError(KmSignInIssue.wrongPassword, secretKeyMayBeMissing: true) : keptRefused ?? e;
      }
    }
  }

  void _dropEntry() {
    _entry?.wipeKey();
    _entry = null;
  }

  /// The Secret Key the account asks for, from the version the server named; refuses a key of the other version.
  KmSecretKeyEntry readSecretKey(String text, {int? version}) => parseKmSecretKeyEntry(text, expectedVersion: version);

  /// A code for the second step the server owes: an authenticator code, an emailed code or the recovery code.
  Future<KmSignInStep> secondStep(String method, String code) => signIn.secondStep(method, code);

  /// Has the server mail the code of the email second step; a second request mails a new one.
  Future<void> sendEmailCode() => signIn.sendEmailCode();

  /// The second step answered by a security key, with no PRF asked of it.
  Future<KmSignInStep> securityKeyStep(KmPasskeyAsserter asserter) => kmSecurityKeySecondStep(signIn, asserter, prfEvalInput);

  /// SSO in the system's browser sheet.
  Future<KmSignInStep> sso() {
    _namedByServer = true;
    _dropEntry();
    return kmSsoSignIn(signIn, browser);
  }

  /// Ends the browser sheet the person cancelled from this sheet.
  Future<void> cancelSso() => browser.cancel();

  /// A passkey or security key, with its PRF when it has one. [prompts] asks the person for what opening the vault with it
  /// takes.
  Future<KmSignInStep> passkey(KmPasskeyAsserter asserter, {KmPasskeyPrompts? prompts}) async {
    _namedByServer = true;
    _dropEntry();
    final holder = _heldAccount;
    _pendingKeyMissed = false;
    final slot = '$server|${_email.toLowerCase()}';
    final asks = prompts == null ? null : _PendingKeyFirst(prompts, missedPendingKeys.contains(slot) ? null : _replacing);
    try {
      final step = await kmPasskeySignIn(
        signIn,
        holder == null ? asserter : _OfOneAccount(asserter, uuidBytes(holder)),
        _email,
        prfEvalInput,
        prompts: asks,
      );
      if (step case KmSignedIn(account: null, passkeyNotice: KmPasskeyNotice.secretKeyWrong) when asks?.gavePending ?? false) {
        _pendingKeyMissed = true;
        missedPendingKeys.add(slot);
      }
      // An old copy of the vault key opened the vault: written down before anything else can get in the way
      if (step case KmSignedIn(replaceVaultKey: true, :final session, :final account?)) {
        await kmNoteReplaceKey(values, session.userId, account.keyVersion);
      }
      return step;
    } on KmPasskeyOfAnotherAccount catch (e) {
      // Nothing was sent. The sign-in starts again with that account's own key, or none, never the one of another. A password
      // tried after it signs in the account of the address, whose key is looked up again then
      final asked = _accountId;
      await connect(server.toString(), _email, pin: _pin, accountId: e.accountId, servers: _servers);
      _accountId = asked;
      _keyOfPasskey = true;
      rethrow;
    }
  }

  /// Takes the address of the account [session] is for, when SSO or a passkey signed it in: a request for approval has to
  /// reach that account's devices, and the settings name it. What was typed stands when the server doesn't say.
  Future<void> settleEmail(KmSession session) async {
    if (_namedByServer) _email = await emailOf(session) ?? _email;
  }

  /// Whether to offer the phone's own passkey: the phone's credential provider can be asked (Android 14 and later)
  /// and the server's `assetlinks.json` names this app, which Credential Manager checks itself, so a way in that
  /// can't work isn't shown. Whether the account has a passkey isn't known: the server answers the same for every
  /// email, so [KmMethods.passkey] is always true.
  Future<bool> platformPasskeyOffered(KmMethods methods, KmPlatformPasskeys passkeys) async {
    if (!methods.passkey) return false;
    // A credential provider that doesn't answer within three seconds is taken as none, so it can't hold up
    // signing in
    final info = await passkeys.info().timeout(const Duration(seconds: 3), onTimeout: () => KmPlatformPasskeyInfo.unsupported);
    final package = info.package;
    if (!info.supported || package == null) return false;
    try {
      return assetLinksNameApp(await signIn.api.assetLinks(server, host: _domainHost(signIn.domain)), package);
    } on KmError {
      return false;
    }
  }

  /// Whether the last [openWithTrust] ended because the person didn't confirm it's them: they can try again.
  var trustCancelled = false;

  /// Opens an account that signed in without opening, with this phone's trusted-device key; null when the
  /// phone isn't trusted, its copy can't be opened, or the person didn't confirm it's them, and they go on to
  /// an approval or the password.
  Future<KmAccount?> openWithTrust(KmSession session) async {
    trustCancelled = false;
    try {
      return await signIn.openWithTrust(
        session,
        trust,
        kmTrustTag(vaultId, session.userId),
        // The copy isn't moved to another key while a replacement of the account's keys may still need its own
        mayMove: () => rotationTrustFree(values, () => KmRotation.pending(values)),
      );
    } on KmTrustUnreadable {
      return null;
    } on KmTrustCancelled {
      trustCancelled = true;
      return null;
    }
  }

  /// Makes the keys of an account that signed in with none (a first single sign-on sign-in made it, or the phone
  /// that did was closed before it enrolled), with this phone's trusted-device copy of the root key, and opens it.
  /// Null when the account has keys, or another device enrolled first: the person goes on with the trusted-device
  /// copy, an approval or the password. The copy is part of the enrolment, so the sheet's "Trust this phone" has
  /// nothing left to do for an account this opens.
  Future<KmAccount?> enrolKeys(KmSignedIn signed) =>
      signIn.enrolKeys(signed.session, trust, kmTrustTag(vaultId, signed.session.userId), newAccount: signed.newAccount);

  /// This phone's own request for approval from another device. [accountId] is the account it signed in as, which
  /// the answer has to be for.
  KmApprovalFlow approval(List<String> words, {String? accountId}) =>
      KmApprovalFlow(signIn, words: words, clock: clock, accountId: accountId);

  /// Seals the sign-in and returns the target the settings keep. With [trustPhone], also keeps a copy of the
  /// root key on the server that only this phone's hardware opens; a phone with no hardware key, or a server
  /// that refuses, is left untrusted and the sign-in stands.
  Future<({KlavidorTarget target, bool trusted})> finish(
    KmSession session,
    KmAccount account, {
    required bool trustPhone,
    KmSignedIn? signed,
  }) async {
    await kmKeepSignIn(values, KmSignedIn(session: session, account: account));
    await _keepSecretKey(session, signed);
    var trusted = false;
    if (trustPhone) {
      // What a replacement noted about the trusted keys says nothing of the ones this makes
      values.remove(keyRotationTrust);
      try {
        await signIn.trustThisPhone(session, account, trust, kmTrustTag(vaultId, session.userId));
        trusted = true;
      } on KmTrustUnavailable {
        // No hardware to trust
      } on KmError {
        // Trust is an extra: the sign-in stands without it
      }
    }
    final target = KlavidorTarget(
      accountId: session.userId,
      email: _email,
      servers: [KlavidorServer(url: server.toString(), role: KlavidorServer.home, pin: _pin)],
      deviceId: session.deviceId,
    );
    close();
    return (target: target, trusted: trusted);
  }

  /// Takes [deviceId], the one this phone was before it signed in again, off the account's devices with the new
  /// [session], so dead ones don't pile up. A server that refuses, or no longer knows it, is not an error.
  Future<void> forgetDevice(KmSession session, String deviceId) async {
    final signIn = _signIn;
    if (signIn == null || deviceId.isEmpty || deviceId == session.deviceId) return;
    try {
      await signIn.auth.signOutDevice(signIn.server, session.tokens.access, deviceId);
    } catch (_) {
      // It stays listed until the person removes it
    }
  }

  /// The address [session]'s account signs in with, or null when the server doesn't say. It is asked of the account
  /// rather than taken from what was typed: a browser may have signed someone else in.
  Future<String?> emailOf(KmSession session) async {
    final signIn = _signIn;
    if (signIn == null) return null;
    try {
      final answer = await signIn.api.call('GET', signIn.server, '/account/profile', token: session.tokens.access);
      final email = answer?['email'];
      return email is String && email.isNotEmpty ? email : null;
    } catch (_) {
      return null;
    }
  }

  /// Keeps what this sign-in proved of the account's Secret Key: the key it opened with, or the newer one of the server's
  /// copy. A later sign-in from this phone uses it and never the password alone. A key this phone already keeps for the
  /// account stays unless the sign-in says it is replaced.
  Future<void> _keepSecretKey(KmSession session, KmSignedIn? signed) async {
    final keys = secretKeys;
    if (keys == null) return;
    // An account opened by this phone's trusted copy carries no step of its own: the sign-in says what it proved
    final step = signed?.secretKey == null ? null : signed;
    final key = step?.secretKey ?? signIn.accountSecretKey;
    final replaces = step?.replaceKeptSecretKey ?? signIn.replaceKeptSecretKey;
    final version = step != null ? step.secretKeyKeyVersion : signIn.accountSecretKeyVersion;
    final other = await keys.loadSecretKeyV2(server, session.userId);
    final store = key != null && (replaces || other == null);
    other?.wipeKey();
    await keys.keep(
      server,
      userId: session.userId,
      email: _email,
      v1: _entry?.v1 ?? (_namedByServer ? null : _held?.v1),
      v2: store ? key : null,
      keyVersion: store ? version : null,
    );
    if (key != null) {
      await keys.pinSecretKeyVersion(server, _email, 2);
      // The account has its newest key again: a sign-in no longer tries older ones
      await keys.clearRestored(server, _email);
    }
    // An account the password alone opens has none of the keys kept aside for it. A restored one may get its own back
    if (key == null && _passwordAlone && !_restored) await keys.forgetPending(server, _email);
    // A restored account doesn't use the newer key: that one is set aside, not dropped, so that the account's own changes
    // don't prove the password with it
    if (key == null && _restored && _olderKey) {
      final newer = await keys.loadSecretKeyV2(server, session.userId);
      if (newer != null) {
        await keys.savePending(server, _email, newer);
        await keys.deleteSecretKeyV2(server, session.userId);
        newer.wipeKey();
      }
      // With the password alone, the account has no 128-bit key either
      if (_passwordAlone) await keys.setAsideSecretKey(server, session.userId);
    }
  }

  /// Ends a sign-in that opened the account and can't be kept: wipes its keys and ends the session on the server.
  /// A server that can't be reached is not an error.
  Future<void> abandon(KmSession session, KmAccount? account) async {
    account?.wipeSecrets();
    final signIn = _signIn;
    if (signIn == null) return;
    try {
      await signIn.auth.signOutDevice(signIn.server, session.tokens.access, session.deviceId);
    } catch (_) {
      // The session is forgotten here either way
    }
  }

  /// Lets go of the attempt: wipes what it holds and closes its client.
  void close() {
    _dropEntry();
    _held?.wipeKeys();
    _held = null;
    _heldAccount = null;
    _aside?.wipeKey();
    _aside = null;
    _replacing?.wipeKey();
    _replacing = null;
    for (final key in _pending) {
      key.wipeKey();
    }
    _pending = const [];
    _passwordAlone = false;
    _restored = false;
    _olderKey = false;
    _pinnedSecretKey = 0;
    _signIn?.close();
    _signIn = null;
    _client?.close();
    _client = null;
  }
}

/// The host in a config's `domain`, which may be given as a host or as an address.
String? _domainHost(String? domain) {
  if (domain == null || domain.isEmpty) return null;
  final parsed = Uri.tryParse(domain);
  if (parsed != null && parsed.hasScheme && parsed.host.isNotEmpty) return parsed.host;
  return domain.split('/').first.split(':').first;
}

/// The passkey chosen is of another account than the one whose Secret Key this sign-in holds.
class KmPasskeyOfAnotherAccount implements Exception {
  const KmPasskeyOfAnotherAccount(this.accountId);

  final String accountId;
}

/// [inner], refused when the passkey names another account than [accountId]: the sign-in was given that account's key,
/// which must not open, or be saved for, another one. A credential that names none was asked for by the address.
class _OfOneAccount implements KmPasskeyAsserter {
  _OfOneAccount(this.inner, this.accountId);

  final KmPasskeyAsserter inner;
  final Uint8List accountId;

  @override
  Future<KmPasskeyAssertion> assertion(KmPasskeyOptions options, Uint8List prfInput, Uri server) async {
    final assertion = await inner.assertion(options, prfInput, server);
    final handle = assertion.userHandle;
    if (handle != null && handle.length == accountId.length && !_same(handle, accountId)) {
      throw KmPasskeyOfAnotherAccount(uuidText(handle));
    }
    return assertion;
  }

  static bool _same(Uint8List a, Uint8List b) {
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }
}

/// The person's prompts, with the Secret Key of an unfinished replacement, where there is one, given in their place: a
/// passkey's copy may be under it by now. The core asks once in a sign-in.
class _PendingKeyFirst implements KmPasskeyPrompts {
  _PendingKeyFirst(this._person, this._pending);

  final KmPasskeyPrompts _person;
  final KmSecretKeyV2? _pending;
  var gavePending = false;

  @override
  Future<KmSecretKeyV2?> secretKey() async {
    final key = _pending;
    if (key == null) return _person.secretKey();
    gavePending = true;
    // A copy: the core wipes what it is given
    return KmSecretKeyV2.fromBytes(key.bytes);
  }

  @override
  Future<KmFingerprintAnswer?> fingerprint(KmFingerprintCheck check, {required bool mayHaveNothing}) =>
      _person.fingerprint(check, mayHaveNothing: mayHaveNothing);

  @override
  Future<bool> takeBackRefusal() => _person.takeBackRefusal();

  @override
  Future<bool> keepNewSecretKey(KmSecretKeyV2 key) => _person.keepNewSecretKey(key);
}
