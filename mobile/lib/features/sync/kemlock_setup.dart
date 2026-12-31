/// The setup sheet of Klavidor Server sync (add-kemlock-server-sync, task 5.2),
/// adapted from the design canvas's SignIn sheet to the phone's sheets.
///
/// The steps: the server's address and the email; the ways in the server
/// offers that email (SSO first when the domain uses it, then a security key,
/// then the master password; only SSO where "Require SSO" applies); the second
/// step when the account owes one (an authenticator code, an emailed code that the
/// server is asked to send, a security key, or the account's recovery code, which is
/// always there); trusting a self-signed certificate when the
/// phone doesn't; and, for a sign-in that left the account closed (SSO, or a
/// key without PRF), opening it by an approval from another device or by the
/// master password. An account that SSO just made has no keys: this phone makes
/// them and opens it, with no further step. "Trust this phone" is on by default. The master password
/// is used once and never kept.
library;

import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/providers.dart';
import '../../core/public_suffixes.dart';
import '../../core/toasts.dart';
import '../../i18n/messages.dart';
import '../../platform/browser_auth.dart';
import '../../platform/device_keys.dart';
import '../../platform/network.dart';
import '../../platform/pinned_http.dart';
import '../../platform/platform_passkeys.dart';
import '../../platform/push.dart';
import '../../platform/security_keys.dart';
import '../../security_key/fido/client_pin.dart';
import '../../security_key/fido/ctap.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../../vault/vault_providers.dart';
import '../../vault/vault_store.dart' show VaultSession;
import '../generator/word_list.dart';
import '../security_keys/key_widgets.dart';
import '../security_keys/pin_forms.dart';
import '../settings/auto_lock.dart';
import '../settings/offline_alert.dart';
import '../spaces/fingerprint_view.dart' show FingerprintGroupRows;
import '../spaces/space_policies_provider.dart';
import 'account/account_rotation.dart' show kemlockReplacesSafely, kemlockRotationsProvider;
import 'account/account_secret_key_step.dart';
import 'account/account_signup.dart';
import 'account/kemlock_marks.dart';
import 'account/kemlock_replace_offer.dart';
import 'account/kemlock_secret_keys.dart';
import 'account/passkey_prompts.dart';
import 'kemlock/km_account.dart';
import 'kemlock/km_api.dart';
import 'kemlock/km_approvals.dart';
import 'kemlock/km_auth_api.dart';
import 'kemlock/km_marks.dart';
import 'kemlock/km_models.dart' show KemlockTarget;
import 'kemlock/km_move_end.dart' show kmMoveSourceOf;
import 'kemlock/km_passkey.dart';
import 'kemlock/km_platform_passkey.dart';
import 'kemlock/km_secret_key_entry.dart';
import 'kemlock/km_session.dart';
import 'kemlock/km_signin.dart';
import 'kemlock_flow.dart';
import 'kemlock_host_factory.dart';
import 'kemlock_key_step.dart';
import 'kemlock_move_sheet.dart';
import 'kemlock_resume.dart';
import 'phrase_view.dart';
import 'sync.dart';
import 'sync_messages.dart';
import 'sync_sheet_frame.dart';
import 'sync_store.dart';

/// Finds the fingerprint of a certificate the phone doesn't trust, or null. It passes the network gate first, so it
/// throws an `OfflineException` while offline mode is on. Tests override it, as they have no TLS server.
final kemlockCertificateProbeProvider = Provider<Future<String?> Function(Uri server)>((ref) {
  final gate = ref.watch(networkGateProvider);
  return (server) async {
    gate.check(server);
    return untrustedCertificate(server);
  };
});

enum _Step { address, ways, secondStep, certificate, open, approval, compare, secretKey, signup }

/// The words for what stopped a Klavidor Server sign-in. [host] is the server the person typed, which the refused
/// downgrade names.
String kemlockProblemText(BuildContext context, Object error, {String host = ''}) => switch (error) {
  // The key this phone keeps may no longer be the account's
  KmSignInError(issue: KmSignInIssue.wrongPassword, usedHeldSecretKey: true) => context.t('kemlock.signin.wrongPasswordOrReplacedKey'),
  KmPasskeyOfAnotherAccount() => context.t('kemlock.signin.passkeyOtherAccount'),
  // No Secret Key went with that attempt, and the server doesn't say whether the account has one
  KmSignInError(issue: KmSignInIssue.wrongPassword, secretKeyMayBeMissing: true) => context.t('kemlock.signin.wrongPasswordOrSecretKey'),
  KmSignInError(:final issue, :final detail) => context.t('kemlock.signin.${issue.name}', {'host': host, 'methods': detail ?? ''}),
  KmApprovalError(:final issue) => context.t('kemlock.approval.problem.${issue.name}'),
  KmKeysWentBack() => context.t('kemlock.keysWentBack.body'),
  // The server is still writing another change of the account: nothing is known yet, and nothing is given up
  KmError(slug: 'account-busy') => context.t('kemlock.problem.accountBusy'),
  // A refused fresh proof is never the sign-in's password
  KmError(slug: 'proof-refused') => context.t('kemlock.acct.problem.proofRefused'),
  KmError(problem: KmProblem.auth) => context.t('kemlock.signin.wrongPassword'),
  KmError(problem: KmProblem.network, handshakeFailed: true) => context.t('sync.problem.certificate'),
  KmError(problem: KmProblem.rateLimited) => context.t('kemlock.problem.rateLimited'),
  KmPlatformPasskeyError(code: 'noCredential') => context.t('kemlock.passkey.noCredential'),
  KmPlatformPasskeyError(:final code, :final message) => context.t('kemlock.passkey.failed', {'reason': message ?? code}),
  KmSecretKeyEntryError(:final problem) => context.t('kemlock.acct.secretKey.problem.${problem.name}'),
  KmOtherAccount(:final email, :final host, :final ownEmail, :final ownHost) => context.t(
    email == null ? 'kemlock.resume.otherUnnamed' : 'kemlock.resume.other',
    {'email': email ?? '', 'host': host, 'ownEmail': ownEmail, 'ownHost': ownHost},
  ),
  KmKeyStepError(:final problem, :final rpId) => context.t('kemlock.key.${problem.name}', {'host': rpId ?? ''}),
  SecurityKeyError() || PinError() || CtapError() => keyErrorText(context, error) ?? '',
  _ => problemText(context, problemOf(error)),
};

/// Turns Klavidor Server sync on. [top] sits above the first step's fields (the sync sheet's choice of backend).
class KemlockSetup extends ConsumerStatefulWidget {
  const KemlockSetup({super.key, required this.onClose, this.top, this.resume, this.onResumed});

  final VoidCallback onClose;

  /// The account to sign in again to, after its session ended: the address and email are filled in, and its settings stay.
  final KemlockTarget? resume;

  /// Called once [resume]'s account is signed in again.
  final VoidCallback? onResumed;
  final Widget? top;

  @override
  ConsumerState<KemlockSetup> createState() => _KemlockSetupState();
}

class _KemlockSetupState extends ConsumerState<KemlockSetup> {
  var _step = _Step.address;
  final _server = TextEditingController();
  final _email = TextEditingController();
  final _passwordText = TextEditingController();
  final _code = TextEditingController();
  var _busy = false;
  var _deriving = false;

  /// A replacement of the vault key begun from this vault isn't known to be over.
  var _replacementPending = false;
  Object? _error;
  String? _notice;

  /// Which way out of a refusal the person is confirming: `serverRestored` or `setUpAgain`.
  String? _wayOut;

  /// The sign-in whose trusted copy waits for the person, who closed the prompt.
  KmSignedIn? _trustWaiting;

  KmSetupFlow? _flow;

  /// The session [_flow] seals what it keeps with: a sign-in that ends in another one is not saved.
  VaultSession? _flowSession;
  KmMethods? _methods;
  String? _untrusted;
  var _certificateChanged = false;
  var _trust = true;
  var _inBrowser = false;
  var _platformPasskey = false;

  /// The server answered a sign-in with `sso-required`: SSO is the only way in offered for this email.
  var _ssoOnly = false;
  var _reach = SecurityKeyCapabilities.none;

  KmSecondStep? _second;
  var _method = 'totp';

  /// Whether the server was asked to mail the code of this second step, and whether that happened on its own already
  /// (once, when email became the chosen method): later requests are the person's.
  var _emailSent = false;
  var _emailAsked = false;

  /// Whether this phone waits for another device to approve it.
  var _asking = false;
  KmApprovalFlow? _approval;

  /// The second step of a sign-in another device approved, while it is asked for.
  KmApprovalSecondStep? _approvalSecond;

  /// The answer to it on its way, which the flow's client stays open for.
  Future<void>? _answering;

  /// The wait for [_approval]'s answer, while it is under way.
  Future<void>? _waiting;
  String? _phrase;

  /// The account the last sign-in was for, which an approval of this phone has to be of.
  String? _signedIn;

  /// An approval that answered, until the person typed the asked groups of its fingerprint. Nothing of it is kept before.
  KmApprovalCompare? _compare;

  /// Whether [_compare] was given its answer: it stays for the step to show while the answer is acted on, and the sheet
  /// closing from then on ends nothing.
  var _answered = false;

  /// What was typed for each asked group, in the order the approval asks for them: at least as many as it asks.
  final _groups = <TextEditingController>[];

  KmKeyStep? _keyStep;
  KmKeyStatus? _keyStatus;

  /// The account asked for its Secret Key (`secretKeyRequired`): the key typed or scanned, until the sign-in goes through.
  final _secretKey = TextEditingController();
  var _scanning = false;

  /// Set once the person has another Secret Key than the one this phone keeps to give.
  var _otherKey = false;

  /// Set once signed in to a server that the vault's old store can move from: the move's sheet takes this one's place.
  KemlockTarget? _moveTarget;

  @override
  void initState() {
    super.initState();
    if (widget.resume case final target?) {
      _server.text = target.home.url;
      _email.text = target.email;
    }
    for (final controller in [_server, _email, _passwordText, _code, _secretKey, ..._groups]) {
      controller.addListener(() => setState(() {}));
    }
    unawaited(_readReplacement());
  }

  /// The server may have taken the new keys of an unfinished replacement, or not: every step of the sign-in then says to
  /// keep the sheets and kits of both. Asks no server.
  Future<void> _readReplacement() async {
    final session = ref.read(vaultControllerProvider).session;
    if (session == null) return;
    try {
      final pending = await ref.read(kemlockRotationsProvider).pending(VaultKmValues(ref.read(vaultStoreProvider), session));
      if (mounted && pending != null && !pending.otherAccount) setState(() => _replacementPending = true);
    } on Object catch (error) {
      debugPrint('Reading whether a replacement is unfinished failed: ${error.runtimeType}');
    }
  }

  @override
  void dispose() {
    final compare = _answered ? null : _compare;
    final flow = _flow;
    _approval?.cancel();
    // Ending a session needs the flow's client, so it closes after: after the answer's rejection, or after a wait
    // that may still be given one
    // The key an approval gave is wiped at once; ending a comparison needs the flow's client
    _approvalSecond?.close();
    final ending = compare?.reject() ?? _answering ?? _waiting;
    if (ending == null) {
      flow?.close();
    } else {
      unawaited(ending.whenComplete(() => flow?.close()));
    }
    for (final controller in [_server, _email, _passwordText, _code, _secretKey, ..._groups]) {
      controller.dispose();
    }
    super.dispose();
  }

  Future<void> _run(Future<void> Function() action) async {
    setState(() {
      _busy = true;
      _error = null;
      _notice = null;
      _wayOut = null;
    });
    try {
      await action();
    } catch (e) {
      if (mounted) setState(() => _fail(e));
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
          _deriving = false;
        });
      }
    }
  }

  /// Keeps [e] as the error the sheet shows. A server that requires single sign-on for the account says so after
  /// the sign-in's proof, whichever way was tried: the sheet goes back to the ways in and offers SSO only.
  void _fail(Object e) {
    final error = kmSignInFailure(e);
    _error = error;
    // Whatever step it came at is spent: once the person chose, they sign in from the start
    if (error is KmKeysWentBack) {
      _approvalSecond?.close();
      _approvalSecond = null;
      _second = null;
      _code.clear();
      _step = _Step.ways;
    }
    if (error is KmSignInError && error.issue == KmSignInIssue.ssoRequired) {
      _ssoOnly = true;
      _step = _Step.ways;
    }
    // The field for the account's new key, in case that is what happened
    if (error is KmSignInError && error.usedHeldSecretKey) _otherKey = true;
    // The second step came too late: its challenge is spent, so the sign-in starts again from the password or the passkey
    if (error is KmSignInError && error.issue == KmSignInIssue.challengeExpired) {
      _approvalSecond?.close();
      _approvalSecond = null;
      _second = null;
      _code.clear();
      _step = _Step.ways;
    }
    // The keys that opened the account were not the ones typed: the session is over
    if (error is KmSignInError && error.issue == KmSignInIssue.fingerprintMismatch) {
      _second = null;
      _step = _Step.address;
    }
    if (error is KmSignInError && error.issue == KmSignInIssue.secretKeyRequired) {
      // Asked for again after a key was given: it is the other version's. The first time, the step only asks
      _error = _step == _Step.secretKey ? const KmSecretKeyEntryError(KmSecretKeyEntryProblem.version) : null;
      _step = _Step.secretKey;
      _scanning = false;
    }
  }

  Future<KmSetupFlow> _newFlow() async {
    final session = _flowSession = ref.read(vaultControllerProvider).session!;
    return KmSetupFlow(
      vaultId: ref.read(vaultControllerProvider).vault.id,
      values: VaultKmValues(ref.read(vaultStoreProvider), session),
      clientFor: ref.read(kemlockClientFactoryProvider),
      deviceKeys: ref.read(deviceKeysProvider),
      trust: ref.read(kemlockTrustProvider),
      parts: ref.read(kemlockSetupPartsProvider),
      browser: ref.read(browserAuthProvider),
      secretKeys: VaultKmSecretKeyStore(VaultKmValues(ref.read(vaultStoreProvider), session)),
      clock: ref.read(clockProvider),
      missedPendingKeys: ref.read(kemlockMissedPendingKeysProvider),
    );
  }

  bool get _canConnect => !_busy && _server.text.trim().isNotEmpty && _email.text.trim().isNotEmpty;

  /// The certificate already trusted for the server being signed in to again, while the address is still its own. One
  /// that changed since is refused, never taken in its place.
  String? get _resumePin {
    final home = widget.resume?.home;
    return home != null && _server.text.trim() == home.url ? home.pin : null;
  }

  /// The account being signed in to again, as the settings have it now: they may know more of it than
  /// [KemlockSetup.resume].
  KemlockTarget? get _resumed {
    final before = widget.resume;
    return before == null ? null : ref.read(syncProvider).settings?.kemlock ?? before;
  }

  /// Ends a sign-in that is for another account or server than the one being signed in to again, before any session,
  /// key, setting or cache of it is made or kept. True when it did: the sheet is back at its first step, saying who
  /// signed in.
  Future<bool> _refuseAnother(KmSession session, KmAccount? account) async {
    final before = _resumed;
    final flow = _flow!;
    if (before == null || resumesAccount(before, session.userId, flow.server)) return false;
    final email = await flow.emailOf(session);
    await flow.abandon(session, account);
    if (!mounted) return true;
    setState(() {
      _passwordText.clear();
      _secretKey.clear();
      _step = _Step.address;
      _error = KmOtherAccount(email: email, host: kmHost(flow.server.toString()), ownEmail: before.email, ownHost: kmHost(before.home.url));
    });
    return true;
  }

  Future<void> _connect({String? pin}) => _run(() async {
    pin ??= _resumePin;
    _flow?.close();
    _ssoOnly = false;
    // Typed for the address before, which may not be this one
    _secretKey.clear();
    _scanning = false;
    _otherKey = false;
    _approvalSecond?.close();
    _approvalSecond = null;
    _trustWaiting = null;
    final flow = _flow = await _newFlow();
    final reach = await ref.read(securityKeysProvider).capabilities();
    try {
      final methods = await flow.connect(
        _server.text,
        _email.text,
        pin: pin,
        accountId: _resumed?.accountId,
        servers: _resumed?.servers ?? ref.read(syncProvider).settings?.kemlock?.servers ?? const [],
      );
      final platformPasskey = await flow.platformPasskeyOffered(methods, ref.read(platformPasskeysProvider));
      if (!mounted) return;
      setState(() {
        _methods = methods;
        _reach = reach;
        _platformPasskey = platformPasskey;
        _step = _Step.ways;
      });
    } on KmError catch (e) {
      // Only a handshake the phone broke off may be over a self-signed certificate; the probe tells whether
      // the certificate is the cause
      if (e.problem != KmProblem.network || !e.handshakeFailed) rethrow;
      final server = kmServerUrl(_server.text);
      final fingerprint = await ref.read(kemlockCertificateProbeProvider)(server);
      final trusted = ref.read(certificatePinsProvider).trustedFor(server, pin);
      // The one already trusted isn't asked again; another one is, as changed
      if (fingerprint == null || !mounted || (trusted != null && normalizeFingerprint(trusted) == normalizeFingerprint(fingerprint))) {
        rethrow;
      }
      setState(() {
        _certificateChanged = trusted != null;
        _untrusted = fingerprint;
        _step = _Step.certificate;
      });
    }
  });

  Future<void> _trustCertificate() async {
    final fingerprint = _untrusted;
    if (fingerprint == null) return;
    // Kept for every later request to this server, those made before a sign-in ends included
    ref.read(syncProvider.notifier).trustCertificate(kmServerUrl(_server.text), fingerprint);
    await _connect(pin: fingerprint);
  }

  /// The Secret Key typed, pasted or scanned, or null when the field is empty. A sheet of another server or account is
  /// refused before anything is sent.
  KmSecretKeyEntry? _typedSecretKey() {
    if (_secretKey.text.trim().isEmpty) return null;
    final flow = _flow!;
    final entry = flow.readSecretKey(_secretKey.text);
    if (!entry.namesAccount(flow.server, flow.email)) {
      entry.wipeKey();
      throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.mismatch);
    }
    return entry;
  }

  /// Signs in with the password, and the Secret Key when the field has one.
  Future<void> _password() => _run(() async {
    final entry = _typedSecretKey();
    setState(() => _deriving = true);
    await _after(await _flow!.password(_passwordText.text, secretKey: entry));
    if (mounted) _secretKey.clear();
  });

  void _scannedSecretKey(String data) {
    setState(() {
      _scanning = false;
      _secretKey.text = data;
    });
    if (!_busy) unawaited(_password());
  }

  Future<void> _sso() => _run(() async {
    setState(() => _inBrowser = true);
    try {
      // The browser covers the app, which must not lock under it
      await _after(await ref.read(autoLockHoldsProvider).withHeld(() => _flow!.sso()));
    } finally {
      if (mounted) setState(() => _inBrowser = false);
    }
  });

  /// The step that asks the person's security key, or null when the sheet closed meanwhile. [withPrf] is off for a second
  /// step, which only needs the key's signature.
  Future<KmKeyStep?> _newKeyStep({required bool withPrf}) async {
    final clock = ref.read(clockProvider);
    final nfcMessage = context.t('kemlock.key.hold.ios');
    final nfcFailure = context.t('securityKeys.nfc.failed');
    final suffixes = await ref.read(publicSuffixListProvider.future);
    if (!mounted) return null;
    return _keyStep = KmKeyStep(
      keys: ref.read(securityKeysProvider),
      hold: ref.read(autoLockHoldsProvider).hold,
      nfcMessage: nfcMessage,
      nfcFailure: nfcFailure,
      now: clock,
      suffixes: suffixes,
      withPrf: withPrf,
      onStatus: (status) {
        if (mounted) setState(() => _keyStatus = status);
      },
      askPin: (wrong) async => mounted ? showKeyPinPromptFor(context, body: context.t('kemlock.key.pin'), wrong: wrong) : null,
    );
  }

  /// Runs [answer] with the key step, which the person can cancel; nothing was sent to the server then, and the screen is
  /// as it was.
  Future<void> _withKey(Future<KmSignInStep> Function(KmKeyStep step) answer, {required bool withPrf}) async {
    final step = await _newKeyStep(withPrf: withPrf);
    if (step == null) return;
    try {
      await _after(await answer(step));
    } on SecurityKeyCancelled {
      // Nothing was sent to the server: the screen is as it was
    } finally {
      _keyStep = null;
      if (mounted) setState(() => _keyStatus = null);
    }
  }

  /// What a passkey sign-in asks the person on the way to opening the vault.
  AppPasskeyPrompts _prompts() => AppPasskeyPrompts(context: context, flow: _flow!, now: ref.read(clockProvider));

  Future<void> _securityKey() => _run(() {
    final prompts = _prompts();
    return _withKey((step) => _flow!.passkey(step, prompts: prompts), withPrf: true);
  });

  /// The second step answered by the person's security key.
  Future<void> _secondStepKey() => _run(() => _approvalSecond == null ? _withKey(_flow!.securityKeyStep, withPrf: false) : _approvalKey());

  Future<void> _platformSignIn() => _run(() async {
    try {
      // The provider's screen covers the app, which must not lock under it. The questions asked after it, and the Secret
      // Key they may show, are the app's own screens, which lock as any other does
      final asserter = _HeldAsserter(KmPlatformAsserter(ref.read(platformPasskeysProvider)), ref.read(autoLockHoldsProvider));
      await _after(await _flow!.passkey(asserter, prompts: _prompts()));
    } on SecurityKeyCancelled {
      // The person closed the picker: the screen is as it was
    }
  });

  Future<void> _secondStep() => _run(() async {
    final approval = _approvalSecond;
    if (approval == null) return _after(await _flow!.secondStep(_method, _code.text.trim()));
    await _answerApproval(() => approval.answer(_method, _code.text.trim()));
  });

  /// Answers an approval's second step with [answer]. An approval whose step went through and whose account then
  /// didn't open is spent, and its step is left: it takes no other answer.
  Future<void> _answerApproval(Future<KmApprovalCompare> Function() answer) async {
    Future<void> run() async {
      try {
        await _compareApproved(await answer());
      } on StateError {
        if (mounted) _dropApproval(notice: context.t('kemlock.approval.spent'));
      } on KmSignInError catch (e) {
        if (e.issue == KmSignInIssue.unreadable) _dropApproval();
        rethrow;
      }
    }

    final answered = run();
    // A sheet closing meanwhile waits for it, so the session it opens can still be ended
    _answering = answered.catchError((Object _) {});
    try {
      await answered;
    } finally {
      _answering = null;
    }
  }

  void _dropApproval({String? notice}) {
    _approvalSecond?.close();
    if (!mounted) return;
    setState(() {
      _approvalSecond = null;
      _code.clear();
      _step = _Step.open;
      _notice = notice;
    });
  }

  /// The approval's second step answered by the person's security key.
  Future<void> _approvalKey() async {
    final approval = _approvalSecond!;
    final step = await _newKeyStep(withPrf: false);
    if (step == null) return;
    try {
      final suffixes = await ref.read(publicSuffixListProvider.future);
      await _answerApproval(() => approval.securityKeyWith(step, suffixes: suffixes));
    } on SecurityKeyCancelled {
      // Nothing was sent to the server: the screen is as it was
    } finally {
      _keyStep = null;
      if (mounted) setState(() => _keyStatus = null);
    }
  }

  /// The account an approval opened, for the person to compare before anything of it is kept.
  Future<void> _compareApproved(KmApprovalCompare compare) async {
    if (!mounted) return compare.reject();
    setState(() {
      _approvalSecond = null;
      _passwordText.clear();
      while (_groups.length < compare.asked.length) {
        _groups.add(TextEditingController()..addListener(() => setState(() {})));
      }
      for (final group in _groups) {
        group.clear();
      }
      _error = null;
      _notice = null;
      _compare = compare;
      _answered = false;
      _step = _Step.compare;
    });
  }

  /// Leaves an approval's second step: the approved sign-in is dropped.
  void _leaveApprovalSecond() {
    final approval = _approvalSecond;
    if (approval == null || _busy) return;
    setState(() {
      _approvalSecond = null;
      _error = null;
      _step = _Step.open;
    });
    approval.close();
  }

  /// The methods of the second step asked for now, an approval's or a sign-in's, and those this app can't answer.
  List<String> get _secondMethods => _approvalSecond?.methods ?? _second!.methods;
  List<String> get _secondUnsupported => _approvalSecond?.unsupported ?? _second!.unsupported;

  /// Whether this phone can answer a security key second step: it reaches keys.
  bool get _canKey => kmCanReachKey(_reach);

  /// The second-step methods the sheet lets the person choose among, in the server's order. The recovery code is not
  /// among them: it has a choice of its own, always there.
  List<String> _choices(List<String> methods) => [
    for (final method in methods)
      if (method == 'totp' || method == 'email' || (method == 'webauthn' && _canKey)) method,
  ];

  /// Asks the server to mail the code of the email second step, and says so. A refusal (a mail that can't be sent, a rate
  /// limit) is shown, and the person can ask again.
  Future<void> _mailCode() async {
    try {
      final approval = _approvalSecond;
      await (approval == null ? _flow!.sendEmailCode() : approval.sendEmailCode());
      if (mounted) setState(() => _emailSent = true);
    } catch (e) {
      if (mounted) setState(() => _fail(e));
    }
  }

  Future<void> _sendEmail() => _run(_mailCode);

  /// Chooses [method] for the second step. Email has its code mailed the first time it is chosen.
  void _chooseMethod(String method) {
    if (_busy) return;
    setState(() {
      _method = method;
      _code.clear();
      _error = null;
    });
    if (method == 'email') unawaited(_run(_mailFirst));
  }

  /// Mails the email code when email is the chosen method and this second step hasn't had one asked for yet.
  Future<void> _mailFirst() async {
    if (_emailAsked) return;
    _emailAsked = true;
    await _mailCode();
  }

  /// Goes on from a sign-in step: a second step is asked for, a signed-in account that opens is finished, and
  /// one that doesn't open is left for an approval or the master password.
  Future<void> _after(KmSignInStep step) async {
    if (!mounted) return;
    switch (step) {
      case final KmSecondStep second:
        // Without a method the phone can answer, the recovery code is what is left, and it is always offered
        final choices = _choices(second.methods);
        setState(() {
          _approvalSecond = null;
          _second = second;
          _method = choices.isEmpty ? kmRecoveryStep : choices.first;
          _code.clear();
          _emailSent = false;
          _emailAsked = false;
          _step = _Step.secondStep;
        });
        if (_method == 'email') await _mailFirst();
      case final KmSignedIn signed:
        // Before the account's keys are made or a trusted copy is tried: nothing of another account is touched
        if (await _refuseAnother(signed.session, signed.account)) return;
        if (!mounted) return;
        _signedIn = signed.session.userId;
        await _flow!.settleEmail(signed.session);
        // An account with no keys yet (SSO made it) is enrolled by this phone, which holds its copy of the root key
        // from then on; any other account opens with the phone's copy, or is left for an approval or the password
        final enrolled = signed.account == null ? await _flow!.enrolKeys(signed) : null;
        var account = signed.account ?? enrolled;
        final byTrust = account == null;
        account ??= await _flow!.openWithTrust(signed.session);
        _trustWaiting = account == null && _flow!.trustCancelled ? signed : null;
        if (account != null) {
          // The copy it was just opened with stays as it is: making another replaces its key before the new copy is
          // stored, and a lost upload would leave the phone with neither
          await _finish(signed.session, account, trustPhone: !byTrust && enrolled == null && _trust, signed: signed);
          return;
        }
        if (!mounted) return;
        setState(() {
          _passwordText.clear();
          // Why the passkey signed in without opening the vault
          if (signed.passkeyNotice case final notice?) {
            // The person may have typed no key: what didn't open was tried for them
            _notice = context.t('kemlock.passkeyNotice.${_flow!.pendingKeyMissed ? 'pendingKeyMissed' : notice.name}');
          }
          _step = _Step.open;
        });
    }
  }

  Future<void> _finish(KmSession session, KmAccount account, {bool? trustPhone, KmSignedIn? signed}) async {
    // Every way in ends here, an approval's included: nothing is kept of another account than the one signed in to again
    if (await _refuseAnother(session, account) || !mounted) return;
    final before = _resumed;
    final messages = ref.read(messagesProvider);
    // The device this phone was is dead: the new session takes it off the list
    if (before != null && before.accountId == session.userId) await _flow!.forgetDevice(session, before.deviceId);
    // Read before the flow closes. Said once the sign-in is kept, by a message that outlives this sheet
    final keyNotice = signed?.secretKeyNotice ?? _flow!.signIn.secretKeyNotice;
    final passkeyNotice = signed?.passkeyNotice;
    final replaceVaultKey = signed?.replaceVaultKey ?? false;
    // An account with no Secret Key yet is first told to add one, and reads that the vault key is to be replaced. The offer
    // follows where the key is added; the note of what is owed is written already
    final needsKeyFirst = replaceVaultKey && passkeyNotice == KmPasskeyNotice.upgradeNeedsSecretKey && keyNotice == null;
    // The vault is open now, so no notice asks for another way in. A refused older copy is still said, and, like what became
    // of a sheet just kept, stays on the screen until it is closed
    final (about, stays) = switch (passkeyNotice) {
      null ||
      KmPasskeyNotice.secretKeyNeeded ||
      KmPasskeyNotice.secretKeyWrong ||
      KmPasskeyNotice.fingerprintNotChecked ||
      KmPasskeyNotice.otherKeyVersion ||
      KmPasskeyNotice.unknownCopy => (null, false),
      KmPasskeyNotice.oldCopyRefused => ('oldCopyRefusedOpened', true),
      KmPasskeyNotice.newSecretKeyNotSaved || KmPasskeyNotice.newSecretKeyUnconfirmed => (passkeyNotice.name, true),
      _ => (passkeyNotice.name, needsKeyFirst),
    };
    final said = [
      if (keyNotice != null) messages.t('kemlock.secretKeyNotice.${keyNotice.name}'),
      if (about != null && !stays) messages.t('kemlock.passkeyNotice.$about'),
    ];
    final mustRead = about != null && stays ? messages.t('kemlock.passkeyNotice.$about') : null;
    // A vault that still has to move shows the move's sheet now: the vault key is replaced after it
    final afterMove = messages.t('kemlock.replaceVaultKey.afterMove');
    final toasts = ref.read(toastsProvider.notifier);
    // Read before the sheet closes, which what follows the sign-in comes after
    final host = mounted ? Navigator.of(context, rootNavigator: true).context : null;
    final controller = ref.read(vaultControllerProvider.notifier);
    final providers = host == null || !host.mounted ? null : ProviderScope.containerOf(host, listen: false);
    final offerNow = replaceVaultKey && !needsKeyFirst;
    final readFirst = needsKeyFirst ? '$mustRead ${messages.t('kemlock.replaceVaultKey.owed')}' : mustRead;
    final done = await _flow!.finish(session, account, trustPhone: trustPhone ?? _trust, signed: signed);
    if (said.isNotEmpty) toasts.show(said.join(' '), severity: ToastSeverity.info);
    final vaultSession = ref.read(vaultControllerProvider).session;
    // Locked meanwhile: the vault that is open now may be another one, which this sign-in was not for
    if (vaultSession == null || !identical(vaultSession, _flowSession) || !mounted) return;
    bool vaultOpen() => controller.stillOpen(vaultSession);
    final store = ref.read(syncProvider.notifier);
    if (before != null) {
      // Signed in again to the same account, which was checked above: its settings and what sync knows of its items stay
      final resumed = resumedTarget(before, done.target) ?? done.target;
      await store.saveSettings((store.snapshot.settings ?? noSync).copyWith(kemlock: resumed), vaultSession);
      store.signedInAgain();
      if (mounted) _passwordText.clear();
      widget.onResumed?.call();
      if (host != null && host.mounted) {
        unawaited(showKemlockAfterSignIn(host, mustRead: readFirst, replaceVaultKey: offerNow, vaultOpen: vaultOpen));
      }
      return;
    }
    await store.forgetScope(kemlockScope, vaultSession);
    final settings = store.snapshot.settings ?? noSync;
    // A vault whose own entries were kept in a Vaultwarden home, or sync with WebDAV, moves them first: the move's
    // sheet asks, and nothing is saved or written until the person confirms it
    if (kmMoveSourceOf(settings) != null) {
      if (mounted) {
        setState(() {
          _passwordText.clear();
          _moveTarget = done.target;
        });
      }
      // Not told as if the key could be replaced now, on a server that has to be updated first
      final safely = replaceVaultKey ? await kemlockReplacesSafely(providers?.read(kemlockHostProvider), done.target) : null;
      final later = [?mustRead, if (replaceVaultKey) safely == false ? messages.t('kemlock.replaceVaultKey.serverFirst') : afterMove];
      if (host != null && host.mounted) {
        final text = later.isEmpty ? null : later.join(' ');
        unawaited(showKemlockAfterSignIn(host, mustRead: text, replaceVaultKey: false, vaultOpen: vaultOpen));
      }
      return;
    }
    await store.saveSettings(settings.copyWith(personal: null, kemlock: done.target), vaultSession);
    if (mounted) _passwordText.clear();
    if (host != null && host.mounted) {
      unawaited(showKemlockAfterSignIn(host, mustRead: readFirst, replaceVaultKey: offerNow, vaultOpen: vaultOpen));
    }
  }

  Future<void> _askApproval() => _run(() async {
    final words = await ref.read(wordListProvider.future);
    final approval = _approval = _flow!.approval(words, accountId: _signedIn);
    final phrase = await approval.start(_flow!.email);
    if (!mounted) return;
    setState(() {
      _phrase = phrase;
      _asking = true;
      _step = _Step.approval;
    });
    unawaited(_waiting = _waitForApproval(approval).whenComplete(() => _waiting = null));
  });

  Future<void> _waitForApproval(KmApprovalFlow approval) async {
    try {
      final outcome = await approval.wait();
      if (!mounted) {
        if (outcome case KmApproved(:final compare)) await compare.reject();
        if (outcome case final KmApprovalSecondStep second) second.close();
        return;
      }
      switch (outcome) {
        case KmApproved(:final compare):
          await _compareApproved(compare);
        case final KmApprovalSecondStep second:
          // The account has a second step: the approval alone signs nothing in
          final choices = _choices(second.methods);
          setState(() {
            _approvalSecond = second;
            _method = choices.isEmpty ? kmRecoveryStep : choices.first;
            _code.clear();
            _emailSent = false;
            _emailAsked = false;
            _error = null;
            _notice = null;
            _step = _Step.secondStep;
          });
          if (_method == 'email') await _mailFirst();
        case KmApprovalDenied():
          setState(() {
            _notice = context.t('kemlock.approval.denied');
            _step = _Step.open;
          });
        case KmApprovalTimedOut():
          setState(() {
            _notice = context.t('kemlock.approval.timedOut');
            _step = _Step.open;
          });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _step = _Step.open;
          _fail(e);
        });
      }
    } finally {
      if (mounted) setState(() => _asking = false);
    }
  }

  void _cancelApproval() => _approval?.cancel();

  /// Keeps what an approval opened, once the groups typed are those the approving device shows.
  Future<void> _confirmFingerprint() => _run(() async {
    final compare = _compare;
    if (compare == null || _answered) return;
    _answered = true;
    final flow = _flow;
    KmSignedIn? signed;
    try {
      signed = await compare.confirm([for (final group in _groups.take(compare.asked.length)) group.text]);
      await _finish(signed.session, signed.account!, signed: signed);
    } catch (_) {
      if (signed != null) await flow?.abandon(signed.session, signed.account);
      // The session is ended or the sign-in can't be kept: it starts over
      if (mounted) setState(() => _step = _Step.address);
      rethrow;
    }
  });

  /// The fingerprints differ: the keys are dropped and the session ended.
  Future<void> _rejectFingerprint() => _run(() async {
    final compare = _compare;
    _answered = true;
    await compare?.reject();
    if (!mounted) return;
    setState(() {
      _step = _Step.address;
      _notice = context.t('kemlock.compare.rejected');
    });
  });

  void _cancelKey() => unawaited(_keyStep?.cancel());

  void _cancelSso() => unawaited(_flow?.cancelSso());

  @override
  Widget build(BuildContext context) {
    final move = _moveTarget;
    if (move != null) {
      return KemlockMoveSheet(target: move);
    }
    return _setup(context);
  }

  Widget _setup(BuildContext context) => PopScope(
    canPop: !_busy && !_asking,
    // Every step talks to the server, so none is offered while offline mode is on
    child: ref.watch(offlineProvider)
        ? _frame(
            context,
            actions: [
              _cancel(context),
              FilledButton(onPressed: null, child: Text(context.t('kemlock.continue'))),
            ],
            children: [?widget.top, SheetText(context.t('kemlock.setup.body')), OfflineAlert(context.t('sync.offline.setup'))],
          )
        : switch (_step) {
            _Step.address => _addressStep(context),
            _Step.ways => _waysStep(context),
            _Step.secondStep => _secondStepView(context),
            _Step.certificate => _certificateStep(context),
            _Step.open => _openStep(context),
            _Step.approval => _approvalStep(context),
            _Step.compare => _compareStep(context),
            _Step.secretKey => _secretKeyStep(context),
            _Step.signup => KemlockSignUp(
              server: _server.text,
              pin: _flow?.pinFor(_server.text),
              email: _email.text,
              onBack: () => setState(() => _step = _Step.address),
              // Only when none was typed: an invitation link gave it
              onServer: (server) {
                if (_server.text.trim().isEmpty) _server.text = server;
              },
              onDone: (email) {
                setState(() {
                  _email.text = email;
                  _step = _Step.address;
                });
                // Server and address are known, so this goes on to the sign-in itself; what stops it shows here
                if (_canConnect) unawaited(_connect(pin: _flow?.pinFor(_server.text)));
              },
            ),
          },
  );

  /// The way out [wayOut] offers of [problem], or, once chosen, what it risks and the two buttons.
  Widget _wayOutAlert(BuildContext context, String wayOut, String problem, {String? hint}) {
    final confirming = _wayOut == wayOut;
    return AppAlert(
      severity: confirming ? AlertSeverity.warning : AlertSeverity.error,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (confirming)
            Text(context.t('kemlock.$wayOut.warning'))
          else ...[
            Text(problem),
            if (hint != null) Text(hint),
          ],
          Wrap(
            spacing: 8,
            children: [
              if (confirming) ...[
                TextButton(
                  key: ValueKey('kemlock-$wayOut-cancel'),
                  onPressed: _busy ? null : () => setState(() => _wayOut = null),
                  child: Text(context.t('changePw.cancel')),
                ),
                TextButton(
                  key: ValueKey('kemlock-$wayOut-confirm'),
                  onPressed: _busy ? null : () => unawaited(_takeWayOut(wayOut)),
                  child: Text(context.t('kemlock.$wayOut.confirm')),
                ),
              ] else
                TextButton(
                  key: ValueKey('kemlock-$wayOut'),
                  onPressed: _busy ? null : () => setState(() => _wayOut = wayOut),
                  child: Text(context.t('kemlock.$wayOut.action')),
                ),
            ],
          ),
        ],
      ),
    );
  }

  /// The second button: only it drops anything.
  Future<void> _takeWayOut(String wayOut) => _run(() async {
    final flow = _flow;
    if (flow == null) return;
    await (wayOut == 'serverRestored' ? flow.serverRestored() : flow.serverSetUpAgain());
  });

  Widget? get _alert {
    if (_notice case final notice?) return AppAlert(severity: AlertSeverity.info, child: Text(notice));
    final error = _error;
    if (error == null) return null;
    if (error is KmSignInError && (error.offerServerRestored || error.issue == KmSignInIssue.serverChanged)) {
      final restored = error.offerServerRestored;
      return _wayOutAlert(
        context,
        restored ? 'serverRestored' : 'setUpAgain',
        kemlockProblemText(context, error, host: kmHost(_server.text)),
        hint: restored ? context.t('kemlock.serverRestored.hint') : null,
      );
    }
    if (error is KmKeysWentBack) {
      return AppAlert(
        severity: AlertSeverity.error,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(context.t('kemlock.keysWentBack.body')),
            TextButton(
              key: const ValueKey('kemlock-take-server-keys'),
              onPressed: _busy ? null : () => unawaited(_takeServerKeys(error)),
              child: Text(context.t('kemlock.keysWentBack.use')),
            ),
          ],
        ),
      );
    }
    // At the second step a 401 is about the code or the key, not the email and password, which were taken
    final refused = _step == _Step.secondStep && error is KmError && error.problem == KmProblem.auth;
    // The person's own Cancel is no fault: it is said, and nothing more
    final cancelled = error is KmSignInError && error.issue == KmSignInIssue.cancelled;
    return AppAlert(
      severity: cancelled ? AlertSeverity.info : AlertSeverity.error,
      child: Text(refused ? context.t('kemlock.step.notAccepted') : kemlockProblemText(context, error, host: kmHost(_server.text))),
    );
  }

  /// The person's own choice to go on with the keys the server has: they become the newest this phone knows, and the
  /// next sign-in takes them.
  Future<void> _takeServerKeys(KmKeysWentBack error) => _run(() async {
    final flow = _flow;
    if (flow == null) return;
    await VaultKmMarks(flow.values).saveKeyMark(error.accountId, error.served);
    if (mounted) setState(() => _notice = context.t('kemlock.keysWentBack.again'));
  });

  Widget _progress() => _deriving
      ? Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 8,
          children: [
            const LinearProgressIndicator(),
            Text(context.t('kemlock.deriving'), style: AppType.caption.copyWith(color: context.palette.textSecondary)),
          ],
        )
      : const LinearProgressIndicator();

  Widget _frame(BuildContext context, {required List<Widget> children, required List<Widget> actions, Widget? leading}) => SyncSheetFrame(
    icon: const Icon(Icons.cloud_sync_outlined),
    title: context.t('sync.title'),
    leading: leading,
    actions: actions,
    children: [
      if (_replacementPending) AppAlert(severity: AlertSeverity.warning, child: Text(context.t('kemlock.rotate.signInKeepBoth'))),
      ...children,
    ],
  );

  Widget _cancel(BuildContext context) =>
      TextButton(style: inheritButtonStyle(context), onPressed: _busy ? null : widget.onClose, child: Text(context.t('changePw.cancel')));

  Widget _back(BuildContext context, _Step to) => TextButton(
    style: inheritButtonStyle(context),
    onPressed: _busy ? null : () => setState(() => _step = to),
    child: Text(context.t('kemlock.back')),
  );

  Widget _addressStep(BuildContext context) => _frame(
    context,
    actions: [
      _cancel(context),
      FilledButton(onPressed: _canConnect ? _connect : null, child: Text(context.t('kemlock.continue'))),
    ],
    children: [
      ?widget.top,
      SheetText(context.t('kemlock.setup.body')),
      ?_alert,
      TextField(
        enableIMEPersonalizedLearning: false,
        controller: _server,
        enabled: !_busy,
        keyboardType: TextInputType.url,
        autocorrect: false,
        enableSuggestions: false,
        textInputAction: TextInputAction.next,
        decoration: InputDecoration(
          labelText: context.t('kemlock.field.server'),
          hintText: 'https://kemlock.example.com',
          helperText: context.t('kemlock.field.serverHelper'),
          helperMaxLines: 2,
        ),
      ),
      TextField(
        enableIMEPersonalizedLearning: false,
        controller: _email,
        enabled: !_busy,
        keyboardType: TextInputType.emailAddress,
        autocorrect: false,
        enableSuggestions: false,
        textInputAction: TextInputAction.done,
        onSubmitted: (_) => _canConnect ? _connect() : null,
        decoration: InputDecoration(labelText: context.t('kemlock.field.email')),
      ),
      // Signing in again is for the account the vault syncs with, so there is none to make
      if (widget.resume == null)
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: TextButton(
            key: const ValueKey('kemlock-create-account'),
            // Without an address too: an invitation link names the server
            onPressed: _busy ? null : () => setState(() => _step = _Step.signup),
            child: Text(context.t('kemlock.acct.register.entry')),
          ),
        ),
      if (_busy) _progress(),
    ],
  );

  /// The account uses a Secret Key that this phone doesn't have: it is typed or scanned from the Emergency Sheet.
  Widget _secretKeyStep(BuildContext context) => _frame(
    context,
    leading: _back(context, _Step.ways),
    actions: [
      _cancel(context),
      FilledButton(
        key: const ValueKey('kemlock-secret-key-continue'),
        onPressed: !_busy && _secretKey.text.trim().isNotEmpty ? _password : null,
        child: Text(context.t('kemlock.signIn')),
      ),
    ],
    children: [
      Text(context.t('kemlock.signin.secretKeyRequired'), style: AppType.h6),
      SheetText(context.t('kemlock.acct.secretKey.signInBody')),
      ?_alert,
      SecretKeyEntryFields(
        controller: _secretKey,
        enabled: !_busy,
        scanning: _scanning,
        onScanning: (on) => setState(() => _scanning = on),
        onScan: _scannedSecretKey,
        onSubmit: () => !_busy && _secretKey.text.trim().isNotEmpty ? _password() : null,
      ),
      if (_busy) _progress(),
    ],
  );

  /// The field for a Secret Key: on a phone that holds none for the address, empty for an account without one; on one that
  /// holds a key, for another one, once asked for.
  List<Widget> _secretKeyChoice(BuildContext context) {
    final held = _flow!.holdsSecretKey;
    if (held && !_otherKey) {
      return [
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: TextButton(
            key: const ValueKey('kemlock-other-secret-key'),
            onPressed: _busy ? null : () => setState(() => _otherKey = true),
            child: Text(context.t('kemlock.field.secretKeyUseOther')),
          ),
        ),
      ];
    }
    return [
      _optionalSecretKey(
        context,
        label: context.t(held ? 'kemlock.field.secretKeyOther' : 'kemlock.field.secretKeyOptional'),
        helper: context.t(held ? 'kemlock.field.secretKeyOtherHelper' : 'kemlock.field.secretKeyOptionalHelper'),
      ),
    ];
  }

  Widget _optionalSecretKey(BuildContext context, {required String label, required String helper}) => SecretKeyEntryFields(
    controller: _secretKey,
    enabled: !_busy,
    scanning: _scanning,
    label: label,
    helper: helper,
    onScanning: (on) => setState(() => _scanning = on),
    onScan: (data) => setState(() {
      _scanning = false;
      _secretKey.text = data;
    }),
    onSubmit: () => !_busy && _passwordText.text.isNotEmpty ? _password() : null,
  );

  /// The ways in, as the server lists them for the email: SSO first, then a security key, then the password.
  /// Where "Require SSO" applies, SSO is all there is.
  Widget _waysStep(BuildContext context) {
    final methods = _methods!;
    final flow = _flow!;
    final sso = methods.sso || _ssoOnly;
    // "Require SSO" is read from the chains this phone verified, for a Member of the space (an Owner or an Admin keeps
    // every way in), or from a refusal the server made after the person proved who they are. The server's own flag among
    // the ways in is no policy and is never read. A chain was read for the account the vault was signed in as, so it holds
    // only for the email that account signed in with: signing in as someone else isn't held to it.
    final email = _email.text;
    final only = sso && (ref.watch(spacePoliciesProvider.select((policies) => policies.requiresSsoFor(email))) || _ssoOnly);
    final key = !only && methods.passkey && kmCanReachKey(_reach);
    final password = !only && methods.password;
    final platform = !only && _platformPasskey;
    final nothing = !sso && !key && !platform && !password;
    final status = _keyStatus;
    return _frame(
      context,
      leading: _back(context, _Step.address),
      actions: [
        _cancel(context),
        if (password)
          FilledButton(onPressed: !_busy && _passwordText.text.isNotEmpty ? _password : null, child: Text(context.t('kemlock.signIn'))),
      ],
      children: [
        Text(context.t('kemlock.ways.title'), style: AppType.h6),
        ?_alert,
        if (flow.softwareKey) AppAlert(severity: AlertSeverity.info, child: Text(context.t('kemlock.deviceKey.software'))),
        if (nothing) AppAlert(severity: AlertSeverity.warning, child: Text(context.t('kemlock.signin.noWay'))),
        if (sso) ...[
          FilledButton.icon(
            onPressed: _busy ? null : _sso,
            icon: const Icon(Icons.badge_outlined, size: 20),
            label: Text(
              methods.ssoProvider == null || methods.ssoProvider!.isEmpty
                  ? context.t('kemlock.ways.ssoPlain')
                  : context.t('kemlock.ways.sso', {'provider': methods.ssoProvider!}),
            ),
          ),
          // A browser that was closed doesn't always say so
          if (_inBrowser) ...[
            SheetText(context.t('kemlock.ways.ssoWaiting')),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: TextButton(onPressed: _cancelSso, child: Text(context.t('changePw.cancel'))),
            ),
          ],
        ],
        if (only) AppAlert(severity: AlertSeverity.info, child: Text(context.t('kemlock.ways.ssoRequired'))),
        if (platform)
          OutlinedButton.icon(
            onPressed: _busy ? null : _platformSignIn,
            icon: const Icon(Icons.fingerprint_rounded, size: 20),
            label: Text(context.t('kemlock.ways.passkey')),
          ),
        if (key) ...[
          OutlinedButton.icon(
            onPressed: _busy ? null : _securityKey,
            icon: const Icon(Icons.nfc_rounded, size: 20),
            label: Text(context.t('kemlock.ways.key')),
          ),
          if (status != null) _keyStatusRow(context, status),
        ],
        if (password) ...[
          if (sso || key || platform) SheetText(context.t('kemlock.ways.password')),
          TextField(
            enableIMEPersonalizedLearning: false,
            controller: _passwordText,
            enabled: !_busy,
            obscureText: true,
            autocorrect: false,
            enableSuggestions: false,
            autofillHints: const [AutofillHints.password],
            textInputAction: TextInputAction.done,
            onSubmitted: (_) => !_busy && _passwordText.text.isNotEmpty ? _password() : null,
            decoration: InputDecoration(
              labelText: context.t('kemlock.field.password'),
              helperText: context.t('kemlock.field.passwordHelper'),
              helperMaxLines: 3,
            ),
          ),
          ..._secretKeyChoice(context),
        ],
        // Trust keeps a key in the phone's hardware, so it isn't offered to a phone that has just said it has none
        if (!flow.softwareKey)
          SwitchListTile.adaptive(
            contentPadding: EdgeInsets.zero,
            value: _trust,
            onChanged: _busy ? null : (on) => setState(() => _trust = on),
            title: Text(context.t('kemlock.ways.trust')),
            subtitle: Text(context.t('kemlock.ways.trustHint')),
          ),
        Text(
          context.t(ref.read(pushTokensProvider).choosesDistributor ? 'kemlock.push.unifiedpush.hint' : 'kemlock.push.hint'),
          style: AppType.caption.copyWith(color: context.palette.textSecondary),
        ),
        if (_busy) _progress(),
      ],
    );
  }

  /// What the security key step waits on, with the way to cancel the wait.
  Widget _keyStatusRow(BuildContext context, KmKeyStatus status) => Wrap(
    alignment: WrapAlignment.spaceBetween,
    crossAxisAlignment: WrapCrossAlignment.center,
    spacing: 8,
    children: [
      Text(
        context.t(status == KmKeyStatus.touch ? 'kemlock.key.status.touch' : 'kemlock.key.status.waiting'),
        style: AppType.body2.copyWith(color: context.bmc.accentText),
      ),
      TextButton(onPressed: _cancelKey, child: Text(context.t('changePw.cancel'))),
    ],
  );

  String _methodLabel(BuildContext context, String method) => context.t(switch (method) {
    'email' => 'kemlock.step.email',
    'webauthn' => 'kemlock.step.securityKey',
    _ => 'kemlock.step.totp',
  });

  /// The second step: the methods the account has that this phone answers to choose from, with "Use the recovery code" always
  /// there, and the field or the key for the chosen one.
  Widget _secondStepView(BuildContext context) {
    final choices = _choices(_secondMethods);
    final recovery = _method == kmRecoveryStep;
    final byKey = _method == 'webauthn';
    final status = _keyStatus;
    // What the account has that no choice here answers: the methods the phone can't, and a key it can't reach
    final unanswered = [..._secondUnsupported, if (_secondMethods.contains('webauthn') && !choices.contains('webauthn')) 'webauthn'];
    return _frame(
      context,
      leading: _approvalSecond == null
          ? _back(context, _Step.ways)
          : TextButton(
              style: inheritButtonStyle(context),
              onPressed: _busy ? null : _leaveApprovalSecond,
              child: Text(context.t('kemlock.back')),
            ),
      actions: [
        _cancel(context),
        if (!byKey)
          FilledButton(onPressed: !_busy && _code.text.trim().isNotEmpty ? _secondStep : null, child: Text(context.t('kemlock.continue'))),
      ],
      children: [
        Text(context.t(recovery ? 'kemlock.step.recoveryTitle' : 'kemlock.step.title'), style: AppType.h6),
        ?_alert,
        if (choices.isEmpty && unanswered.isEmpty) AppAlert(severity: AlertSeverity.info, child: Text(context.t('kemlock.step.noMethods'))),
        if (unanswered.isNotEmpty)
          AppAlert(severity: AlertSeverity.info, child: Text(context.t('kemlock.step.unsupported', {'methods': unanswered.join(', ')}))),
        if (choices.length > 1 && !recovery)
          Wrap(
            spacing: 8,
            runSpacing: 4,
            children: [
              for (final method in choices)
                ChoiceChip(
                  label: Text(_methodLabel(context, method)),
                  selected: method == _method,
                  onSelected: _busy ? null : (_) => _chooseMethod(method),
                ),
            ],
          ),
        if (byKey) ...[
          SheetText(context.t(_reach.readsOnRequest ? 'kemlock.key.hold.ios' : 'kemlock.key.hold.android')),
          FilledButton.icon(
            onPressed: _busy ? null : _secondStepKey,
            icon: const Icon(Icons.nfc_rounded, size: 20),
            label: Text(context.t('kemlock.key.use')),
          ),
          if (status != null) _keyStatusRow(context, status),
        ] else ...[
          if (_method == 'email')
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 8,
              children: [
                SheetText(context.t(_emailSent ? 'kemlock.step.emailSent' : 'kemlock.step.emailNotSent')),
                TextButton(
                  onPressed: _busy ? null : _sendEmail,
                  child: Text(context.t(_emailSent ? 'kemlock.step.sendAgain' : 'kemlock.step.send')),
                ),
              ],
            ),
          if (recovery) SheetText(context.t('kemlock.step.recoveryBody')),
          TextField(
            enableIMEPersonalizedLearning: false,
            controller: _code,
            enabled: !_busy,
            autofocus: true,
            autocorrect: false,
            enableSuggestions: false,
            keyboardType: recovery ? TextInputType.visiblePassword : TextInputType.number,
            autofillHints: recovery ? null : const [AutofillHints.oneTimeCode],
            textInputAction: TextInputAction.done,
            onSubmitted: (_) => !_busy && _code.text.trim().isNotEmpty ? _secondStep() : null,
            decoration: InputDecoration(labelText: context.t(recovery ? 'kemlock.step.recoveryCode' : 'kemlock.step.code')),
          ),
        ],
        if (recovery && choices.isNotEmpty)
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: TextButton(
              onPressed: _busy ? null : () => _chooseMethod(choices.first),
              child: Text(context.t('kemlock.step.otherMethod')),
            ),
          )
        else if (!recovery)
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: TextButton(
              onPressed: _busy ? null : () => _chooseMethod(kmRecoveryStep),
              child: Text(context.t('kemlock.step.useRecovery')),
            ),
          ),
        if (_busy) _progress(),
      ],
    );
  }

  Widget _certificateStep(BuildContext context) => _frame(
    context,
    leading: _back(context, _Step.address),
    actions: [
      _cancel(context),
      FilledButton(onPressed: _busy ? null : _trustCertificate, child: Text(context.t('kemlock.cert.trust'))),
    ],
    children: [
      Text(context.t('kemlock.cert.title'), style: AppType.h6),
      SheetText(context.t('kemlock.cert.body')),
      AppAlert(
        severity: AlertSeverity.warning,
        child: Text(context.t(_certificateChanged ? 'kemlock.cert.changed' : 'kemlock.cert.warning')),
      ),
      ?_alert,
      SelectableText(_untrusted ?? '', style: AppType.mono(fontSize: 13, color: context.palette.text)),
      if (_busy) _progress(),
    ],
  );

  /// Asks the phone's trusted copy again, after a prompt that was closed.
  Future<void> _retryTrust(KmSignedIn signed) => _run(() async {
    final account = await _flow!.openWithTrust(signed.session);
    if (account != null) await _finish(signed.session, account, trustPhone: false);
  });

  /// Signed in, with the account still closed: an approval from another device, or the master password.
  Widget _openStep(BuildContext context) => _frame(
    context,
    actions: [
      _cancel(context),
      FilledButton(onPressed: !_busy && _passwordText.text.isNotEmpty ? _password : null, child: Text(context.t('kemlock.open.password'))),
    ],
    children: [
      Text(context.t('kemlock.open.title'), style: AppType.h6),
      SheetText(context.t('kemlock.open.body')),
      ?_alert,
      if (_trustWaiting case final signed?)
        OutlinedButton.icon(
          key: const ValueKey('kemlock-trust-again'),
          onPressed: _busy ? null : () => _retryTrust(signed),
          icon: const Icon(Icons.fingerprint_rounded, size: 20),
          label: Text(context.t('kemlock.trust.again')),
        ),
      OutlinedButton.icon(
        onPressed: _busy ? null : _askApproval,
        icon: const Icon(Icons.devices_rounded, size: 20),
        label: Text(context.t('kemlock.open.approval')),
      ),
      TextField(
        enableIMEPersonalizedLearning: false,
        controller: _passwordText,
        enabled: !_busy,
        obscureText: true,
        autocorrect: false,
        enableSuggestions: false,
        autofillHints: const [AutofillHints.password],
        textInputAction: TextInputAction.done,
        onSubmitted: (_) => !_busy && _passwordText.text.isNotEmpty ? _password() : null,
        decoration: InputDecoration(labelText: context.t('kemlock.field.password')),
      ),
      ..._secretKeyChoice(context),
      if (_busy) _progress(),
    ],
  );

  /// Waiting for another device to approve. The five words are computed on this phone from its one-time key, and
  /// the other device shows the same.
  Widget _approvalStep(BuildContext context) => _frame(
    context,
    actions: [TextButton(style: inheritButtonStyle(context), onPressed: _cancelApproval, child: Text(context.t('changePw.cancel')))],
    children: [
      Text(context.t('kemlock.open.approval'), style: AppType.h6),
      Semantics(
        liveRegion: true,
        child: AppAlert(
          severity: AlertSeverity.info,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 8,
            children: [
              Text(context.t('kemlock.approval.waiting')),
              if (_phrase case final phrase?) PhraseView(phrase: phrase),
            ],
          ),
        ),
      ),
      const LinearProgressIndicator(),
    ],
  );

  /// The approval answered. Nothing in the answer says who sealed the keys it carries, so their fingerprint is
  /// compared with the approving device’s, by typing some of its groups, before anything of the account is kept.
  Widget _compareStep(BuildContext context) {
    final asked = _compare?.asked ?? const <int>[];
    return _frame(
      context,
      actions: [
        _cancel(context),
        FilledButton(
          key: const ValueKey('kemlock-compare-confirm'),
          onPressed: !_busy && _compare != null && _groups.take(asked.length).every((group) => group.text.length == 5)
              ? _confirmFingerprint
              : null,
          child: Text(context.t('kemlock.continue')),
        ),
      ],
      children: [
        Text(context.t('kemlock.compare.title'), style: AppType.h6),
        if (_compare case final compare?) ...[
          SheetText(context.t('kemlock.compare.body', {'groups': listedNumbers(context, asked)})),
          _fingerprintGroups(context, compare),
        ],
        ?_alert,
        for (final (index, number) in asked.indexed)
          TextField(
            key: ValueKey('kemlock-compare-group-$index'),
            enableIMEPersonalizedLearning: false,
            controller: _groups[index],
            enabled: !_busy,
            keyboardType: TextInputType.number,
            inputFormatters: [FilteringTextInputFormatter.digitsOnly, LengthLimitingTextInputFormatter(5)],
            autocorrect: false,
            enableSuggestions: false,
            textInputAction: index < asked.length - 1 ? TextInputAction.next : TextInputAction.done,
            decoration: InputDecoration(labelText: context.t('kemlock.compare.group', {'number': number})),
          ),
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: TextButton(
            key: const ValueKey('kemlock-compare-differ'),
            onPressed: !_busy && _compare != null ? _rejectFingerprint : null,
            child: Text(context.t('kemlock.compare.differ')),
          ),
        ),
        if (_busy) _progress(),
      ],
    );
  }

  /// The twelve groups this phone was given, numbered, in rows of four, with those it asks for hidden: they are typed
  /// from the other device, and the rest can be read against it.
  Widget _fingerprintGroups(BuildContext context, KmApprovalCompare compare) {
    final groups = compare.fingerprint.split(' ');
    final p = context.palette;
    return FingerprintGroupRows(
      count: groups.length,
      group: (index) {
        final number = index + 1;
        return Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ExcludeSemantics(
              child: Text('$number', style: AppType.mono(fontSize: 11, color: p.textSecondary)),
            ),
            Text(
              compare.asked.contains(number) ? '•••••' : groups[index],
              key: ValueKey('kemlock-compare-shown-$number'),
              semanticsLabel: compare.asked.contains(number) ? context.t('kemlock.compare.hidden', {'number': number}) : null,
              style: AppType.mono(
                fontSize: 18,
                fontWeight: FontWeight.w500,
                color: compare.asked.contains(number) ? context.bmc.accentText : p.text,
              ),
            ),
          ],
        );
      },
    );
  }
}

/// [numbers] as a sentence lists them, such as "2, 5, 9 and 11".
String listedNumbers(BuildContext context, List<int> numbers) => numbers.length < 2
    ? numbers.join()
    : context.t('kemlock.compare.list', {'head': numbers.sublist(0, numbers.length - 1).join(', '), 'last': numbers.last});

/// [inner] with auto-lock held while its screen is up.
class _HeldAsserter implements KmPasskeyAsserter {
  _HeldAsserter(this.inner, this.holds);

  final KmPasskeyAsserter inner;
  final AutoLockHolds holds;

  @override
  Future<KmPasskeyAssertion> assertion(KmPasskeyOptions options, Uint8List prfInput, Uri server) =>
      holds.withHeld(() => inner.assertion(options, prfInput, server));
}
