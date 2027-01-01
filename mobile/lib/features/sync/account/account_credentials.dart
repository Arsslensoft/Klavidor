/// Changing the master password and the sign-in address of the Klavidor Server account (`km_account_changes.dart`). Both
/// ask the current password again (the server checks it with a fresh OPAQUE login, so a stolen session changes nothing),
/// and a fresh code of the second step when the account has one on. The root key stays: it is wrapped again under the new
/// password, so no item is touched. An address change takes effect only when the link mailed to the new address is opened.
/// The password sheet also sets the first password of an account that has none, which comes with a Secret Key: the person
/// keeps its Emergency Sheet before the password is set.
library;

import 'dart:async';
import 'dart:math' as math;

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/providers.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../i18n/messages.dart';
import '../../../ui/ui.dart';
import '../../../vault/vault_controller.dart';
import '../../lock/password_strength.dart';
import '../klavidor/km_account.dart';
import '../klavidor/km_account_changes.dart';
import '../klavidor/km_api.dart';
import '../klavidor/km_fresh_proof.dart';
import '../klavidor/km_models.dart' show KlavidorTarget;
import '../klavidor/km_register.dart' show kmMasterPasswordMin;
import '../klavidor/km_secret_key_entry.dart';
import '../klavidor/km_two_step_api.dart';
import '../sync_sheet_frame.dart';
import '../sync_store.dart';
import 'account_rotation.dart';
import 'account_support.dart';
import 'emergency_sheet_step.dart';
import 'klavidor_secret_keys.dart';

/// Whether [text] looks like an address the server may take: something before and after one `@`, and a dot after it.
bool looksLikeEmail(String text) => RegExp(r'^[^@\s]+@[^@\s]+\.[^@\s]+$').hasMatch(text.trim());

/// What is wrong with the new password, as the end of a `klavidor.acct.password.problem.*` message id, or `unchecked` when
/// it can't be judged yet, or null. [email], the
/// account's, and [words], such as its name and the server's host, count as easy to guess: what the change itself refuses
/// is said before there is anything to keep.
String? passwordProblem(String current, String next, String again, {String email = '', List<String> words = const []}) {
  final easy = [email, ...words].map((word) => word.trim()).where((word) => word.isNotEmpty).toList();
  switch (passwordRefusal(next, userInputs: easy)) {
    case PasswordRefusal.short:
      return 'short';
    case PasswordRefusal.weak:
      // Without the estimator's data nothing was judged ([StrengthUnavailable] says so)
      return loadedStrengthData == null ? 'unchecked' : 'weak';
    case null:
  }
  if (next != again) return 'mismatch';
  if (next == current) return 'same';
  return null;
}

/// The token in what the person pasted: a link of the confirmation mail (its `token` query value) or the token alone.
String emailTokenOf(String pasted) {
  final text = pasted.trim();
  final uri = Uri.tryParse(text);
  final token = uri?.queryParameters['token'];
  return token != null && token.isNotEmpty ? token : text;
}

class KlavidorPasswordSheet extends ConsumerStatefulWidget {
  const KlavidorPasswordSheet({super.key, required this.profile});

  final KmProfile profile;

  @override
  ConsumerState<KlavidorPasswordSheet> createState() => _KlavidorPasswordSheetState();
}

class _KlavidorPasswordSheetState extends ConsumerState<KlavidorPasswordSheet> with AccountRun<KlavidorPasswordSheet> {
  final _current = TextEditingController();
  final _next = TextEditingController();
  final _again = TextEditingController();
  final _proof = TextEditingController();
  var _signOutOthers = true;
  var _sent = false;
  var _done = false;
  var _needsPasskey = false;

  /// A Secret Key made for a first password, and whether the person kept its Emergency Sheet: none is used before that.
  KmSecretKeyV2? _newKey;
  var _sheetKept = false;

  /// The key was kept aside before this sheet: it may have been sent already.
  var _madeBefore = false;

  @override
  void initState() {
    super.initState();
    for (final controller in [_current, _next, _again, _proof]) {
      controller.addListener(() => setState(() {}));
    }
  }

  @override
  void dispose() {
    for (final controller in [_current, _next, _again, _proof]) {
      controller.dispose();
    }
    _newKey?.wipeKey();
    super.dispose();
  }

  KmProfile get _profile => widget.profile;

  /// The account has no password at this server yet: there is none to ask for or to change.
  bool get _first => _profile.canSetFirstPassword;

  String? get _problem {
    if (_next.text.isEmpty) return null;
    final target = klavidorTargetOf(ref);
    final words = [_profile.name ?? '', if (target != null) Uri.parse(target.home.url).host];
    return passwordProblem(_current.text, _next.text, _again.text, email: _profile.email, words: words);
  }

  bool get _ready =>
      !busy &&
      _next.text.isNotEmpty &&
      _problem == null &&
      (_first || (_current.text.isNotEmpty && (!_profile.twoStep || _proof.text.trim().isNotEmpty)));

  Future<void> _mailCode() async {
    final sent = await run((connection, account) => klavidorAccountChanges(ref, connection).mailProofCode().then((_) => true));
    if (sent == true && mounted) setState(() => _sent = true);
  }

  Future<void> _change() async {
    final keys = klavidorSecretKeysOf(ref);
    final target = klavidorTargetOf(ref);
    if (keys == null || target == null) return;
    final server = Uri.parse(target.home.url);
    final held = await keys.held(server, _profile.userId);
    // Closed while the keys were read: there is no sheet left to say anything on
    if (!mounted) return held.wipeKeys();
    final bool? changed;
    setState(() => _needsPasskey = false);
    try {
      changed = await run((connection, account) async {
        if (_first) return _setFirst(connection, account, keys, server, held);
        await klavidorAccountChanges(ref, connection).changePassword(
          profile: _profile,
          account: account,
          current: _current.text,
          next: _next.text,
          strength: await kmPasswordStrength(),
          signOutOthers: _signOutOthers,
          proof: _proof.text,
          secretKey: held,
        );
        return true;
      });
    } finally {
      // The keys were loaded for this change only
      held.wipeKeys();
    }
    if (changed == true && mounted) {
      setState(() {
        _done = true;
        notice = context.t(_first ? 'klavidor.acct.password.first.done' : 'klavidor.acct.password.done');
        for (final controller in [_current, _next, _again, _proof]) {
          controller.clear();
        }
      });
    }
  }

  /// Sets the first password, with the Secret Key the account made before, or else a new one. A new one is first shown on
  /// its Emergency Sheet, which sends nothing: false then, and the sheet's button calls this again.
  Future<bool> _setFirst(KmConnection connection, KmAccount account, VaultKmSecretKeyStore keys, Uri server, KmHeldSecretKey held) async {
    // A passkey or security key of the account proves it, else this phone's copy of the account's signing key
    final keyed = await KmTwoStepApi(connection).proofWebauthnOptions() != null;
    if (!keyed && _profile.twoStep) {
      if (mounted) setState(() => _needsPasskey = true);
      return false;
    }
    if (!mounted) return false;
    final changes = klavidorAccountChanges(ref, connection);
    KmSecretKeyV2? copied;
    try {
      copied = await changes.accountSecretKey(account);
    } on KmAccountError catch (e) {
      // A copy that doesn't open is replaced by the one this sends
      if (e.issue != KmAccountIssue.secretKeyUnreadable) rethrow;
    }
    final own = copied ?? held.v2;
    if (own == null && !_sheetKept) {
      // A key kept aside may be the account's by now, so its sheet is shown again rather than another made
      final aside = await keys.pending(server, _profile.email);
      if (mounted) {
        setState(() {
          if (_newKey != null) return;
          _madeBefore = aside.isNotEmpty;
          _newKey = aside.isEmpty ? KmSecretKeyV2.generate() : aside.removeLast();
        });
      }
      for (final key in aside) {
        key.wipeKey();
      }
      return false;
    }
    final made = own == null;
    // A copy of its own: the sheet closing wipes the field's key while the request may still be using it
    final key = KmSecretKeyV2.fromBytes((own ?? _newKey!).bytes);
    copied?.wipeKey();
    // Kept aside until the server answers, so a lost answer doesn't lose it
    await keys.savePending(server, _profile.email, key);
    if (!mounted) return false;
    try {
      await changes.setFirstPassword(
        profile: _profile,
        account: account,
        password: _next.text,
        strength: await kmPasswordStrength(),
        secretKey: key,
        heldSecretKey: held.v2,
        passkey: keyed ? KmFreshProof.later(() async => KmFreshProof.webauthn(await proveWebauthn(context, ref, connection))) : null,
      );
    } on KmAccountError catch (e) {
      if (e.issue == KmAccountIssue.unconfirmed) {
        // Sent, so it may still be taken: no later refusal drops the key
        _madeBefore = true;
        // The answer was lost: the profile says whether there is a password now, and the server's copy which key
        final profile = await changes.profile();
        if (!profile.hasPassword || profile.secretKeyVersion != 2) rethrow;
        final copy = await changes.accountSecretKey(account);
        final another = copy != null && copy != key;
        copy?.wipeKey();
        if (another) throw const KmAccountError(KmAccountIssue.otherSecretKey);
      } else {
        // Refused before anything was taken: a key just made is not kept aside
        if (made && !_madeBefore && e.issue != KmAccountIssue.otherSecretKey) {
          await keys.forgetPending(server, _profile.email, only: key);
        }
        rethrow;
      }
    }
    await keys.keep(server, userId: _profile.userId, email: _profile.email, v2: key, keyVersion: account.keyVersion);
    await keys.pinSecretKeyVersion(server, _profile.email, 2);
    return true;
  }

  @override
  Widget build(BuildContext context) {
    // The button follows the estimator, whose data may still be on its way
    ref.watch(strengthDataProvider);
    final problem = _problem;
    final target = klavidorTargetOf(ref);
    if (_newKey case final key? when !_sheetKept && target != null) {
      return EmergencySheetStep(
        sheet: KmEmergencySheetText(
          serverUrl: target.home.url,
          email: _profile.email,
          formattedSecretKey: key.format(),
          createdAt: ref.read(clockProvider)(),
        ),
        onDone: () {
          setState(() => _sheetKept = true);
          unawaited(_change());
        },
        onCancel: () => setState(() {
          _newKey?.wipeKey();
          _newKey = null;
        }),
      );
    }
    return PopScope(
      canPop: !busy,
      child: SyncSheetFrame(
        icon: const Icon(Icons.password_rounded),
        title: context.t(_first ? 'klavidor.acct.password.first.title' : 'klavidor.acct.password.title'),
        actions: [
          accountClose(context, busy: busy),
          if (!_done)
            FilledButton(
              key: const ValueKey('account-password-change'),
              onPressed: _ready ? _change : null,
              child: Text(context.t(_first ? 'klavidor.acct.password.first.set' : 'klavidor.acct.password.change')),
            ),
        ],
        children: [
          SheetText(context.t(_first ? 'klavidor.acct.password.first.body' : 'klavidor.acct.password.body')),
          ?alert,
          // A new password alone leaves a copy made before it open to whoever cracks the old one
          if (_done && !_first) ...[
            AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.rotate.afterPassword'))),
            FilledButton.tonal(
              key: const ValueKey('account-password-rotate'),
              onPressed: () {
                final navigator = Navigator.of(context);
                navigator.pop();
                unawaited(showKlavidorRotation(navigator.context));
              },
              child: Text(context.t('klavidor.rotate.title')),
            ),
          ],
          if (!_done) ...[
            if (_needsPasskey)
              AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.acct.password.first.needsPasskey'))),
            if (!_first)
              accountField(
                context,
                controller: _current,
                label: context.t('klavidor.acct.password.current'),
                enabled: !busy,
                obscure: true,
                autofill: const [AutofillHints.password],
                fieldKey: const ValueKey('account-password-current'),
              ),
            accountField(
              context,
              controller: _next,
              label: context.t('klavidor.acct.password.next'),
              enabled: !busy,
              obscure: true,
              autofill: const [AutofillHints.newPassword],
              helper: context.t('klavidor.acct.password.nextHelper', {'min': kmMasterPasswordMin}),
              fieldKey: const ValueKey('account-password-next'),
            ),
            accountField(
              context,
              controller: _again,
              label: context.t('klavidor.acct.password.again'),
              enabled: !busy,
              obscure: true,
              autofill: const [AutofillHints.newPassword],
              fieldKey: const ValueKey('account-password-again'),
            ),
            if (problem == 'unchecked')
              const StrengthUnavailable()
            else if (problem != null)
              AppAlert(
                severity: AlertSeverity.warning,
                child: Text(context.t('klavidor.acct.password.problem.$problem', {'min': kmMasterPasswordMin})),
              ),
            if (!_first)
              SwitchListTile.adaptive(
                contentPadding: EdgeInsets.zero,
                value: _signOutOthers,
                onChanged: busy ? null : (on) => setState(() => _signOutOthers = on),
                title: Text(context.t('klavidor.acct.password.signOutOthers')),
                subtitle: Text(context.t('klavidor.acct.password.signOutOthersHint')),
              ),
            if (!_first && _profile.twoStep)
              ProofField(controller: _proof, enabled: !busy, onSend: _mailCode, sent: _sent, canSend: _profile.mail),
            if (_profile.hasSecretKey) SheetText(context.t('klavidor.acct.password.secretKey')),
            if (busy) const LinearProgressIndicator(),
          ],
        ],
      ),
    );
  }
}

class KlavidorEmailSheet extends ConsumerStatefulWidget {
  const KlavidorEmailSheet({super.key, required this.profile});

  final KmProfile profile;

  @override
  ConsumerState<KlavidorEmailSheet> createState() => _KlavidorEmailSheetState();
}

class _KlavidorEmailSheetState extends ConsumerState<KlavidorEmailSheet> with AccountRun<KlavidorEmailSheet> {
  final _email = TextEditingController();
  final _current = TextEditingController();
  final _proof = TextEditingController();
  final _token = TextEditingController();
  var _sent = false;
  String? _pending;
  var _confirmed = false;

  @override
  void initState() {
    super.initState();
    _pending = widget.profile.pendingEmail;
    for (final controller in [_email, _current, _proof, _token]) {
      controller.addListener(() => setState(() {}));
    }
  }

  @override
  void dispose() {
    for (final controller in [_email, _current, _proof, _token]) {
      controller.dispose();
    }
    super.dispose();
  }

  KmProfile get _profile => widget.profile;

  bool get _ready =>
      !busy &&
      looksLikeEmail(_email.text) &&
      _email.text.trim().toLowerCase() != _profile.email.toLowerCase() &&
      _current.text.isNotEmpty &&
      (!_profile.twoStep || _proof.text.trim().isNotEmpty);

  Future<void> _mailCode() async {
    final sent = await run((connection, account) => klavidorAccountChanges(ref, connection).mailProofCode().then((_) => true));
    if (sent == true && mounted) setState(() => _sent = true);
  }

  Future<void> _request() async {
    final keys = klavidorSecretKeysOf(ref);
    final target = klavidorTargetOf(ref);
    if (keys == null || target == null) return;
    final held = await keys.held(Uri.parse(target.home.url), _profile.userId);
    // Closed while the keys were read: there is no sheet left to say anything on
    if (!mounted) return held.wipeKeys();
    final KmEmailChange? change;
    try {
      change = await run((connection, account) {
        return klavidorAccountChanges(ref, connection).requestEmailChange(
          profile: _profile,
          account: account,
          newEmail: _email.text,
          current: _current.text,
          proof: _proof.text,
          secretKey: held,
        );
      });
    } finally {
      held.wipeKeys();
    }
    final done = change;
    if (done != null && mounted) {
      setState(() {
        _pending = done.pendingEmail;
        notice = context.t('klavidor.acct.email.sent', {'email': done.pendingEmail});
        _current.clear();
        _proof.clear();
        _email.clear();
      });
    }
  }

  Future<void> _cancel() async {
    final done = await run((connection, account) => klavidorAccountChanges(ref, connection).cancelEmailChange().then((_) => true));
    if (done == true && mounted) setState(() => _pending = null);
  }

  Future<void> _confirm() async {
    final target = klavidorTargetOf(ref);
    if (target == null) return;
    final token = emailTokenOf(_token.text);
    final email = await run((connection, account) => KmAccountChanges.confirmEmail(connection.api, connection.server, token));
    if (email != null && mounted) {
      // The server ended every session with the change: this phone signs in again, with the new address
      await _moveTo(target, email);
      if (!mounted) return;
      setState(() {
        _confirmed = true;
        _pending = null;
        _token.clear();
        notice = context.t('klavidor.acct.email.confirmedSignIn', {'email': email});
      });
    }
  }

  /// Makes the phone's own record follow the address: the downgrade pins (kept by server and address) are copied to the new
  /// address, so a server can't answer the new sign-in with less than this phone saw for the account, and the stored target names
  /// it, so signing in again offers it.
  Future<void> _moveTo(KlavidorTarget target, String email) async {
    final server = Uri.parse(target.home.url);
    final keys = klavidorSecretKeysOf(ref);
    if (keys != null) {
      // The new address's pins count what was pinned for it while the change waited, which is then its own
      final secretKey = math.max(await keys.minSecretKeyVersion(server, target.email), await keys.minSecretKeyVersion(server, email));
      final auth = math.max(await keys.minAuthProtocolVersion(server, target.email), await keys.minAuthProtocolVersion(server, email));
      await keys.pinSecretKeyVersion(server, email, secretKey);
      await keys.pinAuthProtocolVersion(server, email, auth);
      await keys.dropAddressChangePins(server, email);
      // The next sign-in looks for the Secret Key under the new address
      await keys.moveAddress(server, userId: widget.profile.userId, from: target.email, to: email);
    }
    final session = ref.read(vaultControllerProvider).session;
    if (session == null) return;
    final store = ref.read(syncProvider.notifier);
    final settings = store.snapshot.settings ?? noSync;
    final current = settings.klavidor;
    if (current == null) return;
    await store.saveSettings(settings.copyWith(klavidor: current.copyWith(email: email.trim().toLowerCase())), session);
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    return PopScope(
      canPop: !busy,
      child: SyncSheetFrame(
        icon: const Icon(Icons.alternate_email_rounded),
        title: context.t('klavidor.acct.email.title'),
        actions: [
          accountClose(context, busy: busy),
          if (!_confirmed)
            FilledButton(
              key: const ValueKey('account-email-change'),
              onPressed: _ready ? _request : null,
              child: Text(context.t('klavidor.acct.email.change')),
            ),
        ],
        children: [
          SheetText(context.t('klavidor.acct.email.body', {'email': _profile.email})),
          ?alert,
          if (!_profile.mail) AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.acct.email.mailOff'))),
          if (_pending != null) ...[
            AppAlert(severity: AlertSeverity.info, child: Text(context.t('klavidor.acct.email.pending', {'email': _pending!}))),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: TextButton(
                key: const ValueKey('account-email-cancel'),
                style: TextButton.styleFrom(foregroundColor: p.error),
                onPressed: busy ? null : _cancel,
                child: Text(context.t('klavidor.acct.email.cancel')),
              ),
            ),
            accountField(
              context,
              controller: _token,
              label: context.t('klavidor.acct.email.token'),
              enabled: !busy,
              helper: context.t('klavidor.acct.email.tokenHelper'),
              fieldKey: const ValueKey('account-email-token'),
            ),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: OutlinedButton(
                key: const ValueKey('account-email-confirm'),
                onPressed: busy || _token.text.trim().isEmpty ? null : _confirm,
                child: Text(context.t('klavidor.acct.email.confirm')),
              ),
            ),
          ],
          if (!_confirmed && _profile.mail) ...[
            accountField(
              context,
              controller: _email,
              label: context.t('klavidor.acct.email.new'),
              enabled: !busy,
              keyboard: TextInputType.emailAddress,
              fieldKey: const ValueKey('account-email-new'),
            ),
            accountField(
              context,
              controller: _current,
              label: context.t('klavidor.acct.password.current'),
              enabled: !busy,
              obscure: true,
              autofill: const [AutofillHints.password],
              fieldKey: const ValueKey('account-email-password'),
            ),
            if (_profile.twoStep) ProofField(controller: _proof, enabled: !busy, onSend: _mailCode, sent: _sent),
          ],
          if (busy) const LinearProgressIndicator(),
        ],
      ),
    );
  }
}
