/// The account's passkeys (`GET /kem/v1/account/passkeys`): the credentials that sign in to the account, with their PRF copy
/// of the root key when they hold one, so a passkey with it also opens the vault. Listed, renamed and removed here.
///
/// A new passkey is made on the server's own connector page, in the system's browser sheet (`browser_passkey_creator.dart`):
/// WebAuthn binds a new credential to the origin of the page that makes it, so the app can't make one itself. An authenticator
/// that gives a PRF output also stores a wrap of the root key, which lets the passkey open the vault at sign-in. That wrap
/// takes the account's Secret Key too: an account with a password and no key adds one first, and an account with no
/// password gets one here, once the person kept its Emergency Sheet.
///
/// Adding or removing a passkey takes a fresh proof: the master password proved again while no second step is on, a code of a
/// step that is on, or a passkey assertion (`POST /account/two-factor/proof/webauthn/options`).
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/providers.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../i18n/messages.dart';
import '../../../ui/ui.dart';
import '../../../vault/vault_controller.dart';
import '../../../vault/vault_providers.dart';
import '../klavidor/km_account.dart';
import '../klavidor/km_account_changes.dart' show KmAccountError, KmAccountIssue, KmProfile;
import '../klavidor/km_api.dart';
import '../klavidor/km_secret_key_entry.dart';
import '../klavidor/km_signin.dart' show KmSecretKeyNotice;
import '../klavidor/km_two_step_api.dart';
import '../klavidor/km_webauthn_create.dart';
import '../klavidor_host_factory.dart' show VaultKmValues;
import '../sync_sheet_frame.dart';
import 'account_secret_key.dart';
import 'account_support.dart';
import 'browser_passkey_creator.dart';
import 'klavidor_marks.dart';
import 'passkey_prompts.dart';
import 'refused_passkey.dart';

class KlavidorPasskeysSheet extends ConsumerStatefulWidget {
  const KlavidorPasskeysSheet({super.key});

  @override
  ConsumerState<KlavidorPasskeysSheet> createState() => _KlavidorPasskeysSheetState();
}

class _KlavidorPasskeysSheetState extends ConsumerState<KlavidorPasskeysSheet> with AccountRun<KlavidorPasskeysSheet> {
  List<KmPasskeyRow>? _passkeys;
  String? _renaming;
  final _name = TextEditingController();

  /// Whether a second step is on, so adding a passkey takes a fresh proof; unknown until the list is read.
  KmTwoStep? _twoStep;
  var _adding = false;
  var _sent = false;
  final _newName = TextEditingController();
  final _proof = TextEditingController();
  final _password = TextEditingController();
  var _proofMode = ProofMode.password;
  var _hasPassword = true;
  var _phonePasskeys = true;
  KmProfile? _profile;

  /// Whether this phone holds the Secret Key a passkey's copy of the vault key takes.
  var _holdsKey = false;

  /// The passkey being removed, which asks for its proof first.
  String? _removing;

  @override
  void initState() {
    super.initState();
    for (final controller in [_name, _newName, _proof, _password]) {
      controller.addListener(() => setState(() {}));
    }
    unawaited(_load());
  }

  @override
  void dispose() {
    _name.dispose();
    _newName.dispose();
    _proof.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<void> _load({String? done}) async {
    final loaded = await run((connection, account) async {
      final api = KmTwoStepApi(connection);
      final list = await api.passkeys();
      // Best effort: without it, adding asks for a proof only if the server then wants one
      final steps = await api.list().then<KmTwoStep?>((steps) => steps, onError: (Object _) => null);
      // Best effort too: unread, the account is taken to have a password, and the server refuses a proof that doesn't fit
      final profile = await klavidorAccountChanges(ref, connection).profile().then<KmProfile?>((p) => p, onError: (Object _) => null);
      final held = await _heldKey(account);
      held?.wipeKey();
      return (list, steps, profile, await phoneHasPasskeys(ref), held != null);
    }, done: done);
    if (loaded != null && mounted) {
      setState(() {
        _passkeys = loaded.$1;
        _twoStep = loaded.$2;
        _profile = loaded.$3;
        _hasPassword = loaded.$3?.hasPassword ?? true;
        _phonePasskeys = loaded.$4;
        _holdsKey = loaded.$5;
        _resetProofMode();
      });
    }
  }

  /// The `KL2-` key this phone holds for the account, or null.
  Future<KmSecretKeyV2?> _heldKey(KmAccount account) async {
    final keys = klavidorSecretKeysOf(ref);
    final target = klavidorTargetOf(ref);
    if (keys == null || target == null) return null;
    final held = await keys.held(Uri.parse(target.home.url), account.accountId);
    held.v1?.wipeKey();
    return held.v2;
  }

  /// The Secret Key the new passkey's copy of the vault key is made with: the one this phone holds, else the server's
  /// copy, else, for an account with no password, a new one whose Emergency Sheet the person kept, once the server has
  /// it. Null adds the passkey with no copy, which signs in and opens nothing. An account with no password that can't be
  /// given its key stops here: [_KeyNotSaved] when a key was made and the server doesn't have it.
  Future<KmSecretKeyV2?> _secretKeyFor(KmConnection connection, KmAccount account) async {
    final held = await _heldKey(account);
    if (held != null) return held;
    final keys = klavidorSecretKeysOf(ref);
    final target = klavidorTargetOf(ref);
    final profile = _profile;
    if (keys == null || target == null || profile == null) return null;
    final server = Uri.parse(target.home.url);
    final changes = klavidorAccountChanges(ref, connection);
    Future<void> keep(KmSecretKeyV2 key) =>
        keys.keep(server, userId: account.accountId, email: profile.email, v2: key, keyVersion: account.keyVersion);
    final KmSecretKeyV2? copy;
    try {
      copy = await changes.accountSecretKey(account);
    } on KmAccountError catch (e) {
      if (e.issue != KmAccountIssue.secretKeyUnreadable) rethrow;
      _keyNotice = KmSecretKeyNotice.copyUnreadable;
      return null;
    } on KmError {
      // Whether the account has a key isn't known, so none is made for it: the passkey is added to sign in with
      return null;
    }
    if (copy != null) {
      // Not put back on a phone the person removed it from
      if (!await keys.removed(server, account.accountId)) await keep(copy);
      return copy;
    }
    if (profile.hasPassword) return null;
    final features = (await connection.api.config(connection.server)).features;
    if (!features.contains('prf-wrap-2') || !features.contains('secret-key') || !mounted) return null;
    // A key kept aside is shown and sent again, so its sheet stays good
    final aside = await keys.pending(server, profile.email);
    final made = aside.isEmpty ? KmSecretKeyV2.generate() : aside.removeLast();
    for (final other in aside) {
      other.wipeKey();
    }
    final kept =
        mounted &&
        await showNewSecretKeySheet(
          context,
          KmEmergencySheetText(
            serverUrl: server.toString(),
            email: profile.email,
            formattedSecretKey: made.format(),
            createdAt: ref.read(clockProvider)(),
          ),
        );
    if (!kept || !mounted) {
      made.wipeKey();
      throw const _SheetLeft();
    }
    await keys.savePending(server, profile.email, made);
    try {
      await changes.saveSecretKeyCopy(account, made);
    } on Exception catch (e) {
      // The answer may be all that was lost: the server's copy says whether it has the key
      final taken = await changes.accountSecretKey(account).then<KmSecretKeyV2?>((key) => key, onError: (Object _) => null);
      final same = taken == made;
      taken?.wipeKey();
      if (!same) {
        made.wipeKey();
        // Another device gave the account its key meanwhile: said as that, and the next try uses that one
        if (e case KmAccountError(issue: KmAccountIssue.otherSecretKey)) rethrow;
        throw const _KeyNotSaved();
      }
    }
    await keep(made);
    return made;
  }

  Future<void> _rename(KmPasskeyRow passkey) async {
    final name = _name.text.trim();
    final ok = await run((connection, account) => KmTwoStepApi(connection).renamePasskey(passkey.id, name).then((_) => true));
    if (ok == true && mounted) {
      setState(() => _renaming = null);
      await _load();
    }
  }

  /// Whether the master password may be the proof: the account has one and no second step is on (beside one the server refuses it).
  bool get _passwordProves => _hasPassword && !(_twoStep?.anyOn ?? false);

  bool get _hasPasskeys => _passkeys?.isNotEmpty ?? false;

  bool get _hasWebauthnProof => _hasPasskeys || (_twoStep?.enabled('webauthn') ?? false);

  /// Whether the account has anything to prove with (matching the server's `can_prove`): a password, a second step, or a passkey.
  bool get _proofOwed => _passwordProves || (_twoStep?.anyOn ?? false) || _hasPasskeys;

  ProofMode get _activeProofMode => resolveProofMode(_proofMode, passwordAllowed: _passwordProves, passkeyAllowed: _hasWebauthnProof);

  void _resetProofMode() {
    _proofMode = defaultProofMode(
      passwordAllowed: _passwordProves,
      twoStepOn: _twoStep?.anyOn ?? false,
      passkeyAllowed: _hasWebauthnProof,
      codeBeforeKey: !_phonePasskeys && (_twoStep?.emailOffered ?? false),
    );
  }

  TypedProof get _typed => switch (_activeProofMode) {
    ProofMode.password => TypedProof(password: _password.text),
    ProofMode.passkey => const TypedProof(passkey: true),
    ProofMode.code => TypedProof(code: _proof.text),
  };

  bool get _proofGiven => !_proofOwed || !_typed.isEmpty;

  /// The password was only for the call that just ran.
  void _forgetProof() {
    if (!mounted) return;
    _password.clear();
    _proof.clear();
  }

  Widget _freshProof() => FreshProofFields(
    code: _proof,
    password: _password,
    mode: _proofMode,
    onMode: (mode) => setState(() => _proofMode = mode),
    passwordAllowed: _passwordProves,
    passkeyAllowed: _hasWebauthnProof,
    enabled: !busy,
    onSend: _mailProof,
    sent: _sent,
    canSend: _twoStep?.emailOffered ?? true,
  );

  /// Removes [passkey] with the fresh proof chosen under it.
  Future<void> _remove(KmPasskeyRow passkey) async {
    final typed = _typed;
    if (typed.isEmpty) return;
    final ok = await run((connection, account) {
      final proof = freshProofOf(context, ref, connection, typed);
      if (proof == null) throw const KmAccountError(KmAccountIssue.proofNeeded);
      return KmTwoStepApi(connection).removePasskey(passkey.id, proof).then((_) => true);
    });
    _forgetProof();
    if (ok == true && mounted) {
      setState(() => _removing = null);
      await _load(done: context.t('klavidor.acct.passkeys.removed', {'name': passkey.name}));
    }
  }

  Future<void> _mailProof() async {
    final sent = await run((connection, account) => KmTwoStepApi(connection).mailProof().then((_) => true));
    if (sent == true && mounted) setState(() => _sent = true);
  }

  /// Why the passkey just added got no copy of the vault key, when the server's copy of the Secret Key says why.
  KmSecretKeyNotice? _keyNotice;

  /// The passkey just added got no copy because the account's Secret Key couldn't be asked for.
  var _noCopy = false;

  Future<void> _add() async {
    final name = _newName.text.trim().isEmpty ? context.t('klavidor.acct.passkeys.defaultName') : _newName.text.trim();
    final typed = _typed;
    final creator = RecordingPasskeyCreator(
      ref.read(klavidorPasskeyCreatorProvider),
      held: ref.read(vaultControllerProvider.notifier).passkeyIds,
    );
    _keyNotice = null;
    _noCopy = false;
    final made = await run((connection, account) async {
      // A wrong password is found before a credential is made, which it would leave on the device with nothing storing it
      await checkPasswordFirst(ref, connection, typed);
      if (!mounted) return (null,);
      final KmSecretKeyV2? secretKey;
      try {
        secretKey = await _secretKeyFor(connection, account);
      } on _SheetLeft {
        return (null,);
      }
      try {
        if (!mounted) return (null,);
        final session = ref.read(vaultControllerProvider).session;
        final enrol = KmWebauthnEnrol(
          connection: connection,
          account: account,
          creator: creator,
          secretKey: secretKey,
          // So an older copy of this passkey's key, served later, is refused
          marks: session == null ? null : VaultKmMarks(VaultKmValues(ref.read(vaultStoreProvider), session)),
        );
        // The proof is made after the authenticator was touched, right before the request: its state or challenge is short-lived
        final added = await enrol.addPasskey(name, proof: freshProofOf(context, ref, connection, typed));
        _keyNotice = enrol.secretKeyNotice ?? _keyNotice;
        return (added,);
      } finally {
        secretKey?.wipeKey();
      }
    });
    _forgetProof();
    if (made == null && mounted && error != null) {
      final shown = await afterRefusedPasskey(ref, creator, error!);
      if (mounted) setState(() => error = shown);
    }
    if (made == null || !mounted) return;
    setState(() {
      _adding = false;
      _newName.clear();
      // A passkey that got no copy of the vault key, whatever the reason, is said to only sign in
      _noCopy = made.$1?.prf == false;
    });
    // A null passkey is the person dismissing the prompt: nothing was stored
    if (made.$1 != null) await _load(done: context.t('klavidor.acct.passkeys.added', {'name': made.$1!.name}));
  }

  String _when(DateTime? at) {
    if (at == null) return context.t('klavidor.devices.never');
    return DateFormat.yMMMd(Localizations.localeOf(context).toLanguageTag()).format(at.toLocal());
  }

  Future<void> _openSecretKey(KmProfile profile) async {
    await showAppBottomSheet<void>(
      context,
      label: context.t('klavidor.acct.secretKey.title'),
      builder: (context) => KlavidorSecretKeySheet(profile: profile),
    );
    if (mounted) await _load();
  }

  List<Widget> _addForm(BuildContext context) {
    if (!_adding) {
      return [
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: OutlinedButton(
            key: const ValueKey('passkey-add'),
            onPressed: busy
                ? null
                : () => setState(() {
                    _adding = true;
                    _removing = null;
                    _forgetProof();
                    _resetProofMode();
                    _sent = false;
                  }),
            child: Text(context.t('klavidor.acct.passkeys.add')),
          ),
        ),
      ];
    }
    final profile = _profile;
    return [
      SheetText(context.t('klavidor.acct.passkeys.addBody')),
      // An account with a password gets its key with the password, from the Secret Key sheet
      if (profile != null && profile.hasPassword && !_holdsKey) ...[
        SheetText(context.t('klavidor.acct.passkeys.needsSecretKey')),
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: TextButton(
            key: const ValueKey('passkey-add-secret-key'),
            onPressed: busy ? null : () => _openSecretKey(profile),
            child: Text(context.t('klavidor.acct.secretKey.title')),
          ),
        ),
      ],
      accountField(
        context,
        controller: _newName,
        label: context.t('klavidor.acct.passkeys.name'),
        helper: context.t('klavidor.acct.passkeys.defaultName'),
        enabled: !busy,
        fieldKey: const ValueKey('passkey-new-name'),
      ),
      if (_proofOwed) _freshProof(),
      if (busy) SheetText(context.t('klavidor.acct.passkeys.waiting')),
      Wrap(
        spacing: 8,
        runSpacing: 4,
        children: [
          FilledButton(
            key: const ValueKey('passkey-make'),
            onPressed: busy || !_proofGiven ? null : _add,
            child: Text(context.t('klavidor.acct.passkeys.make')),
          ),
          if (busy)
            TextButton(
              key: const ValueKey('passkey-add-cancel'),
              onPressed: () => unawaited(ref.read(klavidorPasskeyCreatorProvider).cancel()),
              child: Text(context.t('changePw.cancel')),
            )
          else
            TextButton(
              onPressed: () => setState(() {
                _adding = false;
                _forgetProof();
              }),
              child: Text(context.t('changePw.cancel')),
            ),
        ],
      ),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final passkeys = _passkeys;
    return PopScope(
      canPop: !busy,
      child: SyncSheetFrame(
        icon: const Icon(Icons.fingerprint_rounded),
        title: context.t('klavidor.acct.passkeys.title'),
        actions: [accountClose(context, busy: busy)],
        children: [
          SheetText(context.t('klavidor.acct.passkeys.body')),
          if (error is _KeyNotSaved)
            AppAlert(severity: AlertSeverity.error, child: Text(context.t('klavidor.acct.passkeys.keyNotSaved')))
          else
            ?alert,
          if (_keyNotice != null || _noCopy)
            AppAlert(
              severity: AlertSeverity.warning,
              child: Text(
                [
                  if (_keyNotice case final said?) context.t('klavidor.secretKeyNotice.${said.name}'),
                  context.t('klavidor.acct.passkeys.noCopy'),
                ].join(' '),
              ),
            ),
          if (busy && passkeys == null) const LinearProgressIndicator(),
          if (passkeys != null && passkeys.isEmpty) SheetText(context.t('klavidor.acct.passkeys.none')),
          for (final passkey in passkeys ?? const <KmPasskeyRow>[])
            Column(
              key: ValueKey('passkey-${passkey.id}'),
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 4,
              children: [
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 8,
                  children: [
                    Text(
                      passkey.name,
                      style: AppType.body1.copyWith(color: p.text, fontWeight: FontWeight.w600),
                    ),
                    if (passkey.prf)
                      Text(context.t('klavidor.acct.passkeys.prf'), style: AppType.caption.copyWith(color: context.bmc.accentText)),
                  ],
                ),
                SheetText(context.t('klavidor.acct.passkeys.used', {'when': _when(passkey.lastUsedAt)})),
                if (_renaming == passkey.id) ...[
                  accountField(
                    context,
                    controller: _name,
                    label: context.t('klavidor.acct.passkeys.name'),
                    enabled: !busy,
                    fieldKey: const ValueKey('passkey-name'),
                  ),
                  Wrap(
                    spacing: 8,
                    runSpacing: 4,
                    children: [
                      FilledButton(
                        key: const ValueKey('passkey-rename-save'),
                        onPressed: busy || _name.text.trim().isEmpty ? null : () => _rename(passkey),
                        child: Text(context.t('klavidor.acct.passkeys.save')),
                      ),
                      TextButton(
                        onPressed: busy ? null : () => setState(() => _renaming = null),
                        child: Text(context.t('changePw.cancel')),
                      ),
                    ],
                  ),
                ] else
                  Wrap(
                    spacing: 8,
                    children: [
                      TextButton(
                        key: ValueKey('passkey-rename-${passkey.id}'),
                        onPressed: busy
                            ? null
                            : () => setState(() {
                                _renaming = passkey.id;
                                _name.text = passkey.name;
                              }),
                        child: Text(context.t('klavidor.acct.passkeys.rename')),
                      ),
                      TextButton(
                        key: ValueKey('passkey-remove-${passkey.id}'),
                        style: TextButton.styleFrom(foregroundColor: p.error),
                        onPressed: busy
                            ? null
                            : () => setState(() {
                                _removing = _removing == passkey.id ? null : passkey.id;
                                _adding = false;
                                _forgetProof();
                                _resetProofMode();
                                _sent = false;
                              }),
                        child: Text(context.t('klavidor.acct.passkeys.remove')),
                      ),
                    ],
                  ),
                if (_removing == passkey.id) ...[
                  SheetText(context.t('klavidor.acct.passkeys.removeBody')),
                  _freshProof(),
                  Wrap(
                    spacing: 8,
                    runSpacing: 4,
                    children: [
                      FilledButton(
                        key: ValueKey('passkey-remove-confirm-${passkey.id}'),
                        style: FilledButton.styleFrom(backgroundColor: p.error),
                        onPressed: busy || _typed.isEmpty ? null : () => _remove(passkey),
                        child: Text(context.t('klavidor.acct.passkeys.removeConfirm')),
                      ),
                      TextButton(
                        onPressed: busy ? null : () => setState(() => _removing = null),
                        child: Text(context.t('changePw.cancel')),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          if (passkeys != null && passkeys.length < 5) ..._addForm(context),
          if (busy && passkeys != null) const LinearProgressIndicator(),
        ],
      ),
    );
  }
}

/// The server doesn't have the Secret Key just made: the passkey isn't added, as it would not open the vault.
class _KeyNotSaved implements Exception {
  const _KeyNotSaved();
}

/// The person left the Emergency Sheet of the new Secret Key: no passkey is added.
class _SheetLeft implements Exception {
  const _SheetLeft();
}
