/// The Secret Key of a Klavidor Server account on this phone, and the Emergency Sheet that keeps a copy of it.
///
/// An account with a Secret Key (2SKD) needs it with the master password to sign in on a new device, and for the changes that
/// prove the password again (a new password, a new address, erasing the account). The server never has it. This phone keeps
/// it sealed in the open vault (`klavidor_secret_keys.dart`). An account with a password and no Secret Key, or a 128-bit
/// one, is offered a 256-bit one; the older one keeps working until then. Here the person:
///
/// - types it, or scans the QR of the Emergency Sheet, when this phone doesn't hold it (a phone that signed in through a
///   passkey or SSO, or after "Turn off");
/// - sees it on the Emergency Sheet, with its QR, and copies it (the sensitive clipboard), saves it, prints it, or removes it
///   from this phone.
///
/// Saving or sharing the sheet writes the key in clear where the person puts it: that is what the sheet is for, and the
/// sheet says so.
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../../../core/providers.dart';
import '../../../core/toasts.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../i18n/messages.dart';
import '../../../platform/files.dart';
import '../../../platform/secret_clipboard.dart';
import '../../../ui/ui.dart';
import '../../lock/password_strength.dart';
import '../../vault/owner_check.dart';
import '../klavidor/km_account_changes.dart';
import '../klavidor/km_secret_key_entry.dart';
import '../sync_sheet_frame.dart';
import 'account_rotation.dart';
import 'account_secret_key_step.dart';
import 'account_support.dart';
import 'emergency_sheet_step.dart';
import 'klavidor_replace_note.dart';
import 'klavidor_secret_keys.dart';

class KlavidorSecretKeySheet extends ConsumerStatefulWidget {
  const KlavidorSecretKeySheet({super.key, required this.profile});

  final KmProfile profile;

  @override
  ConsumerState<KlavidorSecretKeySheet> createState() => _KlavidorSecretKeySheetState();
}

class _KlavidorSecretKeySheetState extends ConsumerState<KlavidorSecretKeySheet> {
  final _typed = TextEditingController();
  KmHeldSecretKey? _held;
  var _loaded = false;
  var _shown = false;
  var _scanning = false;
  var _busy = false;
  Object? _error;
  String? _notice;
  var _confirmRemove = false;

  /// What the server's copy of the key showed, as the end of a `klavidor.secretKeyNotice.*` message id.
  String? _copyNotice;

  /// The form that gives an account with no key one, the key it made, and whether the person kept its Emergency Sheet.
  var _adding = false;
  var _added = false;
  KmSecretKeyV2? _newKey;
  var _sheetKept = false;

  /// The key was kept aside before this sheet: it may have been sent already.
  var _madeBefore = false;
  var _sent = false;
  final _password = TextEditingController();
  final _proof = TextEditingController();

  KmProfile get _profile => widget.profile;

  /// The account's Secret Key version now: the profile's, or 2 once this sheet added a 256-bit key.
  int get _version => _added ? 2 : _profile.secretKeyVersion;

  /// Whether the account is to be offered a stronger Secret Key: it has a password, and none or a 128-bit one.
  bool get _weak => _profile.hasPassword && _version < 2;

  @override
  void initState() {
    super.initState();
    for (final controller in [_typed, _password, _proof]) {
      controller.addListener(() => setState(() {}));
    }
    unawaited(_load());
  }

  @override
  void dispose() {
    _typed.dispose();
    _password.dispose();
    _proof.dispose();
    _newKey?.wipeKey();
    _held?.wipeKeys();
    super.dispose();
  }

  Uri? get _server {
    final target = klavidorTargetOf(ref);
    return target == null ? null : Uri.tryParse(target.home.url);
  }

  Future<void> _load() async {
    final store = klavidorSecretKeysOf(ref);
    final server = _server;
    if (store != null && server != null) {
      try {
        final held = await store.held(server, _profile.userId);
        if (mounted) {
          setState(() {
            _held?.wipeKeys();
            _held = held;
          });
        } else {
          held.wipeKeys();
        }
      } catch (_) {
        // Unreadable: treated as not held, and the person can enter it again
      }
      await _readServerCopy(store, server);
    }
    if (mounted) setState(() => _loaded = true);
  }

  /// The server's sealed copy of the key. It is kept when this phone holds none, unless the person removed it here, and
  /// takes the place of the one held only when the account's keys were replaced since: at the same key version the held one
  /// stays, and the difference is said. Best effort: without an answer the sheet shows what the phone has.
  Future<void> _readServerCopy(VaultKmSecretKeyStore store, Uri server) async {
    if (!mounted) return;
    setState(() => _copyNotice = null);
    final userId = _profile.userId;
    ({KmSecretKeyV2? copy, int version})? read;
    try {
      final served = await klavidorAccountRun(
        ref,
        (connection, account) async =>
            (copy: await klavidorAccountChanges(ref, connection).accountSecretKey(account), version: account.keyVersion),
      );
      read = served;
      final copy = served.copy;
      if (copy == null || !mounted) return;
      final own = _held?.v2;
      final none = own == null && _held?.v1 == null;
      final differs = own != null && own != copy;
      final replaced = differs && served.version > (await store.secretKeyKeyVersion(server, userId) ?? 0);
      if (none && await store.removed(server, userId)) return;
      if (differs && !replaced) {
        if (mounted) setState(() => _copyNotice = 'copyDiffers');
        return;
      }
      if (!none && own == null) return;
      await store.keep(server, userId: userId, email: _profile.email, v2: copy, keyVersion: served.version);
      await store.pinSecretKeyVersion(server, _profile.email, 2);
      final kept = await store.held(server, userId);
      if (!mounted) return kept.wipeKeys();
      setState(() {
        _held?.wipeKeys();
        _held = kept;
        if (replaced) _copyNotice = 'replaced';
      });
    } on KmAccountError {
      if (mounted) setState(() => _copyNotice = 'copyUnreadable');
    } catch (_) {
      // Offline, or a server that keeps no copy
    } finally {
      read?.copy?.wipeKey();
    }
  }

  /// The password of an account that has one is checked before a key is made, then the key's Emergency Sheet is shown. An
  /// account without one needs a server that keeps a copy of the key, and one that has a key already: that one is kept
  /// here, since only replacing the vault key replaces it. A key made before for this account and not yet taken is used
  /// again, so its sheet stays good.
  Future<void> _makeKey() => _guard(() async {
    final store = klavidorSecretKeysOf(ref);
    final server = _server;
    if (store == null || server == null) return;
    final existing = await klavidorAccountRun(ref, (connection, account) async {
      if (_profile.hasPassword) {
        await provePassword(ref, connection, _password.text);
        return null;
      }
      // Said before a sheet is made for a key this server couldn't keep for the other devices
      if (!(await connection.api.config(connection.server)).features.contains('secret-key')) {
        throw const KmAccountError(KmAccountIssue.unsupported);
      }
      final copy = await klavidorAccountChanges(ref, connection).accountSecretKey(account);
      return copy == null ? null : (copy: copy, version: account.keyVersion);
    });
    if (existing != null) {
      try {
        await store.keep(server, userId: _profile.userId, email: _profile.email, v2: existing.copy, keyVersion: existing.version);
      } finally {
        existing.copy.wipeKey();
      }
      await _load();
      if (mounted) {
        setState(() {
          _adding = false;
          _notice = context.t('klavidor.acct.secretKey.hadOne');
        });
      }
      return;
    }
    final before = await store.pending(server, _profile.email);
    if (!mounted) return;
    setState(() {
      _madeBefore = before.isNotEmpty;
      _newKey = before.isEmpty ? KmSecretKeyV2.generate() : before.removeLast();
    });
    for (final key in before) {
      key.wipeKey();
    }
  });

  /// The refusals that come before the server takes anything: the key was not taken.
  static const _notTaken = {
    KmAccountIssue.wrongPassword,
    KmAccountIssue.weakPassword,
    KmAccountIssue.proofNeeded,
    KmAccountIssue.proofRefused,
    KmAccountIssue.signInAgain,
    KmAccountIssue.secretKeyRequired,
  };

  /// Gives the account the key whose sheet the person kept: with a password change that keeps the password, or, for an
  /// account with no password, as the server's sealed copy.
  Future<void> _addKey() => _guard(() async {
    final made = _newKey;
    final store = klavidorSecretKeysOf(ref);
    final server = _server;
    if (made == null || store == null || server == null) return;
    // A copy of its own: the sheet closing wipes the field's key while the request may still be using it
    final key = KmSecretKeyV2.fromBytes(made.bytes);
    final profile = _profile;
    final email = profile.email;
    final int version;
    try {
      version = await klavidorAccountRun(ref, (connection, account) async {
        final changes = klavidorAccountChanges(ref, connection);
        // Kept aside until the server answers, so a lost answer doesn't lose it
        await store.savePending(server, email, key);
        if (!profile.hasPassword) {
          await changes.saveSecretKeyCopy(account, key);
          return account.keyVersion;
        }
        // A 128-bit key still proves the password until the new one takes its place
        final older = KmHeldSecretKey(v1: profile.secretKeyVersion == 1 ? await store.loadSecretKey(server, profile.userId) : null);
        try {
          await changes.changePassword(
            profile: profile,
            account: account,
            current: _password.text,
            next: _password.text,
            strength: await kmPasswordStrength(),
            signOutOthers: false,
            proof: _proof.text,
            secretKey: older,
            newSecretKey: key,
          );
        } on KmAccountError catch (e) {
          if (e.issue != KmAccountIssue.unconfirmed) rethrow;
          // The answer was lost: the profile says whether a key was taken, and the server's copy which one
          if ((await changes.profile()).secretKeyVersion != 2) rethrow;
          final copy = await changes.accountSecretKey(account);
          final another = copy != null && copy != key;
          copy?.wipeKey();
          if (another) throw const KmAccountError(KmAccountIssue.otherSecretKey);
        } finally {
          older.wipeKeys();
        }
        return account.keyVersion;
      });
    } on Object catch (e) {
      // A key that was never taken is not kept aside, unless a try before this one may have sent it. After anything else
      // it may be on its way, and no later refusal drops it
      if (e is KmAccountError && _notTaken.contains(e.issue)) {
        if (!_madeBefore) await store.forgetPending(server, email, only: key);
      } else {
        _madeBefore = true;
      }
      rethrow;
    }
    await store.keep(server, userId: profile.userId, email: email, v2: key, keyVersion: version);
    if (profile.hasPassword) await store.pinSecretKeyVersion(server, email, 2);
    // The account has this key now: a restored server's sign-in no longer tries without one
    await store.clearRestored(server, email);
    key.wipeKey();
    final kept = await store.held(server, profile.userId);
    if (!mounted) return kept.wipeKeys();
    _password.clear();
    _proof.clear();
    setState(() {
      _held?.wipeKeys();
      _held = kept;
      _newKey?.wipeKey();
      _newKey = null;
      _adding = false;
      _added = true;
      _notice = context.t('klavidor.acct.secretKey.added');
    });
  });

  Future<void> _mailCode() => _guard(() async {
    await klavidorAccountRun(ref, (connection, account) => klavidorAccountChanges(ref, connection).mailProofCode());
    if (mounted) setState(() => _sent = true);
  });

  /// The way to give an account with no key one.
  List<Widget> _addForm(BuildContext context) {
    if (!_adding) {
      return [
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: OutlinedButton(
            key: const ValueKey('secret-key-add'),
            onPressed: _busy ? null : () => setState(() => _adding = true),
            child: Text(context.t(_version == 1 ? 'klavidor.acct.secretKey.addStronger' : 'klavidor.acct.secretKey.add')),
          ),
        ),
      ];
    }
    final password = _profile.hasPassword;
    final ready = !_busy && (!password || (_password.text.isNotEmpty && (!_profile.twoStep || _proof.text.trim().isNotEmpty)));
    return [
      AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.acct.secretKey.add.devices'))),
      SheetText(context.t('klavidor.acct.secretKey.nobody')),
      if (password)
        accountField(
          context,
          controller: _password,
          label: context.t('klavidor.acct.password.current'),
          enabled: !_busy,
          obscure: true,
          autofill: const [AutofillHints.password],
          fieldKey: const ValueKey('secret-key-add-password'),
        ),
      if (password && _profile.twoStep)
        ProofField(controller: _proof, enabled: !_busy, onSend: _mailCode, sent: _sent, canSend: _profile.mail),
      Wrap(
        spacing: 8,
        runSpacing: 4,
        children: [
          FilledButton(
            key: const ValueKey('secret-key-add-continue'),
            // A sheet already kept is not shown again after a refusal
            onPressed: ready ? (_newKey != null && _sheetKept ? _addKey : _makeKey) : null,
            child: Text(context.t('klavidor.continue')),
          ),
          TextButton(
            onPressed: _busy
                ? null
                : () => setState(() {
                    _adding = false;
                    _password.clear();
                    _proof.clear();
                  }),
            child: Text(context.t('changePw.cancel')),
          ),
        ],
      ),
    ];
  }

  /// This sheet closes first: it shows the key in force now, which the replacement changes.
  Future<void> _replaceVaultKey() async {
    final values = klavidorSecretKeysOf(ref)?.values;
    final owed = values != null && await kmReplaceKeyOwed(values);
    if (!mounted) return;
    final navigator = Navigator.of(context);
    final host = navigator.context;
    navigator.pop();
    if (host.mounted) await showKlavidorRotation(host, newSecretKeyRequired: owed);
  }

  /// Copies of the vault key kept from before are opened by the password alone: replacing the vault key ends that.
  List<Widget> _offerNewVaultKey(BuildContext context) => [
    AppAlert(severity: AlertSeverity.info, child: Text(context.t('klavidor.replaceVaultKey.added'))),
    Align(
      alignment: AlignmentDirectional.centerStart,
      child: OutlinedButton(
        key: const ValueKey('secret-key-replace-vault'),
        onPressed: _busy ? null : () => unawaited(_replaceVaultKey()),
        child: Text(context.t('klavidor.replaceVaultKey.now')),
      ),
    ),
  ];

  /// The key this phone holds for the account's version, as text, or null.
  String? get _text {
    final held = _held;
    if (held == null) return null;
    return switch (_version) {
      1 => held.v1?.format(),
      2 => held.v2?.format(),
      _ => held.v1?.format() ?? held.v2?.format(),
    };
  }

  Future<void> _guard(Future<void> Function() action) async {
    setState(() {
      _busy = true;
      _error = null;
      _notice = null;
    });
    try {
      await action();
    } catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _store() => _guard(() async {
    final store = klavidorSecretKeysOf(ref);
    final server = _server;
    if (store == null || server == null) throw StateError('no vault');
    final entry = parseKmSecretKeyEntry(_typed.text, expectedVersion: _profile.secretKeyVersion);
    try {
      // A scanned sheet names its server and address: another account's key would be kept for this one, and every password
      // change would then fail on it
      if (!entry.namesAccount(server, _profile.email)) throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.mismatch);
      // A typed key is kept with a key version only once it opened something: here, the server's sealed copy. Without that
      // it stays unproven, and the server's copy takes its place when it can be read
      ({KmSecretKeyV2? copy, int version})? served;
      if (entry.v2 != null) {
        try {
          served = await klavidorAccountRun(
            ref,
            (connection, account) async =>
                (copy: await klavidorAccountChanges(ref, connection).accountSecretKey(account), version: account.keyVersion),
          );
        } catch (_) {
          // No answer, or a copy that doesn't open
        }
      }
      var version = 0;
      final copy = served?.copy;
      if (served != null && copy != null) {
        final same = copy == entry.v2;
        copy.wipeKey();
        if (!same) throw const KmAccountError(KmAccountIssue.otherSecretKey);
        version = served.version;
      }
      await store.keep(
        server,
        userId: _profile.userId,
        email: _profile.email,
        v1: entry.v1,
        v2: entry.v2,
        keyVersion: version == 0 ? null : version,
        confirmed: version != 0,
      );
    } finally {
      entry.wipeKey();
    }
    _typed.clear();
    setState(() => _scanning = false);
    await _load();
    if (mounted) setState(() => _notice = context.t('klavidor.acct.secretKey.stored'));
  });

  void _scanned(String data) {
    setState(() {
      _scanning = false;
      _typed.text = data;
    });
    unawaited(_store());
  }

  Future<void> _remove() => _guard(() async {
    final store = klavidorSecretKeysOf(ref);
    final server = _server;
    if (store == null || server == null) return;
    await store.forget(server, userId: _profile.userId, email: _profile.email);
    _held?.wipeKeys();
    setState(() {
      _held = null;
      _shown = false;
      _confirmRemove = false;
      _copyNotice = null;
    });
    if (mounted) setState(() => _notice = context.t('klavidor.acct.secretKey.removed'));
  });

  Future<void> _toggleShown() async {
    if (_shown) {
      setState(() => _shown = false);
      return;
    }
    if (!await ref.read(ownerCheckProvider)(context, ref, context.t('klavidor.acct.secretKey.show.confirm')) || !mounted) return;
    setState(() => _shown = true);
  }

  Future<void> _copy() async {
    if (_text == null) return;
    if (!await ref.read(ownerCheckProvider)(context, ref, context.t('klavidor.acct.secretKey.copy.confirm')) || !mounted) return;
    final text = _text;
    if (text == null) return;
    final copied = await ref.read(secretClipboardProvider).copy(text);
    if (!mounted) return;
    ref
        .read(toastsProvider.notifier)
        .show(
          context.t(copied ? 'klavidor.acct.secretKey.copied' : 'klavidor.acct.secretKey.copyFailed'),
          severity: copied ? ToastSeverity.success : ToastSeverity.error,
        );
  }

  KmEmergencySheetText? _sheet() {
    final text = _text;
    final server = _server;
    if (text == null || server == null) return null;
    return KmEmergencySheetText(
      serverUrl: server.toString(),
      email: _profile.email,
      formattedSecretKey: text,
      createdAt: ref.read(clockProvider)(),
    );
  }

  Future<void> _save() async {
    if (_sheet() == null) return;
    if (!await ref.read(ownerCheckProvider)(context, ref, context.t('klavidor.acct.secretKey.save.confirm')) || !mounted) return;
    final sheet = _sheet();
    if (sheet == null) return;
    final page = emergencySheetPage(context, sheet);
    await _guard(() async {
      final result = await saveEmergencySheet(ref, page);
      if (mounted && result is! SaveCancelled) setState(() => _notice = context.t('klavidor.acct.secretKey.saved'));
    });
  }

  Future<void> _print() async {
    if (_sheet() == null) return;
    if (!await ref.read(ownerCheckProvider)(context, ref, context.t('klavidor.acct.secretKey.print.confirm')) || !mounted) return;
    final sheet = _sheet();
    if (sheet == null) return;
    final page = emergencySheetPage(context, sheet);
    await _guard(() async {
      if (await printEmergencySheet(ref, page) == SheetPrint.noPrinter && mounted) {
        setState(() => _notice = context.t('klavidor.acct.secretKey.noPrinter'));
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final text = _text;
    final sheet = _sheet();
    if (_newKey case final key? when !_sheetKept) {
      final server = _server;
      if (server != null) {
        return EmergencySheetStep(
          sheet: KmEmergencySheetText(
            serverUrl: server.toString(),
            email: _profile.email,
            formattedSecretKey: key.format(),
            createdAt: ref.read(clockProvider)(),
          ),
          onDone: () {
            setState(() => _sheetKept = true);
            unawaited(_addKey());
          },
          onCancel: () => setState(() {
            _newKey?.wipeKey();
            _newKey = null;
          }),
        );
      }
    }
    final alert = _error != null
        ? AppAlert(severity: AlertSeverity.error, child: Text(accountProblemText(context, _error!)))
        : _notice != null
        ? AppAlert(severity: AlertSeverity.success, child: Text(_notice!))
        : null;
    return PopScope(
      canPop: !_busy,
      child: SyncSheetFrame(
        icon: const Icon(Icons.vpn_key_outlined),
        title: context.t('klavidor.acct.secretKey.title'),
        actions: [accountClose(context, busy: _busy)],
        children: [
          // An account with no password has a key without its profile saying so
          if (!_profile.hasSecretKey && text == null) ...[
            SheetText(context.t(_profile.hasPassword ? 'klavidor.acct.secretKey.none' : 'klavidor.acct.secretKey.noneNoPassword')),
            if (_weak) AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.acct.secretKey.stronger'))),
            ?alert,
            if (!_loaded) const LinearProgressIndicator(),
            if (_loaded && !_added) ..._addForm(context),
          ] else ...[
            SheetText(context.t('klavidor.acct.secretKey.body', {'version': _version == 0 ? 2 : _version})),
            if (_weak) AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.acct.secretKey.stronger'))),
            ?alert,
            if (_copyNotice case final said?)
              AppAlert(
                severity: said == 'replaced' ? AlertSeverity.info : AlertSeverity.warning,
                child: Text(context.t('klavidor.secretKeyNotice.$said')),
              ),
            if (_added) ..._offerNewVaultKey(context),
            if (!_loaded) const LinearProgressIndicator(),
            if (_loaded && text == null) ..._entry(context),
            // With a 128-bit key, the new one is added once that key is here to prove the password with
            if (_loaded && _weak && text != null) ..._addForm(context),
            if (text != null && sheet != null) ...[
              AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.acct.secretKey.keepSafe'))),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: p.paper,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: p.divider),
                ),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        _shown ? text : '•' * 24,
                        key: const ValueKey('secret-key-text'),
                        semanticsLabel: _shown ? spelledSecretKey(text) : context.t('klavidor.acct.secretKey.hidden'),
                        style: AppType.mono(fontSize: 15, color: p.text),
                      ),
                    ),
                    IconButton(
                      key: const ValueKey('secret-key-toggle'),
                      tooltip: context.t(_shown ? 'klavidor.acct.secretKey.hide' : 'klavidor.acct.secretKey.show'),
                      onPressed: _busy ? null : _toggleShown,
                      icon: Icon(_shown ? Icons.visibility_off_outlined : Icons.visibility_outlined),
                    ),
                  ],
                ),
              ),
              if (_shown)
                Center(
                  child: Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(color: const Color(0xFFFFFFFF), borderRadius: BorderRadius.circular(16)),
                    child: QrImageView(
                      key: const ValueKey('secret-key-qr'),
                      data: sheet.qrText,
                      size: 176,
                      padding: EdgeInsets.zero,
                      backgroundColor: const Color(0xFFFFFFFF),
                      semanticsLabel: context.t('klavidor.acct.secretKey.qr'),
                    ),
                  ),
                ),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  OutlinedButton.icon(
                    key: const ValueKey('secret-key-copy'),
                    onPressed: _busy ? null : _copy,
                    icon: const Icon(Icons.copy_rounded, size: 18),
                    label: Text(context.t('klavidor.acct.secretKey.copy')),
                  ),
                  OutlinedButton.icon(
                    key: const ValueKey('secret-key-save'),
                    onPressed: _busy ? null : _save,
                    icon: const Icon(Icons.save_alt_rounded, size: 18),
                    label: Text(context.t('klavidor.acct.secretKey.save')),
                  ),
                  OutlinedButton.icon(
                    key: const ValueKey('secret-key-print'),
                    onPressed: _busy ? null : _print,
                    icon: const Icon(Icons.print_outlined, size: 18),
                    label: Text(context.t('klavidor.acct.secretKey.print')),
                  ),
                ],
              ),
              SheetText(context.t('klavidor.acct.secretKey.saveWarning')),
              const Divider(),
              if (_confirmRemove) ...[
                AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.acct.secretKey.removeWarning'))),
                Wrap(
                  spacing: 8,
                  runSpacing: 4,
                  children: [
                    FilledButton(
                      key: const ValueKey('secret-key-remove-confirm'),
                      style: FilledButton.styleFrom(backgroundColor: p.error, foregroundColor: p.onError),
                      onPressed: _busy ? null : _remove,
                      child: Text(context.t('klavidor.acct.secretKey.removeConfirm')),
                    ),
                    TextButton(
                      onPressed: _busy ? null : () => setState(() => _confirmRemove = false),
                      child: Text(context.t('changePw.cancel')),
                    ),
                  ],
                ),
              ] else
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: TextButton(
                    key: const ValueKey('secret-key-remove'),
                    style: TextButton.styleFrom(foregroundColor: p.error),
                    onPressed: _busy ? null : () => setState(() => _confirmRemove = true),
                    child: Text(context.t('klavidor.acct.secretKey.remove')),
                  ),
                ),
            ],
          ],
          if (_busy && _loaded) const LinearProgressIndicator(),
        ],
      ),
    );
  }

  /// The form for a phone that doesn't hold the key.
  List<Widget> _entry(BuildContext context) => [
    SheetText(context.t('klavidor.acct.secretKey.missing')),
    SecretKeyEntryFields(
      controller: _typed,
      enabled: !_busy,
      scanning: _scanning,
      onScanning: (on) => setState(() => _scanning = on),
      onScan: _scanned,
      onSubmit: () => _typed.text.trim().isEmpty ? null : unawaited(_store()),
    ),
    FilledButton(
      key: const ValueKey('secret-key-store'),
      onPressed: _busy || _typed.text.trim().isEmpty ? null : _store,
      child: Text(context.t('klavidor.acct.secretKey.store')),
    ),
  ];
}
