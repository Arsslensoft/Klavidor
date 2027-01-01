/// Replacing the account's vault key (`km_rotation.dart`, `docs/crypto.md` "Rotating the root key"): new keys for the
/// account, every item and Send encrypted again, and every copy of the old key on the server gone, in one step. The person
/// keeps the new Recovery Kit and Secret Key before anything changes. A run cut short is finished, or dropped, from here,
/// and every end says which kit and Secret Key are the ones to keep.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../core/providers.dart';
import '../../../core/public_suffixes.dart';
import '../../../crypto/account/encoding.dart' show uuidBytes;
import '../../../crypto/account/secret_key.dart' show KmSecretKeyV2;
import '../../../crypto/bytes.dart' show randomBytes;
import '../../../i18n/messages.dart';
import '../../../platform/files.dart';
import '../../../platform/platform_passkeys.dart';
import '../../../platform/security_keys.dart';
import '../../../ui/ui.dart';
import '../../../vault/vault_controller.dart';
import '../../../vault/vault_providers.dart';
import '../../security_keys/pin_forms.dart';
import '../../settings/auto_lock.dart';
import '../../spaces/fingerprint_check.dart';
import '../../spaces/space_overview.dart' show shortId;
import '../../vault/owner_check.dart';
import '../klavidor/km_account.dart' show KmAccount;
import '../klavidor/km_account_changes.dart';
import '../klavidor/km_api.dart';
import '../klavidor/km_auth_api.dart' show KmPasskeyOptions;
import '../klavidor/km_fresh_proof.dart';
import '../klavidor/km_host.dart' show KmHost, KmVaultValues;
import '../klavidor/km_marks.dart';
import '../klavidor/km_models.dart' show KlavidorTarget;
import '../klavidor/km_passkey.dart';
import '../klavidor/km_platform_passkey.dart';
import '../klavidor/km_rotation.dart';
import '../klavidor/km_secret_key_entry.dart';
import '../klavidor/km_trust.dart' show KmTrustUnavailable, kmTrustTag;
import '../klavidor/km_two_step_api.dart';
import '../klavidor/km_unreadable.dart';
import '../klavidor/km_webauthn_create.dart';
import '../klavidor_flow.dart' show klavidorTrustProvider;
import '../klavidor_host_factory.dart' show VaultKmValues;
import '../klavidor_key_step.dart';
import '../klavidor_server_spaces.dart' show kmServerSpacesOf;
import '../sync.dart' show klavidorScope;
import '../sync_sheet_frame.dart';
import '../sync_store.dart';
import 'account_support.dart';
import 'emergency_sheet_step.dart';
import 'klavidor_marks.dart';
import 'klavidor_replace_note.dart';
import 'rotation_trust.dart';

/// How this screen reaches the engine. Tests put a fake in its place.
class KlavidorRotations {
  const KlavidorRotations();

  Future<KmRotationPending?> pending(KmVaultValues values) => KmRotation.pending(values);

  Future<bool> spaceKeysToReplace(KmVaultValues values) => KmRotation.spaceKeysToReplace(values);

  Future<void> forget(KmVaultValues values) => KmRotation.forget(values);

  /// Deletes an item that doesn't open, over the revision it was listed at and the content [hash] names, on every device.
  Future<void> deleteUnreadable(KmHost host, KlavidorTarget target, String id, {required int revision, String? hash, int? lastSyncAt}) =>
      host.deleteUnreadable(target, id, revision: revision, hash: hash, lastSyncAt: lastSyncAt);

  KmRotation engine({
    required KmConnection connection,
    required KmVaultValues values,
    required KmAccountChanges changes,
    required KmRotationSpaceSync spaceSync,
    required Future<void> Function(KmSecretKeyV2 key, int keyVersion) saveSecretKey,
    required Future<void> Function(KmAccount account) onKeys,
  }) => KmRotation(
    connection: connection,
    values: values,
    changes: changes,
    spaceSync: spaceSync,
    saveSecretKey: saveSecretKey,
    onKeys: onKeys,
  );
}

final klavidorRotationsProvider = Provider<KlavidorRotations>((ref) => const KlavidorRotations());

/// The sealed note that a replacement of the vault key, or the move of the shared spaces to it, may not be over, with the
/// account it is of. The engine's journal goes as soon as the server takes the new keys, and the spaces move after that.
const _unfinishedRecord = 'backmycodes_kemlock_rotation_unfinished';

/// Whether something of a replacement is left to do on this phone, from what it keeps: no server is asked.
final klavidorRotationUnfinishedProvider = FutureProvider<bool>((ref) async {
  ref.watch(vaultControllerProvider.select((state) => state.session));
  final account = ref.watch(syncProvider.select((state) => state.settings?.klavidor?.accountId));
  final host = ref.watch(klavidorHostProvider);
  final rotations = ref.watch(klavidorRotationsProvider);
  if (account == null || host == null) return false;
  try {
    if (await rotations.pending(host.values) != null || await rotations.spaceKeysToReplace(host.values)) return true;
    final kept = await host.values.load(_unfinishedRecord);
    return kept is Map && kept['accountId'] == account;
  } on Object catch (error) {
    debugPrint('Reading what is left of a replacement failed: ${error.runtimeType}');
    return false;
  }
});

/// Whether a vault key replacement is still owed ([kmReplaceKeyOwed]). Read again once one ran.
final klavidorReplaceOwedProvider = FutureProvider.autoDispose<bool>((ref) async {
  final session = ref.watch(vaultControllerProvider.select((state) => state.session));
  ref.watch(syncProvider.select((state) => state.settings?.klavidor?.accountId));
  if (session == null) return false;
  try {
    return await kmReplaceKeyOwed(VaultKmValues(ref.read(vaultStoreProvider), session));
  } on Object catch (error) {
    // Unreadable, as after a lock: nothing to offer now
    debugPrint('Reading whether a replacement is owed failed: ${error.runtimeType}');
    return false;
  }
});

/// Whether [target]'s home server replaces a vault key safely ([KmConfig.replacesVaultKeySafely]): with a new Secret Key,
/// the passkeys kept, and every copy of the old key gone. Null while it can't be asked.
Future<bool?> klavidorReplacesSafely(KmHost? host, KlavidorTarget? target) async {
  if (host == null || target == null) return null;
  try {
    host.requireHome(target);
    return await host.withAccount(
      target,
      (connection, account) async => (await connection.api.config(connection.server)).replacesVaultKeySafely,
    );
  } on Object catch (error) {
    debugPrint('Asking the server what it can do failed: ${error.runtimeType}');
    return null;
  }
}

/// [klavidorReplacesSafely] of the open vault's account.
final klavidorReplacesSafelyProvider = FutureProvider.autoDispose<bool?>((ref) {
  ref.watch(vaultControllerProvider.select((state) => state.session));
  final target = ref.watch(syncProvider.select((state) => state.settings?.klavidor));
  return klavidorReplacesSafely(ref.watch(klavidorHostProvider), target);
});

/// Says on the vault's page that a replacement of the vault key isn't over, with the one button that goes on with it.
class KlavidorRotationNotice extends ConsumerWidget {
  const KlavidorRotationNotice({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    if (!(ref.watch(klavidorRotationUnfinishedProvider).value ?? false)) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: AppAlert(
        severity: AlertSeverity.warning,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(context.t('klavidor.rotate.unfinished')),
            TextButton(
              key: const ValueKey('rotation-go-on'),
              onPressed: () => unawaited(showKlavidorRotation(context)),
              child: Text(context.t('klavidor.rotate.unfinished.goOn')),
            ),
          ],
        ),
      ),
    );
  }
}

/// Signs [options] for the PRF output made with [input], which a passkey's copy of the vault key is made under.
typedef KlavidorPrfAsserter = Future<KmPasskeyAssertion> Function(
  BuildContext context,
  WidgetRef ref,
  KmPasskeyOptions options,
  Uint8List input,
  KmConnection connection,
);

/// The asserter of a replacement. Tests override it.
final klavidorPrfAsserterProvider = Provider<KlavidorPrfAsserter>((ref) => _assertForPrf);

/// The phone's own passkey where the site names this app, else a security key over NFC or USB, as a proof is signed
/// (`account_support.dart`), but asked for its PRF output.
Future<KmPasskeyAssertion> _assertForPrf(
  BuildContext context,
  WidgetRef ref,
  KmPasskeyOptions options,
  Uint8List input,
  KmConnection connection,
) async {
  final server = connection.server;
  final nfcMessage = context.t('klavidor.key.hold.ios');
  final nfcFailure = context.t('securityKeys.nfc.failed');
  final pinBody = context.t('klavidor.key.pin');
  final platform = ref.read(platformPasskeysProvider);
  final keys = ref.read(securityKeysProvider);
  final holds = ref.read(autoLockHoldsProvider);
  final clock = ref.read(clockProvider);
  final suffixes = await ref.read(publicSuffixListProvider.future);
  if (!kmPasskeyRpIdAllowed(options.rpId, server, suffixes: suffixes)) {
    throw KmKeyStepError(KmKeyProblem.otherAddress, rpId: options.rpId);
  }
  final info = await platform.info().timeout(const Duration(seconds: 3), onTimeout: () => KmPlatformPasskeyInfo.unsupported);
  if (info.package case final package? when info.supported) {
    var named = false;
    try {
      named = assetLinksNameApp(await connection.api.assetLinks(server, host: options.rpId), package);
    } on KmError {
      // A file that can't be read names nothing
    }
    if (named) {
      try {
        return await holds.withHeld(() => KmPlatformAsserter(platform, suffixes: suffixes).assertion(options, input, server));
      } on KmPlatformPasskeyError catch (e) {
        if (!const {'noCredential', 'unsupported', 'failed'}.contains(e.code)) rethrow;
        if (!kmCanReachKey(await keys.capabilities())) rethrow;
      }
    }
  }
  if (!kmCanReachKey(await keys.capabilities())) throw const KmWebauthnError(KmWebauthnIssue.unavailable);
  final step = KmKeyStep(
    keys: keys,
    hold: holds.hold,
    nfcMessage: nfcMessage,
    nfcFailure: nfcFailure,
    now: clock,
    suffixes: suffixes,
    askPin: (wrong) async => context.mounted ? showKeyPinPromptFor(context, body: pinBody, wrong: wrong) : null,
  );
  return step.assertion(options, input, server);
}

/// Shows the sheet that replaces the account's vault key.
Future<void> showKlavidorRotation(BuildContext context, {bool newSecretKeyRequired = false}) => showAppBottomSheet<void>(
  context,
  label: context.t('klavidor.rotate.title'),
  builder: (_) => KlavidorRotationSheet(newSecretKeyRequired: newSecretKeyRequired),
);

class KlavidorRotationSheet extends ConsumerStatefulWidget {
  const KlavidorRotationSheet({super.key, this.newSecretKeyRequired = false});

  /// Offered because an old copy of the vault key for a passkey opened the vault: someone may have a copy, and the new
  /// Secret Key is not a choice.
  final bool newSecretKeyRequired;

  @override
  ConsumerState<KlavidorRotationSheet> createState() => _KlavidorRotationSheetState();
}

class _KlavidorRotationSheetState extends ConsumerState<KlavidorRotationSheet> with AccountRun<KlavidorRotationSheet> {
  final _password = TextEditingController();
  late final AutoLockHolds _holds = ref.read(autoLockHoldsProvider);
  KmProfile? _profile;
  KmRotationPlan? _plan;

  /// The run this device keeps unfinished, if any.
  KmRotationPending? _pending;

  /// Shared spaces still wait for new keys.
  var _spaceKeys = false;
  KmRotationResult? _result;

  /// [_result] is of a run that replaces the key. Finishing the spaces of an earlier one says nothing of the Recovery Kit
  /// and Secret Key: it makes none, and what that replacement made stays valid.
  var _replaced = true;

  /// What the last run said said when the server still has the old key.
  KmRotationResult? _stopped;
  KmRotationProgress? _progress;
  var _mayBeCopied = false;

  /// An old passkey copy opened the vault and the replacement it asked for is still to do: however the sheet was opened,
  /// it then makes a new Secret Key and new space keys.
  var _owed = false;

  /// [KmConfig.replacesVaultKeySafely] of the server, as last read; null while it wasn't.
  bool? _safe;

  /// The run shown is of the spaces of a replacement already made: the new keys are in, whatever stops it.
  var _keysIn = false;
  var _newSecretKey = true;
  var _makeKit = true;
  var _showKit = false;

  /// The person agreed to drop the versions written apart that wait to be merged.
  var _dropConflicts = false;

  /// The person agreed to leave behind the items under an older key.
  var _leaveOlder = false;

  /// A new Recovery Kit or Emergency Sheet was shown in the run under way.
  var _shown = false;

  /// A run failed after showing them, and left nothing to finish: they open nothing.
  var _failedAfterShown = false;

  /// The unfinished run was just dropped.
  var _dropped = false;
  var _proofRefused = false;

  /// Why an item that doesn't open was not deleted.
  KmUnreadableProblem? _deleteProblem;

  /// The items deleted from here, which what an earlier try said may still name.
  final _deleted = <String>{};

  /// The server took the new keys without a copy for this trusted phone.
  var _trustLeftOut = false;

  /// Counts the loads, so what was typed against one plan doesn't stay beside the next.
  var _loads = 0;

  /// This phone's trusted copy of the new vault key. Kept for the run it was made for: the engine asks again each time it
  /// tries the install.
  ({Uint8List wrappedKey, String protection})? _copy;

  /// The emergency contacts the person compared: grant id to the bundle compared.
  final _kept = <String, String>{};

  /// Ends the hold on auto-lock in place, while the replacement itself runs.
  VoidCallback? _lockHold;

  /// Someone may have a copy of the vault or of the server.
  bool get _copied => widget.newSecretKeyRequired || _owed || _mayBeCopied;

  /// The server has to be updated before this replacement keeps what it promises: any one that is owed, and one the person
  /// says is for a copy that may be out while passkeys open the vault, as the engine refuses that too.
  bool get _serverFirst =>
      _safe == false && (widget.newSecretKeyRequired || _owed || (_mayBeCopied && (_plan?.passkeys.isNotEmpty ?? false)));

  @override
  void initState() {
    super.initState();
    _password.addListener(() => setState(() {}));
    unawaited(_load());
  }

  @override
  void dispose() {
    _letLock();
    _password.dispose();
    super.dispose();
  }

  void _holdLock() => _lockHold ??= _holds.hold();

  void _letLock() {
    _lockHold?.call();
    _lockHold = null;
  }

  /// A step that is the person's: auto-lock watches the screen as on any other, and holds off again after it.
  Future<R> _asPerson<R>(Future<R> Function() step) async {
    final held = _lockHold != null;
    _letLock();
    try {
      return await step();
    } finally {
      if (held && mounted) _holdLock();
    }
  }

  /// Reads what this device keeps of a run. Asks no server.
  Future<({KmRotationPending? pending, bool spaceKeys})> _keeps() async {
    final host = ref.read(klavidorHostProvider);
    final rotations = ref.read(klavidorRotationsProvider);
    if (host == null) return (pending: null, spaceKeys: false);
    return (pending: await rotations.pending(host.values), spaceKeys: await rotations.spaceKeysToReplace(host.values));
  }

  Future<void> _load() async {
    final kept = await _keeps();
    if (!mounted) return;
    await _settleTrustKeys();
    if (!mounted) return;
    final owed = await _replacementOwed();
    if (!mounted) return;
    setState(() {
      _owed = owed;
      _pending = kept.pending;
      _spaceKeys = kept.spaceKeys;
      _plan = null;
      _safe = null;
      _kept.clear();
      _loads++;
    });
    // Nothing to ask the server about one that can only be forgotten
    if (kept.pending case final pending? when pending.unreadable || pending.otherAccount) return;
    await _rotating((rotation, connection, profile) async {
      _profile = profile;
      // With a run unfinished, the server may be ahead of this device, which a plan refuses
      if (kept.pending != null) return;
      _plan = await rotation.plan();
      try {
        _safe = (await connection.api.config(connection.server)).replacesVaultKeySafely;
      } on KmError {
        // Not known: the run reads it again, and stops on what it can't do
      }
    });
    // The server holds nothing of an earlier replacement, and neither does this phone
    if (mounted && !kept.spaceKeys && _plan?.previousKeys == false) await _noteUnfinished(false);
  }

  Future<bool> _replacementOwed() async {
    final host = ref.read(klavidorHostProvider);
    if (host == null) return false;
    try {
      return await kmReplaceKeyOwed(host.values);
    } catch (_) {
      // Unreadable, as after a lock: the run stops on that too
      return false;
    }
  }

  /// Notes, or forgets, that a replacement may not be over, for the notice on the vault's page.
  Future<void> _noteUnfinished(bool unfinished) async {
    final host = ref.read(klavidorHostProvider);
    final account = klavidorTargetOf(ref)?.accountId;
    if (host == null || account == null) return;
    try {
      if (unfinished) {
        await host.values.save(_unfinishedRecord, {'accountId': account});
      } else {
        host.values.remove(_unfinishedRecord);
      }
    } on Object catch (error) {
      debugPrint('Noting what is left of a replacement failed: ${error.runtimeType}');
    }
    if (mounted) {
      ref
        ..invalidate(klavidorRotationUnfinishedProvider)
        ..invalidate(klavidorReplaceOwedProvider);
    }
  }

  /// [action] with the account's rotation over the home server. A [running] one changes things: sync is held until it
  /// ends, and auto-lock while it needs no one.
  Future<R?> _rotating<R>(
    Future<R> Function(KmRotation rotation, KmConnection connection, KmProfile profile) action, {
    bool running = false,
  }) => run((connection, account) async {
    final host = ref.read(klavidorHostProvider);
    final target = klavidorTargetOf(ref);
    if (host == null || target == null) throw const KmError(KmProblem.sessionEnded, reason: 'signed-out');
    host.requireHome(target);
    final spaces = kmServerSpacesOf(host, target);
    final changes = klavidorAccountChanges(ref, connection);
    final sync = ref.read(syncProvider.notifier);
    late final KmProfile profile;
    final rotation = ref
        .read(klavidorRotationsProvider)
        .engine(
          connection: connection,
          values: host.values,
          changes: changes,
          spaceSync: (space, keys) => spaces.rotationSync(space, connection, keys),
          saveSecretKey: (key, keyVersion) => _keepSecretKey(Uri.parse(target.home.url), profile, key, keyVersion),
          onKeys: (account) => kmRaiseKeyMark(VaultKmMarks(host.values), account.accountId, account.publicBundle),
        );
    profile = await changes.profile();
    if (!running) return action(rotation, connection, profile);
    final release = await sync.holdSync();
    _holdLock();
    try {
      return await action(rotation, connection, profile);
    } finally {
      _letLock();
      release();
    }
  });

  /// Keeps the new Secret Key where a sign-in looks for it, with the key version it belongs to.
  Future<void> _keepSecretKey(Uri server, KmProfile profile, KmSecretKeyV2 key, int keyVersion) async {
    final keys = klavidorSecretKeysOf(ref);
    if (keys == null) throw const KmError(KmProblem.sessionEnded, reason: 'signed-out');
    await keys.keep(server, userId: profile.userId, email: profile.email, v2: key, keyVersion: keyVersion);
    await keys.pinSecretKeyVersion(server, profile.email, 2);
  }

  /// [action] with the Secret Keys this device holds, which are wiped after it.
  Future<T> _withHeldKey<T>(KmProfile profile, Future<T> Function(KmHeldSecretKey held) action) async {
    final keys = klavidorSecretKeysOf(ref);
    final target = klavidorTargetOf(ref);
    if (keys == null || target == null) throw const KmError(KmProblem.sessionEnded, reason: 'signed-out');
    final held = await keys.held(Uri.parse(target.home.url), profile.userId);
    try {
      return await action(held);
    } finally {
      held.wipeKeys();
    }
  }

  void _report(KmRotationProgress progress) {
    // A run that gets on is not a forgotten one: the hold starts again
    if (_lockHold != null) {
      _letLock();
      _holdLock();
    }
    if (mounted) setState(() => _progress = progress);
  }

  /// Forgets what the last try said before another begins.
  void _starting() => setState(() {
    _shown = false;
    _failedAfterShown = false;
    _dropped = false;
    _stopped = null;
    _proofRefused = false;
    _keysIn = false;
    _deleteProblem = null;
    _trustLeftOut = false;
  });

  Future<void> _rotate() async {
    final plan = _plan;
    if (plan == null) return;
    _starting();
    _copy = null;
    // Before anything is sent: an app killed here says so at its next start
    await _noteUnfinished(true);
    if (!mounted) return;
    final result = await _rotating(
      (rotation, connection, profile) => _withHeldKey(
        profile,
        (held) => rotation.rotate(
          KmRotationRequest(
            password: plan.hasPassword ? _password.text : null,
            secretKey: held,
            newSecretKey: plan.canNewSecretKey && (_copied || _newSecretKey),
            mayBeCopied: _copied,
            makeKit: _makeKit,
            emergencyKeep: {..._kept},
            dropConflicts: _dropConflicts,
            goOnWithout: _leaveOlder ? {for (final item in plan.older) item.id} : const {},
          ),
          _prompts(connection, profile),
          onProgress: _report,
        ),
      ),
      running: true,
    );
    await _finished(result, started: true);
  }

  /// Finishes the run this device keeps, or the spaces of one made earlier.
  Future<void> _resume({bool spaces = false}) async {
    _starting();
    _keysIn = spaces;
    await _noteUnfinished(true);
    if (!mounted) return;
    final result = await _rotating(
      (rotation, connection, profile) => _withHeldKey(profile, (held) {
        final password = profile.hasPassword ? _password.text : null;
        final prompts = _prompts(connection, profile);
        return spaces
            ? rotation.finishSpaces(prompts, password: password, secretKey: held, onProgress: _report)
            : rotation.resume(prompts, password: password, secretKey: held, onProgress: _report);
      }),
      running: true,
    );
    await _finished(result, replaced: !spaces);
  }

  /// Drops the unfinished run; where its keys turn out to be in, it is finished instead and shown as any other.
  Future<void> _abandon() async {
    _starting();
    final outcome = await _rotating((rotation, connection, profile) async => (finished: await rotation.abandon()), running: true);
    if (outcome == null || !mounted) return;
    if (outcome.finished case final finished?) return _finished(finished);
    await _settleTrustKeys();
    if (!mounted) return;
    await _noteUnfinished(false);
    if (!mounted) return;
    setState(() => _dropped = true);
    await _load();
  }

  /// Drops a run that can't be finished from here: another account's, or one nothing can read.
  Future<void> _forget() async {
    final sure = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        scrollable: true,
        title: Text(context.t('klavidor.rotate.forget.title')),
        content: Text(context.t('klavidor.rotate.forget.body')),
        actions: [
          TextButton(onPressed: () => Navigator.of(context).pop(false), child: Text(context.t('changePw.cancel'))),
          FilledButton(
            key: const ValueKey('rotation-forget-confirm'),
            onPressed: () => Navigator.of(context).pop(true),
            child: Text(context.t('klavidor.rotate.forget.confirm')),
          ),
        ],
      ),
    );
    final host = ref.read(klavidorHostProvider);
    if (sure != true || host == null || !mounted) return;
    await ref.read(klavidorRotationsProvider).forget(host.values);
    if (mounted) await _noteUnfinished(false);
    if (mounted) await _load();
  }

  /// The items found not to open, by the plan or by the try that stopped on them.
  List<KmRotationItem> get _unopened {
    final found = <String, KmRotationItem>{
      for (final item in _plan?.unreadable ?? const <KmRotationItem>[]) item.id: item,
      if (_stopped case final stopped? when stopped.issue == KmRotationIssue.unreadableItems)
        for (final item in stopped.issueItems) item.id: item,
      if (error case final KmRotationError problem when problem.issue == KmRotationIssue.unreadableItems)
        for (final item in problem.named) item.id: item,
    };
    return [
      for (final item in found.values)
        if (!_deleted.contains(item.id)) item,
    ];
  }

  Future<void> _deleteUnreadable(KmRotationItem item) async {
    final sure = await showConfirmDialog(
      context,
      title: context.t('klavidor.rotate.unreadable.confirm.title'),
      body: Text(context.t('klavidor.rotate.unreadable.confirm.body', {'name': _itemName(context, item)})),
      confirmLabel: context.t('klavidor.rotate.unreadable.delete'),
      cancelLabel: context.t('changePw.cancel'),
    );
    final host = ref.read(klavidorHostProvider);
    final target = klavidorTargetOf(ref);
    if (!sure || !mounted || host == null || target == null) return;
    final rotations = ref.read(klavidorRotationsProvider);
    final lastSyncAt = ref.read(syncProvider).status[klavidorScope]?.lastSyncAt;
    final sync = ref.read(syncProvider.notifier);
    setState(() {
      busy = true;
      error = null;
      _deleteProblem = null;
    });
    Object? failure;
    final release = await sync.holdSync();
    try {
      final hash = _plan?.unreadableHashes[item.id];
      await rotations.deleteUnreadable(host, target, item.id, revision: item.revision, hash: hash, lastSyncAt: lastSyncAt);
      _deleted.add(item.id);
    } catch (e) {
      failure = e;
    } finally {
      release();
    }
    if (!mounted) return;
    setState(() => busy = false);
    // Read again, whatever came of it: the plan says what is still in the way
    await _load();
    if (!mounted || failure == null) return;
    setState(() {
      if (failure case KmUnreadableError(:final problem)) {
        _deleteProblem = problem;
      } else {
        error = failure;
      }
    });
  }

  /// Shows what became of a run; a failed one may have left something to finish. [started]: the run that replaces the
  /// key, which left nothing behind when it failed without keeping a journal.
  Future<void> _finished(KmRotationResult? result, {bool replaced = true, bool started = false}) async {
    if (!mounted) return;
    final kept = await _keeps();
    if (!mounted) return;
    await _settleTrustKeys();
    if (!mounted) return;
    final over = switch (result?.stage) {
      KmRotationStage.done || KmRotationStage.superseded => !(result?.finishOnThisDevice ?? false),
      null => started,
      _ => false,
    };
    await _noteUnfinished(!over || kept.pending != null || kept.spaceKeys);
    if (!mounted) return;
    setState(() {
      _progress = null;
      _pending = kept.pending;
      _spaceKeys = kept.spaceKeys;
      if (result == null) {
        _failedAfterShown = _shown && kept.pending == null;
        return;
      }
      _password.clear();
      _replaced = replaced || result.kitPieces != null || result.newSecretKey != null;
      _stopped = result.stage == KmRotationStage.notInstalled ? result : null;
      _result = result.stage == KmRotationStage.notInstalled ? null : result;
    });
  }

  /// Deletes the trusted phone's wrapping keys that nothing needs ([settleRotationTrustKeys]).
  Future<void> _settleTrustKeys({bool running = false}) async {
    final host = ref.read(klavidorHostProvider);
    if (host == null) return;
    final rotations = ref.read(klavidorRotationsProvider);
    final wrapper = ref.read(klavidorTrustProvider).wrapper;
    try {
      final settled = await settleRotationTrustKeys(host.values, wrapper, pending: () => rotations.pending(host.values), running: running);
      if (settled) _copy = null;
    } on Object catch (error) {
      debugPrint('Deleting the spare trust key failed: ${error.runtimeType}');
    }
  }

  KmRotationPrompts _prompts(KmConnection connection, KmProfile profile) => KmRotationPrompts(
    proof: (use) => _asPerson(() => _askProof(use, connection, profile)),
    confirmSaved: (save) => _asPerson(() => _confirmSaved(save, profile)),
    passkeyPrf: (passkey, input) => _asPerson(() => _passkeyOutput(connection, passkey, input)),
    deviceCopy: (rootKey, accountId, keyVersion) => _deviceCopy(connection, rootKey, accountId, keyVersion),
    proofRefused: (use) => _proofRefused = true,
  );

  Future<KmFreshProof?> _askProof(KmRotationProofUse use, KmConnection connection, KmProfile profile) async {
    if (!mounted) return null;
    final refused = _proofRefused;
    _proofRefused = false;
    final typed = await showAppBottomSheet<TypedProof>(
      context,
      label: context.t('klavidor.rotate.proof.title'),
      builder: (_) => _ProofStep(
        use: use,
        refused: refused,
        twoStep: profile.twoStep,
        canMail: profile.mail,
        mail: () => klavidorAccountChanges(ref, connection).mailProofCode(),
      ),
    );
    if (typed == null || !mounted) return null;
    return freshProofOf(context, ref, connection, typed);
  }

  /// The new Recovery Kit, then the new Secret Key's sheet; false as soon as the person leaves one.
  Future<bool> _confirmSaved(KmRotationToSave save, KmProfile profile) async {
    _shown = true;
    if (save.kitPieces case final pieces?) {
      if (!mounted) return false;
      final kept = await showAppBottomSheet<bool>(
        context,
        label: context.t('klavidor.rotate.kit.title'),
        isDismissible: false,
        enableDrag: false,
        builder: (_) => _KitStep(pieces: pieces),
      );
      if (kept != true) return false;
    }
    if (save.secretKey case final key?) {
      final target = klavidorTargetOf(ref);
      if (!mounted || target == null) return false;
      final sheet = KmEmergencySheetText(
        serverUrl: target.home.url,
        email: profile.email,
        formattedSecretKey: key.format(),
        createdAt: ref.read(clockProvider)(),
      );
      final kept = await showAppBottomSheet<bool>(
        context,
        label: context.t('klavidor.acct.secretKey.new.title'),
        isDismissible: false,
        enableDrag: false,
        builder: (sheetContext) => EmergencySheetStep(
          sheet: sheet,
          onDone: () => Navigator.of(sheetContext).pop(true),
          onCancel: () => Navigator.of(sheetContext).pop(false),
        ),
      );
      if (kept != true) return false;
    }
    return true;
  }

  /// The PRF output of [passkey], which the new vault key is wrapped under; null once the person skips it.
  Future<Uint8List?> _passkeyOutput(KmConnection connection, KmRotationPasskey passkey, Uint8List input) async {
    while (mounted) {
      try {
        final options = await KmTwoStepApi(connection).proofWebauthnOptions();
        if (options == null || !mounted) return null;
        // Signed for its PRF output alone: the assertion goes to no server
        final assertion = await ref.read(klavidorPrfAsserterProvider)(
          context,
          ref,
          KmPasskeyOptions(sealedChallenge: '', challenge: randomBytes(32), rpId: options.rpId, credentialIds: [passkey.credentialId]),
          input,
          connection,
        );
        if (assertion.prfOutput case final output?) return output;
      } on Object catch (error) {
        debugPrint('Using a passkey for the new vault key failed: ${error.runtimeType}');
      }
      if (!mounted || !await _tryAgain()) return null;
    }
    return null;
  }

  Future<bool> _tryAgain() async =>
      await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (context) => AlertDialog(
          scrollable: true,
          title: Text(context.t('klavidor.rotate.passkey.title')),
          content: Text(context.t('klavidor.rotate.passkey.body')),
          actions: [
            TextButton(
              key: const ValueKey('rotation-passkey-skip'),
              onPressed: () => Navigator.of(context).pop(false),
              child: Text(context.t('klavidor.rotate.passkey.skip')),
            ),
            FilledButton(onPressed: () => Navigator.of(context).pop(true), child: Text(context.t('klavidor.rotate.passkey.again'))),
          ],
        ),
      ) ??
      false;

  /// This phone's trusted copy of the new vault key; null, and the copy is dropped, when it can't be made.
  Future<({Uint8List wrappedKey, String protection})?> _deviceCopy(
    KmConnection connection,
    Uint8List rootKey,
    String accountId,
    int keyVersion,
  ) async {
    if (_copy case final made?) return made;
    final host = ref.read(klavidorHostProvider);
    try {
      final trust = ref.read(klavidorTrustProvider);
      // A key an earlier try made is in the way of another
      await _settleTrustKeys(running: true);
      final tag = kmTrustTag(ref.read(vaultControllerProvider).vault.id, accountId);
      final sealed = await trust.sealBeside(
        tag: tag,
        rootKey: rootKey,
        accountId: uuidBytes(accountId),
        deviceId: uuidBytes(connection.session.deviceId),
        keyVersion: keyVersion,
        // Asked only when two keys are here, to leave the one the server's copy names
        stored: () async => (await connection.call((token) => connection.api.keyCopy(connection.server, token)))?.wrappedKey,
      );
      if (sealed != null) {
        await host?.values.save(keyRotationTrust, {
          'made': sealed.made,
          'spare': sealed.spare,
          'keyVersion': keyVersion,
          'accountId': accountId,
        });
        _trustLeftOut = false;
        return _copy = (wrappedKey: sealed.blob, protection: trust.wrapper.protection);
      }
    } on Object catch (error) {
      debugPrint('Sealing the trusted copy of the new vault key failed: ${error.runtimeType}');
    }
    _trustLeftOut = true;
    return null;
  }

  /// "Trust this phone" again, for one the replacement went through without.
  Future<void> _trustAgain() async {
    final trusted = await run((connection, account) async {
      final host = ref.read(klavidorHostProvider);
      final target = klavidorTargetOf(ref);
      if (host == null || target == null) throw const KmError(KmProblem.sessionEnded, reason: 'signed-out');
      host.requireHome(target);
      final trust = ref.read(klavidorTrustProvider);
      final tag = kmTrustTag(ref.read(vaultControllerProvider).vault.id, account.accountId);
      // What a replacement noted about the keys says nothing of the ones this makes
      host.values.remove(keyRotationTrust);
      try {
        await connection.call(
          (token) => trust.trust(
            api: connection.api,
            server: connection.server,
            token: token,
            tag: tag,
            rootKey: account.rootKey,
            accountId: uuidBytes(account.accountId),
            deviceId: uuidBytes(connection.session.deviceId),
            keyVersion: account.keyVersion,
          ),
        );
      } on KmTrustUnavailable {
        return false;
      }
      return true;
    });
    if (trusted == null || !mounted) return;
    setState(() {
      _trustLeftOut = !trusted;
      notice = context.t(trusted ? 'klavidor.rotate.trustedAgain' : 'klavidor.trust.dead');
    });
  }

  /// The new Recovery Kit once more, for whoever shows that the vault is theirs.
  Future<void> _revealKit() async {
    if (!await ref.read(ownerCheckProvider)(context, ref, context.t('klavidor.rotate.kit.show')) || !mounted) return;
    setState(() => _showKit = true);
  }

  String _spaceName(String id) => ref.read(syncProvider).spaceNames.spaces[id] ?? shortId(id);

  String _itemNames(BuildContext context, List<KmRotationItem> items) {
    final named = [for (final item in items) ?item.name];
    final unnamed = items.length - named.length;
    return [
      ...named,
      if (unnamed > 0) context.t('klavidor.rotate.unnamed', {'count': unnamed}),
    ].join(', ');
  }

  String _itemName(BuildContext context, KmRotationItem item) {
    if (item.name case final name?) return name;
    // The account's report settings have no kind a person would know
    final kind = item.kind == 'settings' ? null : context.t('links.kind.${item.kind}');
    return context.t('klavidor.rotate.unreadable.unnamed', {'kind': kind ?? '…'});
  }

  /// The words for [issue]; with [keysIn] the new keys are already in use, which some of them have to say.
  String _issueText(BuildContext context, KmRotationIssue issue, {bool keysIn = false}) {
    // A cancel with a run kept drops nothing: the kit and Secret Key of it still count
    if (issue == KmRotationIssue.cancelled && _pending != null) return context.t('klavidor.rotate.problem.cancelledPending');
    final after = switch (issue) {
      KmRotationIssue.failed || KmRotationIssue.unreachable || KmRotationIssue.signInAgain || KmRotationIssue.accountBusy => keysIn,
      _ => false,
    };
    return context.t('klavidor.rotate.problem.${issue.name}${after ? '.keysIn' : ''}');
  }

  /// [child] as a screen reader says when it comes up: of its own accord it says errors only. Merged, as the alert keeps its
  /// words in a node of its own, and a live region that holds none says nothing.
  Widget _announced(Widget child) => MergeSemantics(child: Semantics(liveRegion: true, child: child));

  Widget _warning(String text) => _announced(AppAlert(severity: AlertSeverity.warning, child: Text(text)));

  @override
  Widget build(BuildContext context) {
    final result = _result;
    final plan = _plan;
    final profile = _profile;
    final pending = _pending;
    final stuck = pending != null && (pending.unreadable || pending.otherAccount);
    final finishing = pending == null && (plan?.previousKeys ?? false);
    final needsPassword = pending != null || finishing || _spaceKeys ? (profile?.hasPassword ?? false) : (plan?.hasPassword ?? false);
    final ready = !busy && (!needsPassword || _password.text.isNotEmpty);
    // Nothing to act on until the account was read: offline, or a server that answered with an error
    final unread = !busy && result == null && !stuck && (profile == null || (pending == null && plan == null));
    return PopScope(
      canPop: !busy,
      child: SyncSheetFrame(
        icon: const Icon(Icons.autorenew_rounded),
        title: context.t('klavidor.rotate.title'),
        actions: [
          accountClose(context, busy: busy),
          if (result != null)
            ...const <Widget>[]
          else if (stuck)
            FilledButton(
              key: const ValueKey('rotation-forget'),
              onPressed: busy ? null : () => unawaited(_forget()),
              child: Text(context.t('klavidor.rotate.forget.confirm')),
            )
          else if (unread)
            FilledButton(
              key: const ValueKey('rotation-retry'),
              onPressed: () => unawaited(_load()),
              child: Text(context.t('klavidor.rotate.retry')),
            )
          else if (pending != null) ...[
            TextButton(
              key: const ValueKey('rotation-abandon'),
              onPressed: busy ? null : () => unawaited(_abandon()),
              child: Text(context.t('klavidor.rotate.pending.abandon')),
            ),
            FilledButton(
              key: const ValueKey('rotation-resume'),
              onPressed: ready && profile != null ? () => unawaited(_resume()) : null,
              child: Text(context.t('klavidor.rotate.pending.resume')),
            ),
          ] else if (finishing)
            FilledButton(
              key: const ValueKey('rotation-spaces'),
              onPressed: ready ? () => unawaited(_resume(spaces: true)) : null,
              child: Text(context.t('klavidor.rotate.spaces.finish')),
            )
          else if (plan != null)
            FilledButton(
              key: const ValueKey('rotation-start'),
              onPressed: ready && !_serverFirst && _blocking(plan).isEmpty && (plan.older.isEmpty || _leaveOlder)
                  ? () => unawaited(_rotate())
                  : null,
              child: Text(context.t('klavidor.rotate.start')),
            ),
        ],
        children: [
          if (error case final KmRotationError problem) ...[
            AppAlert(
              severity: AlertSeverity.error,
              child: Text(_issueText(context, problem.issue, keysIn: _keysIn)),
            ),
            // The ones that don't open are listed below, each with its own button
            if (problem.named.isNotEmpty && problem.issue != KmRotationIssue.unreadableItems) SheetText(_itemNames(context, problem.named)),
          ],
          if (error is! KmRotationError) ?alert,
          if (_failedAfterShown) _warning(context.t('klavidor.rotate.notReplaced')),
          if (_dropped) _announced(AppAlert(severity: AlertSeverity.info, child: Text(context.t('klavidor.rotate.dropped')))),
          if (busy) ...[if (_progress case final progress?) _phase(context, progress), const LinearProgressIndicator()],
          if (result != null)
            ..._outcome(context, result)
          else if (stuck)
            _warning(context.t('klavidor.rotate.problem.${pending.unreadable ? 'unreadableJournal' : 'otherAccount'}'))
          else if (pending != null) ...[
            _warning(context.t('klavidor.rotate.pending.body')),
            if (_stopped case final stopped?) ...[
              if (stopped.issue case final issue?) _warning(_issueText(context, issue)),
              if (stopped.issueItems.isNotEmpty && stopped.issue != KmRotationIssue.unreadableItems)
                SheetText(_itemNames(context, stopped.issueItems)),
              _warning(context.t('klavidor.rotate.notInstalled')),
            ],
            if (needsPassword) _passwordField(context),
          ] else if (finishing) ...[
            _warning(context.t('klavidor.rotate.spaces.body')),
            if (needsPassword) _passwordField(context),
          ] else if (plan != null) ...[
            if (_spaceKeys) ...[
              _warning(context.t('klavidor.rotate.spaces.keys')),
              if (needsPassword && _blocking(plan).isNotEmpty) _passwordField(context),
              TextButton(
                key: const ValueKey('rotation-space-keys'),
                onPressed: ready ? () => unawaited(_resume(spaces: true)) : null,
                child: Text(context.t('klavidor.rotate.spaces.finish')),
              ),
            ],
            ..._planned(context, plan),
          ],
          if (_deleteProblem case final problem?) _warning(context.t('klavidor.rotate.unreadable.problem.${problem.name}')),
          if (result == null && !stuck)
            for (final item in _unopened)
              Wrap(
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                spacing: 8,
                children: [
                  Text(_itemName(context, item)),
                  TextButton(
                    key: ValueKey('rotation-delete-${item.id}'),
                    onPressed: busy ? null : () => unawaited(_deleteUnreadable(item)),
                    child: Text(context.t('klavidor.rotate.unreadable.delete')),
                  ),
                ],
              ),
        ],
      ),
    );
  }

  /// What still stops a replacement, once the person agreed to drop the versions waiting to be merged.
  List<KmRotationBlocker> _blocking(KmRotationPlan plan) => [
    for (final blocker in plan.blockers)
      if (!_dropConflicts || blocker.issue != KmRotationIssue.unsyncedVersions) blocker,
  ];

  Widget _passwordField(BuildContext context) => accountField(
    context,
    controller: _password,
    label: context.t('klavidor.acct.password.current'),
    enabled: !busy,
    obscure: true,
    autofill: const [AutofillHints.password],
    fieldKey: const ValueKey('rotation-password'),
  );

  Widget _switch(String key, {required bool value, required String title, required String subtitle, ValueChanged<bool>? onChanged}) =>
      SwitchListTile.adaptive(
        key: ValueKey(key),
        contentPadding: EdgeInsets.zero,
        value: value,
        onChanged: busy ? null : onChanged,
        title: Text(title),
        subtitle: Text(subtitle),
      );

  List<Widget> _planned(BuildContext context, KmRotationPlan plan) {
    final makesKey = plan.canNewSecretKey && (_copied || _newSecretKey);
    // A passkey opens the new key only beside a Secret Key, on a server that takes such a copy. With a copy that may be
    // out, an account with no password gets a new one, which no switch offers
    final keepsPasskeys = plan.canWrapPasskeys && (plan.secretKeyVersion == 2 || makesKey || (_copied && !plan.hasPassword));
    final someone = _switch(
      'rotation-someone',
      value: _copied,
      onChanged: widget.newSecretKeyRequired || _owed ? null : (on) => setState(() => _mayBeCopied = on),
      title: context.t('klavidor.rotate.someone'),
      subtitle: context.t('klavidor.rotate.someoneHint'),
    );
    // Nothing of the run is promised then; a switch the person set can be set back
    if (_serverFirst) return [_warning(context.t('klavidor.rotate.problem.unsupportedServer')), someone];
    return [
      SheetText(context.t('klavidor.rotate.body')),
      SheetText(context.t('klavidor.rotate.others')),
      for (final blocker in _blocking(plan)) ...[
        _warning(context.t('klavidor.rotate.problem.${blocker.issue.name}')),
        if (blocker.space case final space?) SheetText(_spaceName(space)),
      ],
      if (plan.held.isNotEmpty) SheetText(_itemNames(context, plan.held)),
      if (plan.conflicts > 0)
        _switch(
          'rotation-drop-conflicts',
          value: _dropConflicts,
          onChanged: (on) => setState(() => _dropConflicts = on),
          title: context.t('klavidor.rotate.dropConflicts'),
          subtitle: context.t('klavidor.rotate.dropConflictsHint', {'count': plan.conflicts}),
        ),
      if (_blocking(plan).isEmpty) ...[
        if (plan.spaces > 0) SheetText(context.t('klavidor.rotate.spaces.move')),
        if (plan.reconfirmSpaces.isNotEmpty)
          _warning(context.t('klavidor.rotate.reconfirm', {'spaces': plan.reconfirmSpaces.map(_spaceName).join(', ')})),
        if (plan.spacesLosingKeys.isNotEmpty)
          _warning(context.t('klavidor.rotate.losingKeys.after', {'spaces': plan.spacesLosingKeys.map(_spaceName).join(', ')})),
        if (plan.replicas.isNotEmpty) SheetText(context.t('klavidor.rotate.copies', {'servers': plan.replicas.join(', ')})),
        someone,
        if (plan.spaces > 0 && !_copied) SheetText(context.t('klavidor.rotate.spaces.keysStay')),
        if (plan.canNewSecretKey)
          _switch(
            'rotation-new-secret-key',
            value: makesKey,
            onChanged: _copied ? null : (on) => setState(() => _newSecretKey = on),
            title: context.t('klavidor.rotate.secretKey.make'),
            subtitle: context.t(makesKey ? 'klavidor.rotate.secretKey.makeHint' : 'klavidor.rotate.secretKey.keepHint'),
          ),
        _switch(
          'rotation-kit',
          // With no password, the kit is what is left if the passkeys are lost
          value: _makeKit || !plan.hasPassword,
          onChanged: !plan.hasPassword ? null : (on) => setState(() => _makeKit = on),
          title: context.t('klavidor.rotate.kit.make'),
          subtitle: context.t(plan.hasKit ? 'klavidor.rotate.kit.replaces' : 'klavidor.rotate.kit.none'),
        ),
        if (plan.passkeys.isNotEmpty)
          SheetText(
            context.t(
              keepsPasskeys
                  ? 'klavidor.rotate.passkeys'
                  : plan.canWrapPasskeys
                  ? 'klavidor.rotate.passkeysLost'
                  : 'klavidor.rotate.passkeysGone',
              {'count': plan.passkeys.length},
            ),
          ),
        if (plan.asContact > 0) SheetText(context.t('klavidor.rotate.asContact', {'count': plan.asContact})),
        if (plan.contacts.isNotEmpty) SheetText(context.t('klavidor.rotate.contacts')),
        for (final contact in plan.contacts) ..._contact(context, contact),
        if (plan.older.isNotEmpty) ...[
          _warning(context.t('klavidor.rotate.older', {'count': plan.older.length})),
          SheetText(_itemNames(context, plan.older)),
          _switch(
            'rotation-leave-older',
            value: _leaveOlder,
            onChanged: (on) => setState(() => _leaveOlder = on),
            title: context.t('klavidor.rotate.leaveOlder'),
            subtitle: context.t('klavidor.rotate.leaveOlderHint'),
          ),
        ],
        if (plan.hasPassword) _passwordField(context),
      ],
    ];
  }

  List<Widget> _contact(BuildContext context, KmRotationContact contact) {
    final digits = contact.fingerprint;
    final bundle = contact.bundle;
    return [
      Text(
        contact.email.isEmpty ? context.t('klavidor.acct.emergency.unknownAddress') : contact.email,
        style: AppType.body1.copyWith(color: context.palette.text, fontWeight: FontWeight.w600),
      ),
      if (digits == null || bundle == null)
        _warning(context.t('klavidor.rotate.contactUnchecked'))
      else
        KeyedSubtree(
          key: ValueKey('rotation-plan-$_loads-${contact.grantId}'),
          child: FingerprintCheckFields(
            key: ValueKey('rotation-contact-${contact.grantId}'),
            digits: digits,
            enabled: !busy,
            onChecked: (compared) => setState(() {
              // The very bundle whose fingerprint was compared, and no later read of it
              if (compared == digits) {
                _kept[contact.grantId] = bundle;
              } else {
                _kept.remove(contact.grantId);
              }
            }),
          ),
        ),
    ];
  }

  /// What the run is at, with how far it got. A screen reader is told the phase as it begins, not each count.
  Widget _phase(BuildContext context, KmRotationProgress progress) {
    final phase = progress.phase.name;
    final counted = switch (progress.phase) {
      KmRotationPhase.items || KmRotationPhase.sends || KmRotationPhase.passkeys || KmRotationPhase.spaces => true,
      KmRotationPhase.plan || KmRotationPhase.install || KmRotationPhase.done => false,
    };
    return Semantics(
      container: true,
      liveRegion: true,
      label: context.t(counted ? 'klavidor.rotate.phaseName.$phase' : 'klavidor.rotate.phase.$phase'),
      excludeSemantics: true,
      child: SheetText(context.t('klavidor.rotate.phase.$phase', {'done': progress.done, 'total': progress.total})),
    );
  }

  List<Widget> _outcome(BuildContext context, KmRotationResult result) {
    final inPlace = result.stage == KmRotationStage.done || result.stage == KmRotationStage.spacesPending;
    final issue = result.issue;
    final unkept = issue == KmRotationIssue.notStored;
    return [
      switch (result.stage) {
        KmRotationStage.done => _announced(AppAlert(severity: AlertSeverity.success, child: Text(context.t('klavidor.rotate.done')))),
        // "On any device" only where another one knows what is left
        KmRotationStage.spacesPending => _warning(
          context.t(result.finishOnThisDevice ? 'klavidor.rotate.spaces.pendingHere' : 'klavidor.rotate.spaces.pending'),
        ),
        KmRotationStage.signInNeeded => _warning(context.t('klavidor.rotate.signInNeeded')),
        // Only where the server surely never took this try's keys is anything of it to destroy
        KmRotationStage.superseded => _announced(
          AppAlert(
            severity: result.mayHaveBeenInstalled ? AlertSeverity.warning : AlertSeverity.info,
            child: Text(context.t(result.mayHaveBeenInstalled ? 'klavidor.rotate.superseded.keep' : 'klavidor.rotate.superseded')),
          ),
        ),
        KmRotationStage.notInstalled => _warning(context.t('klavidor.rotate.notInstalled')),
      },
      if (issue != null && issue != KmRotationIssue.spacesPending) _warning(_issueText(context, issue, keysIn: inPlace)),
      if (result.issueItems.isNotEmpty) SheetText(_itemNames(context, result.issueItems)),
      // Which kit and Secret Key count from here on, and which to destroy
      if (inPlace && !_replaced) SheetText(context.t('klavidor.rotate.valid.unchanged')),
      if (inPlace && _replaced) ...[
        _warning(context.t(result.kitPieces != null ? 'klavidor.rotate.valid.kit' : 'klavidor.rotate.valid.noKit')),
        if (result.newSecretKey != null)
          _warning(context.t('klavidor.rotate.valid.secretKey'))
        else if (_profile?.secretKeyVersion == 2)
          SheetText(context.t('klavidor.rotate.valid.secretKeyKept')),
      ],
      if (inPlace && _trustLeftOut) ...[
        _warning(context.t('klavidor.rotate.trustLost')),
        TextButton(
          key: const ValueKey('rotation-trust'),
          onPressed: busy ? null : () => unawaited(_trustAgain()),
          child: Text(context.t('klavidor.rotate.trustAgain')),
        ),
      ],
      if (result.leftBehind.isNotEmpty)
        _warning(context.t('klavidor.rotate.leftBehind', {'items': _itemNames(context, result.leftBehind)})),
      if (result.finishOnThisDevice) _warning(context.t('klavidor.rotate.spaces.thisPhone')),
      for (final (:space, :reason, :items) in result.spaceIssues)
        SheetText(context.t('klavidor.rotate.space.${reason.name}', {'space': _spaceName(space), 'count': items.length})),
      if (result.spacesLosingKeys.isNotEmpty)
        _warning(context.t('klavidor.rotate.losingKeys', {'spaces': result.spacesLosingKeys.map(_spaceName).join(', ')})),
      if (result.spacesToAsk.isNotEmpty)
        _warning(context.t('klavidor.rotate.spacesToAsk', {'spaces': result.spacesToAsk.map(_spaceName).join(', ')})),
      if (result.reconfirmSpaces.isNotEmpty)
        _warning(context.t('klavidor.rotate.reconfirm', {'spaces': result.reconfirmSpaces.map(_spaceName).join(', ')})),
      if (result.replicasPending.isNotEmpty)
        _warning(context.t('klavidor.rotate.replicas', {'servers': result.replicasPending.join(', ')})),
      if (result.replicasKeepingOldCopies.isNotEmpty)
        _warning(context.t('klavidor.rotate.replicasOutdated', {'servers': result.replicasKeepingOldCopies.join(', ')})),
      if (result.fingerprint case final fingerprint?) ...[
        SheetText(context.t('klavidor.rotate.fingerprint')),
        Text(fingerprint, style: AppType.mono(fontSize: 15, color: context.palette.text)),
      ],
      if (result.newSecretKey != null && !unkept) SheetText(context.t('klavidor.rotate.newSecretKey')),
      if (result.droppedPasskeys.isNotEmpty)
        _warning(
          context.t(_safe == false ? 'klavidor.rotate.droppedPasskeys.oldServer' : 'klavidor.rotate.droppedPasskeys', {
            'count': result.droppedPasskeys.length,
          }),
        ),
      if (result.droppedContacts > 0) SheetText(context.t('klavidor.rotate.droppedContacts', {'count': result.droppedContacts})),
      if (result.droppedRecovery > 0) SheetText(context.t('klavidor.rotate.droppedRecovery', {'count': result.droppedRecovery})),
      if (result.kitPieces case final pieces?) ...[
        if (_showKit)
          _Pieces(pieces: pieces)
        else
          TextButton(
            key: const ValueKey('rotation-kit-show'),
            onPressed: () => unawaited(_revealKit()),
            child: Text(context.t('klavidor.rotate.kit.show')),
          ),
      ],
    ];
  }
}

/// The proof of a change for an account with a second step, or with no password: a code, or a passkey or security key.
class _ProofStep extends StatefulWidget {
  const _ProofStep({required this.use, required this.refused, required this.twoStep, required this.canMail, required this.mail});

  /// What the proof is for. The change asks for two, and without a word on it the second looks like a refusal of the first.
  final KmRotationProofUse use;

  /// The server didn't take what was given just before.
  final bool refused;
  final bool twoStep;
  final bool canMail;
  final Future<void> Function() mail;

  @override
  State<_ProofStep> createState() => _ProofStepState();
}

class _ProofStepState extends State<_ProofStep> {
  final _code = TextEditingController();
  final _unused = TextEditingController();
  late var _mode = widget.twoStep ? ProofMode.code : ProofMode.passkey;
  var _sent = false;
  var _failed = false;

  @override
  void initState() {
    super.initState();
    _code.addListener(() => setState(() {}));
  }

  @override
  void dispose() {
    _code.dispose();
    _unused.dispose();
    super.dispose();
  }

  Future<void> _send() async {
    try {
      await widget.mail();
      if (mounted) setState(() => _sent = true);
    } on Object {
      if (mounted) setState(() => _failed = true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final passkey = _mode == ProofMode.passkey;
    return SyncSheetFrame(
      icon: const Icon(Icons.verified_user_outlined),
      title: context.t('klavidor.rotate.proof.title'),
      actions: [
        TextButton(onPressed: () => Navigator.of(context).pop(), child: Text(context.t('changePw.cancel'))),
        FilledButton(
          key: const ValueKey('rotation-proof'),
          onPressed: passkey || _code.text.trim().isNotEmpty
              ? () => Navigator.of(context).pop(TypedProof(code: passkey ? '' : _code.text, passkey: passkey))
              : null,
          child: Text(context.t('klavidor.continue')),
        ),
      ],
      children: [
        SheetText(
          context.t(switch (widget.use) {
            KmRotationProofUse.install => 'klavidor.rotate.proof.install',
            KmRotationProofUse.previousKeys => 'klavidor.rotate.proof.previousKeys',
          }),
        ),
        if (widget.refused) AppAlert(severity: AlertSeverity.error, child: Text(context.t('klavidor.rotate.problem.proofRefused'))),
        if (_failed) AppAlert(severity: AlertSeverity.error, child: Text(context.t('klavidor.rotate.proof.mailFailed'))),
        FreshProofFields(
          code: _code,
          password: _unused,
          mode: _mode,
          onMode: (mode) => setState(() => _mode = mode),
          passwordAllowed: false,
          passkeyAllowed: true,
          enabled: true,
          onSend: () => unawaited(_send()),
          sent: _sent,
          canSend: widget.canMail,
        ),
      ],
    );
  }
}

/// The new Recovery Kit's pieces, numbered.
class _Pieces extends StatelessWidget {
  const _Pieces({required this.pieces, this.onSave});

  final List<String> pieces;

  /// Saves the piece at an index as a file of its own.
  final void Function(int index)? onSave;

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        for (final (index, piece) in pieces.indexed) ...[
          Text(
            context.t('klavidor.rotate.kit.piece', {'number': index + 1, 'count': pieces.length}),
            style: AppType.body2.copyWith(color: p.textSecondary),
          ),
          SecretSelection(
            child: SelectableText(
              piece,
              style: AppType.mono(fontSize: 14, color: p.text),
              contextMenuBuilder: secretTextMenu,
            ),
          ),
          if (onSave case final save?)
            FilledButton.tonalIcon(
              key: ValueKey('rotation-kit-save-$index'),
              onPressed: () => save(index),
              icon: const Icon(Icons.save_alt_rounded, size: 18),
              label: Text(context.t('klavidor.rotate.kit.save', {'number': index + 1})),
            ),
        ],
      ],
    );
  }
}

/// The new Recovery Kit, before anything changes: saved, and the end of one piece typed back.
class _KitStep extends ConsumerStatefulWidget {
  const _KitStep({required this.pieces});

  final List<String> pieces;

  @override
  ConsumerState<_KitStep> createState() => _KitStepState();
}

class _KitStepState extends ConsumerState<_KitStep> {
  final _typed = TextEditingController();
  late final _asked = Random.secure().nextInt(widget.pieces.length);
  String? _notice;

  @override
  void initState() {
    super.initState();
    _typed.addListener(() => setState(() {}));
  }

  @override
  void dispose() {
    _typed.dispose();
    super.dispose();
  }

  bool get _matches => _typed.text.trim().toUpperCase() == widget.pieces[_asked].split('-').last.toUpperCase();

  /// One file for each piece: a file holding them all would open the vault on its own.
  Future<void> _save(int index) async {
    final bytes = Uint8List.fromList(utf8.encode('${widget.pieces[index]}\n'));
    try {
      final name = 'klavidor-recovery-kit-${index + 1}.txt';
      final result = await ref.read(fileServiceProvider).saveFile(name, bytes, mimeType: 'text/plain');
      if (mounted && result is! SaveCancelled) setState(() => _notice = context.t('klavidor.rotate.kit.saved'));
    } on Object catch (error) {
      debugPrint('Saving the Recovery Kit failed: ${error.runtimeType}');
      if (mounted) setState(() => _notice = context.t('klavidor.rotate.kit.saveFailed'));
    }
  }

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: false,
    child: SyncSheetFrame(
      icon: const Icon(Icons.health_and_safety_outlined),
      title: context.t('klavidor.rotate.kit.title'),
      actions: [
        TextButton(
          key: const ValueKey('rotation-kit-cancel'),
          onPressed: () => Navigator.of(context).pop(false),
          child: Text(context.t('changePw.cancel')),
        ),
        FilledButton(
          key: const ValueKey('rotation-kit-done'),
          onPressed: _matches ? () => Navigator.of(context).pop(true) : null,
          child: Text(context.t('klavidor.continue')),
        ),
      ],
      children: [
        SheetText(context.t('klavidor.rotate.kit.body')),
        if (_notice case final notice?) AppAlert(severity: AlertSeverity.info, child: Text(notice)),
        _Pieces(pieces: widget.pieces, onSave: (index) => unawaited(_save(index))),
        accountField(
          context,
          controller: _typed,
          label: context.t('klavidor.rotate.kit.type', {'number': _asked + 1}),
          fieldKey: const ValueKey('rotation-kit-typed'),
        ),
      ],
    ),
  );
}
