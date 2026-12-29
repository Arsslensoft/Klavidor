import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart' as hash;
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/providers.dart';
import '../features/export/space_export.dart';
import '../features/safe_codes/call_verify_copy.dart';
import '../features/settings/prefs.dart';
import '../features/spaces/hidden_passwords.dart';
import '../i18n/messages.dart';
import '../models/safe_code.dart';
import '../platform/call_verify.dart';
import '../vault/vault_controller.dart';

/// How long after a failed widget write it is tried again.
const callVerifyRetryDelay = Duration(seconds: 5);

/// Keeps the phone's isolated Call Verify widget copy (`call_verify.copy`) in
/// step with the active non-hidden vault's eligible Safe Codes and settings.
///
/// Mounted at the root app scope (above [ShellRoute]) so it survives vault lock:
/// - Always drains persistent pending removal markers ([keyPendingCallVerifyRemovals])
///   even while locked or on cold start.
/// - Passes the app's language on as it changes, locked or not.
/// - Writes only while a non-hidden vault is unlocked and opted in (`prefs.callVerify`).
/// - Strictly excludes hidden vaults and Safe Codes in Shared Spaces whose
///   policy forbids export, hides secrets, or is unverified (fail-closed).
/// - Short-circuits via [_madeOf] so unrelated vault/pref edits never rebuild.
/// - Re-verifies session & vault identity after every `await` and clears cached
///   digests on lock so no secret-derived state lingers.
/// - Tries a failed write once more after [callVerifyRetryDelay].
class CallVerifyHost extends ConsumerStatefulWidget {
  const CallVerifyHost({super.key, required this.child});

  final Widget child;

  @override
  ConsumerState<CallVerifyHost> createState() => _CallVerifyHostState();
}

class _CallVerifyHostState extends ConsumerState<CallVerifyHost> {
  String? _lastDigest;
  List<Object?>? _madeOf;
  Future<void> _queue = Future.value();
  var _waiting = false;
  Timer? _retry;

  /// The write that already has had its retry, so one that keeps failing is not tried for ever.
  String? _retried;

  @override
  void initState() {
    super.initState();
    ref.listenManual(vaultControllerProvider, (_, _) => _schedule(), fireImmediately: true);
    ref.listenManual(prefsProvider, (_, _) => _schedule());
    ref.listenManual(hiddenPasswordsProvider, (_, _) => _schedule());
    ref.listenManual(spaceExportRuleProvider, (_, _) => _schedule());
    ref.listenManual(localeProvider, (_, locale) {
      unawaited(ref.read(callVerifyPlatformProvider).setLanguage(locale.name));
    }, fireImmediately: true);
  }

  @override
  void dispose() {
    _retry?.cancel();
    super.dispose();
  }

  void _schedule() {
    if (_waiting) return;
    _waiting = true;
    _queue = _queue
        .then((_) {
          _waiting = false;
          return _sync();
        })
        .catchError((Object _) {});
  }

  bool _sameInputs(List<Object?> next) {
    final prev = _madeOf;
    if (prev == null || prev.length != next.length) return false;
    for (var i = 0; i < prev.length; i++) {
      if (!identical(prev[i], next[i]) && prev[i] != next[i]) return false;
    }
    return true;
  }

  Future<void> _drainPendingRemovals() async {
    if (!mounted) return;
    final store = ref.read(keyValueStoreProvider);
    final pending = pendingCallVerifyRemovals(store);
    if (pending.isEmpty) return;
    final platform = ref.read(callVerifyPlatformProvider);
    for (final vaultId in pending) {
      if (!mounted) return;
      await removeCallVerifyVaultReliably(
        platform,
        store,
        vaultId,
        onDone: () {
          if (mounted) ref.read(callVerifySyncRevisionProvider.notifier).bump();
        },
      );
    }
  }

  Future<void> _sync() async {
    if (!mounted) return;
    await _drainPendingRemovals();
    if (!mounted) return;

    final state = ref.read(vaultControllerProvider);
    final session = state.session;
    if (session == null) {
      // Clear cached state on lock so nothing lingers in memory.
      _lastDigest = null;
      _madeOf = null;
      _retry?.cancel();
      _retried = null;
      return;
    }
    final prefs = ref.read(prefsProvider);
    final vault = state.vault;
    final hidden = ref.read(hiddenPasswordsProvider);
    final exportRule = ref.read(spaceExportRuleProvider);

    final inputs = <Object?>[
      vault.id,
      vault.name,
      vault.hidden,
      state.allSafeCodes,
      prefs.callVerify,
      prefs.callVerifyInstant,
      hidden,
      exportRule.blocked,
      exportRule.known,
    ];
    if (_sameInputs(inputs)) return;

    final platform = ref.read(callVerifyPlatformProvider);
    final store = ref.read(keyValueStoreProvider);

    // Hidden vaults never publish to the widget; disabling removes this vault's copy reliably.
    if (vault.hidden || !prefs.callVerify) {
      final offDigest = 'off:${vault.id}';
      if (_lastDigest == offDigest) {
        _madeOf = inputs;
        return;
      }
      final removed = await removeCallVerifyVaultReliably(
        platform,
        store,
        vault.id,
        onDone: () {
          if (mounted) ref.read(callVerifySyncRevisionProvider.notifier).bump();
        },
      );
      if (!mounted) return;
      final nowState = ref.read(vaultControllerProvider);
      if (!identical(nowState.session, session) || nowState.vault.id != vault.id) return;
      if (removed) {
        _lastDigest = offDigest;
        _madeOf = inputs;
      }
      return;
    }

    // Fail-closed: never export Safe Codes from spaces with noExport, unknown policy, or hidden secrets.
    final eligible = <SafeCode>[
      for (final code in state.safeCodes)
        if (!hidden.hides(code) && !exportRule.forbids(code.spaceId) && !exportRule.unknown(code.spaceId)) code,
    ];

    final vaultName = vault.name ?? '';
    final built = buildCallVerifyCopy(vaultId: vault.id, vaultName: vaultName, safeCodes: eligible, instantReveal: prefs.callVerifyInstant);
    // Hash only — never pin plaintext secrets in Dart heap memory.
    final digest = hash.sha256.convert(utf8.encode('on:${vault.id}:${prefs.callVerifyInstant}:${built.copyJson}')).toString();
    if (_lastDigest == digest) {
      _madeOf = inputs;
      return;
    }
    // Clear any stale removal marker for this vault since it is explicitly opted in now.
    clearCallVerifyRemoval(store, vault.id);
    final written = await platform.write(
      vaultId: vault.id,
      vaultName: vaultName,
      copyJson: built.copyJson,
      indexJson: built.indexJson,
      instantReveal: prefs.callVerifyInstant,
    );
    if (!mounted) return;
    final nowState = ref.read(vaultControllerProvider);
    if (!identical(nowState.session, session) || nowState.vault.id != vault.id) return;
    if (written) {
      _retry?.cancel();
      _retried = null;
      _lastDigest = digest;
      _madeOf = inputs;
      ref.read(callVerifySyncRevisionProvider.notifier).bump();
    } else if (_retried != digest) {
      _retried = digest;
      _retry?.cancel();
      _retry = Timer(callVerifyRetryDelay, _schedule);
    }
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
