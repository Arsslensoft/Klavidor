import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/providers.dart';
import '../core/storage/key_value_store.dart';
import '../vault/vault_controller.dart';

/// Persistent list of vault IDs whose Call Verify copy removal is pending or
/// previously failed, retried on startup even while the vault is locked.
/// The `::` keeps the key out of any vault's own keys.
const keyPendingCallVerifyRemovals = 'backmycodes_callverify::pending_removals';

/// Maximum age of an incoming Call Verify widget / Control Center / URL launch
/// request before it expires so stale external triggers never pop up on a later unlock.
const callVerifyLaunchTtl = Duration(seconds: 60);

/// Returns vault IDs awaiting Call Verify copy removal.
Set<String> pendingCallVerifyRemovals(KeyValueStore store) {
  final raw = store.getItem(keyPendingCallVerifyRemovals);
  if (raw == null || raw.isEmpty) return const {};
  try {
    final decoded = jsonDecode(raw);
    if (decoded is! List) return const {};
    return {
      for (final item in decoded)
        if (item is String && item.isNotEmpty) item,
    };
  } on FormatException {
    return const {};
  }
}

void _savePendingRemovals(KeyValueStore store, Set<String> ids) {
  if (ids.isEmpty) {
    store.removeItem(keyPendingCallVerifyRemovals);
  } else {
    store.setItem(keyPendingCallVerifyRemovals, jsonEncode(ids.toList()..sort()));
  }
}

/// Persists [vaultId] as requiring Call Verify removal until native deletion succeeds.
void markCallVerifyRemoval(KeyValueStore store, String vaultId) {
  if (vaultId.isEmpty) return;
  final ids = {...pendingCallVerifyRemovals(store), vaultId};
  _savePendingRemovals(store, ids);
}

/// Clears [vaultId] from the pending Call Verify removal list.
void clearCallVerifyRemoval(KeyValueStore store, String vaultId) {
  final current = pendingCallVerifyRemovals(store);
  if (!current.contains(vaultId)) return;
  _savePendingRemovals(store, {...current}..remove(vaultId));
}

/// Marks [vaultId] for removal first so a crash, lock, or transient native
/// failure leaves a retry marker on disk, then invokes `removeVault`. Returns
/// true when native removal succeeds.
Future<bool> removeCallVerifyVaultReliably(
  CallVerifyPlatform platform,
  KeyValueStore store,
  String vaultId, {
  void Function()? onDone,
}) async {
  markCallVerifyRemoval(store, vaultId);
  try {
    await platform.removeVault(vaultId);
    clearCallVerifyRemoval(store, vaultId);
  } catch (_) {
    return false;
  }
  onDone?.call();
  return true;
}

/// Native status of Call Verify widget support on this device.
class CallVerifyStatus {
  const CallVerifyStatus({
    required this.supported,
    required this.biometrics,
    required this.deviceCredential,
    this.activeVaultId,
    this.instantReveal = false,
  });

  /// True on iOS 18+ and Android 7.0+ builds that include the native bridge.
  final bool supported;

  /// Strong biometrics are enrolled on this phone.
  final bool biometrics;

  /// A device PIN, pattern or passcode is set on this phone (allowing widget
  /// reveal on phones without strong biometrics, such as older devices).
  final bool deviceCredential;

  /// The single vault currently published to the phone's widgets, or null.
  final String? activeVaultId;

  /// Whether the active copy allows in-place reveal while the phone is unlocked.
  final bool instantReveal;

  /// True when the phone can protect a biometric or device-credential reveal sheet.
  bool get hasDeviceLock => biometrics || deviceCredential;

  static const unsupported = CallVerifyStatus(supported: false, biometrics: false, deviceCredential: false);

  factory CallVerifyStatus.fromMap(Map<Object?, Object?> map) => CallVerifyStatus(
    supported: map['supported'] == true,
    biometrics: map['biometrics'] == true,
    deviceCredential: map['deviceCredential'] == true,
    activeVaultId: map['activeVaultId'] is String && (map['activeVaultId'] as String).isNotEmpty ? map['activeVaultId'] as String : null,
    instantReveal: map['instantReveal'] == true,
  );

  @override
  bool operator ==(Object other) =>
      other is CallVerifyStatus &&
      other.supported == supported &&
      other.biometrics == biometrics &&
      other.deviceCredential == deviceCredential &&
      other.activeVaultId == activeVaultId &&
      other.instantReveal == instantReveal;

  @override
  int get hashCode => Object.hash(supported, biometrics, deviceCredential, activeVaultId, instantReveal);
}

/// Bridge to the native Android AppWidget / Quick Settings tile and iOS
/// WidgetKit / Control Center / Lock Screen widget store.
abstract interface class CallVerifyPlatform {
  Future<CallVerifyStatus> status();

  /// Tells the widgets, the tile and their native screens the language chosen
  /// in the app, a code such as `fr`. They are drawn outside Flutter and would
  /// otherwise follow the phone's. Not a secret, and needs no unlocked vault.
  Future<void> setLanguage(String code);

  /// Seals [copyJson] under a dedicated hardware-backed key (separate from the
  /// vault key and autofill key), stores the non-secret [indexJson], and
  /// reloads all active widgets. Replaces any previous vault's copy so only
  /// one non-hidden vault is published at a time.
  Future<bool> write({
    required String vaultId,
    required String vaultName,
    required String copyJson,
    required String indexJson,
    required bool instantReveal,
  });

  /// Removes the copy if it belongs to [vaultId], and reloads widgets if
  /// anything was removed. Throws on native deletion failure so callers keep
  /// their retry markers.
  Future<void> removeVault(String vaultId);

  /// Removes all Call Verify copies and hardware keys, and reloads widgets.
  /// Throws on native deletion failure so callers keep their retry markers.
  Future<void> removeAll();

  /// Safe Code id requested by a widget / Control Center / Quick Settings tap
  /// that launched the app, once; null if none.
  Future<String?> initialLaunchCodeId();

  /// Stream of Safe Code ids requested while the app is already running.
  Stream<String> get incomingLaunchCodeIds;
}

class ChannelCallVerifyPlatform implements CallVerifyPlatform {
  ChannelCallVerifyPlatform() {
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'openSafeCode' && call.arguments is String) {
        final id = (call.arguments as String).trim();
        if (id.isNotEmpty) _incoming.add(id);
      }
    });
  }

  static const _channel = MethodChannel('com.klavidor.app/call_verify');
  final _incoming = StreamController<String>.broadcast();

  @override
  Future<CallVerifyStatus> status() async {
    try {
      final raw = await _channel.invokeMapMethod<Object?, Object?>('status');
      return raw == null ? CallVerifyStatus.unsupported : CallVerifyStatus.fromMap(raw);
    } on MissingPluginException {
      return CallVerifyStatus.unsupported;
    } on PlatformException {
      return CallVerifyStatus.unsupported;
    }
  }

  @override
  Future<void> setLanguage(String code) async {
    try {
      await _channel.invokeMethod<void>('setLanguage', {'language': code});
    } on MissingPluginException {
      return;
    } on PlatformException {
      return;
    }
  }

  @override
  Future<bool> write({
    required String vaultId,
    required String vaultName,
    required String copyJson,
    required String indexJson,
    required bool instantReveal,
  }) async {
    try {
      final ok = await _channel.invokeMethod<bool>('write', {
        'vaultId': vaultId,
        'vaultName': vaultName,
        'copy': copyJson,
        'index': indexJson,
        'instantReveal': instantReveal,
      });
      return ok == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<void> removeVault(String vaultId) async {
    try {
      await _channel.invokeMethod<void>('removeVault', {'vaultId': vaultId});
    } on MissingPluginException {
      return;
    }
  }

  @override
  Future<void> removeAll() async {
    try {
      await _channel.invokeMethod<void>('removeAll');
    } on MissingPluginException {
      return;
    }
  }

  @override
  Future<String?> initialLaunchCodeId() async {
    try {
      final raw = await _channel.invokeMethod<String>('initialLaunchCodeId');
      final trimmed = raw?.trim();
      return trimmed == null || trimmed.isEmpty ? null : trimmed;
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  @override
  Stream<String> get incomingLaunchCodeIds => _incoming.stream;
}

final callVerifyPlatformProvider = Provider<CallVerifyPlatform>((ref) => ChannelCallVerifyPlatform());

/// Incremented after `CallVerifyHost` completes a native write or removal so
/// settings screens re-read native status after the async write settles.
class CallVerifySyncRevision extends Notifier<int> {
  @override
  int build() => 0;

  void bump() {
    if (ref.mounted) state = state + 1;
  }
}

final callVerifySyncRevisionProvider = NotifierProvider<CallVerifySyncRevision, int>(CallVerifySyncRevision.new);

/// Pending Safe Code id requested from a widget or Control Center control,
/// bounded by [callVerifyLaunchTtl] so stale triggers never fire on a later unlock.
class PendingCallVerifyCode extends Notifier<String?> {
  DateTime? _receivedAt;

  @override
  String? build() {
    final platform = ref.watch(callVerifyPlatformProvider);
    final sub = platform.incomingLaunchCodeIds.listen(_receive);
    ref.onDispose(sub.cancel);
    // Clear any unconsumed launch target when an open vault locks.
    ref.listen(vaultControllerProvider.select((s) => s.isUnlocked), (was, now) {
      if (was == true && !now) {
        _receivedAt = null;
        state = null;
      }
    });
    unawaited(
      platform.initialLaunchCodeId().then((id) {
        if (id != null && ref.mounted) _receive(id);
      }),
    );
    return null;
  }

  void _receive(String id) {
    _receivedAt = ref.read(clockProvider)();
    state = id;
  }

  String? take() {
    final id = state;
    final at = _receivedAt;
    state = null;
    _receivedAt = null;
    if (id == null || at == null) return null;
    final age = ref.read(clockProvider)().difference(at);
    if (age.isNegative || age > callVerifyLaunchTtl) return null;
    return id;
  }
}

final pendingCallVerifyCodeProvider = NotifierProvider<PendingCallVerifyCode, String?>(PendingCallVerifyCode.new);
