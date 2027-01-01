/// Cryptographic approver service, hardware-backed split key management,
/// `/kem/v1/agents/*` HTTP client, durable replay protection, and Riverpod controller
/// for Klavidor Agent Access (`docs/agent-access.md` v2).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;
import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter/widgets.dart' show AppLifecycleListener, WidgetsBinding;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:http/http.dart' as http;
import 'package:klavidor_core/core/network/answers.dart' show AnswerTooLarge, readAnswer;
import 'package:klavidor_core/crypto/account/agent1.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/aes_gcm.dart';
import 'package:klavidor_core/crypto/bytes.dart' show concatBytes, constantTimeEquals, randomBytes;
import 'package:klavidor_core/features/accounts/otp.dart' show codeAt;
import 'package:klavidor_core/features/sync/klavidor/km_api.dart' show KmProofs, kmPathSegment;
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart' show jwkThumbprint;
import 'package:klavidor_core/features/sync/klavidor/km_session.dart' show KmSession, keyKlavidorSession;
import 'package:uuid/uuid.dart';

import '../../core/providers.dart' show clockProvider, keyValueStoreProvider;
import '../../core/storage/key_value_store.dart';
import '../../platform/device_keys.dart';
import '../../platform/owner_biometrics.dart';
import '../../vault/vault_controller.dart';
import '../../vault/vault_providers.dart' show vaultRegistryProvider, vaultStoreProvider;
import '../../vault/vault_registry.dart';
import '../../vault/vault_store.dart';
import '../sync/klavidor_host_factory.dart' show kmProofsFor;
import '../sync/sync_store.dart' show klavidorClientFactoryProvider, syncProvider;
import 'agent_models.dart';

const _approverSigWorkerId = 'agent1:approver_sig';
const _leaseSigWorkerId = 'agent1:lease_sig';
const _approverKxWorkerId = 'agent1:approver_kx';
const _approverPopPrefix = 'klavidor/v1/agent-approver-device-pop';
const _uuid = Uuid();

/// Encrypted vault storage key for the phone's hardware-wrapped approver bundle.
const keyAgentApproverBundle = 'backmycodes_agent_approver_bundle';

/// Non-secret index of hardware wrapping tag names for cleanup on vault delete, one per vault ([agentHardwareTagsKey]).
const keyAgentHardwareTags = 'backmycodes_agent_hw_tags';

/// Encrypted vault storage key for durable bounded replay/nonce/receipt-chain state.
const keyAgentReplayState = 'backmycodes_agent_replay_state';

/// Encrypted vault storage key for durable Agent Access controller state per vault.
const keyAgentControllerState = 'backmycodes_agent_state';

/// Strong-biometric-only hardware wrapping key tag (`agentbio.` enforces Class 3
/// `BIOMETRIC_STRONG` + `setInvalidatedByBiometricEnrollment(true)` + per-use `CryptoObject`
/// on Android, and `.biometryCurrentSet` + `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`
/// on iOS — never passcode fallback or weak biometrics).
String agentBioWrapTag(String vaultId, String approverId) => 'agentbio.agent.$vaultId.$approverId';

/// Legacy presence-tier wrapping key tag used prior to `agentbio.` migration (cleaned up on delete).
String _legacyAgentBioWrapTag(String vaultId, String approverId) => 'trust2.agent.$vaultId.$approverId';

/// App-unlock-only hardware wrapping key tag for `lease_sig` + `approver_kx`.
String agentAppWrapTag(String vaultId, String approverId) => 'agent.app.$vaultId.$approverId';

/// Where the tags of the vault [vaultId] are listed. Not one of the vault's own keys, which a deletion removes before the
/// hardware keys: a deletion the app was killed in the middle of still finds them here at the next launch.
String agentHardwareTagsKey(String vaultId) => '$keyAgentHardwareTags::of.$vaultId';

/// Lists every hardware wrapping key tag recorded for [vaultId] so vault deletion cleans them up.
List<String> agentHardwareTagsForVault(KeyValueStore store, String vaultId) {
  final raw = store.getItem(agentHardwareTagsKey(vaultId));
  if (raw == null || raw.isEmpty) return const [];
  try {
    final parsed = jsonDecode(raw);
    if (parsed is! List<Object?>) return const [];
    return [
      for (final item in parsed)
        if (item is String && item.isNotEmpty) item,
    ];
  } on FormatException {
    return const [];
  }
}

// ─── Exceptions & Plain-English Error Mapping ─────────────────────────────

/// Raised when code attempts to use a key outside its allowed security role
/// (e.g. attempting to sign `AgentRelease` or `AgentUnpause` with `lease_sig`).
class AgentKeyRoleViolation implements Exception {
  const AgentKeyRoleViolation(this.message);

  final String message;

  @override
  String toString() => 'AgentKeyRoleViolation: $message';
}

/// Raised when biometric confirmation is required and cancelled or unavailable.
class BiometricRequiredException implements Exception {
  const BiometricRequiredException([this.message = 'Biometric confirmation is required']);

  final String message;

  @override
  String toString() => 'BiometricRequiredException: $message';
}

/// Raised when hardware biometric key storage is unavailable on this phone.
class HardwareApproverKeyUnavailableException implements Exception {
  const HardwareApproverKeyUnavailableException([
    this.message = 'Hardware biometric security is required on this phone to protect Agent Access keys.',
  ]);

  final String message;

  @override
  String toString() => 'HardwareApproverKeyUnavailableException: $message';
}

/// Raised when an incoming request references an unknown/disabled/paused agent,
/// an unassigned grant, or an unauthorized target host.
class UnauthorizedAgentRequestException implements Exception {
  const UnauthorizedAgentRequestException(this.message);

  final String message;

  @override
  String toString() => 'UnauthorizedAgentRequestException: $message';
}

/// Raised when an approved credential cannot be resolved from the unlocked vault.
class MissingVaultSecretException implements Exception {
  const MissingVaultSecretException(this.message);

  final String message;

  @override
  String toString() => 'MissingVaultSecretException: $message';
}

/// Raised when a pending `AgentRequest` was generated under an older `ApproverSet` epoch (§3.2).
class StaleRunnerEpochException implements Exception {
  const StaleRunnerEpochException({required this.runnerId, required this.runnerEpoch, required this.currentEpoch});

  final String runnerId;
  final int runnerEpoch;
  final int currentEpoch;

  @override
  String toString() => 'StaleRunnerEpochException(runnerId: $runnerId, runnerEpoch: $runnerEpoch, currentEpoch: $currentEpoch)';
}

/// Raised when a `request_id` or `notice_id` has already been processed on this phone.
class ReplayRequestException implements Exception {
  const ReplayRequestException(this.requestId);

  final String requestId;

  @override
  String toString() => 'ReplayRequestException: request $requestId was already consumed';
}

/// Raised when a pending `AgentRequest` has already expired.
class ExpiredRequestException implements Exception {
  const ExpiredRequestException(this.requestId, this.expiredAt);

  final String requestId;
  final DateTime expiredAt;

  @override
  String toString() => 'ExpiredRequestException: request $requestId expired at $expiredAt';
}

/// Raised when Approve is attempted within the final 10 seconds before expiry (§5.4).
class RequestNearExpiryException implements Exception {
  const RequestNearExpiryException(this.requestId);

  final String requestId;

  @override
  String toString() => 'RequestNearExpiryException: request $requestId is within 10s of expiry';
}

/// Structured HTTP failure returned by `/kem/v1/agents/*`.
class AgentApiException implements Exception {
  const AgentApiException({required this.statusCode, this.slug, this.detail, this.serverNow});

  final int statusCode;
  final String? slug;
  final String? detail;
  final int? serverNow;

  @override
  String toString() => 'AgentApiException($statusCode${slug != null ? ', $slug' : ''}${detail != null ? ': $detail' : ''})';
}

/// Maps internal exceptions to concise, plain-English messages safe to render in the UI
/// (never exposing raw class names, stack traces, or cryptographic jargon).
String agentFriendlyError(Object error) => switch (error) {
  BiometricRequiredException() => 'Biometric confirmation was cancelled or failed. Nothing was sent.',
  HardwareApproverKeyUnavailableException() =>
    'This phone does not have hardware biometric key protection available to store approver keys safely.',
  AgentKeyRoleViolation() => 'This action requires biometric confirmation on an enrolled phone.',
  UnauthorizedAgentRequestException() => 'This request is not allowed for that agent or target.',
  MissingVaultSecretException() => 'The requested credential could not be found in your unlocked vault.',
  StaleRunnerEpochException() => 'That computer needs an updated list of enrolled phones before it can request approval.',
  ReplayRequestException() => 'This request was already handled.',
  ExpiredRequestException() => 'This request has already expired.',
  RequestNearExpiryException() => 'This request is about to expire. Ask the agent to try again.',
  AgentApiException(statusCode: 409) => 'This request was already answered, cancelled, or changed on another device.',
  AgentApiException(statusCode: 401 || 403) => 'Your server session could not be verified. Sign in again and retry.',
  AgentApiException(statusCode: 429) => 'Too many requests right now. Wait a moment and try again.',
  AgentApiException() => 'The server could not complete this action right now. Please try again.',
  AnswerTooLarge() => 'The server returned an unexpectedly large response.',
  MalformedException() || CorruptedException() => 'The message could not be verified safely and was rejected.',
  StateError() => 'Unlock your vault and enable Agent Access on this phone first.',
  _ => 'Something went wrong. Please try again.',
};

// ─── Split Hardware-Backed Key Roles & Interfaces (§3.1) ──────────────────

/// The three distinct cryptographic keys held on an enrolled approver phone.
enum ApproverKeyRole {
  /// Biometric-gated hardware-backed `sig2` key (`approver_sig`).
  approverSig,

  /// App-unlock-only (non-biometric) `sig2` key (`lease_sig`), strictly limited to
  /// `LeaseRefresh` and `AgentStop`.
  leaseSig,

  /// App-unlock-only `kx1` key (`approver_kx`) used to decrypt requests & notices for inspection.
  approverKx,
}

/// All signing operations in `agent1` on an enrolled phone.
enum AgentSigningOperation {
  agentRelease,
  agentUnpause,
  approverSet,
  phonePairInit,
  enrollCandidate,
  approverDevicePop,
  capabilityManifest,
  vaultState,
  receiptBatch,
  leaseRefresh,
  agentStop,
}

/// Strictly enforces §3.1 key-role separation:
/// - `lease_sig` may ONLY sign `LeaseRefresh` and `AgentStop`.
/// - `AgentRelease`, `AgentUnpause`, `ApproverSet`, pairing, manifests, vault state,
///   and receipt checkpoints STRICTLY require biometric-gated `approver_sig`.
void assertKeyRoleAllowed(ApproverKeyRole role, AgentSigningOperation operation) {
  switch (role) {
    case ApproverKeyRole.approverKx:
      throw AgentKeyRoleViolation('approver_kx is a key-exchange key and cannot sign ${operation.name}');
    case ApproverKeyRole.leaseSig:
      if (operation != AgentSigningOperation.leaseRefresh && operation != AgentSigningOperation.agentStop) {
        throw AgentKeyRoleViolation(
          'lease_sig may ONLY sign LeaseRefresh and AgentStop; ${operation.name} strictly requires biometric approver_sig',
        );
      }
    case ApproverKeyRole.approverSig:
      break;
  }
}

/// Computes the canonical RFC 7638 JWK thumbprint for EC (`P-256`) or OKP (`Ed25519`)
/// DPoP public keys (§4.3 & §6.2).
String computeDpopJwkThumbprint(String jwkJson) {
  final Object? parsed;
  try {
    parsed = jsonDecode(jwkJson);
  } on FormatException {
    throw const MalformedException('dpop_jwk_json is not valid JSON');
  }
  if (parsed is! Map<String, Object?>) {
    throw const MalformedException('dpop_jwk_json must be a JSON object');
  }
  final kty = parsed['kty'];
  final crv = parsed['crv'];
  final x = parsed['x'];
  if (kty is! String || crv is! String || x is! String || x.isEmpty) {
    throw const MalformedException('dpop_jwk_json missing kty, crv, or x');
  }
  // Validate coordinate is strict base64url (no quotes/JSON injection).
  b64urlDecode(x);
  if (kty == 'EC' && crv == 'P-256') {
    final y = parsed['y'];
    if (y is! String || y.isEmpty) {
      throw const MalformedException('EC P-256 JWK missing y coordinate');
    }
    b64urlDecode(y);
    return jwkThumbprint({'kty': 'EC', 'crv': 'P-256', 'x': x, 'y': y});
  }
  if (kty == 'OKP' && crv == 'Ed25519') {
    final canonical = '{"crv":"Ed25519","kty":"OKP","x":"$x"}';
    return b64urlEncode(hash.sha256.convert(canonical.codeUnits).bytes);
  }
  throw MalformedException('unsupported DPoP JWK kty/crv: $kty/$crv');
}

/// Hardware biometric confirmation gate (iOS Secure Enclave / Android Class 3 StrongBox).
abstract interface class BiometricGate {
  Future<bool> authenticate(String reason);
}

/// Production [BiometricGate] backed by Klavidor's hardware Class 3 [OwnerBiometrics],
/// verifying against the open vault's existing hardware unlock key (never an ephemeral key).
class OwnerBiometricsGate implements BiometricGate {
  const OwnerBiometricsGate(this._biometrics, {required this.hardwareBiometricEntry});

  final OwnerBiometrics _biometrics;
  final HardwareBiometricEntry? Function() hardwareBiometricEntry;

  @override
  Future<bool> authenticate(String reason) async {
    final entry = hardwareBiometricEntry();
    if (entry == null) return false;
    try {
      return await _biometrics.confirm(reason, vault: entry.vault, wrap: entry.wrap);
    } on Object {
      return false;
    }
  }
}

/// Callback-based [BiometricGate] convenient for composition and testing.
class CallbackBiometricGate implements BiometricGate {
  const CallbackBiometricGate(this._onAuthenticate);

  final Future<bool> Function(String reason) _onAuthenticate;

  @override
  Future<bool> authenticate(String reason) => _onAuthenticate(reason);
}

/// Complete split key bundle for one enrolled phone (`approver_sig`, `lease_sig`, `approver_kx`).
/// Call [dispose] to zeroize private key seeds in memory.
final class ApproverKeyMaterial {
  ApproverKeyMaterial({
    required this.approverId,
    required this.deviceId,
    required this.deviceLabel,
    this.sigSuite = SigSuite.sig2,
    required List<int> approverSigSk,
    required List<int> approverSigPk,
    required List<int> leaseSigSk,
    required List<int> leaseSigPk,
    required List<int> approverKxSk,
    required List<int> approverKxPk,
    required this.enrolledAt,
  }) : approverSigSk = Uint8List.fromList(approverSigSk),
       approverSigPk = Uint8List.fromList(approverSigPk),
       leaseSigSk = Uint8List.fromList(leaseSigSk),
       leaseSigPk = Uint8List.fromList(leaseSigPk),
       approverKxSk = Uint8List.fromList(approverKxSk),
       approverKxPk = Uint8List.fromList(approverKxPk);

  final String approverId;
  final String deviceId;
  final String deviceLabel;
  final SigSuite sigSuite;

  /// Biometric-gated 64-byte `sig2` seed.
  final Uint8List approverSigSk;
  final Uint8List approverSigPk;

  /// App-unlock-only 64-byte `sig2` seed (LeaseRefresh / AgentStop only).
  final Uint8List leaseSigSk;
  final Uint8List leaseSigPk;

  /// App-unlock-only 96-byte `kx1` seed.
  final Uint8List approverKxSk;
  final Uint8List approverKxPk;

  final DateTime enrolledAt;

  /// Generates a fresh split hardware-backed key bundle off the UI isolate via [worker],
  /// wiping temporary private-key buffers immediately after copying.
  static Future<ApproverKeyMaterial> generateWithWorker(
    Agent1CryptoWorker worker, {
    required String deviceId,
    required String deviceLabel,
    SigSuite sigSuite = SigSuite.sig2,
    String? approverId,
    DateTime? enrolledAt,
  }) async {
    final generated = await worker.generateApproverKeys(sigSuite: sigSuite);
    try {
      return ApproverKeyMaterial(
        approverId: approverId ?? _uuid.v4(),
        deviceId: deviceId,
        deviceLabel: deviceLabel,
        sigSuite: sigSuite,
        approverSigSk: generated.approverSigSk,
        approverSigPk: generated.approverSigPk,
        leaseSigSk: generated.leaseSigSk,
        leaseSigPk: generated.leaseSigPk,
        approverKxSk: generated.approverKxSk,
        approverKxPk: generated.approverKxPk,
        enrolledAt: (enrolledAt ?? DateTime.now()).toUtc(),
      );
    } finally {
      wipe(generated.approverSigSk);
      wipe(generated.leaseSigSk);
      wipe(generated.approverKxSk);
    }
  }

  EnrolledPhone toEnrolledPhone({bool isThisPhone = true}) => EnrolledPhone(
    approverId: approverId,
    deviceId: deviceId,
    deviceLabel: deviceLabel,
    sigSuite: sigSuite,
    approverSigPk: approverSigPk,
    leaseSigPk: leaseSigPk,
    approverKxPk: approverKxPk,
    enrolledAt: enrolledAt,
    isThisPhone: isThisPhone,
  );

  ApproverEntry toApproverEntry() => toEnrolledPhone().toApproverEntry();

  /// Returns an independent copy so callers can wipe their temporary buffer safely.
  ApproverKeyMaterial clone() => ApproverKeyMaterial(
    approverId: approverId,
    deviceId: deviceId,
    deviceLabel: deviceLabel,
    sigSuite: sigSuite,
    approverSigSk: approverSigSk,
    approverSigPk: approverSigPk,
    leaseSigSk: leaseSigSk,
    leaseSigPk: leaseSigPk,
    approverKxSk: approverKxSk,
    approverKxPk: approverKxPk,
    enrolledAt: enrolledAt,
  );

  /// Zeroizes every private seed buffer in place.
  void dispose() {
    wipe(approverSigSk);
    wipe(leaseSigSk);
    wipe(approverKxSk);
  }
}

/// Abstract split hardware-backed key store keeping biometric-gated `approver_sig`
/// logically and cryptographically separated from app-unlock-only `lease_sig` & `approver_kx`.
abstract interface class ApproverKeyStore {
  /// True when [loadBiometricApproverSigKey] directly enforces strong hardware biometric
  /// authentication during key unwrap (so callers do not show a redundant pre-prompt).
  bool get hardwareEnforcesBiometrics;

  Future<void> saveBundle(ApproverKeyMaterial keys);

  /// Loads public metadata + non-biometric `lease_sig` and `approver_kx` seeds on app unlock.
  /// MUST NOT return `approver_sig` private seed.
  Future<({EnrolledPhone phone, Uint8List leaseSigSk, Uint8List approverKxSk})?> loadAppUnlockedKeys(String approverId);

  /// Releases the biometric-gated `approver_sig` seed ONLY after hardware biometric auth succeeds.
  Future<Uint8List?> loadBiometricApproverSigKey(String approverId, {String? reason});

  /// Returns the currently enrolled `approverId` for this vault, if any.
  Future<String?> activeApproverId();

  Future<void> deleteBundle(String approverId);
}

/// Production [ApproverKeyStore] backed by hardware [DeviceKeys] + vault-session AEAD storage:
/// - `approverSigSk` is AEAD-encrypted under a random 32 B DEK wrapped by a hardware
///   biometric/presence-gated wrapping key (`trust2.agent.<vaultId>.<approverId>`).
///   Fails closed with [HardwareApproverKeyUnavailableException] if hardware wrapping is absent.
/// - `leaseSigSk` & `approverKxSk` are AEAD-encrypted inside `VaultStore.saveEncryptedValue`
///   (and double-wrapped under non-biometric hardware `agent.app.<vaultId>.<approverId>` when available).
/// - Zero plaintext private keys ever touch `KeyValueStore` or remain cached as Dart `String`s.
/// - Scoped per `vaultId`; hardware tags are indexed under [agentHardwareTagsKey] so vault
///   deletion/erase removes both ciphertexts and hardware wrapping keys.
final class HardwareApproverKeyStore implements ApproverKeyStore {
  HardwareApproverKeyStore({
    required this._deviceKeys,
    required this._vaultStore,
    required KeyValueStore keyValueStore,
    required this._vaults,
    required this._session,
  }) : _kv = keyValueStore;

  final DeviceKeys _deviceKeys;
  final VaultStore _vaultStore;
  final KeyValueStore _kv;
  final VaultRegistry _vaults;
  final VaultSession? Function() _session;

  @override
  bool get hardwareEnforcesBiometrics => true;

  VaultSession _requireSession() {
    final s = _session();
    if (s == null) throw StateError('vault must be unlocked to access hardware approver keys');
    return s;
  }

  static Uint8List _bioAad(String vaultId, String approverId) =>
      Uint8List.fromList(utf8.encode('klavidor/v1/agent-bio-sk|$vaultId|$approverId'));

  static Uint8List _appAad(String vaultId, String approverId) =>
      Uint8List.fromList(utf8.encode('klavidor/v1/agent-app-sk|$vaultId|$approverId'));

  Future<void> _recordTags(String vaultId, List<String> tags) async {
    final existing = agentHardwareTagsForVault(_kv, vaultId).toSet()..addAll(tags);
    _kv.setItem(agentHardwareTagsKey(vaultId), jsonEncode(existing.toList()..sort()));
    await _kv.flush();
  }

  Future<void> _removeTags(String vaultId, List<String> tags) async {
    final existing = agentHardwareTagsForVault(_kv, vaultId).toSet()..removeAll(tags);
    final key = agentHardwareTagsKey(vaultId);
    if (existing.isEmpty) {
      _kv.removeItem(key);
    } else {
      _kv.setItem(key, jsonEncode(existing.toList()..sort()));
    }
    await _kv.flush();
  }

  @override
  Future<void> saveBundle(ApproverKeyMaterial keys) async {
    final session = _requireSession();
    final vaultId = _vaults.active;
    final bioTag = agentBioWrapTag(vaultId, keys.approverId);
    final appTag = agentAppWrapTag(vaultId, keys.approverId);

    // 1) Wrap biometric-gated approverSigSk under hardware `agentbio.` strong-biometric wrapping key (fail closed).
    try {
      await _deviceKeys.create(bioTag, DeviceKeyUse.wrapping);
    } on DeviceKeyError catch (e) {
      if (e.problem == DeviceKeyProblem.unavailable) {
        throw const HardwareApproverKeyUnavailableException();
      }
      rethrow;
    }

    final bioDek = randomBytes(32);
    final Uint8List wrappedBioDek;
    final Uint8List bioSkBlob;
    try {
      final sealedBio = await aesGcmEncrypt(bioDek, keys.approverSigSk, aad: _bioAad(vaultId, keys.approverId));
      bioSkBlob = concatBytes([sealedBio.nonce, sealedBio.ct]);
      wrappedBioDek = await _deviceKeys.wrap(bioTag, bioDek);
    } finally {
      wipe(bioDek);
    }

    // 2) Seal leaseSigSk || approverKxSk (160 B) under non-biometric hardware key (if present)
    //    AND vault-session AEAD (`VaultStore.saveEncryptedValue`).
    final appSecrets = concatBytes([keys.leaseSigSk, keys.approverKxSk]);
    Uint8List? wrappedAppDek;
    Uint8List? appSkBlob;
    var hwAppWrapped = false;
    final createdTags = <String>[bioTag];
    try {
      try {
        await _deviceKeys.create(appTag, DeviceKeyUse.wrapping);
        final appDek = randomBytes(32);
        try {
          final sealedApp = await aesGcmEncrypt(appDek, appSecrets, aad: _appAad(vaultId, keys.approverId));
          appSkBlob = concatBytes([sealedApp.nonce, sealedApp.ct]);
          wrappedAppDek = await _deviceKeys.wrap(appTag, appDek);
          hwAppWrapped = true;
          createdTags.add(appTag);
        } finally {
          wipe(appDek);
        }
      } on DeviceKeyError catch (e) {
        if (e.problem != DeviceKeyProblem.unavailable) rethrow;
        // Fallback for non-biometric app keys ONLY: still AEAD-encrypted inside VaultStore!
        appSkBlob = Uint8List.fromList(appSecrets);
      }

      await _recordTags(vaultId, createdTags);
      await _vaultStore.saveEncryptedValue(keyAgentApproverBundle, {
        'v': 1,
        'vaultId': vaultId,
        'approverId': keys.approverId,
        'deviceId': keys.deviceId,
        'deviceLabel': keys.deviceLabel,
        'sigSuite': keys.sigSuite.toWireByte(),
        'approverSigPk': b64urlEncode(keys.approverSigPk),
        'leaseSigPk': b64urlEncode(keys.leaseSigPk),
        'approverKxPk': b64urlEncode(keys.approverKxPk),
        'enrolledAt': keys.enrolledAt.millisecondsSinceEpoch ~/ 1000,
        'bioTag': bioTag,
        'wrappedBioDek': b64urlEncode(wrappedBioDek),
        'bioSkBlob': b64urlEncode(bioSkBlob),
        'hwAppWrapped': hwAppWrapped,
        if (hwAppWrapped) 'appTag': appTag,
        if (wrappedAppDek != null) 'wrappedAppDek': b64urlEncode(wrappedAppDek),
        'appSkBlob': b64urlEncode(appSkBlob),
      }, session);
      await _vaultStore.flush();
    } finally {
      wipe(appSecrets);
      if (!hwAppWrapped && appSkBlob != null) wipe(appSkBlob);
    }
  }

  Future<Map<String, Object?>?> _loadRecord(String approverId) async {
    final session = _requireSession();
    final raw = await _vaultStore.loadEncryptedValue(keyAgentApproverBundle, session);
    if (raw is! Map<String, Object?>) return null;
    if (raw['approverId'] != approverId || raw['vaultId'] != _vaults.active) return null;
    return raw;
  }

  @override
  Future<String?> activeApproverId() async {
    final session = _session();
    if (session == null) return null;
    final raw = await _vaultStore.loadEncryptedValue(keyAgentApproverBundle, session);
    if (raw is! Map<String, Object?> || raw['vaultId'] != _vaults.active) return null;
    final id = raw['approverId'];
    return id is String && id.isNotEmpty ? id : null;
  }

  @override
  Future<({EnrolledPhone phone, Uint8List leaseSigSk, Uint8List approverKxSk})?> loadAppUnlockedKeys(String approverId) async {
    final rec = await _loadRecord(approverId);
    if (rec == null) return null;
    final vaultId = _vaults.active;
    final phone = EnrolledPhone(
      approverId: rec['approverId']! as String,
      deviceId: rec['deviceId']! as String,
      deviceLabel: rec['deviceLabel']! as String,
      sigSuite: SigSuite.fromWireByte(rec['sigSuite']! as int),
      approverSigPk: b64urlDecode(rec['approverSigPk']! as String),
      leaseSigPk: b64urlDecode(rec['leaseSigPk']! as String),
      approverKxPk: b64urlDecode(rec['approverKxPk']! as String),
      enrolledAt: DateTime.fromMillisecondsSinceEpoch((rec['enrolledAt']! as int) * 1000, isUtc: true),
      isThisPhone: true,
    );

    final hwWrapped = rec['hwAppWrapped'] == true;
    final blob = b64urlDecode(rec['appSkBlob']! as String);
    Uint8List? plain;
    try {
      if (hwWrapped) {
        final appTag = rec['appTag']! as String;
        final wrappedAppDek = b64urlDecode(rec['wrappedAppDek']! as String);
        final appDek = await _deviceKeys.unwrap(appTag, wrappedAppDek);
        try {
          plain = await aesGcmDecrypt(
            appDek,
            Uint8List.sublistView(blob, 0, 12),
            Uint8List.sublistView(blob, 12),
            aad: _appAad(vaultId, approverId),
          );
        } finally {
          wipe(appDek);
        }
      } else {
        plain = blob;
      }
      if (plain.length != 160) throw const CorruptedException('corrupted app key bundle length');
      final leaseSigSk = Uint8List.fromList(Uint8List.sublistView(plain, 0, 64));
      final approverKxSk = Uint8List.fromList(Uint8List.sublistView(plain, 64, 160));
      return (phone: phone, leaseSigSk: leaseSigSk, approverKxSk: approverKxSk);
    } finally {
      wipe(blob);
      if (plain != null && !identical(plain, blob)) wipe(plain);
    }
  }

  @override
  Future<Uint8List?> loadBiometricApproverSigKey(String approverId, {String? reason}) async {
    final rec = await _loadRecord(approverId);
    if (rec == null) return null;
    final vaultId = _vaults.active;
    final bioTag = rec['bioTag']! as String;
    if (!bioTag.startsWith('agentbio.')) {
      throw const HardwareApproverKeyUnavailableException(
        'This phone’s biometric approver key uses an older format and must be re-enrolled.',
      );
    }
    final wrappedBioDek = b64urlDecode(rec['wrappedBioDek']! as String);
    final bioBlob = b64urlDecode(rec['bioSkBlob']! as String);
    Uint8List? bioDek;
    try {
      try {
        bioDek = await _deviceKeys.unwrap(bioTag, wrappedBioDek, reason: reason);
      } on DeviceKeyError catch (e) {
        if (e.problem == DeviceKeyProblem.cancelled) {
          throw BiometricRequiredException(reason ?? 'Biometric confirmation cancelled');
        }
        if (e.problem == DeviceKeyProblem.unavailable || e.problem == DeviceKeyProblem.missing) {
          throw const HardwareApproverKeyUnavailableException(
            'Biometric approver key is unavailable or was invalidated by a biometric change. Re-enroll this phone.',
          );
        }
        rethrow;
      }
      final sk = await aesGcmDecrypt(
        bioDek,
        Uint8List.sublistView(bioBlob, 0, 12),
        Uint8List.sublistView(bioBlob, 12),
        aad: _bioAad(vaultId, approverId),
      );
      if (sk.length != 64) {
        wipe(sk);
        throw const CorruptedException('corrupted biometric approver_sig length');
      }
      return sk;
    } finally {
      wipe(bioBlob);
      if (bioDek != null) wipe(bioDek);
    }
  }

  @override
  Future<void> deleteBundle(String approverId) async {
    final vaultId = _vaults.active;
    final bioTag = agentBioWrapTag(vaultId, approverId);
    final legacyBioTag = _legacyAgentBioWrapTag(vaultId, approverId);
    final appTag = agentAppWrapTag(vaultId, approverId);
    _vaultStore.removeEncryptedValue(keyAgentApproverBundle);
    await _removeTags(vaultId, [bioTag, legacyBioTag, appTag]);
    await _deviceKeys.delete(bioTag).catchError((Object _) {});
    await _deviceKeys.delete(legacyBioTag).catchError((Object _) {});
    await _deviceKeys.delete(appTag).catchError((Object _) {});
    await _vaultStore.flush();
  }
}

/// In-memory [ApproverKeyStore] test double (NEVER used as production default).
@visibleForTesting
final class InMemoryApproverKeyStore implements ApproverKeyStore {
  final _bundles = <String, ApproverKeyMaterial>{};
  String? _activeId;

  @override
  bool get hardwareEnforcesBiometrics => false;

  @override
  Future<void> saveBundle(ApproverKeyMaterial keys) async {
    _bundles.remove(keys.approverId)?.dispose();
    _bundles[keys.approverId] = keys.clone();
    _activeId = keys.approverId;
  }

  @override
  Future<String?> activeApproverId() async => _activeId;

  @override
  Future<({EnrolledPhone phone, Uint8List leaseSigSk, Uint8List approverKxSk})?> loadAppUnlockedKeys(String approverId) async {
    final bundle = _bundles[approverId];
    if (bundle == null) return null;
    return (
      phone: bundle.toEnrolledPhone(),
      leaseSigSk: Uint8List.fromList(bundle.leaseSigSk),
      approverKxSk: Uint8List.fromList(bundle.approverKxSk),
    );
  }

  @override
  Future<Uint8List?> loadBiometricApproverSigKey(String approverId, {String? reason}) async {
    final bundle = _bundles[approverId];
    if (bundle == null) return null;
    return Uint8List.fromList(bundle.approverSigSk);
  }

  @override
  Future<void> deleteBundle(String approverId) async {
    _bundles.remove(approverId)?.dispose();
    if (_activeId == approverId) _activeId = _bundles.keys.firstOrNull;
  }

  void dispose() {
    for (final bundle in _bundles.values) {
      bundle.dispose();
    }
    _bundles.clear();
    _activeId = null;
  }
}

// ─── Durable Bounded Replay & Receipt-Chain Store (Issue #6 & #13) ────────

/// Bounded, prunable replay/timestamp/receipt-chain snapshot persisted per vault.
final class AgentReplaySnapshot {
  const AgentReplaySnapshot({
    this.consumedRequests = const {},
    this.lastControlTs = const {},
    this.processedNotices = const {},
    this.lastReceiptHashes = const {},
  });

  factory AgentReplaySnapshot.fromJson(Map<String, Object?> json) {
    Map<String, int> readIntMap(String key) {
      final raw = json[key];
      if (raw is! Map<String, Object?>) return const {};
      return {
        for (final e in raw.entries)
          if (e.value is int) e.key: e.value! as int,
      };
    }

    Map<String, String> readStrMap(String key) {
      final raw = json[key];
      if (raw is! Map<String, Object?>) return const {};
      return {
        for (final e in raw.entries)
          if (e.value is String) e.key: e.value! as String,
      };
    }

    return AgentReplaySnapshot(
      consumedRequests: readIntMap('consumedRequests'),
      lastControlTs: readIntMap('lastControlTs'),
      processedNotices: readIntMap('processedNotices'),
      lastReceiptHashes: readStrMap('lastReceiptHashes'),
    );
  }

  static const maxEntries = 2000;

  /// `requestId -> expiresAtSec` (pruned when `nowSec > expiresAtSec + 60`).
  final Map<String, int> consumedRequests;

  /// `runnerId -> lastControlIssuedAtSec`.
  final Map<String, int> lastControlTs;

  /// `noticeId/receiptId -> issuedAtSec` (pruned after 7 days).
  final Map<String, int> processedNotices;

  /// `runnerId -> b64url(lastReceiptHash)` for hash-chain continuity verification.
  final Map<String, String> lastReceiptHashes;

  Map<String, Object?> toJson() => {
    'consumedRequests': consumedRequests,
    'lastControlTs': lastControlTs,
    'processedNotices': processedNotices,
    'lastReceiptHashes': lastReceiptHashes,
  };

  /// Prunes expired consumed request IDs (`nowSec > expiresAt + 60`) and old notices,
  /// and enforces [maxEntries] cap.
  AgentReplaySnapshot pruned(int nowSec) {
    final keptReqs = <String, int>{
      for (final e in consumedRequests.entries)
        if (nowSec <= e.value + 60) e.key: e.value,
    };
    final noticeCutoff = nowSec - agentLeaseMaxDuration.inSeconds;
    final keptNotices = <String, int>{
      for (final e in processedNotices.entries)
        if (e.value >= noticeCutoff) e.key: e.value,
    };
    return AgentReplaySnapshot(
      consumedRequests: _capIntMap(keptReqs, maxEntries),
      lastControlTs: Map<String, int>.of(lastControlTs),
      processedNotices: _capIntMap(keptNotices, maxEntries),
      lastReceiptHashes: Map<String, String>.of(lastReceiptHashes),
    );
  }

  static Map<String, int> _capIntMap(Map<String, int> input, int limit) {
    if (input.length <= limit) return input;
    final entries = input.entries.toList()..sort((a, b) => b.value.compareTo(a.value));
    return {for (final e in entries.take(limit)) e.key: e.value};
  }
}

/// Durable storage interface for consumed request IDs, monotonic control timestamps,
/// processed notices, and per-runner receipt chain heads.
abstract interface class AgentReplayStore {
  Future<AgentReplaySnapshot> load();
  Future<void> save(AgentReplaySnapshot snapshot);
}

/// Production vault-encrypted [AgentReplayStore] (scoped per vault via `VaultStore`).
final class VaultAgentReplayStore implements AgentReplayStore {
  VaultAgentReplayStore({required this._vaultStore, required this._session});

  final VaultStore _vaultStore;
  final VaultSession? Function() _session;

  @override
  Future<AgentReplaySnapshot> load() async {
    final session = _session();
    if (session == null) return const AgentReplaySnapshot();
    final raw = await _vaultStore.loadEncryptedValue(keyAgentReplayState, session);
    if (raw is! Map<String, Object?>) return const AgentReplaySnapshot();
    return AgentReplaySnapshot.fromJson(raw);
  }

  @override
  Future<void> save(AgentReplaySnapshot snapshot) async {
    final session = _session();
    if (session == null) return;
    await _vaultStore.saveEncryptedValue(keyAgentReplayState, snapshot.toJson(), session);
    await _vaultStore.flush();
  }
}

/// In-memory [AgentReplayStore] for unit tests.
@visibleForTesting
final class InMemoryAgentReplayStore implements AgentReplayStore {
  AgentReplaySnapshot _snapshot = const AgentReplaySnapshot();

  @override
  Future<AgentReplaySnapshot> load() async => _snapshot;

  @override
  Future<void> save(AgentReplaySnapshot snapshot) async {
    _snapshot = snapshot;
  }
}

// ─── Vault Secret Resolver (Fail-Closed, Issue #3) ────────────────────────

/// Resolves real vault credentials for an approved [PendingApprovalRequest] and [CapabilityGrant].
/// Implementations MUST fail closed with [MissingVaultSecretException] when an item is absent.
abstract interface class AgentSecretResolver {
  Future<Uint8List> resolvePayload({required PendingApprovalRequest request, required CapabilityGrant? grant, required DateTime now});
}

/// Production [AgentSecretResolver] reading credentials strictly from the unlocked [VaultState].
final class VaultAgentSecretResolver implements AgentSecretResolver {
  const VaultAgentSecretResolver(this._vaultState);

  final VaultState Function() _vaultState;

  @override
  Future<Uint8List> resolvePayload({
    required PendingApprovalRequest request,
    required CapabilityGrant? grant,
    required DateTime now,
  }) async {
    if (request.actionKind == ActionKind.passkeyAssert ||
        request.actionKind == ActionKind.sshLogin ||
        request.actionKind == ActionKind.gitSign ||
        request.actionKind == ActionKind.mtlsHandshake ||
        request.securityClass == SecurityClass.classA) {
      throw UnauthorizedAgentRequestException(
        'Class A action ${request.actionKind.name} requires on-phone signing and cannot export raw vault secrets',
      );
    }
    if (request.actionKind == ActionKind.profilePin) {
      return Uint8List(0);
    }
    final vault = _vaultState();
    if (!vault.isUnlocked || vault.session == null) {
      throw const MissingVaultSecretException('Vault is locked');
    }
    final targetItemId = grant?.itemId ?? request.itemId;

    if (request.actionKind == ActionKind.totpCode) {
      // Find matching OTP account directly or linked from a Login item.
      final login = vault.logins.where((l) => l.id == targetItemId).firstOrNull;
      final otpId = login?.accountId ?? targetItemId;
      final otp = vault.accounts.where((a) => a.id == otpId).firstOrNull;
      if (otp == null) {
        throw const MissingVaultSecretException('No 2FA authenticator account linked to this item');
      }
      final code = codeAt(otp, now.millisecondsSinceEpoch ~/ 1000);
      if (code.contains('-')) {
        throw const MissingVaultSecretException('Could not generate 2FA code for this item');
      }
      return Uint8List.fromList(utf8.encode(code));
    }

    final login = vault.logins.where((l) => l.id == targetItemId).firstOrNull;
    if (login != null) {
      final password = login.password;
      if (password == null || password.isEmpty) {
        throw const MissingVaultSecretException('Selected login has no stored secret');
      }
      if (request.actionKind == ActionKind.browserSignIn || request.actionKind == ActionKind.browserCreateLogin) {
        return Uint8List.fromList(utf8.encode(jsonEncode({'username': login.username ?? '', 'password': password})));
      }
      return Uint8List.fromList(utf8.encode(password));
    }

    final note = vault.notes.where((n) => n.id == targetItemId).firstOrNull;
    if (note != null && note.text.isNotEmpty) {
      return Uint8List.fromList(utf8.encode(note.text));
    }

    throw const MissingVaultSecretException('No matching vault credential found for this grant');
  }
}

/// Callback-based [AgentSecretResolver] for tests.
@visibleForTesting
final class CallbackAgentSecretResolver implements AgentSecretResolver {
  const CallbackAgentSecretResolver(this._resolve);

  final Future<Uint8List> Function(PendingApprovalRequest request, CapabilityGrant? grant, DateTime now) _resolve;

  @override
  Future<Uint8List> resolvePayload({required PendingApprovalRequest request, required CapabilityGrant? grant, required DateTime now}) =>
      _resolve(request, grant, now);
}

// ─── Wire DTOs for `/kem/v1/agents/*` (§6.3) ──────────────────────────────

/// Wire projection returned by `GET /kem/v1/agents/requests`.
final class WirePendingRequest {
  WirePendingRequest({
    required this.requestId,
    required this.runnerId,
    required this.createdAt,
    required this.expiresAt,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) : bodyCt = Uint8List.fromList(bodyCt),
       keyBox = Uint8List.fromList(keyBox);

  factory WirePendingRequest.fromJson(Map<String, Object?> json) => WirePendingRequest(
    requestId: json['requestId']! as String,
    runnerId: json['runnerId']! as String,
    createdAt: json['createdAt']! as int,
    expiresAt: json['expiresAt']! as int,
    bodyCt: b64urlDecode(json['bodyCt']! as String),
    keyBox: b64urlDecode(json['keyBox']! as String),
  );

  final String requestId;
  final String runnerId;
  final int createdAt;
  final int expiresAt;
  final Uint8List bodyCt;
  final Uint8List keyBox;
}

/// Wire projection returned by `GET /kem/v1/agents/notices`.
final class WireApproverNotice {
  WireApproverNotice({
    required this.noticeId,
    required this.runnerId,
    required this.requestId,
    required this.kind,
    required this.createdAt,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) : bodyCt = Uint8List.fromList(bodyCt),
       keyBox = Uint8List.fromList(keyBox);

  factory WireApproverNotice.fromJson(Map<String, Object?> json) => WireApproverNotice(
    noticeId: json['noticeId']! as String,
    runnerId: json['runnerId']! as String,
    requestId: json['requestId']! as String,
    kind: json['kind']! as String,
    createdAt: json['createdAt']! as int,
    bodyCt: b64urlDecode(json['bodyCt']! as String),
    keyBox: b64urlDecode(json['keyBox']! as String),
  );

  final String noticeId;
  final String runnerId;
  final String requestId;
  final String kind;
  final int createdAt;
  final Uint8List bodyCt;
  final Uint8List keyBox;
}

/// Wire response returned by `GET /kem/v1/agents/pair/{pairingId}`.
final class WirePairStatus {
  const WirePairStatus({
    required this.pairingId,
    required this.status,
    required this.expiresAt,
    this.runnerId,
    this.runnerCommitBody,
    this.runnerSig,
    this.runnerMac,
  });

  factory WirePairStatus.fromJson(Map<String, Object?> json) => WirePairStatus(
    pairingId: json['pairingId']! as String,
    status: json['status']! as String,
    expiresAt: json['expiresAt']! as int,
    runnerId: json['runnerId'] as String?,
    runnerCommitBody: json['runnerCommitBody'] is String ? b64urlDecode(json['runnerCommitBody']! as String) : null,
    runnerSig: json['runnerSig'] is String ? b64urlDecode(json['runnerSig']! as String) : null,
    runnerMac: json['runnerMac'] is String ? b64urlDecode(json['runnerMac']! as String) : null,
  );

  final String pairingId;
  final String status;
  final int expiresAt;
  final String? runnerId;
  final Uint8List? runnerCommitBody;
  final Uint8List? runnerSig;
  final Uint8List? runnerMac;
}

/// Wire response returned by `GET /kem/v1/agents/pair/sas/{sasId}`.
final class WireSasStatus {
  const WireSasStatus({
    required this.sasId,
    required this.status,
    required this.cPhoneLocked,
    required this.expiresAt,
    required this.activated,
    this.runnerId,
    this.runnerCommitBody,
    this.runnerSig,
    this.rRunner,
  });

  factory WireSasStatus.fromJson(Map<String, Object?> json) => WireSasStatus(
    sasId: json['sasId']! as String,
    status: json['status']! as String,
    cPhoneLocked: json['cPhoneLocked'] as bool? ?? false,
    expiresAt: json['expiresAt']! as int,
    activated: json['activated'] as bool? ?? false,
    runnerId: json['runnerId'] as String?,
    runnerCommitBody: json['runnerCommitBody'] is String ? b64urlDecode(json['runnerCommitBody']! as String) : null,
    runnerSig: json['runnerSig'] is String ? b64urlDecode(json['runnerSig']! as String) : null,
    rRunner: json['rRunner'] is String ? b64urlDecode(json['rRunner']! as String) : null,
  );

  final String sasId;
  final String status;
  final bool cPhoneLocked;
  final int expiresAt;
  final bool activated;
  final String? runnerId;
  final Uint8List? runnerCommitBody;
  final Uint8List? runnerSig;
  final Uint8List? rRunner;
}

/// Wire response returned by `GET /kem/v1/agents/approvers/enroll/{enrollId}`.
final class WireEnrollCandidate {
  const WireEnrollCandidate({
    required this.enrollId,
    required this.candidateDeviceId,
    required this.candidateApproverId,
    required this.entryBytes,
    required this.signature,
    required this.mac,
    required this.expiresAt,
  });

  factory WireEnrollCandidate.fromJson(Map<String, Object?> json) => WireEnrollCandidate(
    enrollId: json['enrollId']! as String,
    candidateDeviceId: json['candidateDeviceId']! as String,
    candidateApproverId: json['candidateApproverId']! as String,
    entryBytes: b64urlDecode(json['entry']! as String),
    signature: b64urlDecode(json['sig']! as String),
    mac: b64urlDecode(json['mac']! as String),
    expiresAt: json['expiresAt']! as int,
  );

  final String enrollId;
  final String candidateDeviceId;
  final String candidateApproverId;
  final Uint8List entryBytes;
  final Uint8List signature;
  final Uint8List mac;
  final int expiresAt;
}

/// HTTP client implementing every phone-side `/kem/v1/agents/*` route (§6.3).
/// Enforces HTTPS-only origins, bounded `<= 2 MiB` stream reads, no redirects,
/// exact constant wire sizes on binary uploads, DPoP nonce retry, and `X-Klavidor-Server-Now`.
class AgentAccessApi {
  AgentAccessApi({
    required this.server,
    required this.client,
    required this._accessToken,
    this.proofs,
    this.onServerNow,
    this.timeout = const Duration(seconds: 30),
    this.maxResponseBytes = defaultMaxResponseBytes,
    @visibleForTesting bool allowInsecureLoopback = false,
  }) {
    final isLoopback = server.host == '127.0.0.1' || server.host == 'localhost' || server.host == '::1';
    if (server.scheme != 'https' && !(allowInsecureLoopback && server.scheme == 'http' && isLoopback)) {
      throw ArgumentError.value(server, 'server', 'AgentAccessApi requires an https:// server origin');
    }
    if (server.host.isEmpty) {
      throw ArgumentError.value(server, 'server', 'AgentAccessApi server host must not be empty');
    }
  }

  /// Maximum response body size read from the server (2 MiB, matching `KmApi.maxJsonBytes`).
  static const defaultMaxResponseBytes = 2 * 1024 * 1024;

  final Uri server;
  final http.Client client;
  final Future<String> Function() _accessToken;
  final KmProofs? proofs;
  final void Function(int serverNow)? onServerNow;
  final Duration timeout;
  final int maxResponseBytes;

  /// Canonical `https://host[:port]` origin for `agent1` wire checks.
  String get serverOrigin =>
      server.hasPort && server.port != 443 ? '${server.scheme}://${server.host}:${server.port}' : '${server.scheme}://${server.host}';

  Uri _url(String route) {
    final basePath = server.path.endsWith('/') ? server.path.substring(0, server.path.length - 1) : server.path;
    return server.replace(path: '$basePath/kem/v1/agents$route');
  }

  /// `POST /kem/v1/agents/enable` — inline OPAQUE/WebAuthn proof + epoch-1 `ApproverSetSigned` + PoP.
  Future<void> enable({
    required Uint8List approverSetSigned,
    required Uint8List approverDevicePop,
    String? loginState,
    String? finalization,
    Map<String, Object?>? proof,
  }) async {
    await _sendJson(
      'POST',
      '/enable',
      body: {
        'loginState': ?loginState,
        'finalization': ?finalization,
        'proof': ?proof,
        'approverSetSigned': b64urlEncode(approverSetSigned),
        'approverDevicePop': b64urlEncode(approverDevicePop),
      },
    );
  }

  /// `POST /kem/v1/agents/disable` — revokes all runners and purges ephemeral state.
  Future<void> disable({String? loginState, String? finalization, Map<String, Object?>? proof}) async {
    await _sendJson('POST', '/disable', body: {'loginState': ?loginState, 'finalization': ?finalization, 'proof': ?proof});
  }

  /// `POST /kem/v1/agents/approvers/enroll` — Phone 2 stages signed/MACed candidate `ApproverEntry`.
  Future<int> submitApproverEnrollment({
    required Uint8List enrollId,
    required Uint8List entryBytes,
    required Uint8List signature,
    required Uint8List mac,
  }) async {
    final json = await _sendJson(
      'POST',
      '/approvers/enroll',
      body: {
        'enrollId': b64urlEncode(enrollId),
        'entry': b64urlEncode(entryBytes),
        'sig': b64urlEncode(signature),
        'mac': b64urlEncode(mac),
      },
    );
    return json?['expiresAt'] as int? ?? 0;
  }

  /// `GET /kem/v1/agents/approvers/enroll/{enrollId}` — Phone 1 fetches candidate entry for QR verification.
  Future<WireEnrollCandidate> fetchApproverEnrollment(Uint8List enrollId) async {
    final seg = kmPathSegment(b64urlEncode(enrollId), label: 'enrollId');
    final json = await _sendJson('GET', '/approvers/enroll/$seg');
    if (json == null) throw const AgentApiException(statusCode: 500, detail: 'empty enrollment response');
    return WireEnrollCandidate.fromJson(json);
  }

  /// `POST /kem/v1/agents/approvers` — atomic CAS (`epoch == current + 1`) + per-runner `ApproverSetBox`es.
  Future<void> updateApprovers({
    required Uint8List approverSetSigned,
    Uint8List? enrollId,
    Map<String, Uint8List> runnerBoxes = const {},
  }) async {
    await _sendJson(
      'POST',
      '/approvers',
      body: {
        'approverSetSigned': b64urlEncode(approverSetSigned),
        if (enrollId != null) 'enrollId': b64urlEncode(enrollId),
        'runnerBoxes': [
          for (final entry in runnerBoxes.entries) {'runnerId': entry.key, 'box': b64urlEncode(entry.value)},
        ],
      },
    );
  }

  /// `POST /kem/v1/agents/pair` — phone opens QR pairing slot.
  Future<int> openPairingSlot({
    required Uint8List pairingId,
    required Uint8List pollVerifierBytes,
    required Uint8List phoneInitBody,
    required Uint8List phoneSig,
    required Uint8List phoneMac,
    int? qrCreatedAt,
  }) async {
    final json = await _sendJson(
      'POST',
      '/pair',
      body: {
        'pairingId': b64urlEncode(pairingId),
        'pollVerifier': b64urlEncode(pollVerifierBytes),
        'phoneInitBody': b64urlEncode(phoneInitBody),
        'phoneSig': b64urlEncode(phoneSig),
        'phoneMac': b64urlEncode(phoneMac),
        'qrCreatedAt': ?qrCreatedAt,
      },
    );
    return json?['expiresAt'] as int? ?? 0;
  }

  /// `GET /kem/v1/agents/pair/{pairingId}` — phone polls for `RunnerPairCommit`.
  Future<WirePairStatus> pollPairingSlot(Uint8List pairingId) async {
    final seg = kmPathSegment(b64urlEncode(pairingId), label: 'pairingId');
    final json = await _sendJson('GET', '/pair/$seg');
    if (json == null) throw const AgentApiException(statusCode: 500, detail: 'empty pairing status response');
    return WirePairStatus.fromJson(json);
  }

  /// `POST /kem/v1/agents/pair/{pairingId}/activate` — phone activates paired runner after 10-digit confirmation.
  Future<void> activatePairingSlot(Uint8List pairingId) async {
    final seg = kmPathSegment(b64urlEncode(pairingId), label: 'pairingId');
    await _sendJson('POST', '/pair/$seg/activate', body: const <String, Object?>{});
  }

  /// `POST /kem/v1/agents/pair/sas/commit` — Step A of sequential Vaudenay SAS (phone commits `C_phone`).
  Future<void> sasCommit({required Uint8List sasId, required Uint8List cPhone}) async {
    await _sendJson('POST', '/pair/sas/commit', body: {'sasId': b64urlEncode(sasId), 'cPhone': b64urlEncode(cPhone)});
  }

  /// `GET /kem/v1/agents/pair/sas/{sasId}` — phone polls for runner's Step B commit + `r_runner`.
  Future<WireSasStatus> pollSasSlot(Uint8List sasId) async {
    final seg = kmPathSegment(b64urlEncode(sasId), label: 'sasId');
    final json = await _sendJson('GET', '/pair/sas/$seg');
    if (json == null) throw const AgentApiException(statusCode: 500, detail: 'empty SAS status response');
    return WireSasStatus.fromJson(json);
  }

  /// `POST /kem/v1/agents/pair/sas/{sasId}/reveal` — Step C of Vaudenay SAS (phone opens `C_phone`).
  Future<void> sasReveal({
    required Uint8List sasId,
    required Uint8List phoneInitBody,
    required Uint8List phoneSig,
    required Uint8List rPhone,
  }) async {
    final seg = kmPathSegment(b64urlEncode(sasId), label: 'sasId');
    await _sendJson(
      'POST',
      '/pair/sas/$seg/reveal',
      body: {'phoneInitBody': b64urlEncode(phoneInitBody), 'phoneSig': b64urlEncode(phoneSig), 'rPhone': b64urlEncode(rPhone)},
    );
  }

  /// `POST /kem/v1/agents/pair/sas/{sasId}/activate` — Step E of Vaudenay SAS after 7-word match.
  Future<void> sasActivate(Uint8List sasId) async {
    final seg = kmPathSegment(b64urlEncode(sasId), label: 'sasId');
    await _sendJson('POST', '/pair/sas/$seg/activate', body: const <String, Object?>{});
  }

  /// `DELETE /kem/v1/agents/runners/{runnerId}` — immediately revokes runner tokens and purges queues.
  Future<void> revokeRunner(String runnerId) async {
    final seg = kmPathSegment(runnerId, label: 'runnerId');
    await _sendJson('DELETE', '/runners/$seg');
  }

  /// `GET /kem/v1/agents/requests` — lists open pending requests for this enrolled approver.
  Future<List<WirePendingRequest>> fetchPendingRequests() async {
    final json = await _sendJson('GET', '/requests');
    final rawList = json?['requests'];
    if (rawList is! List<Object?>) return const [];
    return [
      for (final item in rawList)
        if (item is Map<String, Object?>) WirePendingRequest.fromJson(item),
    ];
  }

  /// `POST /kem/v1/agents/requests/{requestId}/release` — posts exact `34,397 B` raw octet-stream `release_box`.
  Future<void> submitRelease({required String requestId, required Uint8List releaseBox}) async {
    if (releaseBox.length != agent1ReleaseBoxLength) {
      throw MalformedException('releaseBox must be exactly $agent1ReleaseBoxLength bytes, got ${releaseBox.length}');
    }
    final seg = kmPathSegment(requestId, label: 'requestId');
    await _sendBinary('POST', '/requests/$seg/release', bytes: releaseBox);
  }

  /// `POST /kem/v1/agents/runners/{runnerId}/control` — posts exact `9,821 B` raw octet-stream `RunnerControl`.
  Future<void> sendControl({required String runnerId, required String controlId, required Uint8List controlBox}) async {
    if (controlBox.length != agent1ControlBoxLength) {
      throw MalformedException('controlBox must be exactly $agent1ControlBoxLength bytes, got ${controlBox.length}');
    }
    final seg = kmPathSegment(runnerId, label: 'runnerId');
    await _sendBinary('POST', '/runners/$seg/control', bytes: controlBox, headers: {'X-Control-Id': controlId});
  }

  /// `POST /kem/v1/agents/runners/{runnerId}/manifest` — pushes `CapabilityManifestBox` with `X-Manifest-Seq`.
  Future<void> pushManifest({required String runnerId, required int manifestSeq, required Uint8List manifestBox}) async {
    if (manifestSeq < 1) throw ArgumentError.value(manifestSeq, 'manifestSeq', 'must be >= 1');
    if (manifestBox.length > agent1MaxManifestBoxLength) {
      throw MalformedException('manifestBox exceeds $agent1MaxManifestBoxLength bytes');
    }
    final seg = kmPathSegment(runnerId, label: 'runnerId');
    await _sendBinary('POST', '/runners/$seg/manifest', bytes: manifestBox, headers: {'X-Manifest-Seq': '$manifestSeq'});
  }

  /// `GET /kem/v1/agents/notices` — lists pending sealed runner notices (`Cancel` / `Result` / `HumanRequired`).
  Future<List<WireApproverNotice>> fetchNotices() async {
    final json = await _sendJson('GET', '/notices');
    final rawList = json?['notices'];
    if (rawList is! List<Object?>) return const [];
    return [
      for (final item in rawList)
        if (item is Map<String, Object?>) WireApproverNotice.fromJson(item),
    ];
  }

  /// `DELETE /kem/v1/agents/notices/{noticeId}` — acknowledges and deletes a processed notice.
  Future<void> ackNotice(String noticeId) async {
    final seg = kmPathSegment(noticeId, label: 'noticeId');
    await _sendJson('DELETE', '/notices/$seg');
  }

  Future<Map<String, Object?>?> _sendJson(String method, String route, {Map<String, Object?>? body}) async {
    final res = await _sendRaw(
      method,
      _url(route),
      contentType: body != null ? 'application/json' : null,
      bodyBytes: body != null ? Uint8List.fromList(utf8.encode(jsonEncode(body))) : null,
    );
    if (res.statusCode == 204 || res.bodyBytes.isEmpty) return null;
    final decoded = jsonDecode(utf8.decode(res.bodyBytes));
    return decoded is Map<String, Object?> ? decoded : null;
  }

  Future<void> _sendBinary(String method, String route, {required Uint8List bytes, Map<String, String> headers = const {}}) async {
    await _sendRaw(method, _url(route), contentType: 'application/octet-stream', bodyBytes: bytes, extraHeaders: headers);
  }

  Future<http.Response> _sendRaw(
    String method,
    Uri url, {
    String? contentType,
    Uint8List? bodyBytes,
    Map<String, String> extraHeaders = const {},
  }) async {
    final token = await _accessToken();
    for (var attempt = 0; ; attempt++) {
      final request = http.Request(method, url)
        ..followRedirects = false
        ..headers['Accept'] = 'application/json'
        ..headers['Authorization'] = 'DPoP $token'
        ..headers.addAll(extraHeaders);
      if (contentType != null) request.headers['Content-Type'] = contentType;
      if (bodyBytes != null) request.bodyBytes = bodyBytes;
      final signer = proofs;
      if (signer != null) {
        request.headers['DPoP'] = await signer.proof(method, url, accessToken: token);
      }
      final streamed = await client.send(request).timeout(timeout);
      // Bounded stream read (<= 2 MiB) prevents unbounded OOM from hostile responses.
      final res = await readAnswer(streamed, maxResponseBytes).timeout(timeout);
      signer?.observe(url, res.headers);
      final serverNowRaw = _headerCI(res.headers, 'x-klavidor-server-now');
      final serverNow = serverNowRaw == null ? null : int.tryParse(serverNowRaw);
      if (serverNow != null) onServerNow?.call(serverNow);

      if (signer != null && attempt == 0 && res.statusCode == 401 && _wantsDpopNonce(res)) {
        continue;
      }
      if (res.statusCode >= 200 && res.statusCode < 300) {
        return res;
      }
      String? slug;
      String? detail;
      if (res.bodyBytes.isNotEmpty) {
        try {
          final parsed = jsonDecode(utf8.decode(res.bodyBytes, allowMalformed: true));
          if (parsed is Map<String, Object?>) {
            final type = parsed['type'];
            if (type is String && type.startsWith('urn:kemlock:problem:')) {
              slug = type.substring('urn:kemlock:problem:'.length);
            } else if (parsed['error'] is String) {
              slug = parsed['error']! as String;
            }
            detail = (parsed['detail'] ?? parsed['title'] ?? parsed['error']) as String?;
          }
        } on FormatException {
          // Plain-text error body.
        }
      }
      throw AgentApiException(statusCode: res.statusCode, slug: slug, detail: detail, serverNow: serverNow);
    }
  }

  static String? _headerCI(Map<String, String> headers, String lowerName) {
    final direct = headers[lowerName];
    if (direct != null) return direct;
    for (final entry in headers.entries) {
      if (entry.key.toLowerCase() == lowerName) return entry.value;
    }
    return null;
  }

  static bool _wantsDpopNonce(http.Response res) => (_headerCI(res.headers, 'www-authenticate') ?? '').contains('use_dpop_nonce');
}

// ─── Pairing & Enrollment Intermediate Results ────────────────────────────

/// Output of Phone 1 opening a QR pairing slot (`POST /kem/v1/agents/pair`).
final class OpenedQrPairing {
  OpenedQrPairing({
    required this.qr,
    required this.accountId,
    required this.keys,
    required this.phoneInitBodyBytes,
    required this.phoneSig,
    required this.phoneMac,
  });

  final PairingQrUri qr;
  final Uint8List accountId;
  final PairingKeys keys;
  final Uint8List phoneInitBodyBytes;
  final Uint8List phoneSig;
  final Uint8List phoneMac;

  void dispose() {
    keys.dispose();
    wipe(qr.pairingSecret);
  }
}

/// Output of Phone 1 starting Step A of sequential Vaudenay 7-word SAS pairing (§4.4).
final class StartedSasPairing {
  StartedSasPairing({
    required this.sasId,
    required this.serverOrigin,
    required this.accountId,
    required this.phoneInitBodyBytes,
    required this.phoneSig,
    required this.rPhone,
    required this.cPhone,
  });

  final Uint8List sasId;
  final String serverOrigin;
  final Uint8List accountId;
  final Uint8List phoneInitBodyBytes;
  final Uint8List phoneSig;
  final Uint8List rPhone;
  final Uint8List cPhone;

  void dispose() => wipe(rPhone);
}

/// Output of Phone 2 generating candidate enrollment keys and QR URI (`agent1/enroll-phone`, §4.5).
final class EnrollCandidateBundle {
  EnrollCandidateBundle({
    required this.keyMaterial,
    required this.keys,
    required this.qrUri,
    required this.entryBytes,
    required this.signature,
    required this.mac,
  });

  final ApproverKeyMaterial keyMaterial;
  final EnrollPhoneKeys keys;
  final EnrollQrUri qrUri;
  final Uint8List entryBytes;
  final Uint8List signature;
  final Uint8List mac;

  void dispose() {
    keys.dispose();
    wipe(qrUri.enrollSecret);
    keyMaterial.dispose();
  }
}

/// Result of signing/sealing an `AgentRelease`, including the exact `34,397 B` wire box.
/// Note: [releaseBody.payloadBytes] is wiped immediately after sealing so no plaintext
/// credential lingers in memory on the phone.
final class SealedReleaseResult {
  const SealedReleaseResult({required this.releaseBody, required this.releaseBox, this.armedTotpStandby});

  final AgentReleaseBody releaseBody;
  final Uint8List releaseBox;
  final TotpStandbySession? armedTotpStandby;
}

/// Result of advancing the `ApproverSet` hash chain (`epoch + 1`).
final class ApproverSetTransition {
  const ApproverSetTransition({required this.body, required this.bodyHash, required this.signedEnvelope, required this.runnerBoxes});

  final ApproverSetBody body;
  final Uint8List bodyHash;
  final Uint8List signedEnvelope;

  /// Per-runner `kx1`-sealed `ApproverSetBox` keyed by `runnerId` UUID text.
  final Map<String, Uint8List> runnerBoxes;
}

// ─── Main Approver Service ────────────────────────────────────────────────

/// End-to-end mobile approver service enforcing:
/// - Background-isolate PQ crypto via [Agent1CryptoWorker] (ZERO PQ ops on Flutter UI isolate)
/// - Immediate zeroization on [lock] and guaranteed eviction of biometric `approver_sig`
/// - Split biometric `approver_sig` vs app-unlock-only `lease_sig` / `approver_kx`
/// - Strict key-role isolation (`lease_sig` ONLY for `LeaseRefresh` & `AgentStop`)
/// - Full agent/grant/host authorization and no Class C downgrade on `openPendingRequest`
/// - Durable bounded replay protection & receipt hash-chain verification
/// - Uniform `34,397 B` `AgentRelease` & `9,821 B` `RunnerControl` envelopes
/// - Full-scope 60s foreground TOTP standby with automatic timer & lifecycle eviction
class AgentApproverService {
  AgentApproverService({
    required this._keyStore,
    required this._biometricGate,
    Agent1CryptoWorker? worker,
    AgentReplayStore? replayStore,
    this.api,
    this.pinnedServerOrigin,
    DateTime Function()? clock,
  }) : _worker = worker ?? Agent1CryptoWorker(),
       _ownsWorker = worker == null,
       _replayStore = replayStore ?? InMemoryAgentReplayStore(),
       _clock = clock ?? DateTime.now;

  final ApproverKeyStore _keyStore;
  final BiometricGate _biometricGate;
  final Agent1CryptoWorker _worker;
  final bool _ownsWorker;
  final AgentReplayStore _replayStore;
  final AgentAccessApi? api;
  final String? pinnedServerOrigin;
  final DateTime Function() _clock;

  String? _activeApproverId;
  EnrolledPhone? _activePhone;
  bool _appKeysUnlocked = false;
  bool _biometricKeyLoadedForStandby = false;

  /// Bumped by [lock]: an unlock that started before a lock must not leave a key loaded after it.
  int _lockGeneration = 0;
  TotpStandbySession? _totpStandby;
  Timer? _totpStandbyTimer;

  bool _replayLoaded = false;
  final Map<String, int> _consumedRequests = <String, int>{};
  final Map<String, int> _lastControlTs = <String, int>{};
  final Map<String, int> _processedNotices = <String, int>{};
  final Map<String, String> _lastReceiptHashes = <String, String>{};

  EnrolledPhone? get activePhone => _activePhone;
  bool get isUnlocked => _appKeysUnlocked;
  bool get hasBiometricKeyLoadedForStandby => _biometricKeyLoadedForStandby;
  TotpStandbySession? get activeTotpStandby => _totpStandby;
  Set<String> get consumedRequestIds => Set.unmodifiable(_consumedRequests.keys);

  DateTime _nowUtc() => _clock().toUtc();
  int _nowSec() => _nowUtc().millisecondsSinceEpoch ~/ 1000;

  Future<void> _ensureReplayLoaded() async {
    if (_replayLoaded) return;
    final snap = (await _replayStore.load()).pruned(_nowSec());
    _consumedRequests
      ..clear()
      ..addAll(snap.consumedRequests);
    _lastControlTs
      ..clear()
      ..addAll(snap.lastControlTs);
    _processedNotices
      ..clear()
      ..addAll(snap.processedNotices);
    _lastReceiptHashes
      ..clear()
      ..addAll(snap.lastReceiptHashes);
    _replayLoaded = true;
  }

  Future<void> _persistReplay() async {
    final snap = AgentReplaySnapshot(
      consumedRequests: _consumedRequests,
      lastControlTs: _lastControlTs,
      processedNotices: _processedNotices,
      lastReceiptHashes: _lastReceiptHashes,
    ).pruned(_nowSec());
    _consumedRequests
      ..clear()
      ..addAll(snap.consumedRequests);
    _processedNotices
      ..clear()
      ..addAll(snap.processedNotices);
    await _replayStore.save(snap);
  }

  // ── Key Lifecycle & Strict Split Unlock ───────────────────────────────

  /// Enrolls this phone by generating fresh split keys off the UI isolate via
  /// `Agent1CryptoWorker`, persisting them to [ApproverKeyStore], and unlocking ONLY
  /// the non-biometric app-session keys (`lease_sig`, `approver_kx`) into the worker.
  Future<EnrolledPhone> enrollThisPhone({required String deviceId, required String deviceLabel, String? approverId}) async {
    final material = await ApproverKeyMaterial.generateWithWorker(
      _worker,
      deviceId: deviceId,
      deviceLabel: deviceLabel,
      approverId: approverId,
      enrolledAt: _nowUtc(),
    );
    try {
      await _keyStore.saveBundle(material);
      final phone = material.toEnrolledPhone(isThisPhone: true);
      await unlockForAppSession(phone.approverId);
      return phone;
    } finally {
      material.dispose();
    }
  }

  /// Unlocks ONLY the non-biometric keys (`lease_sig` and `approver_kx`) in the
  /// background PQ worker. `approver_sig` remains sealed until biometric confirmation.
  Future<EnrolledPhone?> unlockForAppSession(String approverId) async {
    final generation = _lockGeneration;
    final loaded = await _keyStore.loadAppUnlockedKeys(approverId);
    if (loaded == null) return null;
    try {
      await _checkNotLocked(generation);
      await _worker.unlockSigningKey(keyId: _leaseSigWorkerId, suite: loaded.phone.sigSuite, privateKey: loaded.leaseSigSk);
      await _checkNotLocked(generation);
      await _worker.unlockKxKey(keyId: _approverKxWorkerId, privateKey: loaded.approverKxSk);
      await _checkNotLocked(generation);
      _activeApproverId = approverId;
      _activePhone = loaded.phone;
      _appKeysUnlocked = true;
      _replayLoaded = false;
      await _ensureReplayLoaded();
      await _checkNotLocked(generation);
      return loaded.phone;
    } finally {
      wipe(loaded.leaseSigSk);
      wipe(loaded.approverKxSk);
    }
  }

  /// Throws, with nothing left loaded, when the service was locked since [generation] was read.
  Future<void> _checkNotLocked(int generation) async {
    if (generation == _lockGeneration) return;
    await lock();
    throw StateError('Agent Access was locked while unlocking');
  }

  /// Immediately wipes all expanded PQ keys from the worker isolate and terminates
  /// any active foreground TOTP standby window (call on app lock or vault switch).
  Future<void> lock() async {
    _lockGeneration++;
    _totpStandbyTimer?.cancel();
    _totpStandbyTimer = null;
    _appKeysUnlocked = false;
    _biometricKeyLoadedForStandby = false;
    _totpStandby = null;
    _activeApproverId = null;
    _activePhone = null;
    _replayLoaded = false;
    _consumedRequests.clear();
    _lastControlTs.clear();
    _processedNotices.clear();
    _lastReceiptHashes.clear();
    try {
      await _worker.lock();
    } on StateError {
      // Worker already disposed during container teardown.
    }
  }

  /// Ends the 60s foreground TOTP standby window (timer expiry, backgrounding, error, or
  /// manual close) and guarantees eviction of `approver_sig` from the worker isolate.
  Future<void> endTotpStandby() async {
    _totpStandbyTimer?.cancel();
    _totpStandbyTimer = null;
    _totpStandby = null;
    if (_biometricKeyLoadedForStandby) {
      _biometricKeyLoadedForStandby = false;
      try {
        await _worker.evictKey(_approverSigWorkerId);
      } on StateError {
        // Worker already disposed.
      }
    }
  }

  /// Wipes keys and disposes the worker isolate if owned by this service.
  Future<void> dispose() async {
    await lock();
    if (_ownsWorker) {
      await _worker.dispose();
    }
  }

  void _requireAppUnlocked() {
    if (!_appKeysUnlocked || _activeApproverId == null || _activePhone == null) {
      throw StateError('AgentApproverService is locked; call unlockForAppSession first');
    }
  }

  /// Executes [action] with biometric-gated `approver_sig` temporarily expanded in the
  /// worker isolate. Evicts `approver_sig` unconditionally in `finally` unless
  /// `actionSucceeded && keepLoadedAfter` (used strictly for armed 60s TOTP standby).
  Future<T> _withBiometricApproverSig<T>({
    required String biometricReason,
    required AgentSigningOperation operation,
    required Future<T> Function(String approverSigKeyId) action,
    PendingApprovalRequest? standbyChildRequest,
    bool keepLoadedAfter = false,
  }) async {
    _requireAppUnlocked();
    assertKeyRoleAllowed(ApproverKeyRole.approverSig, operation);

    final standby = _totpStandby;
    final canUseStandby =
        standbyChildRequest != null &&
        _biometricKeyLoadedForStandby &&
        standby != null &&
        standby.matchesChildRequest(standbyChildRequest, _nowUtc());

    if (!canUseStandby) {
      final generation = _lockGeneration;
      if (!_keyStore.hardwareEnforcesBiometrics) {
        final passed = await _biometricGate.authenticate(biometricReason);
        if (!passed) throw BiometricRequiredException(biometricReason);
        await _checkNotLocked(generation);
      }
      final sk = await _keyStore.loadBiometricApproverSigKey(_activeApproverId!, reason: biometricReason);
      if (sk == null) throw StateError('biometric approver_sig key not found for $_activeApproverId');
      try {
        await _checkNotLocked(generation);
        await _worker.unlockSigningKey(keyId: _approverSigWorkerId, suite: _activePhone!.sigSuite, privateKey: sk);
        await _checkNotLocked(generation);
      } finally {
        wipe(sk);
      }
    }

    var actionSucceeded = false;
    try {
      final result = await action(_approverSigWorkerId);
      actionSucceeded = true;
      return result;
    } finally {
      if (canUseStandby) {
        // Single-use standby consumed (whether action succeeded or failed): evict immediately.
        _totpStandbyTimer?.cancel();
        _totpStandbyTimer = null;
        _totpStandby = standby.copyWith(consumed: true, clearPending: true);
        _biometricKeyLoadedForStandby = false;
        await _worker.evictKey(_approverSigWorkerId);
      } else if (actionSucceeded && keepLoadedAfter) {
        _biometricKeyLoadedForStandby = true;
      } else {
        _biometricKeyLoadedForStandby = false;
        await _worker.evictKey(_approverSigWorkerId);
      }
    }
  }

  /// Requires biometric confirmation for sensitive management operations (e.g. revoking a runner).
  Future<void> confirmBiometric(String reason) async {
    final passed = await _biometricGate.authenticate(reason);
    if (!passed) throw BiometricRequiredException(reason);
  }

  // ── ApproverSet Hash-Chain & Device Proof-of-Possession (§3.2, §6.2) ──

  /// Signs the canonical device PoP (`"klavidor/v1/agent-approver-device-pop" || ...`)
  /// under `"agent-enroll-phone"` required by `POST /kem/v1/agents/enable`.
  Future<Uint8List> buildApproverDevicePop({
    required String accountId,
    required String dpopJkt,
    String biometricReason = 'Enable Klavidor Agent Access on this phone',
  }) async {
    _requireAppUnlocked();
    final phone = _activePhone!;
    final msg = concatBytes([
      label(_approverPopPrefix),
      uuidBytes(accountId),
      uuidBytes(phone.deviceId),
      uuidBytes(phone.approverId),
      utf8.encode(dpopJkt),
    ]);
    return _withBiometricApproverSig(
      biometricReason: biometricReason,
      operation: AgentSigningOperation.approverDevicePop,
      action: (keyId) => _worker.sign(keyId: keyId, context: SignContext.agentEnrollPhone, message: msg),
    );
  }

  /// Creates, biometric-signs, and off-isolate verifies the epoch-1 genesis `ApproverSet`.
  Future<({ApproverSetBody body, Uint8List bodyHash, Uint8List signedEnvelope})> createGenesisApproverSet({
    required String accountId,
    required int accountKeyVersion,
    String biometricReason = 'Enroll this phone as an Agent Access approver',
  }) async {
    _requireAppUnlocked();
    final phone = _activePhone!;
    final body = ApproverSetBody(
      sigSuite: phone.sigSuite,
      accountId: uuidBytes(accountId),
      accountKeyVersion: accountKeyVersion,
      approverEpoch: 1,
      prevApproverSetHash: Uint8List(32),
      signerApproverId: uuidBytes(phone.approverId),
      active: [phone.toApproverEntry()],
      revoked: const [],
      issuedAt: _nowSec(),
    );
    final bodyBytes = body.encode();
    final signed = await _withBiometricApproverSig(
      biometricReason: biometricReason,
      operation: AgentSigningOperation.approverSet,
      action: (keyId) async {
        final sig = await _worker.sign(keyId: keyId, context: SignContext.agentApproverSet, message: bodyBytes);
        return concatBytes([u8(phone.sigSuite.toWireByte()), lp(sig), lp(bodyBytes)]);
      },
    );
    final verified = await _worker.verifyInitialApproverSet(signed);
    return (body: verified.body, bodyHash: verified.bodyHash, signedEnvelope: signed);
  }

  /// Advances the `ApproverSet` hash chain (`epoch + 1`, committing `prevApproverSetHash`)
  /// to enroll a verified candidate phone and seals `ApproverSetBox`es for all [activeRunners].
  Future<ApproverSetTransition> enrollApprover({
    required ApproverSetBody current,
    required ApproverEntry candidate,
    List<PairedRunner> activeRunners = const [],
    Uint8List? enrollId,
    String biometricReason = 'Add backup phone as an approver',
  }) async {
    _requireAppUnlocked();
    if (current.active.length >= agent1MaxApprovers) {
      throw const MalformedException('maximum of 8 active approvers reached');
    }
    if (current.findActive(candidate.approverId) != null) {
      throw const MalformedException('candidate approverId is already active');
    }
    if (current.revoked.any((r) => constantTimeEquals(r, candidate.approverId))) {
      throw const CorruptedException('cannot resurrect permanently revoked approver tombstone');
    }
    final nextActive = [...current.active, candidate]..sort((a, b) => _compareRawBytes(a.approverId, b.approverId));
    return _advanceApproverSet(
      current: current,
      nextActive: nextActive,
      nextRevoked: current.revoked,
      activeRunners: activeRunners,
      enrollId: enrollId,
      biometricReason: biometricReason,
    );
  }

  /// Permanently revokes [targetApproverId] by appending a monotonic tombstone and
  /// advancing the `ApproverSet` hash chain (`epoch + 1`).
  Future<ApproverSetTransition> revokeApprover({
    required ApproverSetBody current,
    required String targetApproverId,
    List<PairedRunner> activeRunners = const [],
    String biometricReason = 'Remove enrolled approver phone',
  }) async {
    _requireAppUnlocked();
    final targetBytes = uuidBytes(targetApproverId);
    if (current.findActive(targetBytes) == null) {
      throw MalformedException('approver $targetApproverId is not currently active');
    }
    final nextActive = [
      for (final entry in current.active)
        if (!constantTimeEquals(entry.approverId, targetBytes)) entry,
    ];
    if (nextActive.isEmpty) {
      throw const MalformedException('cannot revoke the last active approver phone');
    }
    final nextRevoked = [...current.revoked, targetBytes]..sort(_compareRawBytes);
    return _advanceApproverSet(
      current: current,
      nextActive: nextActive,
      nextRevoked: nextRevoked,
      activeRunners: activeRunners,
      biometricReason: biometricReason,
    );
  }

  Future<ApproverSetTransition> _advanceApproverSet({
    required ApproverSetBody current,
    required List<ApproverEntry> nextActive,
    required List<Uint8List> nextRevoked,
    required List<PairedRunner> activeRunners,
    Uint8List? enrollId,
    required String biometricReason,
  }) async {
    final phone = _activePhone!;
    final prevHash = current.bodyHash();
    final nextBody = ApproverSetBody(
      sigSuite: phone.sigSuite,
      accountId: current.accountId,
      accountKeyVersion: current.accountKeyVersion,
      approverEpoch: current.approverEpoch + 1,
      prevApproverSetHash: prevHash,
      signerApproverId: uuidBytes(phone.approverId),
      active: nextActive,
      revoked: nextRevoked,
      issuedAt: _nowSec(),
    );
    final bodyBytes = nextBody.encode();
    final signed = await _withBiometricApproverSig(
      biometricReason: biometricReason,
      operation: AgentSigningOperation.approverSet,
      action: (keyId) async {
        final sig = await _worker.sign(keyId: keyId, context: SignContext.agentApproverSet, message: bodyBytes);
        return concatBytes([u8(phone.sigSuite.toWireByte()), lp(sig), lp(bodyBytes)]);
      },
    );
    // Self-verify the hash-chain transition off the UI isolate before publishing.
    final verified = await _worker.verifyNextApproverSet(current: current, currentHash: prevHash, nextSigned: signed);

    final runnerBoxes = <String, Uint8List>{};
    for (final runner in activeRunners) {
      if (runner.revoked) continue;
      final aad = concatBytes([current.accountId, uuidBytes(runner.runnerId), u64be(verified.body.approverEpoch)]);
      runnerBoxes[runner.runnerId] = await _worker.sealBox(
        publicKey: runner.runnerKxPk,
        context: SealContext.agentApproverBox,
        aad: aad,
        plaintext: signed,
      );
    }

    if (api != null) {
      await api!.updateApprovers(approverSetSigned: signed, enrollId: enrollId, runnerBoxes: runnerBoxes);
    }
    return ApproverSetTransition(body: verified.body, bodyHash: verified.bodyHash, signedEnvelope: signed, runnerBoxes: runnerBoxes);
  }

  // ── Multi-Phone Enrollment (`agent1/enroll-phone`, §4.5) ──────────────

  /// Candidate Phone 2 generates fresh split keys off-isolate, signs & MACs its
  /// `ApproverEntry` off-isolate, and returns the `klavidor-agent://enroll/v1?...` bundle.
  Future<EnrollCandidateBundle> createEnrollCandidate({
    required String deviceId,
    required String deviceLabel,
    String? approverId,
    bool uploadToServer = true,
  }) async {
    final material = await ApproverKeyMaterial.generateWithWorker(
      _worker,
      deviceId: deviceId,
      deviceLabel: deviceLabel,
      approverId: approverId,
      enrolledAt: _nowUtc(),
    );
    final enrollSecret = randomBytes(32);
    final enrollKeys = EnrollPhoneKeys.derive(enrollSecret);
    EnrollQrUri? qrUri;
    try {
      final entry = material.toApproverEntry();
      final pkHash = approverPkHash(entry);
      final signed = await _worker.signEnrollCandidate(
        entry: entry,
        candidateApproverSk: material.approverSigSk,
        kEnroll: enrollKeys.kEnroll,
      );
      qrUri = EnrollQrUri(enrollId: enrollKeys.enrollId, approverPkHash: pkHash, enrollSecret: enrollSecret);
      if (uploadToServer && api != null) {
        await api!.submitApproverEnrollment(
          enrollId: enrollKeys.enrollId,
          entryBytes: signed.entryBytes,
          signature: signed.signature,
          mac: signed.mac,
        );
      }
      return EnrollCandidateBundle(
        keyMaterial: material,
        keys: enrollKeys,
        qrUri: qrUri,
        entryBytes: signed.entryBytes,
        signature: signed.signature,
        mac: signed.mac,
      );
    } catch (_) {
      material.dispose();
      enrollKeys.dispose();
      if (qrUri != null) wipe(qrUri.enrollSecret);
      rethrow;
    } finally {
      wipe(enrollSecret);
    }
  }

  /// Existing Phone 1 scans Phone 2's `klavidor-agent://enroll/v1?...` QR code, verifies
  /// MAC, `approver_pk_hash`, and self-signature off-isolate, wipes `enrollSecret`, and
  /// returns the trusted [ApproverEntry].
  Future<({Uint8List enrollId, ApproverEntry candidate})> verifyEnrollCandidateFromQr({
    required String rawQrUri,
    Uint8List? entryBytes,
    Uint8List? signature,
    Uint8List? mac,
  }) async {
    final qr = EnrollQrUri.parse(rawQrUri);
    final enrollKeys = EnrollPhoneKeys.derive(qr.enrollSecret);
    try {
      final Uint8List rawEntry;
      final Uint8List rawSig;
      final Uint8List rawMac;
      if (entryBytes != null && signature != null && mac != null) {
        rawEntry = entryBytes;
        rawSig = signature;
        rawMac = mac;
      } else if (api != null) {
        final fetched = await api!.fetchApproverEnrollment(qr.enrollId);
        rawEntry = fetched.entryBytes;
        rawSig = fetched.signature;
        rawMac = fetched.mac;
      } else {
        throw StateError('either candidate bytes or AgentAccessApi must be supplied');
      }
      final entry = await _worker.verifyEnrollCandidate(
        entryBytes: rawEntry,
        signature: rawSig,
        mac: rawMac,
        kEnroll: enrollKeys.kEnroll,
        expectedPkHash: qr.approverPkHash,
      );
      return (enrollId: Uint8List.fromList(qr.enrollId), candidate: entry);
    } finally {
      enrollKeys.dispose();
      wipe(qr.enrollSecret);
    }
  }

  // ── QR Pairing (`agent1/pair`, §4.3) ──────────────────────────────────

  /// Parses and cryptographically checks `klavidor-agent://pair/v1?...`.
  PairingQrUri parsePairingQr(String rawUri) => PairingQrUri.parse(rawUri);

  /// Step 3 of QR pairing: builds, biometric-signs (`"agent-pair-phone"`), and MACs
  /// `PhonePairInitBody`, optionally posting to `POST /kem/v1/agents/pair`.
  Future<OpenedQrPairing> createPhonePairInit({
    required PairingQrUri qr,
    required String accountId,
    required int accountKeyVersion,
    required Uint8List accountBundleFingerprint,
    required Uint8List approverSetSigned,
    required String accountDisplayName,
    String? expectedServerOrigin,
    int ttlSec = 180,
    int? qrCreatedAt,
    bool uploadToServer = true,
    String biometricReason = 'Start pairing computer runner',
  }) async {
    _requireAppUnlocked();
    final requiredOrigin = (expectedServerOrigin ?? pinnedServerOrigin ?? api?.serverOrigin ?? '').trim();
    if (requiredOrigin.isEmpty) {
      throw const MalformedException('expectedServerOrigin is required to pair a runner');
    }
    if (qr.serverOrigin != requiredOrigin) {
      throw CorruptedException('pairing QR serverOrigin ${qr.serverOrigin} does not match pinned origin $requiredOrigin');
    }
    if (accountBundleFingerprint.length != 64 || accountBundleFingerprint.every((b) => b == 0)) {
      throw const MalformedException('accountBundleFingerprint must be a non-zero 64-byte fingerprint');
    }
    final phone = _activePhone!;
    final accountBytes = uuidBytes(accountId);
    final keys = PairingKeys.derive(qr.pairingSecret);
    try {
      final now = _nowSec();
      final body = PhonePairInitBody(
        sigSuite: phone.sigSuite,
        serverOrigin: qr.serverOrigin,
        pairingId: qr.pairingId,
        accountId: accountBytes,
        accountKeyVersion: accountKeyVersion,
        accountBundleFingerprint: accountBundleFingerprint,
        enrollingApproverId: uuidBytes(phone.approverId),
        runnerPkHash: qr.runnerPkHash,
        approverSetSigned: approverSetSigned,
        accountDisplayName: accountDisplayName,
        phoneDisplayName: phone.deviceLabel,
        issuedAt: now,
        expiresAt: now + ttlSec,
      );
      final bodyBytes = body.encode();
      final phoneSig = await _withBiometricApproverSig(
        biometricReason: biometricReason,
        operation: AgentSigningOperation.phonePairInit,
        action: (keyId) => _worker.sign(keyId: keyId, context: SignContext.agentPairPhone, message: bodyBytes),
      );
      final phoneMac = Uint8List.fromList(
        hash.Hmac(hash.sha256, keys.kPairPhone).convert(concatBytes([lp(bodyBytes), lp(phoneSig)])).bytes,
      );
      if (uploadToServer && api != null) {
        await api!.openPairingSlot(
          pairingId: qr.pairingId,
          pollVerifierBytes: keys.pollVerifier,
          phoneInitBody: bodyBytes,
          phoneSig: phoneSig,
          phoneMac: phoneMac,
          qrCreatedAt: qrCreatedAt,
        );
      }
      return OpenedQrPairing(
        qr: qr,
        accountId: accountBytes,
        keys: keys,
        phoneInitBodyBytes: bodyBytes,
        phoneSig: phoneSig,
        phoneMac: phoneMac,
      );
    } catch (_) {
      keys.dispose();
      wipe(qr.pairingSecret);
      rethrow;
    }
  }

  /// Step 5 of QR pairing: verifies `runner_mac` and `runner_sig` off-isolate, computes
  /// RFC 7638 `jwk_thumbprint(commit.dpopJwkJson)`, asserts account/origin/timestamp/binding
  /// and `runner_pk_hash == qr.runnerPkHash`, and returns the exact 10-digit confirmation code (§4.3).
  Future<({RunnerPairCommitBody commit, String checkCode, String dpopJkt})> verifyRunnerPairCommit({
    required OpenedQrPairing opened,
    required Uint8List runnerCommitBodyBytes,
    required Uint8List runnerSig,
    required Uint8List runnerMac,
    String? expectedDpopJkt,
  }) async {
    final commit = await _worker.verifyRunnerPairCommit(
      bodyBytes: runnerCommitBodyBytes,
      runnerSig: runnerSig,
      runnerMac: runnerMac,
      kPairRunner: opened.keys.kPairRunner,
    );
    if (commit.serverOrigin != opened.qr.serverOrigin ||
        !constantTimeEquals(commit.pairingId, opened.qr.pairingId) ||
        !constantTimeEquals(commit.accountId, opened.accountId)) {
      throw const CorruptedException('RunnerPairCommit origin, pairing_id, or account_id mismatch');
    }
    if ((commit.issuedAt - _nowSec()).abs() > 300) {
      throw const CorruptedException('RunnerPairCommit issued_at outside ±300s freshness window');
    }
    final expectedPhoneHash = Uint8List.fromList(hash.sha256.convert(opened.phoneInitBodyBytes).bytes);
    if (!constantTimeEquals(commit.phoneBindingHash, expectedPhoneHash)) {
      throw const CorruptedException('RunnerPairCommit phone_binding_hash mismatch');
    }
    // Derive RFC 7638 JWK thumbprint directly from the signed JWK JSON (never trust external jkt blindly).
    final computedJkt = computeDpopJwkThumbprint(commit.dpopJwkJson);
    if (expectedDpopJkt != null && !constantTimeEquals(utf8.encode(computedJkt), utf8.encode(expectedDpopJkt))) {
      throw const CorruptedException('RunnerPairCommit DPoP JWK thumbprint mismatch');
    }
    final computedPkHash = runnerPkHash(
      runnerId: commit.runnerId,
      sigSuite: commit.sigSuite,
      runnerSigPk: commit.runnerSigPk,
      kxSuite: commit.kxSuite,
      runnerKxPk: commit.runnerKxPk,
      dpopJktAscii: computedJkt,
    );
    if (!constantTimeEquals(computedPkHash, opened.qr.runnerPkHash)) {
      throw const CorruptedException('RunnerPairCommit runner_pk_hash does not match scanned QR');
    }
    final code = pairingCheckCode(opened.phoneInitBodyBytes, runnerCommitBodyBytes);
    return (commit: commit, checkCode: code, dpopJkt: computedJkt);
  }

  /// Activates a verified QR pairing after human check-code verification & biometric prompt.
  Future<PairedRunner> activateQrPairing({
    required OpenedQrPairing opened,
    required RunnerPairCommitBody commit,
    required String dpopJkt,
    required int currentApproverEpoch,
    String? customLabel,
    bool uploadToServer = true,
    String biometricReason = 'Confirm 10-digit code and pair runner',
  }) async {
    final ok = await _biometricGate.authenticate(biometricReason);
    if (!ok) throw BiometricRequiredException(biometricReason);
    if (uploadToServer && api != null) {
      await api!.activatePairingSlot(opened.qr.pairingId);
    }
    opened.dispose();
    final now = _nowUtc();
    return PairedRunner(
      runnerId: uuidText(commit.runnerId),
      label: (customLabel != null && customLabel.trim().isNotEmpty) ? customLabel.trim() : commit.runnerHostname,
      hostname: commit.runnerHostname,
      osSummary: commit.osSummary,
      sigSuite: commit.sigSuite,
      runnerSigPk: commit.runnerSigPk,
      kxSuite: commit.kxSuite,
      runnerKxPk: commit.runnerKxPk,
      dpopJkt: dpopJkt,
      pairedAt: now,
      lastContactAt: now,
      leaseExpiresAt: now.add(agentLeaseMaxDuration),
      pinnedApproverEpoch: currentApproverEpoch,
    );
  }

  // ── 7-Word Vaudenay SAS Camera-Less Pairing (§4.4) ────────────────────

  /// Step A of sequential Vaudenay SAS: generates fresh 32 B `r_phone`, signs
  /// `PhonePairInitBody`, computes `C_phone = sasPhoneCommit(...)`, and posts to `/pair/sas/commit`.
  Future<StartedSasPairing> startSasPhoneCommit({
    required Uint8List sasId,
    required String serverOrigin,
    required String accountId,
    required int accountKeyVersion,
    required Uint8List accountBundleFingerprint,
    required Uint8List approverSetSigned,
    required String accountDisplayName,
    int ttlSec = 300,
    bool uploadToServer = true,
    String biometricReason = 'Start camera-less runner pairing',
  }) async {
    _requireAppUnlocked();
    final requiredOrigin = (pinnedServerOrigin ?? api?.serverOrigin ?? '').trim();
    if (requiredOrigin.isNotEmpty && serverOrigin != requiredOrigin) {
      throw CorruptedException('SAS serverOrigin $serverOrigin does not match pinned origin $requiredOrigin');
    }
    if (accountBundleFingerprint.length != 64 || accountBundleFingerprint.every((b) => b == 0)) {
      throw const MalformedException('accountBundleFingerprint must be a non-zero 64-byte fingerprint');
    }
    final phone = _activePhone!;
    final accountBytes = uuidBytes(accountId);
    final now = _nowSec();
    final rPhone = randomBytes(32);
    try {
      final body = PhonePairInitBody(
        sigSuite: phone.sigSuite,
        serverOrigin: serverOrigin,
        pairingId: sasId,
        accountId: accountBytes,
        accountKeyVersion: accountKeyVersion,
        accountBundleFingerprint: accountBundleFingerprint,
        enrollingApproverId: uuidBytes(phone.approverId),
        runnerPkHash: Uint8List(32), // SAS binds runner keys via sequential commitment + 7-word SAS.
        approverSetSigned: approverSetSigned,
        accountDisplayName: accountDisplayName,
        phoneDisplayName: phone.deviceLabel,
        issuedAt: now,
        expiresAt: now + ttlSec,
      );
      final bodyBytes = body.encode();
      final phoneSig = await _withBiometricApproverSig(
        biometricReason: biometricReason,
        operation: AgentSigningOperation.phonePairInit,
        action: (keyId) => _worker.sign(keyId: keyId, context: SignContext.agentPairPhone, message: bodyBytes),
      );
      final cPhone = sasPhoneCommit(phoneInitBody: bodyBytes, phoneSig: phoneSig, rPhone: rPhone);
      if (uploadToServer && api != null) {
        await api!.sasCommit(sasId: sasId, cPhone: cPhone);
      }
      return StartedSasPairing(
        sasId: Uint8List.fromList(sasId),
        serverOrigin: serverOrigin,
        accountId: accountBytes,
        phoneInitBodyBytes: bodyBytes,
        phoneSig: phoneSig,
        rPhone: rPhone,
        cPhone: cPhone,
      );
    } catch (_) {
      wipe(rPhone);
      rethrow;
    }
  }

  /// Steps C & D of sequential Vaudenay SAS: validates `rRunner`, origin, account,
  /// timestamp, `C_phone` binding, JWK thumbprint, and runner signature BEFORE revealing
  /// `(phoneInitBody, phoneSig, rPhone)`, then derives the exact 7 EFF words (~90.4 bits).
  Future<({RunnerPairCommitBody commit, String dpopJkt, List<int> wordIndexes, List<String> words})> openSasAndDeriveWords({
    required StartedSasPairing started,
    required Uint8List runnerCommitBodyBytes,
    required Uint8List runnerSig,
    required Uint8List rRunner,
    required List<String> effWordList,
    bool uploadRevealToServer = true,
  }) async {
    if (effWordList.length != 7776) {
      throw ArgumentError.value(effWordList.length, 'effWordList', 'EFF large wordlist must have 7776 entries');
    }
    if (rRunner.length != 32) {
      throw MalformedException('rRunner must be exactly 32 bytes, got ${rRunner.length}');
    }
    final commit = RunnerPairCommitBody.decode(runnerCommitBodyBytes);
    if (!constantTimeEquals(commit.pairingId, started.sasId) ||
        !constantTimeEquals(commit.phoneBindingHash, started.cPhone) ||
        commit.serverOrigin != started.serverOrigin ||
        !constantTimeEquals(commit.accountId, started.accountId)) {
      throw const CorruptedException('SAS runner commit does not bind C_phone, serverOrigin, or accountId');
    }
    if ((commit.issuedAt - _nowSec()).abs() > 300) {
      throw const CorruptedException('SAS runner commit issued_at outside ±300s freshness window');
    }
    final dpopJkt = computeDpopJwkThumbprint(commit.dpopJwkJson);
    final sigOk = await _worker.verify(
      publicKey: commit.runnerSigPk,
      context: SignContext.agentPairRunner,
      message: runnerCommitBodyBytes,
      signature: runnerSig,
    );
    if (!sigOk) throw const CorruptedException('SAS runner commit signature failed');

    // Only reveal (phoneInitBody, phoneSig, rPhone) AFTER runner commit is fully validated!
    if (uploadRevealToServer && api != null) {
      await api!.sasReveal(
        sasId: started.sasId,
        phoneInitBody: started.phoneInitBodyBytes,
        phoneSig: started.phoneSig,
        rPhone: started.rPhone,
      );
    }

    final indexes = sasWordIndexes(
      cPhone: started.cPhone,
      rPhone: started.rPhone,
      rRunner: rRunner,
      phoneInitBody: started.phoneInitBodyBytes,
      runnerCommitBody: runnerCommitBodyBytes,
    );
    final words = [for (final idx in indexes) effWordList[idx]];
    return (commit: commit, dpopJkt: dpopJkt, wordIndexes: indexes, words: words);
  }

  /// Constant-time verification of the 7 EFF SAS words typed by the user (§4.4 Step E).
  bool verifySasWords({required List<String> expectedWords, required List<String> typedWords}) {
    if (expectedWords.length != 7 || typedWords.length != 7) return false;
    var ok = 1;
    for (var i = 0; i < 7; i++) {
      final a = utf8.encode(expectedWords[i].trim().toLowerCase());
      final b = utf8.encode(typedWords[i].trim().toLowerCase());
      ok &= constantTimeEquals(a, b) ? 1 : 0;
    }
    return ok == 1;
  }

  /// Step E of Vaudenay SAS: activates the runner after verifying all 7 typed words + biometrics.
  Future<PairedRunner> activateSasPairing({
    required StartedSasPairing started,
    required RunnerPairCommitBody commit,
    required List<String> expectedWords,
    required List<String> typedWords,
    required String dpopJkt,
    required int currentApproverEpoch,
    String? customLabel,
    bool uploadToServer = true,
    String biometricReason = 'Confirm 7-word phrase and pair runner',
  }) async {
    if (!verifySasWords(expectedWords: expectedWords, typedWords: typedWords)) {
      throw const CorruptedException('SAS 7-word confirmation phrase does not match');
    }
    final ok = await _biometricGate.authenticate(biometricReason);
    if (!ok) throw BiometricRequiredException(biometricReason);
    if (uploadToServer && api != null) {
      await api!.sasActivate(started.sasId);
    }
    started.dispose();
    final now = _nowUtc();
    return PairedRunner(
      runnerId: uuidText(commit.runnerId),
      label: (customLabel != null && customLabel.trim().isNotEmpty) ? customLabel.trim() : commit.runnerHostname,
      hostname: commit.runnerHostname,
      osSummary: commit.osSummary,
      sigSuite: commit.sigSuite,
      runnerSigPk: commit.runnerSigPk,
      kxSuite: commit.kxSuite,
      runnerKxPk: commit.runnerKxPk,
      dpopJkt: dpopJkt,
      pairedAt: now,
      lastContactAt: now,
      leaseExpiresAt: now.add(agentLeaseMaxDuration),
      pinnedApproverEpoch: currentApproverEpoch,
    );
  }

  // ── End-to-End Request Decryption & Strict Authorization (§5.3) ───────

  /// Decrypts and verifies an incoming sealed `AgentRequest` off the UI thread using
  /// the unlocked `approver_kx` key, strictly enforcing:
  /// - Account binding (`accountId == currentApprovers.accountId`)
  /// - Non-empty pinned `expectedServerOrigin` match
  /// - Replay protection, runner epoch, and TTL bounds
  /// - Active, enabled, non-paused agent membership on [runner]
  /// - Matching authorized [CapabilityGrant] & target host allowlist
  /// - Never downgrading `profileRun` below Class C when no explicit grant specifies otherwise
  Future<PendingApprovalRequest> openPendingRequest({
    required String accountId,
    required PairedRunner runner,
    required String requestId,
    required List<int> bodyCt,
    required List<int> keyBox,
    required ApproverSetBody currentApprovers,
    String? expectedServerOrigin,
    required List<CapabilityGrant> grants,
  }) async {
    _requireAppUnlocked();
    await _ensureReplayLoaded();
    if (runner.revoked) {
      throw const CorruptedException('cannot open request from revoked runner');
    }
    final accountBytes = uuidBytes(accountId);
    if (!constantTimeEquals(accountBytes, currentApprovers.accountId)) {
      throw const CorruptedException('accountId does not match current ApproverSet');
    }
    final requiredOrigin = (expectedServerOrigin ?? pinnedServerOrigin ?? api?.serverOrigin ?? '').trim();
    if (requiredOrigin.isEmpty) {
      throw const MalformedException('expectedServerOrigin must be pinned before opening agent requests');
    }
    if (_consumedRequests.containsKey(requestId)) {
      throw ReplayRequestException(requestId);
    }

    final phone = _activePhone!;
    final opened = await _worker.openRequest(
      approverKxKeyId: _approverKxWorkerId,
      accountId: accountBytes,
      runnerId: uuidBytes(runner.runnerId),
      requestId: uuidBytes(requestId),
      approverId: uuidBytes(phone.approverId),
      runnerSigPk: runner.runnerSigPk,
      bodyCt: bodyCt,
      keyBox: keyBox,
    );
    final body = opened.body;

    if (body.serverOrigin != requiredOrigin) {
      throw CorruptedException('request serverOrigin ${body.serverOrigin} does not match $requiredOrigin');
    }

    // Stale-runner epoch check (§3.2 rule 3): phone MUST refuse to approve if runner is behind.
    if (body.runnerApproverEpoch < currentApprovers.approverEpoch) {
      throw StaleRunnerEpochException(
        runnerId: runner.runnerId,
        runnerEpoch: body.runnerApproverEpoch,
        currentEpoch: currentApprovers.approverEpoch,
      );
    }
    if (body.runnerApproverEpoch > currentApprovers.approverEpoch) {
      throw const CorruptedException('request runner_approver_epoch exceeds local ApproverSet epoch');
    }

    // TTL validation (§5.3).
    final now = _nowUtc();
    final nowSec = now.millisecondsSinceEpoch ~/ 1000;
    final expiresAt = DateTime.fromMillisecondsSinceEpoch(body.expiresAt * 1000, isUtc: true);
    final createdAt = DateTime.fromMillisecondsSinceEpoch(body.createdAt * 1000, isUtc: true);
    if (nowSec >= body.expiresAt) {
      throw ExpiredRequestException(requestId, expiresAt);
    }
    if (body.createdAt > nowSec + 300) {
      throw const CorruptedException('request created_at is too far in the future');
    }

    // Agent authorization: reject unknown, disabled, or paused agents.
    final agentId = uuidText(body.agentId);
    final agent = runner.agents.where((a) => a.agentId == agentId).firstOrNull;
    if (agent == null || !agent.enabled) {
      throw UnauthorizedAgentRequestException('agent $agentId is unknown or disabled on runner ${runner.runnerId}');
    }
    if (agent.isPausedAt(now)) {
      throw UnauthorizedAgentRequestException('agent ${agent.label} is currently paused');
    }

    // Grant, action-kind/security-class binding, and target host authorization (fail closed).
    final matchingGrant = grants.where((g) => g.handle == body.grantHandle && g.allowedAgentIds.contains(agentId)).firstOrNull;
    final requiredGrantClass = _requiredGrantSecurityClassFor(body.actionKind);
    if (body.actionKind == ActionKind.browserCreateLogin) {
      if (!agent.allowCreateLogin) {
        throw UnauthorizedAgentRequestException('agent ${agent.label} is not allowed to create website logins');
      }
      if (!agent.allowedClasses.contains(SecurityClass.classB)) {
        throw UnauthorizedAgentRequestException('agent ${agent.label} is not authorized for security class classB');
      }
      if (matchingGrant != null) {
        if (matchingGrant.securityClass != SecurityClass.classB) {
          throw UnauthorizedAgentRequestException(
            'grant "${matchingGrant.handle}" (${matchingGrant.securityClass.name}) is incompatible with ${body.actionKind.name}',
          );
        }
        if (!matchingGrant.allowsTargetHost(body.verifiedTarget)) {
          throw UnauthorizedAgentRequestException('target ${body.verifiedTarget} is outside grant hosts');
        }
      }
    } else {
      if (matchingGrant == null) {
        throw UnauthorizedAgentRequestException('grant "${body.grantHandle}" is not assigned to agent ${agent.label}');
      }
      if (matchingGrant.securityClass != requiredGrantClass) {
        throw UnauthorizedAgentRequestException(
          'action ${body.actionKind.name} requires ${requiredGrantClass.name} grant, but "${matchingGrant.handle}" is ${matchingGrant.securityClass.name}',
        );
      }
      if (!agent.allowedClasses.contains(requiredGrantClass)) {
        throw UnauthorizedAgentRequestException('agent ${agent.label} is not authorized for security class ${requiredGrantClass.name}');
      }
      if (!matchingGrant.allowsTargetHost(body.verifiedTarget)) {
        throw UnauthorizedAgentRequestException('target "${body.verifiedTarget}" is not in grant "${matchingGrant.handle}" allowed hosts');
      }
    }

    final hasParent = (body.flags & Agent1RequestFlags.parentRequestPresent) != 0;
    final parentId = hasParent ? uuidText(body.parentRequestId) : null;

    // Validate child `totp_code` WYSIWYS binding (§5.2).
    if (body.actionKind == ActionKind.totpCode) {
      if (!hasParent || (body.flags & Agent1RequestFlags.wysiwysPresent) == 0) {
        throw const CorruptedException('totp_code request missing parent_request_id or WYSIWYS digest');
      }
      final expectedDigest = wysiwysTotpDigest(parentRequestId: body.parentRequestId, signInHost: body.verifiedTarget);
      if (!constantTimeEquals(expectedDigest, body.actionDigest)) {
        throw const CorruptedException('totp_code action_digest does not bind parent_request_id and sign_in_host');
      }
    }

    // Bind securityClass strictly to the validated action kind (never downgraded by a mismatched grant).
    final securityClass = _defaultSecurityClassFor(body.actionKind);
    final isFirstTime = !agent.hasSeenTarget(body.verifiedTarget);

    return PendingApprovalRequest(
      requestId: requestId,
      accountId: accountId,
      runnerId: runner.runnerId,
      runnerLabel: runner.label,
      agentId: agentId,
      agentName: agent.label,
      grantHandle: body.grantHandle,
      itemId: matchingGrant?.itemId ?? uuidText(Uint8List(16)),
      verifiedTarget: body.verifiedTarget,
      actionKind: body.actionKind,
      securityClass: securityClass,
      isFirstTime: isFirstTime,
      sandboxVerified: (body.flags & Agent1RequestFlags.sandboxVerified) != 0,
      rawCdpRequested: (body.flags & Agent1RequestFlags.rawCdpRequested) != 0,
      wysiwysPresent: (body.flags & Agent1RequestFlags.wysiwysPresent) != 0,
      parentRequestId: parentId,
      hasTotpForBrowserLogin: body.actionKind == ActionKind.browserSignIn && (matchingGrant?.hasTotp ?? false),
      summaryFields: body.summaryFields,
      agentReason: body.agentReason,
      actionDigest: body.actionDigest,
      requestBodyHash: opened.bodyHash,
      oneTimeKx1PublicKey: body.oneTimeKx1PublicKey,
      requestedDurationSec: body.requestedDurationSec,
      runnerApproverEpoch: body.runnerApproverEpoch,
      createdAt: createdAt,
      expiresAt: expiresAt,
      rawRequest: body,
    );
  }

  // ── Uniform 34,397 B AgentRelease Sealing (§5.4) ──────────────────────

  /// Signs and seals an exact **`34,397 B`** `AgentRelease` for Approve, Approve & narrow,
  /// Deny, or Deny & pause 10m.
  ///
  /// - Strictly rejects `ApproverKeyRole.leaseSig` with [AgentKeyRoleViolation].
  /// - Persists consumed `request_id` durably BEFORE returning/uploading.
  /// - Zeroizes secret payload buffers in `finally` on both success and failure.
  /// - Enforces full-scope 6-field binding on 60s foreground TOTP standby and guarantees
  ///   eviction of `approver_sig` on expiry, error, or failed upload.
  Future<SealedReleaseResult> sealRelease({
    required PendingApprovalRequest request,
    required Decision decision,
    required ApproverSetBody currentApprovers,
    ApproverKeyRole keyRole = ApproverKeyRole.approverSig,
    ApprovalNarrowingSelection? narrowing,
    SecurityClass? securityClassOverride,
    PayloadKind? payloadKindOverride,
    Uint8List? payloadBytes,
    Map<String, Object?> baseScope = const {},
    int grantMaxDurationSec = 3600,
    bool wipeOnLock = true,
    bool grantRawCdp = false,
    bool uploadToServer = false,
  }) async {
    _requireAppUnlocked();
    await _ensureReplayLoaded();
    // Hard key-role enforcement: lease_sig can NEVER sign AgentRelease.
    assertKeyRoleAllowed(keyRole, AgentSigningOperation.agentRelease);

    if (_consumedRequests.containsKey(request.requestId)) {
      throw ReplayRequestException(request.requestId);
    }
    if (request.runnerApproverEpoch != currentApprovers.approverEpoch) {
      throw StaleRunnerEpochException(
        runnerId: request.runnerId,
        runnerEpoch: request.runnerApproverEpoch,
        currentEpoch: currentApprovers.approverEpoch,
      );
    }

    final now = _nowUtc();
    final nowSec = now.millisecondsSinceEpoch ~/ 1000;
    if (decision == Decision.approve && !request.canApproveAt(now)) {
      throw RequestNearExpiryException(request.requestId);
    }

    final phone = _activePhone!;
    final selection = narrowing ?? ApprovalNarrowingSelection.empty;
    final SecurityClass effectiveClass;
    final PayloadKind effectivePayloadKind;
    final Uint8List effectivePayload;
    final Uint8List effectivePolicyJson;
    final Uint8List effectiveItemId;
    final Uint8List effectiveActionDigest;
    final int narrowedFlags;
    final int expiresAtSec;

    if (decision == Decision.deny || decision == Decision.denyAndPause10m) {
      effectiveClass = SecurityClass.none;
      effectivePayloadKind = PayloadKind.emptyDeny;
      effectivePayload = Uint8List(0);
      effectivePolicyJson = Uint8List(0);
      effectiveItemId = Uint8List(16);
      effectiveActionDigest = Uint8List(32);
      narrowedFlags = 0;
      expiresAtSec = 0;
    } else {
      effectiveClass = securityClassOverride ?? request.securityClass;
      effectivePayloadKind = payloadKindOverride ?? _defaultPayloadKindFor(request.actionKind);
      effectivePayload = Uint8List.fromList(payloadBytes ?? const <int>[]);
      effectiveItemId = effectivePayloadKind == PayloadKind.profilePinAck ? Uint8List(16) : uuidBytes(request.itemId);
      effectiveActionDigest = request.wysiwysPresent ? Uint8List.fromList(request.actionDigest) : Uint8List(32);

      // The same terms the approval screen showed
      final terms = selection.terms(
        securityClass: effectiveClass,
        requestedDurationSec: request.requestedDurationSec,
        grantMaxDurationSec: grantMaxDurationSec,
        baseScope: baseScope,
      );
      final allowRawCdp = grantRawCdp && request.rawCdpRequested && request.actionKind == ActionKind.browserSignIn;
      narrowedFlags = terms.selection.toReleaseFlags(wipeOnLock: wipeOnLock, rawCdpGranted: allowRawCdp);

      if (effectiveClass == SecurityClass.classA || effectiveClass == SecurityClass.none) {
        expiresAtSec = 0;
        effectivePolicyJson = Uint8List(0);
      } else {
        expiresAtSec = nowSec + terms.durationSec;
        effectivePolicyJson = terms.scope.isEmpty ? Uint8List(0) : Uint8List.fromList(utf8.encode(jsonEncode(terms.scope)));
      }
    }

    AgentReleaseBody? releaseBody;
    try {
      releaseBody = AgentReleaseBody(
        sigSuite: phone.sigSuite,
        requestBodyHash: request.requestBodyHash,
        accountId: uuidBytes(request.accountId),
        runnerId: uuidBytes(request.runnerId),
        requestId: uuidBytes(request.requestId),
        approverId: uuidBytes(phone.approverId),
        approverEpoch: currentApprovers.approverEpoch,
        decision: decision,
        securityClass: effectiveClass,
        itemId: effectiveItemId,
        actionDigestBound: effectiveActionDigest,
        narrowedFlags: narrowedFlags,
        issuedAt: nowSec,
        expiresAt: expiresAtSec,
        narrowedPolicyJson: effectivePolicyJson,
        payloadKind: effectivePayloadKind,
        payloadBytes: effectivePayload,
      );

      final shouldArmTotpStandby =
          decision == Decision.approve && request.actionKind == ActionKind.browserSignIn && request.hasTotpForBrowserLogin;
      final standbyChild = decision == Decision.approve && request.actionKind == ActionKind.totpCode ? request : null;

      final reason = switch (decision) {
        Decision.approve => 'Approve ${request.agentName} for ${request.verifiedTarget}',
        Decision.deny => 'Deny ${request.agentName} request',
        Decision.denyAndPause10m => 'Deny and pause ${request.agentName} for 10 minutes',
      };

      final sealedBody = releaseBody;
      final releaseBox = await _withBiometricApproverSig(
        biometricReason: reason,
        operation: AgentSigningOperation.agentRelease,
        standbyChildRequest: standbyChild,
        keepLoadedAfter: shouldArmTotpStandby,
        action: (keyId) =>
            _worker.sealRelease(approverSigKeyId: keyId, release: sealedBody, oneTimeKx1PublicKey: request.oneTimeKx1PublicKey),
      );

      assert(releaseBox.length == agent1ReleaseBoxLength);

      // Persist consumed request_id before uploading/returning (§1.4 rule 5).
      _consumedRequests[request.requestId] = request.expiresAt.millisecondsSinceEpoch ~/ 1000;
      await _persistReplay();

      if (uploadToServer && api != null) {
        try {
          await api!.submitRelease(requestId: request.requestId, releaseBox: releaseBox);
        } catch (_) {
          if (shouldArmTotpStandby) {
            await endTotpStandby();
          }
          rethrow;
        }
      }

      TotpStandbySession? armedStandby;
      if (shouldArmTotpStandby) {
        armedStandby = TotpStandbySession(
          parentRequestId: request.requestId,
          runnerId: request.runnerId,
          agentId: request.agentId,
          agentName: request.agentName,
          signInHost: request.verifiedTarget,
          itemId: request.itemId,
          startedAt: now,
          expiresAt: now.add(agentTotpStandbyDuration),
        );
        _totpStandby = armedStandby;
        _totpStandbyTimer?.cancel();
        _totpStandbyTimer = Timer(agentTotpStandbyDuration, () => unawaited(endTotpStandby()));
      }

      return SealedReleaseResult(releaseBody: sealedBody, releaseBox: releaseBox, armedTotpStandby: armedStandby);
    } finally {
      // Wipe transient plaintext secret buffers unconditionally on both success and failure.
      wipe(effectivePayload);
      releaseBody?.dispose();
    }
  }

  // ── RunnerControl: LeaseRefresh, AgentStop, AgentUnpause (§5.5) ───────

  /// Builds and seals a constant-size **`9,821 B`** `RunnerControl` box.
  ///
  /// Strictly enforces:
  /// - `ControlKind.agentUnpause` requires biometric `ApproverKeyRole.approverSig` (rejects `leaseSig`).
  /// - `ControlKind.leaseRefresh` and `ControlKind.agentStop` default to non-biometric `leaseSig`.
  Future<({RunnerControlBody control, Uint8List controlBox})> sealControl({
    required String accountId,
    required PairedRunner runner,
    required int currentApproverEpoch,
    required ControlKind controlKind,
    ApproverKeyRole? keyRole,
    int targetScope = 0x00,
    String? targetId,
    int reasonCode = 0x00,
    String? controlId,
    bool uploadToServer = false,
  }) async {
    _requireAppUnlocked();
    await _ensureReplayLoaded();
    final effectiveRole = keyRole ?? (controlKind == ControlKind.agentUnpause ? ApproverKeyRole.approverSig : ApproverKeyRole.leaseSig);
    final op = switch (controlKind) {
      ControlKind.agentStop => AgentSigningOperation.agentStop,
      ControlKind.leaseRefresh => AgentSigningOperation.leaseRefresh,
      ControlKind.agentUnpause => AgentSigningOperation.agentUnpause,
    };
    assertKeyRoleAllowed(effectiveRole, op);

    final phone = _activePhone!;
    final cid = controlId ?? _uuid.v4();
    var issuedAt = _nowSec();
    final prevTs = _lastControlTs[runner.runnerId];
    if (prevTs != null && issuedAt < prevTs) {
      issuedAt = prevTs;
    }
    _lastControlTs[runner.runnerId] = issuedAt;
    await _persistReplay();

    final signerKeyKind = effectiveRole == ApproverKeyRole.leaseSig ? ControlSignerKey.leaseSig : ControlSignerKey.approverSig;
    final control = RunnerControlBody(
      sigSuite: phone.sigSuite,
      accountId: uuidBytes(accountId),
      runnerId: uuidBytes(runner.runnerId),
      approverId: uuidBytes(phone.approverId),
      approverEpoch: currentApproverEpoch,
      controlId: uuidBytes(cid),
      controlKind: controlKind,
      signerKeyKind: signerKeyKind,
      targetScope: targetScope,
      targetId: targetId == null ? Uint8List(16) : uuidBytes(targetId),
      reasonCode: reasonCode,
      issuedAt: issuedAt,
    );

    final Uint8List controlBox;
    if (effectiveRole == ApproverKeyRole.leaseSig) {
      // Non-biometric app-unlock key: fast background LeaseRefresh / immediate AgentStop.
      controlBox = await _worker.sealControl(signingKeyId: _leaseSigWorkerId, control: control, runnerKxPk: runner.runnerKxPk);
    } else {
      final bioReason = switch (controlKind) {
        ControlKind.agentUnpause => 'Unpause agent on ${runner.label}',
        ControlKind.agentStop => 'Stop agent activity on ${runner.label}',
        ControlKind.leaseRefresh => 'Refresh runner contact lease for ${runner.label}',
      };
      controlBox = await _withBiometricApproverSig(
        biometricReason: bioReason,
        operation: op,
        action: (keyId) => _worker.sealControl(signingKeyId: keyId, control: control, runnerKxPk: runner.runnerKxPk),
      );
    }

    assert(controlBox.length == agent1ControlBoxLength);
    if (uploadToServer && api != null) {
      await api!.sendControl(runnerId: runner.runnerId, controlId: cid, controlBox: controlBox);
    }
    return (control: control, controlBox: controlBox);
  }

  /// Automatically refreshes every active non-revoked runner whose lease has `< 3 days`
  /// remaining using non-biometric `lease_sig` (§3.3). Returns refreshed runner IDs & boxes.
  Future<Map<String, ({RunnerControlBody control, Uint8List controlBox})>> refreshStaleLeases({
    required String accountId,
    required List<PairedRunner> runners,
    required int currentApproverEpoch,
    bool uploadToServer = true,
  }) async {
    final now = _nowUtc();
    final refreshed = <String, ({RunnerControlBody control, Uint8List controlBox})>{};
    for (final runner in runners) {
      if (!runner.needsLeaseRefresh(now)) continue;
      refreshed[runner.runnerId] = await sealControl(
        accountId: accountId,
        runner: runner,
        currentApproverEpoch: currentApproverEpoch,
        controlKind: ControlKind.leaseRefresh,
        keyRole: ApproverKeyRole.leaseSig,
        uploadToServer: uploadToServer,
      );
    }
    return refreshed;
  }

  /// Immediate kill switch (`AgentStop`) signed via non-biometric `lease_sig`.
  Future<({RunnerControlBody control, Uint8List controlBox})> stopRunner({
    required String accountId,
    required PairedRunner runner,
    required int currentApproverEpoch,
    String? agentId,
    String? requestId,
    int reasonCode = 0x01,
    bool uploadToServer = true,
  }) {
    final int scope;
    final String? target;
    if (requestId != null) {
      scope = 0x02;
      target = requestId;
    } else if (agentId != null) {
      scope = 0x01;
      target = agentId;
    } else {
      scope = 0x00;
      target = null;
    }
    return sealControl(
      accountId: accountId,
      runner: runner,
      currentApproverEpoch: currentApproverEpoch,
      controlKind: ControlKind.agentStop,
      keyRole: ApproverKeyRole.leaseSig,
      targetScope: scope,
      targetId: target,
      reasonCode: reasonCode,
      uploadToServer: uploadToServer,
    );
  }

  /// Emergency "Stop all" across every active paired runner via `lease_sig`.
  Future<Map<String, ({RunnerControlBody control, Uint8List controlBox})>> stopAllRunners({
    required String accountId,
    required List<PairedRunner> runners,
    required int currentApproverEpoch,
    bool uploadToServer = true,
  }) async {
    final results = <String, ({RunnerControlBody control, Uint8List controlBox})>{};
    for (final runner in runners) {
      if (runner.revoked) continue;
      results[runner.runnerId] = await stopRunner(
        accountId: accountId,
        runner: runner,
        currentApproverEpoch: currentApproverEpoch,
        uploadToServer: uploadToServer,
      );
    }
    return results;
  }

  /// Unpauses a paused agent (`AgentUnpause`), strictly requiring biometric `approver_sig`.
  Future<({RunnerControlBody control, Uint8List controlBox})> unpauseAgent({
    required String accountId,
    required PairedRunner runner,
    required String agentId,
    required int currentApproverEpoch,
    bool uploadToServer = true,
  }) => sealControl(
    accountId: accountId,
    runner: runner,
    currentApproverEpoch: currentApproverEpoch,
    controlKind: ControlKind.agentUnpause,
    keyRole: ApproverKeyRole.approverSig,
    targetScope: 0x01,
    targetId: agentId,
    reasonCode: 0x00,
    uploadToServer: uploadToServer,
  );

  // ── Phone-Signed Vault State, CapabilityManifest & Receipt Batches ────

  /// Signs an inner `"agent-vault-state"` [AgentVaultEnvelope] with biometric `approver_sig` (§7.1).
  Future<({AgentVaultEnvelope envelope, Uint8List signedEnvelope, Map<String, Object?> kem1Json})> signVaultStateItem({
    required String accountId,
    required String itemId,
    required int itemRevision,
    required String kind,
    required Map<String, Object?> innerJson,
    required int currentApproverEpoch,
    bool deletedTombstone = false,
    String biometricReason = 'Save Agent Access policy',
  }) async {
    _requireAppUnlocked();
    final phone = _activePhone!;
    final envelope = AgentVaultEnvelope(
      sigSuite: phone.sigSuite,
      accountId: uuidBytes(accountId),
      itemId: uuidBytes(itemId),
      itemRevision: itemRevision,
      kind: kind,
      deletedTombstone: deletedTombstone,
      approverId: uuidBytes(phone.approverId),
      approverEpoch: currentApproverEpoch,
      innerJson: Uint8List.fromList(utf8.encode(jsonEncode(innerJson))),
    );
    final signed = await _withBiometricApproverSig(
      biometricReason: biometricReason,
      operation: AgentSigningOperation.vaultState,
      action: (keyId) => _worker.signVaultEnvelope(approverSigKeyId: keyId, envelope: envelope),
    );
    return (envelope: envelope, signedEnvelope: signed, kem1Json: AgentVaultEnvelope.toKem1Json(signed));
  }

  /// Builds, biometric-signs (`"agent-manifest"`), and seals a zero-secret `CapabilityManifestBox`
  /// for [runner] (§7.2).
  Future<({CapabilityManifestBody manifest, Uint8List manifestBox})> sealCapabilityManifest({
    required String accountId,
    required PairedRunner runner,
    required int currentApproverEpoch,
    required int manifestSeq,
    required List<CapabilityGrant> grants,
    bool uploadToServer = false,
    String biometricReason = 'Sync allowed capabilities to runner',
  }) async {
    _requireAppUnlocked();
    final phone = _activePhone!;
    final nowSec = _nowSec();
    final payload = {
      'schema': 'policy1-manifest',
      'version': 1,
      'agents': [
        for (final agent in runner.agents)
          {
            'agentId': agent.agentId,
            'slug': agent.slug,
            'label': agent.label,
            'enabled': agent.enabled,
            'paused': agent.isPausedAt(_nowUtc()),
            'allowCreateLogin': agent.allowCreateLogin,
            'grants': [
              for (final grant in grants)
                if (grant.allowedAgentIds.contains(agent.agentId)) grant.toRunnerSummaryJson(),
            ],
          },
      ],
    };
    final manifest = CapabilityManifestBody(
      sigSuite: phone.sigSuite,
      accountId: uuidBytes(accountId),
      runnerId: uuidBytes(runner.runnerId),
      approverId: uuidBytes(phone.approverId),
      approverEpoch: currentApproverEpoch,
      manifestSeq: manifestSeq,
      issuedAt: nowSec,
      manifestJson: Uint8List.fromList(utf8.encode(jsonEncode(payload))),
    );
    final box = await _withBiometricApproverSig(
      biometricReason: biometricReason,
      operation: AgentSigningOperation.capabilityManifest,
      action: (keyId) => _worker.sealCapabilityManifest(approverSigKeyId: keyId, manifest: manifest, runnerKxPk: runner.runnerKxPk),
    );
    if (uploadToServer && api != null) {
      await api!.pushManifest(runnerId: runner.runnerId, manifestSeq: manifestSeq, manifestBox: box);
    }
    return (manifest: manifest, manifestBox: box);
  }

  /// Checkpoint-signs a hash-chained batch of [AuditReceiptBody] records with one
  /// `approver_sig` (`"agent-receipt-batch"`, §7.5).
  Future<Uint8List> checkpointReceiptBatch({
    required List<AuditReceiptBody> receipts,
    String biometricReason = 'Checkpoint agent audit log',
  }) async {
    _requireAppUnlocked();
    return _withBiometricApproverSig(
      biometricReason: biometricReason,
      operation: AgentSigningOperation.receiptBatch,
      action: (keyId) => _worker.signReceiptBatch(approverSigKeyId: keyId, receipts: receipts),
    );
  }

  /// Decrypts and verifies a `16,412 B` `AgentNotice` (`Cancel`, `Result` + receipt,
  /// `HumanRequired`) using `approver_kx` off the UI thread, enforcing:
  /// - Non-revoked runner
  /// - `notice.issuedAt` freshness (`±300s` future guard & not older than 7 days)
  /// - Durable notice/receipt replay protection
  /// - Full receipt metadata binding (`accountId`, `runnerId`, `agentId`, `requestId`)
  ///   and per-runner `prevReceiptHash` chain continuity
  Future<({AgentNoticeBody notice, AuditReceiptBody? receipt})> openNotice({
    required String accountId,
    required PairedRunner runner,
    required String requestId,
    required List<int> bodyCt,
    required List<int> keyBox,
    String? noticeId,
  }) async {
    _requireAppUnlocked();
    await _ensureReplayLoaded();
    if (runner.revoked) {
      throw const CorruptedException('cannot open notice from revoked runner');
    }
    final dedupKey = noticeId ?? 'req:$requestId';
    if (_processedNotices.containsKey(dedupKey)) {
      throw ReplayRequestException(dedupKey);
    }
    final phone = _activePhone!;
    final notice = await _worker.openNotice(
      approverKxKeyId: _approverKxWorkerId,
      accountId: uuidBytes(accountId),
      runnerId: uuidBytes(runner.runnerId),
      requestId: uuidBytes(requestId),
      approverId: uuidBytes(phone.approverId),
      runnerSigPk: runner.runnerSigPk,
      bodyCt: bodyCt,
      keyBox: keyBox,
    );

    final nowSec = _nowSec();
    if (notice.issuedAt > nowSec + 300 || nowSec - notice.issuedAt > agentLeaseMaxDuration.inSeconds) {
      throw const CorruptedException('AgentNotice issued_at outside valid freshness window');
    }

    AuditReceiptBody? receipt;
    if (notice.auditReceiptBytes.isNotEmpty) {
      receipt = AuditReceiptBody.decode(notice.auditReceiptBytes);
      if (!constantTimeEquals(receipt.accountId, notice.accountId) ||
          !constantTimeEquals(receipt.runnerId, notice.runnerId) ||
          !constantTimeEquals(receipt.agentId, notice.agentId) ||
          !constantTimeEquals(receipt.requestId, notice.requestId)) {
        throw const CorruptedException('AuditReceipt metadata does not match AgentNotice envelope');
      }
      final receiptIdText = uuidText(receipt.receiptId);
      if (_processedNotices.containsKey('rcpt:$receiptIdText')) {
        throw ReplayRequestException(receiptIdText);
      }
      final expectedPrevB64 = _lastReceiptHashes[runner.runnerId];
      final expectedPrev = expectedPrevB64 != null ? b64urlDecode(expectedPrevB64) : Uint8List(32);
      if (!constantTimeEquals(receipt.prevReceiptHash, expectedPrev)) {
        throw const CorruptedException('AuditReceipt prev_receipt_hash breaks runner receipt chain');
      }
      _lastReceiptHashes[runner.runnerId] = b64urlEncode(receipt.receiptHash());
      _processedNotices['rcpt:$receiptIdText'] = notice.issuedAt;
    }

    _processedNotices[dedupKey] = notice.issuedAt;
    await _persistReplay();
    return (notice: notice, receipt: receipt);
  }

  static SecurityClass _requiredGrantSecurityClassFor(ActionKind kind) => switch (kind) {
    ActionKind.passkeyAssert || ActionKind.sshLogin || ActionKind.gitSign || ActionKind.mtlsHandshake => SecurityClass.classA,
    ActionKind.profileRun || ActionKind.profilePin => SecurityClass.classC,
    ActionKind.httpTask ||
    ActionKind.httpOnce ||
    ActionKind.browserSignIn ||
    ActionKind.browserCreateLogin ||
    ActionKind.totpCode => SecurityClass.classB,
  };

  static SecurityClass _defaultSecurityClassFor(ActionKind kind) => switch (kind) {
    ActionKind.passkeyAssert || ActionKind.sshLogin || ActionKind.gitSign || ActionKind.mtlsHandshake => SecurityClass.classA,
    // Fail-safe: never downgrade local command execution below Class C.
    ActionKind.profileRun => SecurityClass.classC,
    ActionKind.profilePin => SecurityClass.none,
    _ => SecurityClass.classB,
  };

  static PayloadKind _defaultPayloadKindFor(ActionKind kind) => switch (kind) {
    ActionKind.httpTask || ActionKind.httpOnce => PayloadKind.httpSecret,
    ActionKind.profileRun => PayloadKind.profileSecrets,
    ActionKind.browserSignIn || ActionKind.browserCreateLogin => PayloadKind.browserLogin,
    ActionKind.totpCode => PayloadKind.totpCode,
    ActionKind.passkeyAssert => PayloadKind.passkeyAssertion,
    ActionKind.sshLogin => PayloadKind.sshSignature,
    ActionKind.gitSign => PayloadKind.gitSignature,
    ActionKind.mtlsHandshake => PayloadKind.mtlsCertVerify,
    ActionKind.profilePin => PayloadKind.profilePinAck,
  };
}

int _compareRawBytes(List<int> a, List<int> b) {
  final minLen = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < minLen; i++) {
    final diff = a[i] - b[i];
    if (diff != 0) return diff;
  }
  return a.length - b.length;
}

// ─── Riverpod Integration ─────────────────────────────────────────────────

/// Persistent background isolate PQ crypto worker that automatically wipes all
/// expanded keys whenever the vault locks.
final agentCryptoWorkerProvider = Provider<Agent1CryptoWorker>((ref) {
  final worker = Agent1CryptoWorker();
  ref.listen(vaultControllerProvider.select((s) => s.isUnlocked), (_, unlocked) {
    if (!unlocked) {
      unawaited(worker.lock());
    }
  });
  ref.onDispose(() {
    unawaited(worker.dispose());
  });
  return worker;
});

/// Production split hardware-backed key storage provider (overridable in tests).
final approverKeyStoreProvider = Provider<ApproverKeyStore>((ref) {
  return HardwareApproverKeyStore(
    deviceKeys: ref.watch(deviceKeysProvider),
    vaultStore: ref.watch(vaultStoreProvider),
    keyValueStore: ref.watch(keyValueStoreProvider),
    vaults: ref.watch(vaultRegistryProvider),
    session: () => ref.read(vaultControllerProvider).session,
  );
});

/// Durable vault-encrypted replay/receipt-chain store provider (overridable in tests).
final agentReplayStoreProvider = Provider<AgentReplayStore>((ref) {
  return VaultAgentReplayStore(vaultStore: ref.watch(vaultStoreProvider), session: () => ref.read(vaultControllerProvider).session);
});

/// Biometric confirmation gate provider (overridable in tests).
final agentBiometricGateProvider = Provider<BiometricGate>(
  (ref) => OwnerBiometricsGate(
    ref.watch(ownerBiometricsProvider),
    hardwareBiometricEntry: () => readHardwareBiometricEntry(ref.read(keyValueStoreProvider), ref.read(vaultRegistryProvider)),
  ),
);

/// Vault credential resolver provider (fail-closed; overridable in tests).
final agentSecretResolverProvider = Provider<AgentSecretResolver>(
  (ref) => VaultAgentSecretResolver(() => ref.read(vaultControllerProvider)),
);

/// Optional live server HTTP API client wired when the open vault is signed in to Klavidor Server.
final agentAccessApiProvider = FutureProvider<AgentAccessApi?>((ref) async {
  final vault = ref.watch(vaultControllerProvider);
  final target = ref.watch(syncProvider.select((s) => s.settings?.klavidor));
  final session = vault.session;
  if (session == null || target == null || target.servers.isEmpty) return null;
  final raw = await ref.read(vaultStoreProvider).loadEncryptedValue(keyKlavidorSession, session);
  if (raw is! Map<String, Object?>) return null;
  final kmSession = KmSession.fromJson(raw);
  final home = target.home;
  final serverUri = Uri.tryParse(home.url);
  if (serverUri == null || serverUri.scheme != 'https' || serverUri.host.isEmpty) return null;
  final proofs = await kmProofsFor(ref.read(deviceKeysProvider), kmSession);
  final client = ref.read(klavidorClientFactoryProvider)(home.pin);
  ref.onDispose(client.close);
  return AgentAccessApi(
    server: serverUri,
    client: client,
    accessToken: () async {
      final currentSession = ref.read(vaultControllerProvider).session;
      if (currentSession == null) throw StateError('vault locked');
      final fresh = await ref.read(vaultStoreProvider).loadEncryptedValue(keyKlavidorSession, currentSession);
      if (fresh is Map<String, Object?>) {
        return KmSession.fromJson(fresh).tokens.access;
      }
      return kmSession.tokens.access;
    },
    proofs: proofs,
    onServerNow: (serverNow) {
      final localSec = ref.read(clockProvider)().toUtc().millisecondsSinceEpoch ~/ 1000;
      ref.read(agentAccessControllerProvider.notifier).updateClockDrift(serverNow - localSec);
    },
  );
});

/// Primary [AgentApproverService] wired to the background PQ worker, lock lifecycle,
/// app-background TOTP standby eviction, and live [AgentAccessApi] (when signed in).
final agentApproverServiceProvider = Provider<AgentApproverService>((ref) {
  final api = ref.watch(agentAccessApiProvider).value;
  final service = AgentApproverService(
    keyStore: ref.watch(approverKeyStoreProvider),
    biometricGate: ref.watch(agentBiometricGateProvider),
    worker: ref.watch(agentCryptoWorkerProvider),
    replayStore: ref.watch(agentReplayStoreProvider),
    api: api,
    pinnedServerOrigin: api?.serverOrigin,
    clock: ref.watch(clockProvider),
  );
  ref.listen(vaultControllerProvider.select((s) => (s.vault.id, s.isUnlocked)), (_, next) {
    if (!next.$2) {
      unawaited(service.lock());
    }
  });
  // Service-level lifecycle observer guarantees approver_sig eviction on background/inactive
  // even if the TOTP standby sheet is closed or unmounted unexpectedly.
  AppLifecycleListener? lifecycle;
  try {
    if (WidgetsBinding.instance.lifecycleState != null) {
      lifecycle = AppLifecycleListener(
        onInactive: () => unawaited(service.endTotpStandby()),
        onHide: () => unawaited(service.endTotpStandby()),
        onPause: () => unawaited(service.endTotpStandby()),
      );
    }
  } on Object {
    // Pure Dart / Riverpod tests without WidgetsBinding initialized.
  }
  ref.onDispose(() {
    lifecycle?.dispose();
    unawaited(service.lock());
  });
  return service;
});

/// Riverpod state notifier driving Agent Access screens (home, pairing, approval, TOTP standby).
final agentAccessControllerProvider = NotifierProvider<AgentAccessController, AgentAccessState>(AgentAccessController.new);

class AgentAccessController extends Notifier<AgentAccessState> {
  ApproverSetBody? _approverSet;
  Uint8List? _approverSetSigned;
  String _accountId = '';
  int _manifestSeq = 1;
  String? _loadedVaultId;

  ApproverSetBody? get currentApproverSet => _approverSet;
  Uint8List? get currentApproverSetSigned => _approverSetSigned;
  String get currentAccountId => _accountId;

  @override
  AgentAccessState build() {
    final vaultInfo = ref.watch(vaultControllerProvider.select((s) => (s.vault.id, s.session)));
    // Strictly reset vault-scoped mutable state on every lock or vault switch (Issue #6).
    _approverSet = null;
    _approverSetSigned = null;
    _accountId = '';
    _manifestSeq = 1;
    _loadedVaultId = vaultInfo.$1;
    if (vaultInfo.$2 != null) {
      unawaited(_hydrateFromVault(vaultInfo.$1, vaultInfo.$2!));
    }
    return AgentAccessState();
  }

  Future<void> _hydrateFromVault(String vaultId, VaultSession session) async {
    try {
      final raw = await ref.read(vaultStoreProvider).loadEncryptedValue(keyAgentControllerState, session);
      if (_loadedVaultId != vaultId || ref.read(vaultControllerProvider).session != session) return;
      if (raw is! Map<String, Object?> || raw['enabled'] != true) return;
      final signedB64 = raw['approverSetSigned'];
      final accountId = raw['accountId'];
      if (signedB64 is! String || accountId is! String) return;
      final signedBytes = b64urlDecode(signedB64);
      final worker = ref.read(agentCryptoWorkerProvider);
      final unpacked = decodeSignedEnvelope(signedBytes);
      final body = ApproverSetBody.decode(unpacked.body);
      if (body.approverEpoch == 1) {
        await worker.verifyInitialApproverSet(signedBytes);
      } else {
        final signer = body.findActive(body.signerApproverId);
        if (signer == null) return;
        final ok = await worker.verify(
          publicKey: signer.approverSigPk,
          context: SignContext.agentApproverSet,
          message: unpacked.body,
          signature: unpacked.signature,
        );
        if (!ok) return;
      }
      if (_loadedVaultId != vaultId || ref.read(vaultControllerProvider).session != session) return;

      final keyStore = ref.read(approverKeyStoreProvider);
      final activeId = await keyStore.activeApproverId();
      if (_loadedVaultId != vaultId || ref.read(vaultControllerProvider).session != session) return;
      if (activeId != null) {
        await ref.read(agentApproverServiceProvider).unlockForAppSession(activeId);
        if (_loadedVaultId != vaultId || ref.read(vaultControllerProvider).session != session) return;
      }

      _approverSet = body;
      _approverSetSigned = signedBytes;
      _accountId = accountId;
      _manifestSeq = (raw['manifestSeq'] as int?) ?? 1;

      state = state.copyWith(
        enabled: true,
        approverEpoch: body.approverEpoch,
        enrolledPhones: [
          for (final entry in body.active) EnrolledPhone.fromApproverEntry(entry, isThisPhone: uuidText(entry.approverId) == activeId),
        ],
        revokedApproverIds: {for (final id in body.revoked) uuidText(id)},
        clearError: true,
      );
    } on Object {
      // Corrupt or uninitialized persisted state leaves feature cleanly disabled until re-enabled.
    }
  }

  Future<void> _persistToVault() async {
    final session = ref.read(vaultControllerProvider).session;
    final signed = _approverSetSigned;
    if (session == null || signed == null || _accountId.isEmpty) return;
    await ref.read(vaultStoreProvider).saveEncryptedValue(keyAgentControllerState, {
      'v': 1,
      'enabled': state.enabled,
      'accountId': _accountId,
      'approverSetSigned': b64urlEncode(signed),
      'manifestSeq': _manifestSeq,
    }, session);
    await ref.read(vaultStoreProvider).flush();
  }

  /// Replaces state directly (used when hydrating from vault sync or in widget tests).
  void hydrate(AgentAccessState nextState, {ApproverSetBody? approverSet, Uint8List? approverSetSigned, String? accountId}) {
    if (approverSet != null) _approverSet = approverSet;
    if (approverSetSigned != null) _approverSetSigned = Uint8List.fromList(approverSetSigned);
    if (accountId != null) _accountId = accountId;
    state = nextState;
  }

  /// Updates observed server clock drift (`serverNow - localNow` in seconds).
  void updateClockDrift(int driftSec) {
    state = state.copyWith(clockDriftSec: driftSec);
  }

  /// Enables Agent Access on this phone:
  /// - Sources real `accountId`, `deviceId`, and `dpopJkt` from the signed-in [KmSession] when present
  /// - Generates split keys off-isolate + epoch-1 `ApproverSet`
  /// - Calls `buildApproverDevicePop` + `api!.enable(...)` when connected to Klavidor Server
  /// - Persists encrypted state per vault
  Future<void> enableAgentAccess({
    required String deviceLabel,
    String? accountId,
    String? deviceId,
    String? dpopJkt,
    int accountKeyVersion = 1,
    String? loginState,
    String? finalization,
    Map<String, Object?>? proof,
  }) async {
    final service = ref.read(agentApproverServiceProvider);
    var effectiveAccountId = accountId;
    var effectiveDeviceId = deviceId;
    var effectiveDpopJkt = dpopJkt;

    final vaultSession = ref.read(vaultControllerProvider).session;
    if (vaultSession != null && (effectiveAccountId == null || effectiveDeviceId == null || effectiveDpopJkt == null)) {
      final rawKm = await ref.read(vaultStoreProvider).loadEncryptedValue(keyKlavidorSession, vaultSession);
      if (rawKm is Map<String, Object?>) {
        final km = KmSession.fromJson(rawKm);
        effectiveAccountId ??= km.userId;
        effectiveDeviceId ??= km.deviceId;
        if (effectiveDpopJkt == null && km.deviceKey != null) {
          final choice = await openDeviceKey(ref.read(deviceKeysProvider), km.deviceKey);
          if (choice != null) {
            effectiveDpopJkt = jwkThumbprint(choice.key.publicJwk);
          }
        }
      }
    }

    if (service.api != null && (effectiveAccountId == null || effectiveDeviceId == null || effectiveDpopJkt == null)) {
      throw StateError('Sign in to Klavidor Server before enabling Agent Access.');
    }

    final resolvedAccountId = effectiveAccountId ?? _uuid.v4();
    final resolvedDeviceId = effectiveDeviceId ?? _uuid.v4();
    final phone = await service.enrollThisPhone(deviceId: resolvedDeviceId, deviceLabel: deviceLabel);
    final genesis = await service.createGenesisApproverSet(accountId: resolvedAccountId, accountKeyVersion: accountKeyVersion);

    if (service.api != null) {
      final pop = await service.buildApproverDevicePop(accountId: resolvedAccountId, dpopJkt: effectiveDpopJkt!);
      await service.api!.enable(
        approverSetSigned: genesis.signedEnvelope,
        approverDevicePop: pop,
        loginState: loginState,
        finalization: finalization,
        proof: proof,
      );
    }

    _accountId = resolvedAccountId;
    _approverSet = genesis.body;
    _approverSetSigned = genesis.signedEnvelope;
    state = state.copyWith(enabled: true, approverEpoch: genesis.body.approverEpoch, enrolledPhones: [phone], clearError: true);
    await _persistToVault();
  }

  /// Registers a newly paired runner (deduplicating by `runnerId`) and refreshes state.
  void addPairedRunner(PairedRunner runner, {String? replacedRunnerId}) {
    final updated = <PairedRunner>[
      for (final existing in state.runners)
        if (existing.runnerId != runner.runnerId)
          if (replacedRunnerId != null && existing.runnerId == replacedRunnerId) existing.copyWith(revoked: true) else existing,
      runner,
    ];
    state = state.copyWith(runners: updated, clearError: true);
  }

  /// Assigns a 1-tap preset to [agentId] as a scoped [CapabilityGrant].
  /// Fail-closed: seals and pushes `CapabilityManifestBox` FIRST, committing local state
  /// ONLY AFTER cryptographic signing/pushing succeeds.
  Future<CapabilityGrant> assignPreset({
    required AgentCapabilityPreset preset,
    required String agentId,
    required String vaultItemId,
  }) async {
    final service = ref.read(agentApproverServiceProvider);
    if (!service.isUnlocked || state.approverEpoch < 1 || _accountId.isEmpty) {
      throw StateError('Agent Access must be enabled and unlocked before assigning presets');
    }
    final runner = state.runners.where((r) => !r.revoked && r.agents.any((a) => a.agentId == agentId)).firstOrNull;
    if (runner == null) {
      throw StateError('Target agent $agentId was not found on any active runner');
    }
    final grant = preset.toGrant(grantId: _uuid.v4(), itemId: vaultItemId, allowedAgentIds: [agentId]);
    final nextGrants = [...state.grants, grant];
    final nextRunners = [
      for (final r in state.runners)
        r.copyWith(
          agents: [
            for (final agent in r.agents)
              if (agent.agentId == agentId) agent.copyWith(assignedGrantIds: [...agent.assignedGrantIds, grant.grantId]) else agent,
          ],
        ),
    ];
    final updatedRunner = nextRunners.firstWhere((r) => r.runnerId == runner.runnerId);

    // Sign & push CapabilityManifestBox BEFORE mutating local state (fail-closed!).
    await service.sealCapabilityManifest(
      accountId: _accountId,
      runner: updatedRunner,
      currentApproverEpoch: state.approverEpoch,
      manifestSeq: _manifestSeq,
      grants: nextGrants,
      uploadToServer: service.api != null,
    );
    _manifestSeq++;
    state = state.copyWith(grants: nextGrants, runners: nextRunners, clearError: true);
    await _persistToVault();
    return grant;
  }

  /// Adds an incoming pending request to the approval queue and prunes expired items.
  void enqueuePendingRequest(PendingApprovalRequest request) {
    pruneExpired();
    final next = [
      request,
      for (final existing in state.pendingRequests)
        if (existing.requestId != request.requestId) existing,
    ];
    final standby = state.activeTotpStandby;
    final now = ref.read(clockProvider)().toUtc();
    final updatedStandby = standby != null && standby.matchesChildRequest(request, now)
        ? standby.copyWith(pendingTotpRequest: request)
        : standby;
    state = state.copyWith(pendingRequests: next, activeTotpStandby: updatedStandby);
  }

  /// Moves timed-out pending requests into the 5-minute "Recently expired" ring.
  void pruneExpired() {
    final now = ref.read(clockProvider)().toUtc();
    var ring = state.recentlyExpired.prune(now);
    final stillPending = <PendingApprovalRequest>[];
    for (final req in state.pendingRequests) {
      if (req.isExpiredAt(now)) {
        ring = ring.record(req.toExpired(expiredAt: req.expiresAt), now);
      } else {
        stillPending.add(req);
      }
    }
    final activeSessions = [
      for (final session in state.activeSessions)
        if (session.isActiveAt(now)) session,
    ];
    final standby = state.activeTotpStandby;
    final clearStandby = standby != null && !standby.isActiveAt(now);
    state = state.copyWith(
      pendingRequests: stillPending,
      recentlyExpired: ring,
      activeSessions: activeSessions,
      clearTotpStandby: clearStandby,
    );
  }

  /// Records a completed decision ONLY AFTER `service.sealRelease(...)` has succeeded.
  void recordDecision({
    required PendingApprovalRequest request,
    required Decision decision,
    TotpStandbySession? armedTotpStandby,
    DateTime? sessionExpiresAt,
  }) {
    final now = ref.read(clockProvider)().toUtc();
    final remaining = [
      for (final r in state.pendingRequests)
        if (r.requestId != request.requestId) r,
    ];
    var runners = state.runners;
    var sessions = state.activeSessions;
    if (decision == Decision.approve) {
      runners = [
        for (final runner in runners)
          runner.copyWith(
            agents: [
              for (final agent in runner.agents)
                if (agent.agentId == request.agentId)
                  agent.copyWith(seenTargets: {...agent.seenTargets, request.verifiedTarget.toLowerCase()})
                else
                  agent,
            ],
          ),
      ];
      if (sessionExpiresAt != null && sessionExpiresAt.isAfter(now)) {
        sessions = [
          ActiveAgentSession(
            sessionId: _uuid.v4(),
            requestId: request.requestId,
            runnerId: request.runnerId,
            runnerLabel: request.runnerLabel,
            agentId: request.agentId,
            agentName: request.agentName,
            grantHandle: request.grantHandle,
            verifiedTarget: request.verifiedTarget,
            securityClass: request.securityClass,
            startedAt: now,
            expiresAt: sessionExpiresAt,
          ),
          ...sessions,
        ];
      }
    } else if (decision == Decision.denyAndPause10m) {
      final pauseUntil = now.add(const Duration(minutes: 10));
      runners = [
        for (final runner in runners)
          runner.copyWith(
            agents: [
              for (final agent in runner.agents)
                if (agent.agentId == request.agentId) agent.copyWith(pausedUntil: pauseUntil) else agent,
            ],
          ),
      ];
    }
    state = state.copyWith(
      pendingRequests: remaining,
      runners: runners,
      activeSessions: sessions,
      activeTotpStandby: armedTotpStandby ?? state.activeTotpStandby,
      clearError: true,
    );
  }

  /// Emergency "Stop all" kill switch across all active runners using non-biometric `lease_sig`.
  /// Fail-closed: throws if service is locked/uninitialized and NEVER mutates state on failure.
  Future<void> stopAll() async {
    final service = ref.read(agentApproverServiceProvider);
    if (!service.isUnlocked || state.approverEpoch < 1 || _accountId.isEmpty) {
      throw StateError('Agent Access must be unlocked to send Stop controls');
    }
    await service.stopAllRunners(
      accountId: _accountId,
      runners: state.runners,
      currentApproverEpoch: state.approverEpoch,
      uploadToServer: service.api != null,
    );
    await service.endTotpStandby();
    state = state.copyWith(activeSessions: const [], clearTotpStandby: true, clearError: true);
  }

  /// Unpauses a paused agent via biometric `approver_sig`.
  /// Fail-closed: throws if runner missing or service locked; never clears pause before signing succeeds.
  Future<void> unpauseAgent({required String runnerId, required String agentId}) async {
    final service = ref.read(agentApproverServiceProvider);
    if (!service.isUnlocked || state.approverEpoch < 1 || _accountId.isEmpty) {
      throw StateError('Agent Access must be unlocked to unpause an agent');
    }
    final runner = state.runners.where((r) => !r.revoked && r.runnerId == runnerId).firstOrNull;
    if (runner == null) {
      throw StateError('Active runner $runnerId not found');
    }
    await service.unpauseAgent(
      accountId: _accountId,
      runner: runner,
      agentId: agentId,
      currentApproverEpoch: state.approverEpoch,
      uploadToServer: service.api != null,
    );
    final nextRunners = [
      for (final r in state.runners)
        if (r.runnerId == runnerId)
          r.copyWith(
            agents: [
              for (final a in r.agents)
                if (a.agentId == agentId) a.copyWith(clearPausedUntil: true) else a,
            ],
          )
        else
          r,
    ];
    state = state.copyWith(runners: nextRunners, clearError: true);
  }

  /// Refreshes runner leases below 3 days using non-biometric `lease_sig`.
  Future<int> refreshStaleLeases() async {
    final service = ref.read(agentApproverServiceProvider);
    if (!service.isUnlocked || state.approverEpoch < 1 || _accountId.isEmpty) {
      throw StateError('Agent Access must be unlocked to refresh runner leases');
    }
    final refreshed = await service.refreshStaleLeases(
      accountId: _accountId,
      runners: state.runners,
      currentApproverEpoch: state.approverEpoch,
      uploadToServer: service.api != null,
    );
    if (refreshed.isEmpty) return 0;
    final now = ref.read(clockProvider)().toUtc();
    final nextRunners = [
      for (final r in state.runners)
        if (refreshed.containsKey(r.runnerId)) r.copyWith(lastContactAt: now, leaseExpiresAt: now.add(agentLeaseMaxDuration)) else r,
    ];
    state = state.copyWith(runners: nextRunners);
    return refreshed.length;
  }

  /// Enrolls a verified backup phone via `ApproverSet` hash chain (`epoch + 1`).
  Future<void> enrollBackupPhone(ApproverEntry candidate, {Uint8List? enrollId}) async {
    final current = _approverSet;
    if (current == null) throw StateError('ApproverSet not initialized');
    final service = ref.read(agentApproverServiceProvider);
    final transition = await service.enrollApprover(
      current: current,
      candidate: candidate,
      activeRunners: state.runners,
      enrollId: enrollId,
    );
    _approverSet = transition.body;
    _approverSetSigned = transition.signedEnvelope;
    final thisId = service.activePhone?.approverId;
    state = state.copyWith(
      approverEpoch: transition.body.approverEpoch,
      enrolledPhones: [
        for (final entry in transition.body.active)
          EnrolledPhone.fromApproverEntry(entry, isThisPhone: uuidText(entry.approverId) == thisId),
      ],
      revokedApproverIds: {for (final id in transition.body.revoked) uuidText(id)},
      clearError: true,
    );
    await _persistToVault();
  }

  /// Permanently revokes an enrolled phone via `ApproverSet` hash chain (`epoch + 1`).
  Future<void> revokeEnrolledPhone(String approverId) async {
    final current = _approverSet;
    if (current == null) throw StateError('ApproverSet not initialized');
    final service = ref.read(agentApproverServiceProvider);
    final transition = await service.revokeApprover(current: current, targetApproverId: approverId, activeRunners: state.runners);
    _approverSet = transition.body;
    _approverSetSigned = transition.signedEnvelope;
    final thisId = service.activePhone?.approverId;
    state = state.copyWith(
      approverEpoch: transition.body.approverEpoch,
      enrolledPhones: [
        for (final entry in transition.body.active)
          EnrolledPhone.fromApproverEntry(entry, isThisPhone: uuidText(entry.approverId) == thisId),
      ],
      revokedApproverIds: {for (final id in transition.body.revoked) uuidText(id)},
      clearError: true,
    );
    await _persistToVault();
  }

  /// Permanently revokes a paired runner: requires biometric confirmation, sends
  /// `AgentStop(reasonCode: 0x03)` before calling server revoke, which is called even when the Stop fails, and updates
  /// state only once the server revoked it.
  Future<void> revokeRunner(String runnerId) async {
    final service = ref.read(agentApproverServiceProvider);
    if (!service.isUnlocked || state.approverEpoch < 1 || _accountId.isEmpty) {
      throw StateError('Agent Access must be unlocked to revoke a runner');
    }
    final runner = state.runners.where((r) => !r.revoked && r.runnerId == runnerId).firstOrNull;
    if (runner == null) {
      throw StateError('Active runner $runnerId not found');
    }
    await service.confirmBiometric('Revoke paired computer ${runner.label}');
    try {
      await service.stopRunner(
        accountId: _accountId,
        runner: runner,
        currentApproverEpoch: state.approverEpoch,
        reasonCode: 0x03, // runner_revoked (§5.5)
        uploadToServer: service.api != null,
      );
    } on Object {
      // The server's revoke is what shuts the computer out, so a Stop that can't go doesn't hold it back. With no server
      // there is nothing else to do it with, and the failure stands.
      if (service.api == null) rethrow;
    }
    await service.api?.revokeRunner(runnerId);
    state = state.copyWith(
      runners: [
        for (final r in state.runners)
          if (r.runnerId == runnerId) r.copyWith(revoked: true) else r,
      ],
      activeSessions: [
        for (final s in state.activeSessions)
          if (s.runnerId != runnerId) s,
      ],
      clearError: true,
    );
    await _persistToVault();
  }

  /// Records a verified `AuditReceiptBody` into the audit history viewer (capped at 500 entries).
  void appendAuditEntry(AgentAuditEntry entry) {
    final next = [entry, ...state.auditHistory];
    if (next.length > agentMaxAuditHistoryEntries) {
      next.removeRange(agentMaxAuditHistoryEntries, next.length);
    }
    state = state.copyWith(auditHistory: next);
  }
}
