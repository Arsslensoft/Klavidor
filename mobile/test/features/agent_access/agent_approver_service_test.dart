import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:klavidor/core/providers.dart' show clockProvider, keyValueStoreProvider;
import 'package:klavidor/core/storage/key_value_store.dart';
import 'package:klavidor/features/agent_access/agent_approver_service.dart';
import 'package:klavidor/features/agent_access/agent_models.dart';
import 'package:klavidor/features/generator/word_list.dart';
import 'package:klavidor/models/login.dart';
import 'package:klavidor/models/otp_account.dart';
import 'package:klavidor/models/passkey.dart';
import 'package:klavidor/models/secure_note.dart';
import 'package:klavidor/platform/device_keys.dart';
import 'package:klavidor/vault/vault_controller.dart';
import 'package:klavidor/vault/vault_providers.dart' show vaultRegistryProvider, vaultStoreProvider;
import 'package:klavidor/vault/vault_registry.dart';
import 'package:klavidor/vault/vault_store.dart';
import 'package:klavidor_core/core/network/answers.dart' show AnswerTooLarge;
import 'package:klavidor_core/crypto/account/agent1.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/kx1.dart';
import 'package:klavidor_core/crypto/account/sig2.dart';
import 'package:klavidor_core/crypto/bytes.dart' show concatBytes, constantTimeEquals, randomBytes;
import 'package:uuid/uuid.dart';

import '../../fakes/fake_device_keys.dart';
import '../../vault/fast_kdf.dart';

const _uuid = Uuid();
const _serverOrigin = 'https://vault.example.com';

String _makeEd25519Jwk() => jsonEncode({'kty': 'OKP', 'crv': 'Ed25519', 'x': b64urlEncode(randomBytes(32))});

Future<({PairedRunner runner, Uint8List runnerSigSk, Uint8List runnerKxSk})> _makeRunner({
  required DateTime now,
  Duration leaseRemaining = const Duration(days: 6),
  int pinnedEpoch = 1,
  bool revoked = false,
  List<AgentIdentityModel> agents = const [],
}) async {
  final sig = await Sig2.generate();
  final kx = await Kx1.generate();
  final runnerId = _uuid.v4();
  final runner = PairedRunner(
    runnerId: runnerId,
    label: 'Workstation',
    hostname: 'workstation.local',
    osSummary: 'Fedora Atomic 43',
    runnerSigPk: sig.publicKey,
    runnerKxPk: kx.publicKey,
    dpopJkt: computeDpopJwkThumbprint(_makeEd25519Jwk()),
    pairedAt: now.subtract(const Duration(days: 1)),
    lastContactAt: now,
    leaseExpiresAt: now.add(leaseRemaining),
    pinnedApproverEpoch: pinnedEpoch,
    revoked: revoked,
    agents: [
      for (final a in agents)
        AgentIdentityModel(
          agentId: a.agentId,
          slug: a.slug,
          runnerId: runnerId,
          label: a.label,
          enabled: a.enabled,
          pausedUntil: a.pausedUntil,
          allowCreateLogin: a.allowCreateLogin,
          allowedClasses: a.allowedClasses,
          assignedGrantIds: a.assignedGrantIds,
          seenTargets: a.seenTargets,
        ),
    ],
  );
  return (runner: runner, runnerSigSk: sig.privateKey, runnerKxSk: kx.privateKey);
}

Future<({AgentRequestBody request, HybridEnvelope envelope, Uint8List bodyHash, Uint8List oneTimeKxSk})> _makeSealedRequest({
  required String accountId,
  required PairedRunner runner,
  required Uint8List runnerSigSk,
  required ApproverSetBody approvers,
  required String agentId,
  required DateTime now,
  String serverOrigin = _serverOrigin,
  ActionKind actionKind = ActionKind.httpTask,
  int flags = Agent1RequestFlags.sandboxVerified,
  String grantHandle = 'github-pr-triage',
  String verifiedTarget = 'api.github.com',
  int requestedDurationSec = 3600,
  int ttlSec = 300,
  String agentReason = 'Check open pull requests for acme/app',
  List<SummaryField> summaryFields = const [SummaryField(key: 'Repo', value: 'acme/app')],
  Uint8List? parentRequestId,
  Uint8List? actionDigest,
  int? runnerEpochOverride,
}) async {
  final oneTimeKx = await Kx1.generate();
  final requestId = uuidBytes(_uuid.v4());
  final nowSec = now.millisecondsSinceEpoch ~/ 1000;
  final body = AgentRequestBody(
    sigSuite: SigSuite.sig2,
    serverOrigin: serverOrigin,
    accountId: uuidBytes(accountId),
    runnerId: uuidBytes(runner.runnerId),
    agentId: uuidBytes(agentId),
    connectionId: uuidBytes(_uuid.v4()),
    requestId: requestId,
    runnerApproverEpoch: runnerEpochOverride ?? approvers.approverEpoch,
    actionKind: actionKind,
    flags: flags,
    parentRequestId: parentRequestId ?? Uint8List(16),
    grantHandle: grantHandle,
    verifiedTarget: verifiedTarget,
    profileOrPolicyHash: Uint8List(32),
    actionDigest: actionDigest ?? Uint8List(32),
    summaryFields: summaryFields,
    requestedDurationSec: requestedDurationSec,
    oneTimeKx1PublicKey: oneTimeKx.publicKey,
    createdAt: nowSec,
    expiresAt: nowSec + ttlSec,
    agentReason: agentReason,
    selfReportedRunId: 'run-42',
    actionPayloadKind: 0x00,
    actionPayloadBytes: Uint8List(0),
  );
  final sealed = await body.seal(runnerSigKey: runnerSigSk, approvers: approvers);
  return (request: body, envelope: sealed.envelope, bodyHash: sealed.bodyHash, oneTimeKxSk: oneTimeKx.privateKey);
}

/// A key store that has [lockOnRead] run while the app keys unlock: as they are read, or, with [betweenTheKeys], once the
/// first of them was handed to the worker.
final class _LockingKeyStore implements ApproverKeyStore {
  final _inner = InMemoryApproverKeyStore();
  void Function()? lockOnRead;
  bool betweenTheKeys = false;

  @override
  bool get hardwareEnforcesBiometrics => false;

  @override
  Future<void> saveBundle(ApproverKeyMaterial keys) => _inner.saveBundle(keys);

  @override
  Future<String?> activeApproverId() => _inner.activeApproverId();

  @override
  Future<({EnrolledPhone phone, Uint8List leaseSigSk, Uint8List approverKxSk})?> loadAppUnlockedKeys(String approverId) async {
    final loaded = await _inner.loadAppUnlockedKeys(approverId);
    final lock = lockOnRead;
    if (loaded == null || lock == null) return loaded;
    if (!betweenTheKeys) {
      lock();
      return loaded;
    }
    return (phone: _LockingPhone(lock), leaseSigSk: loaded.leaseSigSk, approverKxSk: loaded.approverKxSk);
  }

  @override
  Future<Uint8List?> loadBiometricApproverSigKey(String approverId, {String? reason}) =>
      _inner.loadBiometricApproverSigKey(approverId, reason: reason);

  @override
  Future<void> deleteBundle(String approverId) => _inner.deleteBundle(approverId);
}

/// A phone whose suite is read as the first key goes to the worker: [lock] runs right after that call is sent.
class _LockingPhone extends Fake implements EnrolledPhone {
  _LockingPhone(this.lock);

  final void Function() lock;

  @override
  SigSuite get sigSuite {
    scheduleMicrotask(lock);
    return SigSuite.sig2;
  }
}

void main() {
  late DateTime fakeNow;
  late InMemoryApproverKeyStore keyStore;
  late InMemoryAgentReplayStore replayStore;
  late int biometricPrompts;
  late bool biometricShouldPass;
  late AgentApproverService service;
  late String accountId;
  late ApproverSetBody genesisSet;

  setUp(() async {
    fakeNow = DateTime.utc(2026, 12, 27, 12, 0, 0);
    keyStore = InMemoryApproverKeyStore();
    replayStore = InMemoryAgentReplayStore();
    biometricPrompts = 0;
    biometricShouldPass = true;
    service = AgentApproverService(
      keyStore: keyStore,
      replayStore: replayStore,
      biometricGate: CallbackBiometricGate((_) async {
        biometricPrompts++;
        return biometricShouldPass;
      }),
      pinnedServerOrigin: _serverOrigin,
      clock: () => fakeNow,
    );
    accountId = _uuid.v4();
    await service.enrollThisPhone(deviceId: _uuid.v4(), deviceLabel: 'Pixel 9 Pro');
    final genesis = await service.createGenesisApproverSet(accountId: accountId, accountKeyVersion: 1);
    genesisSet = genesis.body;
    biometricPrompts = 0;
  });

  tearDown(() async {
    await service.dispose();
    keyStore.dispose();
  });

  group('agent1 request/release round-trip', () {
    test('Approve, Narrow (once + read-only + 15m), Deny, and Deny & pause 10m all emit exact 34,397 B boxes', () async {
      final agentId = _uuid.v4();
      final itemId = _uuid.v4();
      final grant = kAgentCapabilityPresets.first.toGrant(grantId: _uuid.v4(), itemId: itemId, allowedAgentIds: [agentId]);
      final agent = AgentIdentityModel(agentId: agentId, slug: 'claude-code', runnerId: _uuid.v4(), label: 'Claude Code');
      final r = await _makeRunner(now: fakeNow, agents: [agent]);
      final runner = r.runner;

      // 1) Approve full task
      final req1 = await _makeSealedRequest(
        accountId: accountId,
        runner: runner,
        runnerSigSk: r.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
      );
      final reqId1 = uuidText(req1.request.requestId);
      final opened1 = await service.openPendingRequest(
        accountId: accountId,
        runner: runner,
        requestId: reqId1,
        bodyCt: req1.envelope.bodyCt,
        keyBox: req1.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );
      expect(opened1.isFirstTime, isTrue);
      expect(opened1.agentName, 'Claude Code');
      expect(opened1.verifiedTarget, 'api.github.com');

      final approved = await service.sealRelease(
        request: opened1,
        decision: Decision.approve,
        currentApprovers: genesisSet,
        payloadBytes: Uint8List.fromList(utf8.encode('ghp_test_token_123')),
        baseScope: grant.toBaseScopeJson(),
      );
      expect(approved.releaseBox.length, agent1ReleaseBoxLength); // exact 34,397 B
      expect(biometricPrompts, 1);
      // Issue #5: plaintext payload buffer in releaseBody is zeroized in finally after sealing.
      expect(approved.releaseBody.payloadBytes.every((b) => b == 0), isTrue);

      final runnerVerified1 = await AgentReleaseBody.openAndVerify(
        oneTimeKx1PrivateKey: req1.oneTimeKxSk,
        request: req1.request,
        requestBodyHash: req1.bodyHash,
        approvers: genesisSet,
        now: fakeNow.millisecondsSinceEpoch ~/ 1000,
        releaseBox: approved.releaseBox,
      );
      expect(runnerVerified1.decision, Decision.approve);
      expect(runnerVerified1.securityClass, SecurityClass.classB);
      expect(utf8.decode(runnerVerified1.payloadBytes), 'ghp_test_token_123');
      // Ephemeral key must be zeroized on runner openAndVerify (§5.4).
      expect(req1.oneTimeKxSk.every((b) => b == 0), isTrue);

      // Replaying same requestId must be rejected on phone.
      await expectLater(
        service.openPendingRequest(
          accountId: accountId,
          runner: runner,
          requestId: reqId1,
          bodyCt: req1.envelope.bodyCt,
          keyBox: req1.envelope.keyBoxes.single.keyBox,
          currentApprovers: genesisSet,
          expectedServerOrigin: _serverOrigin,
          grants: [grant],
        ),
        throwsA(isA<ReplayRequestException>()),
      );

      // 2) Approve & narrow: This call only + Read-only + 15 min
      final req2 = await _makeSealedRequest(
        accountId: accountId,
        runner: runner,
        runnerSigSk: r.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
      );
      final opened2 = await service.openPendingRequest(
        accountId: accountId,
        runner: runner,
        requestId: uuidText(req2.request.requestId),
        bodyCt: req2.envelope.bodyCt,
        keyBox: req2.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );
      final narrowedChoice = ApprovalNarrowingSelection({
        ApprovalNarrowingChoice.thisCallOnly,
        ApprovalNarrowingChoice.readOnly,
        ApprovalNarrowingChoice.fifteenMinutes,
      });
      final narrowed = await service.sealRelease(
        request: opened2,
        decision: Decision.approve,
        currentApprovers: genesisSet,
        narrowing: narrowedChoice,
        payloadBytes: Uint8List.fromList(utf8.encode('ghp_narrow_token')),
        baseScope: grant.toBaseScopeJson(),
      );
      expect(narrowed.releaseBox.length, agent1ReleaseBoxLength);
      final runnerVerified2 = await AgentReleaseBody.openAndVerify(
        oneTimeKx1PrivateKey: req2.oneTimeKxSk,
        request: req2.request,
        requestBodyHash: req2.bodyHash,
        approvers: genesisSet,
        now: fakeNow.millisecondsSinceEpoch ~/ 1000,
        releaseBox: narrowed.releaseBox,
      );
      expect(runnerVerified2.narrowedFlags & Agent1ReleaseFlags.downgradedToOnce, isNonZero);
      expect(runnerVerified2.narrowedFlags & Agent1ReleaseFlags.downgradedToReadOnly, isNonZero);
      expect(runnerVerified2.expiresAt - runnerVerified2.issuedAt, lessThanOrEqualTo(300));
      final policyMap = jsonDecode(utf8.decode(runnerVerified2.narrowedPolicyJson)) as Map<String, Object?>;
      final budgets = policyMap['budgets']! as Map<String, Object?>;
      expect(budgets['maxCalls'], 1);
      expect(budgets['maxWrites'], 0);
      final graphql = policyMap['graphql']! as Map<String, Object?>;
      expect(graphql['allowedMutations'], isEmpty);
      final restRules = policyMap['restRules']! as List<Object?>;
      for (final rule in restRules) {
        final methods = (rule! as Map<String, Object?>)['methods']! as List<Object?>;
        expect(methods.every((m) => m == 'GET' || m == 'HEAD'), isTrue);
      }

      // 3) Deny (exact 34,397 B box, empty payload, expiresAt == 0)
      final req3 = await _makeSealedRequest(
        accountId: accountId,
        runner: runner,
        runnerSigSk: r.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
      );
      final opened3 = await service.openPendingRequest(
        accountId: accountId,
        runner: runner,
        requestId: uuidText(req3.request.requestId),
        bodyCt: req3.envelope.bodyCt,
        keyBox: req3.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );
      final denied = await service.sealRelease(request: opened3, decision: Decision.deny, currentApprovers: genesisSet);
      expect(denied.releaseBox.length, agent1ReleaseBoxLength);
      final runnerVerified3 = await AgentReleaseBody.openAndVerify(
        oneTimeKx1PrivateKey: req3.oneTimeKxSk,
        request: req3.request,
        requestBodyHash: req3.bodyHash,
        approvers: genesisSet,
        now: fakeNow.millisecondsSinceEpoch ~/ 1000,
        releaseBox: denied.releaseBox,
      );
      expect(runnerVerified3.decision, Decision.deny);
      expect(runnerVerified3.securityClass, SecurityClass.none);
      expect(runnerVerified3.expiresAt, 0);
      expect(runnerVerified3.payloadBytes, isEmpty);

      // 4) Deny & pause 10m (exact 34,397 B box)
      final req4 = await _makeSealedRequest(
        accountId: accountId,
        runner: runner,
        runnerSigSk: r.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
      );
      final opened4 = await service.openPendingRequest(
        accountId: accountId,
        runner: runner,
        requestId: uuidText(req4.request.requestId),
        bodyCt: req4.envelope.bodyCt,
        keyBox: req4.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );
      final paused = await service.sealRelease(request: opened4, decision: Decision.denyAndPause10m, currentApprovers: genesisSet);
      expect(paused.releaseBox.length, agent1ReleaseBoxLength);
      final runnerVerified4 = await AgentReleaseBody.openAndVerify(
        oneTimeKx1PrivateKey: req4.oneTimeKxSk,
        request: req4.request,
        requestBodyHash: req4.bodyHash,
        approvers: genesisSet,
        now: fakeNow.millisecondsSinceEpoch ~/ 1000,
        releaseBox: paused.releaseBox,
      );
      expect(runnerVerified4.decision, Decision.denyAndPause10m);
      expect(runnerVerified4.payloadKind, PayloadKind.emptyDeny);
    });

    test('rejects stale runner epoch and enforces 10-second near-expiry Approve cutoff', () async {
      final agentId = _uuid.v4();
      final grant = kAgentCapabilityPresets.first.toGrant(grantId: _uuid.v4(), itemId: _uuid.v4(), allowedAgentIds: [agentId]);
      final agent = AgentIdentityModel(agentId: agentId, slug: 'claude', runnerId: _uuid.v4(), label: 'Claude');
      final r = await _makeRunner(now: fakeNow, agents: [agent]);

      // Enroll a second phone so currentApprovers is epoch 2 while runner submits epoch 1.
      final cand = await service.createEnrollCandidate(deviceId: _uuid.v4(), deviceLabel: 'iPad Backup', uploadToServer: false);
      final epoch2 = await service.enrollApprover(current: genesisSet, candidate: cand.keyMaterial.toApproverEntry());
      cand.dispose();

      final staleReq = await _makeSealedRequest(
        accountId: accountId,
        runner: r.runner,
        runnerSigSk: r.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
        runnerEpochOverride: 1,
      );
      await expectLater(
        service.openPendingRequest(
          accountId: accountId,
          runner: r.runner,
          requestId: uuidText(staleReq.request.requestId),
          bodyCt: staleReq.envelope.bodyCt,
          keyBox: staleReq.envelope.keyBoxes.single.keyBox,
          currentApprovers: epoch2.body,
          expectedServerOrigin: _serverOrigin,
          grants: [grant],
        ),
        throwsA(isA<StaleRunnerEpochException>()),
      );

      // Near-expiry cutoff: expires in 8 seconds (< 10s margin) -> Approve blocked.
      final expiringReq = await _makeSealedRequest(
        accountId: accountId,
        runner: r.runner,
        runnerSigSk: r.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
        ttlSec: 30,
      );
      final opened = await service.openPendingRequest(
        accountId: accountId,
        runner: r.runner,
        requestId: uuidText(expiringReq.request.requestId),
        bodyCt: expiringReq.envelope.bodyCt,
        keyBox: expiringReq.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );
      fakeNow = fakeNow.add(const Duration(seconds: 22));
      await expectLater(
        service.sealRelease(
          request: opened,
          decision: Decision.approve,
          currentApprovers: genesisSet,
          payloadBytes: Uint8List.fromList([1, 2, 3]),
        ),
        throwsA(isA<RequestNearExpiryException>()),
      );
    });

    test('arms single-use 60s foreground TOTP standby with strict 6-field scope binding and guaranteed eviction', () async {
      final agentId = _uuid.v4();
      final otherAgentId = _uuid.v4();
      final itemId = _uuid.v4();
      final otherItemId = _uuid.v4();
      final grant = CapabilityGrant(
        grantId: _uuid.v4(),
        handle: 'github-browser',
        itemId: itemId,
        label: 'GitHub Browser',
        allowedAgentIds: [agentId, otherAgentId],
        securityClass: SecurityClass.classB,
        hosts: const ['github.com', 'evil.github.com'],
        hasTotp: true,
      );
      final otherItemGrant = CapabilityGrant(
        grantId: _uuid.v4(),
        handle: 'github-other-item',
        itemId: otherItemId,
        label: 'Other GitHub Login',
        allowedAgentIds: [agentId],
        securityClass: SecurityClass.classB,
        hosts: const ['github.com'],
        hasTotp: true,
      );
      final agent = AgentIdentityModel(agentId: agentId, slug: 'browser-bot', runnerId: _uuid.v4(), label: 'Browser Bot');
      final otherAgent = AgentIdentityModel(agentId: otherAgentId, slug: 'other-bot', runnerId: _uuid.v4(), label: 'Other Bot');
      final r1 = await _makeRunner(now: fakeNow, agents: [agent, otherAgent]);
      final r2 = await _makeRunner(now: fakeNow, agents: [agent]);

      final loginReq = await _makeSealedRequest(
        accountId: accountId,
        runner: r1.runner,
        runnerSigSk: r1.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
        actionKind: ActionKind.browserSignIn,
        grantHandle: 'github-browser',
        verifiedTarget: 'github.com',
      );
      final openedLogin = await service.openPendingRequest(
        accountId: accountId,
        runner: r1.runner,
        requestId: uuidText(loginReq.request.requestId),
        bodyCt: loginReq.envelope.bodyCt,
        keyBox: loginReq.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );
      expect(openedLogin.hasTotpForBrowserLogin, isTrue);

      final loginRelease = await service.sealRelease(
        request: openedLogin,
        decision: Decision.approve,
        currentApprovers: genesisSet,
        payloadBytes: Uint8List.fromList(utf8.encode('{"user":"octocat","pass":"secret"}')),
      );
      expect(biometricPrompts, 1);
      expect(loginRelease.armedTotpStandby, isNotNull);
      expect(loginRelease.armedTotpStandby!.runnerId, r1.runner.runnerId);
      expect(service.hasBiometricKeyLoadedForStandby, isTrue);

      // Issue #2: A totp_code from a DIFFERENT runnerId, agentId, itemId, or signInHost
      // MUST NOT match standby (biometric cancellation proves it did NOT bypass biometrics!).
      fakeNow = fakeNow.add(const Duration(seconds: 5));
      final wrongRunnerTotp = await _makeSealedRequest(
        accountId: accountId,
        runner: r2.runner,
        runnerSigSk: r2.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
        actionKind: ActionKind.totpCode,
        flags: Agent1RequestFlags.sandboxVerified | Agent1RequestFlags.wysiwysPresent | Agent1RequestFlags.parentRequestPresent,
        grantHandle: 'github-browser',
        verifiedTarget: 'github.com',
        parentRequestId: loginReq.request.requestId,
        actionDigest: wysiwysTotpDigest(parentRequestId: loginReq.request.requestId, signInHost: 'github.com'),
      );
      final openedWrongRunner = await service.openPendingRequest(
        accountId: accountId,
        runner: r2.runner,
        requestId: uuidText(wrongRunnerTotp.request.requestId),
        bodyCt: wrongRunnerTotp.envelope.bodyCt,
        keyBox: wrongRunnerTotp.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );
      biometricShouldPass = false;
      await expectLater(
        service.sealRelease(
          request: openedWrongRunner,
          decision: Decision.approve,
          currentApprovers: genesisSet,
          payloadBytes: Uint8List.fromList(utf8.encode('111111')),
        ),
        throwsA(isA<BiometricRequiredException>()),
      );
      expect(biometricPrompts, 2); // Required fresh biometrics (did NOT bypass)!

      // Same check for mismatched itemId and mismatched signInHost:
      final wrongItemTotp = await _makeSealedRequest(
        accountId: accountId,
        runner: r1.runner,
        runnerSigSk: r1.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
        actionKind: ActionKind.totpCode,
        flags: Agent1RequestFlags.sandboxVerified | Agent1RequestFlags.wysiwysPresent | Agent1RequestFlags.parentRequestPresent,
        grantHandle: 'github-other-item',
        verifiedTarget: 'github.com',
        parentRequestId: loginReq.request.requestId,
        actionDigest: wysiwysTotpDigest(parentRequestId: loginReq.request.requestId, signInHost: 'github.com'),
      );
      final openedWrongItem = await service.openPendingRequest(
        accountId: accountId,
        runner: r1.runner,
        requestId: uuidText(wrongItemTotp.request.requestId),
        bodyCt: wrongItemTotp.envelope.bodyCt,
        keyBox: wrongItemTotp.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant, otherItemGrant],
      );
      expect(service.activeTotpStandby!.matchesChildRequest(openedWrongItem, fakeNow), isFalse);

      // Re-arm standby cleanly and confirm exact-scope child totp_code succeeds without 2nd biometric prompt.
      biometricShouldPass = true;
      final loginReq2 = await _makeSealedRequest(
        accountId: accountId,
        runner: r1.runner,
        runnerSigSk: r1.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
        actionKind: ActionKind.browserSignIn,
        grantHandle: 'github-browser',
        verifiedTarget: 'github.com',
      );
      final openedLogin2 = await service.openPendingRequest(
        accountId: accountId,
        runner: r1.runner,
        requestId: uuidText(loginReq2.request.requestId),
        bodyCt: loginReq2.envelope.bodyCt,
        keyBox: loginReq2.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );
      await service.sealRelease(
        request: openedLogin2,
        decision: Decision.approve,
        currentApprovers: genesisSet,
        payloadBytes: Uint8List.fromList(utf8.encode('{"user":"octocat","pass":"secret"}')),
      );
      final promptsAfterLogin = biometricPrompts;

      fakeNow = fakeNow.add(const Duration(seconds: 15));
      final totpDigest = wysiwysTotpDigest(parentRequestId: loginReq2.request.requestId, signInHost: 'github.com');
      final totpReq = await _makeSealedRequest(
        accountId: accountId,
        runner: r1.runner,
        runnerSigSk: r1.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
        actionKind: ActionKind.totpCode,
        flags: Agent1RequestFlags.sandboxVerified | Agent1RequestFlags.wysiwysPresent | Agent1RequestFlags.parentRequestPresent,
        grantHandle: 'github-browser',
        verifiedTarget: 'github.com',
        parentRequestId: loginReq2.request.requestId,
        actionDigest: totpDigest,
      );
      final openedTotp = await service.openPendingRequest(
        accountId: accountId,
        runner: r1.runner,
        requestId: uuidText(totpReq.request.requestId),
        bodyCt: totpReq.envelope.bodyCt,
        keyBox: totpReq.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );
      final totpRelease = await service.sealRelease(
        request: openedTotp,
        decision: Decision.approve,
        currentApprovers: genesisSet,
        payloadBytes: Uint8List.fromList(utf8.encode('123456')),
      );
      expect(biometricPrompts, promptsAfterLogin); // Zero extra prompt!
      expect(service.activeTotpStandby!.consumed, isTrue);
      expect(service.hasBiometricKeyLoadedForStandby, isFalse);

      final verifiedTotp = await AgentReleaseBody.openAndVerify(
        oneTimeKx1PrivateKey: totpReq.oneTimeKxSk,
        request: totpReq.request,
        requestBodyHash: totpReq.bodyHash,
        approvers: genesisSet,
        now: fakeNow.millisecondsSinceEpoch ~/ 1000,
        releaseBox: totpRelease.releaseBox,
      );
      expect(verifiedTotp.payloadKind, PayloadKind.totpCode);
      expect(utf8.decode(verifiedTotp.payloadBytes), '123456');
    });

    test('evicts approver_sig immediately when submitRelease fails during TOTP standby arming (Issue #2)', () async {
      final failingApi = AgentAccessApi(
        server: Uri.parse(_serverOrigin),
        client: MockClient((_) async => http.Response('server error', 500)),
        accessToken: () async => 'tok',
      );
      final uploadService = AgentApproverService(
        keyStore: InMemoryApproverKeyStore(),
        replayStore: InMemoryAgentReplayStore(),
        biometricGate: CallbackBiometricGate((_) async => true),
        api: failingApi,
        clock: () => fakeNow,
      );
      addTearDown(uploadService.dispose);

      await uploadService.enrollThisPhone(deviceId: _uuid.v4(), deviceLabel: 'Pixel');
      final gen = await uploadService.createGenesisApproverSet(accountId: accountId, accountKeyVersion: 1);
      final agentId = _uuid.v4();
      final grant = CapabilityGrant(
        grantId: _uuid.v4(),
        handle: 'github-browser',
        itemId: _uuid.v4(),
        label: 'GitHub Browser',
        allowedAgentIds: [agentId],
        securityClass: SecurityClass.classB,
        hosts: const ['github.com'],
        hasTotp: true,
      );
      final agent = AgentIdentityModel(agentId: agentId, slug: 'browser', runnerId: _uuid.v4(), label: 'Browser');
      final r = await _makeRunner(now: fakeNow, agents: [agent]);
      final req = await _makeSealedRequest(
        accountId: accountId,
        runner: r.runner,
        runnerSigSk: r.runnerSigSk,
        approvers: gen.body,
        agentId: agentId,
        now: fakeNow,
        actionKind: ActionKind.browserSignIn,
        grantHandle: 'github-browser',
        verifiedTarget: 'github.com',
      );
      final opened = await uploadService.openPendingRequest(
        accountId: accountId,
        runner: r.runner,
        requestId: uuidText(req.request.requestId),
        bodyCt: req.envelope.bodyCt,
        keyBox: req.envelope.keyBoxes.single.keyBox,
        currentApprovers: gen.body,
        grants: [grant],
      );

      await expectLater(
        uploadService.sealRelease(
          request: opened,
          decision: Decision.approve,
          currentApprovers: gen.body,
          payloadBytes: Uint8List.fromList(utf8.encode('{"user":"a","pass":"b"}')),
          uploadToServer: true,
        ),
        throwsA(isA<AgentApiException>()),
      );
      // Key MUST be evicted on upload failure — never stuck loaded!
      expect(uploadService.hasBiometricKeyLoadedForStandby, isFalse);
      expect(uploadService.activeTotpStandby, isNull);
    });
  });

  test('a request that names no duration is signed as one call for a minute, never the grant\'s longest', () async {
    final agentId = _uuid.v4();
    final grant = kAgentCapabilityPresets.first.toGrant(grantId: _uuid.v4(), itemId: _uuid.v4(), allowedAgentIds: [agentId]);
    final agent = AgentIdentityModel(agentId: agentId, slug: 'claude-code', runnerId: _uuid.v4(), label: 'Claude Code');
    final r = await _makeRunner(now: fakeNow, agents: [agent]);
    final req = await _makeSealedRequest(
      accountId: accountId,
      runner: r.runner,
      runnerSigSk: r.runnerSigSk,
      approvers: genesisSet,
      agentId: agentId,
      now: fakeNow,
      requestedDurationSec: 0,
    );
    final opened = await service.openPendingRequest(
      accountId: accountId,
      runner: r.runner,
      requestId: uuidText(req.request.requestId),
      bodyCt: req.envelope.bodyCt,
      keyBox: req.envelope.keyBoxes.single.keyBox,
      currentApprovers: genesisSet,
      expectedServerOrigin: _serverOrigin,
      grants: [grant],
    );

    final approved = await service.sealRelease(
      request: opened,
      decision: Decision.approve,
      currentApprovers: genesisSet,
      payloadBytes: Uint8List.fromList(utf8.encode('token')),
      baseScope: grant.toBaseScopeJson(),
      grantMaxDurationSec: grant.maxDurationSec,
    );

    final release = await AgentReleaseBody.openAndVerify(
      oneTimeKx1PrivateKey: req.oneTimeKxSk,
      request: req.request,
      requestBodyHash: req.bodyHash,
      approvers: genesisSet,
      now: fakeNow.millisecondsSinceEpoch ~/ 1000,
      releaseBox: approved.releaseBox,
    );
    expect(release.narrowedFlags & Agent1ReleaseFlags.downgradedToOnce, isNonZero);
    expect(release.expiresAt - release.issuedAt, agentSingleCallDuration.inSeconds);
    final policy = jsonDecode(utf8.decode(release.narrowedPolicyJson)) as Map<String, Object?>;
    expect((policy['budgets']! as Map<String, Object?>)['maxCalls'], 1);
    expect(policy['maxDurationSec'], agentSingleCallDuration.inSeconds);
  });

  test('a lock that lands while the app keys are unlocking leaves no key loaded', () async {
    for (final between in [false, true]) {
      final worker = Agent1CryptoWorker();
      addTearDown(worker.dispose);
      final store = _LockingKeyStore();
      final locking = AgentApproverService(
        keyStore: store,
        replayStore: InMemoryAgentReplayStore(),
        worker: worker,
        biometricGate: CallbackBiometricGate((_) async => true),
        clock: () => fakeNow,
      );
      addTearDown(locking.dispose);
      final phone = await locking.enrollThisPhone(deviceId: _uuid.v4(), deviceLabel: 'Pixel');
      await locking.lock();

      // Before the first key is loaded, then between the first and the second
      store.lockOnRead = () => unawaited(locking.lock());
      store.betweenTheKeys = between;
      await expectLater(locking.unlockForAppSession(phone.approverId), throwsA(isA<StateError>()));

      expect(locking.isUnlocked, isFalse);
      await expectLater(
        worker.sign(keyId: 'agent1:lease_sig', context: SignContext.agentRequest, message: const [1]),
        throwsA(isA<StateError>()),
      );
      // A box sealed to the second key would open had it been loaded
      final box = await worker.sealBox(publicKey: phone.approverKxPk, context: 'agent-control-box', plaintext: const [1]);
      await expectLater(worker.openBox(keyId: 'agent1:approver_kx', context: 'agent-control-box', box: box), throwsA(isA<StateError>()));
    }
  });

  test('revokeRunner asks the server to revoke even when the Stop cannot be sent', () async {
    final sent = <String>[];
    final api = AgentAccessApi(
      server: Uri.parse(_serverOrigin),
      client: MockClient((request) async {
        sent.add('${request.method} ${request.url.path}');
        return request.method == 'DELETE' ? http.Response('', 204) : http.Response('server error', 503);
      }),
      accessToken: () async => 'tok',
    );
    final connected = AgentApproverService(
      keyStore: InMemoryApproverKeyStore(),
      replayStore: InMemoryAgentReplayStore(),
      biometricGate: CallbackBiometricGate((_) async => true),
      api: api,
      clock: () => fakeNow,
    );
    addTearDown(connected.dispose);
    await connected.enrollThisPhone(deviceId: _uuid.v4(), deviceLabel: 'Pixel');
    final r = await _makeRunner(now: fakeNow, agents: const []);
    final container = ProviderContainer(
      overrides: [
        keyValueStoreProvider.overrideWithValue(KeyValueStore.memory()),
        clockProvider.overrideWithValue(() => fakeNow),
        agentApproverServiceProvider.overrideWithValue(connected),
      ],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(agentAccessControllerProvider.notifier);
    ctrl.hydrate(AgentAccessState(enabled: true, approverEpoch: 1, runners: [r.runner]), accountId: accountId);

    await ctrl.revokeRunner(r.runner.runnerId);

    expect(sent.first, startsWith('POST '), reason: 'the Stop was tried first');
    expect(sent.last, 'DELETE /kem/v1/agents/runners/${r.runner.runnerId}');
    expect(container.read(agentAccessControllerProvider).runners.single.revoked, isTrue);
  });

  group('Critical #1: HardwareApproverKeyStore encryption, biometric wrapping & cleanup', () {
    test('never persists plaintext approver keys in KeyValueStore and enforces hardware biometric unwrap', () async {
      final kv = KeyValueStore.memory();
      final vaults = VaultRegistry(kv);
      final vaultStore = VaultStore(kv, vaults, deriveKey: fastKdf);
      final session = await vaultStore.setupVault('master-passphrase');
      final deviceKeys = FakeDeviceKeys();

      final hwStore = HardwareApproverKeyStore(
        deviceKeys: deviceKeys,
        vaultStore: vaultStore,
        keyValueStore: kv,
        vaults: vaults,
        session: () => session,
      );
      final hwService = AgentApproverService(
        keyStore: hwStore,
        replayStore: VaultAgentReplayStore(vaultStore: vaultStore, session: () => session),
        biometricGate: CallbackBiometricGate((_) async => true),
        pinnedServerOrigin: _serverOrigin,
        clock: () => fakeNow,
      );
      addTearDown(hwService.dispose);

      final phone = await hwService.enrollThisPhone(deviceId: _uuid.v4(), deviceLabel: 'Hardware Pixel');
      final bioTag = agentBioWrapTag(vaults.active, phone.approverId);
      final appTag = agentAppWrapTag(vaults.active, phone.approverId);

      // Hardware tags are recorded for vault-delete cleanup and exist in FakeDeviceKeys.
      expect(deviceKeys.wrapping.containsKey(bioTag), isTrue);
      expect(deviceKeys.wrapping.containsKey(appTag), isTrue);
      expect(agentHardwareTagsForVault(kv, vaults.active), containsAll([bioTag, appTag]));

      // Load raw keys once via legitimate API to verify NONE of their bytes appear in plaintext in KeyValueStore!
      final loadedApp = await hwStore.loadAppUnlockedKeys(phone.approverId);
      expect(loadedApp, isNotNull);
      expect(deviceKeys.reasons, isEmpty); // App-session load does NOT prompt biometric trust2 tag!

      final loadedBio = await hwStore.loadBiometricApproverSigKey(phone.approverId, reason: 'Approve API token');
      expect(loadedBio, isNotNull);
      expect(deviceKeys.reasons, ['Approve API token']); // Biometric hardware tag WAS unwrapped with reason!

      final bioB64 = b64urlEncode(loadedBio!);
      final leaseB64 = b64urlEncode(loadedApp!.leaseSigSk);
      final kxB64 = b64urlEncode(loadedApp.approverKxSk);
      for (final key in kv.storedKeys()) {
        final rawValue = kv.getItem(key) ?? '';
        expect(rawValue.contains(bioB64.substring(0, 32)), isFalse, reason: 'Plaintext approverSigSk leaked in $key');
        expect(rawValue.contains(leaseB64.substring(0, 32)), isFalse, reason: 'Plaintext leaseSigSk leaked in $key');
        expect(rawValue.contains(kxB64.substring(0, 32)), isFalse, reason: 'Plaintext approverKxSk leaked in $key');
      }
      wipe(loadedBio);
      wipe(loadedApp.leaseSigSk);
      wipe(loadedApp.approverKxSk);

      // Cancelled hardware prompt maps to BiometricRequiredException.
      deviceKeys.failNext = DeviceKeyProblem.cancelled;
      await expectLater(
        hwStore.loadBiometricApproverSigKey(phone.approverId, reason: 'Approve'),
        throwsA(isA<BiometricRequiredException>()),
      );

      // deleteBundle deletes both hardware wrapping keys and clears vault bundle.
      await hwStore.deleteBundle(phone.approverId);
      expect(deviceKeys.wrapping.containsKey(bioTag), isFalse);
      expect(deviceKeys.wrapping.containsKey(appTag), isFalse);
      expect(await hwStore.activeApproverId(), isNull);
    });

    test('fails closed with HardwareApproverKeyUnavailableException when hardware wrapping is unavailable', () async {
      final kv = KeyValueStore.memory();
      final vaults = VaultRegistry(kv);
      final vaultStore = VaultStore(kv, vaults, deriveKey: fastKdf);
      final session = await vaultStore.setupVault('master-passphrase');
      final noHwKeys = FakeDeviceKeys(hasHardware: false);

      final hwStore = HardwareApproverKeyStore(
        deviceKeys: noHwKeys,
        vaultStore: vaultStore,
        keyValueStore: kv,
        vaults: vaults,
        session: () => session,
      );
      final hwService = AgentApproverService(
        keyStore: hwStore,
        replayStore: InMemoryAgentReplayStore(),
        biometricGate: CallbackBiometricGate((_) async => true),
        clock: () => fakeNow,
      );
      addTearDown(hwService.dispose);

      await expectLater(
        hwService.enrollThisPhone(deviceId: _uuid.v4(), deviceLabel: 'Simulator'),
        throwsA(isA<HardwareApproverKeyUnavailableException>()),
      );
    });
  });

  group('Critical #3: Fail-closed controller, biometric revokeRunner & real VaultAgentSecretResolver', () {
    test(
      'VaultAgentSecretResolver extracts login password, browser login JSON, live TOTP code, and note text; fails closed if missing',
      () async {
        final kv = KeyValueStore.memory();
        final vaults = VaultRegistry(kv);
        final vaultStore = VaultStore(kv, vaults, deriveKey: fastKdf);
        final session = await vaultStore.setupVault('secret');

        final loginId = _uuid.v4();
        final otpId = _uuid.v4();
        final noteId = _uuid.v4();
        final login = Login(
          id: loginId,
          name: 'GitHub',
          username: 'octocat',
          password: 'ghp_real_secret_value',
          accountId: otpId,
          addedAt: 1700000000,
        );
        final otp = OtpAccount(id: otpId, issuer: 'GitHub', label: 'octocat', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1700000000);
        final note = SecureNote(id: noteId, title: 'AWS Key', text: 'AKIAIOSFODNN7EXAMPLE', addedAt: 1700000000);

        var vaultState = VaultState(
          phase: VaultPhase.unlocked,
          session: session,
          vault: VaultInfo(id: vaults.active),
          logins: [login],
          accounts: [otp],
          notes: [note],
        );
        final resolver = VaultAgentSecretResolver(() => vaultState);

        PendingApprovalRequest makeReq(ActionKind kind, String itemId) => PendingApprovalRequest(
          requestId: _uuid.v4(),
          accountId: accountId,
          runnerId: _uuid.v4(),
          runnerLabel: 'Host',
          agentId: _uuid.v4(),
          agentName: 'Agent',
          grantHandle: 'h',
          itemId: itemId,
          verifiedTarget: 'github.com',
          actionKind: kind,
          securityClass: SecurityClass.classB,
          isFirstTime: false,
          sandboxVerified: true,
          rawCdpRequested: false,
          wysiwysPresent: false,
          summaryFields: const [],
          agentReason: '',
          actionDigest: Uint8List(32),
          requestBodyHash: Uint8List(32),
          oneTimeKx1PublicKey: Uint8List(1600),
          requestedDurationSec: 300,
          runnerApproverEpoch: 1,
          createdAt: fakeNow,
          expiresAt: fakeNow.add(const Duration(minutes: 5)),
        );

        final httpBytes = await resolver.resolvePayload(request: makeReq(ActionKind.httpTask, loginId), grant: null, now: fakeNow);
        expect(utf8.decode(httpBytes), 'ghp_real_secret_value');

        final browserBytes = await resolver.resolvePayload(request: makeReq(ActionKind.browserSignIn, loginId), grant: null, now: fakeNow);
        expect(jsonDecode(utf8.decode(browserBytes)), {'username': 'octocat', 'password': 'ghp_real_secret_value'});

        final totpBytes = await resolver.resolvePayload(request: makeReq(ActionKind.totpCode, loginId), grant: null, now: fakeNow);
        expect(utf8.decode(totpBytes), matches(RegExp(r'^\d{6}$')));

        final noteBytes = await resolver.resolvePayload(request: makeReq(ActionKind.httpOnce, noteId), grant: null, now: fakeNow);
        expect(utf8.decode(noteBytes), 'AKIAIOSFODNN7EXAMPLE');

        final pinBytes = await resolver.resolvePayload(request: makeReq(ActionKind.profilePin, _uuid.v4()), grant: null, now: fakeNow);
        expect(pinBytes, isEmpty);

        // Missing item fails closed (never returns empty bytes for a credential action!).
        await expectLater(
          resolver.resolvePayload(request: makeReq(ActionKind.httpTask, _uuid.v4()), grant: null, now: fakeNow),
          throwsA(isA<MissingVaultSecretException>()),
        );

        // Locked vault fails closed.
        vaultState = VaultState(
          phase: VaultPhase.locked,
          vault: VaultInfo(id: vaults.active),
        );
        await expectLater(
          resolver.resolvePayload(request: makeReq(ActionKind.httpTask, loginId), grant: null, now: fakeNow),
          throwsA(isA<MissingVaultSecretException>()),
        );
      },
    );

    test('AgentAccessController fails closed on stopAll, unpauseAgent, assignPreset, and revokeRunner without mutating state', () async {
      final agentId = _uuid.v4();
      final pausedAgent = AgentIdentityModel(
        agentId: agentId,
        slug: 'bot',
        runnerId: _uuid.v4(),
        label: 'Bot',
        pausedUntil: fakeNow.add(const Duration(minutes: 10)),
      );
      final r = await _makeRunner(now: fakeNow, agents: [pausedAgent]);
      final session = ActiveAgentSession(
        sessionId: _uuid.v4(),
        requestId: _uuid.v4(),
        runnerId: r.runner.runnerId,
        runnerLabel: 'Host',
        agentId: agentId,
        agentName: 'Bot',
        grantHandle: 'g',
        verifiedTarget: 'api.github.com',
        securityClass: SecurityClass.classB,
        startedAt: fakeNow,
        expiresAt: fakeNow.add(const Duration(minutes: 20)),
      );

      var allowBio = false;
      final container = ProviderContainer(
        overrides: [
          keyValueStoreProvider.overrideWithValue(KeyValueStore.memory()),
          clockProvider.overrideWithValue(() => fakeNow),
          approverKeyStoreProvider.overrideWithValue(InMemoryApproverKeyStore()),
          agentReplayStoreProvider.overrideWithValue(InMemoryAgentReplayStore()),
          agentBiometricGateProvider.overrideWithValue(CallbackBiometricGate((_) async => allowBio)),
        ],
      );
      addTearDown(container.dispose);

      final ctrl = container.read(agentAccessControllerProvider.notifier);
      ctrl.hydrate(AgentAccessState(enabled: true, approverEpoch: 1, runners: [r.runner], activeSessions: [session]));

      // Service is NOT unlocked -> ALL 4 operations must fail closed AND preserve state!
      await expectLater(ctrl.stopAll(), throwsA(isA<StateError>()));
      expect(container.read(agentAccessControllerProvider).activeSessions, hasLength(1));

      await expectLater(ctrl.unpauseAgent(runnerId: r.runner.runnerId, agentId: agentId), throwsA(isA<StateError>()));
      expect(container.read(agentAccessControllerProvider).runners.single.agents.single.isPausedAt(fakeNow), isTrue);

      await expectLater(
        ctrl.assignPreset(preset: kAgentCapabilityPresets.first, agentId: agentId, vaultItemId: _uuid.v4()),
        throwsA(isA<StateError>()),
      );
      expect(container.read(agentAccessControllerProvider).grants, isEmpty);

      await expectLater(ctrl.revokeRunner(r.runner.runnerId), throwsA(isA<StateError>()));
      expect(container.read(agentAccessControllerProvider).runners.single.revoked, isFalse);

      // Now enable Agent Access (allowBio = true), add runner, then test biometric rejection on assignPreset & revokeRunner!
      allowBio = true;
      await ctrl.enableAgentAccess(deviceLabel: 'Phone', accountId: accountId, deviceId: _uuid.v4());
      ctrl.addPairedRunner(r.runner);

      allowBio = false;
      await expectLater(
        ctrl.assignPreset(preset: kAgentCapabilityPresets.first, agentId: agentId, vaultItemId: _uuid.v4()),
        throwsA(isA<BiometricRequiredException>()),
      );
      expect(container.read(agentAccessControllerProvider).grants, isEmpty);

      await expectLater(ctrl.revokeRunner(r.runner.runnerId), throwsA(isA<BiometricRequiredException>()));
      expect(container.read(agentAccessControllerProvider).runners.single.revoked, isFalse);

      // With biometrics passing, revokeRunner succeeds!
      allowBio = true;
      await ctrl.revokeRunner(r.runner.runnerId);
      expect(container.read(agentAccessControllerProvider).runners.single.revoked, isTrue);
    });
  });

  group('Critical #4: openPendingRequest strict authorization & no Class C downgrade', () {
    test(
      'rejects missing/mismatched origin, mismatched accountId, unknown/disabled/paused agent, unassigned grant, and wrong host',
      () async {
        final agentId = _uuid.v4();
        final disabledAgentId = _uuid.v4();
        final pausedAgentId = _uuid.v4();
        final grant = kAgentCapabilityPresets.first.toGrant(
          grantId: _uuid.v4(),
          itemId: _uuid.v4(),
          allowedAgentIds: [agentId, disabledAgentId, pausedAgentId],
        );
        final activeAgent = AgentIdentityModel(agentId: agentId, slug: 'ok', runnerId: _uuid.v4(), label: 'OK');
        final disabledAgent = AgentIdentityModel(agentId: disabledAgentId, slug: 'off', runnerId: _uuid.v4(), label: 'Off', enabled: false);
        final pausedAgent = AgentIdentityModel(
          agentId: pausedAgentId,
          slug: 'paused',
          runnerId: _uuid.v4(),
          label: 'Paused',
          pausedUntil: fakeNow.add(const Duration(minutes: 5)),
        );
        final r = await _makeRunner(now: fakeNow, agents: [activeAgent, disabledAgent, pausedAgent]);

        Future<PendingApprovalRequest> open(
          ({AgentRequestBody request, HybridEnvelope envelope, Uint8List bodyHash, Uint8List oneTimeKxSk}) req, {
          String? origin = _serverOrigin,
          String? acct,
          List<CapabilityGrant>? grants,
          AgentApproverService? svc,
        }) => (svc ?? service).openPendingRequest(
          accountId: acct ?? accountId,
          runner: r.runner,
          requestId: uuidText(req.request.requestId),
          bodyCt: req.envelope.bodyCt,
          keyBox: req.envelope.keyBoxes.single.keyBox,
          currentApprovers: genesisSet,
          expectedServerOrigin: origin,
          grants: grants ?? [grant],
        );

        // 1) Missing expectedServerOrigin (when service has no pinnedServerOrigin) -> MalformedException
        final unpinned = AgentApproverService(
          keyStore: keyStore,
          replayStore: replayStore,
          biometricGate: CallbackBiometricGate((_) async => true),
          clock: () => fakeNow,
        );
        addTearDown(unpinned.dispose);
        await unpinned.unlockForAppSession(service.activePhone!.approverId);
        final reqOrigin = await _makeSealedRequest(
          accountId: accountId,
          runner: r.runner,
          runnerSigSk: r.runnerSigSk,
          approvers: genesisSet,
          agentId: agentId,
          now: fakeNow,
        );
        await expectLater(open(reqOrigin, origin: null, svc: unpinned), throwsA(isA<MalformedException>()));

        // 2) Mismatched serverOrigin -> CorruptedException
        final reqWrongOrigin = await _makeSealedRequest(
          accountId: accountId,
          runner: r.runner,
          runnerSigSk: r.runnerSigSk,
          approvers: genesisSet,
          agentId: agentId,
          now: fakeNow,
          serverOrigin: 'https://evil.example.com',
        );
        await expectLater(open(reqWrongOrigin), throwsA(isA<CorruptedException>()));

        // 3) Mismatched accountId vs currentApprovers.accountId -> CorruptedException
        await expectLater(open(reqOrigin, acct: _uuid.v4()), throwsA(isA<CorruptedException>()));

        // 4) Unknown agent -> UnauthorizedAgentRequestException
        final reqUnknownAgent = await _makeSealedRequest(
          accountId: accountId,
          runner: r.runner,
          runnerSigSk: r.runnerSigSk,
          approvers: genesisSet,
          agentId: _uuid.v4(),
          now: fakeNow,
        );
        await expectLater(open(reqUnknownAgent), throwsA(isA<UnauthorizedAgentRequestException>()));

        // 5) Disabled agent -> UnauthorizedAgentRequestException
        final reqDisabled = await _makeSealedRequest(
          accountId: accountId,
          runner: r.runner,
          runnerSigSk: r.runnerSigSk,
          approvers: genesisSet,
          agentId: disabledAgentId,
          now: fakeNow,
        );
        await expectLater(open(reqDisabled), throwsA(isA<UnauthorizedAgentRequestException>()));

        // 6) Paused agent -> UnauthorizedAgentRequestException
        final reqPaused = await _makeSealedRequest(
          accountId: accountId,
          runner: r.runner,
          runnerSigSk: r.runnerSigSk,
          approvers: genesisSet,
          agentId: pausedAgentId,
          now: fakeNow,
        );
        await expectLater(open(reqPaused), throwsA(isA<UnauthorizedAgentRequestException>()));

        // 7) Unassigned grant -> UnauthorizedAgentRequestException
        await expectLater(open(reqOrigin, grants: const []), throwsA(isA<UnauthorizedAgentRequestException>()));

        // 8) Target host outside grant.hosts -> UnauthorizedAgentRequestException
        final reqWrongHost = await _makeSealedRequest(
          accountId: accountId,
          runner: r.runner,
          runnerSigSk: r.runnerSigSk,
          approvers: genesisSet,
          agentId: agentId,
          now: fakeNow,
          verifiedTarget: 'evil.example.com',
        );
        await expectLater(open(reqWrongHost), throwsA(isA<UnauthorizedAgentRequestException>()));

        // 9) ActionKind.profileRun requires Class C authorization and NEVER downgrades to Class B.
        final classCGrant = CapabilityGrant(
          grantId: _uuid.v4(),
          handle: 'aws-cli',
          itemId: _uuid.v4(),
          label: 'AWS CLI',
          allowedAgentIds: [agentId],
          securityClass: SecurityClass.classC,
          hosts: const ['/usr/bin/aws'],
        );
        final reqProfileRun = await _makeSealedRequest(
          accountId: accountId,
          runner: r.runner,
          runnerSigSk: r.runnerSigSk,
          approvers: genesisSet,
          agentId: agentId,
          now: fakeNow,
          actionKind: ActionKind.profileRun,
          flags: Agent1RequestFlags.sandboxVerified | Agent1RequestFlags.wysiwysPresent,
          grantHandle: 'aws-cli',
          verifiedTarget: '/usr/bin/aws',
        );
        // Agent only has allowedClasses {classA, classB} -> Class C rejected!
        await expectLater(open(reqProfileRun, grants: [classCGrant]), throwsA(isA<UnauthorizedAgentRequestException>()));

        // With Class C authorized on agent, opens as SecurityClass.classC (never Class B).
        final classCAgent = activeAgent.copyWith(allowedClasses: {SecurityClass.classB, SecurityClass.classC});
        final rClassC = await _makeRunner(now: fakeNow, agents: [classCAgent]);
        final reqProfileRunOk = await _makeSealedRequest(
          accountId: accountId,
          runner: rClassC.runner,
          runnerSigSk: rClassC.runnerSigSk,
          approvers: genesisSet,
          agentId: agentId,
          now: fakeNow,
          actionKind: ActionKind.profileRun,
          flags: Agent1RequestFlags.sandboxVerified | Agent1RequestFlags.wysiwysPresent,
          grantHandle: 'aws-cli',
          verifiedTarget: '/usr/bin/aws',
        );
        final openedProfile = await service.openPendingRequest(
          accountId: accountId,
          runner: rClassC.runner,
          requestId: uuidText(reqProfileRunOk.request.requestId),
          bodyCt: reqProfileRunOk.envelope.bodyCt,
          keyBox: reqProfileRunOk.envelope.keyBoxes.single.keyBox,
          currentApprovers: genesisSet,
          expectedServerOrigin: _serverOrigin,
          grants: [classCGrant],
        );
        expect(openedProfile.securityClass, SecurityClass.classC);
        expect(openedProfile.requiresDeliberateReadGuard, isTrue);
      },
    );
  });

  group('High #6: Durable bounded AgentReplayStore across restart', () {
    test('persists consumed requestIds and lastControlTs across service restart and prunes expired entries', () async {
      final agentId = _uuid.v4();
      final grant = kAgentCapabilityPresets.first.toGrant(grantId: _uuid.v4(), itemId: _uuid.v4(), allowedAgentIds: [agentId]);
      final agent = AgentIdentityModel(agentId: agentId, slug: 'bot', runnerId: _uuid.v4(), label: 'Bot');
      final r = await _makeRunner(now: fakeNow, agents: [agent]);

      final req = await _makeSealedRequest(
        accountId: accountId,
        runner: r.runner,
        runnerSigSk: r.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
        ttlSec: 120,
      );
      final reqId = uuidText(req.request.requestId);
      final opened = await service.openPendingRequest(
        accountId: accountId,
        runner: r.runner,
        requestId: reqId,
        bodyCt: req.envelope.bodyCt,
        keyBox: req.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );
      await service.sealRelease(request: opened, decision: Decision.deny, currentApprovers: genesisSet);
      await service.stopRunner(accountId: accountId, runner: r.runner, currentApproverEpoch: 1, uploadToServer: false);

      // Simulate fresh app restart sharing the durable replayStore + keyStore.
      final restarted = AgentApproverService(
        keyStore: keyStore,
        replayStore: replayStore,
        biometricGate: CallbackBiometricGate((_) async => true),
        pinnedServerOrigin: _serverOrigin,
        clock: () => fakeNow,
      );
      addTearDown(restarted.dispose);
      await restarted.unlockForAppSession(service.activePhone!.approverId);

      // Replaying consumed requestId after restart MUST still fail!
      await expectLater(
        restarted.openPendingRequest(
          accountId: accountId,
          runner: r.runner,
          requestId: reqId,
          bodyCt: req.envelope.bodyCt,
          keyBox: req.envelope.keyBoxes.single.keyBox,
          currentApprovers: genesisSet,
          expectedServerOrigin: _serverOrigin,
          grants: [grant],
        ),
        throwsA(isA<ReplayRequestException>()),
      );

      // Even if clock steps backwards slightly after restart, monotonic lastControlTs is preserved!
      final originalSec = fakeNow.millisecondsSinceEpoch ~/ 1000;
      fakeNow = fakeNow.subtract(const Duration(seconds: 30));
      final ctrl = await restarted.stopRunner(accountId: accountId, runner: r.runner, currentApproverEpoch: 1, uploadToServer: false);
      expect(ctrl.control.issuedAt, greaterThanOrEqualTo(originalSec));

      // Advance past expiresAt + 60s -> expired consumed entry is pruned on next persist.
      fakeNow = fakeNow.add(const Duration(minutes: 10));
      await restarted.stopRunner(accountId: accountId, runner: r.runner, currentApproverEpoch: 1, uploadToServer: false);
      final snap = await replayStore.load();
      expect(snap.consumedRequests.containsKey(reqId), isFalse);
    });
  });

  group('strict split key-role enforcement', () {
    test('lease_sig is rejected on AgentRelease and AgentUnpause', () async {
      final agentId = _uuid.v4();
      final grant = kAgentCapabilityPresets.first.toGrant(grantId: _uuid.v4(), itemId: _uuid.v4(), allowedAgentIds: [agentId]);
      final agent = AgentIdentityModel(agentId: agentId, slug: 'bot', runnerId: _uuid.v4(), label: 'Bot');
      final r = await _makeRunner(now: fakeNow, agents: [agent]);
      final req = await _makeSealedRequest(
        accountId: accountId,
        runner: r.runner,
        runnerSigSk: r.runnerSigSk,
        approvers: genesisSet,
        agentId: agentId,
        now: fakeNow,
      );
      final opened = await service.openPendingRequest(
        accountId: accountId,
        runner: r.runner,
        requestId: uuidText(req.request.requestId),
        bodyCt: req.envelope.bodyCt,
        keyBox: req.envelope.keyBoxes.single.keyBox,
        currentApprovers: genesisSet,
        expectedServerOrigin: _serverOrigin,
        grants: [grant],
      );

      // lease_sig MUST be rejected for AgentRelease.
      await expectLater(
        service.sealRelease(
          request: opened,
          decision: Decision.approve,
          currentApprovers: genesisSet,
          keyRole: ApproverKeyRole.leaseSig,
          payloadBytes: Uint8List.fromList([1]),
        ),
        throwsA(isA<AgentKeyRoleViolation>()),
      );

      // lease_sig MUST be rejected for AgentUnpause.
      await expectLater(
        service.sealControl(
          accountId: accountId,
          runner: r.runner,
          currentApproverEpoch: genesisSet.approverEpoch,
          controlKind: ControlKind.agentUnpause,
          keyRole: ApproverKeyRole.leaseSig,
          targetScope: 0x01,
          targetId: agentId,
        ),
        throwsA(isA<AgentKeyRoleViolation>()),
      );

      // And biometric cancellation blocks AgentUnpause even with approver_sig.
      biometricShouldPass = false;
      await expectLater(
        service.unpauseAgent(
          accountId: accountId,
          runner: r.runner,
          agentId: agentId,
          currentApproverEpoch: genesisSet.approverEpoch,
          uploadToServer: false,
        ),
        throwsA(isA<BiometricRequiredException>()),
      );
      expect(biometricPrompts, 1);

      // With biometric approval, AgentUnpause succeeds and verifies under approver_sig_pk!
      biometricShouldPass = true;
      final unpaused = await service.unpauseAgent(
        accountId: accountId,
        runner: r.runner,
        agentId: agentId,
        currentApproverEpoch: genesisSet.approverEpoch,
        uploadToServer: false,
      );
      expect(unpaused.controlBox.length, agent1ControlBoxLength); // exact 9,821 B
      final verifiedUnpause = await RunnerControlBody.openAndVerify(
        runnerKxSk: r.runnerKxSk,
        approvers: genesisSet,
        runnerId: uuidBytes(r.runner.runnerId),
        controlId: unpaused.control.controlId,
        now: fakeNow.millisecondsSinceEpoch ~/ 1000,
        controlBox: unpaused.controlBox,
      );
      expect(verifiedUnpause.controlKind, ControlKind.agentUnpause);
      expect(verifiedUnpause.signerKeyKind, ControlSignerKey.approverSig);
    });

    test('LeaseRefresh (< 3 days) and AgentStop succeed via non-biometric lease_sig without prompting biometrics', () async {
      final staleRunner = await _makeRunner(now: fakeNow, leaseRemaining: const Duration(days: 2));
      final healthyRunner = await _makeRunner(now: fakeNow, leaseRemaining: const Duration(days: 5));

      final refreshed = await service.refreshStaleLeases(
        accountId: accountId,
        runners: [staleRunner.runner, healthyRunner.runner],
        currentApproverEpoch: genesisSet.approverEpoch,
        uploadToServer: false,
      );
      expect(biometricPrompts, 0);
      expect(refreshed.keys, [staleRunner.runner.runnerId]);

      final leaseRes = refreshed[staleRunner.runner.runnerId]!;
      expect(leaseRes.controlBox.length, agent1ControlBoxLength); // 9,821 B
      final verifiedLease = await RunnerControlBody.openAndVerify(
        runnerKxSk: staleRunner.runnerKxSk,
        approvers: genesisSet,
        runnerId: uuidBytes(staleRunner.runner.runnerId),
        controlId: leaseRes.control.controlId,
        now: fakeNow.millisecondsSinceEpoch ~/ 1000,
        controlBox: leaseRes.controlBox,
      );
      expect(verifiedLease.controlKind, ControlKind.leaseRefresh);
      expect(verifiedLease.signerKeyKind, ControlSignerKey.leaseSig);

      // Immediate AgentStop kill switch uses lease_sig (0 biometric prompts).
      final stopRes = await service.stopRunner(
        accountId: accountId,
        runner: staleRunner.runner,
        currentApproverEpoch: genesisSet.approverEpoch,
        uploadToServer: false,
      );
      expect(biometricPrompts, 0);
      expect(stopRes.controlBox.length, agent1ControlBoxLength);
      final verifiedStop = await RunnerControlBody.openAndVerify(
        runnerKxSk: staleRunner.runnerKxSk,
        approvers: genesisSet,
        runnerId: uuidBytes(staleRunner.runner.runnerId),
        controlId: stopRes.control.controlId,
        now: fakeNow.millisecondsSinceEpoch ~/ 1000,
        lastControlTs: verifiedLease.issuedAt,
        controlBox: stopRes.controlBox,
      );
      expect(verifiedStop.controlKind, ControlKind.agentStop);
      expect(verifiedStop.signerKeyKind, ControlSignerKey.leaseSig);
      expect(verifiedStop.reasonCode, 0x01);
    });

    test('lock() wipes cached keys so subsequent operations require unlock', () async {
      final r = await _makeRunner(now: fakeNow);
      await service.lock();
      expect(service.isUnlocked, isFalse);
      await expectLater(
        service.stopRunner(accountId: accountId, runner: r.runner, currentApproverEpoch: genesisSet.approverEpoch, uploadToServer: false),
        throwsA(isA<StateError>()),
      );
    });
  });

  group('QR and 7-word Vaudenay SAS pairing round-trips + High #5 & #7 hardening', () {
    test('QR pairing computes RFC 7638 JWK thumbprint, rejects forged jkt/stale issuedAt, wipes secrets, and activates runner', () async {
      final runnerSig = await Sig2.generate();
      final runnerKx = await Kx1.generate();
      final runnerId = uuidBytes(_uuid.v4());
      final jwkJson = _makeEd25519Jwk();
      final dpopJkt = computeDpopJwkThumbprint(jwkJson);
      final pairingSecret = randomBytes(32);
      final runnerKeys = PairingKeys.derive(pairingSecret);
      final pkHash = runnerPkHash(
        runnerId: runnerId,
        sigSuite: SigSuite.sig2,
        runnerSigPk: runnerSig.publicKey,
        runnerKxPk: runnerKx.publicKey,
        dpopJktAscii: dpopJkt,
      );
      final qr = PairingQrUri(
        serverOrigin: _serverOrigin,
        pairingId: runnerKeys.pairingId,
        runnerPkHash: pkHash,
        pairingSecret: pairingSecret,
      );
      final parsedQr = service.parsePairingQr(qr.toUriString());
      final genesis = await service.createGenesisApproverSet(accountId: accountId, accountKeyVersion: 1);

      final opened = await service.createPhonePairInit(
        qr: parsedQr,
        accountId: accountId,
        accountKeyVersion: 1,
        accountBundleFingerprint: Uint8List.fromList(List<int>.generate(64, (i) => i)),
        approverSetSigned: genesis.signedEnvelope,
        accountDisplayName: 'Arsslen',
        uploadToServer: false,
      );

      final verifiedPhone = await PhonePairInitBody.verifyWithMac(
        bodyBytes: opened.phoneInitBodyBytes,
        phoneSig: opened.phoneSig,
        phoneMac: opened.phoneMac,
        kPairPhone: runnerKeys.kPairPhone,
      );
      expect(constantTimeEquals(verifiedPhone.body.runnerPkHash, pkHash), isTrue);

      final phoneHash = Uint8List.fromList(hash.sha256.convert(opened.phoneInitBodyBytes).bytes);

      // Stale commit issuedAt (> 300s old) must be rejected (Issue #7).
      final staleCommit = RunnerPairCommitBody(
        sigSuite: SigSuite.sig2,
        serverOrigin: _serverOrigin,
        pairingId: runnerKeys.pairingId,
        accountId: uuidBytes(accountId),
        runnerId: runnerId,
        runnerSigPk: runnerSig.publicKey,
        runnerKxPk: runnerKx.publicKey,
        dpopJwkJson: jwkJson,
        runnerHostname: 'dev-laptop',
        osSummary: 'Fedora Atomic 43',
        phoneBindingHash: phoneHash,
        issuedAt: (fakeNow.millisecondsSinceEpoch ~/ 1000) - 600,
      );
      final staleSigned = await staleCommit.signAndMac(runnerSigKey: runnerSig.privateKey, kPairRunner: runnerKeys.kPairRunner);
      await expectLater(
        service.verifyRunnerPairCommit(
          opened: opened,
          runnerCommitBodyBytes: staleSigned.bodyBytes,
          runnerSig: staleSigned.signature,
          runnerMac: staleSigned.mac,
        ),
        throwsA(isA<CorruptedException>()),
      );

      // Fresh valid commit:
      final commitBody = RunnerPairCommitBody(
        sigSuite: SigSuite.sig2,
        serverOrigin: _serverOrigin,
        pairingId: runnerKeys.pairingId,
        accountId: uuidBytes(accountId),
        runnerId: runnerId,
        runnerSigPk: runnerSig.publicKey,
        runnerKxPk: runnerKx.publicKey,
        dpopJwkJson: jwkJson,
        runnerHostname: 'dev-laptop',
        osSummary: 'Fedora Atomic 43',
        phoneBindingHash: phoneHash,
        issuedAt: fakeNow.millisecondsSinceEpoch ~/ 1000,
      );
      final runnerSigned = await commitBody.signAndMac(runnerSigKey: runnerSig.privateKey, kPairRunner: runnerKeys.kPairRunner);

      // Forged expectedDpopJkt must be rejected!
      await expectLater(
        service.verifyRunnerPairCommit(
          opened: opened,
          runnerCommitBodyBytes: runnerSigned.bodyBytes,
          runnerSig: runnerSigned.signature,
          runnerMac: runnerSigned.mac,
          expectedDpopJkt: 'forged-thumbprint',
        ),
        throwsA(isA<CorruptedException>()),
      );

      final verifiedCommit = await service.verifyRunnerPairCommit(
        opened: opened,
        runnerCommitBodyBytes: runnerSigned.bodyBytes,
        runnerSig: runnerSigned.signature,
        runnerMac: runnerSigned.mac,
        expectedDpopJkt: dpopJkt,
      );
      final runnerCheckCode = pairingCheckCode(opened.phoneInitBodyBytes, runnerSigned.bodyBytes);
      expect(verifiedCommit.checkCode, runnerCheckCode);
      expect(verifiedCommit.checkCode.length, 10);
      expect(verifiedCommit.dpopJkt, dpopJkt);

      final paired = await service.activateQrPairing(
        opened: opened,
        commit: verifiedCommit.commit,
        dpopJkt: verifiedCommit.dpopJkt,
        currentApproverEpoch: genesis.body.approverEpoch,
        uploadToServer: false,
      );
      expect(paired.runnerId, uuidText(runnerId));
      expect(paired.hostname, 'dev-laptop');
      // Issue #5: activateQrPairing calls opened.dispose(), zeroizing qr.pairingSecret.
      expect(opened.qr.pairingSecret.every((b) => b == 0), isTrue);
      runnerKeys.dispose();
    });

    test('7-word Vaudenay SAS validates rRunner/origin/account BEFORE sasReveal and derives identical EFF words', () async {
      final effWords = parseWordList(File(effWordListAsset).readAsStringSync());
      expect(effWords.length, 7776);

      var sasRevealCalls = 0;
      final spyApi = AgentAccessApi(
        server: Uri.parse(_serverOrigin),
        client: MockClient((req) async {
          if (req.url.path.contains('/pair/sas/') && req.url.path.endsWith('/reveal')) sasRevealCalls++;
          return http.Response('', 204);
        }),
        accessToken: () async => 'tok',
      );
      final sasService = AgentApproverService(
        keyStore: keyStore,
        replayStore: replayStore,
        biometricGate: CallbackBiometricGate((_) async => true),
        api: spyApi,
        clock: () => fakeNow,
      );
      addTearDown(sasService.dispose);
      await sasService.unlockForAppSession(service.activePhone!.approverId);

      final sasId = randomBytes(32);
      final runnerSig = await Sig2.generate();
      final runnerKx = await Kx1.generate();
      final runnerId = uuidBytes(_uuid.v4());
      final jwkJson = _makeEd25519Jwk();
      final genesis = await sasService.createGenesisApproverSet(accountId: accountId, accountKeyVersion: 1);

      final started = await sasService.startSasPhoneCommit(
        sasId: sasId,
        serverOrigin: _serverOrigin,
        accountId: accountId,
        accountKeyVersion: 1,
        accountBundleFingerprint: Uint8List.fromList(List<int>.generate(64, (i) => i + 1)),
        approverSetSigned: genesis.signedEnvelope,
        accountDisplayName: 'Arsslen',
        uploadToServer: false,
      );

      final rRunner = randomBytes(32);
      final runnerCommit = RunnerPairCommitBody(
        sigSuite: SigSuite.sig2,
        serverOrigin: _serverOrigin,
        pairingId: sasId,
        accountId: uuidBytes(accountId),
        runnerId: runnerId,
        runnerSigPk: runnerSig.publicKey,
        runnerKxPk: runnerKx.publicKey,
        dpopJwkJson: jwkJson,
        runnerHostname: 'headless-box',
        osSummary: 'Debian 13',
        phoneBindingHash: started.cPhone,
        issuedAt: fakeNow.millisecondsSinceEpoch ~/ 1000,
      );
      final runnerCommitBytes = runnerCommit.encode();
      final runnerSigBytes = await DualSig.sign(
        runnerSig.privateKey,
        runnerCommitBytes,
        context: SignContext.agentPairRunner,
        suite: SigSuite.sig2,
      );

      // Issue #7: Bad rRunner length MUST throw BEFORE calling api.sasReveal!
      await expectLater(
        sasService.openSasAndDeriveWords(
          started: started,
          runnerCommitBodyBytes: runnerCommitBytes,
          runnerSig: runnerSigBytes,
          rRunner: Uint8List(16),
          effWordList: effWords,
          uploadRevealToServer: true,
        ),
        throwsA(isA<MalformedException>()),
      );
      expect(sasRevealCalls, 0);

      // Valid commit validates first, then calls sasReveal ONCE and derives 7 EFF words.
      final phoneSas = await sasService.openSasAndDeriveWords(
        started: started,
        runnerCommitBodyBytes: runnerCommitBytes,
        runnerSig: runnerSigBytes,
        rRunner: rRunner,
        effWordList: effWords,
        uploadRevealToServer: true,
      );
      expect(sasRevealCalls, 1);
      expect(phoneSas.words.length, 7);
      expect(phoneSas.dpopJkt, computeDpopJwkThumbprint(jwkJson));

      final expectedCPhone = sasPhoneCommit(phoneInitBody: started.phoneInitBodyBytes, phoneSig: started.phoneSig, rPhone: started.rPhone);
      expect(constantTimeEquals(expectedCPhone, started.cPhone), isTrue);
      final runnerIndexes = sasWordIndexes(
        cPhone: started.cPhone,
        rPhone: started.rPhone,
        rRunner: rRunner,
        phoneInitBody: started.phoneInitBodyBytes,
        runnerCommitBody: runnerCommitBytes,
      );
      final runnerWords = [for (final idx in runnerIndexes) effWords[idx]];
      expect(phoneSas.words, runnerWords);

      // Wrong 7-word phrase must be rejected.
      final badWords = List<String>.of(runnerWords);
      badWords[0] = badWords[0] == effWords[0] ? effWords[1] : effWords[0];
      await expectLater(
        sasService.activateSasPairing(
          started: started,
          commit: phoneSas.commit,
          expectedWords: phoneSas.words,
          typedWords: badWords,
          dpopJkt: phoneSas.dpopJkt,
          currentApproverEpoch: genesis.body.approverEpoch,
          uploadToServer: false,
        ),
        throwsA(isA<CorruptedException>()),
      );

      final paired = await sasService.activateSasPairing(
        started: started,
        commit: phoneSas.commit,
        expectedWords: phoneSas.words,
        typedWords: runnerWords,
        dpopJkt: phoneSas.dpopJkt,
        currentApproverEpoch: genesis.body.approverEpoch,
        uploadToServer: false,
      );
      expect(paired.hostname, 'headless-box');
    });
  });

  group('ApproverSet hash-chain, vault state, manifests, and hardened openNotice (Medium #13)', () {
    test('enroll-phone QR -> epoch 1 -> 2 -> 3 chain verifies off-isolate, wipes secrets, and enforces tombstones', () async {
      final r = await _makeRunner(now: fakeNow);

      final candBundle = await service.createEnrollCandidate(deviceId: _uuid.v4(), deviceLabel: 'Backup iPhone', uploadToServer: false);

      final verifiedCand = await service.verifyEnrollCandidateFromQr(
        rawQrUri: candBundle.qrUri.toUriString(),
        entryBytes: candBundle.entryBytes,
        signature: candBundle.signature,
        mac: candBundle.mac,
      );
      expect(verifiedCand.candidate.deviceLabel, 'Backup iPhone');
      expect(constantTimeEquals(verifiedCand.enrollId, candBundle.qrUri.enrollId), isTrue);

      final epoch2 = await service.enrollApprover(current: genesisSet, candidate: verifiedCand.candidate, activeRunners: [r.runner]);
      expect(epoch2.body.approverEpoch, 2);
      expect(epoch2.body.active.length, 2);
      expect(constantTimeEquals(epoch2.body.prevApproverSetHash, genesisSet.bodyHash()), isTrue);

      final openedBox2 = await openApproverSetBox(
        runnerKxSk: r.runnerKxSk,
        accountId: uuidBytes(accountId),
        runnerId: uuidBytes(r.runner.runnerId),
        approverEpoch: 2,
        boxBytes: epoch2.runnerBoxes[r.runner.runnerId]!,
      );
      final runnerEpoch2 = await verifyNextApproverSet(current: genesisSet, currentHash: genesisSet.bodyHash(), nextSigned: openedBox2);
      expect(runnerEpoch2.body.approverEpoch, 2);

      final phone2Id = uuidText(verifiedCand.candidate.approverId);
      final epoch3 = await service.revokeApprover(current: epoch2.body, targetApproverId: phone2Id, activeRunners: [r.runner]);
      expect(epoch3.body.approverEpoch, 3);
      expect(epoch3.body.active.length, 1);
      expect(epoch3.body.revoked.length, 1);
      expect(uuidText(epoch3.body.revoked.single), phone2Id);

      final openedBox3 = await openApproverSetBox(
        runnerKxSk: r.runnerKxSk,
        accountId: uuidBytes(accountId),
        runnerId: uuidBytes(r.runner.runnerId),
        approverEpoch: 3,
        boxBytes: epoch3.runnerBoxes[r.runner.runnerId]!,
      );
      final runnerEpoch3 = await verifyNextApproverSet(
        current: runnerEpoch2.body,
        currentHash: runnerEpoch2.bodyHash,
        nextSigned: openedBox3,
      );
      expect(runnerEpoch3.body.approverEpoch, 3);

      await expectLater(
        service.enrollApprover(current: epoch3.body, candidate: verifiedCand.candidate),
        throwsA(isA<CorruptedException>()),
      );
      await expectLater(
        service.revokeApprover(current: epoch3.body, targetApproverId: service.activePhone!.approverId),
        throwsA(isA<MalformedException>()),
      );

      // Issue #5: dispose wipes enrollSecret & candidate private keys.
      candBundle.dispose();
      expect(candBundle.qrUri.enrollSecret.every((b) => b == 0), isTrue);
      expect(candBundle.keyMaterial.approverSigSk.every((b) => b == 0), isTrue);
    });

    test('openNotice enforces non-revoked runner, freshness, replay dedup, receipt binding, and prevReceiptHash chain', () async {
      final agentId = _uuid.v4();
      final itemId = _uuid.v4();
      final grant = kAgentCapabilityPresets.first.toGrant(grantId: _uuid.v4(), itemId: itemId, allowedAgentIds: [agentId]);
      final agent = AgentIdentityModel(agentId: agentId, slug: 'triage-bot', runnerId: _uuid.v4(), label: 'Triage Bot');
      final r = await _makeRunner(now: fakeNow, agents: [agent]);

      // 1) Phone-signed AgentVaultEnvelope & CapabilityManifestBox
      final vaultSigned = await service.signVaultStateItem(
        accountId: accountId,
        itemId: itemId,
        itemRevision: 1,
        kind: 'agent-grant',
        innerJson: grant.toVaultJson(),
        currentApproverEpoch: genesisSet.approverEpoch,
      );
      final verifiedVault = await AgentVaultEnvelope.verify(
        approvers: genesisSet,
        signed: AgentVaultEnvelope.fromKem1Json(vaultSigned.kem1Json),
        expectedItemId: uuidBytes(itemId),
        expectedKind: 'agent-grant',
        expectedRevision: 1,
      );
      expect(verifiedVault.kind, 'agent-grant');

      final manifestRes = await service.sealCapabilityManifest(
        accountId: accountId,
        runner: r.runner,
        currentApproverEpoch: genesisSet.approverEpoch,
        manifestSeq: 1,
        grants: [grant],
      );
      final runnerManifest = await CapabilityManifestBody.openBox(
        runnerKxSk: r.runnerKxSk,
        approvers: genesisSet,
        runnerId: uuidBytes(r.runner.runnerId),
        expectedSeq: 1,
        boxBytes: manifestRes.manifestBox,
      );
      expect(utf8.decode(runnerManifest.manifestJson), contains('github-pr-triage'));

      // 2) Valid Receipt #1 (prevReceiptHash == 0^32)
      final nowSec = fakeNow.millisecondsSinceEpoch ~/ 1000;
      final receipt1 = AuditReceiptBody(
        sigSuite: SigSuite.sig2,
        signerRole: 0x01,
        receiptId: uuidBytes(_uuid.v4()),
        prevReceiptHash: Uint8List(32),
        accountId: uuidBytes(accountId),
        runnerId: uuidBytes(r.runner.runnerId),
        agentId: uuidBytes(agentId),
        requestId: uuidBytes(_uuid.v4()),
        approverId: uuidBytes(service.activePhone!.approverId),
        actionKind: ActionKind.httpTask,
        securityClass: SecurityClass.classB,
        outcomeCode: 0x00,
        callsMade: 3,
        writesMade: 1,
        bytesUploaded: 1024,
        bytesDownloaded: 8192,
        startedAt: nowSec,
        endedAt: nowSec + 12,
        verifiedTarget: 'api.github.com',
        selfReportedRunId: 'run-1',
        actionDigest: Uint8List(32),
      );
      final noticeBody1 = AgentNoticeBody(
        sigSuite: SigSuite.sig2,
        accountId: uuidBytes(accountId),
        runnerId: uuidBytes(r.runner.runnerId),
        agentId: uuidBytes(agentId),
        requestId: receipt1.requestId,
        noticeKind: NoticeKind.result,
        issuedAt: nowSec,
        auditReceiptBytes: receipt1.encode(),
        extraPayloadBytes: Uint8List(0),
      );
      final sealed1 = await noticeBody1.seal(runnerSigKey: r.runnerSigSk, approvers: genesisSet);

      // Revoked runner MUST be rejected before opening.
      await expectLater(
        service.openNotice(
          accountId: accountId,
          runner: r.runner.copyWith(revoked: true),
          requestId: uuidText(receipt1.requestId),
          bodyCt: sealed1.bodyCt,
          keyBox: sealed1.keyBoxes.single.keyBox,
        ),
        throwsA(isA<CorruptedException>()),
      );

      final opened1 = await service.openNotice(
        accountId: accountId,
        runner: r.runner,
        requestId: uuidText(receipt1.requestId),
        bodyCt: sealed1.bodyCt,
        keyBox: sealed1.keyBoxes.single.keyBox,
      );
      expect(opened1.receipt, receipt1);

      // Replaying same notice MUST fail with ReplayRequestException.
      await expectLater(
        service.openNotice(
          accountId: accountId,
          runner: r.runner,
          requestId: uuidText(receipt1.requestId),
          bodyCt: sealed1.bodyCt,
          keyBox: sealed1.keyBoxes.single.keyBox,
        ),
        throwsA(isA<ReplayRequestException>()),
      );

      // Broken prevReceiptHash chain (0^32 instead of receipt1.receiptHash()) MUST fail!
      final badChainReceipt = AuditReceiptBody(
        sigSuite: SigSuite.sig2,
        signerRole: 0x01,
        receiptId: uuidBytes(_uuid.v4()),
        prevReceiptHash: Uint8List(32), // WRONG!
        accountId: uuidBytes(accountId),
        runnerId: uuidBytes(r.runner.runnerId),
        agentId: uuidBytes(agentId),
        requestId: uuidBytes(_uuid.v4()),
        approverId: uuidBytes(service.activePhone!.approverId),
        actionKind: ActionKind.httpOnce,
        securityClass: SecurityClass.classB,
        outcomeCode: 0x00,
        callsMade: 1,
        writesMade: 0,
        bytesUploaded: 0,
        bytesDownloaded: 128,
        startedAt: nowSec + 15,
        endedAt: nowSec + 16,
        verifiedTarget: 'api.github.com',
        selfReportedRunId: 'run-bad',
        actionDigest: Uint8List(32),
      );
      final badChainNotice = await AgentNoticeBody(
        sigSuite: SigSuite.sig2,
        accountId: uuidBytes(accountId),
        runnerId: uuidBytes(r.runner.runnerId),
        agentId: uuidBytes(agentId),
        requestId: badChainReceipt.requestId,
        noticeKind: NoticeKind.result,
        issuedAt: nowSec + 16,
        auditReceiptBytes: badChainReceipt.encode(),
        extraPayloadBytes: Uint8List(0),
      ).seal(runnerSigKey: r.runnerSigSk, approvers: genesisSet);
      await expectLater(
        service.openNotice(
          accountId: accountId,
          runner: r.runner,
          requestId: uuidText(badChainReceipt.requestId),
          bodyCt: badChainNotice.bodyCt,
          keyBox: badChainNotice.keyBoxes.single.keyBox,
        ),
        throwsA(isA<CorruptedException>()),
      );

      // Valid Receipt #2 chaining from receipt1.receiptHash() succeeds!
      final receipt2 = AuditReceiptBody(
        sigSuite: SigSuite.sig2,
        signerRole: 0x01,
        receiptId: uuidBytes(_uuid.v4()),
        prevReceiptHash: receipt1.receiptHash(),
        accountId: uuidBytes(accountId),
        runnerId: uuidBytes(r.runner.runnerId),
        agentId: uuidBytes(agentId),
        requestId: uuidBytes(_uuid.v4()),
        approverId: uuidBytes(service.activePhone!.approverId),
        actionKind: ActionKind.httpOnce,
        securityClass: SecurityClass.classB,
        outcomeCode: 0x00,
        callsMade: 1,
        writesMade: 0,
        bytesUploaded: 0,
        bytesDownloaded: 512,
        startedAt: nowSec + 20,
        endedAt: nowSec + 21,
        verifiedTarget: 'api.github.com',
        selfReportedRunId: 'run-2',
        actionDigest: Uint8List(32),
      );
      final sealed2 = await AgentNoticeBody(
        sigSuite: SigSuite.sig2,
        accountId: uuidBytes(accountId),
        runnerId: uuidBytes(r.runner.runnerId),
        agentId: uuidBytes(agentId),
        requestId: receipt2.requestId,
        noticeKind: NoticeKind.result,
        issuedAt: nowSec + 21,
        auditReceiptBytes: receipt2.encode(),
        extraPayloadBytes: Uint8List(0),
      ).seal(runnerSigKey: r.runnerSigSk, approvers: genesisSet);
      final opened2 = await service.openNotice(
        accountId: accountId,
        runner: r.runner,
        requestId: uuidText(receipt2.requestId),
        bodyCt: sealed2.bodyCt,
        keyBox: sealed2.keyBoxes.single.keyBox,
      );
      expect(opened2.receipt, receipt2);

      // Stale notice (> 7 days old) MUST fail!
      final staleReqId = uuidBytes(_uuid.v4());
      final staleSealed = await AgentNoticeBody(
        sigSuite: SigSuite.sig2,
        accountId: uuidBytes(accountId),
        runnerId: uuidBytes(r.runner.runnerId),
        agentId: uuidBytes(agentId),
        requestId: staleReqId,
        noticeKind: NoticeKind.cancel,
        issuedAt: nowSec - const Duration(days: 8).inSeconds,
        auditReceiptBytes: Uint8List(0),
        extraPayloadBytes: Uint8List(0),
      ).seal(runnerSigKey: r.runnerSigSk, approvers: genesisSet);
      await expectLater(
        service.openNotice(
          accountId: accountId,
          runner: r.runner,
          requestId: uuidText(staleReqId),
          bodyCt: staleSealed.bodyCt,
          keyBox: staleSealed.keyBoxes.single.keyBox,
        ),
        throwsA(isA<CorruptedException>()),
      );

      final batch = await service.checkpointReceiptBatch(receipts: [receipt1, receipt2]);
      final verifiedBatch = await verifyReceiptBatch(approverSigPk: service.activePhone!.approverSigPk, signedBatch: batch);
      expect(verifiedBatch, [receipt1, receipt2]);
    });

    test('AgentAccessApi enforces HTTPS, 2 MiB response cap, wire routes, and enable device PoP', () async {
      // HTTPS enforcement (Issue #7)
      expect(
        () => AgentAccessApi(
          server: Uri.parse('http://vault.example.com'),
          client: MockClient((_) async => http.Response('', 200)),
          accessToken: () async => 't',
        ),
        throwsArgumentError,
      );
      expect(
        () => AgentAccessApi(
          server: Uri.parse('http://127.0.0.1:8080'),
          client: MockClient((_) async => http.Response('', 200)),
          accessToken: () async => 't',
        ),
        throwsArgumentError,
      );
      // Explicit test loopback override allowed:
      expect(
        () => AgentAccessApi(
          server: Uri.parse('http://127.0.0.1:8080'),
          client: MockClient((_) async => http.Response('', 200)),
          accessToken: () async => 't',
          allowInsecureLoopback: true,
        ),
        returnsNormally,
      );

      // 2 MiB streaming cap rejects oversized bodies with AnswerTooLarge!
      final oversizedApi = AgentAccessApi(
        server: Uri.parse(_serverOrigin),
        client: MockClient.streaming((req, body) async {
          final big = Uint8List((2 * 1024 * 1024) + 64);
          return http.StreamedResponse(Stream.value(big), 200);
        }),
        accessToken: () async => 't',
      );
      await expectLater(oversizedApi.fetchPendingRequests(), throwsA(isA<AnswerTooLarge>()));

      // Exact wire routes + enable PoP check
      final seenRequests = <(String, String, Map<String, String>, int)>[];
      int? observedServerNow;
      final mockClient = MockClient((req) async {
        seenRequests.add((req.method, req.url.path, req.headers, req.bodyBytes.length));
        if (req.url.path.endsWith('/requests')) {
          return http.Response(jsonEncode({'requests': const <Object?>[]}), 200, headers: {'x-klavidor-server-now': '1800000000'});
        }
        return http.Response('', 204, headers: {'x-klavidor-server-now': '1800000000'});
      });

      final api = AgentAccessApi(
        server: Uri.parse(_serverOrigin),
        client: mockClient,
        accessToken: () async => 'test-access-token',
        onServerNow: (ts) => observedServerNow = ts,
      );

      final pending = await api.fetchPendingRequests();
      expect(pending, isEmpty);
      expect(observedServerNow, 1800000000);

      final reqId = _uuid.v4();
      await api.submitRelease(requestId: reqId, releaseBox: Uint8List(agent1ReleaseBoxLength));
      final runnerId = _uuid.v4();
      final controlId = _uuid.v4();
      await api.sendControl(runnerId: runnerId, controlId: controlId, controlBox: Uint8List(agent1ControlBoxLength));
      await api.pushManifest(runnerId: runnerId, manifestSeq: 4, manifestBox: Uint8List(2048));

      expect(seenRequests[0].$2, '/kem/v1/agents/requests');
      expect(seenRequests[1].$2, '/kem/v1/agents/requests/$reqId/release');
      expect(seenRequests[1].$3['Content-Type'], 'application/octet-stream');
      expect(seenRequests[1].$4, agent1ReleaseBoxLength);
      expect(seenRequests[2].$2, '/kem/v1/agents/runners/$runnerId/control');
      expect(seenRequests[2].$3['X-Control-Id'], controlId);
      expect(seenRequests[2].$4, agent1ControlBoxLength);
      expect(seenRequests[3].$2, '/kem/v1/agents/runners/$runnerId/manifest');
      expect(seenRequests[3].$3['X-Manifest-Seq'], '4');
    });
  });

  group('Medium #12 & Low #16: Presets, narrowing clamp, Spec §7.3 layout, and model equality', () {
    test('AWS S3 preset blocks bucket subresources, 15m narrowing never widens, and CapabilityGrant matches Spec §7.3 & equality', () {
      final s3Preset = kAgentCapabilityPresets.firstWhere((p) => p.id == 'aws-s3-scoped-v1');
      final s3Http = s3Preset.defaultPolicyJson['http']! as Map<String, Object?>;
      final restRules = s3Http['restRules']! as List<Object?>;
      // Every S3 rule requires at least bucket/key (/*/* or /*/*/**), never bare /*
      for (final rule in restRules) {
        final tmpl = (rule! as Map<String, Object?>)['pathTemplate']! as String;
        expect(tmpl, isNot('/*'));
        expect(tmpl.startsWith('/*/*'), isTrue);
      }
      final blockedPaths = (s3Http['blockedPaths']! as List<Object?>).cast<String>();
      expect(blockedPaths, containsAll(['/?policy**', '/?acl**', '/*?policy**', '/*?acl**', '/**?policy**', '/**?acl**']));
      final blockedParams = (s3Http['blockedQueryParams']! as List<Object?>).cast<String>();
      expect(blockedParams, containsAll(['policy', 'acl', 'lifecycle', 'encryption', 'cors', 'publicAccessBlock']));

      // 15 min narrowing MUST clamp, NEVER widen a 300s grant to 900s!
      final narrow15 = ApprovalNarrowingSelection({ApprovalNarrowingChoice.fifteenMinutes});
      expect(narrow15.applyToScope({'maxDurationSec': 300})['maxDurationSec'], 300);
      expect(narrow15.applyToScope({'maxDurationSec': 3600})['maxDurationSec'], 900);

      // Spec §7.3 top-level `budgets` + `http` + `browser` JSON layout:
      final grantA = s3Preset.toGrant(grantId: 'g1', itemId: 'i1', allowedAgentIds: ['a1']);
      final vaultJson = grantA.toVaultJson();
      expect(vaultJson['budgets'], isA<Map<String, Object?>>());
      expect(vaultJson['http'], isA<Map<String, Object?>>());
      expect(vaultJson.containsKey('browser'), isTrue);

      // Equality includes policyJson on CapabilityGrant and all fields on ActiveAgentSession!
      final grantB = CapabilityGrant(
        grantId: 'g1',
        handle: grantA.handle,
        itemId: 'i1',
        label: grantA.label,
        allowedAgentIds: const ['a1'],
        securityClass: grantA.securityClass,
        approvalMode: grantA.approvalMode,
        hosts: grantA.hosts,
        maxDurationSec: grantA.maxDurationSec,
        idleTimeoutSec: grantA.idleTimeoutSec,
        presetId: grantA.presetId,
        policyJson: const {'custom': true},
      );
      expect(grantA == grantB, isFalse);

      final s1 = ActiveAgentSession(
        sessionId: 's1',
        requestId: 'r1',
        runnerId: 'run1',
        runnerLabel: 'Host',
        agentId: 'a1',
        agentName: 'Bot',
        grantHandle: 'h',
        verifiedTarget: 'api.github.com',
        securityClass: SecurityClass.classB,
        startedAt: fakeNow,
        expiresAt: fakeNow.add(const Duration(minutes: 10)),
        callsMade: 1,
      );
      final s2 = ActiveAgentSession(
        sessionId: 's1',
        requestId: 'r1',
        runnerId: 'run1',
        runnerLabel: 'Host',
        agentId: 'a1',
        agentName: 'Bot',
        grantHandle: 'h',
        verifiedTarget: 'api.github.com',
        securityClass: SecurityClass.classB,
        startedAt: fakeNow,
        expiresAt: fakeNow.add(const Duration(minutes: 10)),
        callsMade: 5,
      );
      expect(s1 == s2, isFalse);
    });
  });

  group('Security Audit Regressions (AGENT-H01, AGENT-H02, AGENT-M01, AGENT-M02, _hydrateFromVault)', () {
    test('AGENT-H02: openPendingRequest strictly binds actionKind to grant securityClass and authorizes profilePin', () async {
      final agentId = _uuid.v4();
      final classBGrant = CapabilityGrant(
        grantId: _uuid.v4(),
        handle: 'github-api',
        itemId: _uuid.v4(),
        label: 'GitHub API',
        allowedAgentIds: [agentId],
        securityClass: SecurityClass.classB,
        hosts: const ['api.github.com'],
      );
      final classCGrant = CapabilityGrant(
        grantId: _uuid.v4(),
        handle: 'aws-cli',
        itemId: _uuid.v4(),
        label: 'AWS CLI',
        allowedAgentIds: [agentId],
        securityClass: SecurityClass.classC,
        hosts: const ['/usr/bin/aws'],
      );
      final classAGrant = CapabilityGrant(
        grantId: _uuid.v4(),
        handle: 'git-sign',
        itemId: _uuid.v4(),
        label: 'Git Sign',
        allowedAgentIds: [agentId],
        securityClass: SecurityClass.classA,
        hosts: const ['github.com'],
      );
      final agent = AgentIdentityModel(
        agentId: agentId,
        slug: 'agent',
        runnerId: _uuid.v4(),
        label: 'Agent',
        allowedClasses: {SecurityClass.classA, SecurityClass.classB, SecurityClass.classC},
      );
      final r = await _makeRunner(now: fakeNow, agents: [agent]);

      Future<PendingApprovalRequest> tryOpen(
        ActionKind kind, {
        required String handle,
        required String target,
        required List<CapabilityGrant> grants,
        PairedRunner? runner,
        Uint8List? runnerSigSk,
      }) async {
        final targetRunner = runner ?? r.runner;
        final req = await _makeSealedRequest(
          accountId: accountId,
          runner: targetRunner,
          runnerSigSk: runnerSigSk ?? r.runnerSigSk,
          approvers: genesisSet,
          agentId: agentId,
          now: fakeNow,
          actionKind: kind,
          flags: Agent1RequestFlags.sandboxVerified | Agent1RequestFlags.wysiwysPresent,
          grantHandle: handle,
          verifiedTarget: target,
        );
        return service.openPendingRequest(
          accountId: accountId,
          runner: targetRunner,
          requestId: uuidText(req.request.requestId),
          bodyCt: req.envelope.bodyCt,
          keyBox: req.envelope.keyBoxes.single.keyBox,
          currentApprovers: genesisSet,
          expectedServerOrigin: _serverOrigin,
          grants: grants,
        );
      }

      // profileRun against a Class B grant MUST fail closed (no Class-C downgrade spoofing!).
      await expectLater(
        tryOpen(ActionKind.profileRun, handle: 'github-api', target: 'api.github.com', grants: [classBGrant]),
        throwsA(isA<UnauthorizedAgentRequestException>()),
      );

      // httpTask against a Class C grant MUST fail closed.
      await expectLater(
        tryOpen(ActionKind.httpTask, handle: 'aws-cli', target: '/usr/bin/aws', grants: [classCGrant]),
        throwsA(isA<UnauthorizedAgentRequestException>()),
      );

      // Class A actions against a Class B grant MUST fail closed.
      for (final kind in [ActionKind.passkeyAssert, ActionKind.sshLogin, ActionKind.gitSign, ActionKind.mtlsHandshake]) {
        await expectLater(
          tryOpen(kind, handle: 'github-api', target: 'api.github.com', grants: [classBGrant]),
          throwsA(isA<UnauthorizedAgentRequestException>()),
        );
      }

      // Class A action with matching Class A grant but agent lacking classA MUST fail closed.
      final noClassAAgent = agent.copyWith(allowedClasses: {SecurityClass.classB});
      final rNoClassA = await _makeRunner(now: fakeNow, agents: [noClassAAgent]);
      await expectLater(
        tryOpen(
          ActionKind.gitSign,
          handle: 'git-sign',
          target: 'github.com',
          grants: [classAGrant],
          runner: rNoClassA.runner,
          runnerSigSk: rNoClassA.runnerSigSk,
        ),
        throwsA(isA<UnauthorizedAgentRequestException>()),
      );

      // profilePin MUST NOT skip grant/class/target authorization!
      await expectLater(
        tryOpen(ActionKind.profilePin, handle: 'unassigned', target: '/usr/bin/aws', grants: [classCGrant]),
        throwsA(isA<UnauthorizedAgentRequestException>()),
      );
      await expectLater(
        tryOpen(ActionKind.profilePin, handle: 'github-api', target: 'api.github.com', grants: [classBGrant]),
        throwsA(isA<UnauthorizedAgentRequestException>()),
      );
      await expectLater(
        tryOpen(ActionKind.profilePin, handle: 'aws-cli', target: '/usr/bin/evil', grants: [classCGrant]),
        throwsA(isA<UnauthorizedAgentRequestException>()),
      );
      await expectLater(
        tryOpen(
          ActionKind.profilePin,
          handle: 'aws-cli',
          target: '/usr/bin/aws',
          grants: [classCGrant],
          runner: rNoClassA.runner,
          runnerSigSk: rNoClassA.runnerSigSk,
        ),
        throwsA(isA<UnauthorizedAgentRequestException>()),
      );

      // Authorized profilePin against assigned Class C grant + Class C agent + matching target succeeds with SecurityClass.none.
      final openedPin = await tryOpen(ActionKind.profilePin, handle: 'aws-cli', target: '/usr/bin/aws', grants: [classCGrant]);
      expect(openedPin.securityClass, SecurityClass.none);
    });

    test('AGENT-H02: VaultAgentSecretResolver fails closed for all Class A actions instead of exporting raw secrets', () async {
      final kv = KeyValueStore.memory();
      final vaults = VaultRegistry(kv);
      final vaultStore = VaultStore(kv, vaults, deriveKey: fastKdf);
      final session = await vaultStore.setupVault('secret');
      final loginId = _uuid.v4();
      final noteId = _uuid.v4();
      final vaultState = VaultState(
        phase: VaultPhase.unlocked,
        session: session,
        vault: VaultInfo(id: vaults.active),
        logins: [Login(id: loginId, name: 'SSH', username: 'root', password: 'raw-password-secret', addedAt: 1700000000)],
        notes: [SecureNote(id: noteId, title: 'Private Key', text: 'BEGIN PRIVATE KEY', addedAt: 1700000000)],
      );
      final resolver = VaultAgentSecretResolver(() => vaultState);

      PendingApprovalRequest makeClassAReq(ActionKind kind, String itemId) => PendingApprovalRequest(
        requestId: _uuid.v4(),
        accountId: accountId,
        runnerId: _uuid.v4(),
        runnerLabel: 'Host',
        agentId: _uuid.v4(),
        agentName: 'Agent',
        grantHandle: 'h',
        itemId: itemId,
        verifiedTarget: 'github.com',
        actionKind: kind,
        securityClass: SecurityClass.classA,
        isFirstTime: false,
        sandboxVerified: true,
        rawCdpRequested: false,
        wysiwysPresent: true,
        summaryFields: const [],
        agentReason: '',
        actionDigest: Uint8List(32),
        requestBodyHash: Uint8List(32),
        oneTimeKx1PublicKey: Uint8List(1600),
        requestedDurationSec: 60,
        runnerApproverEpoch: 1,
        createdAt: fakeNow,
        expiresAt: fakeNow.add(const Duration(minutes: 5)),
      );

      for (final kind in [ActionKind.passkeyAssert, ActionKind.sshLogin, ActionKind.gitSign, ActionKind.mtlsHandshake]) {
        await expectLater(
          resolver.resolvePayload(request: makeClassAReq(kind, loginId), grant: null, now: fakeNow),
          throwsA(isA<UnauthorizedAgentRequestException>()),
          reason: '${kind.name} must never export raw login password',
        );
        await expectLater(
          resolver.resolvePayload(request: makeClassAReq(kind, noteId), grant: null, now: fakeNow),
          throwsA(isA<UnauthorizedAgentRequestException>()),
          reason: '${kind.name} must never export raw secure note',
        );
      }
    });

    test('agent access keeps refusing passkeys, of every kind: no agent signs with one', () async {
      final kv = KeyValueStore.memory();
      final vaults = VaultRegistry(kv);
      final vaultStore = VaultStore(kv, vaults, deriveKey: fastKdf);
      final session = await vaultStore.setupVault('secret');
      final passkeys = [
        for (final algorithm in const [-7, -48, -49, -50])
          Passkey(
            id: _uuid.v4(),
            credentialId: 'cred$algorithm',
            rpId: 'github.com',
            userHandle: 'dXNlcg',
            userName: 'octocat',
            privateKey: 'PRIVATE-KEY',
            algorithm: algorithm,
            addedAt: 1700000000,
          ),
      ];
      final vaultState = VaultState(
        phase: VaultPhase.unlocked,
        session: session,
        vault: VaultInfo(id: vaults.active),
        passkeys: passkeys,
      );
      final resolver = VaultAgentSecretResolver(() => vaultState);

      for (final passkey in passkeys) {
        // Refused for what it is asked to do, whatever class the request claims
        for (final securityClass in SecurityClass.values) {
          final request = PendingApprovalRequest(
            requestId: _uuid.v4(),
            accountId: accountId,
            runnerId: _uuid.v4(),
            runnerLabel: 'Host',
            agentId: _uuid.v4(),
            agentName: 'Agent',
            grantHandle: 'h',
            itemId: passkey.id,
            verifiedTarget: 'github.com',
            actionKind: ActionKind.passkeyAssert,
            securityClass: securityClass,
            isFirstTime: false,
            sandboxVerified: true,
            rawCdpRequested: false,
            wysiwysPresent: true,
            summaryFields: const [],
            agentReason: '',
            actionDigest: Uint8List(32),
            requestBodyHash: Uint8List(32),
            oneTimeKx1PublicKey: Uint8List(1600),
            requestedDurationSec: 60,
            runnerApproverEpoch: 1,
            createdAt: fakeNow,
            expiresAt: fakeNow.add(const Duration(minutes: 5)),
          );
          await expectLater(
            resolver.resolvePayload(request: request, grant: null, now: fakeNow),
            throwsA(isA<UnauthorizedAgentRequestException>()),
            reason: 'algorithm ${passkey.algorithm}, ${securityClass.name}',
          );
        }
      }
    });

    test('AGENT-H01: agentBioWrapTag uses agentbio., avoids double prompting, and fails closed on legacy/invalidated keys', () async {
      final kv = KeyValueStore.memory();
      final vaults = VaultRegistry(kv);
      final vaultStore = VaultStore(kv, vaults, deriveKey: fastKdf);
      final session = await vaultStore.setupVault('master-passphrase');
      final deviceKeys = FakeDeviceKeys();
      var redundantGateCalls = 0;

      final hwStore = HardwareApproverKeyStore(
        deviceKeys: deviceKeys,
        vaultStore: vaultStore,
        keyValueStore: kv,
        vaults: vaults,
        session: () => session,
      );
      final hwService = AgentApproverService(
        keyStore: hwStore,
        replayStore: VaultAgentReplayStore(vaultStore: vaultStore, session: () => session),
        biometricGate: CallbackBiometricGate((_) async {
          redundantGateCalls++;
          return true;
        }),
        pinnedServerOrigin: _serverOrigin,
        clock: () => fakeNow,
      );
      addTearDown(hwService.dispose);

      final phone = await hwService.enrollThisPhone(deviceId: _uuid.v4(), deviceLabel: 'Pixel');
      final bioTag = agentBioWrapTag(vaults.active, phone.approverId);
      expect(bioTag.startsWith('agentbio.'), isTrue);
      expect(bioTag.startsWith('trust2.'), isFalse);

      await hwService.createGenesisApproverSet(accountId: accountId, accountKeyVersion: 1);
      // Hardware unwrap handles biometrics directly without redundant OwnerBiometricsGate pre-prompting!
      expect(redundantGateCalls, 0);
      expect(deviceKeys.reasons, hasLength(1));

      // Invalidated / missing hardware key fails closed with HardwareApproverKeyUnavailableException.
      deviceKeys.failNext = DeviceKeyProblem.missing;
      await expectLater(
        hwStore.loadBiometricApproverSigKey(phone.approverId, reason: 'Approve'),
        throwsA(isA<HardwareApproverKeyUnavailableException>()),
      );

      // Legacy trust2. tag stored in bundle fails closed requiring re-enrollment.
      final raw = Map<String, Object?>.of((await vaultStore.loadEncryptedValue(keyAgentApproverBundle, session))! as Map<String, Object?>);
      raw['bioTag'] = 'trust2.agent.${vaults.active}.${phone.approverId}';
      await vaultStore.saveEncryptedValue(keyAgentApproverBundle, raw, session);
      await expectLater(
        hwStore.loadBiometricApproverSigKey(phone.approverId, reason: 'Approve'),
        throwsA(isA<HardwareApproverKeyUnavailableException>()),
      );
    });

    test('AGENT-M01: CapabilityGrant.normalizeTargetHost rejects http://, userInfo, host:port@evil, and malformed targets', () {
      expect(CapabilityGrant.normalizeTargetHost('api.github.com'), 'api.github.com');
      expect(CapabilityGrant.normalizeTargetHost('API.GitHub.COM:443'), 'api.github.com');
      expect(CapabilityGrant.normalizeTargetHost('https://api.github.com/repos/a/b'), 'api.github.com');
      expect(CapabilityGrant.normalizeTargetHost('https://api.github.com:8443/v1'), 'api.github.com');
      expect(CapabilityGrant.normalizeTargetHost('/usr/bin/aws'), '/usr/bin/aws');

      for (final bad in [
        '',
        '   ',
        'http://api.github.com',
        'http://api.github.com/repos',
        'ftp://api.github.com',
        'https://api.github.com@evil.example/v1',
        'https://user:pass@api.github.com/v1',
        'api.github.com:443@evil.example',
        'api.github.com@evil.example',
        'api.github.com:0',
        'api.github.com:65536',
        'api.github.com:abc',
        'api.github.com/evil',
        'api.github.com?host=evil',
        'api.github.com#frag',
        'api.github.com evil.example',
        'api..github.com',
      ]) {
        expect(CapabilityGrant.normalizeTargetHost(bad), isNull, reason: 'must reject "$bad"');
      }

      final grant = CapabilityGrant(
        grantId: 'g',
        handle: 'gh',
        itemId: 'i',
        label: 'GH',
        allowedAgentIds: const ['a'],
        securityClass: SecurityClass.classB,
        hosts: const ['api.github.com'],
      );
      expect(grant.allowsTargetHost('api.github.com:443'), isTrue);
      expect(grant.allowsTargetHost('https://api.github.com/v1'), isTrue);
      expect(grant.allowsTargetHost('api.github.com:443@evil.example'), isFalse);
      expect(grant.allowsTargetHost('http://api.github.com/v1'), isFalse);
      expect(grant.allowsTargetHost('https://api.github.com@evil.example'), isFalse);
    });

    test('AGENT-M02: createPhonePairInit pins serverOrigin before biometric signing and rejects all-zero bundle fingerprint', () async {
      final pairingSecret = randomBytes(32);
      final runnerKeys = PairingKeys.derive(pairingSecret);
      addTearDown(runnerKeys.dispose);
      final genesis = await service.createGenesisApproverSet(accountId: accountId, accountKeyVersion: 1);
      final validFingerprint = Uint8List.fromList(List<int>.generate(64, (i) => i + 1));

      // 1) Mismatched qr.serverOrigin MUST be rejected BEFORE biometric signing (0 prompts!).
      final evilQr = PairingQrUri(
        serverOrigin: 'https://evil.attacker.example',
        pairingId: runnerKeys.pairingId,
        runnerPkHash: Uint8List(32),
        pairingSecret: Uint8List.fromList(pairingSecret),
      );
      final promptsBefore = biometricPrompts;
      await expectLater(
        service.createPhonePairInit(
          qr: evilQr,
          accountId: accountId,
          accountKeyVersion: 1,
          accountBundleFingerprint: validFingerprint,
          approverSetSigned: genesis.signedEnvelope,
          accountDisplayName: 'Arsslen',
          uploadToServer: false,
        ),
        throwsA(isA<CorruptedException>()),
      );
      expect(biometricPrompts, promptsBefore);

      // 2) Missing pinned origin fails closed with MalformedException before biometric signing.
      final unpinnedService = AgentApproverService(
        keyStore: keyStore,
        replayStore: replayStore,
        biometricGate: CallbackBiometricGate((_) async {
          biometricPrompts++;
          return true;
        }),
        clock: () => fakeNow,
      );
      addTearDown(unpinnedService.dispose);
      await unpinnedService.unlockForAppSession(service.activePhone!.approverId);
      final goodQr = PairingQrUri(
        serverOrigin: _serverOrigin,
        pairingId: runnerKeys.pairingId,
        runnerPkHash: Uint8List(32),
        pairingSecret: Uint8List.fromList(pairingSecret),
      );
      await expectLater(
        unpinnedService.createPhonePairInit(
          qr: goodQr,
          accountId: accountId,
          accountKeyVersion: 1,
          accountBundleFingerprint: validFingerprint,
          approverSetSigned: genesis.signedEnvelope,
          accountDisplayName: 'Arsslen',
          uploadToServer: false,
        ),
        throwsA(isA<MalformedException>()),
      );
      expect(biometricPrompts, promptsBefore);

      // 3) All-zero 64-byte accountBundleFingerprint is rejected before biometric signing.
      final goodQr2 = PairingQrUri(
        serverOrigin: _serverOrigin,
        pairingId: runnerKeys.pairingId,
        runnerPkHash: Uint8List(32),
        pairingSecret: Uint8List.fromList(pairingSecret),
      );
      await expectLater(
        service.createPhonePairInit(
          qr: goodQr2,
          accountId: accountId,
          accountKeyVersion: 1,
          accountBundleFingerprint: Uint8List(64),
          approverSetSigned: genesis.signedEnvelope,
          accountDisplayName: 'Arsslen',
          uploadToServer: false,
        ),
        throwsA(isA<MalformedException>()),
      );
      expect(biometricPrompts, promptsBefore);
    });

    test('AgentAccessController._hydrateFromVault fails closed when approverEpoch > 1 has inactive/unknown signer', () async {
      final kv = KeyValueStore.memory();
      final vaults = VaultRegistry(kv);
      final vaultStore = VaultStore(kv, vaults, deriveKey: fastKdf);
      final session = await vaultStore.setupVault('secret');

      // Construct an epoch-2 ApproverSet signed by a signerApproverId NOT present in active[].
      final forgedBody = ApproverSetBody(
        sigSuite: SigSuite.sig2,
        accountId: uuidBytes(accountId),
        accountKeyVersion: 1,
        approverEpoch: 2,
        prevApproverSetHash: Uint8List.fromList(List<int>.filled(32, 0xaa)),
        signerApproverId: uuidBytes(_uuid.v4()), // NOT in active!
        active: [service.activePhone!.toApproverEntry()],
        revoked: const [],
        issuedAt: fakeNow.millisecondsSinceEpoch ~/ 1000,
      );
      final forgedBodyBytes = forgedBody.encode();
      final fakeSig = Uint8List(Sig2.signatureLength);
      final forgedEnvelope = concatBytes([u8(SigSuite.sig2.toWireByte()), lp(fakeSig), lp(forgedBodyBytes)]);

      await vaultStore.saveEncryptedValue(keyAgentControllerState, {
        'v': 1,
        'enabled': true,
        'accountId': accountId,
        'approverSetSigned': b64urlEncode(forgedEnvelope),
        'manifestSeq': 1,
      }, session);

      final container = ProviderContainer(
        overrides: [
          keyValueStoreProvider.overrideWithValue(kv),
          vaultRegistryProvider.overrideWithValue(vaults),
          vaultStoreProvider.overrideWithValue(vaultStore),
          vaultControllerProvider.overrideWith(() => _UnlockedVaultController(session, vaults.active)),
          clockProvider.overrideWithValue(() => fakeNow),
          approverKeyStoreProvider.overrideWithValue(InMemoryApproverKeyStore()),
          agentReplayStoreProvider.overrideWithValue(InMemoryAgentReplayStore()),
          agentBiometricGateProvider.overrideWithValue(CallbackBiometricGate((_) async => true)),
        ],
      );
      addTearDown(container.dispose);

      container.read(agentAccessControllerProvider);
      await Future<void>.delayed(const Duration(milliseconds: 50));

      // Must fail closed: enabled remains false and approverSet stays null.
      expect(container.read(agentAccessControllerProvider).enabled, isFalse);
      expect(container.read(agentAccessControllerProvider.notifier).currentApproverSet, isNull);
    });
  });
}

class _UnlockedVaultController extends VaultController {
  _UnlockedVaultController(this._session, this._vaultId);

  final VaultSession _session;
  final String _vaultId;

  @override
  VaultState build() => VaultState(
    phase: VaultPhase.unlocked,
    session: _session,
    vault: VaultInfo(id: _vaultId),
  );
}
