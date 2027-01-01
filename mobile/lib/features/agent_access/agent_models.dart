/// Immutable domain models for Klavidor Agent Access (Spec v2, `docs/agent-access.md`).
library;

import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:klavidor_core/crypto/account/agent1.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/bytes.dart' show constantTimeEquals;

/// Maximum runner phone-contact lease duration (7 days, §3.3).
const agentLeaseMaxDuration = Duration(days: 7);

/// Threshold below which the phone automatically refreshes a runner's lease via
/// non-biometric `lease_sig` when unlocked (< 3 days remaining).
const agentLeaseRefreshThreshold = Duration(days: 3);

/// Retention window for the "Recently expired" approval strip (5 minutes).
const agentRecentlyExpiredWindow = Duration(minutes: 5);

/// Foreground TOTP standby duration after approving a browser sign-in (§3.1).
const agentTotpStandbyDuration = Duration(seconds: 60);

/// Deliberate-read guard delay before Approve unlocks on Class C or raw CDP (§10.4).
const agentDeliberateReadDuration = Duration(seconds: 2);

/// Near-expiry cutoff before `expiresAt` where the phone stops offering Approve (§5.4).
const agentApproveCutoffMargin = Duration(seconds: 10);

/// Maximum audit history entries retained in memory for UI display.
const agentMaxAuditHistoryEntries = 500;

/// Risk severity level rendered on the approval screen without crypto/class jargon.
enum AgentRiskLevel { standard, elevated, critical }

/// Plain-English risk banner copy derived strictly from verified request properties.
@immutable
class AgentRiskBanner {
  const AgentRiskBanner({required this.level, required this.headline, required this.detail});

  final AgentRiskLevel level;
  final String headline;
  final String detail;

  @override
  bool operator ==(Object other) =>
      other is AgentRiskBanner && level == other.level && headline == other.headline && detail == other.detail;

  @override
  int get hashCode => Object.hash(level, headline, detail);
}

/// An enrolled mobile phone inside the account's hash-chained `ApproverSet` (§3.2).
@immutable
class EnrolledPhone {
  EnrolledPhone({
    required this.approverId,
    required this.deviceId,
    required this.deviceLabel,
    this.sigSuite = SigSuite.sig2,
    required List<int> approverSigPk,
    required List<int> leaseSigPk,
    this.kxSuite = KxSuite.kx1,
    required List<int> approverKxPk,
    required this.enrolledAt,
    this.isThisPhone = false,
    this.revoked = false,
  }) : approverSigPk = Uint8List.fromList(approverSigPk),
       leaseSigPk = Uint8List.fromList(leaseSigPk),
       approverKxPk = Uint8List.fromList(approverKxPk);

  factory EnrolledPhone.fromApproverEntry(ApproverEntry entry, {bool isThisPhone = false}) => EnrolledPhone(
    approverId: uuidText(entry.approverId),
    deviceId: uuidText(entry.deviceId),
    deviceLabel: entry.deviceLabel,
    sigSuite: entry.sigSuite,
    approverSigPk: entry.approverSigPk,
    leaseSigPk: entry.leaseSigPk,
    kxSuite: entry.kxSuite,
    approverKxPk: entry.approverKxPk,
    enrolledAt: DateTime.fromMillisecondsSinceEpoch(entry.enrolledAt * 1000, isUtc: true),
    isThisPhone: isThisPhone,
  );

  final String approverId;
  final String deviceId;
  final String deviceLabel;
  final SigSuite sigSuite;
  final Uint8List approverSigPk;
  final Uint8List leaseSigPk;
  final KxSuite kxSuite;
  final Uint8List approverKxPk;
  final DateTime enrolledAt;
  final bool isThisPhone;
  final bool revoked;

  ApproverEntry toApproverEntry() => ApproverEntry(
    approverId: uuidBytes(approverId),
    deviceId: uuidBytes(deviceId),
    sigSuite: sigSuite,
    approverSigPk: approverSigPk,
    leaseSigPk: leaseSigPk,
    kxSuite: kxSuite,
    approverKxPk: approverKxPk,
    deviceLabel: deviceLabel,
    enrolledAt: enrolledAt.millisecondsSinceEpoch ~/ 1000,
  );

  EnrolledPhone copyWith({String? deviceLabel, bool? isThisPhone, bool? revoked}) => EnrolledPhone(
    approverId: approverId,
    deviceId: deviceId,
    deviceLabel: deviceLabel ?? this.deviceLabel,
    sigSuite: sigSuite,
    approverSigPk: approverSigPk,
    leaseSigPk: leaseSigPk,
    kxSuite: kxSuite,
    approverKxPk: approverKxPk,
    enrolledAt: enrolledAt,
    isThisPhone: isThisPhone ?? this.isThisPhone,
    revoked: revoked ?? this.revoked,
  );

  @override
  bool operator ==(Object other) =>
      other is EnrolledPhone &&
      approverId == other.approverId &&
      deviceId == other.deviceId &&
      deviceLabel == other.deviceLabel &&
      sigSuite == other.sigSuite &&
      constantTimeEquals(approverSigPk, other.approverSigPk) &&
      constantTimeEquals(leaseSigPk, other.leaseSigPk) &&
      kxSuite == other.kxSuite &&
      constantTimeEquals(approverKxPk, other.approverKxPk) &&
      enrolledAt == other.enrolledAt &&
      isThisPhone == other.isThisPhone &&
      revoked == other.revoked;

  @override
  int get hashCode => Object.hash(approverId, deviceId, deviceLabel, sigSuite, kxSuite, enrolledAt, isThisPhone, revoked);
}

/// A named AI agent identity configured under a paired runner (`agent-identity`, §7.1).
@immutable
class AgentIdentityModel {
  AgentIdentityModel({
    required this.agentId,
    required this.slug,
    required this.runnerId,
    required this.label,
    this.enabled = true,
    this.pausedUntil,
    this.allowCreateLogin = false,
    Set<SecurityClass> allowedClasses = const {SecurityClass.classA, SecurityClass.classB},
    List<String> assignedGrantIds = const [],
    Set<String> seenTargets = const {},
  }) : allowedClasses = Set.unmodifiable(allowedClasses),
       assignedGrantIds = List.unmodifiable(assignedGrantIds),
       seenTargets = Set.unmodifiable(seenTargets);

  final String agentId;
  final String slug;
  final String runnerId;
  final String label;
  final bool enabled;
  final DateTime? pausedUntil;
  final bool allowCreateLogin;
  final Set<SecurityClass> allowedClasses;
  final List<String> assignedGrantIds;

  /// Verified targets previously approved for this agent (monotonic history for "First time" detection).
  final Set<String> seenTargets;

  bool isPausedAt(DateTime now) => pausedUntil != null && pausedUntil!.isAfter(now);

  bool hasSeenTarget(String target) => seenTargets.contains(target.toLowerCase());

  AgentIdentityModel copyWith({
    String? slug,
    String? label,
    bool? enabled,
    DateTime? pausedUntil,
    bool clearPausedUntil = false,
    bool? allowCreateLogin,
    Set<SecurityClass>? allowedClasses,
    List<String>? assignedGrantIds,
    Set<String>? seenTargets,
  }) => AgentIdentityModel(
    agentId: agentId,
    slug: slug ?? this.slug,
    runnerId: runnerId,
    label: label ?? this.label,
    enabled: enabled ?? this.enabled,
    pausedUntil: clearPausedUntil ? null : (pausedUntil ?? this.pausedUntil),
    allowCreateLogin: allowCreateLogin ?? this.allowCreateLogin,
    allowedClasses: allowedClasses ?? this.allowedClasses,
    assignedGrantIds: assignedGrantIds ?? this.assignedGrantIds,
    seenTargets: seenTargets ?? this.seenTargets,
  );

  @override
  bool operator ==(Object other) =>
      other is AgentIdentityModel &&
      agentId == other.agentId &&
      slug == other.slug &&
      runnerId == other.runnerId &&
      label == other.label &&
      enabled == other.enabled &&
      pausedUntil == other.pausedUntil &&
      allowCreateLogin == other.allowCreateLogin &&
      setEquals(allowedClasses, other.allowedClasses) &&
      listEquals(assignedGrantIds, other.assignedGrantIds) &&
      setEquals(seenTargets, other.seenTargets);

  @override
  int get hashCode => Object.hash(
    agentId,
    slug,
    runnerId,
    label,
    enabled,
    pausedUntil,
    allowCreateLogin,
    Object.hashAllUnordered(allowedClasses),
    Object.hashAll(assignedGrantIds),
    Object.hashAllUnordered(seenTargets),
  );
}

/// A paired `klavidor-agentd` host runner (`agent-runner`, §3.3 & §7.1).
@immutable
class PairedRunner {
  PairedRunner({
    required this.runnerId,
    required this.label,
    required this.hostname,
    required this.osSummary,
    this.sigSuite = SigSuite.sig2,
    required List<int> runnerSigPk,
    this.kxSuite = KxSuite.kx1,
    required List<int> runnerKxPk,
    required this.dpopJkt,
    required this.pairedAt,
    required this.lastContactAt,
    required this.leaseExpiresAt,
    required this.pinnedApproverEpoch,
    this.revoked = false,
    List<AgentIdentityModel> agents = const [],
  }) : runnerSigPk = Uint8List.fromList(runnerSigPk),
       runnerKxPk = Uint8List.fromList(runnerKxPk),
       agents = List.unmodifiable(agents);

  final String runnerId;
  final String label;
  final String hostname;
  final String osSummary;
  final SigSuite sigSuite;
  final Uint8List runnerSigPk;
  final KxSuite kxSuite;
  final Uint8List runnerKxPk;
  final String dpopJkt;
  final DateTime pairedAt;
  final DateTime lastContactAt;
  final DateTime leaseExpiresAt;
  final int pinnedApproverEpoch;
  final bool revoked;
  final List<AgentIdentityModel> agents;

  Duration leaseRemaining(DateTime now) => leaseExpiresAt.difference(now);

  bool isLeaseExpired(DateTime now) => !leaseExpiresAt.isAfter(now);

  bool needsLeaseRefresh(DateTime now) => !revoked && leaseRemaining(now) < agentLeaseRefreshThreshold;

  PairedRunner copyWith({
    String? label,
    String? hostname,
    String? osSummary,
    DateTime? lastContactAt,
    DateTime? leaseExpiresAt,
    int? pinnedApproverEpoch,
    bool? revoked,
    List<AgentIdentityModel>? agents,
  }) => PairedRunner(
    runnerId: runnerId,
    label: label ?? this.label,
    hostname: hostname ?? this.hostname,
    osSummary: osSummary ?? this.osSummary,
    sigSuite: sigSuite,
    runnerSigPk: runnerSigPk,
    kxSuite: kxSuite,
    runnerKxPk: runnerKxPk,
    dpopJkt: dpopJkt,
    pairedAt: pairedAt,
    lastContactAt: lastContactAt ?? this.lastContactAt,
    leaseExpiresAt: leaseExpiresAt ?? this.leaseExpiresAt,
    pinnedApproverEpoch: pinnedApproverEpoch ?? this.pinnedApproverEpoch,
    revoked: revoked ?? this.revoked,
    agents: agents ?? this.agents,
  );

  @override
  bool operator ==(Object other) =>
      other is PairedRunner &&
      runnerId == other.runnerId &&
      label == other.label &&
      hostname == other.hostname &&
      osSummary == other.osSummary &&
      sigSuite == other.sigSuite &&
      constantTimeEquals(runnerSigPk, other.runnerSigPk) &&
      kxSuite == other.kxSuite &&
      constantTimeEquals(runnerKxPk, other.runnerKxPk) &&
      dpopJkt == other.dpopJkt &&
      pairedAt == other.pairedAt &&
      lastContactAt == other.lastContactAt &&
      leaseExpiresAt == other.leaseExpiresAt &&
      pinnedApproverEpoch == other.pinnedApproverEpoch &&
      revoked == other.revoked &&
      listEquals(agents, other.agents);

  @override
  int get hashCode => Object.hash(
    runnerId,
    label,
    hostname,
    osSummary,
    sigSuite,
    kxSuite,
    dpopJkt,
    pairedAt,
    lastContactAt,
    leaseExpiresAt,
    pinnedApproverEpoch,
    revoked,
    Object.hashAll(agents),
  );
}

/// Curated 1-tap capability preset (`policy1`, §7.3).
@immutable
class AgentCapabilityPreset {
  const AgentCapabilityPreset({
    required this.id,
    required this.name,
    required this.handle,
    required this.description,
    required this.hosts,
    required this.securityClass,
    required this.approvalMode,
    required this.maxDurationSec,
    required this.idleTimeoutSec,
    required this.defaultPolicyJson,
  });

  final String id;
  final String name;
  final String handle;
  final String description;
  final List<String> hosts;
  final SecurityClass securityClass;
  final String approvalMode;
  final int maxDurationSec;
  final int idleTimeoutSec;
  final Map<String, Object?> defaultPolicyJson;

  /// Instantiates a [CapabilityGrant] bound to [grantId], [itemId], and [allowedAgentIds].
  CapabilityGrant toGrant({
    required String grantId,
    required String itemId,
    required List<String> allowedAgentIds,
    String? handleOverride,
    String? labelOverride,
  }) => CapabilityGrant(
    grantId: grantId,
    handle: handleOverride ?? handle,
    itemId: itemId,
    label: labelOverride ?? name,
    allowedAgentIds: allowedAgentIds,
    securityClass: securityClass,
    approvalMode: approvalMode,
    hosts: hosts,
    maxDurationSec: maxDurationSec,
    idleTimeoutSec: idleTimeoutSec,
    presetId: id,
    policyJson: Map<String, Object?>.of(defaultPolicyJson),
  );
}

/// The five built-in 1-tap capability presets: GitHub PR triage, Stripe refunds,
/// OpenAI, Anthropic, and AWS S3.
const List<AgentCapabilityPreset> kAgentCapabilityPresets = [
  AgentCapabilityPreset(
    id: 'github-pr-triage-v1',
    name: 'GitHub PR triage',
    handle: 'github-pr-triage',
    description: 'Read pull requests and post review comments; blocks keys, tokens, and repository settings.',
    hosts: ['api.github.com'],
    securityClass: SecurityClass.classB,
    approvalMode: 'task',
    maxDurationSec: 3600,
    idleTimeoutSec: 1800,
    defaultPolicyJson: {
      'schema': 'policy1',
      'version': 1,
      'budgets': {
        'maxCalls': 100,
        'maxWrites': 20,
        'maxUploadBytes': 2097152,
        'maxDownloadBytes': 20971520,
        'circuitBreakerConsecutiveErrors': 5,
      },
      'http': {
        'hosts': ['api.github.com'],
        'followUnauthenticatedRedirects': ['objects.githubusercontent.com'],
        'pinnedLocal': null,
        'authInjection': {'kind': 'bearer', 'header': 'authorization', 'prefix': 'Bearer '},
        'restRules': [
          {
            'methods': ['GET'],
            'pathTemplate': '/repos/*/*/pulls/**',
            'maxBodyBytes': 0,
          },
          {
            'methods': ['GET'],
            'pathTemplate': '/repos/*/*/issues/**',
            'maxBodyBytes': 0,
          },
          {
            'methods': ['POST'],
            'pathTemplate': '/repos/*/*/issues/*/comments',
            'maxBodyBytes': 32768,
          },
          {
            'methods': ['POST'],
            'pathTemplate': '/repos/*/*/pulls/*/reviews',
            'maxBodyBytes': 32768,
          },
        ],
        'blockedPaths': ['/user/keys/**', '/user/gpg_keys/**', '/settings/**', '/authorizations/**'],
        'graphql': {
          'endpointPath': '/graphql',
          'mode': 'allowlist',
          'allowQueries': true,
          'allowedMutations': ['addComment', 'addPullRequestReview'],
          'maxDepth': 8,
          'maxAliases': 10,
          'maxExpandedNodes': 1024,
          'blockIntrospection': true,
        },
      },
      'browser': null,
    },
  ),
  AgentCapabilityPreset(
    id: 'stripe-refunds-v1',
    name: 'Stripe refunds',
    handle: 'stripe-refunds',
    description: 'Single-call refund approval with exact amount verification and no payout or key access.',
    hosts: ['api.stripe.com'],
    securityClass: SecurityClass.classB,
    approvalMode: 'once',
    maxDurationSec: 300,
    idleTimeoutSec: 300,
    defaultPolicyJson: {
      'schema': 'policy1',
      'version': 1,
      'budgets': {
        'maxCalls': 1,
        'maxWrites': 1,
        'maxUploadBytes': 65536,
        'maxDownloadBytes': 1048576,
        'circuitBreakerConsecutiveErrors': 3,
      },
      'http': {
        'hosts': ['api.stripe.com'],
        'pinnedLocal': null,
        'authInjection': {'kind': 'bearer', 'header': 'authorization', 'prefix': 'Bearer '},
        'restRules': [
          {
            'methods': ['POST'],
            'pathTemplate': '/v1/refunds',
            'maxBodyBytes': 16384,
            'requireWysiwys': true,
            'summaryFields': ['charge', 'payment_intent', 'amount', 'reason'],
            'bodyConstraints': {
              'encoding': 'form_urlencoded',
              'rules': [
                {'pointer': '/amount', 'op': 'lte', 'value': 50000},
              ],
            },
          },
        ],
        'blockedPaths': ['/v1/payouts/**', '/v1/account/**', '/v1/transfers/**'],
      },
      'browser': null,
    },
  ),
  AgentCapabilityPreset(
    id: 'openai-api-v1',
    name: 'OpenAI',
    handle: 'openai-api',
    description: 'Model inference and embeddings only; blocks billing, projects, and organization API keys.',
    hosts: ['api.openai.com'],
    securityClass: SecurityClass.classB,
    approvalMode: 'task',
    maxDurationSec: 3600,
    idleTimeoutSec: 1800,
    defaultPolicyJson: {
      'schema': 'policy1',
      'version': 1,
      'budgets': {
        'maxCalls': 200,
        'maxWrites': 200,
        'maxUploadBytes': 10485760,
        'maxDownloadBytes': 52428800,
        'circuitBreakerConsecutiveErrors': 5,
      },
      'http': {
        'hosts': ['api.openai.com'],
        'pinnedLocal': null,
        'authInjection': {'kind': 'bearer', 'header': 'authorization', 'prefix': 'Bearer '},
        'restRules': [
          {
            'methods': ['POST'],
            'pathTemplate': '/v1/responses',
            'maxBodyBytes': 1048576,
          },
          {
            'methods': ['POST'],
            'pathTemplate': '/v1/chat/completions',
            'maxBodyBytes': 1048576,
          },
          {
            'methods': ['POST'],
            'pathTemplate': '/v1/embeddings',
            'maxBodyBytes': 524288,
          },
          {
            'methods': ['GET'],
            'pathTemplate': '/v1/models/**',
            'maxBodyBytes': 0,
          },
        ],
        'blockedPaths': ['/v1/organization/**', '/v1/projects/**'],
      },
      'browser': null,
    },
  ),
  AgentCapabilityPreset(
    id: 'anthropic-api-v1',
    name: 'Anthropic',
    handle: 'anthropic-api',
    description: 'Messages and token counting endpoints only; blocks workspace and key administration.',
    hosts: ['api.anthropic.com'],
    securityClass: SecurityClass.classB,
    approvalMode: 'task',
    maxDurationSec: 3600,
    idleTimeoutSec: 1800,
    defaultPolicyJson: {
      'schema': 'policy1',
      'version': 1,
      'budgets': {
        'maxCalls': 200,
        'maxWrites': 200,
        'maxUploadBytes': 10485760,
        'maxDownloadBytes': 52428800,
        'circuitBreakerConsecutiveErrors': 5,
      },
      'http': {
        'hosts': ['api.anthropic.com'],
        'pinnedLocal': null,
        'authInjection': {'kind': 'header', 'header': 'x-api-key', 'prefix': ''},
        'restRules': [
          {
            'methods': ['POST'],
            'pathTemplate': '/v1/messages',
            'maxBodyBytes': 2097152,
          },
          {
            'methods': ['POST'],
            'pathTemplate': '/v1/messages/count_tokens',
            'maxBodyBytes': 524288,
          },
          {
            'methods': ['GET'],
            'pathTemplate': '/v1/models/**',
            'maxBodyBytes': 0,
          },
        ],
        'blockedPaths': ['/v1/organizations/**', '/v1/api_keys/**'],
      },
      'browser': null,
    },
  ),
  AgentCapabilityPreset(
    id: 'aws-s3-scoped-v1',
    name: 'AWS S3',
    handle: 'aws-s3-artifacts',
    description: 'SigV4-signed bucket object reads and uploads; blocks IAM, bucket policies, ACLs, and cross-bucket copies.',
    hosts: ['s3.amazonaws.com'],
    securityClass: SecurityClass.classB,
    approvalMode: 'task',
    maxDurationSec: 3600,
    idleTimeoutSec: 1200,
    defaultPolicyJson: {
      'schema': 'policy1',
      'version': 1,
      'budgets': {
        'maxCalls': 150,
        'maxWrites': 30,
        'maxUploadBytes': 52428800,
        'maxDownloadBytes': 52428800,
        'circuitBreakerConsecutiveErrors': 5,
      },
      'http': {
        'hosts': ['s3.amazonaws.com'],
        'pinnedLocal': null,
        'authInjection': {'kind': 'aws_sigv4', 'service': 's3'},
        // Restrict object operations strictly to bucket/key paths (at least 2 segments) so root
        // bucket subresources (PUT /bucket?policy, PUT /?acl) cannot bypass blockedPaths.
        'restRules': [
          {
            'methods': ['GET', 'HEAD'],
            'pathTemplate': '/*/*',
            'maxBodyBytes': 0,
          },
          {
            'methods': ['GET', 'HEAD'],
            'pathTemplate': '/*/*/**',
            'maxBodyBytes': 0,
          },
          {
            'methods': ['PUT'],
            'pathTemplate': '/*/*',
            'maxBodyBytes': 52428800,
          },
          {
            'methods': ['PUT'],
            'pathTemplate': '/*/*/**',
            'maxBodyBytes': 52428800,
          },
        ],
        'blockedPaths': [
          '/?policy**',
          '/?acl**',
          '/*?policy**',
          '/*?acl**',
          '/**?policy**',
          '/**?acl**',
          '/**?lifecycle**',
          '/**?encryption**',
          '/**?cors**',
          '/**?publicAccessBlock**',
          '/**?versioning**',
          '/**?replication**',
        ],
        'blockedQueryParams': ['policy', 'acl', 'lifecycle', 'encryption', 'cors', 'publicAccessBlock', 'versioning', 'replication'],
      },
      'browser': null,
    },
  ),
];

/// A phone-signed `agent-grant` binding one vault item to one or more agents (§7.3).
@immutable
class CapabilityGrant {
  CapabilityGrant({
    required this.grantId,
    required this.handle,
    required this.itemId,
    required this.label,
    required List<String> allowedAgentIds,
    required this.securityClass,
    this.approvalMode = 'task',
    required List<String> hosts,
    this.maxDurationSec = 3600,
    this.idleTimeoutSec = 1200,
    this.requestTtlSec = 300,
    this.wipeOnLock = true,
    this.hasTotp = false,
    this.allowRawCdp = false,
    this.presetId,
    Map<String, Object?> policyJson = const {},
  }) : allowedAgentIds = List.unmodifiable(allowedAgentIds),
       hosts = List.unmodifiable(hosts),
       policyJson = Map.unmodifiable(policyJson);

  final String grantId;
  final String handle;
  final String itemId;
  final String label;
  final List<String> allowedAgentIds;
  final SecurityClass securityClass;
  final String approvalMode;
  final List<String> hosts;
  final int maxDurationSec;
  final int idleTimeoutSec;
  final int requestTtlSec;
  final bool wipeOnLock;
  final bool hasTotp;
  final bool allowRawCdp;
  final String? presetId;
  final Map<String, Object?> policyJson;

  /// Encodes in canonical Spec §7.3 `policy1` layout (top-level `budgets`, `http`, `browser`).
  Map<String, Object?> toVaultJson() {
    final httpBlock = policyJson['http'] is Map<String, Object?>
        ? Map<String, Object?>.of(policyJson['http']! as Map<String, Object?>)
        : <String, Object?>{
            'hosts': hosts,
            if (policyJson['followUnauthenticatedRedirects'] != null)
              'followUnauthenticatedRedirects': policyJson['followUnauthenticatedRedirects'],
            'pinnedLocal': policyJson['pinnedLocal'],
            if (policyJson['authInjection'] != null) 'authInjection': policyJson['authInjection'],
            if (policyJson['restRules'] != null) 'restRules': policyJson['restRules'],
            if (policyJson['blockedPaths'] != null) 'blockedPaths': policyJson['blockedPaths'],
            if (policyJson['blockedQueryParams'] != null) 'blockedQueryParams': policyJson['blockedQueryParams'],
            if (policyJson['graphql'] != null) 'graphql': policyJson['graphql'],
          };
    if (!httpBlock.containsKey('hosts')) {
      httpBlock['hosts'] = hosts;
    }
    final budgetsBlock = policyJson['budgets'] is Map<String, Object?>
        ? Map<String, Object?>.of(policyJson['budgets']! as Map<String, Object?>)
        : const <String, Object?>{'maxCalls': 50, 'maxWrites': 10};
    final browserBlock = policyJson['browser'] is Map<String, Object?>
        ? Map<String, Object?>.of(policyJson['browser']! as Map<String, Object?>)
        : (allowRawCdp ? <String, Object?>{'signInHosts': hosts, 'postLoginHosts': hosts, 'allowRawCdp': true} : null);

    return {
      'schema': 'policy1',
      'version': 1,
      'grantId': grantId,
      'handle': handle,
      'itemId': itemId,
      'label': label,
      'allowedAgentIds': allowedAgentIds,
      'class': switch (securityClass) {
        SecurityClass.classA => 'A',
        SecurityClass.classB => 'B',
        SecurityClass.classC => 'C',
        SecurityClass.none => 'none',
      },
      'approvalMode': approvalMode,
      'requestTtlSec': requestTtlSec,
      'maxDurationSec': maxDurationSec,
      'idleTimeoutSec': idleTimeoutSec,
      'wipeOnLock': wipeOnLock,
      'hasTotp': hasTotp,
      if (presetId != null) 'presetRef': {'id': presetId},
      'budgets': budgetsBlock,
      'http': httpBlock,
      'browser': browserBlock,
    };
  }

  /// Zero-secret summary exported into `CapabilityManifestBody` for the runner (§7.2).
  Map<String, Object?> toRunnerSummaryJson() {
    final httpBlock = policyJson['http'] is Map<String, Object?> ? policyJson['http']! as Map<String, Object?> : policyJson;
    return {
      'handle': handle,
      'label': label,
      'class': securityClass.name,
      'hosts': hosts,
      'approvalMode': approvalMode,
      'presetId': ?presetId,
      if (httpBlock['restRules'] != null) 'restRules': httpBlock['restRules'],
      if (httpBlock['blockedPaths'] != null) 'blockedPaths': httpBlock['blockedPaths'],
      if (httpBlock['blockedQueryParams'] != null) 'blockedQueryParams': httpBlock['blockedQueryParams'],
      if (httpBlock['graphql'] != null) 'graphql': httpBlock['graphql'],
    };
  }

  /// Effective `NarrowedScope` base map (normalizes both nested `http` and flat shapes).
  Map<String, Object?> toBaseScopeJson() {
    final httpBlock = policyJson['http'] is Map<String, Object?> ? policyJson['http']! as Map<String, Object?> : const <String, Object?>{};
    return {
      'hosts': httpBlock['hosts'] ?? hosts,
      if (httpBlock['followUnauthenticatedRedirects'] != null)
        'followUnauthenticatedRedirects': httpBlock['followUnauthenticatedRedirects'],
      if (httpBlock['pinnedLocal'] != null) 'pinnedLocal': httpBlock['pinnedLocal'],
      if (httpBlock['authInjection'] != null) 'authInjectionMeta': httpBlock['authInjection'],
      if (httpBlock['restRules'] != null)
        'restRules': httpBlock['restRules']
      else if (policyJson['restRules'] != null)
        'restRules': policyJson['restRules'],
      if (httpBlock['blockedPaths'] != null)
        'blockedPaths': httpBlock['blockedPaths']
      else if (policyJson['blockedPaths'] != null)
        'blockedPaths': policyJson['blockedPaths'],
      if (httpBlock['blockedQueryParams'] != null) 'blockedQueryParams': httpBlock['blockedQueryParams'],
      if (httpBlock['graphql'] != null)
        'graphql': httpBlock['graphql']
      else if (policyJson['graphql'] != null)
        'graphql': policyJson['graphql'],
      if (policyJson['budgets'] != null) 'budgets': policyJson['budgets'],
      'maxDurationSec': maxDurationSec,
      'idleTimeoutSec': idleTimeoutSec,
      if (policyJson['browser'] != null) 'browser': policyJson['browser'],
    };
  }

  /// Checks whether [verifiedTarget] matches one of [hosts] (exact case-insensitive host match).
  bool allowsTargetHost(String verifiedTarget) {
    if (hosts.isEmpty) return true;
    final candidate = normalizeTargetHost(verifiedTarget);
    if (candidate == null) return false;
    for (final allowed in hosts) {
      if (allowed.trim().toLowerCase() == candidate) return true;
    }
    return false;
  }

  static final _hostLabelPattern = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
  static final _portPattern = RegExp(r'^\d{1,5}$');

  /// Extracts a canonical lowercased host from a verified target (`api.github.com`,
  /// `api.github.com:443`, `https://api.github.com/path`, or absolute program path `/usr/bin/aws`).
  /// Rejects plaintext `http://`, URLs with `userInfo`, embedded `@`/`/`/`?`/`#`/whitespace,
  /// and invalid hostnames or ports. Returns null if empty/malformed.
  static String? normalizeTargetHost(String target) {
    final trimmed = target.trim();
    if (trimmed.isEmpty || trimmed.contains(RegExp(r'\s'))) return null;

    // Absolute program paths (Class C profile targets like `/usr/bin/aws`).
    if (trimmed.startsWith('/')) {
      if (trimmed.contains('@') || trimmed.contains('?') || trimmed.contains('#')) return null;
      return trimmed.toLowerCase();
    }

    final lower = trimmed.toLowerCase();
    if (lower.startsWith('http://')) return null;
    if (lower.contains('://')) {
      if (!lower.startsWith('https://')) return null;
      final parsed = Uri.tryParse(trimmed);
      if (parsed == null || parsed.scheme != 'https' || parsed.host.isEmpty || parsed.userInfo.isNotEmpty) {
        return null;
      }
      if (parsed.hasPort && (parsed.port < 1 || parsed.port > 65535)) return null;
      return _validateHostname(parsed.host.toLowerCase());
    }

    if (trimmed.contains('@') || trimmed.contains('/') || trimmed.contains('?') || trimmed.contains('#') || trimmed.contains('\\')) {
      return null;
    }

    final colon = trimmed.indexOf(':');
    final String host;
    if (colon >= 0) {
      if (colon == 0 || trimmed.indexOf(':', colon + 1) >= 0) return null;
      host = lower.substring(0, colon);
      final portStr = lower.substring(colon + 1);
      if (!_portPattern.hasMatch(portStr)) return null;
      final port = int.tryParse(portStr);
      if (port == null || port < 1 || port > 65535) return null;
    } else {
      host = lower;
    }
    return _validateHostname(host);
  }

  static String? _validateHostname(String host) {
    if (host.isEmpty || host.length > 253) return null;
    for (final label in host.split('.')) {
      if (!_hostLabelPattern.hasMatch(label)) return null;
    }
    return host;
  }

  CapabilityGrant copyWith({
    List<String>? allowedAgentIds,
    String? approvalMode,
    int? maxDurationSec,
    int? idleTimeoutSec,
    bool? wipeOnLock,
    bool? hasTotp,
    bool? allowRawCdp,
    Map<String, Object?>? policyJson,
  }) => CapabilityGrant(
    grantId: grantId,
    handle: handle,
    itemId: itemId,
    label: label,
    allowedAgentIds: allowedAgentIds ?? this.allowedAgentIds,
    securityClass: securityClass,
    approvalMode: approvalMode ?? this.approvalMode,
    hosts: hosts,
    maxDurationSec: maxDurationSec ?? this.maxDurationSec,
    idleTimeoutSec: idleTimeoutSec ?? this.idleTimeoutSec,
    requestTtlSec: requestTtlSec,
    wipeOnLock: wipeOnLock ?? this.wipeOnLock,
    hasTotp: hasTotp ?? this.hasTotp,
    allowRawCdp: allowRawCdp ?? this.allowRawCdp,
    presetId: presetId,
    policyJson: policyJson ?? this.policyJson,
  );

  @override
  bool operator ==(Object other) =>
      other is CapabilityGrant &&
      grantId == other.grantId &&
      handle == other.handle &&
      itemId == other.itemId &&
      label == other.label &&
      listEquals(allowedAgentIds, other.allowedAgentIds) &&
      securityClass == other.securityClass &&
      approvalMode == other.approvalMode &&
      listEquals(hosts, other.hosts) &&
      maxDurationSec == other.maxDurationSec &&
      idleTimeoutSec == other.idleTimeoutSec &&
      requestTtlSec == other.requestTtlSec &&
      wipeOnLock == other.wipeOnLock &&
      hasTotp == other.hasTotp &&
      allowRawCdp == other.allowRawCdp &&
      presetId == other.presetId &&
      jsonEncode(policyJson) == jsonEncode(other.policyJson);

  @override
  int get hashCode => Object.hash(
    grantId,
    handle,
    itemId,
    label,
    Object.hashAll(allowedAgentIds),
    securityClass,
    approvalMode,
    Object.hashAll(hosts),
    maxDurationSec,
    idleTimeoutSec,
    requestTtlSec,
    wipeOnLock,
    hasTotp,
    allowRawCdp,
    presetId,
    jsonEncode(policyJson),
  );
}

/// How long a single call stays valid: what a request that names no duration gets. Long enough to outlive the difference
/// a release allows between the two clocks (60 s).
const agentSingleCallDuration = Duration(seconds: 60);

/// What an approval grants. The approval screen shows it and the release signs it, both from [ApprovalNarrowingSelection.terms],
/// so the two can't differ.
@immutable
class ApprovalTerms {
  const ApprovalTerms({required this.selection, required this.durationSec, required this.maxCalls, required this.scope});

  /// The narrowing signed: the person's choices, and [ApprovalNarrowingChoice.thisCallOnly] for a request of one call.
  final ApprovalNarrowingSelection selection;

  /// How long the approval stays valid; 0 for one answer that lasts no time.
  final int durationSec;

  /// The most calls it allows, or null when the grant sets no limit.
  final int? maxCalls;

  /// The narrowed scope signed; empty where the release carries none.
  final Map<String, Object?> scope;
}

/// The 3 thumb-friendly mid-prompt narrowing choices shown on the approval screen.
enum ApprovalNarrowingChoice {
  /// Downgrade to a single call (`Agent1ReleaseFlags.downgradedToOnce`, `maxCalls = 1`).
  thisCallOnly('This call only'),

  /// Strip write methods & GraphQL mutations (`Agent1ReleaseFlags.downgradedToReadOnly`, `maxWrites = 0`).
  readOnly('Read-only'),

  /// Cap approved duration to 15 minutes (`900s`).
  fifteenMinutes('15 min');

  const ApprovalNarrowingChoice(this.label);

  final String label;
}

/// Selected narrowing options applied when building an `AgentReleaseBody`.
@immutable
class ApprovalNarrowingSelection {
  ApprovalNarrowingSelection([Set<ApprovalNarrowingChoice> choices = const {}]) : choices = Set.unmodifiable(choices);

  static final empty = ApprovalNarrowingSelection();

  final Set<ApprovalNarrowingChoice> choices;

  bool get thisCallOnly => choices.contains(ApprovalNarrowingChoice.thisCallOnly);
  bool get readOnly => choices.contains(ApprovalNarrowingChoice.readOnly);
  bool get fifteenMinutes => choices.contains(ApprovalNarrowingChoice.fifteenMinutes);
  bool get isEmpty => choices.isEmpty;

  ApprovalNarrowingSelection toggle(ApprovalNarrowingChoice choice) {
    final next = Set<ApprovalNarrowingChoice>.of(choices);
    if (!next.add(choice)) {
      next.remove(choice);
    }
    return ApprovalNarrowingSelection(next);
  }

  /// Computes `AgentReleaseBody.narrowedFlags` bitmask (§5.4).
  int toReleaseFlags({bool wipeOnLock = true, bool rawCdpGranted = false, bool pinnedLocalAllowed = false}) {
    var flags = 0;
    if (thisCallOnly) flags |= Agent1ReleaseFlags.downgradedToOnce;
    if (rawCdpGranted) flags |= Agent1ReleaseFlags.rawCdpGranted;
    if (wipeOnLock) flags |= Agent1ReleaseFlags.wipeOnLock;
    if (pinnedLocalAllowed) flags |= Agent1ReleaseFlags.pinnedLocalAllowed;
    if (readOnly) flags |= Agent1ReleaseFlags.downgradedToReadOnly;
    return flags;
  }

  /// The terms of an approval with this narrowing. A request that names no duration asks for one call: it gets one call
  /// and [agentSingleCallDuration], never the grant's longest.
  ApprovalTerms terms({
    required SecurityClass securityClass,
    required int requestedDurationSec,
    required int grantMaxDurationSec,
    Map<String, Object?> baseScope = const {},
  }) {
    final selection = requestedDurationSec <= 0 && !thisCallOnly ? toggle(ApprovalNarrowingChoice.thisCallOnly) : this;
    // The key stays on the phone: one answer, with no duration and no scope
    if (securityClass == SecurityClass.classA || securityClass == SecurityClass.none) {
      return ApprovalTerms(selection: selection, durationSec: 0, maxCalls: 1, scope: const {});
    }
    final duration = selection.effectiveDurationSec(requestedDurationSec: requestedDurationSec, grantMaxDurationSec: grantMaxDurationSec);
    final scope = selection.applyToScope(baseScope);
    final scopeMax = scope['maxDurationSec'];
    if (scopeMax is int && scopeMax > duration) scope['maxDurationSec'] = duration;
    final budgets = scope['budgets'];
    final maxCalls = budgets is Map<String, Object?> ? budgets['maxCalls'] : null;
    return ApprovalTerms(selection: selection, durationSec: duration, maxCalls: maxCalls is int ? maxCalls : null, scope: scope);
  }

  /// Effective approved duration in seconds (always `<= requestedDurationSec` when requested > 0, and `<= 3600`);
  /// [agentSingleCallDuration], within the grant's longest, when the request names none.
  int effectiveDurationSec({required int requestedDurationSec, required int grantMaxDurationSec}) {
    if (requestedDurationSec <= 0) {
      final single = agentSingleCallDuration.inSeconds;
      return grantMaxDurationSec > 0 ? math.min(single, grantMaxDurationSec) : single;
    }
    var base = requestedDurationSec;
    if (grantMaxDurationSec > 0 && base > grantMaxDurationSec) {
      base = grantMaxDurationSec;
    }
    if (base <= 0) base = 300;
    if (base > 3600) base = 3600;
    if (fifteenMinutes && base > 900) {
      base = 900;
    }
    if (thisCallOnly && base > 300) {
      base = 300;
    }
    return base;
  }

  /// Applies narrowing rules to a copy of [baseScope] matching §5.4 step 5 & §7.3.
  /// Never widens any existing limit (`maxCalls`, `maxWrites`, or `maxDurationSec`).
  Map<String, Object?> applyToScope(Map<String, Object?> baseScope) {
    final out = Map<String, Object?>.of(baseScope);
    final rawHttp = out['http'];
    final httpMap = rawHttp is Map<String, Object?> ? Map<String, Object?>.of(rawHttp) : null;
    final rawBudgets = out['budgets'];
    final budgets = rawBudgets is Map<String, Object?> ? Map<String, Object?>.of(rawBudgets) : <String, Object?>{};

    if (thisCallOnly) {
      final existingCalls = budgets['maxCalls'];
      budgets['maxCalls'] = existingCalls is int && existingCalls > 0 ? math.min(existingCalls, 1) : 1;
    }
    if (readOnly) {
      budgets['maxWrites'] = 0;
      _stripWritesFromRules(out);
      if (httpMap != null) {
        _stripWritesFromRules(httpMap);
        out['http'] = httpMap;
      }
    }
    if (budgets.isNotEmpty) {
      out['budgets'] = budgets;
    }
    if (fifteenMinutes) {
      final existingMax = out['maxDurationSec'];
      out['maxDurationSec'] = existingMax is int && existingMax > 0 ? math.min(existingMax, 900) : 900;
    }
    return out;
  }

  static void _stripWritesFromRules(Map<String, Object?> target) {
    final rawRules = target['restRules'];
    if (rawRules is List<Object?>) {
      final filteredRules = <Map<String, Object?>>[];
      for (final rule in rawRules) {
        if (rule is! Map<String, Object?>) continue;
        final rawMethods = rule['methods'];
        if (rawMethods is! List<Object?>) continue;
        final readMethods = [
          for (final m in rawMethods)
            if (m is String && (m.toUpperCase() == 'GET' || m.toUpperCase() == 'HEAD')) m.toUpperCase(),
        ];
        if (readMethods.isNotEmpty) {
          filteredRules.add({...rule, 'methods': readMethods});
        }
      }
      target['restRules'] = filteredRules;
    }
    final rawGraphql = target['graphql'];
    if (rawGraphql is Map<String, Object?>) {
      target['graphql'] = {...rawGraphql, 'allowedMutations': const <String>[]};
    }
  }

  @override
  bool operator ==(Object other) => other is ApprovalNarrowingSelection && setEquals(choices, other.choices);

  @override
  int get hashCode => Object.hashAllUnordered(choices);
}

/// Decrypted, verified pending approval request displayed on the phone (§5.3 & §10.4).
@immutable
class PendingApprovalRequest {
  PendingApprovalRequest({
    required this.requestId,
    required this.accountId,
    required this.runnerId,
    required this.runnerLabel,
    required this.agentId,
    required this.agentName,
    required this.grantHandle,
    required this.itemId,
    required this.verifiedTarget,
    required this.actionKind,
    required this.securityClass,
    required this.isFirstTime,
    required this.sandboxVerified,
    required this.rawCdpRequested,
    required this.wysiwysPresent,
    this.parentRequestId,
    this.hasTotpForBrowserLogin = false,
    required List<SummaryField> summaryFields,
    required this.agentReason,
    required List<int> actionDigest,
    required List<int> requestBodyHash,
    required List<int> oneTimeKx1PublicKey,
    required this.requestedDurationSec,
    required this.runnerApproverEpoch,
    required this.createdAt,
    required this.expiresAt,
    this.rawRequest,
  }) : summaryFields = List.unmodifiable(summaryFields),
       actionDigest = Uint8List.fromList(actionDigest),
       requestBodyHash = Uint8List.fromList(requestBodyHash),
       oneTimeKx1PublicKey = Uint8List.fromList(oneTimeKx1PublicKey);

  final String requestId;
  final String accountId;
  final String runnerId;
  final String runnerLabel;
  final String agentId;
  final String agentName;
  final String grantHandle;
  final String itemId;
  final String verifiedTarget;
  final ActionKind actionKind;
  final SecurityClass securityClass;

  /// True when this agent has never been approved for [verifiedTarget] before.
  final bool isFirstTime;
  final bool sandboxVerified;
  final bool rawCdpRequested;
  final bool wysiwysPresent;
  final String? parentRequestId;

  /// True when approving `browser_sign_in` will also arm the 60s single-use foreground TOTP standby sheet.
  final bool hasTotpForBrowserLogin;

  /// Runner-verified fields (visually separated from untrusted [agentReason]).
  final List<SummaryField> summaryFields;

  /// Untrusted free-text reason provided by the AI agent (max 120 UTF-8 bytes).
  final String agentReason;

  final Uint8List actionDigest;
  final Uint8List requestBodyHash;
  final Uint8List oneTimeKx1PublicKey;
  final int requestedDurationSec;
  final int runnerApproverEpoch;
  final DateTime createdAt;
  final DateTime expiresAt;
  final AgentRequestBody? rawRequest;

  /// Whether the 2-second deliberate-read guard MUST lock the Approve button (§1.3 & §10.4).
  bool get requiresDeliberateReadGuard => securityClass == SecurityClass.classC || rawCdpRequested;

  /// Applicable mid-prompt narrowing chips for this request's action kind and security class.
  Set<ApprovalNarrowingChoice> get applicableNarrowingChoices {
    if (securityClass == SecurityClass.classA ||
        securityClass == SecurityClass.none ||
        actionKind == ActionKind.totpCode ||
        actionKind == ActionKind.profilePin) {
      return const {};
    }
    return switch (actionKind) {
      ActionKind.httpOnce => const {ApprovalNarrowingChoice.readOnly},
      ActionKind.browserSignIn || ActionKind.browserCreateLogin => const {ApprovalNarrowingChoice.fifteenMinutes},
      ActionKind.profileRun => const {ApprovalNarrowingChoice.thisCallOnly, ApprovalNarrowingChoice.fifteenMinutes},
      _ => Set<ApprovalNarrowingChoice>.of(ApprovalNarrowingChoice.values),
    };
  }

  /// Whether the narrowing chips apply (Class A, Class none/profilePin, and TOTP never narrow).
  bool get supportsNarrowing => applicableNarrowingChoices.isNotEmpty;

  /// Phone stops offering Approve at `expiresAt - 10s` to prevent transit races (§5.4).
  bool canApproveAt(DateTime now) => now.isBefore(expiresAt.subtract(agentApproveCutoffMargin));

  bool isExpiredAt(DateTime now) => !now.isBefore(expiresAt);

  /// Plain-English risk banner with ZERO crypto or security-class jargon (§1.3 & §10.4).
  AgentRiskBanner get riskBanner {
    if (rawCdpRequested) {
      return const AgentRiskBanner(
        level: AgentRiskLevel.critical,
        headline: 'Full browser control requested',
        detail: 'This lets the agent inspect and control the browser directly after sign-in.',
      );
    }
    if (securityClass == SecurityClass.classC) {
      return AgentRiskBanner(
        level: AgentRiskLevel.elevated,
        headline: 'Shared with $verifiedTarget — program can read key',
        detail: 'This agent can run commands on your computer. The selected program can read this credential directly while it runs.',
      );
    }
    if (securityClass == SecurityClass.classA) {
      return const AgentRiskBanner(
        level: AgentRiskLevel.standard,
        headline: 'Key stays on this phone',
        detail: 'Only a single approval signature is returned for this action.',
      );
    }
    return AgentRiskBanner(
      level: sandboxVerified ? AgentRiskLevel.standard : AgentRiskLevel.elevated,
      headline: 'Used on $verifiedTarget — agent never sees key',
      detail: sandboxVerified
          ? 'The credential stays in the runner for the approved scope and is wiped when done.'
          : 'This local app is running outside a verified sandbox, though it still cannot read the raw key.',
    );
  }

  /// Plain-English action label (no raw protocol enum identifiers).
  String get actionLabel => switch (actionKind) {
    ActionKind.httpTask => 'API session',
    ActionKind.httpOnce => 'Single API call',
    ActionKind.profileRun => 'Run local command',
    ActionKind.browserSignIn => 'Browser sign-in',
    ActionKind.totpCode => 'One-time 2FA code',
    ActionKind.passkeyAssert => 'Passkey sign-in',
    ActionKind.browserCreateLogin => 'Create new website login',
    ActionKind.sshLogin => 'SSH sign-in',
    ActionKind.gitSign => 'Git commit signature',
    ActionKind.mtlsHandshake => 'Client certificate check',
    ActionKind.profilePin => 'Approve command profile change',
  };

  ExpiredApprovalRequest toExpired({required DateTime expiredAt}) => ExpiredApprovalRequest(
    requestId: requestId,
    agentName: agentName,
    verifiedTarget: verifiedTarget,
    actionLabel: actionLabel,
    expiredAt: expiredAt,
  );

  @override
  bool operator ==(Object other) =>
      other is PendingApprovalRequest &&
      requestId == other.requestId &&
      accountId == other.accountId &&
      runnerId == other.runnerId &&
      runnerLabel == other.runnerLabel &&
      agentId == other.agentId &&
      agentName == other.agentName &&
      grantHandle == other.grantHandle &&
      itemId == other.itemId &&
      verifiedTarget == other.verifiedTarget &&
      actionKind == other.actionKind &&
      securityClass == other.securityClass &&
      isFirstTime == other.isFirstTime &&
      sandboxVerified == other.sandboxVerified &&
      rawCdpRequested == other.rawCdpRequested &&
      wysiwysPresent == other.wysiwysPresent &&
      parentRequestId == other.parentRequestId &&
      hasTotpForBrowserLogin == other.hasTotpForBrowserLogin &&
      listEquals(summaryFields, other.summaryFields) &&
      agentReason == other.agentReason &&
      constantTimeEquals(actionDigest, other.actionDigest) &&
      constantTimeEquals(requestBodyHash, other.requestBodyHash) &&
      constantTimeEquals(oneTimeKx1PublicKey, other.oneTimeKx1PublicKey) &&
      requestedDurationSec == other.requestedDurationSec &&
      runnerApproverEpoch == other.runnerApproverEpoch &&
      createdAt == other.createdAt &&
      expiresAt == other.expiresAt;

  @override
  int get hashCode => Object.hash(requestId, runnerId, agentId, verifiedTarget, actionKind, securityClass, createdAt, expiresAt);
}

/// Summary of an approval request that timed out before being answered (shown in the 5-min strip).
@immutable
class ExpiredApprovalRequest {
  const ExpiredApprovalRequest({
    required this.requestId,
    required this.agentName,
    required this.verifiedTarget,
    required this.actionLabel,
    required this.expiredAt,
  });

  final String requestId;
  final String agentName;
  final String verifiedTarget;
  final String actionLabel;
  final DateTime expiredAt;

  @override
  bool operator ==(Object other) =>
      other is ExpiredApprovalRequest &&
      requestId == other.requestId &&
      agentName == other.agentName &&
      verifiedTarget == other.verifiedTarget &&
      actionLabel == other.actionLabel &&
      expiredAt == other.expiredAt;

  @override
  int get hashCode => Object.hash(requestId, agentName, verifiedTarget, actionLabel, expiredAt);
}

/// Immutable 5-minute ring buffer of recently expired approval requests so timed-out
/// prompts never silently vanish from the user's awareness.
@immutable
class RecentlyExpiredRing {
  RecentlyExpiredRing([List<ExpiredApprovalRequest> items = const [], this.maxEntries = 20]) : items = List.unmodifiable(items);

  final List<ExpiredApprovalRequest> items;
  final int maxEntries;

  /// Records [entry] and drops entries older than [agentRecentlyExpiredWindow] (5 minutes).
  RecentlyExpiredRing record(ExpiredApprovalRequest entry, DateTime now) {
    final pruned = prune(now).items.where((e) => e.requestId != entry.requestId).toList();
    pruned.insert(0, entry);
    if (pruned.length > maxEntries) {
      pruned.removeRange(maxEntries, pruned.length);
    }
    return RecentlyExpiredRing(pruned, maxEntries);
  }

  /// Drops entries whose [ExpiredApprovalRequest.expiredAt] is older than 5 minutes relative to [now].
  RecentlyExpiredRing prune(DateTime now) {
    final cutoff = now.subtract(agentRecentlyExpiredWindow);
    final kept = [
      for (final entry in items)
        if (!entry.expiredAt.isBefore(cutoff)) entry,
    ];
    return RecentlyExpiredRing(kept, maxEntries);
  }

  bool get isEmpty => items.isEmpty;
  bool get isNotEmpty => items.isNotEmpty;
  int get length => items.length;

  @override
  bool operator ==(Object other) => other is RecentlyExpiredRing && maxEntries == other.maxEntries && listEquals(items, other.items);

  @override
  int get hashCode => Object.hash(maxEntries, Object.hashAll(items));
}

/// An active session running on a paired runner after phone approval.
@immutable
class ActiveAgentSession {
  const ActiveAgentSession({
    required this.sessionId,
    required this.requestId,
    required this.runnerId,
    required this.runnerLabel,
    required this.agentId,
    required this.agentName,
    required this.grantHandle,
    required this.verifiedTarget,
    required this.securityClass,
    required this.startedAt,
    required this.expiresAt,
    this.callsMade = 0,
    this.writesMade = 0,
  });

  final String sessionId;
  final String requestId;
  final String runnerId;
  final String runnerLabel;
  final String agentId;
  final String agentName;
  final String grantHandle;
  final String verifiedTarget;
  final SecurityClass securityClass;
  final DateTime startedAt;
  final DateTime expiresAt;
  final int callsMade;
  final int writesMade;

  bool isActiveAt(DateTime now) => expiresAt.isAfter(now);

  @override
  bool operator ==(Object other) =>
      other is ActiveAgentSession &&
      sessionId == other.sessionId &&
      requestId == other.requestId &&
      runnerId == other.runnerId &&
      runnerLabel == other.runnerLabel &&
      agentId == other.agentId &&
      agentName == other.agentName &&
      grantHandle == other.grantHandle &&
      verifiedTarget == other.verifiedTarget &&
      securityClass == other.securityClass &&
      startedAt == other.startedAt &&
      expiresAt == other.expiresAt &&
      callsMade == other.callsMade &&
      writesMade == other.writesMade;

  @override
  int get hashCode => Object.hash(
    sessionId,
    requestId,
    runnerId,
    runnerLabel,
    agentId,
    agentName,
    grantHandle,
    verifiedTarget,
    securityClass,
    startedAt,
    expiresAt,
    callsMade,
    writesMade,
  );
}

/// Foreground 60-second single-use TOTP standby window opened right after approving
/// a `browser_sign_in` for an item with TOTP configured (§3.1).
@immutable
class TotpStandbySession {
  const TotpStandbySession({
    required this.parentRequestId,
    required this.runnerId,
    required this.agentId,
    required this.agentName,
    required this.signInHost,
    required this.itemId,
    required this.startedAt,
    required this.expiresAt,
    this.consumed = false,
    this.pendingTotpRequest,
  });

  final String parentRequestId;
  final String runnerId;
  final String agentId;
  final String agentName;
  final String signInHost;
  final String itemId;
  final DateTime startedAt;
  final DateTime expiresAt;
  final bool consumed;
  final PendingApprovalRequest? pendingTotpRequest;

  bool isExpiredAt(DateTime now) => !expiresAt.isAfter(now);

  bool isActiveAt(DateTime now) => !consumed && !isExpiredAt(now);

  /// Verifies strict full-scope binding for a child `0x05 totp_code` request (§3.1).
  bool matchesChildRequest(PendingApprovalRequest candidate, DateTime now) =>
      isActiveAt(now) &&
      candidate.actionKind == ActionKind.totpCode &&
      candidate.parentRequestId == parentRequestId &&
      candidate.runnerId == runnerId &&
      candidate.agentId == agentId &&
      candidate.itemId == itemId &&
      candidate.verifiedTarget.toLowerCase() == signInHost.toLowerCase();

  TotpStandbySession copyWith({bool? consumed, PendingApprovalRequest? pendingTotpRequest, bool clearPending = false}) =>
      TotpStandbySession(
        parentRequestId: parentRequestId,
        runnerId: runnerId,
        agentId: agentId,
        agentName: agentName,
        signInHost: signInHost,
        itemId: itemId,
        startedAt: startedAt,
        expiresAt: expiresAt,
        consumed: consumed ?? this.consumed,
        pendingTotpRequest: clearPending ? null : (pendingTotpRequest ?? this.pendingTotpRequest),
      );

  @override
  bool operator ==(Object other) =>
      other is TotpStandbySession &&
      parentRequestId == other.parentRequestId &&
      runnerId == other.runnerId &&
      agentId == other.agentId &&
      agentName == other.agentName &&
      signInHost == other.signInHost &&
      itemId == other.itemId &&
      startedAt == other.startedAt &&
      expiresAt == other.expiresAt &&
      consumed == other.consumed &&
      pendingTotpRequest == other.pendingTotpRequest;

  @override
  int get hashCode =>
      Object.hash(parentRequestId, runnerId, agentId, agentName, signInHost, itemId, startedAt, expiresAt, consumed, pendingTotpRequest);
}

/// Display entry for a verified hash-chained `AuditReceiptBody` (§7.5).
@immutable
class AgentAuditEntry {
  const AgentAuditEntry({required this.receiptId, required this.agentName, required this.runnerLabel, required this.receipt});

  final String receiptId;
  final String agentName;
  final String runnerLabel;
  final AuditReceiptBody receipt;

  DateTime get startedAt => DateTime.fromMillisecondsSinceEpoch(receipt.startedAt * 1000, isUtc: true);
  DateTime get endedAt => DateTime.fromMillisecondsSinceEpoch(receipt.endedAt * 1000, isUtc: true);

  String get outcomeLabel => switch (receipt.outcomeCode) {
    0x00 => 'Completed',
    0x01 => 'Denied',
    0x02 => 'Stopped',
    0x03 => 'Expired',
    0x04 => 'Budget limit',
    0x05 => 'Blocked leak',
    0x06 => 'Policy blocked',
    _ => 'Finished (${receipt.outcomeCode})',
  };

  @override
  bool operator ==(Object other) =>
      other is AgentAuditEntry &&
      receiptId == other.receiptId &&
      agentName == other.agentName &&
      runnerLabel == other.runnerLabel &&
      receipt == other.receipt;

  @override
  int get hashCode => Object.hash(receiptId, agentName, runnerLabel, receipt);
}

/// Top-level immutable UI state for the Klavidor Agent Access feature.
@immutable
class AgentAccessState {
  AgentAccessState({
    this.enabled = false,
    this.approverEpoch = 0,
    List<EnrolledPhone> enrolledPhones = const [],
    Set<String> revokedApproverIds = const {},
    List<PairedRunner> runners = const [],
    List<CapabilityGrant> grants = const [],
    List<PendingApprovalRequest> pendingRequests = const [],
    RecentlyExpiredRing? recentlyExpired,
    List<ActiveAgentSession> activeSessions = const [],
    List<AgentAuditEntry> auditHistory = const [],
    this.activeTotpStandby,
    this.clockDriftSec,
    this.lastError,
  }) : enrolledPhones = List.unmodifiable(enrolledPhones),
       revokedApproverIds = Set.unmodifiable(revokedApproverIds),
       runners = List.unmodifiable(runners),
       grants = List.unmodifiable(grants),
       pendingRequests = List.unmodifiable(pendingRequests),
       recentlyExpired = recentlyExpired ?? RecentlyExpiredRing(),
       activeSessions = List.unmodifiable(activeSessions),
       auditHistory = List.unmodifiable(auditHistory);

  final bool enabled;
  final int approverEpoch;
  final List<EnrolledPhone> enrolledPhones;
  final Set<String> revokedApproverIds;
  final List<PairedRunner> runners;
  final List<CapabilityGrant> grants;
  final List<PendingApprovalRequest> pendingRequests;
  final RecentlyExpiredRing recentlyExpired;
  final List<ActiveAgentSession> activeSessions;
  final List<AgentAuditEntry> auditHistory;
  final TotpStandbySession? activeTotpStandby;
  final int? clockDriftSec;
  final String? lastError;

  bool get hasClockDriftWarning => clockDriftSec != null && clockDriftSec!.abs() > 30;

  AgentAccessState copyWith({
    bool? enabled,
    int? approverEpoch,
    List<EnrolledPhone>? enrolledPhones,
    Set<String>? revokedApproverIds,
    List<PairedRunner>? runners,
    List<CapabilityGrant>? grants,
    List<PendingApprovalRequest>? pendingRequests,
    RecentlyExpiredRing? recentlyExpired,
    List<ActiveAgentSession>? activeSessions,
    List<AgentAuditEntry>? auditHistory,
    TotpStandbySession? activeTotpStandby,
    bool clearTotpStandby = false,
    int? clockDriftSec,
    bool clearClockDrift = false,
    String? lastError,
    bool clearError = false,
  }) => AgentAccessState(
    enabled: enabled ?? this.enabled,
    approverEpoch: approverEpoch ?? this.approverEpoch,
    enrolledPhones: enrolledPhones ?? this.enrolledPhones,
    revokedApproverIds: revokedApproverIds ?? this.revokedApproverIds,
    runners: runners ?? this.runners,
    grants: grants ?? this.grants,
    pendingRequests: pendingRequests ?? this.pendingRequests,
    recentlyExpired: recentlyExpired ?? this.recentlyExpired,
    activeSessions: activeSessions ?? this.activeSessions,
    auditHistory: auditHistory ?? this.auditHistory,
    activeTotpStandby: clearTotpStandby ? null : (activeTotpStandby ?? this.activeTotpStandby),
    clockDriftSec: clearClockDrift ? null : (clockDriftSec ?? this.clockDriftSec),
    lastError: clearError ? null : (lastError ?? this.lastError),
  );
}
