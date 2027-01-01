/// Unified Agent Access onboarding & management home screen (`docs/agent-access.md` v2).
///
/// Surfaces:
/// - Enable Agent Access onboarding
/// - Pending approvals entry + recently expired awareness
/// - Active sessions + red "Stop all" emergency kill switch (`lease_sig`)
/// - Paired runners (lease health, refresh, biometric revoke with confirmation, Pair Runner)
/// - Named agents with biometric Unpause and 1-tap capability presets (with agent + vault-item selection)
/// - Enrolled phones (`ApproverSet` hash chain + Enroll Backup Phone + guarded removal)
/// - Verified Audit History viewer
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:klavidor_core/crypto/account/agent1.dart';
import 'package:klavidor_core/crypto/account/encoding.dart' show wipe;
import 'package:material_ui/material_ui.dart';

import '../../app/shell_page.dart';
import '../../core/providers.dart' show clockProvider;
import '../../core/toasts.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import 'agent_approval_screen.dart';
import 'agent_approver_service.dart';
import 'agent_models.dart';
import 'agent_totp_standby_sheet.dart';

const agentAccessHomePath = '/settings/agents';
const agentAccessPairPath = '/settings/agents/pair';
const agentAccessEnrollPhonePath = '/settings/agents/enroll-phone';

class AgentHomeScreen extends ConsumerStatefulWidget {
  const AgentHomeScreen({super.key});

  static const stopAllButtonKey = ValueKey('agent-stop-all-button');
  static const enableButtonKey = ValueKey('agent-enable-button');

  @override
  ConsumerState<AgentHomeScreen> createState() => _AgentHomeScreenState();
}

class _AgentHomeScreenState extends ConsumerState<AgentHomeScreen> {
  bool _busy = false;
  String? _error;
  String? _selectedPresetAgentId;

  Future<void> _enable() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await ref.read(agentAccessControllerProvider.notifier).enableAgentAccess(deviceLabel: 'This phone');
      if (mounted) {
        ref.read(toastsProvider.notifier).show('Agent Access enabled on this phone.', severity: ToastSeverity.success);
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _stopAll() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await ref.read(agentAccessControllerProvider.notifier).stopAll();
      if (mounted) {
        ref.read(toastsProvider.notifier).show('Stop signal sent to all paired runners.', severity: ToastSeverity.info);
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _unpause(String runnerId, String agentId) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await ref.read(agentAccessControllerProvider.notifier).unpauseAgent(runnerId: runnerId, agentId: agentId);
      if (mounted) {
        ref.read(toastsProvider.notifier).show('Agent unpaused.', severity: ToastSeverity.success);
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _refreshLeases() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final count = await ref.read(agentAccessControllerProvider.notifier).refreshStaleLeases();
      if (mounted) {
        ref
            .read(toastsProvider.notifier)
            .show(count > 0 ? 'Refreshed $count runner lease(s).' : 'All runner leases are healthy.', severity: ToastSeverity.info);
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _confirmAndRevokeRunner(PairedRunner runner) async {
    if (_busy) return;
    final confirmed = await showConfirmDialog(
      context,
      icon: const Icon(Icons.computer_outlined),
      title: 'Revoke ${runner.label}?',
      body: const Text(
        'This immediately stops active sessions on this computer and permanently blocks it from reconnecting. You can pair it again later.',
      ),
      confirmLabel: 'Revoke runner',
      cancelLabel: 'Cancel',
    );
    if (!confirmed || !mounted) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await ref.read(agentAccessControllerProvider.notifier).revokeRunner(runner.runnerId);
      if (mounted) {
        ref.read(toastsProvider.notifier).show('Revoked ${runner.label}.', severity: ToastSeverity.info);
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _confirmAndRevokePhone(EnrolledPhone phone) async {
    if (_busy) return;
    final confirmed = await showConfirmDialog(
      context,
      icon: const Icon(Icons.smartphone_rounded),
      title: 'Remove ${phone.deviceLabel}?',
      body: const Text('This permanently removes this phone as an approver and updates every paired runner.'),
      confirmLabel: 'Remove phone',
      cancelLabel: 'Cancel',
    );
    if (!confirmed || !mounted) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await ref.read(agentAccessControllerProvider.notifier).revokeEnrolledPhone(phone.approverId);
      if (mounted) {
        ref.read(toastsProvider.notifier).show('Removed ${phone.deviceLabel}.', severity: ToastSeverity.info);
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<String?> _pickVaultItemForPreset(AgentCapabilityPreset preset) async {
    final vault = ref.read(vaultControllerProvider);
    final candidates = <({String id, String title, String subtitle})>[
      for (final login in vault.logins) (id: login.id, title: login.name, subtitle: login.username ?? 'Login'),
      for (final note in vault.notes) (id: note.id, title: note.title, subtitle: 'Secure note'),
    ];
    if (candidates.isEmpty) {
      setState(() => _error = 'Add a login or secure note to your vault before assigning ${preset.name}.');
      return null;
    }
    return showAppDialog<String>(
      context,
      builder: (dialogContext) => AppDialog(
        semanticLabel: 'Choose vault item for ${preset.name}',
        heading: DialogHeading(icon: const Icon(Icons.key_rounded), title: 'Pick credential for ${preset.name}'),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 320),
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                for (final (i, item) in candidates.indexed)
                  GroupRow(
                    first: i == 0,
                    primary: item.title,
                    secondary: item.subtitle,
                    onTap: () => Navigator.of(dialogContext).pop(item.id),
                  ),
              ],
            ),
          ),
        ),
        actions: [TextButton(onPressed: () => Navigator.of(dialogContext).pop(), child: const Text('Cancel'))],
      ),
    );
  }

  Future<void> _assignPreset(AgentCapabilityPreset preset, AgentIdentityModel agent) async {
    if (_busy) return;
    final itemId = await _pickVaultItemForPreset(preset);
    if (itemId == null || !mounted) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await ref.read(agentAccessControllerProvider.notifier).assignPreset(preset: preset, agentId: agent.agentId, vaultItemId: itemId);
      if (mounted) {
        ref.read(toastsProvider.notifier).show('Assigned ${preset.name} to ${agent.label}.', severity: ToastSeverity.success);
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _openApproval(PendingApprovalRequest request) async {
    final controller = ref.read(agentAccessControllerProvider.notifier);
    final service = ref.read(agentApproverServiceProvider);
    final resolver = ref.read(agentSecretResolverProvider);
    final state = ref.read(agentAccessControllerProvider);
    // The grant as the screen shows it: the release is signed with its duration and scope, not with a later one's
    final shown = state.grants.where((g) => g.handle == request.grantHandle && g.allowedAgentIds.contains(request.agentId)).firstOrNull;
    final shownScope = shown?.toBaseScopeJson() ?? const <String, Object?>{};
    final shownMaxDurationSec = shown?.maxDurationSec ?? 3600;
    await Navigator.of(context).push<void>(
      MaterialPageRoute<void>(
        builder: (routeContext) => AgentApprovalScreen(
          request: request,
          recentlyExpired: state.recentlyExpired.items,
          clock: ref.read(clockProvider),
          grantMaxDurationSec: shownMaxDurationSec,
          baseScope: shownScope,
          onBack: () => Navigator.of(routeContext).pop(),
          onApprove: (narrowing) async {
            final approverSet = controller.currentApproverSet;
            if (approverSet == null || !service.isUnlocked) {
              throw StateError('Agent Access must be unlocked on an enrolled phone to approve requests.');
            }
            final liveState = ref.read(agentAccessControllerProvider);
            final grant = liveState.grants
                .where((g) => g.handle == request.grantHandle && g.allowedAgentIds.contains(request.agentId))
                .firstOrNull;
            if (grant == null && request.actionKind != ActionKind.profilePin && request.actionKind != ActionKind.browserCreateLogin) {
              throw UnauthorizedAgentRequestException('No active grant matches ${request.grantHandle}');
            }
            final payload = await resolver.resolvePayload(request: request, grant: grant, now: ref.read(clockProvider)().toUtc());
            final SealedReleaseResult sealed;
            try {
              sealed = await service.sealRelease(
                request: request,
                decision: Decision.approve,
                currentApprovers: approverSet,
                narrowing: narrowing,
                payloadBytes: payload,
                baseScope: shownScope,
                grantMaxDurationSec: shownMaxDurationSec,
                wipeOnLock: grant?.wipeOnLock ?? true,
                grantRawCdp: (grant?.allowRawCdp ?? false) && request.rawCdpRequested,
                uploadToServer: service.api != null,
              );
            } finally {
              wipe(payload);
            }
            final standby = sealed.armedTotpStandby;
            final sessionExpiry = sealed.releaseBody.expiresAt > 0
                ? DateTime.fromMillisecondsSinceEpoch(sealed.releaseBody.expiresAt * 1000, isUtc: true)
                : null;
            controller.recordDecision(
              request: request,
              decision: Decision.approve,
              armedTotpStandby: standby,
              sessionExpiresAt: sessionExpiry,
            );
            if (!routeContext.mounted) {
              if (standby != null) await service.endTotpStandby();
              return;
            }
            Navigator.of(routeContext).pop();
            if (standby != null && mounted) {
              final incomingNotifier = ValueNotifier<PendingApprovalRequest?>(
                ref.read(agentAccessControllerProvider).activeTotpStandby?.pendingTotpRequest,
              );
              final sub = ref.listenManual<PendingApprovalRequest?>(
                agentAccessControllerProvider.select((s) => s.activeTotpStandby?.pendingTotpRequest),
                (_, next) => incomingNotifier.value = next,
              );
              try {
                await showAgentTotpStandbySheet(
                  context,
                  session: standby,
                  incomingTotpRequest: incomingNotifier,
                  clock: ref.read(clockProvider),
                  onApproveTotp: (totpReq) async {
                    final totpPayload = await resolver.resolvePayload(
                      request: totpReq,
                      grant: grant,
                      now: ref.read(clockProvider)().toUtc(),
                    );
                    try {
                      await service.sealRelease(
                        request: totpReq,
                        decision: Decision.approve,
                        currentApprovers: approverSet,
                        payloadBytes: totpPayload,
                        uploadToServer: service.api != null,
                      );
                    } finally {
                      wipe(totpPayload);
                    }
                    controller.recordDecision(request: totpReq, decision: Decision.approve);
                  },
                  onDenyTotp: (totpReq) async {
                    await service.sealRelease(
                      request: totpReq,
                      decision: Decision.deny,
                      currentApprovers: approverSet,
                      uploadToServer: service.api != null,
                    );
                    controller.recordDecision(request: totpReq, decision: Decision.deny);
                  },
                  onStandbyEnded: () => unawaited(service.endTotpStandby()),
                );
              } finally {
                sub.close();
                incomingNotifier.dispose();
                await service.endTotpStandby();
              }
            }
          },
          onDeny: () async {
            final approverSet = controller.currentApproverSet;
            if (approverSet == null || !service.isUnlocked) {
              throw StateError('Agent Access must be unlocked to deny requests.');
            }
            await service.sealRelease(
              request: request,
              decision: Decision.deny,
              currentApprovers: approverSet,
              uploadToServer: service.api != null,
            );
            controller.recordDecision(request: request, decision: Decision.deny);
            if (routeContext.mounted) Navigator.of(routeContext).pop();
          },
          onDenyAndPause10m: () async {
            final approverSet = controller.currentApproverSet;
            if (approverSet == null || !service.isUnlocked) {
              throw StateError('Agent Access must be unlocked to deny and pause agents.');
            }
            await service.sealRelease(
              request: request,
              decision: Decision.denyAndPause10m,
              currentApprovers: approverSet,
              uploadToServer: service.api != null,
            );
            controller.recordDecision(request: request, decision: Decision.denyAndPause10m);
            if (routeContext.mounted) Navigator.of(routeContext).pop();
          },
        ),
      ),
    );
  }

  String _leaseSummary(PairedRunner runner, DateTime now) {
    if (runner.revoked) return 'Revoked';
    final left = runner.leaseRemaining(now);
    if (left <= Duration.zero) return 'Contact lease expired — refresh needed';
    if (left.inDays >= 1) return 'Lease valid for ${left.inDays}d';
    return 'Lease expires in ${left.inHours.clamp(1, 24)}h';
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final b = context.bmc;
    final state = ref.watch(agentAccessControllerProvider);
    final now = ref.watch(clockProvider)().toUtc();
    final activeRunners = [
      for (final r in state.runners)
        if (!r.revoked) r,
    ];
    final allAgents = [for (final r in activeRunners) ...r.agents];
    final selectedAgent = allAgents.where((a) => a.agentId == _selectedPresetAgentId).firstOrNull ?? allAgents.firstOrNull;
    final visibleHistory = state.auditHistory.take(50).toList();

    return Scaffold(
      backgroundColor: p.background,
      body: ShellPage(
        children: [
          ScreenHeader(title: 'Agent Access', backLabel: 'Back', onBack: () => context.go('/settings')),
          const SizedBox(height: 16),
          if (_error != null) ...[AppAlert(severity: AlertSeverity.error, child: Text(_error!)), const SizedBox(height: 12)],
          if (state.hasClockDriftWarning) ...[
            AppAlert(
              severity: AlertSeverity.warning,
              child: Text('Phone clock differs from server by ${state.clockDriftSec}s. Check automatic time settings.'),
            ),
            const SizedBox(height: 12),
          ],

          if (!state.enabled) ...[
            EmptyState(
              icon: const Icon(Icons.smart_toy_outlined),
              title: 'Approve AI tools from this phone',
              body: 'Let local coding assistants and workflows use selected credentials only when you approve with biometrics. Your vault keys never leave your enrolled phones.',
              action: FilledButton.icon(
                key: AgentHomeScreen.enableButtonKey,
                style: largeButtonStyle,
                onPressed: _busy ? null : () => unawaited(_enable()),
                icon: _busy ? const Spinner(size: 18) : const Icon(Icons.fingerprint_rounded),
                label: const Text('Enable Agent Access'),
              ),
            ),
          ] else ...[
            // ── Pending Requests Banner ──
            if (state.pendingRequests.isNotEmpty) ...[
              Group(
                label: 'Waiting for approval',
                children: [
                  for (final (i, req) in state.pendingRequests.indexed)
                    GroupRow(
                      first: i == 0,
                      accent: true,
                      icon: const Icon(Icons.notifications_active_outlined),
                      primary: req.agentName,
                      secondary: '${req.actionLabel} • ${req.verifiedTarget}',
                      tag: req.isFirstTime ? const StatusTag(label: 'First time', tone: StatusTone.warning) : null,
                      onTap: () => unawaited(_openApproval(req)),
                    ),
                ],
              ),
              const SizedBox(height: 12),
            ],

            // ── Active Sessions + Red "Stop all" Emergency Kill Switch ──
            Group(
              label: 'Active sessions',
              children: [
                if (state.activeSessions.isEmpty)
                  const GroupRow(
                    first: true,
                    muted: true,
                    icon: Icon(Icons.check_circle_outline_rounded),
                    primary: 'No active agent sessions',
                    secondary: 'Credentials are wiped automatically when tasks finish or time out.',
                  )
                else
                  for (final (i, session) in state.activeSessions.indexed)
                    GroupRow(
                      first: i == 0,
                      icon: const Icon(Icons.bolt_rounded),
                      primary: '${session.agentName} → ${session.verifiedTarget}',
                      secondary: '${session.runnerLabel} • ${session.callsMade} calls, ${session.writesMade} writes',
                      tag: StatusTag(label: '${session.expiresAt.difference(now).inMinutes.clamp(1, 60)}m left', tone: StatusTone.accent),
                    ),
              ],
            ),
            const SizedBox(height: 10),
            FilledButton.icon(
              key: AgentHomeScreen.stopAllButtonKey,
              style: filledButtonColors(background: p.error, foreground: p.onError).merge(largeButtonStyle),
              onPressed: _busy || activeRunners.isEmpty ? null : () => unawaited(_stopAll()),
              icon: const Icon(Icons.stop_circle_outlined),
              label: const Text('Stop all'),
            ),

            // ── Paired Runners ──
            Group(
              label: 'Paired runners',
              children: [
                if (activeRunners.isEmpty)
                  GroupRow(
                    first: true,
                    icon: const Icon(Icons.computer_outlined),
                    primary: 'Pair your first computer',
                    secondary: 'Run klavidor-agent pair on your workstation to connect.',
                    onTap: () => context.go(agentAccessPairPath),
                  )
                else ...[
                  for (final (i, runner) in activeRunners.indexed)
                    GroupRow(
                      first: i == 0,
                      icon: const Icon(Icons.computer_outlined),
                      warning: runner.needsLeaseRefresh(now),
                      primary: runner.label,
                      secondary: '${runner.hostname} (${runner.osSummary}) • ${_leaseSummary(runner, now)}',
                      tag: runner.isLeaseExpired(now)
                          ? const StatusTag(label: 'Expired', tone: StatusTone.danger)
                          : runner.needsLeaseRefresh(now)
                          ? const StatusTag(label: 'Refresh', tone: StatusTone.warning)
                          : null,
                      action: IconButton(
                        tooltip: 'Revoke runner',
                        icon: Icon(Icons.delete_outline_rounded, color: p.error),
                        onPressed: _busy ? null : () => unawaited(_confirmAndRevokeRunner(runner)),
                      ),
                    ),
                  GroupRow(
                    icon: const Icon(Icons.add_link_rounded),
                    primary: 'Pair another runner',
                    secondary: 'QR code or 7-word phrase',
                    onTap: () => context.go(agentAccessPairPath),
                  ),
                  GroupRow(
                    icon: const Icon(Icons.refresh_rounded),
                    primary: 'Refresh contact leases',
                    secondary: 'Extends 7-day phone check-in without biometrics',
                    onTap: _busy ? null : () => unawaited(_refreshLeases()),
                  ),
                ],
              ],
            ),

            // ── Agents & 1-Tap Capability Presets ──
            if (allAgents.isNotEmpty) ...[
              Group(
                label: 'Agents',
                children: [
                  for (final (i, agent) in allAgents.indexed)
                    GroupRow(
                      first: i == 0,
                      icon: const Icon(Icons.smart_toy_outlined),
                      warning: agent.isPausedAt(now),
                      primary: agent.label,
                      secondary: '@${agent.slug} • ${agent.assignedGrantIds.length} grant(s)',
                      tag: agent.isPausedAt(now) ? const StatusTag(label: 'Paused', tone: StatusTone.warning) : null,
                      action: agent.isPausedAt(now)
                          ? TextButton.icon(
                              key: ValueKey('agent-unpause-${agent.agentId}'),
                              onPressed: _busy ? null : () => unawaited(_unpause(agent.runnerId, agent.agentId)),
                              icon: const Icon(Icons.fingerprint_rounded, size: 18),
                              label: const Text('Unpause'),
                            )
                          : null,
                    ),
                ],
              ),
              if (allAgents.length > 1) ...[
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    for (final agent in allAgents)
                      ChoiceChip(
                        label: Text(agent.label),
                        selected: selectedAgent?.agentId == agent.agentId,
                        onSelected: (_) => setState(() => _selectedPresetAgentId = agent.agentId),
                      ),
                  ],
                ),
              ],
              if (selectedAgent != null)
                Group(
                  label: '1-tap presets for ${selectedAgent.label}',
                  children: [
                    for (final (i, preset) in kAgentCapabilityPresets.indexed)
                      GroupRow(
                        first: i == 0,
                        icon: const Icon(Icons.auto_awesome_outlined),
                        primary: preset.name,
                        secondary: preset.description,
                        tag: AccentTag(label: preset.hosts.first),
                        onTap: _busy ? null : () => unawaited(_assignPreset(preset, selectedAgent)),
                      ),
                  ],
                ),
            ],

            // ── Enrolled Phones (`ApproverSet`) ──
            Group(
              label: 'Enrolled phones (Epoch ${state.approverEpoch})',
              children: [
                for (final (i, phone) in state.enrolledPhones.indexed)
                  GroupRow(
                    first: i == 0,
                    icon: const Icon(Icons.smartphone_rounded),
                    accent: phone.isThisPhone,
                    primary: phone.deviceLabel,
                    secondary: phone.isThisPhone ? 'This phone' : 'Backup approver',
                    tag: phone.isThisPhone ? const AccentTag(label: 'Active') : null,
                    action: !phone.isThisPhone && state.enrolledPhones.length > 1
                        ? IconButton(
                            tooltip: 'Remove phone',
                            icon: Icon(Icons.person_remove_outlined, color: p.error),
                            onPressed: _busy ? null : () => unawaited(_confirmAndRevokePhone(phone)),
                          )
                        : null,
                  ),
                GroupRow(
                  first: state.enrolledPhones.isEmpty,
                  icon: const Icon(Icons.phonelink_setup_rounded),
                  primary: 'Enroll backup phone',
                  secondary: 'Phone-to-phone QR verification (max 8 phones)',
                  onTap: () => context.go(agentAccessEnrollPhonePath),
                ),
              ],
            ),

            // ── Audit History Viewer (bounded) ──
            Group(
              label: state.auditHistory.length > visibleHistory.length
                  ? 'Audit history (latest ${visibleHistory.length} of ${state.auditHistory.length})'
                  : 'Audit history',
              children: [
                if (visibleHistory.isEmpty)
                  const GroupRow(
                    first: true,
                    muted: true,
                    icon: Icon(Icons.receipt_long_outlined),
                    primary: 'No completed agent runs yet',
                    secondary: 'Signed receipts from paired runners will appear here.',
                  )
                else
                  for (final (i, entry) in visibleHistory.indexed)
                    GroupRow(
                      first: i == 0,
                      icon: const Icon(Icons.receipt_long_outlined),
                      primary: '${entry.agentName} → ${entry.receipt.verifiedTarget}',
                      secondary: '${entry.runnerLabel} • ${entry.receipt.callsMade} calls, ${entry.receipt.writesMade} writes',
                      tag: StatusTag(
                        label: entry.outcomeLabel,
                        tone: entry.receipt.outcomeCode == 0x00
                            ? StatusTone.accent
                            : entry.receipt.outcomeCode == 0x05
                            ? StatusTone.danger
                            : StatusTone.warning,
                      ),
                    ),
              ],
            ),
            const SizedBox(height: 16),
            Text(
              'Approvals and policy changes require biometric hardware confirmation on an enrolled phone.',
              textAlign: TextAlign.center,
              style: AppType.caption.copyWith(color: b.faint),
            ),
          ],
        ],
      ),
    );
  }
}
