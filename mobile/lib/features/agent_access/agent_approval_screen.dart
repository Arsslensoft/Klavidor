/// Anti-fatigue Agent Access approval screen (`docs/agent-access.md` §10.4).
///
/// Key UX safety invariants:
/// - Plain-English risk banner (ZERO crypto/security-class jargon)
/// - "First time" badge whenever an agent has never targeted this host before
/// - Runner-verified `SummaryField` card visually distinct from untrusted `"Agent says (untrusted)"`
/// - 3-chip "Approve & narrow" selector (`This call only`, `Read-only`, `15 min`), filtered to applicable chips
/// - Mandatory 2-second deliberate-read guard locking Approve on Class C & raw CDP requests,
///   isolated via `ValueNotifier` and paused whenever the app leaves the foreground (`resumed`)
/// - Approve (biometric), Deny, and Deny & pause 10m actions
/// - "Recently expired" strip (last 5 minutes) so timed-out requests never silently vanish
library;

import 'dart:async';

import 'package:klavidor_core/crypto/account/agent1.dart';
import 'package:material_ui/material_ui.dart';

import '../../app/shell_page.dart';
import '../../ui/ui.dart';
import 'agent_approver_service.dart' show agentFriendlyError;
import 'agent_models.dart';

/// Anti-fatigue approval screen for a single decrypted [PendingApprovalRequest].
class AgentApprovalScreen extends StatefulWidget {
  const AgentApprovalScreen({
    super.key,
    required this.request,
    this.recentlyExpired = const [],
    required this.onApprove,
    required this.onDeny,
    required this.onDenyAndPause10m,
    this.onBack,
    this.clock,
    this.deliberateReadDuration = agentDeliberateReadDuration,
    this.grantMaxDurationSec = 3600,
    this.baseScope = const {},
  });

  final PendingApprovalRequest request;
  final List<ExpiredApprovalRequest> recentlyExpired;
  final Future<void> Function(ApprovalNarrowingSelection narrowing) onApprove;
  final Future<void> Function() onDeny;
  final Future<void> Function() onDenyAndPause10m;
  final VoidCallback? onBack;
  final DateTime Function()? clock;
  final Duration deliberateReadDuration;

  /// The matching grant's longest duration and its scope: what the release is signed with, to show the same.
  final int grantMaxDurationSec;
  final Map<String, Object?> baseScope;

  static const firstTimeBadgeKey = ValueKey('agent-first-time-badge');
  static const riskBannerKey = ValueKey('agent-risk-banner');
  static const verifiedSummaryCardKey = ValueKey('agent-verified-summary-card');
  static const untrustedReasonBoxKey = ValueKey('agent-untrusted-reason-box');
  static const approveButtonKey = ValueKey('agent-approve-button');
  static const denyButtonKey = ValueKey('agent-deny-button');
  static const denyPauseButtonKey = ValueKey('agent-deny-pause-button');
  static const recentlyExpiredStripKey = ValueKey('agent-recently-expired-strip');

  @override
  State<AgentApprovalScreen> createState() => _AgentApprovalScreenState();
}

class _AgentApprovalScreenState extends State<AgentApprovalScreen> {
  late final AppLifecycleListener _lifecycle;
  final ValueNotifier<int> _guardSecondsNotifier = ValueNotifier<int>(0);
  ApprovalNarrowingSelection _narrowing = ApprovalNarrowingSelection.empty;
  Timer? _guardTimer;
  Timer? _expiryTimer;
  int _guardRemainingMs = 0;
  bool _isResumed = true;
  bool _busy = false;
  String? _error;

  DateTime _now() => (widget.clock ?? DateTime.now)().toUtc();

  @override
  void initState() {
    super.initState();
    _lifecycle = AppLifecycleListener(
      onResume: () => _isResumed = true,
      onInactive: () => _isResumed = false,
      onHide: () => _isResumed = false,
      onPause: () => _isResumed = false,
    );
    _startDeliberateReadGuard();
    _startExpiryTimer();
  }

  @override
  void didUpdateWidget(AgentApprovalScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.request.requestId != widget.request.requestId) {
      _narrowing = ApprovalNarrowingSelection.empty;
      _error = null;
      _startDeliberateReadGuard();
      _startExpiryTimer();
    }
  }

  void _startExpiryTimer() {
    _expiryTimer?.cancel();
    if (widget.request.isExpiredAt(_now())) return;
    _expiryTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (!mounted) {
        timer.cancel();
        return;
      }
      if (widget.request.isExpiredAt(_now())) {
        timer.cancel();
      }
      setState(() {});
    });
  }

  void _startDeliberateReadGuard() {
    _guardTimer?.cancel();
    if (!widget.request.requiresDeliberateReadGuard || widget.deliberateReadDuration <= Duration.zero) {
      _guardRemainingMs = 0;
      _guardSecondsNotifier.value = 0;
      return;
    }
    _guardRemainingMs = widget.deliberateReadDuration.inMilliseconds;
    _guardSecondsNotifier.value = (_guardRemainingMs / 1000).ceil();
    const stepMs = 100;
    _guardTimer = Timer.periodic(const Duration(milliseconds: stepMs), (timer) {
      if (!mounted) {
        timer.cancel();
        return;
      }
      // Deliberate-read guard only counts time while the prompt is actively visible in foreground.
      if (!_isResumed) return;
      final next = _guardRemainingMs - stepMs;
      if (next <= 0) {
        timer.cancel();
        _guardRemainingMs = 0;
        _guardSecondsNotifier.value = 0;
      } else {
        _guardRemainingMs = next;
        final nextSec = (_guardRemainingMs / 1000).ceil();
        if (nextSec != _guardSecondsNotifier.value) {
          _guardSecondsNotifier.value = nextSec;
        }
      }
    });
  }

  Future<void> _runAction(Future<void> Function() action) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await action();
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  void dispose() {
    _guardTimer?.cancel();
    _expiryTimer?.cancel();
    _lifecycle.dispose();
    _guardSecondsNotifier.dispose();
    super.dispose();
  }

  String _formatDuration(int seconds) {
    if (seconds <= 0) return 'This call only';
    if (seconds < 60) return '${seconds}s';
    final mins = seconds ~/ 60;
    return mins == 1 ? '1 minute' : '$mins minutes';
  }

  String _formatTimeAgo(DateTime when, DateTime now) {
    final diff = now.difference(when);
    if (diff.inSeconds < 60) return 'Just expired';
    final mins = diff.inMinutes;
    return '${mins}m ago';
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final b = context.bmc;
    final req = widget.request;
    final now = _now();
    final banner = req.riskBanner;
    final secondsUntilExpiry = req.expiresAt.difference(now).inSeconds.clamp(0, 99999);
    final applicableChoices = req.applicableNarrowingChoices;
    final terms = _narrowing.terms(
      securityClass: req.securityClass,
      requestedDurationSec: req.requestedDurationSec,
      grantMaxDurationSec: widget.grantMaxDurationSec,
      baseScope: widget.baseScope,
    );

    final recentCutoff = now.subtract(agentRecentlyExpiredWindow);
    final visibleExpired = [
      for (final item in widget.recentlyExpired)
        if (!item.expiredAt.isBefore(recentCutoff)) item,
    ];

    final alertSeverity = switch (banner.level) {
      AgentRiskLevel.critical => AlertSeverity.error,
      AgentRiskLevel.elevated => AlertSeverity.warning,
      AgentRiskLevel.standard => AlertSeverity.info,
    };

    return Scaffold(
      backgroundColor: p.background,
      body: StatusBarScrim(
        child: SingleChildScrollView(
          padding: ShellPage.padding(context),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (widget.onBack != null) ScreenHeader(title: 'Approve Request', backLabel: 'Back', onBack: widget.onBack!),
              const SizedBox(height: 16),

              // ── Header: Agent name, verified target host, "First time" badge ──
              GroupCard(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Container(
                            width: 42,
                            height: 42,
                            decoration: BoxDecoration(color: b.accentSoft, borderRadius: BorderRadius.circular(12)),
                            child: Icon(Icons.smart_toy_outlined, color: b.accentText),
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Wrap(
                                  spacing: 8,
                                  runSpacing: 6,
                                  crossAxisAlignment: WrapCrossAlignment.center,
                                  children: [
                                    Text(req.agentName, style: AppType.h4.copyWith(color: p.text)),
                                    if (req.isFirstTime)
                                      const StatusTag(
                                        key: AgentApprovalScreen.firstTimeBadgeKey,
                                        label: 'First time',
                                        tone: StatusTone.warning,
                                      ),
                                    if (!req.sandboxVerified) const StatusTag(label: 'Unsandboxed', tone: StatusTone.warning),
                                  ],
                                ),
                                const SizedBox(height: 4),
                                Row(
                                  children: [
                                    Icon(Icons.verified_outlined, size: 15, color: b.accentText),
                                    const SizedBox(width: 5),
                                    Expanded(
                                      child: Text(
                                        req.verifiedTarget,
                                        style: AppType.mono(fontSize: 13.5, fontWeight: FontWeight.w600, color: p.text),
                                        overflow: TextOverflow.ellipsis,
                                      ),
                                    ),
                                  ],
                                ),
                                const SizedBox(height: 2),
                                Text(
                                  '${req.actionLabel} • ${req.runnerLabel} • ${secondsUntilExpiry > 0 ? 'Expires in ${secondsUntilExpiry}s' : 'Expired'}',
                                  style: AppType.caption.copyWith(color: p.textSecondary),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 12),

              // ── Plain-English Risk Banner (NO crypto/class jargon) ──
              AppAlert(
                key: AgentApprovalScreen.riskBannerKey,
                severity: alertSeverity,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(banner.headline, style: AppType.subtitle2),
                    const SizedBox(height: 2),
                    Text(banner.detail, style: AppType.body2),
                  ],
                ),
              ),

              if (req.actionKind == ActionKind.browserSignIn && req.hasTotpForBrowserLogin) ...[
                const SizedBox(height: 10),
                const AppAlert(
                  severity: AlertSeverity.info,
                  child: Text('Includes 1 one-time 2FA code if requested (seed stays on phone).'),
                ),
              ],

              const SizedBox(height: 14),

              // ── Runner-Verified SummaryField Card ──
              Container(
                key: AgentApprovalScreen.verifiedSummaryCardKey,
                decoration: BoxDecoration(
                  color: p.paper,
                  borderRadius: BorderRadius.circular(20),
                  border: Border.all(color: b.accentLine),
                ),
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(Icons.verified_user_outlined, size: 18, color: b.accentText),
                        const SizedBox(width: 8),
                        Text('Verified details', style: AppType.subtitle2.copyWith(color: b.accentText)),
                      ],
                    ),
                    const SizedBox(height: 10),
                    _SummaryRow(label: 'Target', value: req.verifiedTarget, mono: true),
                    _SummaryRow(label: 'Grant', value: req.grantHandle, mono: true),
                    _SummaryRow(label: 'Duration', value: _formatDuration(terms.durationSec)),
                    if (terms.maxCalls case final calls?) _SummaryRow(label: 'Calls', value: '$calls'),
                    for (final field in req.summaryFields) _SummaryRow(label: field.key, value: field.value),
                  ],
                ),
              ),
              const SizedBox(height: 12),

              // ── Visually Distinct Untrusted Quote Box ──
              ClipRRect(
                key: AgentApprovalScreen.untrustedReasonBoxKey,
                borderRadius: BorderRadius.circular(14),
                child: DecoratedBox(
                  decoration: BoxDecoration(
                    color: b.sunken,
                    border: Border(
                      left: BorderSide(color: b.faint, width: 3),
                      top: BorderSide(color: p.divider),
                      right: BorderSide(color: p.divider),
                      bottom: BorderSide(color: p.divider),
                    ),
                  ),
                  child: Padding(
                    padding: const EdgeInsets.fromLTRB(14, 10, 14, 12),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('Agent says (untrusted)', style: AppType.overline.copyWith(color: b.faint)),
                        const SizedBox(height: 4),
                        Text(
                          req.agentReason.trim().isEmpty ? 'No reason provided.' : '“${req.agentReason.trim()}”',
                          style: AppType.body2.copyWith(color: p.textSecondary, fontStyle: FontStyle.italic),
                        ),
                      ],
                    ),
                  ),
                ),
              ),

              // ── 3-Chip "Approve & narrow" Selector (only applicable chips enabled) ──
              if (req.supportsNarrowing) ...[
                const SizedBox(height: 16),
                Text('APPROVE & NARROW', style: AppType.overline.copyWith(color: b.faint)),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    for (final choice in ApprovalNarrowingChoice.values)
                      FilterChip(
                        key: ValueKey('agent-narrow-${choice.name}'),
                        selected: _narrowing.choices.contains(choice),
                        label: Text(choice.label),
                        onSelected: _busy || !applicableChoices.contains(choice)
                            ? null
                            : (_) => setState(() => _narrowing = _narrowing.toggle(choice)),
                      ),
                  ],
                ),
              ],

              if (_error != null) ...[const SizedBox(height: 12), AppAlert(severity: AlertSeverity.error, child: Text(_error!))],

              const SizedBox(height: 18),

              // ── Action Buttons: Approve (isolated 2s guard ValueListenableBuilder), Deny, Deny & pause 10m ──
              ValueListenableBuilder<int>(
                valueListenable: _guardSecondsNotifier,
                builder: (context, guardSeconds, _) {
                  final guardActive = guardSeconds > 0;
                  final canApproveNow = !_busy && !guardActive && req.canApproveAt(now);
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      FilledButton.icon(
                        key: AgentApprovalScreen.approveButtonKey,
                        style: largeButtonStyle,
                        onPressed: canApproveNow ? () => unawaited(_runAction(() => widget.onApprove(_narrowing))) : null,
                        icon: _busy ? const Spinner(size: 18) : const Icon(Icons.fingerprint_rounded),
                        label: Text(
                          guardActive
                              ? 'Approve (${guardSeconds}s)'
                              : !req.canApproveAt(now)
                              ? 'Request expiring'
                              : _narrowing.isEmpty
                              ? 'Approve'
                              : 'Approve & narrow',
                        ),
                      ),
                      if (guardActive)
                        Padding(
                          padding: const EdgeInsets.only(top: 6),
                          child: Text(
                            'Review the target and verified details carefully before approving.',
                            textAlign: TextAlign.center,
                            style: AppType.caption.copyWith(color: p.warning),
                          ),
                        ),
                    ],
                  );
                },
              ),
              const SizedBox(height: 10),
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton(
                      key: AgentApprovalScreen.denyButtonKey,
                      onPressed: _busy ? null : () => unawaited(_runAction(widget.onDeny)),
                      child: const Text('Deny'),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: FilledButton(
                      key: AgentApprovalScreen.denyPauseButtonKey,
                      style: filledButtonColors(background: b.dangerSoft, foreground: p.error),
                      onPressed: _busy ? null : () => unawaited(_runAction(widget.onDenyAndPause10m)),
                      child: const Text('Deny & pause 10m'),
                    ),
                  ),
                ],
              ),

              // ── "Recently expired" Strip (last 5 minutes) ──
              if (visibleExpired.isNotEmpty) ...[
                const SizedBox(height: 22),
                Container(
                  key: AgentApprovalScreen.recentlyExpiredStripKey,
                  decoration: BoxDecoration(
                    color: p.paper,
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(color: p.divider),
                  ),
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Icon(Icons.history_toggle_off_rounded, size: 17, color: p.textSecondary),
                          const SizedBox(width: 6),
                          Text('Recently expired', style: AppType.subtitle2.copyWith(color: p.text)),
                          const Spacer(),
                          AccentTag(label: '${visibleExpired.length}'),
                        ],
                      ),
                      const SizedBox(height: 8),
                      for (final item in visibleExpired)
                        Padding(
                          padding: const EdgeInsets.symmetric(vertical: 4),
                          child: Row(
                            children: [
                              Expanded(
                                child: Text(
                                  '${item.agentName} → ${item.verifiedTarget}',
                                  style: AppType.body2.copyWith(color: p.textSecondary),
                                  overflow: TextOverflow.ellipsis,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Text(_formatTimeAgo(item.expiredAt, now), style: AppType.caption.copyWith(color: b.faint)),
                            ],
                          ),
                        ),
                    ],
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _SummaryRow extends StatelessWidget {
  const _SummaryRow({required this.label, required this.value, this.mono = false});

  final String label;
  final String value;
  final bool mono;

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 108,
            child: Text(label, style: AppType.caption.copyWith(color: p.textSecondary)),
          ),
          Expanded(
            child: Text(
              value,
              style: mono
                  ? AppType.mono(fontSize: 13, fontWeight: FontWeight.w500, color: p.text)
                  : AppType.body2.copyWith(color: p.text, fontWeight: FontWeight.w500),
            ),
          ),
        ],
      ),
    );
  }
}
