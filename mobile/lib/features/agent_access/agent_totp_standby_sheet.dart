/// 60-second foreground TOTP standby bottom sheet shown immediately after approving
/// a `browser_sign_in` for an item with TOTP configured (`docs/agent-access.md` §3.1).
library;

import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:klavidor_core/crypto/account/agent1.dart';
import 'package:material_ui/material_ui.dart';

import '../../ui/ui.dart';
import 'agent_approver_service.dart' show agentFriendlyError;
import 'agent_models.dart';

/// Opens the 60-second foreground TOTP standby bottom sheet over the current screen.
Future<bool?> showAgentTotpStandbySheet(
  BuildContext context, {
  required TotpStandbySession session,
  ValueListenable<PendingApprovalRequest?>? incomingTotpRequest,
  required Future<void> Function(PendingApprovalRequest request) onApproveTotp,
  required Future<void> Function(PendingApprovalRequest request) onDenyTotp,
  VoidCallback? onStandbyEnded,
  DateTime Function()? clock,
}) => showAppBottomSheet<bool>(
  context,
  label: 'Standing by for 2FA code',
  isDismissible: true,
  builder: (_) => AgentTotpStandbySheet(
    session: session,
    incomingTotpRequest: incomingTotpRequest,
    onApproveTotp: onApproveTotp,
    onDenyTotp: onDenyTotp,
    onStandbyEnded: onStandbyEnded,
    clock: clock,
  ),
);

/// Foreground-only 60s countdown sheet waiting for at most one child `0x05 totp_code`
/// request strictly bound to [session] (`parentRequestId`, `runnerId`, `agentId`,
/// `signInHost`). Automatically ends standby and calls [onStandbyEnded] on expiry,
/// backgrounding/inactivity, denial, or sheet disposal.
class AgentTotpStandbySheet extends StatefulWidget {
  const AgentTotpStandbySheet({
    super.key,
    required this.session,
    this.incomingTotpRequest,
    required this.onApproveTotp,
    required this.onDenyTotp,
    this.onStandbyEnded,
    this.clock,
  });

  final TotpStandbySession session;

  /// Live notifier delivering a verified child `totp_code` request while standby is open.
  final ValueListenable<PendingApprovalRequest?>? incomingTotpRequest;

  final Future<void> Function(PendingApprovalRequest request) onApproveTotp;
  final Future<void> Function(PendingApprovalRequest request) onDenyTotp;
  final VoidCallback? onStandbyEnded;
  final DateTime Function()? clock;

  static const approveTotpButtonKey = ValueKey('agent-totp-approve-button');
  static const countdownTextKey = ValueKey('agent-totp-countdown');

  @override
  State<AgentTotpStandbySheet> createState() => _AgentTotpStandbySheetState();
}

class _AgentTotpStandbySheetState extends State<AgentTotpStandbySheet> {
  late final AppLifecycleListener _lifecycle;
  Timer? _timer;
  late int _secondsLeft;
  bool _ended = false;
  bool _notifiedEnded = false;
  bool _busy = false;
  String? _error;
  PendingApprovalRequest? _pendingChild;

  DateTime _now() => (widget.clock ?? DateTime.now)().toUtc();

  bool _matchesScope(PendingApprovalRequest? candidate) {
    if (candidate == null) return false;
    return candidate.actionKind == ActionKind.totpCode &&
        candidate.parentRequestId == widget.session.parentRequestId &&
        candidate.runnerId == widget.session.runnerId &&
        candidate.agentId == widget.session.agentId &&
        candidate.verifiedTarget.toLowerCase() == widget.session.signInHost.toLowerCase();
  }

  void _notifyStandbyEnded() {
    if (_notifiedEnded) return;
    _notifiedEnded = true;
    widget.onStandbyEnded?.call();
  }

  @override
  void initState() {
    super.initState();
    final initial = widget.incomingTotpRequest?.value ?? widget.session.pendingTotpRequest;
    _pendingChild = _matchesScope(initial) ? initial : null;
    widget.incomingTotpRequest?.addListener(_onIncomingChanged);
    _secondsLeft = _computeRemainingSeconds();
    if (_secondsLeft <= 0) {
      _ended = true;
      _notifyStandbyEnded();
    } else {
      _timer = Timer.periodic(const Duration(seconds: 1), (_) => _tick());
    }
    // Spec §3.1: If the user backgrounds, switches apps, or locks the phone, foreground standby ends immediately.
    _lifecycle = AppLifecycleListener(
      onInactive: _endStandbyOnBackground,
      onPause: _endStandbyOnBackground,
      onHide: _endStandbyOnBackground,
    );
  }

  @override
  void didUpdateWidget(AgentTotpStandbySheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.incomingTotpRequest != widget.incomingTotpRequest) {
      oldWidget.incomingTotpRequest?.removeListener(_onIncomingChanged);
      widget.incomingTotpRequest?.addListener(_onIncomingChanged);
      _onIncomingChanged();
    } else if (oldWidget.session.pendingTotpRequest != widget.session.pendingTotpRequest) {
      final candidate = widget.incomingTotpRequest?.value ?? widget.session.pendingTotpRequest;
      setState(() => _pendingChild = _matchesScope(candidate) ? candidate : null);
    }
  }

  void _onIncomingChanged() {
    if (!mounted || _ended) return;
    final candidate = widget.incomingTotpRequest?.value;
    if (_matchesScope(candidate)) {
      setState(() => _pendingChild = candidate);
    }
  }

  int _computeRemainingSeconds() {
    final diff = widget.session.expiresAt.difference(_now());
    if (diff <= Duration.zero) return 0;
    return diff.inSeconds.clamp(0, agentTotpStandbyDuration.inSeconds);
  }

  void _tick() {
    if (!mounted || _ended) return;
    final next = _computeRemainingSeconds();
    if (next <= 0) {
      _timer?.cancel();
      setState(() {
        _secondsLeft = 0;
        _ended = true;
      });
      _notifyStandbyEnded();
      return;
    }
    if (next != _secondsLeft) {
      setState(() => _secondsLeft = next);
    }
  }

  void _endStandbyOnBackground() {
    if (_ended) return;
    _timer?.cancel();
    _ended = true;
    _notifyStandbyEnded();
    if (mounted) setState(() => _secondsLeft = 0);
  }

  Future<void> _approve() async {
    final req = _pendingChild;
    if (req == null || _busy || _ended) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.onApproveTotp(req);
      _timer?.cancel();
      _ended = true;
      _notifyStandbyEnded();
      if (mounted) Navigator.of(context).pop(true);
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _deny() async {
    final req = _pendingChild;
    if (req == null || _busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.onDenyTotp(req);
      _timer?.cancel();
      _ended = true;
      _notifyStandbyEnded();
      if (mounted) Navigator.of(context).pop(false);
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    _lifecycle.dispose();
    widget.incomingTotpRequest?.removeListener(_onIncomingChanged);
    _ended = true;
    _notifyStandbyEnded();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final b = context.bmc;
    final child = _pendingChild;

    return Padding(
      padding: const EdgeInsets.fromLTRB(20, 4, 20, 20),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              CountdownRing(remaining: _secondsLeft, period: agentTotpStandbyDuration.inSeconds, size: 48, label: true, urgentAt: 10),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(_ended ? '2FA standby ended' : 'Standing by for 2FA…', style: AppType.h4.copyWith(color: p.text)),
                    const SizedBox(height: 2),
                    Text(
                      _ended
                          ? 'A fresh biometric check will be required if a code is requested later.'
                          : '${_secondsLeft}s remaining on this screen',
                      key: AgentTotpStandbySheet.countdownTextKey,
                      style: AppType.body2.copyWith(color: p.textSecondary),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: b.raised,
              borderRadius: BorderRadius.circular(appRadius),
              border: Border.all(color: p.divider),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(widget.session.agentName, style: AppType.subtitle1.copyWith(color: p.text)),
                const SizedBox(height: 2),
                Text('Signing in to ${widget.session.signInHost}', style: AppType.body2.copyWith(color: p.textSecondary)),
                const SizedBox(height: 8),
                Text(
                  'Your 2FA seed never leaves this phone. Only a single 6-digit code will be sent if requested.',
                  style: AppType.caption.copyWith(color: b.faint),
                ),
              ],
            ),
          ),
          if (_error != null) ...[const SizedBox(height: 12), AppAlert(severity: AlertSeverity.error, child: Text(_error!))],
          const SizedBox(height: 16),
          if (child != null && !_ended) ...[
            AppAlert(
              severity: AlertSeverity.info,
              glow: true,
              child: Text('One-time 2FA code requested for ${child.verifiedTarget}. Tap below to release 1 code.'),
            ),
            const SizedBox(height: 14),
            FilledButton.icon(
              key: AgentTotpStandbySheet.approveTotpButtonKey,
              style: largeButtonStyle,
              onPressed: _busy ? null : () => unawaited(_approve()),
              icon: _busy ? const Spinner(size: 18) : const Icon(Icons.pin_outlined),
              label: const Text('Approve TOTP'),
            ),
            const SizedBox(height: 8),
            OutlinedButton(onPressed: _busy ? null : () => unawaited(_deny()), child: const Text('Deny')),
          ] else ...[
            if (!_ended)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 8),
                child: Row(
                  children: [
                    const Spinner(size: 16),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'Waiting for ${widget.session.signInHost} to ask for a 2FA code…',
                        style: AppType.body2.copyWith(color: p.textSecondary),
                      ),
                    ),
                  ],
                ),
              ),
            const SizedBox(height: 8),
            OutlinedButton(
              onPressed: () {
                _timer?.cancel();
                _ended = true;
                _notifyStandbyEnded();
                Navigator.of(context).pop(false);
              },
              child: Text(_ended ? 'Close' : 'Cancel standby'),
            ),
          ],
        ],
      ),
    );
  }
}
