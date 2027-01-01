/// Runner pairing (QR + 10-digit check code, 7-word Vaudenay SAS camera-less fallback)
/// and backup phone enrollment (`agent1/enroll-phone`) UI (`docs/agent-access.md` §4).
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:klavidor_core/crypto/account/agent1.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account.dart' show KmAccount;
import 'package:klavidor_core/features/sync/klavidor/km_session.dart' show keyKlavidorAccount;
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:uuid/uuid.dart';

import '../../app/shell_page.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../../vault/vault_providers.dart' show vaultStoreProvider;
import '../generator/word_list.dart';
import '../scan/qr_viewfinder.dart';
import 'agent_approver_service.dart';

enum _PairingFlowMode { runner, backupPhone }

enum _RunnerPairMethod { qr, sas }

enum _BackupPhoneRole { scanCandidate, showQr }

const _uuid = Uuid();

/// Unified screen for pairing a desktop/server runner (QR or 7-word Vaudenay SAS)
/// and enrolling a backup approver phone (`agent1/enroll-phone`).
class AgentPairingScreen extends ConsumerStatefulWidget {
  const AgentPairingScreen({super.key, this.initialEnrollPhone = false});

  final bool initialEnrollPhone;

  static const qrVerifyButtonKey = ValueKey('agent-pair-qr-verify-button');
  static const qrConfirmButtonKey = ValueKey('agent-pair-qr-confirm-button');
  static const sasStartButtonKey = ValueKey('agent-pair-sas-start-button');
  static const sasConfirmButtonKey = ValueKey('agent-pair-sas-confirm-button');
  static const enrollApproveButtonKey = ValueKey('agent-enroll-approve-button');

  @override
  ConsumerState<AgentPairingScreen> createState() => _AgentPairingScreenState();
}

class _AgentPairingScreenState extends ConsumerState<AgentPairingScreen> {
  late _PairingFlowMode _mode;
  _RunnerPairMethod _runnerMethod = _RunnerPairMethod.qr;
  _BackupPhoneRole _backupRole = _BackupPhoneRole.scanCandidate;

  // QR runner pairing state
  final _qrInput = TextEditingController();
  bool _scannerOpen = false;
  OpenedQrPairing? _openedQr;
  Timer? _qrPollTimer;
  RunnerPairCommitBody? _verifiedQrCommit;
  String? _verifiedQrDpopJkt;
  String? _checkCode;
  String? _replaceRunnerId;

  // Vaudenay 7-word SAS state
  final _sasSessionInput = TextEditingController();
  final _sasWordsInput = TextEditingController();
  String _lastSasWordsText = '';
  StartedSasPairing? _startedSas;
  Timer? _sasPollTimer;
  RunnerPairCommitBody? _verifiedSasCommit;
  String? _verifiedSasDpopJkt;
  List<String>? _expectedSasWords;

  // Backup phone enrollment state
  final _enrollQrInput = TextEditingController();
  bool _enrollScannerOpen = false;
  EnrollCandidateBundle? _candidateBundle;
  Timer? _enrollTimer;
  int _enrollSecondsLeft = 180;

  bool _busy = false;
  String? _statusMessage;
  String? _error;

  @override
  void initState() {
    super.initState();
    _mode = widget.initialEnrollPhone ? _PairingFlowMode.backupPhone : _PairingFlowMode.runner;
    _qrInput.addListener(_onInputChanged);
    _sasSessionInput.addListener(_onInputChanged);
    _enrollQrInput.addListener(_onInputChanged);
    _sasWordsInput.addListener(_onSasWordsChanged);
  }

  void _onInputChanged() {
    if (mounted) setState(() {});
  }

  void _onSasWordsChanged() {
    // Only rebuild when text itself changes (ignoring pure cursor/selection movements).
    if (_sasWordsInput.text == _lastSasWordsText) return;
    _lastSasWordsText = _sasWordsInput.text;
    if (mounted) setState(() {});
  }

  void _cancelQrPairing() {
    _qrPollTimer?.cancel();
    _qrPollTimer = null;
    _openedQr?.dispose();
    _openedQr = null;
    _verifiedQrCommit = null;
    _verifiedQrDpopJkt = null;
    _checkCode = null;
  }

  void _cancelSasPairing() {
    _sasPollTimer?.cancel();
    _sasPollTimer = null;
    _startedSas?.dispose();
    _startedSas = null;
    _verifiedSasCommit = null;
    _verifiedSasDpopJkt = null;
    _expectedSasWords = null;
  }

  @override
  void dispose() {
    _cancelQrPairing();
    _cancelSasPairing();
    _enrollTimer?.cancel();
    _candidateBundle?.dispose();
    _qrInput
      ..removeListener(_onInputChanged)
      ..dispose();
    _sasSessionInput
      ..removeListener(_onInputChanged)
      ..dispose();
    _enrollQrInput
      ..removeListener(_onInputChanged)
      ..dispose();
    _sasWordsInput
      ..removeListener(_onSasWordsChanged)
      ..dispose();
    super.dispose();
  }

  List<String> get _typedSasWords => [
    for (final w in _sasWordsInput.text.split(RegExp(r'[\s,]+')))
      if (w.isNotEmpty) w.toLowerCase(),
  ];

  String get _unfinishedSasWord {
    final text = _sasWordsInput.text;
    if (text.isEmpty || text.endsWith(' ')) return '';
    return text.split(RegExp(r'[\s,]+')).last.toLowerCase();
  }

  /// Binary-search prefix match on the sorted 7,776-word EFF list, breaking at 6 matches.
  static List<String> _prefixMatches(List<String> sortedWords, String prefix, {int limit = 6}) {
    if (prefix.length < 2 || sortedWords.isEmpty) return const [];
    var lo = 0;
    var hi = sortedWords.length;
    while (lo < hi) {
      final mid = (lo + hi) >> 1;
      if (sortedWords[mid].compareTo(prefix) < 0) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    final out = <String>[];
    for (var i = lo; i < sortedWords.length && out.length < limit; i++) {
      final word = sortedWords[i];
      if (!word.startsWith(prefix)) break;
      out.add(word);
    }
    return out;
  }

  void _completeSasWord(String word) {
    final text = _sasWordsInput.text;
    final prefix = text.substring(0, text.length - _unfinishedSasWord.length);
    final updated = '$prefix$word ';
    _sasWordsInput.value = TextEditingValue(
      text: updated,
      selection: TextSelection.collapsed(offset: updated.length),
    );
  }

  String _formatCheckCode(String code) => code.length == 10 ? '${code.substring(0, 5)} ${code.substring(5)}' : code;

  /// Loads the signed-in account's real 64-byte key-bundle fingerprint and key version
  /// from the open vault (failing closed if unavailable) and immediately wipes secret keys.
  Future<({Uint8List bundleFingerprint, int keyVersion})> _loadAccountBundleInfo() async {
    final session = ref.read(vaultControllerProvider).session;
    if (session == null) {
      throw StateError('Unlock your vault before pairing a computer.');
    }
    final raw = await ref.read(vaultStoreProvider).loadEncryptedValue(keyKlavidorAccount, session);
    if (raw is! Map<String, Object?>) {
      throw StateError('Sign in to Klavidor Server before pairing a computer.');
    }
    final account = KmAccount.fromJson(raw);
    try {
      final bundle = account.publicBundle;
      return (bundleFingerprint: bundle.fingerprint, keyVersion: bundle.keyVersion);
    } finally {
      account.wipeSecrets();
    }
  }

  // ── End-to-End QR Runner Pairing (§4.3) ───────────────────────────────

  Future<void> _startQrPairing(String raw) async {
    final trimmed = raw.trim();
    if (trimmed.isEmpty || _busy) return;
    setState(() {
      _busy = true;
      _error = null;
      _statusMessage = null;
    });
    _cancelQrPairing();
    try {
      final service = ref.read(agentApproverServiceProvider);
      final controller = ref.read(agentAccessControllerProvider.notifier);
      final approverSetSigned = controller.currentApproverSetSigned;
      final accountId = controller.currentAccountId;
      if (!service.isUnlocked || approverSetSigned == null || accountId.isEmpty) {
        throw StateError('Enable and unlock Agent Access before pairing a computer.');
      }
      final accountInfo = await _loadAccountBundleInfo();
      final parsed = service.parsePairingQr(trimmed);
      final opened = await service.createPhonePairInit(
        qr: parsed,
        accountId: accountId,
        accountKeyVersion: accountInfo.keyVersion,
        accountBundleFingerprint: accountInfo.bundleFingerprint,
        approverSetSigned: approverSetSigned,
        accountDisplayName: 'Klavidor Account',
        uploadToServer: service.api != null,
      );
      if (!mounted) {
        opened.dispose();
        return;
      }
      setState(() {
        _openedQr = opened;
        _scannerOpen = false;
        _qrInput.text = trimmed;
        _statusMessage = 'Pairing slot opened on ${parsed.serverOrigin}. Waiting for computer…';
      });
      if (service.api != null) {
        await _pollQrSlotOnce();
        if (mounted && _verifiedQrCommit == null && _openedQr != null) {
          _qrPollTimer = Timer.periodic(const Duration(seconds: 2), (_) => unawaited(_pollQrSlotOnce()));
        }
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _pollQrSlotOnce() async {
    final opened = _openedQr;
    final service = ref.read(agentApproverServiceProvider);
    final api = service.api;
    if (!mounted || opened == null || api == null || _verifiedQrCommit != null) return;
    try {
      final status = await api.pollPairingSlot(opened.qr.pairingId);
      if (!mounted || !identical(_openedQr, opened)) return;
      if (status.status == 'committed' && status.runnerCommitBody != null && status.runnerSig != null && status.runnerMac != null) {
        _qrPollTimer?.cancel();
        _qrPollTimer = null;
        final verified = await service.verifyRunnerPairCommit(
          opened: opened,
          runnerCommitBodyBytes: status.runnerCommitBody!,
          runnerSig: status.runnerSig!,
          runnerMac: status.runnerMac!,
        );
        if (!mounted || !identical(_openedQr, opened)) return;
        setState(() {
          _verifiedQrCommit = verified.commit;
          _verifiedQrDpopJkt = verified.dpopJkt;
          _checkCode = verified.checkCode;
          _statusMessage = 'Confirm the 10-digit code matches your computer, then approve with biometrics.';
        });
      }
    } on Object catch (e) {
      _qrPollTimer?.cancel();
      _qrPollTimer = null;
      if (mounted) setState(() => _error = agentFriendlyError(e));
    }
  }

  Future<void> _confirmQrPairing() async {
    final opened = _openedQr;
    final commit = _verifiedQrCommit;
    final dpopJkt = _verifiedQrDpopJkt;
    if (opened == null || commit == null || dpopJkt == null || _busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final service = ref.read(agentApproverServiceProvider);
      final controller = ref.read(agentAccessControllerProvider.notifier);
      final runner = await service.activateQrPairing(
        opened: opened,
        commit: commit,
        dpopJkt: dpopJkt,
        currentApproverEpoch: ref.read(agentAccessControllerProvider).approverEpoch,
        uploadToServer: service.api != null,
      );
      _openedQr = null;
      _verifiedQrCommit = null;
      _verifiedQrDpopJkt = null;
      controller.addPairedRunner(runner, replacedRunnerId: _replaceRunnerId);
      if (mounted) {
        setState(() {
          _checkCode = null;
          _statusMessage = 'Paired ${runner.label}.';
        });
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  // ── End-to-End 7-Word Vaudenay SAS Pairing (§4.4) ─────────────────────

  Future<void> _startSasPairing() async {
    final rawId = _sasSessionInput.text.trim();
    if (rawId.isEmpty || _busy) return;
    setState(() {
      _busy = true;
      _error = null;
      _statusMessage = null;
    });
    _cancelSasPairing();
    try {
      final service = ref.read(agentApproverServiceProvider);
      final controller = ref.read(agentAccessControllerProvider.notifier);
      final approverSetSigned = controller.currentApproverSetSigned;
      final accountId = controller.currentAccountId;
      if (!service.isUnlocked || approverSetSigned == null || accountId.isEmpty) {
        throw StateError('Enable and unlock Agent Access before pairing a computer.');
      }
      final sasId = b64urlDecode(rawId);
      if (sasId.length != 32) {
        throw const MalformedException('SAS session ID must decode to 32 bytes');
      }
      final origin = (service.api?.serverOrigin ?? service.pinnedServerOrigin ?? '').trim();
      if (origin.isEmpty) {
        throw StateError('Sign in to Klavidor Server before pairing a computer.');
      }
      final accountInfo = await _loadAccountBundleInfo();
      final started = await service.startSasPhoneCommit(
        sasId: sasId,
        serverOrigin: origin,
        accountId: accountId,
        accountKeyVersion: accountInfo.keyVersion,
        accountBundleFingerprint: accountInfo.bundleFingerprint,
        approverSetSigned: approverSetSigned,
        accountDisplayName: 'Klavidor Account',
        uploadToServer: service.api != null,
      );
      if (!mounted) {
        started.dispose();
        return;
      }
      setState(() {
        _startedSas = started;
        _statusMessage = 'Commitment sent. Waiting for computer to reveal…';
      });
      if (service.api != null) {
        await _pollSasSlotOnce();
        if (mounted && _expectedSasWords == null && _startedSas != null) {
          _sasPollTimer = Timer.periodic(const Duration(seconds: 2), (_) => unawaited(_pollSasSlotOnce()));
        }
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _pollSasSlotOnce() async {
    final started = _startedSas;
    final service = ref.read(agentApproverServiceProvider);
    final api = service.api;
    if (!mounted || started == null || api == null || _expectedSasWords != null) return;
    try {
      final status = await api.pollSasSlot(started.sasId);
      if (!mounted || !identical(_startedSas, started)) return;
      if (status.runnerCommitBody != null && status.runnerSig != null && status.rRunner != null) {
        _sasPollTimer?.cancel();
        _sasPollTimer = null;
        final effWords = await ref.read(wordListProvider.future);
        if (!mounted || !identical(_startedSas, started)) return;
        final opened = await service.openSasAndDeriveWords(
          started: started,
          runnerCommitBodyBytes: status.runnerCommitBody!,
          runnerSig: status.runnerSig!,
          rRunner: status.rRunner!,
          effWordList: effWords,
          uploadRevealToServer: true,
        );
        if (!mounted || !identical(_startedSas, started)) return;
        setState(() {
          _verifiedSasCommit = opened.commit;
          _verifiedSasDpopJkt = opened.dpopJkt;
          _expectedSasWords = opened.words;
          _statusMessage = 'Type all 7 words shown on ${opened.commit.runnerHostname} to finish pairing.';
        });
      }
    } on Object catch (e) {
      _sasPollTimer?.cancel();
      _sasPollTimer = null;
      if (mounted) setState(() => _error = agentFriendlyError(e));
    }
  }

  Future<void> _confirmSasPairing() async {
    final started = _startedSas;
    final commit = _verifiedSasCommit;
    final dpopJkt = _verifiedSasDpopJkt;
    final expected = _expectedSasWords;
    if (started == null || commit == null || dpopJkt == null || expected == null || _busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final service = ref.read(agentApproverServiceProvider);
      final controller = ref.read(agentAccessControllerProvider.notifier);
      final runner = await service.activateSasPairing(
        started: started,
        commit: commit,
        expectedWords: expected,
        typedWords: _typedSasWords,
        dpopJkt: dpopJkt,
        currentApproverEpoch: ref.read(agentAccessControllerProvider).approverEpoch,
        uploadToServer: service.api != null,
      );
      _startedSas = null;
      _verifiedSasCommit = null;
      _verifiedSasDpopJkt = null;
      _expectedSasWords = null;
      controller.addPairedRunner(runner, replacedRunnerId: _replaceRunnerId);
      if (mounted) {
        setState(() => _statusMessage = 'Paired ${runner.label}.');
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  // ── Backup Phone Enrollment (`agent1/enroll-phone`, §4.5) ─────────────

  Future<void> _generateBackupPhoneQr() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
      _statusMessage = null;
    });
    try {
      _candidateBundle?.dispose();
      _candidateBundle = null;
      final service = ref.read(agentApproverServiceProvider);
      final bundle = await service.createEnrollCandidate(
        deviceId: _uuid.v4(),
        deviceLabel: 'Backup phone',
        uploadToServer: service.api != null,
      );
      // Issue #10: Guard mounted immediately after await before touching timers or state.
      if (!mounted) {
        bundle.dispose();
        return;
      }
      _enrollTimer?.cancel();
      setState(() {
        _candidateBundle = bundle;
        _enrollSecondsLeft = 180;
        _statusMessage = 'Scan this code from your already-enrolled phone within 3 minutes.';
      });
      _enrollTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
        if (!mounted) {
          timer.cancel();
          return;
        }
        if (_enrollSecondsLeft <= 1) {
          timer.cancel();
          setState(() => _enrollSecondsLeft = 0);
        } else {
          setState(() => _enrollSecondsLeft -= 1);
        }
      });
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _parseEnrollQr(String raw) {
    setState(() {
      _error = null;
      _statusMessage = null;
    });
    try {
      EnrollQrUri.parse(raw.trim());
      setState(() {
        _enrollScannerOpen = false;
        _enrollQrInput.text = raw.trim();
        _statusMessage = 'Enrollment QR verified. Tap approve to add this backup phone with biometrics.';
      });
    } on Object catch (e) {
      setState(() => _error = agentFriendlyError(e));
    }
  }

  Future<void> _confirmEnrollScannedPhone() async {
    final raw = _enrollQrInput.text.trim();
    if (raw.isEmpty || _busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final service = ref.read(agentApproverServiceProvider);
      final verified = await service.verifyEnrollCandidateFromQr(rawQrUri: raw);
      await ref.read(agentAccessControllerProvider.notifier).enrollBackupPhone(verified.candidate, enrollId: verified.enrollId);
      if (mounted) {
        setState(() => _statusMessage = 'Added ${verified.candidate.deviceLabel} as an enrolled approver.');
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = agentFriendlyError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final b = context.bmc;
    final state = ref.watch(agentAccessControllerProvider);
    final revokedRunners = [
      for (final r in state.runners)
        if (r.revoked) r,
    ];
    final effWords = ref.watch(wordListProvider).value ?? const <String>[];
    final sasSuggestions = _prefixMatches(effWords, _unfinishedSasWord);

    return Scaffold(
      backgroundColor: p.background,
      body: ShellPage(
        children: [
          ScreenHeader(
            title: _mode == _PairingFlowMode.runner ? 'Pair Runner' : 'Enroll Backup Phone',
            backLabel: 'Back',
            onBack: () => context.canPop() ? context.pop() : context.go('/settings/agents'),
          ),
          const SizedBox(height: 16),
          SegmentedControl<_PairingFlowMode>(
            semanticLabel: 'Pairing mode',
            semantics: SegmentSemantics.tabs,
            value: _mode,
            onChanged: (next) => setState(() {
              _mode = next;
              _error = null;
              _statusMessage = null;
            }),
            options: const [
              SegmentOption(value: _PairingFlowMode.runner, label: 'Pair Runner'),
              SegmentOption(value: _PairingFlowMode.backupPhone, label: 'Backup Phone'),
            ],
          ),
          const SizedBox(height: 16),
          if (_error != null) ...[AppAlert(severity: AlertSeverity.error, child: Text(_error!)), const SizedBox(height: 12)],
          if (_statusMessage != null) ...[AppAlert(severity: AlertSeverity.info, child: Text(_statusMessage!)), const SizedBox(height: 12)],

          if (_mode == _PairingFlowMode.runner) ...[
            SegmentedControl<_RunnerPairMethod>(
              semanticLabel: 'Runner pairing method',
              size: SegmentSize.small,
              value: _runnerMethod,
              onChanged: (next) => setState(() {
                _runnerMethod = next;
                _error = null;
              }),
              options: const [
                SegmentOption(value: _RunnerPairMethod.qr, label: 'QR Code'),
                SegmentOption(value: _RunnerPairMethod.sas, label: '7-Word Phrase'),
              ],
            ),
            const SizedBox(height: 14),
            if (_runnerMethod == _RunnerPairMethod.qr) ...[
              const AppAlert(severity: AlertSeverity.warning, child: Text('Pair only if you just started pairing on this computer.')),
              const SizedBox(height: 12),
              if (_scannerOpen) ...[
                ClipRRect(
                  borderRadius: BorderRadius.circular(20),
                  child: SizedBox(
                    height: 280,
                    child: QrViewfinder(onScan: (data) => unawaited(_startQrPairing(data)), found: _openedQr != null),
                  ),
                ),
                const SizedBox(height: 10),
                OutlinedButton(onPressed: () => setState(() => _scannerOpen = false), child: const Text('Close camera')),
              ] else ...[
                FilledButton.icon(
                  onPressed: _busy ? null : () => setState(() => _scannerOpen = true),
                  icon: const Icon(Icons.qr_code_scanner_rounded),
                  label: const Text('Scan computer QR code'),
                ),
              ],
              const SizedBox(height: 12),
              TextField(
                controller: _qrInput,
                enableIMEPersonalizedLearning: false,
                decoration: const InputDecoration(
                  labelText: 'Or paste klavidor-agent://pair/v1 URI',
                  hintText: 'klavidor-agent://pair/v1?s=https://...',
                ),
                onSubmitted: (value) => unawaited(_startQrPairing(value)),
              ),
              const SizedBox(height: 10),
              OutlinedButton(
                key: AgentPairingScreen.qrVerifyButtonKey,
                onPressed: _busy || _qrInput.text.trim().isEmpty ? null : () => unawaited(_startQrPairing(_qrInput.text)),
                child: const Text('Verify pairing link'),
              ),
              if (_openedQr != null) ...[
                const SizedBox(height: 16),
                GroupCard(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Text('Mutual check code', style: AppType.overline.copyWith(color: b.faint)),
                        const SizedBox(height: 6),
                        Text(
                          _checkCode != null ? _formatCheckCode(_checkCode!) : 'Waiting for computer…',
                          style: AppType.mono(fontSize: 26, fontWeight: FontWeight.w700, color: p.text),
                        ),
                        const SizedBox(height: 6),
                        Text(
                          _verifiedQrCommit != null
                              ? '${_verifiedQrCommit!.runnerHostname} (${_verifiedQrCommit!.osSummary})'
                              : 'Confirm the 10-digit code matches the terminal on your computer.',
                          style: AppType.body2.copyWith(color: p.textSecondary),
                        ),
                        if (revokedRunners.isNotEmpty) ...[
                          const SizedBox(height: 12),
                          Text('Replace previous runner (optional)', style: AppType.caption.copyWith(color: p.textSecondary)),
                          const SizedBox(height: 6),
                          Wrap(
                            spacing: 8,
                            children: [
                              for (final old in revokedRunners)
                                ChoiceChip(
                                  label: Text('Replace ${old.label}'),
                                  selected: _replaceRunnerId == old.runnerId,
                                  onSelected: (selected) => setState(() => _replaceRunnerId = selected ? old.runnerId : null),
                                ),
                            ],
                          ),
                        ],
                        if (_verifiedQrCommit != null) ...[
                          const SizedBox(height: 14),
                          FilledButton.icon(
                            key: AgentPairingScreen.qrConfirmButtonKey,
                            style: largeButtonStyle,
                            onPressed: _busy ? null : () => unawaited(_confirmQrPairing()),
                            icon: _busy ? const Spinner(size: 18) : const Icon(Icons.fingerprint_rounded),
                            label: const Text('Confirm & Pair'),
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
              ],
            ] else ...[
              // ── Camera-less 7-word Vaudenay SAS tab ──
              const AppAlert(
                severity: AlertSeverity.info,
                child: Text(
                  'Use this when pairing a headless server or without a camera. Type all 7 words shown on the computer to confirm.',
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _sasSessionInput,
                enableIMEPersonalizedLearning: false,
                decoration: const InputDecoration(
                  labelText: 'Pairing session ID',
                  hintText: 'Paste session ID from klavidor-agent pair --no-qr',
                ),
              ),
              const SizedBox(height: 10),
              FilledButton(
                key: AgentPairingScreen.sasStartButtonKey,
                onPressed: _busy || _sasSessionInput.text.trim().isEmpty ? null : () => unawaited(_startSasPairing()),
                child: const Text('Start 7-word pairing'),
              ),
              if (_startedSas != null) ...[
                const SizedBox(height: 16),
                if (_expectedSasWords == null)
                  Row(
                    children: [
                      const Spinner(size: 16),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          'Waiting for your computer to lock the commitment and respond…',
                          style: AppType.body2.copyWith(color: p.textSecondary),
                        ),
                      ),
                    ],
                  )
                else ...[
                  TextField(
                    controller: _sasWordsInput,
                    enableIMEPersonalizedLearning: false,
                    maxLines: 2,
                    autocorrect: false,
                    enableSuggestions: false,
                    decoration: InputDecoration(
                      labelText: '7-word confirmation phrase (${_typedSasWords.length}/7)',
                      hintText: 'Type the 7 words separated by spaces',
                    ),
                  ),
                  if (sasSuggestions.isNotEmpty) ...[
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [for (final word in sasSuggestions) ActionChip(label: Text(word), onPressed: () => _completeSasWord(word))],
                    ),
                  ],
                  const SizedBox(height: 12),
                  FilledButton.icon(
                    key: AgentPairingScreen.sasConfirmButtonKey,
                    style: largeButtonStyle,
                    onPressed: _typedSasWords.length == 7 && !_busy ? () => unawaited(_confirmSasPairing()) : null,
                    icon: _busy ? const Spinner(size: 18) : const Icon(Icons.fingerprint_rounded),
                    label: const Text('Confirm 7 words & pair'),
                  ),
                ],
              ],
            ],
          ] else ...[
            // ── Enroll Backup Phone (`agent1/enroll-phone`) ──
            SegmentedControl<_BackupPhoneRole>(
              semanticLabel: 'Backup phone enrollment role',
              size: SegmentSize.small,
              value: _backupRole,
              onChanged: (next) => setState(() {
                _backupRole = next;
                _error = null;
              }),
              options: const [
                SegmentOption(value: _BackupPhoneRole.scanCandidate, label: 'Add another phone'),
                SegmentOption(value: _BackupPhoneRole.showQr, label: 'Enroll this phone'),
              ],
            ),
            const SizedBox(height: 14),
            if (_backupRole == _BackupPhoneRole.scanCandidate) ...[
              const AppAlert(
                severity: AlertSeverity.info,
                child: Text('Scan the enrollment QR displayed on your backup phone. Keys are verified phone-to-phone.'),
              ),
              const SizedBox(height: 12),
              if (_enrollScannerOpen) ...[
                ClipRRect(
                  borderRadius: BorderRadius.circular(20),
                  child: SizedBox(height: 280, child: QrViewfinder(onScan: _parseEnrollQr)),
                ),
                const SizedBox(height: 10),
                OutlinedButton(onPressed: () => setState(() => _enrollScannerOpen = false), child: const Text('Close camera')),
              ] else ...[
                FilledButton.icon(
                  onPressed: _busy ? null : () => setState(() => _enrollScannerOpen = true),
                  icon: const Icon(Icons.qr_code_scanner_rounded),
                  label: const Text('Scan backup phone QR'),
                ),
              ],
              const SizedBox(height: 12),
              TextField(
                controller: _enrollQrInput,
                enableIMEPersonalizedLearning: false,
                decoration: const InputDecoration(
                  labelText: 'Or paste klavidor-agent://enroll/v1 URI',
                  hintText: 'klavidor-agent://enroll/v1?i=...',
                ),
                onSubmitted: _parseEnrollQr,
              ),
              const SizedBox(height: 12),
              FilledButton.icon(
                key: AgentPairingScreen.enrollApproveButtonKey,
                onPressed: _busy || _enrollQrInput.text.trim().isEmpty ? null : () => unawaited(_confirmEnrollScannedPhone()),
                icon: _busy ? const Spinner(size: 18) : const Icon(Icons.fingerprint_rounded),
                label: const Text('Approve backup phone'),
              ),
            ] else ...[
              const AppAlert(
                severity: AlertSeverity.info,
                child: Text('Show this QR code to an already-enrolled phone to add this device as a backup approver.'),
              ),
              const SizedBox(height: 12),
              if (_candidateBundle == null)
                FilledButton.icon(
                  onPressed: _busy ? null : () => unawaited(_generateBackupPhoneQr()),
                  icon: const Icon(Icons.qr_code_2_rounded),
                  label: const Text('Generate enrollment QR'),
                )
              else
                GroupCard(
                  child: Padding(
                    padding: const EdgeInsets.all(20),
                    child: Column(
                      children: [
                        Container(
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(16)),
                          child: QrImageView(data: _candidateBundle!.qrUri.toUriString(), size: 220, backgroundColor: Colors.white),
                        ),
                        const SizedBox(height: 12),
                        Text(
                          _enrollSecondsLeft > 0 ? 'Expires in ${_enrollSecondsLeft}s' : 'QR expired — generate a new code',
                          style: AppType.mono(fontSize: 13, color: _enrollSecondsLeft > 30 ? p.textSecondary : p.warning),
                        ),
                        const SizedBox(height: 10),
                        OutlinedButton(
                          onPressed: _busy ? null : () => unawaited(_generateBackupPhoneQr()),
                          child: const Text('Regenerate QR'),
                        ),
                      ],
                    ),
                  ),
                ),
            ],
          ],
        ],
      ),
    );
  }
}
