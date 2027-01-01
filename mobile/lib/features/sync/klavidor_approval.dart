/// The approving phone's side of a sign-in request (add-klavidor-server-sync,
/// task 9.2): the requests other devices of the account have made, read while
/// the vault is open, and the sheet that answers one. The five words show on
/// the new device only: the person types all of them here, and only the whole
/// phrase is judged, against what this phone computes from the request's
/// one-time key. So a request is approved only by someone who looks at the
/// device that made it. Three wrong answers deny it.
///
/// Approve asks the owner first, always, sends the proof of the account a
/// server asks for, and only the root key sealed to the request's key. Deny
/// sends no key and takes no proof.
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../platform/security_keys.dart' show SecurityKeyCancelled;
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../generator/word_list.dart';
import '../spaces/fingerprint_view.dart';
import '../vault/owner_check.dart';
import 'account/account_support.dart';
import 'account/klavidor_marks.dart';
import 'klavidor/km_account.dart';
import 'klavidor/km_api.dart';
import 'klavidor/km_approvals.dart';
import 'klavidor/km_auth_api.dart';
import 'klavidor/km_fresh_proof.dart' show KmProofNeed;
import 'klavidor/km_phrase.dart' show approvalPhraseWords, approvalWordCompletions;
import 'klavidor/km_two_step_api.dart';
import 'sync_sheet_frame.dart';
import 'sync_store.dart';

/// A network address the server cut to its first parts, in plain form: `203.0.113.0/24` is `203.0.113.x`.
String plainNetwork(String ip) {
  if (RegExp(r'^(\d+\.\d+\.\d+)\.0/24$').firstMatch(ip) case final cut?) return '${cut[1]}.x';
  if (RegExp(r'^([0-9a-fA-F:]+?)::/48$').firstMatch(ip) case final cut?) return '${cut[1]}:x';
  return ip;
}

/// The pending requests of the open vault's account, newest first, as the last read found them.
final klavidorApprovalsProvider = NotifierProvider<KlavidorApprovals, List<KmPendingApproval>>(KlavidorApprovals.new);

class KlavidorApprovals extends Notifier<List<KmPendingApproval>> {
  /// Whether this phone's clock was far from the server's at the last read.
  var clockWrong = false;

  @override
  List<KmPendingApproval> build() {
    // Another vault has other requests
    ref.watch(vaultControllerProvider.select((state) => state.session));
    return const [];
  }

  /// Reads the requests: on open, on a nudge and after each sync. Nothing changes when the server can't be
  /// reached or offline mode is on.
  Future<void> refresh() async {
    final host = ref.read(klavidorHostProvider);
    final target = ref.read(syncProvider).settings?.klavidor;
    if (host == null || target == null) return;
    try {
      final words = await ref.read(wordListProvider.future);
      final read = await host.withAccount(target, (connection, account) async {
        final approvals = KmApprovals(
          auth: KmAuthApi(connection.api),
          connection: connection,
          words: words,
          account: account,
          memory: VaultKmApprovalMemory(host.values),
          ownerCheck: (reason) async => false,
        );
        return (pending: await approvals.pending(), clockWrong: approvals.deviceClockWrong);
      });
      // Set first: a sheet the new list opens reads it
      clockWrong = read.clockWrong;
      state = read.pending;
    } catch (_) {
      // The next sync reads them again
    }
  }

  /// Forgets a request that was answered.
  void answered(String id) => state = [
    for (final pending in state)
      if (pending.id != id) pending,
  ];
}

/// Shows [pending] over the current screen.
Future<void> showKlavidorApproval(BuildContext context, KmPendingApproval pending) => showAppBottomSheet<void>(
  context,
  label: context.t('klavidor.approval.sheet'),
  builder: (context) => KlavidorApprovalSheet(pending: pending),
);

/// What the account can prove a change with, for [FreshProofFields]: the master password while no second step is on, a
/// passkey or security key it holds, or a code.
class KmProofWays {
  const KmProofWays({required this.password, required this.passkey, required this.twoStep, required this.mail});

  static Future<KmProofWays> read(WidgetRef ref, KmConnection connection) async {
    final api = KmTwoStepApi(connection);
    final steps = await api.list();
    final passkeys = await api.passkeys();
    final password = await accountHasPassword(ref, connection);
    return KmProofWays(
      password: password && !steps.anyOn,
      passkey: passkeys.isNotEmpty || steps.enabled('webauthn'),
      twoStep: steps.anyOn,
      mail: steps.emailOffered,
    );
  }

  final bool password;
  final bool passkey;
  final bool twoStep;

  /// The server can mail a code.
  final bool mail;

  /// The account has nothing to prove itself with: the server takes a recent sign-in instead, and no proof is sent.
  bool get none => !password && !passkey && !twoStep;

  ProofMode get mode => defaultProofMode(passwordAllowed: password, twoStepOn: twoStep, passkeyAllowed: passkey);
}

/// The head of a sign-in request: the kind of app that asks. A device chooses its own name, which can hold anything, the
/// very words to type included, so the name never heads a request.
String klavidorRequestTitle(BuildContext context, String kind) => context.t(switch (kind) {
  'kemlock-android' => 'klavidor.approval.from.android',
  'kemlock-ios' => 'klavidor.approval.from.ios',
  'kemlock-web' => 'klavidor.approval.from.web',
  'kemlock-browser' => 'klavidor.approval.from.browser',
  'kemlock-cli' => 'klavidor.approval.from.cli',
  'amethystora' => 'klavidor.approval.from.amethystora',
  _ => 'klavidor.approval.from.other',
});

/// The name a device gave itself, on one line and without the characters that hide or reorder text; null when it gave none.
String? klavidorDeviceName(String? name) {
  final plain = name?.replaceAll(RegExp(r'[\s\p{Cc}\p{Cf}]+', unicode: true), ' ').trim();
  return plain == null || plain.isEmpty ? null : plain;
}

/// Under [klavidorRequestTitle], what the device calls itself.
class KlavidorCallsItself extends StatelessWidget {
  const KlavidorCallsItself({super.key, required this.name});

  final String? name;

  @override
  Widget build(BuildContext context) {
    final plain = klavidorDeviceName(name);
    return plain == null ? const SizedBox.shrink() : SheetText(context.t('klavidor.approval.calls', {'name': plain}));
  }
}

/// One request, with Deny and Approve.
class KlavidorApprovalSheet extends ConsumerStatefulWidget {
  const KlavidorApprovalSheet({super.key, required this.pending});

  final KmPendingApproval pending;

  @override
  ConsumerState<KlavidorApprovalSheet> createState() => _KlavidorApprovalSheetState();
}

class _KlavidorApprovalSheetState extends ConsumerState<KlavidorApprovalSheet> {
  var _busy = false;
  Object? _error;

  /// No more words are taken: too many were wrong, or the request came back with another key.
  var _over = false;

  /// The request takes no more words, yet the server still lists it: the denial didn't arrive, and Deny stays.
  var _unsent = false;

  /// The account's fingerprint, once approved: the new device asks for some of its groups.
  Uint8List? _fingerprint;

  /// The five words, as typed or pasted.
  final _words = TextEditingController();

  /// Whether a proof of the account goes with Approve, and what may give it; both null until read.
  bool? _proofAsked;
  KmProofWays? _ways;
  var _mode = ProofMode.password;
  var _sent = false;
  final _code = TextEditingController();
  final _password = TextEditingController();

  KmPendingApproval get _pending => widget.pending;

  @override
  void initState() {
    super.initState();
    for (final controller in [_words, _code, _password]) {
      controller.addListener(() => setState(() {}));
    }
    unawaited(_readProof());
  }

  @override
  void dispose() {
    for (final controller in [_words, _code, _password]) {
      controller.dispose();
    }
    super.dispose();
  }

  /// Runs [action] with the open account's approvals.
  Future<T> _with<T>(Future<T> Function(KmApprovals approvals, KmConnection connection, KmAccount account) action) async {
    final host = ref.read(klavidorHostProvider);
    final target = ref.read(syncProvider).settings?.klavidor;
    if (host == null || target == null) throw const KmError(KmProblem.sessionEnded, reason: 'signed-out');
    final words = await ref.read(wordListProvider.future);
    return host.withAccount(
      target,
      (connection, account) => action(
        KmApprovals(
          auth: KmAuthApi(connection.api),
          connection: connection,
          words: words,
          account: account,
          memory: VaultKmApprovalMemory(host.values),
          ownerCheck: (reason) async => mounted && await ref.read(ownerCheckProvider)(context, ref, reason),
        ),
        connection,
        account,
      ),
    );
  }

  /// Whether a proof goes with Approve, and which ones the account can give. A read that fails is shown, and tried again
  /// by Approve.
  Future<void> _readProof() async {
    try {
      final read = await _with<({bool asked, KmProofWays? ways})>((approvals, connection, _) async {
        // An account with nothing to prove sends none: the server takes a recent sign-in instead
        if (await approvals.needsProof() != KmProofNeed.proof) return (asked: false, ways: null);
        final ways = mounted ? await KmProofWays.read(ref, connection) : null;
        return (asked: ways != null, ways: ways);
      });
      if (!mounted) return;
      setState(() {
        _proofAsked = read.asked;
        _ways = read.ways;
        if (read.ways case final ways?) _mode = ways.mode;
      });
    } catch (e) {
      if (mounted) setState(() => _error = e);
    }
  }

  TypedProof get _typed =>
      switch (resolveProofMode(_mode, passwordAllowed: _ways?.password ?? false, passkeyAllowed: _ways?.passkey ?? false)) {
        ProofMode.password => TypedProof(password: _password.text),
        ProofMode.passkey => const TypedProof(passkey: true),
        ProofMode.code => TypedProof(code: _code.text),
      };

  List<String> get _typedWords => [
    for (final word in _words.text.split(_between))
      if (word.isNotEmpty) word,
  ];

  /// Spaces, line ends and commas: what a pasted phrase may have between its words. Hyphens are part of some words.
  static final _between = RegExp(r'[\s,]+');

  /// The word being typed, or nothing once it is followed by a space.
  String get _unfinished => _words.text.isEmpty || _words.text.endsWith(' ') ? '' : _words.text.split(_between).last;

  /// Whether the caret is after all that was typed: only there does a completion replace the word being typed.
  bool get _atEnd {
    final selection = _words.selection;
    return !selection.isValid || (selection.isCollapsed && selection.end == _words.text.length);
  }

  /// Writes [word] in the place of the unfinished one.
  void _complete(String word) {
    final kept = _words.text.substring(0, _words.text.length - _unfinished.length);
    final text = '$kept$word ';
    _words.value = TextEditingValue(
      text: text,
      selection: TextSelection.collapsed(offset: text.length),
    );
  }

  bool get _ready =>
      !_busy && !_over && _pending.canApprove && _typedWords.length == approvalPhraseWords && (!(_proofAsked ?? false) || !_typed.isEmpty);

  Future<void> _approve() async {
    final reason = context.t('klavidor.approval.reason');
    setState(() {
      _busy = true;
      _error = null;
    });
    if (_proofAsked == null) {
      await _readProof();
      // A proof is asked after all, or it still can't be read
      if (!mounted || _proofAsked != false) {
        if (mounted) setState(() => _busy = false);
        return;
      }
    }
    final words = _typedWords;
    final typed = _typed;
    final asked = _proofAsked ?? false;
    try {
      final fingerprint = await _with((approvals, connection, account) async {
        final proof = asked && mounted ? freshProofOf(context, ref, connection, typed) : null;
        await approvals.approve(_pending, reason: reason, words: words, proof: proof);
        return account.publicBundle.fingerprint;
      });
      ref.read(klavidorApprovalsProvider.notifier).answered(_pending.id);
      if (mounted) setState(() => _fingerprint = fingerprint);
    } on SecurityKeyCancelled {
      // The person closed the key's prompt: nothing was sent
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = e);
      if (e case KmApprovalError(:final issue)) {
        switch (issue) {
          case KmApprovalIssue.tooManyTries || KmApprovalIssue.keyChanged:
            setState(() => _over = true);
            await _confirmDenied();
          case KmApprovalIssue.proofNeeded:
            // The server asks for one the sheet didn't show: what it takes is read again
            _proofAsked = null;
            await _readProof();
          case KmApprovalIssue.proofRefused:
            _code.clear();
            _password.clear();
          default:
        }
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _deny() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      try {
        await _with((approvals, _, _) => approvals.deny(_pending));
      } on KmError catch (e) {
        // The server has the request no more: there is nothing left to deny
        if (e.status != 404) rethrow;
      }
      ref.read(klavidorApprovalsProvider.notifier).answered(_pending.id);
      if (mounted) Navigator.of(context).pop();
    } catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// Whether the server took the denial the core sent for a request that takes no more words. It is only said to be
  /// denied when the server no longer lists it.
  Future<void> _confirmDenied() async {
    var listed = true;
    try {
      final pending = await _with((approvals, _, _) => approvals.pending());
      listed = pending.any((other) => other.id == _pending.id);
    } catch (_) {
      // Not known: taken as not denied, so Deny stays
    }
    if (!mounted) return;
    if (listed) {
      setState(() => _unsent = true);
    } else {
      ref.read(klavidorApprovalsProvider.notifier).answered(_pending.id);
    }
  }

  Future<void> _mailProof() async {
    try {
      await _with((_, connection, _) => KmTwoStepApi(connection).mailProof());
      if (mounted) setState(() => _sent = true);
    } catch (e) {
      if (mounted) setState(() => _error = e);
    }
  }

  String _errorText(Object error) => switch (error) {
    KmApprovalError(issue: KmApprovalIssue.wrongWords, :final triesLeft) => context.t('klavidor.approval.problem.wrongWords', {
      'tries': triesLeft ?? _pending.triesLeft,
    }),
    _ => accountProblemText(context, error),
  };

  /// Why this request can't be approved from here, or null.
  String? get _blocked {
    if (_pending.canApprove) return null;
    if (!_pending.hasKey) return 'klavidor.approval.problem.noKey';
    if (_pending.keyChanged) return 'klavidor.approval.keyChanged';
    return _pending.triesLeft <= 0 ? 'klavidor.approval.noTries' : 'klavidor.approval.problem.phraseMismatch';
  }

  @override
  Widget build(BuildContext context) {
    final list = ref.watch(wordListProvider).value ?? const <String>[];
    if (_fingerprint case final fingerprint?) {
      return SyncSheetFrame(
        icon: const Icon(Icons.devices_rounded),
        title: context.t('klavidor.approval.sheet'),
        actions: [FilledButton(onPressed: () => Navigator.of(context).pop(), child: Text(context.t('export.close')))],
        children: [
          SheetText(context.t('klavidor.approval.sent')),
          FingerprintView(fingerprint: fingerprint, showQr: false, numbered: true),
        ],
      );
    }
    final blocked = _blocked;
    final entry = blocked == null && !_over;
    final completions = _atEnd ? approvalWordCompletions(_unfinished, list) : const <String>[];
    return PopScope(
      canPop: !_busy,
      child: SyncSheetFrame(
        icon: const Icon(Icons.devices_rounded),
        title: context.t('klavidor.approval.sheet'),
        actions: [
          if (_over && !_unsent)
            FilledButton(onPressed: () => Navigator.of(context).pop(), child: Text(context.t('export.close')))
          else ...[
            TextButton(
              style: TextButton.styleFrom(foregroundColor: context.palette.error),
              onPressed: _busy ? null : _deny,
              child: Text(context.t('klavidor.approval.deny')),
            ),
            if (!_over) FilledButton(onPressed: _ready ? _approve : null, child: Text(context.t('klavidor.approval.approve'))),
          ],
        ],
        children: [
          Text(klavidorRequestTitle(context, _pending.deviceKind), style: AppType.h6),
          KlavidorCallsItself(name: _pending.deviceName),
          // A server that names no network gets no line for one
          if (_pending.ip.isNotEmpty) SheetText(context.t('klavidor.approval.address', {'ip': plainNetwork(_pending.ip)})),
          SheetText(context.t('klavidor.approval.age', {'minutes': _pending.age.inMinutes})),
          if (ref.read(klavidorApprovalsProvider.notifier).clockWrong)
            AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.approval.clock'))),
          if (entry) ...[
            Text(context.t('klavidor.approval.type'), style: AppType.body1),
            TextField(
              key: const ValueKey('approval-words'),
              controller: _words,
              enabled: !_busy,
              minLines: 1,
              maxLines: 3,
              keyboardType: TextInputType.text,
              // The phrase is one time's secret: the keyboard neither corrects it nor learns it
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              textInputAction: TextInputAction.done,
              onSubmitted: (_) {
                if (_ready) unawaited(_approve());
              },
              decoration: InputDecoration(
                labelText: context.t('klavidor.approval.words'),
                helperText: context.t('klavidor.approval.count', {'count': _typedWords.length}),
              ),
            ),
            if (completions.isNotEmpty)
              Wrap(
                spacing: 8,
                runSpacing: 4,
                children: [
                  for (final word in completions)
                    ActionChip(
                      key: ValueKey('approval-completion-$word'),
                      label: Text(word),
                      onPressed: _busy ? null : () => _complete(word),
                    ),
                ],
              ),
            AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.approval.differ'))),
            if (_ways case final ways? when _proofAsked ?? false)
              FreshProofFields(
                code: _code,
                password: _password,
                mode: _mode,
                onMode: (mode) => setState(() => _mode = mode),
                passwordAllowed: ways.password,
                passkeyAllowed: ways.passkey,
                enabled: !_busy,
                onSend: _mailProof,
                sent: _sent,
                canSend: ways.mail,
              ),
          ],
          if (blocked != null && !_over) AppAlert(severity: AlertSeverity.error, child: Text(context.t(blocked))),
          // "Denied" is said only once the server has the denial
          if (_error case final error? when !_unsent) AppAlert(severity: AlertSeverity.error, child: Text(_errorText(error))),
          if (_unsent) AppAlert(severity: AlertSeverity.error, child: Text(context.t('klavidor.approval.denyUnsent'))),
          if (_busy) const LinearProgressIndicator(),
        ],
      ),
    );
  }
}
