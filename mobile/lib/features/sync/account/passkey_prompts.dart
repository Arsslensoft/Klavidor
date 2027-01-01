/// What opening the vault with a passkey may ask of the person (`KmPasskeyPrompts`): the Secret Key, on a phone that holds
/// none; four groups of the account's fingerprint, when the passkey's copy of the vault key is an old one; whether to open
/// an older copy than this phone has seen; and keeping the Emergency Sheet of a Secret Key just made. Each is a sheet over
/// the one that signs in, and each can be left.
library;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../../crypto/account/fingerprint_check.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../i18n/messages.dart';
import '../../../ui/ui.dart';
import '../klavidor/km_passkey.dart';
import '../klavidor/km_secret_key_entry.dart';
import '../klavidor_flow.dart';
import '../sync_sheet_frame.dart';
import 'account_secret_key_step.dart';
import 'account_support.dart';
import 'emergency_sheet_step.dart';

/// Shows the Emergency Sheet of [sheet]'s new Secret Key; true once the person typed its last group, false when they left.
Future<bool> showNewSecretKeySheet(BuildContext context, KmEmergencySheetText sheet) async {
  final kept = await showAppBottomSheet<bool>(
    context,
    label: context.t('klavidor.acct.secretKey.new.title'),
    isDismissible: false,
    enableDrag: false,
    builder: (context) =>
        EmergencySheetStep(sheet: sheet, onDone: () => Navigator.of(context).pop(true), onCancel: () => Navigator.of(context).pop(false)),
  );
  return kept == true;
}

/// The prompts of a passkey sign-in on the setup sheet, whose [context] they open over.
class AppPasskeyPrompts implements KmPasskeyPrompts {
  AppPasskeyPrompts({required this.context, required this.flow, required this.now});

  final BuildContext context;
  final KmSetupFlow flow;
  final DateTime Function() now;

  @override
  Future<KmSecretKeyV2?> secretKey() async {
    if (!context.mounted) return null;
    return showAppBottomSheet<KmSecretKeyV2>(
      context,
      label: context.t('klavidor.acct.secretKey.field'),
      builder: (context) => _SecretKeyPrompt(server: flow.server, email: flow.email),
    );
  }

  @override
  Future<KmFingerprintAnswer?> fingerprint(KmFingerprintCheck check, {required bool mayHaveNothing}) async {
    if (!context.mounted) return null;
    return showAppBottomSheet<KmFingerprintAnswer>(
      context,
      label: context.t('klavidor.compare.title'),
      isDismissible: false,
      enableDrag: false,
      builder: (context) => _FingerprintPrompt(check: check, mayHaveNothing: mayHaveNothing),
    );
  }

  @override
  Future<bool> takeBackRefusal() async {
    if (!context.mounted) return false;
    final goOn = await showAppBottomSheet<bool>(
      context,
      label: context.t('klavidor.passkeyPrompt.takeBack.title'),
      isDismissible: false,
      enableDrag: false,
      builder: (context) => PopScope(
        canPop: false,
        child: _Warning(
          title: context.t('klavidor.passkeyPrompt.takeBack.title'),
          body: context.t('klavidor.passkeyPrompt.takeBack.body'),
          goOn: context.t('klavidor.passkeyPrompt.takeBack.goOn'),
          onBack: () => Navigator.of(context).pop(false),
          onGoOn: () => Navigator.of(context).pop(true),
        ),
      ),
    );
    return goOn == true;
  }

  @override
  Future<bool> keepNewSecretKey(KmSecretKeyV2 key) async {
    if (!context.mounted) return false;
    final kept = await showNewSecretKeySheet(
      context,
      KmEmergencySheetText(serverUrl: flow.server.toString(), email: flow.email, formattedSecretKey: key.format(), createdAt: now()),
    );
    // Kept aside before it is sent: it is wiped when nothing says whether the server took it, and the sheet just kept may
    // by then be the account's
    if (kept) await flow.secretKeys?.savePending(flow.server, flow.email, key);
    return kept;
  }
}

class _SecretKeyPrompt extends StatefulWidget {
  const _SecretKeyPrompt({required this.server, required this.email});

  final Uri server;
  final String email;

  @override
  State<_SecretKeyPrompt> createState() => _SecretKeyPromptState();
}

class _SecretKeyPromptState extends State<_SecretKeyPrompt> {
  final _text = TextEditingController();
  var _scanning = false;
  Object? _error;

  @override
  void initState() {
    super.initState();
    _text.addListener(() => setState(() {}));
  }

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  void _use() {
    if (_text.text.trim().isEmpty) return;
    try {
      final entry = parseKmSecretKeyEntry(_text.text, expectedVersion: 2);
      try {
        // A sheet of another server or account is not this one's key
        if (!entry.namesAccount(widget.server, widget.email)) throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.mismatch);
        // Its own copy, which whoever asked wipes
        final key = entry.v2;
        Navigator.of(context).pop(key == null ? null : KmSecretKeyV2.fromBytes(key.bytes));
      } finally {
        entry.wipeKey();
      }
    } on KmSecretKeyEntryError catch (e) {
      setState(() => _error = e);
    }
  }

  @override
  Widget build(BuildContext context) => SyncSheetFrame(
    icon: const Icon(Icons.vpn_key_outlined),
    title: context.t('klavidor.acct.secretKey.field'),
    actions: [
      TextButton(
        key: const ValueKey('passkey-secret-key-skip'),
        style: inheritButtonStyle(context),
        onPressed: () => Navigator.of(context).pop(),
        child: Text(context.t('klavidor.passkeyPrompt.skip')),
      ),
      FilledButton(
        key: const ValueKey('passkey-secret-key-use'),
        onPressed: _text.text.trim().isEmpty ? null : _use,
        child: Text(context.t('klavidor.continue')),
      ),
    ],
    children: [
      SheetText(context.t('klavidor.passkeyPrompt.secretKey')),
      if (_error case final error?) AppAlert(severity: AlertSeverity.error, child: Text(accountProblemText(context, error))),
      SecretKeyEntryFields(
        controller: _text,
        enabled: true,
        scanning: _scanning,
        onScanning: (on) => setState(() => _scanning = on),
        onScan: (data) {
          setState(() {
            _scanning = false;
            _text.text = data;
          });
          _use();
        },
        onSubmit: _use,
      ),
    ],
  );
}

class _FingerprintPrompt extends StatefulWidget {
  const _FingerprintPrompt({required this.check, required this.mayHaveNothing});

  final KmFingerprintCheck check;

  /// The account has no password, so the person may have nothing that shows its fingerprint.
  final bool mayHaveNothing;

  @override
  State<_FingerprintPrompt> createState() => _FingerprintPromptState();
}

class _FingerprintPromptState extends State<_FingerprintPrompt> {
  late final List<TextEditingController> _groups = [for (final _ in widget.check.asked) TextEditingController()];

  @override
  void initState() {
    super.initState();
    for (final controller in _groups) {
      controller.addListener(() => setState(() {}));
    }
  }

  @override
  void dispose() {
    for (final controller in _groups) {
      controller.dispose();
    }
    super.dispose();
  }

  var _warning = false;

  bool get _complete => _groups.every((group) => group.text.trim().length == 5);

  @override
  Widget build(BuildContext context) {
    if (_warning) {
      return PopScope(
        canPop: false,
        child: _Warning(
          title: context.t('klavidor.passkeyPrompt.nothing'),
          body: context.t('klavidor.passkeyPrompt.nothingWarning'),
          goOn: context.t('klavidor.passkeyPrompt.nothingGoOn'),
          onBack: () => setState(() => _warning = false),
          onGoOn: () => Navigator.of(context).pop(const KmNothingToCompare()),
        ),
      );
    }
    final asked = widget.check.asked;
    final listed = context.t('klavidor.compare.list', {'head': asked.sublist(0, asked.length - 1).join(', '), 'last': asked.last});
    return PopScope(
      canPop: false,
      child: SyncSheetFrame(
        icon: const Icon(Icons.fingerprint_rounded),
        title: context.t('klavidor.compare.title'),
        actions: [
          TextButton(
            key: const ValueKey('passkey-fingerprint-cancel'),
            style: inheritButtonStyle(context),
            onPressed: () => Navigator.of(context).pop(),
            child: Text(context.t('changePw.cancel')),
          ),
          FilledButton(
            key: const ValueKey('passkey-fingerprint-continue'),
            onPressed: _complete ? () => Navigator.of(context).pop(KmTypedGroups([for (final group in _groups) group.text.trim()])) : null,
            child: Text(context.t('klavidor.continue')),
          ),
        ],
        children: [
          SheetText(context.t('klavidor.passkeyPrompt.fingerprint', {'groups': listed})),
          for (final (index, number) in asked.indexed)
            TextField(
              key: ValueKey('passkey-fingerprint-$number'),
              enableIMEPersonalizedLearning: false,
              controller: _groups[index],
              keyboardType: TextInputType.number,
              inputFormatters: [FilteringTextInputFormatter.digitsOnly],
              autocorrect: false,
              enableSuggestions: false,
              maxLength: 5,
              textInputAction: index < asked.length - 1 ? TextInputAction.next : TextInputAction.done,
              decoration: InputDecoration(labelText: context.t('klavidor.compare.group', {'number': number}), counterText: ''),
              style: AppType.mono(fontSize: 16, color: context.palette.text),
            ),
          if (widget.mayHaveNothing)
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: TextButton(
                key: const ValueKey('passkey-fingerprint-nothing'),
                onPressed: () => setState(() => _warning = true),
                child: Text(context.t('klavidor.passkeyPrompt.nothing')),
              ),
            ),
        ],
      ),
    );
  }
}

/// A warning before the less safe way. Going back is the filled button, so going on is never the default.
class _Warning extends StatelessWidget {
  const _Warning({required this.title, required this.body, required this.goOn, required this.onBack, required this.onGoOn});

  final String title;
  final String body;
  final String goOn;
  final VoidCallback onBack;
  final VoidCallback onGoOn;

  @override
  Widget build(BuildContext context) => SyncSheetFrame(
    icon: const Icon(Icons.warning_amber_rounded),
    title: title,
    actions: [
      TextButton(key: const ValueKey('passkey-warning-go-on'), style: inheritButtonStyle(context), onPressed: onGoOn, child: Text(goOn)),
      FilledButton(key: const ValueKey('passkey-warning-back'), onPressed: onBack, child: Text(context.t('klavidor.passkeyPrompt.back'))),
    ],
    children: [AppAlert(severity: AlertSeverity.warning, child: Text(body))],
  );
}
