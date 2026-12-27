import 'dart:async';

import 'package:collection/collection.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../../core/providers.dart';
import '../../i18n/messages.dart';
import '../../models/safe_code.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../export/space_export.dart';
import '../generator/word_list.dart';
import '../spaces/hidden_passwords.dart';
import 'safe_code_otp.dart';

/// Displays the in-person QR code for sharing a [SafeCode] alongside a live
/// preview of the current words and 6-digit code so both people verify their
/// screens match immediately.
Future<void> showSafeCodeShareSheet(BuildContext context, SafeCode safeCode) => showAppBottomSheet<void>(
  context,
  label: context.t('safeCodes.share.title'),
  builder: (_) => SafeCodeShareSheet(safeCodeId: safeCode.id),
);

class SafeCodeShareSheet extends ConsumerStatefulWidget {
  const SafeCodeShareSheet({super.key, required this.safeCodeId});

  final String safeCodeId;

  @override
  ConsumerState<SafeCodeShareSheet> createState() => _SafeCodeShareSheetState();
}

class _SafeCodeShareSheetState extends ConsumerState<SafeCodeShareSheet> {
  // Memoize URI only when unblocked, keyed on non-secret metadata so live updates/rotations
  // refresh immediately and blocked sheets never build or pin the secret URI.
  (String, int?, int?, int, String, String)? _uriKey;
  String? _uri;

  String? _uriFor(SafeCode code) {
    final key = (code.id, code.rotatedAt, code.updatedAt, code.period, code.name, code.wordlist);
    if (_uriKey == key) return _uri;
    _uriKey = key;
    try {
      _uri = buildSafeCodeUri(code);
    } on FormatException {
      _uri = null;
    }
    return _uri;
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final code = ref.watch(vaultControllerProvider.select((s) => s.safeCodes.firstWhereOrNull((c) => c.id == widget.safeCodeId)));
    if (code == null) {
      _uriKey = null;
      _uri = null;
      return Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          DialogHeading(icon: const Icon(Icons.qr_code_2_rounded), title: context.t('safeCodes.share.title')),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 20),
            child: AppAlert(severity: AlertSeverity.warning, child: Text(context.t('safeCodes.missing'))),
          ),
        ],
      );
    }
    final exportRule = ref.watch(spaceExportRuleProvider);
    final blocked = hidesSecretsOf(ref, code) || exportRule.forbids(code.spaceId) || exportRule.unknown(code.spaceId);
    final uri = blocked ? null : _uriFor(code);
    if (blocked) {
      _uriKey = null;
      _uri = null;
    }

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DialogHeading(icon: const Icon(Icons.qr_code_2_rounded), title: context.t('safeCodes.share.title')),
        Flexible(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 20),
            child: blocked || uri == null
                ? AppAlert(severity: AlertSeverity.warning, child: Text(context.t('safeCodes.share.blocked')))
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Text(context.t('safeCodes.share.intro', {'name': code.name}), style: AppType.body2.copyWith(color: p.textSecondary)),
                      const SizedBox(height: 16),
                      Center(
                        child: Container(
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(16)),
                          child: QrImageView(
                            data: uri,
                            version: QrVersions.auto,
                            size: 230,
                            backgroundColor: Colors.white,
                            errorCorrectionLevel: QrErrorCorrectLevel.M,
                          ),
                        ),
                      ),
                      const SizedBox(height: 16),
                      _LiveSharePreview(code: code),
                      const SizedBox(height: 12),
                      AppAlert(
                        severity: AlertSeverity.info,
                        child: Text(
                          context.t(code.isCompatibilityMode ? 'safeCodes.share.interopCompat' : 'safeCodes.share.interopStandard'),
                        ),
                      ),
                    ],
                  ),
          ),
        ),
      ],
    );
  }
}

/// Isolated 1-second ticking preview so [QrImageView] never repaints every second.
class _LiveSharePreview extends ConsumerStatefulWidget {
  const _LiveSharePreview({required this.code});

  final SafeCode code;

  @override
  ConsumerState<_LiveSharePreview> createState() => _LiveSharePreviewState();
}

class _LiveSharePreviewState extends ConsumerState<_LiveSharePreview> {
  Timer? _ticker;
  int _nowSec = 0;

  @override
  void initState() {
    super.initState();
    _nowSec = _currentSec();
    _ticker = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) setState(() => _nowSec = _currentSec());
    });
  }

  int _currentSec() => ref.read(clockProvider)().millisecondsSinceEpoch ~/ 1000;

  @override
  void dispose() {
    _ticker?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final wordlist = ref.watch(wordListProvider).value ?? const <String>[];
    final snap = safeCodeSnapshotAt(widget.code, _nowSec, wordlist);

    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: p.paper,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: p.divider),
      ),
      child: Column(
        children: [
          Text(
            context.t('safeCodes.share.verifyNow'),
            style: AppType.caption.copyWith(color: p.textSecondary),
            textAlign: TextAlign.center,
          ),
          const SizedBox(height: 6),
          if (snap.formattedWords case final words?)
            Text(
              words,
              style: AppType.h3.copyWith(color: p.text, fontWeight: FontWeight.w700),
              textAlign: TextAlign.center,
            ),
          const SizedBox(height: 4),
          Text(
            snap.formattedDigits,
            style: AppType.mono().copyWith(fontSize: 20, color: p.primary, fontWeight: FontWeight.w600),
          ),
        ],
      ),
    );
  }
}
