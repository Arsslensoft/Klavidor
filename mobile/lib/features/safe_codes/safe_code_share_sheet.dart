import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../../core/providers.dart';
import '../../i18n/messages.dart';
import '../../models/safe_code.dart';
import '../../ui/ui.dart';
import '../export/space_export.dart';
import '../generator/word_list.dart';
import '../spaces/hidden_passwords.dart';
import 'safe_code_otp.dart';
import 'safe_code_sheet.dart' show formatRemainingTime;

/// In-person QR sharing sheet for a [SafeCode]: computes the QR URI once so
/// `QrImageView` never rebuilds on the 1-second live verification ticker, and
/// enforces Shared Space export/secret-hiding policies defensively.
Future<void> showSafeCodeShareSheet(BuildContext context, SafeCode safeCode) => showAppBottomSheet<void>(
  context,
  label: context.t('safeCodes.share.title'),
  builder: (_) => SafeCodeShareSheet(safeCode: safeCode),
);

class SafeCodeShareSheet extends ConsumerStatefulWidget {
  const SafeCodeShareSheet({super.key, required this.safeCode});

  final SafeCode safeCode;

  @override
  ConsumerState<SafeCodeShareSheet> createState() => _SafeCodeShareSheetState();
}

class _SafeCodeShareSheetState extends ConsumerState<SafeCodeShareSheet> {
  late final String? _uri;

  @override
  void initState() {
    super.initState();
    String? built;
    try {
      built = buildSafeCodeUri(widget.safeCode);
    } on FormatException {
      built = null;
    }
    _uri = built;
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final code = widget.safeCode;
    final exportRule = ref.watch(spaceExportRuleProvider);
    final blocked = hidesSecretsOf(ref, code) || exportRule.forbids(code.spaceId) || exportRule.unknown(code.spaceId);

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DialogHeading(icon: const Icon(Icons.qr_code_2_rounded), title: context.t('safeCodes.share.title')),
        Flexible(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 20),
            child: blocked || _uri == null
                ? AppAlert(severity: AlertSeverity.warning, child: Text(context.t('safeCodes.share.blocked')))
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Text(
                        context.t('safeCodes.share.intro', {'name': code.name}),
                        style: AppType.body2.copyWith(color: p.textSecondary),
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 16),
                      Center(
                        child: Container(
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(16)),
                          child: QrImageView(
                            data: _uri,
                            version: QrVersions.auto,
                            size: 220,
                            backgroundColor: Colors.white,
                            eyeStyle: const QrEyeStyle(eyeShape: QrEyeShape.square, color: Colors.black),
                            dataModuleStyle: const QrDataModuleStyle(dataModuleShape: QrDataModuleShape.square, color: Colors.black),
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
    final code = widget.code;
    final wordlist = ref.watch(wordListProvider).value ?? const <String>[];
    final snapshot = safeCodeSnapshotAt(code, _nowSec, wordlist);
    final mono = AppType.mono();

    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: p.paper,
        borderRadius: BorderRadius.circular(14),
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
          if (snapshot.formattedWords case final words?)
            Text(
              words,
              style: AppType.h3.copyWith(color: p.text, fontWeight: FontWeight.w700),
            ),
          const SizedBox(height: 4),
          Text(
            snapshot.formattedDigits,
            style: mono.copyWith(fontSize: 22, fontWeight: FontWeight.w600, color: p.primary),
          ),
          const SizedBox(height: 4),
          Text(
            context.t('safeCodes.renewsIn', {'time': formatRemainingTime(snapshot.secondsRemaining, period: code.period)}),
            style: mono.copyWith(fontSize: 12, color: p.textSecondary),
          ),
        ],
      ),
    );
  }
}
