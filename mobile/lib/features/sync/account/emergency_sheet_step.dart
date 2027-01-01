/// The Emergency Sheet right after a Secret Key is made: the person prints it or saves it as a PDF, and goes on once they typed
/// the key's last group, so the key is not left behind unread. The same page is printed or saved later from the account's
/// Secret Key sheet.
///
/// Saving keeps no plain copy of the app's own: Android's save dialog takes the bytes, and the file the iOS share sheet needs is
/// deleted as that sheet closes (`platform/files.dart`).
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pdf/pdf.dart';

import '../../../crypto/account/secret_key.dart';
import '../../../i18n/messages.dart';
import '../../../platform/files.dart';
import '../../../platform/printer.dart';
import '../../../ui/ui.dart';
import '../../export/qr_printout.dart' show QrPdfFonts;
import '../../settings/auto_lock.dart';
import '../klavidor/km_secret_key_entry.dart';
import '../sync_sheet_frame.dart';
import 'account_support.dart';
import 'emergency_sheet_pdf.dart';

/// The sheet's words in the app's language, with [sheet]'s server, account and key, and the code that a new device scans.
EmergencySheetPage emergencySheetPage(BuildContext context, KmEmergencySheetText sheet) => EmergencySheetPage(
  title: context.t('klavidor.acct.secretKey.sheet.title'),
  keep: context.t('klavidor.acct.secretKey.sheet.keep'),
  never: context.t('klavidor.acct.secretKey.sheet.never'),
  warning: context.t('klavidor.acct.secretKey.nobody'),
  rows: [
    (label: context.t('klavidor.acct.secretKey.sheet.server'), value: sheet.serverUrl),
    (label: context.t('klavidor.acct.secretKey.sheet.account'), value: sheet.email),
    (label: context.t('klavidor.acct.secretKey.sheet.created'), value: sheet.createdAt.toUtc().toIso8601String().split('T').first),
    (label: context.t('klavidor.acct.secretKey.sheet.key'), value: sheet.formattedSecretKey),
  ],
  qr: sheet.qrText,
  scanHint: context.t('klavidor.acct.secretKey.sheet.scan'),
  passwordLabel: context.t('klavidor.acct.secretKey.sheet.password'),
);

/// What became of printing the sheet. A print the person cancelled keeps nothing.
enum SheetPrint { printed, cancelled, noPrinter }

/// Opens the phone's print dialog for [page].
Future<SheetPrint> printEmergencySheet(WidgetRef ref, EmergencySheetPage page) async {
  final printer = ref.read(printerProvider);
  final holds = ref.read(autoLockHoldsProvider);
  if (!await printer.canPrint()) return SheetPrint.noPrinter;
  final fonts = await QrPdfFonts.load();
  // The print dialog hides the app; it mustn't lock behind it
  final printed = await holds.withHeld(
    () => printer.printPdf(name: 'Klavidor Emergency Sheet', layout: (format) => buildEmergencySheetPdf(page, format, fonts)),
  );
  return printed ? SheetPrint.printed : SheetPrint.cancelled;
}

/// Saves [page] as a PDF where the person chooses.
Future<SaveResult> saveEmergencySheet(WidgetRef ref, EmergencySheetPage page) async {
  final files = ref.read(fileServiceProvider);
  final fonts = await QrPdfFonts.load();
  final bytes = await buildEmergencySheetPdf(page, PdfPageFormat.a4, fonts);
  return files.saveFile('klavidor-emergency-sheet.pdf', bytes, mimeType: 'application/pdf');
}

/// The formatted Secret Key [key], a character at a time with a pause between its groups: a screen reader makes words of
/// them otherwise.
String spelledSecretKey(String key) => key.split('-').map((group) => group.split('').join(' ')).join(', ');

class EmergencySheetStep extends ConsumerStatefulWidget {
  const EmergencySheetStep({super.key, required this.sheet, required this.onDone, this.onCancel});

  final KmEmergencySheetText sheet;

  /// Called once the person typed the key's last group.
  final VoidCallback onDone;

  /// Goes back without using the key; null where there is nothing to go back to.
  final VoidCallback? onCancel;

  @override
  ConsumerState<EmergencySheetStep> createState() => _EmergencySheetStepState();
}

class _EmergencySheetStepState extends ConsumerState<EmergencySheetStep> {
  final _group = TextEditingController();
  late final _secretKey = KmSecretKeyV2.parse(widget.sheet.formattedSecretKey);
  var _busy = false;

  /// Whether the sheet was printed or saved from here.
  var _kept = false;
  Object? _error;
  String? _notice;

  @override
  void initState() {
    super.initState();
    _group.addListener(() => setState(() {}));
  }

  @override
  void dispose() {
    _group.dispose();
    _secretKey.wipeKey();
    super.dispose();
  }

  String get _key => widget.sheet.formattedSecretKey;

  bool get _typed => _secretKey.matchesLastGroup(_group.text);

  /// Whether enough was typed to say it is not the group.
  bool get _wrong => !_typed && _group.text.replaceAll(RegExp(r'[\s-]'), '').length >= _secretKey.lastGroup.length;

  Future<void> _guard(Future<void> Function(EmergencySheetPage page) action) async {
    final page = emergencySheetPage(context, widget.sheet);
    setState(() {
      _busy = true;
      _error = null;
      _notice = null;
    });
    try {
      await action(page);
    } catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _print() => _guard((page) async {
    final printed = await printEmergencySheet(ref, page);
    if (!mounted) return;
    setState(() {
      switch (printed) {
        case SheetPrint.printed:
          _kept = true;
        case SheetPrint.noPrinter:
          _notice = context.t('klavidor.acct.secretKey.noPrinter');
        case SheetPrint.cancelled:
      }
    });
  });

  Future<void> _save() => _guard((page) async {
    final result = await saveEmergencySheet(ref, page);
    if (!mounted || result is SaveCancelled) return;
    setState(() {
      _kept = true;
      _notice = context.t('klavidor.acct.secretKey.saved');
    });
  });

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    return PopScope(
      // Closed by a swipe or the back button, the person would not know what they had just been given
      canPop: false,
      child: SyncSheetFrame(
        icon: const Icon(Icons.vpn_key_outlined),
        title: context.t('klavidor.acct.secretKey.new.title'),
        actions: [
          if (widget.onCancel case final cancel?)
            TextButton(
              key: const ValueKey('emergency-sheet-cancel'),
              style: inheritButtonStyle(context),
              onPressed: _busy ? null : cancel,
              child: Text(context.t('changePw.cancel')),
            ),
          FilledButton(
            key: const ValueKey('emergency-sheet-done'),
            onPressed: _typed && !_busy ? widget.onDone : null,
            child: Text(context.t('klavidor.continue')),
          ),
        ],
        children: [
          SheetText(context.t('klavidor.acct.secretKey.new.body')),
          AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.acct.secretKey.nobody'))),
          if (_error case final error?) AppAlert(severity: AlertSeverity.error, child: Text(accountProblemText(context, error))),
          if (_notice case final notice?) AppAlert(severity: AlertSeverity.info, child: Text(notice)),
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: p.paper,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: p.divider),
            ),
            child: Text(
              _key,
              key: const ValueKey('emergency-sheet-key'),
              semanticsLabel: spelledSecretKey(_key),
              style: AppType.mono(fontSize: 15, color: p.text),
            ),
          ),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              FilledButton.tonalIcon(
                key: const ValueKey('emergency-sheet-print'),
                onPressed: _busy ? null : _print,
                icon: const Icon(Icons.print_outlined, size: 18),
                label: Text(context.t('klavidor.acct.secretKey.print')),
              ),
              FilledButton.tonalIcon(
                key: const ValueKey('emergency-sheet-save'),
                onPressed: _busy ? null : _save,
                icon: const Icon(Icons.picture_as_pdf_outlined, size: 18),
                label: Text(context.t('klavidor.acct.secretKey.save')),
              ),
            ],
          ),
          SheetText(context.t('klavidor.acct.secretKey.saveWarning')),
          SheetText(context.t('klavidor.acct.secretKey.new.groupHint')),
          TextField(
            key: const ValueKey('emergency-sheet-group'),
            enableIMEPersonalizedLearning: false,
            controller: _group,
            autocorrect: false,
            enableSuggestions: false,
            textCapitalization: TextCapitalization.characters,
            textInputAction: TextInputAction.done,
            onSubmitted: (_) {
              if (_typed && !_busy) widget.onDone();
            },
            style: AppType.mono(fontSize: 15, color: p.text),
            decoration: InputDecoration(
              labelText: context.t('klavidor.acct.secretKey.new.group'),
              errorText: _wrong ? context.t('klavidor.acct.secretKey.new.groupWrong') : null,
              errorMaxLines: 3,
            ),
          ),
          if (_typed && !_kept)
            Semantics(
              liveRegion: true,
              child: AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.acct.secretKey.new.notKept'))),
            ),
          if (_busy) const LinearProgressIndicator(),
        ],
      ),
    );
  }
}
