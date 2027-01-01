import 'dart:async';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:klavidor_core/features/reports/strength/strength.dart' show estimateStrength;
import 'package:material_ui/material_ui.dart';
import 'package:pdf/pdf.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../../core/providers.dart';
import '../../i18n/messages.dart';
import '../../platform/files.dart';
import '../../platform/printer.dart';
import '../../ui/ui.dart';
import '../../vault/qr_transfer.dart';
import '../../vault/vault_controller.dart';
import '../generator/generator.dart' show PassphraseChoices, SecureByteSource, generatePassphrase;
import '../generator/word_list.dart';
import '../lock/master_password.dart';
import '../lock/password_strength.dart';
import '../settings/auto_lock.dart';
import '../spaces/hidden_passwords.dart';
import '../spaces/remembered_export_policies.dart';
import '../vault/owner_check.dart';
import 'qr_items.dart';
import 'qr_printout.dart';
import 'space_export.dart';
import 'transfer_widgets.dart';

/// Shows the open vault as QR codes for another phone, `QRExportDialog.tsx`.
Future<void> showQrExportSheet(BuildContext context) =>
    showAppBottomSheet<void>(context, label: context.t('qrExport.title'), builder: (_) => const QrExportSheet());

/// The largest side of a code on screen. A full chunk makes a code near
/// version 40 at error correction L, the densest there is.
const qrCodeMaxSize = 420.0;

/// What a screen keeps round a code: the gap above the sheet, its handle, the home bar and the code's quiet zone.
const _aroundCode = 130.0;

/// The smallest a code is drawn for a low screen's sake: under this it is scrolled to instead.
const _qrCodeMinSize = 160.0;

/// Screens lower than this have no room for a whole code between the sheet's heading and buttons.
const _lowScreen = 600.0;

/// How many words the password Klavidor makes for a transfer has.
const _phraseWords = 6;

/// The estimator's lowest score a password the person picks may have.
const _minScore = 3;

/// The key of the password Klavidor made for the codes, for tests.
const qrPhraseKey = ValueKey('qr-phrase');

/// The QR export sheet: encrypted by default or plain, then the codes one
/// after another, each numbered, to scan on the other phone or print all at
/// once. An encrypted export is opened by a password of six words Klavidor
/// makes, or by one the person picks, which has to be long and hard to guess:
/// the codes can be printed, and a printed page can be guessed at for years.
/// Before they are made the person shows it is them ([checkOwner]). An
/// encrypted export counts as the vault's latest backup.
class QrExportSheet extends ConsumerStatefulWidget {
  const QrExportSheet({super.key});

  @override
  ConsumerState<QrExportSheet> createState() => _QrExportSheetState();
}

class _QrExportSheetState extends ConsumerState<QrExportSheet> {
  ExportMode _mode = ExportMode.encrypted;
  String _password = '';
  String _confirm = '';

  /// Whether the person types their own password, rather than using [_phrase].
  bool _own = false;

  final _source = SecureByteSource();

  /// The password Klavidor made, once the word list is read.
  String? _phrase;

  /// The password the codes on screen were made with, when Klavidor made it.
  String? _madeWith;

  /// Whether [_madeWith] is on screen, in the codes' place: one picture of the screen never holds both.
  bool _showPassword = false;
  bool _loading = false;
  String? _error;

  /// What the codes were made from, once they are; null on the password step.
  QrPrintout? _made;

  /// Whether the encrypted codes left out items of server spaces whose policy isn't known: a partial backup, which Vault
  /// health doesn't count.
  bool _partial = false;
  List<QrCode> _codes = const [];
  int _active = 0;
  bool _printing = false;

  /// The kinds of item the codes carry beside the codes of accounts, all of them until one is switched off.
  final Set<QrItemKind> _kinds = {...QrItemKind.values};

  bool get _encrypted => _mode == ExportMode.encrypted;
  bool get _mismatch => _confirm.isNotEmpty && _password != _confirm;
  bool get _canGenerate =>
      !_loading && (!_encrypted || (_own ? _password.isNotEmpty && _confirm.isNotEmpty && !_mismatch : _phrase != null));

  /// Picks between the person's own password and the one Klavidor made.
  void _useOwn(bool own) => setState(() {
    _own = own;
    _password = '';
    _confirm = '';
    _error = null;
  });

  /// What is wrong with the password the person typed, or null. A password is measured here, where it is set.
  Future<String?> _ownProblem(String password, String confirm) async {
    if (password != confirm) return 'export.error.mismatch';
    if (!masterPasswordLongEnough(password)) return 'qrExport.error.weak';
    try {
      final data = await ref.read(strengthDataProvider.future);
      return estimateStrength(password, data: data).score < _minScore ? 'qrExport.error.weak' : null;
    } catch (_) {
      // A password that can't be measured opens no codes
      return 'qrExport.error.unchecked';
    }
  }

  Future<void> _generate() async {
    if (_loading) return;
    final encrypted = _encrypted;
    final own = _own;
    final password = !encrypted ? '' : (own ? _password : _phrase);
    if (password == null) return;
    if (encrypted && own) {
      final problem = await _ownProblem(password, _confirm);
      if (!mounted) return;
      if (problem != null) {
        setState(() => _error = context.t(problem));
        return;
      }
    }
    // Every code's secret leaves in them, encrypted or not: whoever holds the open vault shows it is them first
    setState(() => _error = null);
    if (!await ref.read(ownerCheckProvider)(context, ref, context.t('export.confirm')) || !mounted) return;
    setState(() => _loading = true);
    // What the vault remembers of the spaces' policies is read as it opens, and the export follows it once it is
    await ref.read(rememberedExportPoliciesProvider.notifier).ready;
    if (!mounted) return;
    final vault = ref.read(vaultControllerProvider);
    // The items of a space that forbids export, or of a server space whose rules aren't known, stay out
    final scoped = qrScoped(vault, _kinds);
    final exportable = ExportableVault.of(scoped, ref.read(spaceExportRuleProvider));
    // A login whose password a space hides from this member stays out, and so does a passkey whose key a space keeps
    final items = qrItemsOf(exportable, scoped.contacts, ref.read(hiddenPasswordsProvider)).forTransfer(encrypted: encrypted);
    // Codes that leave items out for want of their rules are a partial backup, and no full backup was made
    final partial = encrypted && exportable.unknown > 0;
    final now = ref.read(clockProvider)();
    try {
      final chunks = encrypted
          ? await exportVaultQr(exportable.accounts, exportable.backupServices, password, items: items)
          : exportVaultQrPlaintext(exportable.accounts, exportable.backupServices, items: items);
      if (!mounted) return;
      setState(() {
        _made = QrPrintout(
          chunks: chunks,
          encrypted: encrypted,
          accounts: exportable.accounts.length,
          services: exportable.backupServices.length,
          items: items.count,
          exportedAt: now,
        );
        _codes = [for (final chunk in chunks) QrCode.fromData(data: chunk, errorCorrectLevel: QrErrorCorrectLevel.L)];
        _active = 0;
        _partial = partial;
        _madeWith = encrypted && !own ? password : null;
        _showPassword = _madeWith != null;
        _password = '';
        _confirm = '';
        _phrase = null;
      });
    } on QrTransferTooLarge {
      // Nothing was made, so it is no backup either
      if (mounted) setState(() => _error = context.t('qrExport.error.tooLarge'));
    } catch (error) {
      if (mounted) setState(() => _error = '$error');
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  void _show(int index) {
    if (index < 0 || index >= _codes.length || index == _active) return;
    setState(() => _active = index);
  }

  /// Prints every code through the system's print dialog, or, on a phone
  /// that can't print, hands the PDF to the share sheet.
  Future<void> _print() async {
    final made = _made;
    if (made == null || _printing) return;
    final printer = ref.read(printerProvider);
    final files = ref.read(fileServiceProvider);
    final holds = ref.read(autoLockHoldsProvider);
    setState(() => _printing = true);
    try {
      final fonts = await QrPdfFonts.load();
      Future<Uint8List> layout(PdfPageFormat format) => buildQrPdf(made, format, fonts);
      if (await printer.canPrint()) {
        // The print dialog hides the app; it mustn't lock behind it.
        await holds.withHeld(() => printer.printPdf(name: qrPrintTitle(made), layout: layout));
      } else {
        await files.shareFile('klavidor-qr-export.pdf', await layout(PdfPageFormat.a4), mimeType: 'application/pdf');
      }
    } catch (_) {
      // The dialog failed to open; the codes are still on screen to print again.
    } finally {
      if (mounted) setState(() => _printing = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final made = _made;
    // Read before the buttons are built, as Generate waits for the words
    final words = ref.watch(wordListProvider);
    ref.watch(strengthDataProvider);
    if (made == null) {
      if (words.value case final list?) {
        _phrase ??= generatePassphrase(_source, list, const PassphraseChoices(words: _phraseWords));
      }
      // Without the word list the person can only pick a password
      if (words.hasError) _own = true;
    }
    return TransferSheet(
      // With the codes on screen, the heading and the buttons of a phone held sideways leave them too little
      scrollsWhole: made != null && !_showPassword && MediaQuery.sizeOf(context).height < _lowScreen,
      icon: Icons.qr_code_2_rounded,
      title: context.t('qrExport.title'),
      actions: [
        // Once the codes are made there is nothing left to cancel
        SheetCloseButton(label: context.t(made == null ? 'export.cancel' : 'qrExport.done')),
        if (made == null)
          FilledButton.icon(
            onPressed: _canGenerate ? _generate : null,
            icon: const Icon(Icons.qr_code_2_rounded, size: 20),
            // Deriving the key from the password takes a few seconds
            label: Text(_loading ? '\u{2026}' : context.t('qrExport.generate')),
          )
        else if (_showPassword)
          FilledButton.icon(
            onPressed: () => setState(() => _showPassword = false),
            icon: const Icon(Icons.qr_code_2_rounded, size: 20),
            label: Text(context.t('qrExport.phrase.toCodes')),
          )
        else
          FilledButton.icon(
            onPressed: _printing ? null : _print,
            icon: const Icon(Icons.print_outlined, size: 20),
            label: Text(context.t('qrExport.print')),
          ),
      ],
      children: switch ((made, _madeWith)) {
        (null, _) => _passwordStep(context),
        (final made?, final phrase?) when _showPassword => _phraseStep(context, made, phrase),
        (final made?, _) => _codesStep(context, made),
      },
    );
  }

  List<Widget> _passwordStep(BuildContext context) {
    final p = context.palette;
    final vault = ref.watch(vaultControllerProvider);
    final rule = ref.watch(spaceExportRuleProvider);
    final hidden = ref.watch(hiddenPasswordsProvider);
    final scoped = qrScoped(vault, _kinds);
    final exportable = ExportableVault.of(scoped, rule);
    final items = qrItemsOf(exportable, scoped.contacts, hidden).forTransfer(encrypted: _encrypted);
    // The kinds the vault holds that the codes could carry, each a switch with how many it has
    final carriable = ExportableVault.of(vault, rule);
    int countOf(QrItemKind kind) => kind.countIn(carriable, hidden, vault.contacts);
    final held = [
      for (final kind in QrItemKind.values)
        if (countOf(kind) > 0 && (kind != QrItemKind.passkeys || _encrypted)) kind,
    ];
    final accounts = exportable.accounts.length;
    final services = exportable.backupServices.length;
    return spaced([
      Text(
        context.t('qrExport.body', {'accountCount': accounts, 'serviceCount': services}),
        style: AppType.body2.copyWith(color: p.textSecondary),
      ),
      ExportModeControl(value: _mode, semanticLabel: context.t('qrExport.title'), onChanged: (mode) => setState(() => _mode = mode)),
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          if (_encrypted) TransferTag(context.t('export.chip.encrypted'), tone: TagTone.accent),
          TransferTag(context.t('export.chip.accounts', {'count': accounts})),
          if (services > 0) TransferTag(context.t('export.chip.backupServices', {'count': services})),
          if (items.count > 0) TransferTag(context.t('qrExport.chip.items', {'count': items.count})),
        ],
      ),
      // What a space's rules keep out of the codes, by space, and the server spaces whose rules haven't been read
      for (final MapEntry(:key, :value) in exportable.blocked.entries)
        AppAlert(severity: AlertSeverity.info, child: Text(context.t('export.cxf.space', {'count': value, 'name': key}))),
      if (exportable.unknown > 0)
        AppAlert(
          severity: AlertSeverity.warning,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(context.t('export.space.unknown', {'count': exportable.unknown})),
              if (_encrypted) Padding(padding: const EdgeInsets.only(top: 4), child: Text(context.t('export.space.partial'))),
            ],
          ),
        ),
      if (held.isNotEmpty) ...[
        SectionLabel(context.t('qrExport.items')),
        Group(
          children: [
            for (final (i, kind) in held.indexed)
              GroupRow(
                first: i == 0,
                primary: context.t(kind.chipId, {'count': countOf(kind)}),
                control: Semantics(
                  label: context.t(kind.chipId, {'count': countOf(kind)}),
                  child: AppSwitch(
                    value: _kinds.contains(kind),
                    onChanged: _loading ? null : (on) => setState(() => on ? _kinds.add(kind) : _kinds.remove(kind)),
                  ),
                ),
              ),
          ],
        ),
      ],
      if (items.hasPrivateKeys)
        AppAlert(
          severity: AlertSeverity.warning,
          child: Text(context.t(_encrypted ? 'qrExport.privateKeys.encrypted' : 'qrExport.privateKeys.plain')),
        ),
      if (!_encrypted && countOf(QrItemKind.passkeys) > 0 && _kinds.contains(QrItemKind.passkeys))
        AppAlert(severity: AlertSeverity.info, child: Text(context.t('qrExport.passkeysPlain', {'count': countOf(QrItemKind.passkeys)}))),
      // Attached files and the accounts kept on a security key never travel by QR code; the rest of the vault needs a file export
      if (vault.files.isNotEmpty || vault.notes.any((note) => note.files.isNotEmpty) || vault.keyAccounts.isNotEmpty)
        AppAlert(severity: AlertSeverity.info, child: Text(context.t('qrExport.leftOut'))),
      if (_encrypted) Divider(height: 1, color: p.divider),
      if (_error != null) AppAlert(severity: AlertSeverity.error, child: Text(_error!)),
      if (_encrypted && !_own) ...[
        SectionLabel(context.t('qrExport.phrase.label')),
        _Phrase(_phrase),
        Text(context.t('qrExport.phrase.note'), style: AppType.body2.copyWith(color: p.textSecondary)),
        Wrap(
          spacing: 8,
          children: [
            TextButton.icon(
              style: smallButtonStyle,
              onPressed: _loading ? null : () => setState(() => _phrase = null),
              icon: const Icon(Icons.refresh_rounded, size: 18),
              label: Text(context.t('qrExport.phrase.new')),
            ),
            TextButton(
              style: smallButtonStyle,
              onPressed: _loading ? null : () => _useOwn(true),
              child: Text(context.t('qrExport.phrase.own')),
            ),
          ],
        ),
      ],
      if (_encrypted && _own) ...[
        PasswordField(
          label: context.t('export.field.password'),
          helperText: context.t('qrExport.password.rule'),
          enabled: !_loading,
          autofocus: true,
          textInputAction: TextInputAction.next,
          onChanged: (value) => setState(() => _password = value),
        ),
        PasswordStrengthBar(password: _password, master: true),
        PasswordField(
          label: context.t('export.field.confirm'),
          errorText: _mismatch ? context.t('export.field.mismatch') : null,
          enabled: !_loading,
          revealable: false,
          onChanged: (value) => setState(() => _confirm = value),
          onSubmitted: (_) {
            if (!_loading && _password.isNotEmpty && !_mismatch) unawaited(_generate());
          },
        ),
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: TextButton(
            style: smallButtonStyle,
            onPressed: _loading ? null : () => _useOwn(false),
            child: Text(context.t('qrExport.phrase.use')),
          ),
        ),
      ],
      if (_loading) WorkingNote(caption: context.t('qrExport.generating')),
    ]);
  }

  /// The password Klavidor made, with no code beside it.
  List<Widget> _phraseStep(BuildContext context, QrPrintout made, String phrase) => [
    AppAlert(severity: AlertSeverity.success, child: Text(context.t('qrExport.ready', {'total': made.chunks.length}))),
    const SizedBox(height: 16),
    SectionLabel(context.t('qrExport.phrase.label')),
    const SizedBox(height: 8),
    _Phrase(phrase),
    const SizedBox(height: 8),
    Text(context.t('qrExport.phrase.keep'), style: AppType.caption.copyWith(color: context.palette.textSecondary)),
    if (_partial) ...[
      const SizedBox(height: 16),
      AppAlert(severity: AlertSeverity.warning, child: Text(context.t('export.space.partial'))),
    ],
  ];

  List<Widget> _codesStep(BuildContext context, QrPrintout made) {
    final total = made.chunks.length;
    final chunk = made.chunks[_active];
    final label = context.t('qrExport.chunkLabel', {'index': _active + 1, 'total': total});
    return [
      AppAlert(severity: AlertSeverity.success, child: Text(context.t('qrExport.ready', {'total': total}))),
      if (_madeWith != null)
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: TextButton(
            style: smallButtonStyle,
            onPressed: () => setState(() => _showPassword = true),
            child: Text(context.t('qrExport.phrase.show')),
          ),
        ),
      if (_partial) ...[
        const SizedBox(height: 16),
        AppAlert(severity: AlertSeverity.warning, child: Text(context.t('export.space.partial'))),
      ],
      if (total > 1) ...[const SizedBox(height: 16), _ChunkSteps(total: total, active: _active, onSelect: _show)],
      const SizedBox(height: 16),
      GestureDetector(
        // Swiping across the code pages through them, as the arrows below do.
        onHorizontalDragEnd: (details) {
          final velocity = details.primaryVelocity ?? 0;
          if (velocity < -200) _show(_active + 1);
          if (velocity > 200) _show(_active - 1);
        },
        child: Container(
          // The white round the code is its quiet zone
          padding: const EdgeInsets.all(20),
          decoration: BoxDecoration(
            // Always black on white, whatever the scheme, so any camera reads it.
            color: Colors.white,
            borderRadius: BorderRadius.circular(appRadius),
            border: Border.all(color: context.bmc.line2),
          ),
          child: Column(
            children: [
              AnimatedSwitcher(
                duration: Motion.reduced(context) ? Duration.zero : const Duration(milliseconds: 200),
                child: Semantics(
                  key: ValueKey(_active),
                  image: true,
                  label: label,
                  // As large as the card and the screen have room for: the more pixels a module gets, the easier a camera reads
                  // it, and it reads nothing of a code that isn't on screen whole
                  child: LayoutBuilder(
                    builder: (context, constraints) => QrImageView.withQr(
                      qr: _codes[_active],
                      size: math.min(
                        math.min(constraints.maxWidth, qrCodeMaxSize),
                        math.max(MediaQuery.sizeOf(context).height - _aroundCode, _qrCodeMinSize),
                      ),
                      padding: EdgeInsets.zero,
                      backgroundColor: Colors.white,
                      eyeStyle: const QrEyeStyle(eyeShape: QrEyeShape.square, color: Colors.black),
                      dataModuleStyle: const QrDataModuleStyle(dataModuleShape: QrDataModuleShape.square, color: Colors.black),
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 8),
              ExcludeSemantics(
                child: Text(
                  label,
                  style: AppType.caption.copyWith(color: AppPalette.light.textSecondary, fontWeight: FontWeight.w600),
                ),
              ),
              const SizedBox(height: 2),
              ExcludeSemantics(
                child: Opacity(
                  opacity: 0.6,
                  child: Text(
                    '${chunk.substring(0, math.min(32, chunk.length))}…',
                    textAlign: TextAlign.center,
                    style: AppType.mono(fontSize: 10.5, color: AppPalette.light.textSecondary),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
      if (total > 1) ...[
        const SizedBox(height: 8),
        Row(
          children: [
            TextButton.icon(
              style: smallButtonStyle,
              onPressed: _active == 0 ? null : () => _show(_active - 1),
              icon: const Icon(Icons.chevron_left_rounded, size: 20),
              label: Text(context.t('qrExport.prev')),
            ),
            Expanded(
              child: _Dots(total: total, active: _active),
            ),
            TextButton.icon(
              style: smallButtonStyle,
              iconAlignment: IconAlignment.end,
              onPressed: _active == total - 1 ? null : () => _show(_active + 1),
              icon: const Icon(Icons.chevron_right_rounded, size: 20),
              label: Text(context.t('qrExport.next')),
            ),
          ],
        ),
      ],
      const SizedBox(height: 16),
      AppAlert(
        severity: AlertSeverity.info,
        child: Text(total == 1 ? context.t('qrExport.hint.one') : context.t('qrExport.hint', {'total': total}), style: AppType.caption),
      ),
    ];
  }
}

/// The password Klavidor made, to write down; a placeholder while the word list is read.
class _Phrase extends StatelessWidget {
  const _Phrase(this.phrase);

  final String? phrase;

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: p.paper,
        borderRadius: BorderRadius.circular(appRadius),
        border: Border.all(color: p.divider),
      ),
      // Left to right in every language: the words are English
      child: Text(
        phrase ?? '…',
        key: qrPhraseKey,
        textDirection: TextDirection.ltr,
        textAlign: TextAlign.center,
        style: AppType.mono(fontSize: 16, fontWeight: FontWeight.w500, color: p.text),
      ),
    );
  }
}

/// The codes as numbered steps, all done, with the one on screen marked:
/// MUI's Stepper with its labels below. Tapping a step shows its code.
class _ChunkSteps extends StatelessWidget {
  const _ChunkSteps({required this.total, required this.active, required this.onSelect});

  final int total;
  final int active;
  final ValueChanged<int> onSelect;

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final b = context.bmc;
    Widget line(bool show) => Expanded(child: Container(height: 1, color: show ? b.line2 : Colors.transparent));
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (var i = 0; i < total; i++)
          Expanded(
            child: Semantics(
              button: true,
              selected: i == active,
              label: 'QR ${i + 1}',
              excludeSemantics: true,
              onTap: () => onSelect(i),
              child: GestureDetector(
                behavior: HitTestBehavior.opaque,
                onTap: () => onSelect(i),
                child: Column(
                  children: [
                    Row(
                      children: [
                        line(i > 0),
                        Container(
                          width: 24,
                          height: 24,
                          decoration: BoxDecoration(color: i == active ? p.primary : b.accentSoft, shape: BoxShape.circle),
                          child: Icon(Icons.check_rounded, size: 16, color: i == active ? p.onPrimary : b.accentText),
                        ),
                        line(i < total - 1),
                      ],
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'QR ${i + 1}',
                      maxLines: 1,
                      style: AppType.caption.copyWith(
                        color: i == active ? p.text : p.textSecondary,
                        fontWeight: i == active ? FontWeight.w600 : FontWeight.w400,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
      ],
    );
  }
}

/// A dot per code, the one on screen in Azure: MUI's MobileStepper.
class _Dots extends StatelessWidget {
  const _Dots({required this.total, required this.active});

  final int total;
  final int active;

  @override
  Widget build(BuildContext context) => ExcludeSemantics(
    child: Wrap(
      alignment: WrapAlignment.center,
      spacing: 6,
      runSpacing: 6,
      children: [
        for (var i = 0; i < total; i++)
          AnimatedContainer(
            duration: Motion.reduced(context) ? Duration.zero : Motion.colour,
            width: 8,
            height: 8,
            decoration: BoxDecoration(color: i == active ? context.palette.primary : context.bmc.line2, shape: BoxShape.circle),
          ),
      ],
    ),
  );
}
