import 'dart:async';

import 'package:collection/collection.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart' show DateFormat;
import 'package:material_ui/material_ui.dart';

import '../../core/providers.dart';
import '../../core/toasts.dart';
import '../../i18n/messages.dart';
import '../../models/safe_code.dart';
import '../../platform/secret_clipboard.dart';
import '../../ui/ui.dart';
import '../../vault/new_ids.dart';
import '../../vault/vault_controller.dart';
import '../convert/change_type_sheet.dart';
import '../export/space_export.dart';
import '../fields/custom_fields_view.dart';
import '../generator/word_list.dart';
import '../links/linked_items_section.dart';
import '../settings/prefs.dart';
import '../spaces/hidden_passwords.dart';
import '../spaces/read_only_notice.dart';
import '../vault/last_used.dart';
import '../vault/owner_check.dart';
import 'safe_code_edit_sheet.dart';
import 'safe_code_otp.dart';
import 'safe_code_share_sheet.dart';

/// Opens a Safe Code's live verification sheet.
Future<void> showSafeCodeSheet(BuildContext context, SafeCode safeCode) => showAppBottomSheet<void>(
  context,
  label: safeCode.name,
  builder: (_) => SafeCodeSheet(safeCodeId: safeCode.id),
  inDetailPane: true,
);

/// Formats remaining seconds as `m:ss` (e.g. `4:12`) for periods >= 60s, or `24s` for 30s compatibility mode.
String formatRemainingTime(int seconds, {required int period}) {
  if (period < 60) return '${seconds}s';
  final m = seconds ~/ 60;
  final s = (seconds % 60).toString().padLeft(2, '0');
  return '$m:$s';
}

/// Live call-verification sheet for a [SafeCode].
///
/// The 1-second countdown ticker lives inside [_LiveSafeCodeCard] so static
/// sections (`LinkedItemsSection`, `CustomFieldsView`, buttons) never rebuild
/// every second.
class SafeCodeSheet extends ConsumerStatefulWidget {
  const SafeCodeSheet({super.key, required this.safeCodeId});

  final String safeCodeId;

  @override
  ConsumerState<SafeCodeSheet> createState() => _SafeCodeSheetState();
}

class _SafeCodeSheetState extends ConsumerState<SafeCodeSheet> {
  String get _id => _at = ref.read(newIdsProvider.notifier).current(_at);
  late String _at = widget.safeCodeId;

  Future<void> _copy(String text, String messageId) async {
    if (await ref.read(secretClipboardProvider).copy(text) && mounted) {
      ref.read(lastUsedProvider.notifier).record(_id);
      ref.read(toastsProvider.notifier).show(context.t(messageId));
    }
  }

  Future<void> _share(SafeCode code) async {
    if (ref.read(prefsProvider).askBeforeSecret) {
      final reason = context.t('safeCodes.share.revealConfirm');
      if (!await ref.read(ownerCheckProvider)(context, ref, reason) || !mounted) return;
    }
    if (mounted) unawaited(showSafeCodeShareSheet(context, code));
  }

  Future<void> _rotate(SafeCode code) async {
    final inSpace = code.spaceId != null && code.spaceId!.isNotEmpty;
    final confirmed = await showConfirmDialog(
      context,
      icon: const Icon(Icons.refresh_rounded),
      title: context.t('safeCodes.rotate.title'),
      body: Text(
        ref.read(hiddenPasswordsProvider).keysWaitFor(code)
            ? context.t('safeCodes.rotate.bodyWaits', {'name': code.name, 'space': shownSpaceName(ref, code.spaceId!)})
            : context.t(inSpace ? 'safeCodes.rotate.bodySpace' : 'safeCodes.rotate.bodyLocal', {'name': code.name}),
      ),
      confirmLabel: context.t('safeCodes.rotate.confirm'),
      cancelLabel: context.t('safeCodes.cancel'),
    );
    if (!confirmed || !mounted) return;
    final nextSecret = generateSafeCodeSecret();
    final ok = await ref.read(vaultControllerProvider.notifier).rotateSafeCode(code, nextSecret);
    if (!ok || !mounted) return;
    final waits = ref.read(hiddenPasswordsProvider).keysWaitFor(code);
    ref
        .read(toastsProvider.notifier)
        .show(
          waits
              ? context.t('safeCodes.rotate.doneWaits', {'name': shownSpaceName(ref, code.spaceId!)})
              : context.t('safeCodes.rotate.done'),
        );
    // For offline QR-shared codes, immediately open the new QR so relatives can re-scan.
    if (!inSpace) {
      final updated = ref.read(vaultControllerProvider).safeCodes.firstWhereOrNull((c) => c.id == _id);
      if (updated != null && mounted) unawaited(_share(updated));
    }
  }

  Future<void> _delete(SafeCode code) async {
    final confirmed = await showConfirmDialog(
      context,
      icon: const Icon(Icons.delete_outline_rounded),
      title: context.t('safeCodes.delete.title'),
      body: Text(context.t('safeCodes.delete.body', {'name': code.name})),
      confirmLabel: context.t('safeCodes.delete.confirm'),
      cancelLabel: context.t('safeCodes.cancel'),
    );
    if (!confirmed || !mounted) return;
    Navigator.of(context).pop();
    await ref.read(vaultControllerProvider.notifier).deleteSafeCode(code);
  }

  @override
  Widget build(BuildContext context) {
    ref.watch(newIdsProvider);
    final p = context.palette;
    final id = _at = followedId(ref, _at);
    final code = ref.watch(vaultControllerProvider.select((state) => state.safeCodes.firstWhereOrNull((c) => c.id == id)));
    if (code == null) {
      return Padding(
        padding: const EdgeInsets.all(24),
        child: Text(context.t('safeCodes.missing'), style: AppType.body1.copyWith(color: p.textSecondary)),
      );
    }

    final locale = Localizations.localeOf(context).toLanguageTag();
    final readOnly = refusesWriteOf(ref, code);
    final secretHidden = hidesSecretsOf(ref, code);
    final exportRule = ref.watch(spaceExportRuleProvider);
    final shareBlocked = secretHidden || exportRule.forbids(code.spaceId) || exportRule.unknown(code.spaceId);

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DialogHeading(icon: const Icon(Icons.verified_user_outlined), title: code.name),
        Flexible(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _LiveSafeCodeCard(
                  code: code,
                  onCopyWords: (words) => unawaited(_copy(words, 'safeCodes.copied.words')),
                  onCopyDigits: (digits) => unawaited(_copy(digits, 'safeCodes.copied.digits')),
                ),
                const SizedBox(height: 12),
                if (shareBlocked)
                  AppAlert(severity: AlertSeverity.info, child: Text(context.t('safeCodes.share.blocked')))
                else
                  FilledButton.icon(
                    style: largeButtonStyle,
                    icon: const Icon(Icons.qr_code_2_rounded),
                    onPressed: () => unawaited(_share(code)),
                    label: Text(context.t('safeCodes.share')),
                  ),
                if (code.note case final note? when note.isNotEmpty) ...[
                  const SizedBox(height: 12),
                  SectionLabel(context.t('safeCodes.note')),
                  Padding(
                    padding: const EdgeInsets.fromLTRB(6, 0, 6, 0),
                    child: Text(note, style: AppType.body2.copyWith(color: p.text)),
                  ),
                ],
                if (code.rotatedAt case final rotatedAt?) ...[
                  const SizedBox(height: 10),
                  Padding(
                    padding: const EdgeInsets.fromLTRB(6, 0, 6, 0),
                    child: Text(
                      context.t('safeCodes.rotatedOn', {
                        'date': DateFormat.yMMMd(locale).format(DateTime.fromMillisecondsSinceEpoch(rotatedAt)),
                      }),
                      style: AppType.caption.copyWith(color: p.textSecondary),
                    ),
                  ),
                ],
                if (code.tags case final tags? when tags.isNotEmpty)
                  Padding(
                    padding: const EdgeInsets.fromLTRB(6, 10, 6, 0),
                    child: Text(tags.join(' · '), style: AppType.caption.copyWith(color: p.textSecondary)),
                  ),
                CustomFieldsView(fields: code.fields, hideSecrets: secretHidden),
                LinkedItemsSection(entry: code),
                const SizedBox(height: 16),
                SpaceLine(entry: code),
                ItemSpaceNotice(entry: code),
                if (readOnly)
                  const SpaceReadOnlyNotice()
                else ...[
                  if (!secretHidden) ...[
                    OutlinedButton.icon(
                      style: largeButtonStyle,
                      icon: const Icon(Icons.refresh_rounded),
                      onPressed: () => unawaited(_rotate(code)),
                      label: Text(context.t('safeCodes.rotate')),
                    ),
                    const SizedBox(height: 8),
                  ],
                  OutlinedButton(
                    style: largeButtonStyle,
                    onPressed: () => unawaited(showSafeCodeEditSheet(context, safeCode: code)),
                    child: Text(context.t('safeCodes.edit')),
                  ),
                  const SizedBox(height: 8),
                  Group(
                    children: [
                      if (canChangeType(ref, code)) changeTypeRow(context, onTap: () => unawaited(startTypeChange(context, ref, code))),
                      GroupRow(
                        first: !canChangeType(ref, code),
                        icon: const Icon(Icons.delete_outline_rounded),
                        primary: context.t('safeCodes.delete'),
                        danger: true,
                        onTap: () => unawaited(_delete(code)),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }
}

/// Isolated 1-second ticking live code card with per-window HMAC memoization.
class _LiveSafeCodeCard extends ConsumerStatefulWidget {
  const _LiveSafeCodeCard({required this.code, required this.onCopyWords, required this.onCopyDigits});

  final SafeCode code;
  final ValueChanged<String> onCopyWords;
  final ValueChanged<String> onCopyDigits;

  @override
  ConsumerState<_LiveSafeCodeCard> createState() => _LiveSafeCodeCardState();
}

class _LiveSafeCodeCardState extends ConsumerState<_LiveSafeCodeCard> {
  Timer? _ticker;
  int _nowSec = 0;

  // Non-secret cache key for active HMAC outputs (never duplicates plaintext secret on the heap).
  (String, int?, int?, int, int, int, bool)? _cacheKey;
  SafeCodeSnapshot? _cached;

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

  SafeCodeSnapshot _snapshotFor(SafeCode code, List<String> wordlist) {
    final counter = safeCodeCounter(code.period, _nowSec);
    final showPrev = showPreviousSafeCode(code, _nowSec);
    final remaining = safeCodeSecondsRemaining(code.period, _nowSec);
    final key = (code.id, code.rotatedAt, code.updatedAt, code.period, counter, wordlist.length, showPrev);
    final hit = _cached;
    if (_cacheKey == key && hit != null) {
      return SafeCodeSnapshot(
        digits: hit.digits,
        words: hit.words,
        secondsRemaining: remaining,
        period: hit.period,
        previousDigits: hit.previousDigits,
        previousWords: hit.previousWords,
      );
    }
    final computed = safeCodeSnapshotAt(code, _nowSec, wordlist);
    _cacheKey = key;
    _cached = computed;
    return computed;
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final code = widget.code;
    final wordlist = ref.watch(wordListProvider).value ?? const <String>[];
    final snapshot = _snapshotFor(code, wordlist);
    final progress = code.period > 0 ? (snapshot.secondsRemaining / code.period).clamp(0.0, 1.0) : 0.0;
    final urgent = snapshot.secondsRemaining <= (code.isCompatibilityMode ? 5 : 20);
    final mono = AppType.mono();

    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: p.paper,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: p.divider),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          Text(
            context.t('safeCodes.prompt'),
            style: AppType.caption.copyWith(color: p.textSecondary),
            textAlign: TextAlign.center,
          ),
          const SizedBox(height: 12),
          if (snapshot.formattedWords case final words?) ...[
            InkWell(
              borderRadius: BorderRadius.circular(10),
              onTap: () => widget.onCopyWords(words),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                // One line, smaller when it has to be: two lines would leave the dot hanging at the end of the first
                child: FittedBox(
                  fit: BoxFit.scaleDown,
                  child: Text(
                    words,
                    style: AppType.h2.copyWith(color: p.text, fontWeight: FontWeight.w700, letterSpacing: 0.4),
                    maxLines: 1,
                  ),
                ),
              ),
            ),
            const SizedBox(height: 8),
          ],
          InkWell(
            borderRadius: BorderRadius.circular(10),
            onTap: () => widget.onCopyDigits(snapshot.digits),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
              child: Text(
                snapshot.formattedDigits,
                style: mono.copyWith(fontSize: 28, fontWeight: FontWeight.w600, letterSpacing: 3, color: p.primary),
                textAlign: TextAlign.center,
              ),
            ),
          ),
          const SizedBox(height: 16),
          ClipRRect(
            borderRadius: BorderRadius.circular(4),
            child: LinearProgressIndicator(
              value: progress,
              minHeight: 6,
              backgroundColor: p.divider,
              valueColor: AlwaysStoppedAnimation<Color>(urgent ? p.warning : p.primary),
            ),
          ),
          const SizedBox(height: 8),
          SizedBox(
            width: double.infinity,
            child: Wrap(
              alignment: WrapAlignment.spaceBetween,
              spacing: 12,
              runSpacing: 4,
              children: [
                Text(
                  context.t(code.isCompatibilityMode ? 'safeCodes.mode.compat' : 'safeCodes.mode.standard'),
                  style: AppType.caption.copyWith(color: p.textSecondary),
                ),
                Text(
                  context.t('safeCodes.renewsIn', {'time': formatRemainingTime(snapshot.secondsRemaining, period: code.period)}),
                  style: mono.copyWith(fontSize: 12, color: urgent ? p.warning : p.textSecondary),
                ),
              ],
            ),
          ),
          if (snapshot.previousDigits case final prevDigits?) ...[
            const SizedBox(height: 12),
            Divider(color: p.divider, height: 1),
            const SizedBox(height: 10),
            Text(
              snapshot.formattedPreviousWords != null
                  ? context.t('safeCodes.previousBoth', {
                      'words': snapshot.formattedPreviousWords!,
                      'digits': formatSafeCodeDigits(prevDigits),
                    })
                  : context.t('safeCodes.previousDigits', {'digits': formatSafeCodeDigits(prevDigits)}),
              style: AppType.caption.copyWith(color: p.textSecondary),
              textAlign: TextAlign.center,
            ),
          ],
        ],
      ),
    );
  }
}
