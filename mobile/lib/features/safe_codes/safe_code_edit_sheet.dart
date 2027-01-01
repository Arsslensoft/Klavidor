import 'dart:async';

import 'package:collection/collection.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/ids.dart';
import '../../core/providers.dart';
import '../../core/toasts.dart';
import '../../i18n/messages.dart';
import '../../models/custom_field.dart';
import '../../models/json.dart';
import '../../models/safe_code.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../accounts/otp.dart';
import '../accounts/tag_input.dart';
import '../export/space_export.dart';
import '../fields/custom_fields_editor.dart';
import '../fields/unsaved_guard.dart';
import '../generator/word_list.dart';
import '../settings/prefs.dart';
import '../spaces/hidden_passwords.dart';
import '../sync/klavidor/km_kinds.dart';
import '../sync/space_picker.dart';
import '../sync/sync_merge.dart' show canonical;
import '../vault/owner_check.dart';
import 'safe_code_otp.dart';
import 'safe_code_share_sheet.dart';
import 'safe_code_sheet.dart';

/// Opens the sheet that creates a new Safe Code, imports one from a scanned QR
/// URI ([imported]), or edits an existing [safeCode].
Future<void> showSafeCodeEditSheet(BuildContext context, {SafeCode? safeCode, SafeCode? imported}) => showAppBottomSheet<void>(
  context,
  label: context.t(
    imported != null
        ? 'safeCodes.import.title'
        : safeCode == null
        ? 'safeCodes.new.title'
        : 'safeCodes.edit.title',
  ),
  enableDrag: false,
  builder: (_) => SafeCodeEditSheet(safeCode: safeCode, imported: imported),
);

class SafeCodeEditSheet extends ConsumerStatefulWidget {
  const SafeCodeEditSheet({super.key, this.safeCode, this.imported});

  final SafeCode? safeCode;

  /// Pre-parsed Safe Code from a scanned `otpauth://` QR link.
  final SafeCode? imported;

  @override
  ConsumerState<SafeCodeEditSheet> createState() => _SafeCodeEditSheetState();
}

class _SafeCodeEditSheetState extends ConsumerState<SafeCodeEditSheet> {
  late final String _newId = newUuid();
  late final TextEditingController _name;
  late final TextEditingController _note;
  late final String _secret;
  late final bool _invalidImportedSecret;
  late bool _compatMode;
  late String _wordlist;
  late List<String> _tags;
  late List<CustomField> _customFields;
  String? _spaceId;
  CollectionPick? _collection;
  String? _initialSnapshot;
  SafeCode? _opened;
  var _saving = false;
  var _verifiedMatch = false;

  /// The code of the vault that is the scanned one, when it holds it: saving it again would make a second item of one code.
  SafeCode? _held;

  /// The person's own code with the scanned secret that changes at another pace: the other phone switched its mode since.
  SafeCode? _changed;

  /// The person's own codes when the scan opened, which a scanned one of the same name can replace ([_namesake]). A shared space's
  /// code is left out: its rotated secret comes by syncing.
  var _own = const <SafeCode>[];

  bool get _isEditing => widget.safeCode != null;
  bool get _isImported => widget.imported != null && widget.safeCode == null;

  @override
  void initState() {
    super.initState();
    final seed = widget.safeCode ?? widget.imported;
    _name = TextEditingController(text: seed?.name ?? '');
    _note = TextEditingController(text: seed?.note ?? '');
    if (_isImported) {
      final valid = seed != null && isValidSecret(seed.secret);
      _invalidImportedSecret = !valid;
      _secret = valid ? seed.secret : '';
    } else {
      _invalidImportedSecret = false;
      _secret = seed != null && isValidSecret(seed.secret) ? seed.secret : generateSafeCodeSecret();
    }
    if (_isImported && !_invalidImportedSecret) {
      final codes = ref.read(vaultControllerProvider).safeCodes;
      final hidden = ref.read(hiddenPasswordsProvider);
      final scanned = _plainSecret(_secret);
      final same = [
        for (final code in codes)
          if (_plainSecret(code.secret) == scanned && !hidden.hides(code)) code,
      ];
      _held = same.firstWhereOrNull((code) => code.period == seed!.period && code.wordlist == seed.wordlist);
      _own = [
        for (final code in codes)
          if ((code.spaceId ?? '').isEmpty) code,
      ];
      _changed = same.firstWhereOrNull(_own.contains);
    }
    _compatMode = seed?.isCompatibilityMode ?? false;
    _wordlist = seed?.wordlist ?? safeCodeDefaultWordlist;
    _tags = [...?seed?.tags];
    _customFields = [...?seed?.fields];
    _spaceId = seed?.spaceId;
    _opened = widget.safeCode;
    _initialSnapshot = _snapshotJson(_buildDraft());
  }

  static String _plainSecret(String secret) => normalizeSecret(secret).replaceAll('=', '');

  /// The person's own code with the name typed: most likely this one, before its secret was rotated. None when two have the name,
  /// as replacing the wrong one would lose its secret.
  SafeCode? get _namesake {
    final name = _name.text.trim().toLowerCase();
    if (name.isEmpty) return null;
    final named = _own.where((code) => code.name.trim().toLowerCase() == name);
    return named.length == 1 ? named.single : null;
  }

  /// Whether anything but the name was typed, which replacing a code drops.
  bool _typedMore() {
    final draft = _buildDraft();
    return _collection != null || _snapshotJson(draft.copyWith(name: widget.imported?.name.trim())) != _initialSnapshot;
  }

  @override
  void dispose() {
    _name.dispose();
    _note.dispose();
    super.dispose();
  }

  String _snapshotJson(SafeCode code) => canonical(code.toJson()..remove('id'));

  bool _unsaved() => _collection != null || _snapshotJson(_buildDraft()) != _initialSnapshot;

  SafeCode? _liveExisting() {
    final seed = widget.safeCode;
    if (seed == null) return null;
    return ref.read(vaultControllerProvider).safeCodes.firstWhereOrNull((c) => c.id == seed.id) ?? seed;
  }

  bool _spaceLockedFor(SafeCode? live) {
    if (live == null || (live.spaceId ?? '').isEmpty) return false;
    final exportRule = ref.read(spaceExportRuleProvider);
    return ref.read(hiddenPasswordsProvider).hides(live) || exportRule.forbids(live.spaceId) || exportRule.unknown(live.spaceId);
  }

  /// The code's own period while the switch stands where it opened: one made elsewhere may rotate at neither of the two.
  int _periodFor(SafeCode? existing) {
    final seed = widget.safeCode ?? widget.imported;
    if (_compatMode != (seed?.isCompatibilityMode ?? false)) {
      return _compatMode ? safeCodeCompatibilityPeriod : safeCodeDefaultPeriod;
    }
    return existing?.period ?? seed?.period ?? safeCodeDefaultPeriod;
  }

  SafeCode _buildDraft({SafeCode? live}) {
    final existing = live ?? _liveExisting();
    final trimmedNote = _note.text.trim();
    final period = _periodFor(existing);
    final locked = _spaceLockedFor(existing);
    final effectiveSpaceId = locked ? existing!.spaceId : _spaceId;
    if (existing != null) {
      return existing.copyWith(
        name: _name.text.trim(),
        period: period,
        wordlist: _wordlist,
        note: trimmedNote.isEmpty ? unset : trimmedNote,
        tags: _tags.isEmpty ? unset : _tags,
        spaceId: effectiveSpaceId ?? unset,
        fields: _customFields,
      );
    }
    return SafeCode(
      id: _newId,
      name: _name.text.trim(),
      secret: _secret,
      period: period,
      wordlist: _wordlist,
      note: trimmedNote.isEmpty ? null : trimmedNote,
      tags: _tags.isEmpty ? null : _tags,
      spaceId: effectiveSpaceId,
      addedAt: 0,
      fields: _customFields,
    );
  }

  Future<void> _save() async {
    if (_saving || _invalidImportedSecret) return;
    final live = _liveExisting();
    final spaceLocked = _spaceLockedFor(live);
    final draft = _buildDraft(live: live);
    if (!draft.isComplete) return;
    setState(() => _saving = true);
    try {
      final vault = ref.read(vaultControllerProvider.notifier);
      final ok = _isEditing
          ? await vault.updateSafeCode(draft, from: live, opened: _opened, collection: spaceLocked ? null : _collection)
          : await vault.addSafeCode(draft, collection: _collection);
      if (!ok || !mounted) return;
      final root = Navigator.of(context, rootNavigator: true).context;
      final shouldOfferShare = !_isEditing && !_isImported && (_spaceId == null || _spaceId!.isEmpty);
      var allowShare = shouldOfferShare;
      if (shouldOfferShare && ref.read(prefsProvider).askBeforeSecret) {
        allowShare = await ref.read(ownerCheckProvider)(context, ref, context.t('safeCodes.share.revealConfirm'));
        if (!mounted) return;
      }
      closeSaved(context);
      // Right after creating a new Safe Code locally, offer the QR share sheet (honoring askBeforeSecret).
      if (allowShare && root.mounted) {
        unawaited(showSafeCodeShareSheet(root, draft));
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  /// Gives [held] the scanned secret, and keeps its note, tags and fields.
  Future<void> _replace(SafeCode held) async {
    if (_saving) return;
    if (_typedMore()) {
      final discard = await showConfirmDialog(
        context,
        title: context.t('app.unsaved.title'),
        body: Text(context.t('app.unsaved.body')),
        confirmLabel: context.t('app.unsaved.discard'),
        cancelLabel: context.t('app.unsaved.keep'),
      );
      if (!discard || !mounted) return;
    }
    setState(() => _saving = true);
    try {
      final live = ref.read(vaultControllerProvider).safeCodes.firstWhereOrNull((code) => code.id == held.id);
      if (live == null) return;
      final ok = await ref
          .read(vaultControllerProvider.notifier)
          .rotateSafeCode(live, _secret, period: _periodFor(null), wordlist: _wordlist);
      if (!ok || !mounted) return;
      ref.read(toastsProvider.notifier).show(context.t('safeCodes.import.replaced', {'name': live.name}));
      closeSaved(context);
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  void _openHeld(SafeCode held) {
    final root = Navigator.of(context, rootNavigator: true).context;
    closeSaved(context);
    unawaited(showSafeCodeSheet(root, held));
  }

  @override
  Widget build(BuildContext context) {
    if (_held case final held?) {
      return Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          DialogHeading(icon: const Icon(Icons.verified_user_outlined), title: context.t('safeCodes.import.title')),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                AppAlert(severity: AlertSeverity.info, child: Text(context.t('safeCodes.import.held', {'name': held.name}))),
                FilledButton(
                  style: largeButtonStyle,
                  onPressed: () => _openHeld(held),
                  child: Text(context.t('safeCodes.import.openHeld')),
                ),
              ],
            ),
          ),
        ],
      );
    }
    final paceChanged = _changed;
    final namesake = paceChanged ?? _namesake;
    final live = widget.safeCode == null
        ? null
        : ref.watch(vaultControllerProvider.select((s) => s.safeCodes.firstWhereOrNull((c) => c.id == widget.safeCode!.id))) ??
              widget.safeCode;
    final exportRule = ref.watch(spaceExportRuleProvider);
    final secretHidden = live != null && hidesSecretsOf(ref, live);
    final spaceLocked =
        live != null &&
        (live.spaceId ?? '').isNotEmpty &&
        (secretHidden || exportRule.forbids(live.spaceId) || exportRule.unknown(live.spaceId));
    final draft = _buildDraft(live: live);
    final changed = _unsaved();
    final allTags = {for (final c in ref.watch(vaultControllerProvider.select((s) => s.safeCodes))) ...?c.tags}.toList()..sort();

    final canSave = !_invalidImportedSecret && draft.isComplete && !_saving && (!_isEditing || changed) && (!_isImported || _verifiedMatch);

    return UnsavedGuard(
      changed: _unsaved,
      busy: () => _saving,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          DialogHeading(
            icon: const Icon(Icons.verified_user_outlined),
            title: context.t(
              _isImported
                  ? 'safeCodes.import.title'
                  : _isEditing
                  ? 'safeCodes.edit.title'
                  : 'safeCodes.new.title',
            ),
          ),
          Flexible(
            child: SingleChildScrollView(
              padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  if (_invalidImportedSecret)
                    AppAlert(severity: AlertSeverity.error, child: Text(context.t('safeCodes.import.invalidSecret')))
                  else if (_isImported)
                    _LiveImportPreview(code: draft, verified: _verifiedMatch, onVerifiedChanged: (v) => setState(() => _verifiedMatch = v)),
                  if (namesake != null) ...[
                    AppAlert(
                      severity: AlertSeverity.warning,
                      child: Text(
                        context.t(paceChanged != null ? 'safeCodes.import.changed' : 'safeCodes.import.namesake', {'name': namesake.name}),
                      ),
                    ),
                    FilledButton(
                      style: largeButtonStyle,
                      onPressed: _verifiedMatch && !_saving ? () => unawaited(_replace(namesake)) : null,
                      child: Text(context.t('safeCodes.import.replace', {'name': namesake.name})),
                    ),
                  ],
                  TextField(
                    enableIMEPersonalizedLearning: false,
                    controller: _name,
                    textCapitalization: TextCapitalization.words,
                    onChanged: (_) => setState(() {}),
                    decoration: InputDecoration(
                      labelText: context.t('safeCodes.field.name'),
                      hintText: context.t('safeCodes.field.nameHint'),
                    ),
                  ),
                  TextField(
                    enableIMEPersonalizedLearning: false,
                    controller: _note,
                    minLines: 2,
                    maxLines: 5,
                    textCapitalization: TextCapitalization.sentences,
                    onChanged: (_) => setState(() {}),
                    decoration: InputDecoration(
                      labelText: context.t('safeCodes.field.note'),
                      hintText: context.t('safeCodes.field.noteHint'),
                      alignLabelWithHint: true,
                    ),
                  ),
                  Group(
                    children: [
                      GroupRow(
                        first: true,
                        icon: const Icon(Icons.timer_outlined),
                        primary: context.t('safeCodes.field.compatMode'),
                        secondary: context.t('safeCodes.field.compatModeHint'),
                        control: Switch(value: _compatMode, onChanged: _isImported ? null : (v) => setState(() => _compatMode = v)),
                      ),
                    ],
                  ),
                  CustomFieldsEditor(
                    kind: KmKind.safeCode,
                    fields: _customFields,
                    onChanged: (next) => setState(() => _customFields = next),
                    hideSecrets: secretHidden,
                  ),
                  if (!spaceLocked)
                    SpacePicker(
                      entryId: live?.id,
                      value: _spaceId,
                      picked: _collection,
                      onChanged: (id, picked) => setState(() {
                        _spaceId = id;
                        _collection = picked;
                      }),
                    ),
                  TagInput(value: _tags, onChanged: (tags) => setState(() => _tags = tags), suggestions: allTags),
                  if (namesake != null)
                    OutlinedButton(
                      style: largeButtonStyle,
                      onPressed: canSave ? () => unawaited(_save()) : null,
                      child: Text(context.t('safeCodes.import.keepBoth')),
                    )
                  else
                    FilledButton(
                      style: largeButtonStyle,
                      onPressed: canSave ? () => unawaited(_save()) : null,
                      child: Text(context.t(_isImported ? 'safeCodes.import.save' : 'safeCodes.save')),
                    ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Live 1-second ticking verification box during QR import so both phones stay
/// in sync even across a 30s or 5-minute window rollover.
class _LiveImportPreview extends ConsumerStatefulWidget {
  const _LiveImportPreview({required this.code, required this.verified, required this.onVerifiedChanged});

  final SafeCode code;
  final bool verified;
  final ValueChanged<bool> onVerifiedChanged;

  @override
  ConsumerState<_LiveImportPreview> createState() => _LiveImportPreviewState();
}

class _LiveImportPreviewState extends ConsumerState<_LiveImportPreview> {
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
    final preview = safeCodeSnapshotAt(widget.code, _nowSec, wordlist);

    return Material(
      color: p.paper,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: p.divider),
      ),
      clipBehavior: Clip.antiAlias,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: [
            Text(
              context.t('safeCodes.import.verifyHeading'),
              style: AppType.body2.copyWith(color: p.text, fontWeight: FontWeight.w600),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 8),
            if (preview.formattedWords case final words?)
              Text(
                words,
                style: AppType.h3.copyWith(color: p.text, fontWeight: FontWeight.w700),
              ),
            const SizedBox(height: 4),
            Text(
              preview.formattedDigits,
              style: AppType.mono().copyWith(fontSize: 22, color: p.primary, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 10),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              value: widget.verified,
              onChanged: (v) => widget.onVerifiedChanged(v == true),
              title: Text(context.t('safeCodes.import.confirmMatch'), style: AppType.body2),
            ),
          ],
        ),
      ),
    );
  }
}
