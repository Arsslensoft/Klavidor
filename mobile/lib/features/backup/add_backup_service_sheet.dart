import 'dart:async';

import 'package:collection/collection.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../models/backup_service.dart';
import '../../models/custom_field.dart';
import '../../models/json.dart' show unset;
import '../../models/website_rule.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../accounts/websites_editor.dart';
import '../convert/type_change.dart';
import '../fields/custom_fields_editor.dart';
import '../fields/unsaved_guard.dart';
import '../sync/klavidor/km_kinds.dart' show KmKind;
import 'backup_codes.dart';
import 'code_import_button.dart';
import 'code_readers.dart';

/// Adds a service's backup codes, `AddBackupServiceDialog.tsx`: the
/// service, filled in with [initialName] when the coverage card asks for
/// one, and the codes, pasted or read from a file. With [change], an item of
/// another type is being changed into recovery codes: the new service starts
/// from its draft.
Future<void> showAddBackupServiceSheet(BuildContext context, {String initialName = '', TypeChange? change}) => showAppBottomSheet<void>(
  context,
  label: context.t('addBackup.title'),
  // A drag would close it without asking about what was typed
  enableDrag: false,
  builder: (_) => AddBackupServiceSheet(initialName: initialName, change: change),
);

/// The sheet [showAddBackupServiceSheet] opens. Saving adds the service
/// through the vault controller, which says so in a toast, and closes it.
class AddBackupServiceSheet extends ConsumerStatefulWidget {
  const AddBackupServiceSheet({super.key, this.initialName = '', this.change});

  final String initialName;

  /// The change of type this form finishes; its draft is what the new service starts from.
  final TypeChange? change;

  @override
  ConsumerState<AddBackupServiceSheet> createState() => _AddBackupServiceSheetState();
}

class _AddBackupServiceSheetState extends ConsumerState<AddBackupServiceSheet> {
  late final BackupService? _initial = widget.change?.draft<BackupService>();

  /// The draft's codes as the field shows them: untouched, they are saved as the draft has them, spaces and used marks included.
  late final String _draftCodes = [for (final code in _initial?.codes ?? const <BackupCode>[]) code.code].join('\n');
  late final _name = TextEditingController(text: _initial?.serviceName ?? widget.initialName);
  late final _codes = TextEditingController(text: _draftCodes);
  late final _displayName = TextEditingController(text: _initial?.name ?? '');

  /// The draft's note, shown to be checked when it has one.
  late final _note = TextEditingController(text: _initial?.note ?? '');
  late final _websites = WebsitesDraft(_initial?.rules ?? const []);

  /// The custom fields, as the editor last gave them.
  late var _fields = <CustomField>[...?_initial?.fields];
  late final _openedWebsites = _websites.rules;
  late final _openedFields = _fields;
  var _saving = false;

  /// Text recognition misreads now and then, so its codes get a reminder to check them.
  bool _imported = false;

  @override
  void initState() {
    super.initState();
    _websites.addListener(() => setState(() {}));
    // Read now, before anything is typed
    _openedWebsites;
    _openedFields;
  }

  @override
  void dispose() {
    _name.dispose();
    _displayName.dispose();
    _note.dispose();
    _websites.dispose();
    _codes.dispose();
    super.dispose();
  }

  void _addImported(List<String> codes) {
    _codes.text = [_codes.text.trim(), ...codes].where((part) => part.isNotEmpty).join('\n');
    setState(() => _imported = true);
  }

  void _save(List<String> parsed) {
    final name = _name.text.trim();
    if (name.isEmpty || parsed.isEmpty || !_websites.isValid) return;
    if ((widget.change, _initial) case (final change?, final draft?)) return unawaited(_change(change, draft, name, parsed));
    unawaited(
      ref
          .read(vaultControllerProvider.notifier)
          .addBackupService(name, parsed, name: _displayName.text.trim(), websites: _websites.rules, fields: _fields),
    );
    Navigator.of(context).pop();
  }

  /// The draft with what the form says in it, saved in the item's place; the sheet stays, filled in, when it isn't.
  Future<void> _change(TypeChange change, BackupService draft, String serviceName, List<String> parsed) async {
    if (_saving) return;
    final held = {for (final code in draft.codes) code.code: code};
    final made = websitesOf(_websites.rules);
    final name = _displayName.text.trim();
    final note = _note.text.trim();
    final edited = draft.copyWith(
      serviceName: serviceName,
      name: name.isEmpty ? unset : name,
      note: note.isEmpty ? unset : note,
      codes: [for (final code in parsed) held[code] ?? BackupCode(code: code)],
      websites: made.websites ?? unset,
      uris: made.uris ?? unset,
      fields: _fields,
    );
    setState(() => _saving = true);
    final saved = await saveTypeChange(context, ref, change, edited);
    if (!mounted) return;
    setState(() => _saving = false);
    if (saved) closeSaved(context);
  }

  bool _typed() => widget.change != null
      ? _name.text != (_initial?.serviceName ?? '') ||
            _codes.text != _draftCodes ||
            _displayName.text != (_initial?.name ?? '') ||
            _note.text != (_initial?.note ?? '') ||
            !const ListEquality<WebsiteRule>().equals(_websites.rules, _openedWebsites) ||
            !const ListEquality<CustomField>().equals(_fields, _openedFields)
      : _name.text != widget.initialName ||
            _codes.text.isNotEmpty ||
            _displayName.text.isNotEmpty ||
            _websites.rules.isNotEmpty ||
            _fields.isNotEmpty;

  @override
  Widget build(BuildContext context) => UnsavedGuard(changed: _typed, busy: () => _saving, child: _form(context));

  Widget _form(BuildContext context) {
    final p = context.palette;
    final b = context.bmc;
    final change = widget.change;
    final parsed = change != null && _codes.text == _draftCodes ? [for (final code in _initial!.codes) code.code] : parseCodes(_codes.text);
    final canSave = !_saving && _name.text.trim().isNotEmpty && parsed.isNotEmpty && _websites.isValid;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DialogHeading(icon: const Icon(Icons.confirmation_number_outlined), title: context.t('addBackup.title')),
        Flexible(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(24, 0, 24, 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(context.t('addBackup.body'), style: AppType.body2.copyWith(color: p.textSecondary)),
                const SizedBox(height: 18),
                if (change != null) ...[TypeChangeNotice(change: change), const SizedBox(height: 16)],
                TextField(
                  enableIMEPersonalizedLearning: false,
                  controller: _name,
                  autofocus: change == null,
                  textCapitalization: TextCapitalization.words,
                  textInputAction: TextInputAction.next,
                  onChanged: (_) => setState(() {}),
                  decoration: InputDecoration(
                    labelText: context.t('addBackup.field.serviceName'),
                    hintText: context.t('addBackup.field.serviceNamePlaceholder'),
                  ),
                ),
                const SizedBox(height: 16),
                TextField(
                  enableIMEPersonalizedLearning: false,
                  controller: _displayName,
                  textCapitalization: TextCapitalization.words,
                  textInputAction: TextInputAction.next,
                  decoration: InputDecoration(
                    labelText: context.t('accounts.field.name'),
                    hintText: context.t('accounts.field.nameBackupPlaceholder'),
                  ),
                ),
                const SizedBox(height: 16),
                SectionLabel(context.t('accounts.websites.title'), padding: const EdgeInsets.fromLTRB(4, 0, 4, 8)),
                WebsitesEditor(draft: _websites, hintId: 'accounts.websites.hint.recovery'),
                const SizedBox(height: 16),
                TextField(
                  enableIMEPersonalizedLearning: false,
                  controller: _codes,
                  minLines: 5,
                  maxLines: 12,
                  keyboardType: TextInputType.multiline,
                  autocorrect: false,
                  enableSuggestions: false,
                  onChanged: (_) => setState(() {}),
                  style: AppType.mono(fontSize: 13, color: p.text),
                  decoration: InputDecoration(
                    labelText: context.t('addBackup.field.codes'),
                    hintText: context.t('addBackup.field.codesPlaceholder'),
                    hintMaxLines: 4,
                    alignLabelWithHint: true,
                  ),
                ),
                const SizedBox(height: 16),
                CodeImportButton(onCodes: _addImported),
                // Only text recognition and PDFium make the mistakes this warns of
                if (_imported && (ref.watch(readsPicturesProvider) || ref.watch(readsPdfsProvider))) ...[
                  const SizedBox(height: 16),
                  AppAlert(severity: AlertSeverity.info, child: Text(context.t('codeImport.check'))),
                ],
                if (parsed.isNotEmpty) ...[
                  const SizedBox(height: 16),
                  FadeIn(
                    duration: const Duration(milliseconds: 300),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          context.t('addBackup.detected', {'count': parsed.length}),
                          style: AppType.caption.copyWith(color: p.textSecondary),
                        ),
                        const SizedBox(height: 8),
                        Wrap(
                          spacing: 6,
                          runSpacing: 6,
                          children: [
                            for (final code in parsed)
                              PopIn(
                                key: ValueKey(code),
                                duration: const Duration(milliseconds: 350),
                                child: Container(
                                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                                  decoration: BoxDecoration(color: b.raised, borderRadius: BorderRadius.circular(10)),
                                  child: Text(code, style: AppType.mono(fontSize: 12, color: p.text)),
                                ),
                              ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ],
                if (_codes.text.trim().isNotEmpty && parsed.isEmpty) ...[
                  const SizedBox(height: 16),
                  AppAlert(severity: AlertSeverity.warning, child: Text(context.t('addBackup.noDetected'))),
                ],
                if (_initial?.note != null) ...[
                  const SizedBox(height: 16),
                  TextField(
                    enableIMEPersonalizedLearning: false,
                    controller: _note,
                    minLines: 2,
                    maxLines: 6,
                    textCapitalization: TextCapitalization.sentences,
                    decoration: InputDecoration(labelText: context.t('accountSheet.note'), alignLabelWithHint: true),
                  ),
                ],
                const SizedBox(height: 16),
                CustomFieldsEditor(kind: KmKind.backupCodes, fields: _fields, onChanged: (next) => _fields = next),
              ],
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(20, 8, 20, 16),
          child: Wrap(
            alignment: WrapAlignment.end,
            spacing: 10,
            runSpacing: 8,
            children: [
              TextButton(
                style: TextButton.styleFrom(foregroundColor: p.text),
                onPressed: () => Navigator.of(context).maybePop(),
                child: Text(context.t('addBackup.cancel')),
              ),
              FilledButton(
                onPressed: canSave ? () => _save(parsed) : null,
                child: Text(context.t('addBackup.save', {'count': parsed.length})),
              ),
            ],
          ),
        ),
      ],
    );
  }
}
