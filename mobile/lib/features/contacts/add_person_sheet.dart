import 'dart:async';

import 'package:collection/collection.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/ids.dart';
import '../../i18n/messages.dart';
import '../../models/contact.dart';
import '../../models/custom_field.dart';
import '../../models/json.dart' show unset;
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../convert/type_change.dart';
import '../fields/custom_fields_editor.dart';
import '../fields/unsaved_guard.dart';
import '../sync/klavidor/km_kinds.dart' show KmKind;
import 'contact_person.dart';

/// Opens the sheet that adds a person with no key. With [change], an item of another type is being changed into a contact: the new
/// contact starts from its draft.
Future<void> showAddPersonSheet(BuildContext context, {TypeChange? change}) => showAppBottomSheet<void>(
  context,
  label: context.t('contacts.person.add'),
  // A drag would close it without asking about what was typed
  enableDrag: false,
  builder: (_) => AddPersonSheet(change: change),
);

/// "Add a person": a name, and company, email, phone, address and a note, all optional but the name. No key is needed: the contact is
/// saved as typed in (`manual`), and a key can be added to it later from its sheet.
class AddPersonSheet extends ConsumerStatefulWidget {
  const AddPersonSheet({super.key, this.change});

  /// The change of type this form finishes; its draft is what the new contact starts from.
  final TypeChange? change;

  @override
  ConsumerState<AddPersonSheet> createState() => _AddPersonSheetState();
}

class _AddPersonSheetState extends ConsumerState<AddPersonSheet> {
  late final Contact? _initial = widget.change?.draft<Contact>();
  late final _name = TextEditingController(text: _initial?.name ?? '');
  late final _note = TextEditingController(text: _initial?.note ?? '');
  late final _person = PersonFields(_initial);

  /// The draft's custom fields, which what the item carried is in: shown to be checked, as the editor last gave them.
  late var _customFields = <CustomField>[...?_initial?.fields];

  /// The fields as the sheet opened with them: what counts as typed is what differs.
  late final List<String> _opened = [for (final field in _fields) field.text];

  List<TextEditingController> get _fields => [_name, _note, ..._person.all];
  var _saving = false;

  @override
  void initState() {
    super.initState();
    _name.addListener(() => setState(() {}));
    // Read now, before anything is typed
    _opened;
  }

  @override
  void dispose() {
    _name.dispose();
    _note.dispose();
    _person.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    setState(() => _saving = true);
    final note = _note.text.trim();
    final draft = _initial;
    final contact = _person.applyTo(
      draft == null
          ? Contact(id: newUuid(), name: _name.text.trim(), source: ContactSource.manual, note: note.isEmpty ? null : note, addedAt: 0)
          : draft.copyWith(name: _name.text.trim(), note: note.isEmpty ? unset : note, fields: _customFields),
    );
    final change = widget.change;
    final saved = change == null
        ? await ref.read(vaultControllerProvider.notifier).addContact(contact)
        : await saveTypeChange(context, ref, change, contact);
    if (!mounted) return;
    setState(() => _saving = false);
    if (saved) Navigator.of(context).pop();
  }

  bool _typed() =>
      [for (final (index, field) in _fields.indexed) field.text.trim() != _opened[index].trim()].contains(true) ||
      !const ListEquality<CustomField>().equals(_customFields, _initial?.fields ?? const []);

  @override
  Widget build(BuildContext context) => UnsavedGuard(changed: _typed, busy: () => _saving, child: _form(context));

  Widget _form(BuildContext context) {
    final p = context.palette;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DialogHeading(icon: const Icon(Icons.person_add_alt_1_outlined), title: context.t('contacts.person.add')),
        Flexible(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 14,
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(8, 0, 8, 0),
                  child: Text(context.t('contacts.person.add.body'), style: AppType.body2.copyWith(color: p.textSecondary)),
                ),
                if (widget.change case final change?) TypeChangeNotice(change: change),
                TextField(
                  enableIMEPersonalizedLearning: false,
                  controller: _name,
                  autofocus: widget.change == null,
                  textCapitalization: TextCapitalization.words,
                  decoration: InputDecoration(labelText: context.t('keys.field.name')),
                ),
                _person.form(context),
                TextField(
                  enableIMEPersonalizedLearning: false,
                  controller: _note,
                  minLines: 2,
                  maxLines: 6,
                  textCapitalization: TextCapitalization.sentences,
                  decoration: InputDecoration(labelText: context.t('passkeys.note'), alignLabelWithHint: true),
                ),
                if (_initial case final draft? when draft.fields.isNotEmpty)
                  CustomFieldsEditor(kind: KmKind.contact, fields: _customFields, onChanged: (next) => _customFields = next),
                FilledButton(
                  style: largeButtonStyle,
                  onPressed: _name.text.trim().isEmpty || _saving ? null : () => unawaited(_save()),
                  child: Text(context.t('contacts.person.save')),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}
