import 'dart:async';

import 'package:collection/collection.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart' show DateFormat;
import 'package:material_ui/material_ui.dart';

import '../../core/ids.dart';
import '../../core/toasts.dart';
import '../../crypto/bytes.dart';
import '../../crypto/keys/keys.dart' as crypto;
import '../../i18n/messages.dart';
import '../../models/contact.dart';
import '../../models/custom_field.dart';
import '../../models/json.dart' show unset;
import '../../models/vault_key.dart';
import '../../platform/files.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../contacts/contact_keys.dart';
import '../contacts/contact_review_sheet.dart';
import '../convert/convert.dart';
import '../convert/type_change.dart';
import '../fields/custom_fields_editor.dart';
import '../fields/unsaved_guard.dart';
import '../sync/klavidor/km_kinds.dart' show itemKindOf;
import 'key_bridge.dart';
import 'key_widgets.dart';

/// Brings a private key into the vault from a file or pasted text. With [change], an item of another type is being changed into a
/// key: the key is the one found in the item, and only its passphrase, where it has one, is asked for.
Future<void> showImportKeySheet(BuildContext context, {TypeChange? change}) => showAppBottomSheet<void>(
  context,
  label: context.t('keys.import.title'),
  // A drag would close it without asking about what was typed
  enableDrag: false,
  builder: (_) => ImportKeySheet(change: change),
);

/// Reads a key off the UI isolate; tests replace it with one that needs no isolate.
final keyReaderProvider = Provider<Future<crypto.ParsedKey> Function(Object input, {String? passphrase})>((ref) => readKeyInBackground);

/// The message id of why a key couldn't be read.
String keyProblemId(crypto.KeyProblem problem) => 'keys.import.error.${problem.name}';

/// The import sheet: a file or pasted text, read as whatever key format it
/// is, its passphrase asked for when it has one, and a preview of what was
/// found before anything is added. What can't be imported says why, and
/// adds nothing.
class ImportKeySheet extends ConsumerStatefulWidget {
  const ImportKeySheet({super.key, this.change});

  /// The change of type this form finishes; its draft is the key.
  final TypeChange? change;

  @override
  ConsumerState<ImportKeySheet> createState() => _ImportKeySheetState();
}

class _ImportKeySheetState extends ConsumerState<ImportKeySheet> {
  final _paste = TextEditingController();
  final _passphrase = TextEditingController();
  final _name = TextEditingController();
  Object? _input;
  String? _fileName;
  var _needsPassphrase = false;
  var _reading = false;
  ({String id, Map<String, Object?> args})? _error;
  crypto.ParsedKey? _parsed;

  /// The OpenPGP public keys in what was given, when it held a public key
  /// and no private one: someone else's, which belong with the contacts.
  List<crypto.PgpPublicKey>? _others;
  var _asSsh = false;

  /// The vault's copy of the PGP key read, and that copy combined with it
  /// when the file adds something (openspec: add-pgp-key-editing).
  VaultKey? _held;
  VaultKey? _combined;

  /// The draft of a change of type, once the key is open.
  VaultKey? _draft;

  /// The draft's note and custom fields, which what the item carried is in: shown to be checked.
  final _note = TextEditingController();
  var _customFields = <CustomField>[];
  var _saving = false;

  @override
  void initState() {
    super.initState();
    if (widget.change?.converted != null) _take(widget.change!.draft<VaultKey>());
    _paste.addListener(() => setState(() {}));
    _passphrase.addListener(() => setState(() {}));
    _name.addListener(() => setState(() {}));
  }

  /// Fills the form with the draft of a change of type.
  void _take(VaultKey draft) {
    _draft = draft;
    _parsed = parsedKeyOf(draft);
    _name.text = draft.name;
    _note.text = draft.note ?? '';
    _customFields = [...draft.fields];
  }

  @override
  void dispose() {
    _paste.dispose();
    _passphrase.dispose();
    _name.dispose();
    _note.dispose();
    super.dispose();
  }

  void _start(Object input, {String? fileName}) {
    _passphrase.clear();
    setState(() {
      _input = input;
      _fileName = fileName;
      _needsPassphrase = false;
      _error = null;
      _parsed = null;
      _others = null;
      _held = null;
      _combined = null;
    });
    unawaited(_read());
  }

  Future<void> _pick() async {
    final picked = await ref.read(fileServiceProvider).pickFile(maxBytes: keyFileLimit);
    if (picked == null || !mounted) return;
    _start(picked.bytes, fileName: picked.name);
  }

  Future<void> _read() async {
    final input = _input;
    if (input == null || _reading) return;
    final passphrase = _needsPassphrase ? _passphrase.text : null;
    setState(() {
      _reading = true;
      _error = null;
    });
    try {
      final parsed = await ref.read(keyReaderProvider)(input, passphrase: passphrase);
      if (!mounted) return;
      setState(() {
        _parsed = parsed;
        _asSsh = false;
        _name.text = _defaultName(parsed);
      });
      await _compareWithHeld(parsed);
    } on crypto.KeyFormatException catch (error) {
      // A public key alone is not the person's own. When it is an OpenPGP one it is someone else's,
      // and the sheet offers to keep it with other people's keys; any other is refused as before.
      final others = error.problem == crypto.KeyProblem.publicKeyOnly ? await _readOthers(input) : null;
      if (!mounted) return;
      setState(() {
        if (error.problem == crypto.KeyProblem.passphraseNeeded) {
          _needsPassphrase = true;
        } else {
          _error = (id: keyProblemId(error.problem), args: {'detail': error.detail ?? ''});
          _others = others;
        }
      });
    } finally {
      if (mounted) setState(() => _reading = false);
    }
  }

  /// Whether the vault holds the PGP key [parsed], and what the file adds to
  /// its copy: nothing, and the sheet adds it as before, which says the
  /// vault holds it; or something, which the sheet lists and offers to
  /// update the key with.
  Future<void> _compareWithHeld(crypto.ParsedKey parsed) async {
    if (parsed.kind != crypto.KeyKind.pgp) return;
    final incoming = vaultKeyOf(parsed, id: '', name: '', origin: KeyOrigin.imported);
    final held = ref.read(vaultControllerProvider.notifier).heldKey(incoming);
    if (held == null) return;
    final combined = await combinedPgpKey(held, incoming);
    if (!mounted) return;
    setState(() {
      _held = held;
      _combined = combined;
    });
  }

  Future<void> _update() async {
    final held = _held;
    final combined = _combined;
    if (held == null || combined == null) return;
    final updated = await ref
        .read(vaultControllerProvider.notifier)
        .replaceKeyHalves(held, unb64(combined.privateKey), unb64(combined.publicKey!));
    if (!updated || !mounted) return;
    ref.read(toastsProvider.notifier).show(context.t('keys.change.import.updated', {'name': held.name}));
    closeSaved(context);
  }

  /// What [combined] holds that [held] does not, one line each.
  List<String> _additions(VaultKey held, VaultKey combined) {
    final before = parsedKeyOf(held).pgp;
    final after = parsedKeyOf(combined).pgp;
    if (before == null || after == null) return const [];
    String purposes(crypto.PgpKey key) => [
      if (key.canCertify) context.t('keys.pgp.certify'),
      if (key.canSign) context.t('keys.pgp.sign'),
      if (key.canEncrypt) context.t('keys.pgp.encrypt'),
      if (key.canAuthenticate) context.t('keys.pgp.authenticate'),
    ].join(', ');
    final dates = DateFormat.yMMMd(Localizations.localeOf(context).toLanguageTag());
    final had = {for (final subkey in before.subkeys) subkey.fingerprintHex};
    final lines = [
      for (final subkey in after.subkeys)
        if (!had.contains(subkey.fingerprintHex))
          context.t('keys.change.import.subkey', {'algorithm': pgpAlgorithmLabel(subkey), 'purposes': purposes(subkey)}),
      for (final userId in after.userIds)
        if (!before.userIds.contains(userId)) context.t('keys.change.import.userId', {'userId': userId}),
      if (after.primary.expires != before.primary.expires)
        after.primary.expires == null
            ? context.t('keys.change.import.noExpiry')
            : context.t('keys.change.import.expiry', {'date': dates.format(after.primary.expires!.toLocal())}),
      if (after.primary.revoked && !before.primary.revoked) context.t('keys.change.import.revocation'),
    ];
    return lines.isEmpty ? [context.t('keys.change.import.signatures')] : lines;
  }

  /// The sound OpenPGP public keys in [input], or null when it holds none.
  Future<List<crypto.PgpPublicKey>?> _readOthers(Object input) async {
    try {
      return await ref.read(publicKeyReaderProvider)(input);
    } on crypto.KeyFormatException {
      return null;
    }
  }

  /// Closes this sheet and shows the public keys found for review, as other people's keys.
  void _toContacts(List<crypto.PgpPublicKey> keys) {
    final root = Navigator.of(context, rootNavigator: true).context;
    final source = _fileName == null ? ContactSource.paste : ContactSource.file;
    Navigator.of(context).pop();
    unawaited(showContactReviewSheet(root, keys, source));
  }

  String _defaultName(crypto.ParsedKey key) {
    final comment = key.comment?.trim();
    if (comment != null && comment.isNotEmpty) return comment;
    final user = key.pgp?.mainUserId;
    if (user != null && user.isNotEmpty) return user;
    final file = _fileName;
    if (file != null && file.isNotEmpty) return file.replaceFirst(RegExp(r'\.(pem|key|asc|gpg|der|p8|pk8|txt)$', caseSensitive: false), '');
    return context.t('keys.import.defaultName', {'algorithm': algorithmLabel(key.algorithm, key.bits)});
  }

  /// Opens the encrypted key of a change of type with the passphrase typed.
  Future<void> _open(TypeChange change) async {
    if (_reading || _passphrase.text.isEmpty) return;
    setState(() {
      _reading = true;
      _error = null;
    });
    try {
      final draft = (await change.convert(passphrase: _passphrase.text)).entry as VaultKey;
      if (!mounted) return;
      setState(() => _take(draft));
    } on ConvertException catch (e) {
      if (!mounted) return;
      final problem = e.problem == ConvertProblem.wrongPassphrase ? crypto.KeyProblem.wrongPassphrase : crypto.KeyProblem.unrecognized;
      setState(() => _error = (id: keyProblemId(problem), args: const {'detail': ''}));
    } finally {
      if (mounted) setState(() => _reading = false);
    }
  }

  /// The draft with the name, note and fields of the form, as an SSH key when that was chosen: the key's form changes then, and
  /// what the item carried stays.
  VaultKey _edited(VaultKey draft, crypto.ParsedKey parsed) {
    final note = _note.text.trim();
    final edited = draft.copyWith(name: _name.text.trim(), note: note.isEmpty ? unset : note, fields: _customFields);
    if (!_asSsh) return edited;
    return vaultKeyOf(parsed.withKind(crypto.KeyKind.ssh), id: draft.id, name: _name.text.trim(), origin: draft.origin).copyWith(
      note: edited.note ?? unset,
      tags: draft.tags ?? unset,
      pinned: draft.pinned ?? unset,
      spaceId: draft.spaceId ?? unset,
      addedAt: draft.addedAt,
      updatedAt: draft.updatedAt ?? unset,
      card: draft.card ?? unset,
      expiresOn: draft.expiresOn ?? unset,
      fields: edited.fields,
      extra: draft.extra,
    );
  }

  Future<void> _add() async {
    final parsed = _parsed;
    if (_saving || parsed == null || _name.text.trim().isEmpty) return;
    setState(() => _saving = true);
    final bool added;
    if ((widget.change, _draft) case (final change?, final draft?)) {
      added = await saveTypeChange(context, ref, change, _edited(draft, parsed));
    } else {
      final kept = _asSsh ? parsed.withKind(crypto.KeyKind.ssh) : parsed;
      final key = vaultKeyOf(kept, id: newUuid(), name: _name.text.trim(), origin: KeyOrigin.imported);
      added = await ref.read(vaultControllerProvider.notifier).addKey(key);
    }
    if (!mounted) return;
    setState(() => _saving = false);
    if (added) closeSaved(context);
  }

  /// Whether anything was typed: a file picked was not.
  bool _typed() =>
      _paste.text.isNotEmpty ||
      _passphrase.text.isNotEmpty ||
      (_draft != null &&
          (_name.text != _draft!.name ||
              _note.text != (_draft!.note ?? '') ||
              !const ListEquality<CustomField>().equals(_customFields, _draft!.fields)));

  @override
  Widget build(BuildContext context) => UnsavedGuard(changed: _typed, busy: () => _saving, child: _form(context));

  Widget _form(BuildContext context) {
    final p = context.palette;
    final parsed = _parsed;
    final error = _error;
    final change = widget.change;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DialogHeading(icon: const Icon(Icons.file_open_outlined), title: context.t('keys.import.title')),
        Flexible(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(24, 4, 24, 16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (change != null)
                  TypeChangeNotice(change: change)
                else ...[
                  Text(context.t('keys.import.body'), style: AppType.body2.copyWith(color: p.textSecondary)),
                  const SizedBox(height: 14),
                  OutlinedButton.icon(
                    onPressed: _reading ? null : () => unawaited(_pick()),
                    icon: const Icon(Icons.folder_open_rounded),
                    label: Text(_fileName ?? context.t('keys.import.file')),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    enableIMEPersonalizedLearning: false,
                    controller: _paste,
                    minLines: 3,
                    maxLines: 8,
                    autocorrect: false,
                    enableSuggestions: false,
                    style: AppType.mono(fontSize: 12, color: p.text),
                    decoration: InputDecoration(
                      labelText: context.t('keys.import.paste'),
                      hintText: '-----BEGIN PRIVATE KEY-----',
                      alignLabelWithHint: true,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Align(
                    alignment: AlignmentDirectional.centerEnd,
                    child: TextButton(
                      onPressed: _reading || _paste.text.trim().isEmpty ? null : () => _start(_paste.text),
                      child: Text(context.t('keys.import.read')),
                    ),
                  ),
                ],
                if ((_needsPassphrase || change != null) && parsed == null) ...[
                  const SizedBox(height: 8),
                  TextField(
                    enableIMEPersonalizedLearning: false,
                    controller: _passphrase,
                    obscureText: true,
                    autofocus: true,
                    decoration: InputDecoration(
                      labelText: context.t('keys.import.passphrase'),
                      helperText: context.t('keys.import.passphrase.body'),
                    ),
                    onSubmitted: (_) => unawaited(change == null ? _read() : _open(change)),
                  ),
                  const SizedBox(height: 8),
                  Align(
                    alignment: AlignmentDirectional.centerEnd,
                    child: FilledButton(
                      onPressed: _reading || _passphrase.text.isEmpty ? null : () => unawaited(change == null ? _read() : _open(change)),
                      child: Text(context.t('keys.import.open')),
                    ),
                  ),
                ],
                if (_reading) ...[const SizedBox(height: 12), const Center(child: Spinner())],
                if (error != null) ...[
                  const SizedBox(height: 12),
                  AppAlert(severity: AlertSeverity.error, child: Text(context.t(error.id, error.args))),
                ],
                if (_others case final others? when error != null) ...[
                  const SizedBox(height: 8),
                  OutlinedButton.icon(
                    onPressed: () => _toContacts(others),
                    icon: const Icon(Icons.person_add_alt_1_outlined),
                    label: Text(context.t('keys.import.toContacts')),
                  ),
                ],
                if (parsed != null) ...[
                  const SizedBox(height: 12),
                  KeyFacts(parsed: parsed, comment: _name.text.trim()),
                  if (parsed.hasSshForm && parsed.kind != crypto.KeyKind.ssh) ...[
                    const SizedBox(height: 8),
                    Group(
                      children: [
                        GroupRow(
                          first: true,
                          icon: const Icon(Icons.terminal_rounded),
                          primary: context.t('keys.import.asSsh'),
                          secondary: context.t('keys.import.asSsh.body'),
                          control: AppSwitch(value: _asSsh, onChanged: (value) => setState(() => _asSsh = value)),
                        ),
                      ],
                    ),
                  ],
                  if (_held case final held? when _combined != null) ...[
                    const SizedBox(height: 16),
                    AppAlert(
                      key: const ValueKey('import-update'),
                      severity: AlertSeverity.info,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(context.t('keys.change.import.held', {'name': held.name})),
                          const SizedBox(height: 6),
                          for (final line in _additions(held, _combined!)) Text('•  $line'),
                        ],
                      ),
                    ),
                    const SizedBox(height: 16),
                    FilledButton.icon(
                      style: largeButtonStyle,
                      onPressed: () => unawaited(_update()),
                      icon: const Icon(Icons.update_rounded),
                      label: Text(context.t('keys.change.import.update')),
                    ),
                  ] else ...[
                    const SizedBox(height: 16),
                    TextField(
                      enableIMEPersonalizedLearning: false,
                      controller: _name,
                      decoration: InputDecoration(
                        labelText: context.t('keys.field.name'),
                        errorText: _name.text.trim().isEmpty ? context.t('keys.generate.nameMissing') : null,
                      ),
                    ),
                    if (_draft case final draft?) ...[
                      if (draft.note != null) ...[
                        const SizedBox(height: 14),
                        TextField(
                          enableIMEPersonalizedLearning: false,
                          controller: _note,
                          minLines: 2,
                          maxLines: 6,
                          textCapitalization: TextCapitalization.sentences,
                          decoration: InputDecoration(labelText: context.t('passkeys.note'), alignLabelWithHint: true),
                        ),
                      ],
                      if (draft.fields.isNotEmpty) ...[
                        const SizedBox(height: 14),
                        CustomFieldsEditor(kind: itemKindOf(draft), fields: _customFields, onChanged: (next) => _customFields = next),
                      ],
                    ],
                    const SizedBox(height: 16),
                    FilledButton.icon(
                      style: largeButtonStyle,
                      onPressed: _name.text.trim().isEmpty || _saving ? null : () => unawaited(_add()),
                      icon: const Icon(Icons.add_rounded),
                      label: Text(context.t('keys.import.add')),
                    ),
                  ],
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }
}
