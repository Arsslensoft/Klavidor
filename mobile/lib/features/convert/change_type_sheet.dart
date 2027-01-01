// The "Change type" action of an item's sheet: whether it is offered, the list of what the item can become, the check of who is
// asking, and the target's own create form opened on the draft.
import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:klavidor_core/models/trash.dart' show Trashable;
import 'package:material_ui/material_ui.dart';

import '../../core/ids.dart';
import '../../core/providers.dart';
import '../../core/toasts.dart';
import '../../i18n/messages.dart';
import '../../models/custom_field.dart';
import '../../models/identity.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/payment_card.dart';
import '../../models/safe_code.dart';
import '../../models/secure_note.dart';
import '../../models/vault_entry.dart';
import '../../models/vault_key.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../accounts/add_account_sheet.dart';
import '../backup/add_backup_service_sheet.dart';
import '../cards/card_edit_sheet.dart';
import '../contacts/add_person_sheet.dart';
import '../export/space_export.dart' show spaceExportRuleProvider;
import '../identities/identity_edit_sheet.dart';
import '../keys/import_key_sheet.dart';
import '../logins/login_edit_sheet.dart';
import '../settings/prefs.dart';
import '../spaces/hidden_passwords.dart';
import '../vault/owner_check.dart';
import '../vault/vault_items.dart';
import 'convert.dart';
import 'type_change.dart';

/// Whether [entry]'s sheet offers "Change type": not for a passkey, a file or an account on a security key, nor for an item in the
/// Trash, one this account can't change, or one whose secrets a space hides from it. Nor for one holding a secret that is hidden
/// from any member, or a Safe Code of a space that forbids exports: another type would show it.
bool canChangeType(WidgetRef ref, VaultEntry<Object?> entry) {
  // Watched before any answer, so the sheet is rebuilt when a space's grant changes, or a Safe Code's policy
  final readOnly = refusesWriteOf(ref, entry);
  final hidden = hidesSecretsOf(ref, entry);
  final hiddenFromSome = ref.watch(hiddenPasswordsProvider.select((spaces) => spaces.hiddenFromSome(entry)));
  if (hiddenFromSome) return false;
  if (entry is SafeCode) {
    final exportRule = ref.watch(spaceExportRuleProvider);
    if (exportRule.forbids(entry.spaceId) || exportRule.unknown(entry.spaceId)) return false;
  }
  // A note that keeps a security key's management key, and a key on a card, say which device they go with
  if ((entry is SecureNote && entry.toJson()['piv'] != null) || (entry is VaultKey && entry.isOnCard)) return false;
  return switch (convertKindOf(entry)) {
    null || ConvertKind.file || ConvertKind.passkey => false,
    _ => !readOnly && !hidden && !_trashed(entry),
  };
}

bool _trashed(Object entry) => entry is Trashable && entry.trashedAt != null;

/// The "Change type" row, which stands where an item's Delete does.
GroupRow changeTypeRow(BuildContext context, {bool first = true, required VoidCallback onTap}) => GroupRow(
  key: const ValueKey('change-type'),
  first: first,
  icon: const Icon(Icons.swap_horiz_rounded),
  primary: context.t('convert.action'),
  onTap: onTap,
);

/// The message of each word klavidor-core's `ConvertLabel` asks for, one per `convertLabelKeys`.
const convertLabelIds = {
  'account': 'addAccount.field.label',
  'address': 'identities.address',
  'algorithm': 'addAccount.field.algorithm',
  'birthDate': 'identities.field.birthDate',
  'brand': 'duplicates.field.brand',
  'cardholder': 'cards.field.cardholder',
  'certificate': 'links.kind.certificate',
  'checkedAddresses': 'convert.field.checkedAddresses',
  'checkedOn': 'convert.field.checkedOn',
  'city': 'identities.field.city',
  'codes': 'addBackup.field.codes',
  'company': 'identities.field.company',
  'counter': 'addAccount.field.counter',
  'country': 'identities.field.country',
  'cvv': 'cards.field.code',
  'digits': 'addAccount.field.digits',
  'document': 'convert.field.document',
  'driversLicence': 'identities.doc.driversLicence',
  'email': 'identities.field.email',
  'expires': 'cards.field.expiry',
  'expiresOn': 'identities.field.expiresOn',
  'familyName': 'identities.field.familyName',
  'fingerprint': 'keys.field.fingerprint',
  'fullName': 'identities.field.name',
  'givenName': 'identities.field.givenName',
  'idCard': 'identities.doc.idCard',
  'issuedOn': 'identities.field.issuedOn',
  'issuer': 'addAccount.field.issuer',
  'issuingAuthority': 'identities.field.issuingAuthority',
  'issuingCountry': 'identities.field.issuingCountry',
  'keyKind': 'keys.field.kind',
  'middleName': 'identities.field.middleName',
  'neverFill': 'convert.field.neverFill',
  'number': 'cards.field.number',
  'passport': 'identities.doc.passport',
  'password': 'logins.password',
  'period': 'addAccount.field.period',
  'phone': 'identities.field.phone',
  'pin': 'cards.field.pin',
  'postalCode': 'identities.field.postalCode',
  'privateKey': 'keys.private.title',
  'publicKey': 'contacts.sheet.publicKey',
  'region': 'identities.field.region',
  'secret': 'addAccount.field.secret',
  'service': 'addBackup.field.serviceName',
  'sourceEmail': 'contacts.review.source',
  'taxNumber': 'identities.doc.taxNumber',
  'title': 'identities.field.title',
  'type': 'addAccount.field.type',
  'usedOn': 'convert.field.usedOn',
  'username': 'logins.username',
  'validFrom': 'cards.field.validFrom',
  'website': 'logins.website',
  'websiteRule': 'convert.field.websiteRule',
  'wordlist': 'convert.field.wordlist',
};

/// Changes [entry]'s type: lists what it can become, then opens the create form of the one picked, filled in. Leaving that form
/// changes nothing. [close] takes the item's own sheet or page away before the form opens; without it the sheet [context] is in
/// is popped. A sheet with [unsaved] edits asks before they are dropped, as it does when it is closed. A second tap while the
/// list or the check is up does nothing.
Future<void> startTypeChange(
  BuildContext context,
  WidgetRef ref,
  VaultEntry<Object?> entry, {
  VoidCallback? close,
  bool Function()? unsaved,
}) async {
  final starting = ref.read(_startingProvider);
  final session = ref.read(vaultControllerProvider).session;
  // By session: a list a lock took away may never answer, and must not keep the action dead after the unlock
  if (identical(starting.session, session)) return;
  starting.session = session;
  try {
    await _start(context, ref, entry, close: close, unsaved: unsaved);
  } finally {
    starting.session = null;
  }
}

/// The session a change of type is being started in, if any.
final _startingProvider = Provider((ref) => _Starting());

class _Starting {
  Object? session;
}

Future<void> _start(
  BuildContext context,
  WidgetRef ref,
  VaultEntry<Object?> opened, {
  VoidCallback? close,
  bool Function()? unsaved,
}) async {
  final session = ref.read(vaultControllerProvider).session;
  // The vault's copy, which a sheet's may be behind: the draft is made of it, and the save compares with it
  final entry = ref.read(vaultControllerProvider.notifier).currentEntry(opened) ?? opened;
  final targets = await convertTargets(entry);
  if (targets.isEmpty || !context.mounted) return;
  final picked = await showChangeTypeSheet(context, targets);
  if (picked == null || !context.mounted) return;
  if (_ownerReason(ref, entry) case final reason?) {
    if (!await ref.read(ownerCheckProvider)(context, ref, context.t(reason)) || !context.mounted) return;
  }
  // The vault may have locked while the list or the check was up
  if (ref.read(vaultControllerProvider).session != session) return;
  final change = _typeChange(ref, entry, picked);
  if (!await _fill(ref, change) || !context.mounted || ref.read(vaultControllerProvider).session != session) return;
  if (unsaved?.call() ?? false) {
    final discard = await showConfirmDialog(
      context,
      title: context.t('app.unsaved.title'),
      body: Text(context.t('app.unsaved.body')),
      confirmLabel: context.t('app.unsaved.discard'),
      cancelLabel: context.t('app.unsaved.keep'),
    );
    if (!discard || !context.mounted || ref.read(vaultControllerProvider).session != session) return;
  }
  // The item's sheet goes, and the form opens over the page it was opened from
  final root = Navigator.of(context, rootNavigator: true).context;
  final router = GoRouter.of(context);
  if (close != null) {
    close();
  } else {
    Navigator.of(context).pop();
  }
  _openForm(root, router, change);
}

/// A change of [source] into a [to], its draft still to be made.
TypeChange _typeChange(WidgetRef ref, VaultEntry<Object?> source, ConvertKind to) {
  final messages = ref.read(messagesProvider);
  return TypeChange(
    source: source,
    to: to,
    id: newUuid(),
    now: ref.read(clockProvider)().millisecondsSinceEpoch,
    label: (key) => messages.t(convertLabelIds[key] ?? key),
    reopen: (form, ref) => _reopen(form, ref, source, to),
  );
}

/// Makes [change]'s draft; false, saying so, when none can be made. An encrypted key's passphrase is asked for by the import
/// sheet, in its own field.
Future<bool> _fill(WidgetRef ref, TypeChange change) async {
  final messages = ref.read(messagesProvider);
  final toasts = ref.read(toastsProvider.notifier);
  try {
    await change.convert();
    return true;
  } on ConvertException catch (e) {
    if (e.problem == ConvertProblem.passphraseNeeded && change.to == ConvertKind.key) return true;
  } catch (_) {
    // Said below, without what failed, which may hold a value of the item
  }
  toasts.show(messages.t(_failedId(change.to)), severity: ToastSeverity.error);
  return false;
}

/// [source] changed while its form was open, so nothing made of it can be saved: the form goes, and opens again on a draft of the
/// item as the vault holds it now. A secret it has gained since is asked about first.
Future<void> _reopen(BuildContext form, WidgetRef ref, VaultEntry<Object?> source, ConvertKind to) async {
  final session = ref.read(vaultControllerProvider).session;
  final current = ref.read(vaultControllerProvider.notifier).currentEntry(source);
  if (current == null) return;
  var allowed = true;
  final asks = _ownerReason(ref, current);
  if (asks != null && _ownerReason(ref, source) == null) {
    allowed = await ref.read(ownerCheckProvider)(form, ref, form.t(asks));
    if (!form.mounted) return;
  }
  final change = _typeChange(ref, current, to);
  final ready = allowed && await _fill(ref, change);
  if (!form.mounted) return;
  final open = ready && ref.read(vaultControllerProvider).session == session;
  final root = Navigator.of(form, rootNavigator: true).context;
  final router = GoRouter.of(form);
  Navigator.of(form).pop();
  if (open) _openForm(root, router, change);
}

/// Opens the create form of [change]'s type, filled in.
void _openForm(BuildContext context, GoRouter router, TypeChange change) {
  unawaited(switch (change.to) {
    ConvertKind.login => showLoginEditSheet(context, change: change),
    ConvertKind.note => router.push<void>('/vault/notes/new', extra: change),
    ConvertKind.code => showAddAccountSheet(context, change: change),
    ConvertKind.backupCodes => showAddBackupServiceSheet(context, change: change),
    ConvertKind.card => showCardEditSheet(context, change: change),
    ConvertKind.identity => showIdentityEditSheet(context, change: change),
    ConvertKind.contact => showAddPersonSheet(context, change: change),
    ConvertKind.key => showImportKeySheet(context, change: change),
    // Never a target
    ConvertKind.safeCode || ConvertKind.file || ConvertKind.passkey => null,
  });
}

/// The words of the check of who is asking, where showing something of [entry] asks it today; null where nothing does. A private
/// key asks whatever Settings says.
String? _ownerReason(WidgetRef ref, VaultEntry<Object?> entry) {
  if (entry is VaultKey) return 'keys.private.biometric';
  if (!ref.read(prefsProvider).askBeforeSecret) return null;
  return switch (entry) {
    Login(password: _?) || Login(previousPasswords: [_, ...]) => 'logins.reveal.confirm',
    PaymentCard(number: _?) || PaymentCard(code: _?) || PaymentCard(pin: _?) => 'cards.reveal.confirm',
    Identity(documents: [_, ...]) => 'identities.reveal.confirm',
    OtpAccount() => 'accountSheet.reveal.confirm',
    SafeCode() => 'safeCodes.share.revealConfirm',
    _ when readFields(entry.toJson()['fields']).any((field) => field.kind == CustomFieldKind.hidden) => 'fields.reveal.confirm',
    _ => null,
  };
}

/// What is said when no draft of a [kind] can be made of the item.
String _failedId(ConvertKind kind) => switch (kind) {
  ConvertKind.login => 'vault.snack.loginAddFailed',
  ConvertKind.code => 'app.snack.accountAddFailed',
  ConvertKind.backupCodes => 'app.snack.backupSaveFailed',
  ConvertKind.card => 'vault.snack.cardAddFailed',
  ConvertKind.identity => 'vault.snack.identityAddFailed',
  ConvertKind.contact => 'vault.snack.contactAddFailed',
  ConvertKind.key => 'keys.import.error.unrecognized',
  ConvertKind.note || ConvertKind.safeCode || ConvertKind.file || ConvertKind.passkey => 'vault.snack.noteAddFailed',
};

/// The name of a type, as the links of an item show it.
String _nameId(ConvertKind kind) => switch (kind) {
  ConvertKind.login => 'links.kind.login',
  ConvertKind.note => 'links.kind.note',
  ConvertKind.code => 'links.kind.otp',
  ConvertKind.backupCodes => 'links.kind.backup-codes',
  ConvertKind.card => 'links.kind.card',
  ConvertKind.identity => 'links.kind.identity',
  ConvertKind.contact => 'links.kind.contact',
  ConvertKind.key => 'links.kind.key',
  ConvertKind.safeCode => 'links.kind.safe-code',
  ConvertKind.file => 'links.kind.file',
  ConvertKind.passkey => 'links.kind.passkey',
};

IconData _icon(ConvertKind kind) => switch (kind) {
  ConvertKind.login => VaultItemKind.login.icon,
  ConvertKind.note => VaultItemKind.note.icon,
  ConvertKind.code => Icons.timer_outlined,
  ConvertKind.backupCodes => Icons.confirmation_number_outlined,
  ConvertKind.card => VaultItemKind.card.icon,
  ConvertKind.identity => VaultItemKind.identity.icon,
  ConvertKind.contact => Icons.person_outline_rounded,
  ConvertKind.key => VaultItemKind.key.icon,
  ConvertKind.safeCode => VaultItemKind.safeCode.icon,
  ConvertKind.file => VaultItemKind.file.icon,
  ConvertKind.passkey => VaultItemKind.passkey.icon,
};

/// "Change to": what an item can become. Resolves to the type picked, null when dismissed.
Future<ConvertKind?> showChangeTypeSheet(BuildContext context, List<ConvertTarget> targets) => showAppBottomSheet<ConvertKind>(
  context,
  label: context.t('convert.picker.title'),
  builder: (_) => ChangeTypeSheet(targets: targets),
);

/// The sheet [showChangeTypeSheet] opens: a row per type, those recognised in the content first and marked "Suggested".
class ChangeTypeSheet extends StatelessWidget {
  const ChangeTypeSheet({super.key, required this.targets});

  final List<ConvertTarget> targets;

  @override
  Widget build(BuildContext context) => Column(
    mainAxisSize: MainAxisSize.min,
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      DialogHeading(icon: const Icon(Icons.swap_horiz_rounded), title: context.t('convert.picker.title')),
      Flexible(
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
          child: Group(
            children: [
              for (final (index, target) in targets.indexed)
                GroupRow(
                  key: ValueKey('change-to-${target.kind.name}'),
                  first: index == 0,
                  accent: target.suggested,
                  icon: Icon(_icon(target.kind)),
                  primary: context.t(_nameId(target.kind)),
                  tag: target.suggested ? AccentTag(label: context.t('convert.suggested')) : null,
                  tagBelow: rowStacks(context),
                  onTap: () => Navigator.of(context).pop(target.kind),
                ),
            ],
          ),
        ),
      ),
    ],
  );
}
