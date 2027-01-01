// "Change type" from end to end, through the screens: the action, the list, the target's own form filled in, and what saving it,
// or leaving it, does to the vault.
import 'dart:async';
import 'dart:io';

import 'package:flutter_riverpod/misc.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/core/toasts.dart';
import 'package:klavidor/crypto/keys/keys.dart' as crypto;
import 'package:klavidor/features/backup/add_backup_service_sheet.dart';
import 'package:klavidor/features/contacts/add_person_sheet.dart';
import 'package:klavidor/features/convert/change_type_sheet.dart';
import 'package:klavidor/features/convert/convert.dart';
import 'package:klavidor/features/convert/type_change.dart';
import 'package:klavidor/features/fields/custom_fields_editor.dart';
import 'package:klavidor/features/keys/import_key_sheet.dart';
import 'package:klavidor/features/keys/key_bridge.dart';
import 'package:klavidor/features/keys/key_sheet.dart';
import 'package:klavidor/features/logins/login_edit_sheet.dart';
import 'package:klavidor/features/spaces/hidden_passwords.dart';
import 'package:klavidor/features/spaces/space_types.dart';
import 'package:klavidor/models/backup_service.dart';
import 'package:klavidor/models/custom_field.dart';
import 'package:klavidor/models/otp_account.dart';
import 'package:klavidor/models/secure_note.dart';
import 'package:klavidor/models/vault_key.dart';
import 'package:klavidor/ui/ui.dart';
import 'package:klavidor/vault/vault_controller.dart';
import 'package:material_ui/material_ui.dart';

import '../../fakes/fake_owner_check.dart';
import '../../flows/flow_kit.dart';
import '../../helpers/app_harness.dart';
import '../../helpers/test_app.dart';
import '../backup/backup_test_kit.dart';
import '../spaces/chain_kit.dart';
import '../vault/vault_kit.dart';

const _noteId = '11111111-1111-4111-8111-111111111111';
const _codes = '1. abcd-1234\n2. efgh-5678\n3. ijkl-9012';
const _note = SecureNote(id: _noteId, title: 'GitHub recovery codes', text: _codes, addedAt: 0);
const _service = BackupService(
  id: '33333333-3333-4333-8333-333333333333',
  serviceName: 'GitHub',
  codes: [
    BackupCode(code: 'abcd-1234'),
    BackupCode(code: 'efgh-5678', used: true),
  ],
  addedAt: 0,
);

void main() {
  final action = find.byKey(const ValueKey('change-type'));
  final notice = find.byKey(const ValueKey('convert-notice'));
  Finder target(String kind) => find.byKey(ValueKey('change-to-$kind'));

  VaultState vault(TestApp app) => app.container.read(vaultControllerProvider);

  /// Lets work outside the fake clock, such as reading a key, finish.
  Future<void> waitFor(WidgetTester tester, Finder finder) async {
    for (var i = 0; i < 200 && finder.evaluate().isEmpty; i++) {
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 20)));
      await tester.pump(const Duration(milliseconds: 100));
    }
    await tester.pumpAndSettle();
  }

  /// The app open on the page of [note].
  Future<TestApp> openNote(WidgetTester tester, {SecureNote note = _note, List<Override> overrides = const []}) async {
    final app = await startApp(tester, TestApp(), overrides: overrides);
    await createVault(tester);
    await app.container.read(vaultControllerProvider.notifier).addNote(note);
    await waitOutToasts(tester);
    await goTo(tester, app, '/vault/notes/${note.id}');
    return app;
  }

  Future<void> choose(WidgetTester tester, String kind) async {
    await tapOn(tester, action);
    await waitFor(tester, find.byType(ChangeTypeSheet));
    await tapOn(tester, target(kind));
  }

  testWidgets('a note of recovery codes becomes recovery codes, and Undo takes it back', (tester) async {
    final app = await openNote(tester);

    await tapOn(tester, action);
    await waitFor(tester, find.byType(ChangeTypeSheet));
    expect(find.text(t('convert.picker.title')), findsOneWidget);
    expect(find.descendant(of: target('backupCodes'), matching: find.byType(AccentTag)), findsOneWidget);
    await tapOn(tester, target('backupCodes'));
    await waitFor(tester, find.byType(AddBackupServiceSheet));

    expect(notice, findsOneWidget);
    expect(find.text(t('convert.notice')), findsOneWidget);
    expect(find.widgetWithText(TextField, 'GitHub'), findsOneWidget);
    await tapOn(tester, find.widgetWithText(FilledButton, t('addBackup.save', {'count': 3})));

    expect(find.byType(AddBackupServiceSheet), findsNothing);
    expect(vault(app).notes, isEmpty);
    expect(vault(app).allNotes.single.trashedAt, isNotNull);
    expect(vault(app).backupServices.single.codes.map((code) => code.code), ['abcd-1234', 'efgh-5678', 'ijkl-9012']);
    expect(find.text(t('convert.done')), findsOneWidget);

    await tapOn(tester, find.text(t('app.undo')));

    expect(vault(app).backupServices, isEmpty);
    expect(vault(app).notes.single.text, _codes);
  });

  testWidgets('leaving the form changes nothing', (tester) async {
    final app = await openNote(tester);
    final before = vault(app).notes.single;

    await choose(tester, 'backupCodes');
    await waitFor(tester, find.byType(AddBackupServiceSheet));
    await tapOn(tester, find.text(t('addBackup.cancel')));

    expect(find.byType(AddBackupServiceSheet), findsNothing);
    expect(vault(app).notes.single, before);
    expect(vault(app).allBackupServices, isEmpty);
  });

  testWidgets('a note of a private key becomes a key', (tester) async {
    final text = File('test/fixtures/keys/openssh/ed25519').readAsStringSync();
    final app = await openNote(
      tester,
      note: SecureNote(id: _noteId, title: 'Deploy', text: text, addedAt: 0),
    );

    await choose(tester, 'key');
    await waitFor(tester, find.byType(ImportKeySheet));

    expect(notice, findsOneWidget);
    // The key is the note's: there is no file to pick and nothing to paste
    expect(find.text(t('keys.import.file')), findsNothing);
    await tapOn(tester, find.text(t('keys.import.add')));

    final key = vault(app).keys.single;
    expect(key.name, 'Deploy');
    expect(key.kind, KeyKind.ssh);
    expect(vault(app).notes, isEmpty);
    expect(vault(app).allNotes.single.trashedAt, isNotNull);
  });

  testWidgets('a note with files is kept beside the new item, and the form says so', (tester) async {
    const file = NoteAttachment(id: 'att-1', name: 'scan.pdf', size: 10, key: 'AAAA', addedAt: 0);
    final app = await openNote(
      tester,
      note: const SecureNote(id: _noteId, title: 'Bank', attachments: [file], addedAt: 0),
    );

    await choose(tester, 'login');
    await waitFor(tester, find.byType(LoginEditSheet));

    expect(find.text(t('convert.notice.files')), findsOneWidget);
    // A login needs a username or a password, and this note has neither to give
    await tester.enterText(find.widgetWithText(TextField, t('logins.field.username')), 'ada');
    await tester.pump();
    await tapOn(tester, find.widgetWithText(FilledButton, t('logins.save')));

    final note = vault(app).notes.single;
    final login = vault(app).logins.single;
    expect(note.trashedAt, isNull);
    expect(note.files.single.id, 'att-1');
    expect(login.links.map((link) => link.id), [note.id]);
    expect(note.links.map((link) => link.id), [login.id]);
  });

  /// The app open on the Codes tab with [_service]'s card open, and its change to a note chosen.
  Future<TestApp> changeCodesToNote(WidgetTester tester) async {
    final app = await openRecoveryCodes(tester, services: [_service]);
    await tapOn(tester, find.text('GitHub'));
    await choose(tester, 'note');
    await waitFor(tester, notice);
    expect(find.text(t('convert.notice.noTrash')), findsOneWidget);
    await tapOn(tester, find.widgetWithText(FilledButton, t('notes.save')));
    expect(find.text(t('convert.delete.title')), findsOneWidget);
    expect(vault(app).notes, isEmpty, reason: 'nothing is saved before the answer');
    return app;
  }

  testWidgets('recovery codes becoming a note ask about the original, which Keep both keeps', (tester) async {
    final app = await changeCodesToNote(tester);

    await tapOn(tester, find.text(t('convert.delete.keep')));

    expect(vault(app).backupServices.single.id, _service.id);
    expect(vault(app).notes.single.text, contains('[x] efgh-5678'));
  });

  testWidgets('recovery codes becoming a note are deleted when the person says so', (tester) async {
    final app = await changeCodesToNote(tester);

    await tapOn(tester, find.text(t('convert.delete.confirm')));

    expect(vault(app).allBackupServices, isEmpty);
    expect(vault(app).notes.single.title, 'GitHub');
  });

  testWidgets('a member who may only view an item of a space has no Change type', (tester) async {
    final space = uuid(0x5a);
    final everyone = uuid(0xe0);
    final alice = Person(1);
    final bob = Person(2);
    SpaceHold holdFor(CollectionPermission permission) {
      final chain = ChainBuilder(space)
        ..create(alice, collection: everyone)
        ..invite(alice, bob, grants: {everyone: permission});
      return SpaceHold(chain: chain.state, account: bob.id, collections: {_noteId: everyone});
    }

    final app = await openNote(tester, note: _note.inSpace(space));
    void report(CollectionPermission permission) =>
        app.container.read(hiddenPasswordsProvider.notifier).remember(space, holdFor(permission));

    report(CollectionPermission.view);
    await tester.pumpAndSettle();
    expect(action, findsNothing);

    report(CollectionPermission.edit);
    await tester.pumpAndSettle();
    expect(action, findsOneWidget);
  });

  testWidgets('a note with a hidden field that a member of its space sees masked has no Change type', (tester) async {
    final space = uuid(0x5a);
    final everyone = uuid(0xe0);
    final alice = Person(1);
    final bob = Person(2);
    SpaceHold holdFor(CollectionPermission permission) {
      final chain = ChainBuilder(space)
        ..create(alice, collection: everyone)
        ..invite(alice, bob, grants: {everyone: permission});
      return SpaceHold(chain: chain.state, account: alice.id, collections: {_noteId: everyone});
    }

    const door = CustomField(name: 'Door', value: 'made-up-door', kind: CustomFieldKind.hidden);
    final app = await openNote(tester, note: _note.copyWith(fields: [door]).inSpace(space));
    void report(CollectionPermission permission) =>
        app.container.read(hiddenPasswordsProvider.notifier).remember(space, holdFor(permission));

    report(CollectionPermission.editHidePasswords);
    await tester.pumpAndSettle();
    expect(action, findsNothing);

    report(CollectionPermission.edit);
    await tester.pumpAndSettle();
    expect(action, findsOneWidget);
  });

  testWidgets('a private key asks who it is before anything of it goes into a form', (tester) async {
    final check = FakeOwnerCheck(passes: false);
    final app = await startApp(tester, TestApp(), overrides: [check.asOverride]);
    await createVault(tester);
    final text = File('test/fixtures/keys/openssh/ed25519').readAsStringSync();
    final parsed = await tester.runAsync(() => crypto.readPrivateKey(text));
    await app.container
        .read(vaultControllerProvider.notifier)
        .addKey(vaultKeyOf(parsed!, id: 'k1', name: 'laptop', origin: KeyOrigin.imported));
    await waitOutToasts(tester);
    await tapOn(tester, tab('nav.vault'));
    // The tab opens on the logins
    await showKinds(tester);
    await tapOn(tester, find.text('laptop'));
    expect(find.byType(KeySheet), findsOneWidget);

    await choose(tester, 'note');
    await tester.pumpAndSettle();

    expect(check.reasons, [t('keys.private.biometric')]);
    expect(notice, findsNothing);
    expect(vault(app).notes, isEmpty);
    expect(vault(app).keys.single.id, 'k1');
  });

  testWidgets('a form whose item changed meanwhile saves nothing and opens again on the newest version', (tester) async {
    const note = SecureNote(id: _noteId, title: 'Bank', text: 'username: ada\npassword: made-up-one', addedAt: 0);
    final app = await openNote(tester, note: note);
    await choose(tester, 'login');
    await waitFor(tester, find.byType(LoginEditSheet));
    final held = vault(app).notes.single;
    await app.container.read(vaultControllerProvider.notifier).saveEntries([held.copyWith(text: 'username: grace\npassword: made-up-two')]);

    await tapOn(tester, find.widgetWithText(FilledButton, t('logins.save')));
    await waitFor(tester, find.widgetWithText(TextField, 'grace'));

    expect(app.container.read(toastsProvider)?.message, t('convert.changed'));
    expect(vault(app).logins, isEmpty);
    expect(find.byType(LoginEditSheet), findsOneWidget);
    await waitOutToasts(tester);
    await tapOn(tester, find.widgetWithText(FilledButton, t('logins.save')));

    expect(vault(app).logins.single.username, 'grace');
    expect(vault(app).logins.single.password, 'made-up-two');
  });

  testWidgets('recovery codes with earlier versions do not say these stay with the original', (tester) async {
    final service = BackupService(
      id: _service.id,
      serviceName: _service.serviceName,
      codes: _service.codes,
      addedAt: 0,
      extra: const {
        'history': [
          {'at': 1, 'body': <String, Object?>{}},
        ],
      },
    );
    final app = await openRecoveryCodes(tester, services: [service]);
    await tapOn(tester, find.text('GitHub'));
    await choose(tester, 'note');
    await waitFor(tester, notice);

    expect(find.text(t('convert.notice.noTrash')), findsOneWidget);
    expect(find.text(t('convert.notice.history')), findsNothing);
    expect(vault(app).notes, isEmpty);
  });

  testWidgets('a hidden value the new type has no place for is shown, masked, before it is saved', (tester) async {
    const note = SecureNote(
      id: _noteId,
      title: 'Ada',
      text: 'email: ada@example.com',
      fields: [CustomField(name: 'Door', value: 'made-up-door', kind: CustomFieldKind.hidden)],
      addedAt: 0,
    );
    await openNote(tester, note: note);

    await choose(tester, 'contact');
    await waitFor(tester, find.byType(AddPersonSheet));

    expect(find.byType(CustomFieldsEditor), findsOneWidget);
    expect(tester.widget<TextField>(find.widgetWithText(TextField, 'made-up-door')).obscureText, isTrue);
  });

  testWidgets('a code being changed into a login is not offered as that login’s code', (tester) async {
    const source = OtpAccount(
      id: '55555555-5555-4555-8555-555555555555',
      issuer: 'Source',
      label: 'ada',
      secret: 'JBSWY3DPEHPK3PXP',
      addedAt: 0,
    );
    final other = source.copyWith(id: '66666666-6666-4666-8666-666666666666', issuer: 'Other', secret: 'KRSXG5CTMVRXEZLU');
    final app = await openRecoveryCodes(tester, accounts: [source, other]);
    final change = TypeChange(source: source, to: ConvertKind.login, id: uuid(0x77), now: 0, label: (key) => key);
    await tester.runAsync(change.convert);

    unawaited(showLoginEditSheet(tester.element(find.byType(Scaffold).last), change: change));
    await tester.pumpAndSettle();
    await tapOn(tester, find.text(t('logins.code')));

    expect(find.byKey(ValueKey('code:${other.id}')), findsOneWidget);
    expect(find.byKey(ValueKey('code:${source.id}')), findsNothing);
    expect(vault(app).logins, isEmpty);
  });

  testWidgets('a second tap on the action does not stack a second list', (tester) async {
    // Tall enough for the note's page to have built its last rows
    tester.view.physicalSize = const Size(393, 1800);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await openNote(tester);

    await tester.ensureVisible(action);
    await tester.pumpAndSettle();
    // Both before a frame: Flutter itself holds back a second touch once the list is on its way
    final tap = tester.widget<GroupRow>(action).onTap!;
    tap();
    tap();
    await waitFor(tester, find.byType(ChangeTypeSheet));

    expect(find.byType(ChangeTypeSheet), findsOneWidget);
  });

  testWidgets('a second tap on Add does not change the note into a key twice', (tester) async {
    final text = File('test/fixtures/keys/openssh/ed25519').readAsStringSync();
    final app = await openNote(
      tester,
      note: SecureNote(id: _noteId, title: 'Deploy', text: text, addedAt: 0),
    );
    await choose(tester, 'key');
    await waitFor(tester, find.byType(ImportKeySheet));
    final add = find.text(t('keys.import.add'));
    await tester.ensureVisible(add);
    await tester.pumpAndSettle();

    // Both before a frame, as the button is off from the next one on
    final tap = tester.widget<ButtonStyleButton>(find.ancestor(of: add, matching: find.bySubtype<ButtonStyleButton>())).onPressed!;
    tap();
    tap();
    await tester.pumpAndSettle();

    expect(vault(app).keys, hasLength(1));
    expect(app.container.read(toastsProvider)?.message, t('convert.done'));
  });
}
