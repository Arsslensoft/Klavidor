import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/core/providers.dart';
import 'package:klavidor/core/storage/key_value_store.dart';
import 'package:klavidor/core/toasts.dart';
import 'package:klavidor/crypto/keys/keys.dart' as crypto;
import 'package:klavidor/features/convert/change_type_sheet.dart';
import 'package:klavidor/features/convert/convert.dart';
import 'package:klavidor/features/export/space_export.dart';
import 'package:klavidor/features/keys/key_bridge.dart';
import 'package:klavidor/features/spaces/hidden_passwords.dart';
import 'package:klavidor/features/spaces/space_types.dart';
import 'package:klavidor/i18n/messages.dart';
import 'package:klavidor/models/backup_service.dart';
import 'package:klavidor/models/custom_field.dart';
import 'package:klavidor/models/login.dart';
import 'package:klavidor/models/safe_code.dart';
import 'package:klavidor/models/secure_note.dart';
import 'package:klavidor/models/vault_entry.dart';
import 'package:klavidor/models/vault_key.dart';
import 'package:klavidor/vault/biometrics.dart';
import 'package:klavidor/vault/vault_controller.dart';
import 'package:klavidor/vault/vault_providers.dart';
import 'package:klavidor/vault/vault_registry.dart';
import 'package:klavidor/vault/vault_store.dart';

import '../fakes/fake_unlock_keys.dart';
import '../features/spaces/chain_kit.dart';
import 'fast_kdf.dart';

class _NoBiometrics implements Biometrics {
  @override
  Future<bool> isAvailable() async => false;

  @override
  Future<bool> authenticate(String reason) async => false;
}

/// A vault store whose saves of recovery codes or of logins fail on demand, as a full disk would.
class _FlakyStore extends VaultStore {
  _FlakyStore(super.store, super.vaults) : super(deriveKey: fastKdf);

  bool failServices = false;
  bool failLogins = false;

  @override
  Future<void> saveBackupServices(List<BackupService> services, VaultSession session) =>
      failServices ? Future.error(Exception('disk full')) : super.saveBackupServices(services, session);

  @override
  Future<void> saveLogins(List<Login> logins, VaultSession session) =>
      failLogins ? Future.error(Exception('disk full')) : super.saveLogins(logins, session);
}

const _noteId = '11111111-1111-4111-8111-111111111111';
const _loginId = '22222222-2222-4222-8222-222222222222';
const _serviceId = '33333333-3333-4333-8333-333333333333';
const _newId = '44444444-4444-4444-8444-444444444444';

const _note = SecureNote(id: _noteId, title: 'GitHub recovery codes', text: '1. abcd-1234\n2. efgh-5678\n3. ijkl-9012', addedAt: 1);
const _login = Login(id: _loginId, name: 'GitHub', username: 'ada', password: 'pw-1', addedAt: 1);
const _service = BackupService(
  id: _serviceId,
  serviceName: 'GitHub',
  codes: [BackupCode(code: 'abcd-1234')],
  addedAt: 1,
);

void main() {
  late MessageCatalog catalog;
  late _FlakyStore vaultStore;
  late ProviderContainer container;
  late SpaceExportRule exportRule;
  final now = DateTime.utc(2026, 12, 31, 12);

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    catalog = await MessageCatalog.load();
  });

  setUp(() {
    final store = KeyValueStore.memory();
    final vaults = VaultRegistry(store);
    vaultStore = _FlakyStore(store, vaults);
    exportRule = SpaceExportRule(blocked: const {}, known: const {}, isServerSpace: (_) => true);
    container = ProviderContainer(
      overrides: [
        keyValueStoreProvider.overrideWithValue(store),
        messageCatalogProvider.overrideWithValue(catalog),
        vaultRegistryProvider.overrideWithValue(vaults),
        vaultStoreProvider.overrideWithValue(vaultStore),
        biometricsProvider.overrideWithValue(_NoBiometrics()),
        FakeUnlockKeys(available: false).asOverride,
        clockProvider.overrideWithValue(() => now),
        spaceExportRuleProvider.overrideWith((ref) => exportRule),
      ],
    );
    addTearDown(container.dispose);
  });

  VaultController controller() => container.read(vaultControllerProvider.notifier);
  VaultState state() => container.read(vaultControllerProvider);
  ToastMessage? toast() => container.read(toastsProvider);
  String t(String id, [Map<String, Object?> args = const {}]) => catalog.of(AppLocale.en).t(id, args);

  Future<VaultSession> open({
    List<SecureNote> notes = const [],
    List<Login> logins = const [],
    List<BackupService> services = const [],
  }) async {
    final session = await vaultStore.setupVault('pw');
    await vaultStore.saveNotes(notes, session);
    await vaultStore.saveLogins(logins, session);
    await vaultStore.saveBackupServices(services, session);
    await controller().open(session);
    await pumpEventQueue();
    return session;
  }

  Future<Converted> convert(VaultEntry<Object?> source, ConvertKind to, {String id = _newId}) =>
      convertEntry(source, to, id: id, now: now.millisecondsSinceEpoch, label: (key) => t(convertLabelIds[key]!));

  final space = uuid(0x5a);
  final everyone = uuid(0xe0);

  /// Reports [space] as Alice's, with the items in a collection Bob has [bob] on.
  void reportSpace(CollectionPermission bob) {
    final alice = Person(1);
    final other = Person(2);
    final chain = ChainBuilder(space)
      ..create(alice, collection: everyone)
      ..invite(alice, other, grants: {everyone: bob});
    final collections = {_loginId: everyone, _noteId: everyone, _serviceId: everyone};
    final hold = SpaceHold(chain: chain.state, account: alice.id, collections: collections);
    container.read(hiddenPasswordsProvider.notifier).remember(space, hold);
  }

  test('every label klavidor-core asks for has a message, in every language', () {
    expect(convertLabelIds.keys.toSet(), convertLabelKeys.toSet());
    for (final locale in AppLocale.values) {
      for (final id in convertLabelIds.values) {
        expect(catalog.of(locale).t(id), isNot(id), reason: '$locale $id');
      }
    }
  });

  group('a change of type', () {
    test('adds the new item, moves the old one to the Trash and moves its links', () async {
      final session = await open(notes: [_note], logins: [_login]);
      expect(await controller().linkItems(state().notes.single, state().logins.single), isTrue);
      final note = state().notes.single;
      final draft = (await convert(note, ConvertKind.backupCodes)).entry;

      expect(await controller().changeType(note, draft, old: OldItem.trash), isTrue);

      expect(state().notes, isEmpty);
      expect(state().allNotes.single.trashedAt, now.millisecondsSinceEpoch);
      final service = state().backupServices.single;
      expect(service.id, _newId);
      expect(service.serviceName, 'GitHub');
      expect(service.codes.map((code) => code.code), ['abcd-1234', 'efgh-5678', 'ijkl-9012']);
      expect(service.links.map((link) => link.id), [_loginId]);
      expect(state().logins.single.links.map((link) => link.id), [_newId]);
      expect(toast()?.message, t('convert.done'));
      expect(toast()?.actionLabel, t('app.undo'));
      // Saved, so sync carries it, and it is what the next opening reads
      expect((await vaultStore.loadBackupServices(session)).single.id, _newId);
      expect((await vaultStore.loadNotes(session)).single.trashedAt, isNotNull);
    });

    test('is taken back by Undo, links included', () async {
      final session = await open(notes: [_note], logins: [_login]);
      await controller().linkItems(state().notes.single, state().logins.single);
      final note = state().notes.single;
      await controller().changeType(note, (await convert(note, ConvertKind.backupCodes)).entry, old: OldItem.trash);

      toast()!.onAction!();
      await pumpEventQueue();

      expect(state().backupServices, isEmpty);
      expect(state().notes.single.trashedAt, isNull);
      expect(state().notes.single.links.map((link) => link.id), [_loginId]);
      expect(state().logins.single.links.map((link) => link.id), [_noteId]);
      expect(await vaultStore.loadBackupServices(session), isEmpty);
      expect((await vaultStore.loadNotes(session)).single.trashedAt, isNull);
    });

    test('leaves the old item as it was when the new one cannot be saved', () async {
      final session = await open(notes: [_note]);
      final note = state().notes.single;
      final draft = (await convert(note, ConvertKind.backupCodes)).entry;
      vaultStore.failServices = true;

      expect(await controller().changeType(note, draft, old: OldItem.trash), isFalse);

      expect(state().backupServices, isEmpty);
      expect(state().notes.single.trashedAt, isNull);
      expect(toast()?.message, isNot(t('convert.done')));
      expect((await vaultStore.loadNotes(session)).single.trashedAt, isNull);
    });

    test('takes the new item away again when a later save fails', () async {
      final session = await open(notes: [_note], logins: [_login]);
      await controller().linkItems(state().notes.single, state().logins.single);
      final note = state().notes.single;
      final draft = (await convert(note, ConvertKind.backupCodes)).entry;
      vaultStore.failLogins = true;

      expect(await controller().changeType(note, draft, old: OldItem.trash), isFalse);

      expect(state().backupServices, isEmpty);
      expect(state().notes.single.trashedAt, isNull);
      expect(state().logins.single.links.map((link) => link.id), [_noteId]);
      expect(await vaultStore.loadBackupServices(session), isEmpty);
    });

    test('deletes recovery codes for good, or keeps both linked, as asked', () async {
      final session = await open(services: [_service]);
      final service = state().backupServices.single;
      final draft = (await convert(service, ConvertKind.note)).entry;

      expect(await controller().changeType(service, draft, old: OldItem.keep), isTrue);
      expect(state().backupServices.single.links.map((link) => link.id), [_newId]);
      expect(state().notes.single.links.map((link) => link.id), [_serviceId]);

      toast()!.onAction!();
      await pumpEventQueue();
      expect(state().notes, isEmpty);

      expect(await controller().changeType(state().backupServices.single, draft, old: OldItem.delete), isTrue);
      expect(state().allBackupServices, isEmpty);
      expect(await vaultStore.loadBackupServices(session), isEmpty);

      // Deleted for good, and still Undo gives it back
      toast()!.onAction!();
      await pumpEventQueue();
      expect(state().backupServices.single.id, _serviceId);
      expect(state().notes, isEmpty);
    });

    test('keeps what was changed meanwhile through Undo, and puts a changed new item in the Trash', () async {
      final session = await open(notes: [_note], logins: [_login]);
      await controller().linkItems(state().logins.single, state().notes.single);
      final login = state().logins.single;
      await controller().changeType(login, (await convert(login, ConvertKind.note)).entry, old: OldItem.trash);
      final undo = toast()!.onAction!;
      final added = state().notes.firstWhere((note) => note.id == _newId);
      final linked = state().notes.firstWhere((note) => note.id == _noteId);
      expect(await controller().saveEntries([added.copyWith(text: 'typed since'), linked.copyWith(title: 'Renamed')]), isTrue);

      undo();
      await pumpEventQueue();

      expect(state().logins.single.trashedAt, isNull);
      expect(state().logins.single.links.map((link) => link.id), [_noteId]);
      expect(state().notes.single.title, 'Renamed');
      expect(state().notes.single.links.map((link) => link.id), [_loginId]);
      final thrown = state().allNotes.firstWhere((note) => note.id == _newId);
      expect(thrown.text, 'typed since');
      expect(thrown.trashedAt, isNotNull);
      expect(thrown.links, isEmpty);
      expect((await vaultStore.loadLogins(session)).single.trashedAt, isNull);
    });

    test('keeps a changed new item through Undo where its kind has no Trash', () async {
      await open(notes: [_note]);
      final note = state().notes.single;
      await controller().changeType(note, (await convert(note, ConvertKind.backupCodes)).entry, old: OldItem.trash);
      final undo = toast()!.onAction!;
      await controller().saveEntries([state().backupServices.single.copyWith(serviceName: 'GitHub work')]);

      undo();
      await pumpEventQueue();

      expect(state().notes.single.trashedAt, isNull);
      expect(state().backupServices.single.serviceName, 'GitHub work');
    });

    test('saves nothing of a draft made before the item changed', () async {
      await open(notes: [_note], logins: [_login]);
      final read = state().notes.single;
      final draft = (await convert(read, ConvertKind.backupCodes)).entry;
      await controller().saveEntries([read.copyWith(text: '9999-aaaa')]);
      var told = 0;

      expect(await controller().changeType(read, draft, old: OldItem.trash, onSourceChanged: () => told++), isFalse);

      expect(told, 1);
      expect(toast()?.message, t('convert.changed'));
      expect(state().backupServices, isEmpty);
      expect(state().notes.single.text, '9999-aaaa');

      // A link made since is no change to what the draft holds
      final current = state().notes.single;
      final again = (await convert(current, ConvertKind.backupCodes)).entry;
      await controller().linkItems(current, state().logins.single);
      expect(await controller().changeType(current, again, old: OldItem.trash), isTrue);
    });

    test('keeps a Safe Code of a space that forbids exports, within the space too', () async {
      const code = SafeCode(id: _serviceId, name: 'Family', secret: 'made-up-secret', addedAt: 1);
      exportRule = SpaceExportRule(blocked: {space}, known: {space}, isServerSpace: (_) => true);
      await open();
      await controller().saveEntries([code.inSpace(space)]);
      reportSpace(CollectionPermission.edit);
      final held = state().safeCodes.single;
      final draft = (await convert(held, ConvertKind.note)).entry;

      expect(await controller().changeType(held, draft, old: OldItem.trash), isFalse);

      expect(toast()?.message, t('safeCodes.share.blocked'));
      expect(state().notes, isEmpty);
      expect(state().safeCodes.single.trashedAt, isNull);
    });

    test('keeps the type of a login whose password is hidden from any member', () async {
      await open(logins: [_login.inSpace(space)]);
      reportSpace(CollectionPermission.editHidePasswords);
      final login = state().logins.single;
      final draft = (await convert(login, ConvertKind.note)).entry;

      expect(await controller().changeType(login, draft, old: OldItem.trash), isFalse);

      expect(toast()?.message, t('convert.refused'));
      expect(state().notes, isEmpty);
      expect(state().logins.single.trashedAt, isNull);
      expect(container.read(hiddenPasswordsProvider).hiddenFromSome(login), isTrue);
      reportSpace(CollectionPermission.edit);
      expect(container.read(hiddenPasswordsProvider).hiddenFromSome(login), isFalse);
      // No chain reported: it can't be said that nobody is kept from it
      expect(const HiddenPasswords().hiddenFromSome(login), isTrue);
    });

    test('keeps the type of any item whose hidden field a member sees masked', () async {
      const door = CustomField(name: 'Door', value: 'made-up-door', kind: CustomFieldKind.hidden);
      await open(
        notes: [
          _note.copyWith(fields: [door]).inSpace(space),
        ],
      );
      reportSpace(CollectionPermission.viewHidePasswords);
      final note = state().notes.single;
      final draft = (await convert(note, ConvertKind.backupCodes)).entry;

      expect(await controller().changeType(note, draft, old: OldItem.trash), isFalse);

      expect(toast()?.message, t('convert.refused'));
      expect(state().backupServices, isEmpty);
      expect(state().notes.single.trashedAt, isNull);
      // With no hidden field there is nothing to keep from anyone
      expect(container.read(hiddenPasswordsProvider).hiddenFromSome(_note.inSpace(space)), isFalse);
    });

    test('changes a key into a note and back again', () async {
      await open();
      final text = File('test/fixtures/keys/openssh/ed25519').readAsStringSync();
      final parsed = await crypto.readPrivateKey(text);
      await controller().addKey(vaultKeyOf(parsed, id: _serviceId, name: 'laptop', origin: KeyOrigin.imported));
      final key = state().keys.single;
      expect(await controller().changeType(key, (await convert(key, ConvertKind.note)).entry, old: OldItem.trash), isTrue);

      final note = state().notes.single;
      final back = await convert(note, ConvertKind.key, id: _loginId);

      expect(await controller().changeType(note, back.entry, old: OldItem.trash), isTrue);
      expect(state().keys.single.id, _loginId);
    });

    test('does nothing to an item that is in the Trash by now', () async {
      await open(notes: [_note]);
      final note = state().notes.single;
      final draft = (await convert(note, ConvertKind.backupCodes)).entry;
      await controller().deleteNote(note);

      expect(await controller().changeType(note, draft, old: OldItem.trash), isFalse);

      expect(state().backupServices, isEmpty);
    });
  });
}
