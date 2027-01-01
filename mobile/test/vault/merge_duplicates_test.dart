import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/core/providers.dart';
import 'package:klavidor/core/storage/key_value_store.dart';
import 'package:klavidor/core/toasts.dart';
import 'package:klavidor/crypto/bytes.dart';
import 'package:klavidor/features/duplicates/dedup_store.dart';
import 'package:klavidor/features/duplicates/dedup_tagger.dart';
import 'package:klavidor/features/duplicates/duplicate_merge.dart';
import 'package:klavidor/features/spaces/held_content_view.dart' show lostEntry;
import 'package:klavidor/features/spaces/hidden_passwords.dart';
import 'package:klavidor/features/sync/klavidor/km_files.dart' show kmAttachmentKey;
import 'package:klavidor/features/sync/sync_store.dart';
import 'package:klavidor/i18n/messages.dart';
import 'package:klavidor/models/identity.dart';
import 'package:klavidor/models/login.dart';
import 'package:klavidor/models/otp_account.dart';
import 'package:klavidor/models/payment_card.dart';
import 'package:klavidor/models/secure_note.dart';
import 'package:klavidor/models/vault_entry.dart' show VaultEntry;
import 'package:klavidor/vault/attachment_store.dart';
import 'package:klavidor/vault/biometrics.dart';
import 'package:klavidor/vault/item_links.dart' show entriesOf;
import 'package:klavidor/vault/vault_controller.dart';
import 'package:klavidor/vault/vault_providers.dart';
import 'package:klavidor/vault/vault_registry.dart';
import 'package:klavidor/vault/vault_store.dart';
import 'package:klavidor_core/models/report_settings.dart' show ChainHead;
import 'package:klavidor_core/models/trash.dart';

import '../fakes/fake_attachments.dart';
import '../fakes/fake_unlock_keys.dart';
import 'fast_kdf.dart';

class _NoBiometrics implements Biometrics {
  @override
  Future<bool> isAvailable() async => false;

  @override
  Future<bool> authenticate(String reason) async => false;
}

/// A vault store whose saves of logins fail on demand, as a full disk would.
class _FlakyStore extends VaultStore {
  _FlakyStore(super.store, super.vaults) : super(deriveKey: fastKdf);

  bool failSaves = false;

  /// Runs as a save of logins starts.
  void Function()? onSave;

  @override
  Future<void> saveLogins(List<Login> logins, VaultSession session) {
    onSave?.call();
    return failSaves ? Future.error(Exception('disk full')) : super.saveLogins(logins, session);
  }
}

const _serverSpace = '00000000-0000-4000-8000-00000000000a';

class _Access extends HiddenPasswordsNotifier {
  @override
  HiddenPasswords build() => const HiddenPasswords({}, {'team', _serverSpace});
}

Login _login(String id, {String name = 'Proton', String password = 'one', String? accountId, String? spaceId}) => Login(
  id: id,
  name: name,
  username: 'sam',
  password: password,
  websites: const ['proton.me'],
  accountId: accountId,
  spaceId: spaceId,
  addedAt: 0,
);

// The plan's tasks 6.1 and 6.2: a merge, its roll-back and its Undo
void main() {
  late MessageCatalog catalog;
  late KeyValueStore store;
  late VaultRegistry vaults;
  late _FlakyStore vaultStore;
  late ProviderContainer container;
  late FakeAttachmentStore files;
  var now = DateTime.utc(2026, 11, 21, 12);

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    catalog = await MessageCatalog.load();
  });

  setUp(() {
    store = KeyValueStore.memory();
    vaults = VaultRegistry(store);
    vaultStore = _FlakyStore(store, vaults);
    files = FakeAttachmentStore();
    now = DateTime.utc(2026, 11, 21, 12);
    container = ProviderContainer(
      overrides: [
        keyValueStoreProvider.overrideWithValue(store),
        messageCatalogProvider.overrideWithValue(catalog),
        vaultRegistryProvider.overrideWithValue(vaults),
        vaultStoreProvider.overrideWithValue(vaultStore),
        biometricsProvider.overrideWithValue(_NoBiometrics()),
        attachmentStoreProvider.overrideWithValue(files),
        FakeUnlockKeys(available: false).asOverride,
        clockProvider.overrideWithValue(() => now),
        // 'team' is a space this account may change (a WebDAV space has no roles); 'viewed' is one whose access it can't tell
        hiddenPasswordsProvider.overrideWith(_Access.new),
      ],
    );
    addTearDown(container.dispose);
  });

  VaultController controller() => container.read(vaultControllerProvider.notifier);
  VaultState state() => container.read(vaultControllerProvider);
  ToastMessage? toast() => container.read(toastsProvider);
  String t(String id, [Map<String, Object?> args = const {}]) => catalog.of(AppLocale.en).t(id, args);
  void later(Duration by) => now = now.add(by);

  Future<VaultSession> openNew() async {
    final session = await vaultStore.setupVault('pw');
    await controller().open(session);
    return session;
  }

  test('a version a key replacement displaced is saved as a change of the item, in the space it is in', () async {
    await openNew();
    await controller().addLogin(_login('a', password: 'old', spaceId: 'team'));
    final id = state().logins.single.id;

    expect(await controller().saveLostVersion(_login(id, password: 'newer')), isTrue);
    expect(await controller().saveLostVersion(_login('gone', password: 'newer')), isFalse);

    expect((state().logins.single.password, state().logins.single.spaceId), ('newer', 'team'));
  });

  test('a displaced version of any kind the vault lists is saved, codes and recovery codes among them', () async {
    await openNew();
    const kinds = ['otp', 'backup-codes', 'key-otp', 'note', 'passkey', 'pgp-key', 'contact', 'login', 'card', 'identity', 'file'];
    for (final kind in kinds) {
      final id = 'item-$kind';
      final json = <String, Object?>{'id': id, 'addedAt': 1, if (kind == 'pgp-key') 'kind': 'pgp'};
      VaultEntry<Object?> version(Map<String, Object?> entry) =>
          lostEntry((id: 'lost', kind: kind, revision: 2, name: null, entry: entry))!;
      expect(await controller().saveEntries([version(json)]), isTrue, reason: kind);

      final newer = version({...json, 'marker': 'newer'});

      expect(controller().canSaveLostVersion(newer), isTrue, reason: kind);
      expect(await controller().saveLostVersion(newer), isTrue, reason: kind);
      expect(entriesOf(state().lists).firstWhere((entry) => entry.id == id).toJson()['marker'], 'newer', reason: kind);
    }
    final gone = lostEntry((id: 'lost', kind: 'otp', revision: 2, name: null, entry: {'id': 'gone', 'addedAt': 1}))!;
    expect(controller().canSaveLostVersion(gone), isFalse);
  });

  test('the head of a space’s chain is kept in the report settings, the last one written', () async {
    await openNew();
    expect(controller().chainHeadOf(_serverSpace), isNull);

    await controller().keepChainHead(_serverSpace, ChainHead(epoch: 1, seq: 4, link: b64(Uint8List(32))));
    await controller().keepChainHead(_serverSpace, ChainHead(epoch: 1, seq: 2, link: b64(Uint8List(32))));

    expect(controller().chainHeadOf(_serverSpace)!.seq, 2);
    expect(state().reportSettings, hasLength(1));
  });

  /// Two logins one site and username apart, the second added a minute after the first.
  Future<void> twoLogins({String? spaceOfSecond}) async {
    await controller().addLogin(_login('a', name: 'proton.me', password: 'old'));
    later(const Duration(minutes: 1));
    await controller().addLogin(_login('b', name: 'Proton Mail', password: 'new', spaceId: spaceOfSecond));
  }

  /// Two codes of one secret, the second a minute newer, and a login linked to the first: the ids they were given.
  Future<({String root, String aws})> twoCodesAndALink() async {
    await controller().addAccount(OtpAccount(id: 'x', issuer: 'AWS root account', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 0));
    later(const Duration(minutes: 1));
    await controller().addAccount(OtpAccount(id: 'y', issuer: 'Amazon Web Services', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 0));
    final root = state().accounts.firstWhere((account) => account.issuer == 'AWS root account').id;
    final aws = state().accounts.firstWhere((account) => account.issuer == 'Amazon Web Services').id;
    await controller().addLogin(_login('l', name: 'AWS', accountId: root));
    return (root: root, aws: aws);
  }

  MergeChoices loginChoices({Set<String> readOnly = const {}}) => MergeChoices(dedupItems(logins: state().logins), readOnlySlots: readOnly);

  Future<List<MergeRecord>> records() async => (await DedupStore(vaultStore).loadAnswers(state().session!)).mergeRecords;

  group('a merge', () {
    test('keeps the newest login, loses no password and removes the other', () async {
      await openNew();
      await twoLogins();

      expect(await controller().mergeDuplicates(loginChoices()), isTrue);

      final login = state().logins.single;
      expect((login.id, login.name, login.password), ('b', 'Proton Mail', 'new'));
      expect(login.previousPasswords!.map((previous) => previous.password), ['old']);
      expect(toast()?.message, t('vault.snack.duplicatesMerged', {'count': 1}));
      expect(toast()?.actionLabel, t('app.undo'));
    });

    test('writes its record first, with both items as they were', () async {
      await openNew();
      await twoLogins();
      final before = state().logins;

      await controller().mergeDuplicates(loginChoices());

      final record = (await records()).single;
      expect(record.kind, 'login');
      expect(record.kept, before.last.toJson());
      expect(record.removed, [before.first.toJson()]);
      expect(record.undoable(now.millisecondsSinceEpoch), isTrue);
    });

    // A change is dated after the copy it is made on: two of one instant leave the kept item dated past the clock
    test('records the date the kept item is saved with, so its undo plan doesn\'t take it for one edited since', () async {
      await openNew();
      await twoLogins();

      await controller().mergeDuplicates(loginChoices());

      final record = (await records()).single;
      final held = {for (final login in state().allLogins) login.id: login};
      expect(record.at, state().logins.single.changedAt);
      expect(planUndo(record, find: (id) => held[id])!.keptEdited, isFalse);
    });

    test('keeps the space\'s copy when the group is across places', () async {
      await openNew();
      await twoLogins(spaceOfSecond: 'team');
      // The vault's copy is the newer one, and the space's still stays
      later(const Duration(minutes: 5));
      await controller().updateLogin(state().logins.first.copyWith(name: 'Proton newest'));

      await controller().mergeDuplicates(loginChoices());

      final login = state().logins.single;
      expect((login.id, login.spaceId, login.name), ('b', 'team', 'Proton newest'));
    });

    test('puts no item back into a vault that locked while its save failed', () async {
      await openNew();
      await twoLogins();
      final choices = loginChoices();
      vaultStore
        ..failSaves = true
        ..onSave = controller().lockAutomatically;

      expect(await controller().mergeDuplicates(choices), isFalse);

      expect(state().logins, isEmpty);
    });

    test('removes no copy from a space this account only views', () async {
      await openNew();
      await twoLogins(spaceOfSecond: 'viewed');
      final before = state().logins;
      final choices = loginChoices().withKept('a');

      expect(await controller().mergeDuplicates(choices), isFalse);

      expect(state().logins, before);
      expect(await records(), isEmpty);
    });

    test('merges each kind of item into one', () async {
      await openNew();
      await controller().addNote(const SecureNote(id: 'n1', title: 'Old', text: 'same', addedAt: 0));
      later(const Duration(minutes: 1));
      await controller().addNote(const SecureNote(id: 'n2', title: 'New', text: 'same', addedAt: 0));
      await controller().addAccount(OtpAccount(id: 'c1', issuer: 'Google', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 0));
      later(const Duration(minutes: 1));
      await controller().addAccount(OtpAccount(id: 'c2', issuer: 'google.com', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 0));
      await controller().addBackupService('GitLab', ['1', '2']);
      await controller().addBackupService('GitLab again', ['2', '1']);
      await controller().addCard(
        const PaymentCard(id: 'k1', name: 'Visa', number: '4111111111111111', expMonth: 12, expYear: 2030, addedAt: 0),
      );
      await controller().addCard(
        const PaymentCard(id: 'k2', name: 'Visa 2', number: '4111 1111 1111 1111', expMonth: 12, expYear: 2030, addedAt: 0),
      );
      await controller().addIdentity(const Identity(id: 'i1', name: 'Home', givenName: 'Sam', email: 'sam@example.org', addedAt: 0));
      await controller().addIdentity(const Identity(id: 'i2', name: 'Work', givenName: 'Sam', email: 'sam@example.org', addedAt: 0));

      expect(await controller().mergeDuplicates(MergeChoices(dedupItems(notes: state().notes))), isTrue);
      expect(await controller().mergeDuplicates(MergeChoices(dedupItems(accounts: state().accounts))), isTrue);
      expect(await controller().mergeDuplicates(MergeChoices(dedupItems(services: state().backupServices))), isTrue);
      expect(await controller().mergeDuplicates(MergeChoices(dedupItems(cards: state().cards))), isTrue);
      expect(await controller().mergeDuplicates(MergeChoices(dedupItems(identities: state().identities))), isTrue);

      expect(state().notes.single.title, 'New');
      expect(state().accounts.single.issuer, 'google.com');
      expect(state().backupServices, hasLength(1));
      expect(state().cards, hasLength(1));
      expect(state().identities, hasLength(1));
      expect(await records(), hasLength(5));
    });

    test('relinks a login linked to a code that goes to the code that stays', () async {
      await openNew();
      final ids = await twoCodesAndALink();

      await controller().mergeDuplicates(MergeChoices(dedupItems(accounts: state().accounts)));

      expect(state().accounts.single.id, ids.aws);
      expect(state().logins.single.accountId, ids.aws);
      expect((await records()).single.relinked.single['accountId'], ids.root);
    });

    test('a failed save leaves the vault as it was, with no record, and says so', () async {
      await openNew();
      await twoLogins();
      final before = state().logins;

      vaultStore.failSaves = true;
      expect(await controller().mergeDuplicates(loginChoices()), isFalse);

      expect(state().logins, before);
      expect(await records(), isEmpty);
      expect(toast()?.message, t('vault.snack.duplicatesMergeFailed'));
    });

    test('a failed relink puts the code that was merged back', () async {
      await openNew();
      await twoCodesAndALink();
      final accounts = state().accounts;
      final logins = state().logins;

      vaultStore.failSaves = true;
      await controller().mergeDuplicates(MergeChoices(dedupItems(accounts: state().accounts)));

      expect(state().accounts, accounts);
      expect(state().logins, logins);
      expect(await records(), isEmpty);
    });
  });

  group('what a merge keeps', () {
    test('the copy that goes is moved to the Trash, not deleted', () async {
      await openNew();
      await twoLogins();

      await controller().mergeDuplicates(loginChoices());

      expect(state().allLogins.firstWhere((login) => login.id == 'a').isTrashed, isTrue);
    });

    test('a card keeps the security code and PIN only the older copy holds', () async {
      await openNew();
      await controller().addCard(
        const PaymentCard(
          id: 'k1',
          name: 'Visa',
          number: '4111111111111111',
          expMonth: 12,
          expYear: 2030,
          code: '123',
          pin: '0000',
          addedAt: 0,
        ),
      );
      later(const Duration(minutes: 1));
      await controller().addCard(
        const PaymentCard(id: 'k2', name: 'Visa', number: '4111111111111111', expMonth: 12, expYear: 2030, addedAt: 0),
      );

      await controller().mergeDuplicates(MergeChoices(dedupItems(cards: state().cards)));

      final card = state().cards.single;
      expect((card.id, card.code, card.pin), ('k2', '123', '0000'));
    });

    test('a server space’s file keeps no second copy under its id once the space’s name holds it', () async {
      await openNew();
      await container.read(syncProvider.notifier).load(state().session!);
      final key = b64(randomBytes(32));
      NoteAttachment of(String id) => NoteAttachment(id: id, name: 'scan.pdf', size: 4, key: key, addedAt: 0);
      final scoped = kmAttachmentKey('both', scope: _serverSpace);
      await controller().addNote(
        SecureNote(id: 'n1', title: 'Theirs', text: '', addedAt: 0, spaceId: _serverSpace, attachments: [of('both'), of('plain')]),
      );
      final vaultId = state().vault.id;
      for (final name in ['both', scoped, 'plain']) {
        await files.writeSealed(vaultId, name, Uint8List(4));
        files.files[vaultId]![name] = (sealed: Uint8List(4), modified: DateTime.utc(2020));
      }

      await controller().sweepAttachments();

      expect(files.files[vaultId]!.keys, unorderedEquals([scoped, 'plain']));
    });

    /// Two notes of one text, the older with a file the server holds.
    Future<void> twoNotesOneFile() async {
      const file = NoteAttachment(id: 'f1', name: 'scan.pdf', size: 4, key: 'a2V5', addedAt: 0, extra: {'kemlockFile': 'file-1'});
      await controller().addNote(const SecureNote(id: 'n1', title: 'Passport', text: 'same', addedAt: 0, attachments: [file]));
      later(const Duration(minutes: 1));
      await controller().addNote(const SecureNote(id: 'n2', title: 'Passport', text: 'same', addedAt: 0));
    }

    test('nothing is removed while a file of the copy that goes is not on this phone', () async {
      await openNew();
      await twoNotesOneFile();
      final before = state().allNotes;

      expect(await controller().mergeDuplicates(MergeChoices(dedupItems(notes: state().notes))), isFalse);

      expect(state().allNotes, before);
      expect(await records(), isEmpty);
      expect(toast()?.message, t('vault.snack.mergeNeedsFiles'));
    });

    test('a file of the copy that goes is kept, to be sent again from this phone', () async {
      await openNew();
      await twoNotesOneFile();
      await files.writeSealed(state().vault.id, 'f1', Uint8List.fromList([1, 2, 3, 4]));

      expect(await controller().mergeDuplicates(MergeChoices(dedupItems(notes: state().notes))), isTrue);

      final kept = state().notes.single.files.single;
      expect((state().notes.single.id, kept.id, kept.extra['kemlockFile']), ('n2', 'f1', null));
    });

    /// A file of a space item and, under the same id, another file on this phone, each with its own key.
    Future<({NoteAttachment theirs, NoteAttachment mine})> twoFilesOfOneId() async {
      final theirKey = randomBytes(32);
      final myKey = randomBytes(32);
      NoteAttachment of(Uint8List key) =>
          NoteAttachment(id: 'f1', name: 'scan.pdf', size: 4, key: b64(key), addedAt: 0, extra: const {'kemlockFile': 'file-1'});
      await files.write(state().vault.id, 'f1', Uint8List.fromList([9, 9, 9, 9]), myKey);
      await files.write(state().vault.id, kmAttachmentKey('f1', scope: 'team'), Uint8List.fromList([1, 2, 3, 4]), theirKey);
      return (theirs: of(theirKey), mine: of(myKey));
    }

    test('nothing is merged where another file has the id of the one the copy that goes holds', () async {
      await openNew();
      final (:theirs, mine: _) = await twoFilesOfOneId();
      await controller().addNote(SecureNote(id: 'n1', title: 'Passport', text: 'same', addedAt: 0, spaceId: 'team', attachments: [theirs]));
      later(const Duration(minutes: 1));
      await controller().addNote(const SecureNote(id: 'n2', title: 'Passport', text: 'same', addedAt: 0));
      final before = state().allNotes;
      final choices = MergeChoices(dedupItems(notes: state().notes));
      // The space's copy stays unless the person says otherwise, and it holds the file already
      expect(choices.keptId, 'n1');

      expect(await controller().mergeDuplicates(choices.withKept('n2')), isFalse);

      expect(state().allNotes, before);
      expect(toast()?.message, t('vault.snack.mergeNeedsFiles'));
    });

    test('a file that leaves a space where its id is another file’s gets an id of its own', () async {
      await openNew();
      final (:theirs, :mine) = await twoFilesOfOneId();
      await controller().addNote(SecureNote(id: 'n1', title: 'Theirs', text: '', addedAt: 0, spaceId: 'team', attachments: [theirs]));

      // The same note, saved out of the space
      expect(await controller().updateNote(SecureNote(id: 'n1', title: 'Theirs', text: '', addedAt: 0, attachments: [theirs])), isTrue);

      final moved = state().notes.single;
      expect(moved.spaceId, isNull);
      expect(moved.files.single.id, isNot('f1'));
      expect(await files.read(state().vault.id, moved.files.single.id, unb64(theirs.key)), [1, 2, 3, 4]);
      expect(await files.read(state().vault.id, 'f1', unb64(mine.key)), [9, 9, 9, 9]);
    });

    test('an item’s server file is not dropped because another item’s file of the same id is here', () async {
      await openNew();
      final (:theirs, :mine) = await twoFilesOfOneId();
      await files.delete(state().vault.id, 'f1');
      await controller().addNote(SecureNote(id: 'n1', title: 'Mine', text: '', addedAt: 0, attachments: [mine]));
      await controller().addNote(SecureNote(id: 'n2', title: 'Theirs', text: '', addedAt: 0, spaceId: 'team', attachments: [theirs]));

      expect(await controller().giveNewIds(['n1']), isTrue);

      final renamed = state().notes.firstWhere((note) => note.title == 'Mine');
      expect(renamed.id, isNot('n1'));
      expect(renamed.files.single.extra['kemlockFile'], 'file-1');
    });
  });

  group('Undo merge', () {
    test('from the toast brings both logins back as they were', () async {
      await openNew();
      await twoLogins();
      final before = state().logins;
      await controller().mergeDuplicates(loginChoices());

      toast()!.onAction!();
      await pumpEventQueue();

      expect(state().logins.map((login) => login.id), unorderedEquals(['a', 'b']));
      expect(state().logins.firstWhere((login) => login.id == 'a').password, 'old');
      expect(state().logins.firstWhere((login) => login.id == 'b').previousPasswords, before.last.previousPasswords);
      expect(await records(), isEmpty);
    });

    test('six days later puts both back, stamped as just changed', () async {
      await openNew();
      await twoLogins();
      await controller().mergeDuplicates(loginChoices());
      final id = (await records()).single.id;

      later(const Duration(days: 6));
      expect(await controller().undoMerge(id), isTrue);

      expect(state().logins, hasLength(2));
      expect({for (final login in state().logins) login.changedAt}, {now.millisecondsSinceEpoch});
      expect(toast()?.message, t('vault.snack.duplicatesUndone'));
    });

    test('puts a relinked login back on the code it was linked to', () async {
      await openNew();
      final ids = await twoCodesAndALink();
      await controller().mergeDuplicates(MergeChoices(dedupItems(accounts: state().accounts)));

      await controller().undoMerge((await records()).single.id);

      expect(state().accounts.map((account) => account.id), unorderedEquals([ids.root, ids.aws]));
      expect(state().logins.single.accountId, ids.root);
    });

    test('leaves the item that stayed as it is when it was changed since, and says so', () async {
      await openNew();
      await twoLogins();
      await controller().mergeDuplicates(loginChoices());
      final id = (await records()).single.id;
      later(const Duration(days: 7));
      final kept = state().logins.single;
      expect(await controller().updateLogin(kept.copyWith(password: 'newer'), from: kept), isTrue);

      expect(await controller().undoMerge(id), isTrue);

      expect(state().logins.map((login) => login.id), unorderedEquals(['a', 'b']));
      expect(state().logins.firstWhere((login) => login.id == 'b').password, 'newer');
      expect(state().logins.firstWhere((login) => login.id == 'a').password, 'old');
      expect(toast()?.message, t('vault.snack.duplicatesUndoneKept'));
    });

    test('gives a relinked login back its code and keeps what was changed on it since', () async {
      await openNew();
      final ids = await twoCodesAndALink();
      await controller().mergeDuplicates(MergeChoices(dedupItems(accounts: state().accounts)));
      later(const Duration(days: 1));
      final login = state().logins.single;
      expect(await controller().updateLogin(login.copyWith(username: 'sam@work'), from: login), isTrue);

      expect(await controller().undoMerge((await records()).single.id), isTrue);

      expect(state().logins.single.accountId, ids.root);
      expect(state().logins.single.username, 'sam@work');
    });

    test('is no longer offered after 30 days', () async {
      await openNew();
      await twoLogins();
      await controller().mergeDuplicates(loginChoices());
      final id = (await records()).single.id;

      later(const Duration(days: 31));

      expect(await controller().undoMerge(id), isFalse);
      expect(state().logins, hasLength(1));
    });

    test('works only in the vault the merge was made in: not from another session, and not for an unknown record', () async {
      final session = await openNew();
      await twoLogins();
      await controller().mergeDuplicates(loginChoices());
      final id = (await records()).single.id;

      controller().lock();
      await controller().open(await vaultStore.unlockAnyVault('pw', vaults.startingVault()));

      expect(await controller().undoMerge(id, from: session), isFalse);
      expect(await controller().undoMerge('no-such-record'), isFalse);
      expect(state().logins, hasLength(1));
      expect(await controller().undoMerge(id), isTrue);
      expect(state().logins, hasLength(2));
    });
  });
}
