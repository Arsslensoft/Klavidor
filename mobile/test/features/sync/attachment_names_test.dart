import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/attachment_format.dart';
import 'package:klavidor/crypto/bytes.dart';
import 'package:klavidor/features/sync/attachment_names.dart';
import 'package:klavidor/features/sync/klavidor/km_files.dart' show kmAttachmentKey;
import 'package:klavidor/models/secure_note.dart';

import '../../fakes/fake_attachments.dart';

const _vault = 'vault-1';
const _space = '00000000-0000-4000-8000-00000000000a';
const _id = 'AAAAAAAAAAAAAAAAAAAAAA';

void main() {
  late FakeAttachmentStore store;
  final key = randomBytes(32);
  final own = Uint8List.fromList(utf8.encode('my own file'));
  final spaces = Uint8List.fromList(utf8.encode('the space file'));
  final scoped = kmAttachmentKey(_id, scope: _space);

  setUp(() => store = FakeAttachmentStore());

  // An entry records its file's size, which a copy kept under the plain id must have to be taken over
  NoteAttachment fileOf(Uint8List key) => NoteAttachment(id: _id, name: 'a', size: own.length, key: b64(key), addedAt: 0);

  test('a space item’s file is read under the space’s name, not from a personal file of the same id', () async {
    final theirs = randomBytes(32);
    await store.write(_vault, _id, own, key);
    await store.write(_vault, scoped, spaces, theirs);

    expect(await attachmentName(store, _vault, fileOf(theirs), _space), scoped);
    expect(await attachmentName(store, _vault, fileOf(key), null), _id);
  });

  test('a file added to a space item is taken over under the space’s name, and only when its key opens it', () async {
    await store.write(_vault, _id, own, key);

    expect(await attachmentName(store, _vault, fileOf(randomBytes(32)), _space), scoped);
    expect(await store.exists(_vault, scoped), isFalse);

    expect(await attachmentName(store, _vault, fileOf(key), _space), scoped);
    expect(await store.read(_vault, scoped, key), own);
    expect(await store.exists(_vault, _id), isTrue);
  });

  group('an archive', () {
    final other = randomBytes(32);
    Map<String, List<({NoteAttachment file, String? spaceId})>> byId() => attachmentsById([
      SecureNote(id: 'theirs', title: '', text: '', addedAt: 0, spaceId: _space, attachments: [fileOf(other)]),
      SecureNote(id: 'mine', title: '', text: '', addedAt: 0, attachments: [fileOf(key)]),
    ], const []);

    test('holds the person’s own file of an id, and counts the other as left out', () async {
      await store.write(_vault, _id, own, key);
      await store.write(_vault, scoped, spaces, other);

      final held = await archivedFile(store, _vault, byId()[_id]!);

      expect(await kma1Decrypt(held!.sealed, unb64(held.file.key)), own);
      expect(filesSharingAnId(byId()), 1);
    });

    test('takes the file that is here when the person’s own isn’t, never one its key doesn’t open', () async {
      await store.write(_vault, scoped, spaces, other);

      final held = await archivedFile(store, _vault, byId()[_id]!);

      expect(await kma1Decrypt(held!.sealed, unb64(held.file.key)), spaces);
    });
  });
}
