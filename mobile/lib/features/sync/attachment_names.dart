/// Which name an attached file is kept under on this phone. The files of a server space are kept under names of their own
/// (`kmAttachmentKey`, which the space's sync reads and writes), so what a space sends never stands where one of the
/// person's own files goes. A file the person adds is stored under its id; it is copied to the space's name when it is
/// first needed there, and only when it opens with the key of the item that names it.
library;

import 'dart:typed_data';

import '../../crypto/attachment_format.dart';
import '../../crypto/bytes.dart';
import '../../models/secure_note.dart';
import '../../models/vault_file.dart';
import '../../vault/attachment_store_interface.dart';
import 'klavidor/km_files.dart' show kmAttachmentKey, kmReadScopedFile;
import 'klavidor_host_factory.dart' show VaultKmFiles;

/// The name [file] of an item in [spaceId] is read under, after taking over a copy stored under its id (`kmReadScopedFile`).
/// Nothing is stored under the name when this phone doesn't have the file.
Future<String> attachmentName(AttachmentStore store, String vaultId, NoteAttachment file, String? spaceId) async {
  final name = kmAttachmentKey(file.id, scope: spaceId);
  if (name != file.id && !await store.exists(vaultId, name)) {
    await kmReadScopedFile(VaultKmFiles(store, vaultId), file, scope: spaceId);
  }
  return name;
}

/// The attachments [notes] and [files] name, each with the space of the item that names it.
Iterable<({NoteAttachment file, String? spaceId})> spacedAttachments(Iterable<SecureNote> notes, Iterable<VaultFile> files) sync* {
  for (final note in notes) {
    for (final file in note.files) {
      yield (file: file, spaceId: note.spaceId);
    }
  }
  for (final item in files) {
    yield (file: item.file, spaceId: item.spaceId);
  }
}

/// Whether [sealed] opens with the key of [file]. The id of a file in a space is chosen by whoever added it there, so the
/// bytes under a name aren't known to be this file's until they do.
Future<bool> fileOpens(NoteAttachment file, Uint8List sealed) async {
  try {
    await kma1Decrypt(sealed, unb64(file.key));
    return true;
  } catch (_) {
    return false;
  }
}

/// [spacedAttachments] by their id, the person's own first under each: an archive holds one file per id.
Map<String, List<({NoteAttachment file, String? spaceId})>> attachmentsById(Iterable<SecureNote> notes, Iterable<VaultFile> files) {
  final own = <({NoteAttachment file, String? spaceId})>[];
  final others = <({NoteAttachment file, String? spaceId})>[];
  for (final named in spacedAttachments(notes, files)) {
    ((named.spaceId ?? '').isEmpty ? own : others).add(named);
  }
  final byId = <String, List<({NoteAttachment file, String? spaceId})>>{};
  for (final named in own.followedBy(others)) {
    (byId[named.file.id] ??= []).add(named);
  }
  return byId;
}

/// How many files [byId] names that an archive can't hold, being another file under the id of the one it holds.
int filesSharingAnId(Map<String, List<({NoteAttachment file, String? spaceId})>> byId) =>
    byId.values.fold(0, (count, named) => count + {for (final each in named) each.file.key}.length - 1);

/// The file an archive holds for one id, of the items in [named] (`attachmentsById`): the first whose bytes are here and,
/// where they don't all mean one file, open with its key. Null when there is none.
Future<({NoteAttachment file, Uint8List sealed})?> archivedFile(
  AttachmentStore store,
  String vaultId,
  List<({NoteAttachment file, String? spaceId})> named,
) async {
  final several = {for (final each in named) each.file.key}.length > 1;
  for (final (:file, :spaceId) in named) {
    final sealed = await store.readSealed(vaultId, await attachmentName(store, vaultId, file, spaceId));
    if (sealed != null && (!several || await fileOpens(file, sealed))) return (file: file, sealed: sealed);
  }
  return null;
}
