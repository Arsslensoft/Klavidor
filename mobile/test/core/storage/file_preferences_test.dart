// iOS keeps the app's values in files that can't be read while the phone is locked. What earlier versions kept in
// UserDefaults moves over, and nothing there goes before the files hold it.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/core/storage/preferences_backend.dart';

const _config = 'backmycodes_vault_config';
const _hidden = 'backmycodes_vault_data::0123456789ab';

void main() {
  late Directory directory;

  setUp(() => directory = Directory.systemTemp.createTempSync('values'));
  tearDown(() => directory.deleteSync(recursive: true));

  test('moves what the phone held, then removes it there', () async {
    final earlier = MemoryPreferences({_config: '{"name":"Work"}', _hidden: 'data'});

    final values = await FilePreferences(directory, earlier: earlier).readAll();

    expect(values, {_config: '{"name":"Work"}', _hidden: 'data'});
    expect(earlier.values, {FilePreferences.movedMarker: '1'});
    expect(await FilePreferences(directory, earlier: earlier).readAll(), values);
  });

  test('a move cut short starts over, and loses nothing', () async {
    final earlier = MemoryPreferences({_config: 'now'});
    // Left by the run that stopped: an older value, and a vault removed since
    final cut = FilePreferences(directory, earlier: earlier);
    await cut.set(_config, 'before');
    await cut.set(_hidden, 'removed since');

    expect(await FilePreferences(directory, earlier: earlier).readAll(), {_config: 'now'});
  });

  test('keeps the values when the marker is gone and there is nothing to move', () async {
    await FilePreferences(directory, earlier: MemoryPreferences({_config: 'kept'})).readAll();

    expect(await FilePreferences(directory, earlier: MemoryPreferences()).readAll(), {_config: 'kept'});
  });

  test('leaves a value there that the files don’t hold', () async {
    final earlier = MemoryPreferences({FilePreferences.movedMarker: '1', _config: 'written by an older version'});
    await FilePreferences(directory, earlier: earlier).set(_config, 'here');

    expect(await FilePreferences(directory, earlier: earlier).readAll(), {_config: 'here'});
    expect(earlier.values[_config], 'written by an older version');
  });

  test('a write replaces the value and a removal deletes it from both places', () async {
    final earlier = MemoryPreferences({FilePreferences.movedMarker: '1', _config: 'old'});
    final files = FilePreferences(directory, earlier: earlier);
    await files.set(_config, 'one');
    await files.set(_config, 'two');
    expect(await files.readAll(), {_config: 'two'});

    await files.remove(_config);

    expect(await files.readAll(), isEmpty);
    expect(earlier.values.containsKey(_config), isFalse);
  });

  test('a move whose own mark stayed isn’t made again, whatever the phone’s old place says', () async {
    final earlier = MemoryPreferences({_config: 'old'});
    await FilePreferences(directory, earlier: earlier).readAll();
    await FilePreferences(directory, earlier: earlier).set(_config, 'newer');
    // The power went before the old place was written: its mark is gone, and what it held is back
    final lost = MemoryPreferences({_config: 'old'});

    expect(await FilePreferences(directory, earlier: lost).readAll(), {_config: 'newer'});
    expect(lost.values[FilePreferences.movedMarker], '1');
  });

  test('says a vault an older version saved since the move, and keeps it where it is', () async {
    const made = 'backmycodes_vault_config::0123456789ab';
    final earlier = MemoryPreferences({_config: 'here'});
    await FilePreferences(directory, earlier: earlier).readAll();
    earlier.values[made] = 'made after';
    earlier.values['backmycodes_locale'] = 'fr';

    final files = FilePreferences(directory, earlier: earlier);
    expect(await files.readAll(), {_config: 'here'});

    expect(files.olderVaults, {made});
    expect(earlier.values[made], 'made after');
  });

  test('an erase takes what an older version saved since the move too', () async {
    const made = 'backmycodes_vault_config::0123456789ab';
    final earlier = MemoryPreferences({_config: 'here'});
    await FilePreferences(directory, earlier: earlier).readAll();
    earlier.values[made] = 'made after';
    final files = FilePreferences(directory, earlier: earlier);
    await files.readAll();

    await files.eraseEarlier();

    expect(earlier.values, {FilePreferences.movedMarker: '1'});
    expect(files.olderVaults, isEmpty);
  });

  test('a damaged file stops the start, and is kept when set aside', () async {
    final files = FilePreferences(directory, earlier: MemoryPreferences({_config: 'here', _hidden: 'data'}));
    await files.readAll();
    final file = File('${directory.path}/${FilePreferences.fileName(_hidden)}')..writeAsStringSync('{"key":');

    final error = await files.readAll().then<Object?>((_) => null, onError: (Object error) => error);
    expect(error, isA<DamagedValuesException>());
    await (error! as DamagedValuesException).setAside();

    // The vault stays, marked to be read again from its server
    expect(await files.readAll(), {_config: 'here', keyReadAgain: '1'});
    expect(file.existsSync(), isFalse);
    expect(directory.listSync().where((e) => e.path.startsWith('${file.path}.damaged-')), hasLength(1));
  });

  test('a damaged config takes its whole vault aside, so that no new vault writes over it', () async {
    const data = 'backmycodes_vault_data';
    const locale = 'backmycodes_locale';
    const other = 'backmycodes_vault_config::0123456789ab';
    final files = FilePreferences(directory, earlier: MemoryPreferences({_config: 'c', data: 'd', locale: 'fr', other: 'o'}));
    await files.readAll();
    File('${directory.path}/${FilePreferences.fileName(_config)}').writeAsStringSync('{');

    final error = await files.readAll().then<Object?>((_) => null, onError: (Object error) => error);
    await (error! as DamagedValuesException).setAside();

    expect(await files.readAll(), {locale: 'fr', other: 'o', '$keyReadAgain::0123456789ab': '1'});
    for (final key in [_config, data]) {
      final file = '${directory.path}/${FilePreferences.fileName(key)}';
      expect(directory.listSync().where((e) => e.path.startsWith('$file.damaged-')), hasLength(1), reason: key);
    }
  });

  test('a move that can’t be made leaves the app on the values where they are', () async {
    final earlier = MemoryPreferences({_config: 'here'});
    // A file where the directory should be: nothing can be written there
    final blocked = File('${directory.path}/blocked')..writeAsStringSync('');

    expect(await filePreferences(Directory(blocked.path), earlier: earlier), same(earlier));
    expect(earlier.values, {_config: 'here'});
  });

  test('without the directory the app goes on where nothing has moved, and never starts empty', () async {
    final unmoved = MemoryPreferences({_config: 'here'});
    expect(await filePreferences(null, earlier: unmoved), same(unmoved));

    final moved = MemoryPreferences({FilePreferences.movedMarker: '1'});
    await expectLater(filePreferences(null, earlier: moved), throwsA(isA<FileSystemException>()));
  });
}
