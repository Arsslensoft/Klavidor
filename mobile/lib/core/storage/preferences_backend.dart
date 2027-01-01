import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:shared_preferences_android/shared_preferences_android.dart';

import '../../vault/vault_registry.dart' show VaultRegistry, keyConfig, mainVault;
import 'key_value_store.dart';
import 'preferences_interface.dart';

export 'preferences_interface.dart';

/// Where this phone keeps the app's values, or null where there is no phone storage. Android keeps them where the
/// Capacitor app wrote them. iOS moves them out of UserDefaults into files that stay unreadable while the phone is
/// locked ([FilePreferences]).
Future<PreferencesBackend?> openPhonePreferences() async {
  final earlier = CapacitorPreferences.forPlatform();
  if (earlier == null || !Platform.isIOS) return earlier;
  String? directory;
  try {
    // ios/Runner/AppDelegate.swift, which answers once the phone is unlocked and the files can be read
    directory = await const MethodChannel('klavidor/vault_files').invokeMethod<String>('directory');
  } on PlatformException {
    directory = null;
  } on MissingPluginException {
    directory = null;
  }
  return filePreferences(directory == null ? null : Directory(directory), earlier: earlier);
}

/// The preferences over [directory], or [earlier] when nothing has moved yet and the phone gave no directory, or the move
/// can't be made. With values already moved, either throws: an app that started empty would offer to set up a new vault.
Future<PreferencesBackend> filePreferences(Directory? directory, {required PreferencesBackend earlier}) async {
  if (directory != null) {
    final files = FilePreferences(directory, earlier: earlier);
    try {
      await files.move();
      return files;
    } on FileSystemException {
      // No room for the files, say: until a move went through, the values are where they were
      if (await files.hasMoved()) rethrow;
      return earlier;
    }
  }
  if ((await earlier.readAll()).containsKey(FilePreferences.movedMarker)) {
    throw const FileSystemException('The app’s files can’t be reached');
  }
  return earlier;
}

/// Set for a vault (`VaultRegistry.vaultKey`) after a damaged file was set aside: a list that was in it opens empty now,
/// so the next sync reads everything from the server again and takes nothing missing here for a deletion
/// (`SyncNotifier.load`).
const keyReadAgain = 'backmycodes_read_again';

/// Value files that are there and don't read. The app doesn't start as though they held nothing.
class DamagedValuesException implements Exception {
  const DamagedValuesException(this.files, this.setAside);

  final List<File> files;

  /// Puts them aside under names the app doesn't read. They are kept, and so is all of a vault whose config is among
  /// them.
  final Future<void> Function() setAside;

  @override
  String toString() => 'DamagedValuesException: ${files.length} of the app’s files don’t read';
}

/// One file per value in [directory], named after its key's SHA-256, holding `{"key": …, "value": …}`
/// (`ios/Runner/AutofillChannel.swift` reads the vault's name from one). What [earlier] held moves over on the first
/// read: every file is written and read back before anything there is removed, so a move cut short starts over.
class FilePreferences implements PreferencesBackend {
  FilePreferences(this.directory, {required this.earlier});

  final Directory directory;

  /// Where earlier versions kept the values.
  final PreferencesBackend earlier;

  /// Set in [earlier] once everything is in [directory].
  static const movedMarker = 'kemlock_moved_to_files';

  static const _suffix = '.json';

  /// The same mark as [movedMarker], written beside the values and flushed: [earlier] writes when it likes, and a phone
  /// that lost power just after the move must not take its older values for the newer ones.
  static const _movedFile = 'moved';

  /// The config keys of vaults an older version, installed over this one, saved in [earlier] since the move, as
  /// [readAll] found them. They stay there, and this version doesn't show them.
  final Set<String> olderVaults = {};

  static String fileName(String key) => '${sha256.convert(utf8.encode(key))}$_suffix';

  File _file(String key) => File('${directory.path}/${fileName(key)}');

  File get _mark => File('${directory.path}/$_movedFile');

  /// Whether the values are in [directory], so that [earlier] no longer has them.
  Future<bool> hasMoved() async => await _mark.exists() || (await earlier.readAll()).containsKey(movedMarker);

  /// Moves what [earlier] holds into [directory], unless that was done, and returns what [earlier] still holds.
  Future<Map<String, String>> move() async {
    await directory.create(recursive: true);
    final before = await earlier.readAll();
    final marked = before.remove(movedMarker) != null;
    final beside = await _mark.exists();
    // Nothing to move from: whatever the files hold stays
    if (!marked && !beside && before.isNotEmpty) {
      // A file left by a move cut short may be of a value removed since
      await for (final file in _files()) {
        await file.delete();
      }
      for (final MapEntry(:key, :value) in before.entries) {
        await _write(key, value);
      }
      final written = await _readFiles();
      if (before.entries.any((entry) => written[entry.key] != entry.value)) {
        throw const FileSystemException('The app’s files don’t read back');
      }
    }
    if (!beside) await _mark.writeAsString('1', flush: true);
    if (!marked) await earlier.set(movedMarker, '1');
    return before;
  }

  @override
  Future<Map<String, String>> readAll() async {
    final before = await move();
    final values = await _readFiles();
    olderVaults.clear();
    for (final MapEntry(:key, :value) in before.entries) {
      // Only what the files hold too is removed
      if (values[key] == value) {
        await earlier.remove(key);
      } else if (key == keyConfig || key.startsWith('$keyConfig::')) {
        olderVaults.add(key);
      }
    }
    return values;
  }

  /// Removes every value of [earlier] but the mark of the move. An erase of every vault takes the vaults an older
  /// version saved there too, which the store doesn't know of.
  Future<void> eraseEarlier() async {
    for (final key in (await earlier.readAll()).keys) {
      if (key != movedMarker) await earlier.remove(key);
    }
    olderVaults.clear();
  }

  @override
  Future<void> set(String key, String value) => _write(key, value);

  @override
  Future<void> remove(String key) async {
    final file = _file(key);
    if (await file.exists()) await file.delete();
    await earlier.remove(key);
  }

  Stream<File> _files() => directory.list().where((e) => e is File && e.path.endsWith(_suffix)).cast<File>();

  Future<Map<String, String>> _readFiles() async {
    final values = <String, String>{};
    final damaged = <File>[];
    for (final file in await _files().toList()) {
      // A file that can't be read at all throws here: a value left out would look removed
      final bytes = await file.readAsBytes();
      try {
        if (jsonDecode(utf8.decode(bytes)) case {'key': final String key, 'value': final String value}) {
          values[key] = value;
        } else {
          damaged.add(file);
        }
      } on FormatException {
        damaged.add(file);
      }
    }
    if (damaged.isNotEmpty) throw DamagedValuesException(damaged, () => _setAside(damaged, values));
    return values;
  }

  /// [values] are those that read. A vault's other values open with its config alone, so they go aside with a damaged
  /// one: left where they are, a new vault would write over them. Every vault that stays gets [keyReadAgain].
  Future<void> _setAside(List<File> damaged, Map<String, String> values) async {
    final vaults = VaultRegistry(await KeyValueStore.open(MemoryPreferences(values)));
    final names = {for (final file in damaged) file.uri.pathSegments.last};
    final ids = {
      mainVault,
      for (final key in values.keys)
        if (key.contains('::')) key.split('::').last,
    };
    final aside = <File>[];
    for (final id in ids) {
      final config = vaults.vaultKey(keyConfig, id);
      if (names.contains(fileName(config))) {
        aside.addAll(vaults.keysOf(id).map(_file));
      } else if (values.containsKey(config)) {
        // Before anything is moved: a set-aside cut short is still followed by the mark
        await _write(vaults.vaultKey(keyReadAgain, id), '1');
      }
    }
    final at = DateTime.now().millisecondsSinceEpoch;
    // The damaged ones last: until then the app still stops here, and this is done again
    for (final file in [...aside, ...damaged]) {
      await file.rename('${file.path}.damaged-$at');
    }
  }

  /// Beside the file, then over it, so a write cut short leaves the earlier value whole.
  Future<void> _write(String key, String value) async {
    final file = _file(key);
    final beside = File('${file.path}.new');
    await beside.writeAsString(jsonEncode({'key': key, 'value': value}), flush: true);
    await beside.rename(file.path);
  }
}

/// What the Capacitor app saved with `@capacitor/preferences`: the
/// `CapacitorStorage` SharedPreferences file on Android, and keys prefixed
/// `CapacitorStorage.` in the standard UserDefaults on iOS.
class CapacitorPreferences implements PreferencesBackend {
  CapacitorPreferences._(this._prefs, this._prefix);

  /// The preferences for this platform, or null where Capacitor never ran.
  static CapacitorPreferences? forPlatform() {
    if (Platform.isAndroid) {
      return CapacitorPreferences._(
        SharedPreferencesAsync(
          options: const SharedPreferencesAsyncAndroidOptions(
            backend: SharedPreferencesAndroidBackendLibrary.SharedPreferences,
            originalSharedPreferencesOptions: AndroidSharedPreferencesStoreOptions(fileName: _group),
          ),
        ),
        '',
      );
    }
    if (Platform.isIOS) return CapacitorPreferences._(SharedPreferencesAsync(), '$_group.');
    return null;
  }

  static const _group = 'CapacitorStorage';

  final SharedPreferencesAsync _prefs;
  final String _prefix;

  @override
  Future<Map<String, String>> readAll() async {
    final values = <String, String>{};
    for (final stored in await _prefs.getKeys()) {
      if (!stored.startsWith(_prefix)) continue;
      try {
        final value = await _prefs.getString(stored);
        if (value != null) values[stored.substring(_prefix.length)] = value;
      } catch (_) {
        // Not a string: Capacitor only wrote strings, so it isn't one of ours.
      }
    }
    return values;
  }

  @override
  Future<void> set(String key, String value) => _prefs.setString('$_prefix$key', value);

  @override
  Future<void> remove(String key) => _prefs.remove('$_prefix$key');
}
