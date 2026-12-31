// Checks that a release holds libklavidor_mldsa.so (native/mldsa) for every processor it is built for, which is each one
// it holds Flutter's engine for. Without the library the app still starts, and signs with the Dart ML-DSA, which is not
// constant-time (lib/platform/native_ml_dsa.dart): nothing else would show it missing. build.sh runs it on every
// release, store.yml on the app bundle, and the checks on the builds they make.
//
// Each library must also have its loaded segments aligned to 16 KB: a phone with pages of that size may not load it
// otherwise, and would sign with the Dart code too.
//
//     dart run tool/release/check_mldsa.dart <apk or aab>...
//
// It exits non-zero, naming each library that is missing or misaligned. The iOS app compiles the code in; the workflows
// look for its symbols in the binary.
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';

/// Flutter's engine in an APK (lib/) or an app bundle (base/lib/).
final _engine = RegExp(r'^(?:base/)?lib/[^/]+/libflutter\.so$');

const _pageSize = 0x4000;

/// What a 16 KB page phone would not load [library] for, read from its ELF program headers, or null if nothing.
String? _alignmentProblem(Uint8List library) {
  const notElf = 'is not a little-endian ELF library';
  const loadSegment = 1; // PT_LOAD
  // The header is 52 bytes for a 32-bit library (class 1) and 64 for a 64-bit one (class 2).
  final headerSize = library.length < 52
      ? 0
      : switch (library[4]) {
          1 => 52,
          2 => 64,
          _ => 0,
        };
  if (headerSize == 0 || library.length < headerSize) return notElf;
  if (library[0] != 0x7f || library[1] != 0x45 || library[2] != 0x4c || library[3] != 0x46 || library[5] != 1) return notElf;

  final data = ByteData.sublistView(library);
  final wide = headerSize == 64;
  final table = wide ? data.getUint64(0x20, Endian.little) : data.getUint32(0x1c, Endian.little);
  final entrySize = data.getUint16(wide ? 0x36 : 0x2a, Endian.little);
  final count = data.getUint16(wide ? 0x38 : 0x2c, Endian.little);
  if (entrySize < (wide ? 56 : 32) || table < 0 || table > library.length || entrySize * count > library.length - table) {
    return 'has no readable program headers';
  }

  var loaded = false;
  for (var i = 0; i < count; i++) {
    final entry = table + i * entrySize;
    if (data.getUint32(entry, Endian.little) != loadSegment) continue;
    loaded = true;
    final alignment = wide ? data.getUint64(entry + 48, Endian.little) : data.getUint32(entry + 28, Endian.little);
    if (alignment < _pageSize) return 'has a segment aligned to 0x${alignment.toRadixString(16)}, below the 0x4000 of 16 KB pages';
  }
  return loaded ? null : 'has no loaded segment';
}

/// A line per processor [package] runs on whose library is missing, or would not load with 16 KB pages.
List<String> missingMlDsa(Uint8List package) {
  final files = {
    for (final file in ZipDecoder().decodeBytes(package).files)
      if (file.isFile) file.name: file,
  };
  final engines = files.keys.where(_engine.hasMatch).toList();
  if (engines.isEmpty) return ['no libflutter.so: this is not a build of the app'];
  final problems = <String>[];
  for (final engine in engines) {
    final name = engine.replaceFirst('libflutter.so', 'libklavidor_mldsa.so');
    final library = files[name];
    final problem = library == null ? 'is missing' : _alignmentProblem(library.content);
    if (problem != null) problems.add('$name $problem');
  }
  return problems;
}

void main(List<String> paths) {
  if (paths.isEmpty) {
    stderr.writeln('usage: dart run tool/release/check_mldsa.dart <apk or aab>...');
    exit(2);
  }
  var failed = false;
  for (final path in paths) {
    final problems = missingMlDsa(File(path).readAsBytesSync());
    if (problems.isEmpty) {
      stdout.writeln('$path: ML-DSA library for every processor');
    } else {
      failed = true;
      stdout.writeln('$path:');
      for (final problem in problems) {
        stdout.writeln('  $problem');
      }
    }
  }
  if (failed) exit(1);
}
