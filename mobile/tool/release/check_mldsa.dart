// Checks that a release holds libklavidor_mldsa.so (native/mldsa) for every processor it is built for, which is each one
// it holds Flutter's engine for. Without the library the app still starts, and signs with the Dart ML-DSA, which is not
// constant-time (lib/platform/native_ml_dsa.dart): nothing else would show it missing. build.sh runs it on every
// release, store.yml on the app bundle, and the checks on the builds they make.
//
//     dart run tool/release/check_mldsa.dart <apk or aab>...
//
// It exits non-zero, naming each library that is missing. The iOS app compiles the code in; the workflows look for its
// symbol in the binary.
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';

/// Flutter's engine in an APK (lib/) or an app bundle (base/lib/).
final _engine = RegExp(r'^(?:base/)?lib/[^/]+/libflutter\.so$');

/// A line per processor [package] runs on without the library.
List<String> missingMlDsa(Uint8List package) {
  final files = {
    for (final file in ZipDecoder().decodeBytes(package).files)
      if (file.isFile) file.name,
  };
  final engines = files.where(_engine.hasMatch).toList();
  if (engines.isEmpty) return ['no libflutter.so: this is not a build of the app'];
  return [
    for (final engine in engines)
      if (!files.contains(engine.replaceFirst('libflutter.so', 'libklavidor_mldsa.so')))
        '${engine.replaceFirst('libflutter.so', 'libklavidor_mldsa.so')} is missing',
  ];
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
