import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../tool/release/check_mldsa.dart';

/// A zip holding [files], empty.
Uint8List packageOf(List<String> files) {
  final archive = Archive();
  for (final name in files) {
    archive.addFile(ArchiveFile.bytes(name, Uint8List(16)));
  }
  return Uint8List.fromList(ZipEncoder().encode(archive));
}

const _abis = ['armeabi-v7a', 'arm64-v8a', 'x86_64'];

void main() {
  test('passes a build with the library for every processor it is built for', () {
    for (final root in ['lib', 'base/lib']) {
      final files = [
        for (final abi in _abis) ...['$root/$abi/libflutter.so', '$root/$abi/libklavidor_mldsa.so'],
      ];
      expect(missingMlDsa(packageOf(files)), isEmpty, reason: root);
    }
  });

  test('names each processor the library is missing for', () {
    for (final root in ['lib', 'base/lib']) {
      final files = [for (final abi in _abis) '$root/$abi/libflutter.so', '$root/arm64-v8a/libklavidor_mldsa.so'];
      expect(missingMlDsa(packageOf(files)), [
        '$root/armeabi-v7a/libklavidor_mldsa.so is missing',
        '$root/x86_64/libklavidor_mldsa.so is missing',
      ], reason: root);
    }
  });

  test('fails a package that is no build of the app', () {
    expect(missingMlDsa(packageOf(['AndroidManifest.xml', 'lib/arm64-v8a/libklavidor_mldsa.so'])), hasLength(1));
  });
}
