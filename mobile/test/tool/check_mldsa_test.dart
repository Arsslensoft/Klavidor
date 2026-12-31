import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../tool/release/check_mldsa.dart';

/// As much of a library as check_mldsa reads: an ELF header, then a segment that is not loaded and one loaded segment
/// aligned to [alignment].
Uint8List elf({required bool wide, required int alignment}) {
  final headerSize = wide ? 64 : 52;
  final entrySize = wide ? 56 : 32;
  final bytes = Uint8List(headerSize + 2 * entrySize)..setAll(0, [0x7f, 0x45, 0x4c, 0x46, wide ? 2 : 1, 1]);
  final data = ByteData.sublistView(bytes);
  void word(int offset, int value) => wide ? data.setUint64(offset, value, Endian.little) : data.setUint32(offset, value, Endian.little);

  word(wide ? 0x20 : 0x1c, headerSize); // where the program headers start
  data.setUint16(wide ? 0x36 : 0x2a, entrySize, Endian.little);
  data.setUint16(wide ? 0x38 : 0x2c, 2, Endian.little);
  for (final (index, (type, align)) in [(6, 8), (1, alignment)].indexed) {
    final entry = headerSize + index * entrySize;
    data.setUint32(entry, type, Endian.little);
    word(entry + (wide ? 48 : 28), align);
  }
  return bytes;
}

/// A zip holding [files]: the ML-DSA libraries aligned to [alignment], the rest empty.
Uint8List packageOf(List<String> files, {int alignment = 0x4000}) {
  final archive = Archive();
  for (final name in files) {
    final content = name.endsWith('libklavidor_mldsa.so')
        ? elf(wide: !name.contains('/armeabi-v7a/'), alignment: alignment)
        : Uint8List(16);
    archive.addFile(ArchiveFile.bytes(name, content));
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

  test('fails a library that a phone with 16 KB pages would not load', () {
    final files = [
      for (final abi in _abis) ...['lib/$abi/libflutter.so', 'lib/$abi/libklavidor_mldsa.so'],
    ];
    expect(missingMlDsa(packageOf(files, alignment: 0x1000)), [
      for (final abi in _abis) 'lib/$abi/libklavidor_mldsa.so has a segment aligned to 0x1000, below the 0x4000 of 16 KB pages',
    ]);
  });

  test('fails a package that is no build of the app', () {
    expect(missingMlDsa(packageOf(['AndroidManifest.xml', 'lib/arm64-v8a/libklavidor_mldsa.so'])), hasLength(1));
  });
}
