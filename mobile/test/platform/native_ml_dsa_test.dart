import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/platform/native_ml_dsa.dart';
import 'package:klavidor_core/crypto/account/sig1.dart';
import 'package:klavidor_core/crypto/account/sig2.dart';
import 'package:klavidor_core/crypto/background.dart';
import 'package:klavidor_core/crypto/ml_dsa_provider.dart';

/// The build machine's libklavidor_mldsa (native/mldsa/CMakeLists.txt). A missing one fails these tests: they are what
/// checks the library the phones sign with.
final _libraryPath =
    Platform.environment['KLAVIDOR_MLDSA_LIBRARY'] ??
    '${Directory.current.path}/build/mldsa-host/libklavidor_mldsa.${Platform.isMacOS ? 'dylib' : 'so'}';

// Top level, so what goes to another isolate captures nothing from a test.
MlDsaProvider _hostMlDsa() => NativeMlDsa.open(_libraryPath);

// By a path of its own: once the host's library is loaded, the loader finds it again by its bare name.
final _missingLibrary = '${Directory.current.path}/build/no-such-library.so';
MlDsaProvider _phoneWithoutLibrary() => phoneMlDsa(_missingLibrary);

Future<bool> _isNativeInBackground() => runInBackground(() => mlDsa is NativeMlDsa);

Future<Uint8List> _signInBackground(Uint8List key) => runInBackground(() => Sig2.sign(key, _message, context: SignContext.bundle));

final _message = utf8.encode('a message');

Map<String, Object?> _acvp(MlDsaLevel level, [String suffix = '']) =>
    jsonDecode(File('test/fixtures/keys/acvp/ml-dsa-${level.parameterSet}$suffix.json').readAsStringSync()) as Map<String, Object?>;

List<Map<String, Object?>> _objects(Object? list) => (list! as List<Object?>).cast<Map<String, Object?>>();

/// The cases of a signing or verification file, each with its group.
List<(Map<String, Object?>, Map<String, Object?>)> _cases(MlDsaLevel level, String kind) => [
  for (final group in _objects(_acvp(level, '-$kind')['testGroups']))
    for (final v in _objects(group['tests'])) (group, v),
];

typedef _Bytes = ffi.Pointer<ffi.Uint8>;

// kmldsa.h's functions as they are exported, under the Dart class that checks lengths before it calls them.
typedef _AllocNative = _Bytes Function(ffi.Size length);
typedef _Alloc = _Bytes Function(int length);
typedef _FreeNative = ffi.Void Function(ffi.Pointer<ffi.Void> pointer);
typedef _Free = void Function(ffi.Pointer<ffi.Void> pointer);
typedef _PublicKeyNative = ffi.Int32 Function(ffi.Int32, _Bytes, ffi.Size, _Bytes, ffi.Size);
typedef _PublicKey = int Function(int, _Bytes, int, _Bytes, int);
typedef _KeypairNative = ffi.Int32 Function(ffi.Int32, _Bytes, ffi.Size, _Bytes, ffi.Size, _Bytes, ffi.Size);
typedef _Keypair = int Function(int, _Bytes, int, _Bytes, int, _Bytes, int);
typedef _SignNative = ffi.Int32 Function(
  ffi.Int32,
  _Bytes,
  ffi.Size,
  _Bytes,
  ffi.Size,
  _Bytes,
  ffi.Size,
  _Bytes,
  ffi.Size,
  _Bytes,
  ffi.Size,
);
typedef _Sign = int Function(int, _Bytes, int, _Bytes, int, _Bytes, int, _Bytes, int, _Bytes, int);
typedef _VerifyNative = ffi.Int32 Function(ffi.Int32, _Bytes, ffi.Size, _Bytes, ffi.Size, _Bytes, ffi.Size, _Bytes, ffi.Size);
typedef _Verify = int Function(int, _Bytes, int, _Bytes, int, _Bytes, int, _Bytes, int);

/// What kmldsa.c itself refuses (KMLDSA_BAD_ARGUMENT): Kotlin and Swift call it too.
void _refusedByC() {
  group('kmldsa.c refuses', () {
    const ok = 0;
    const badArgument = -1;
    const level = MlDsaLevel.l44;
    const messageLength = 16;
    // Longer than any length handed over below, so a missing check reads and writes memory that is there.
    const room = 8192;

    late _Free free;
    late _PublicKey publicKeyOf;
    late _Keypair keypair;
    late _Sign signSeed;
    late _Sign signSecretKey;
    late _Verify verify;
    late _Bytes seed, pk, sk, message, context, rnd, signature;

    setUpAll(() {
      final library = ffi.DynamicLibrary.open(_libraryPath);
      final alloc = library.lookupFunction<_AllocNative, _Alloc>('kmldsa_alloc');
      free = library.lookupFunction<_FreeNative, _Free>('kmldsa_free');
      publicKeyOf = library.lookupFunction<_PublicKeyNative, _PublicKey>('kmldsa_public_key');
      keypair = library.lookupFunction<_KeypairNative, _Keypair>('kmldsa_keypair');
      signSeed = library.lookupFunction<_SignNative, _Sign>('kmldsa_sign');
      signSecretKey = library.lookupFunction<_SignNative, _Sign>('kmldsa_sign_with_secret_key');
      verify = library.lookupFunction<_VerifyNative, _Verify>('kmldsa_verify');
      [seed, pk, sk, message, context, rnd, signature] = [for (var i = 0; i < 7; i++) alloc(room)];
    });

    tearDownAll(() {
      for (final buffer in [seed, pk, sk, message, context, rnd, signature]) {
        free(buffer.cast());
      }
    });

    // Each call is a good one but for what it is given; the first expectation of each test shows the good one passes.
    int publicKeyCall({int? set, _Bytes? seedAt, int seedLength = 32, _Bytes? pkAt, int? pkLength}) =>
        publicKeyOf(set ?? level.parameterSet, seedAt ?? seed, seedLength, pkAt ?? pk, pkLength ?? level.publicKeyLength);

    int keypairCall({int? set, _Bytes? seedAt, int seedLength = 32, _Bytes? pkAt, int? pkLength, _Bytes? skAt, int? skLength}) => keypair(
      set ?? level.parameterSet,
      seedAt ?? seed,
      seedLength,
      pkAt ?? pk,
      pkLength ?? level.publicKeyLength,
      skAt ?? sk,
      skLength ?? level.secretKeyLength,
    );

    int signCall(
      _Sign function,
      _Bytes key,
      int goodKeyLength, {
      int? set,
      _Bytes? keyAt,
      int? keyLength,
      _Bytes? messageAt,
      int length = messageLength,
      _Bytes? contextAt,
      int contextLength = 0,
      _Bytes? rndAt,
      int rndLength = 32,
      _Bytes? signatureAt,
      int? signatureLength,
    }) => function(
      set ?? level.parameterSet,
      keyAt ?? key,
      keyLength ?? goodKeyLength,
      messageAt ?? message,
      length,
      contextAt ?? context,
      contextLength,
      rndAt ?? rnd,
      rndLength,
      signatureAt ?? signature,
      signatureLength ?? level.signatureLength,
    );

    int verifyCall({
      int? set,
      _Bytes? pkAt,
      int? pkLength,
      _Bytes? messageAt,
      int length = messageLength,
      _Bytes? contextAt,
      int contextLength = 0,
      _Bytes? signatureAt,
      int? signatureLength,
    }) => verify(
      set ?? level.parameterSet,
      pkAt ?? pk,
      pkLength ?? level.publicKeyLength,
      messageAt ?? message,
      length,
      contextAt ?? context,
      contextLength,
      signatureAt ?? signature,
      signatureLength ?? level.signatureLength,
    );

    test('a bad argument to key generation', () {
      expect(publicKeyCall(), ok);
      expect(keypairCall(), ok);
      for (final set in [0, 43, 66, -1]) {
        expect(publicKeyCall(set: set), badArgument, reason: 'level $set');
        expect(keypairCall(set: set), badArgument, reason: 'level $set');
      }
      for (final length in [0, 31, 33]) {
        expect(publicKeyCall(seedLength: length), badArgument, reason: 'seed of $length');
        expect(keypairCall(seedLength: length), badArgument, reason: 'seed of $length');
      }
      expect(publicKeyCall(pkLength: level.publicKeyLength - 1), badArgument);
      expect(keypairCall(pkLength: level.publicKeyLength + 1), badArgument);
      expect(keypairCall(skLength: level.secretKeyLength - 1), badArgument);
      expect(publicKeyCall(seedAt: ffi.nullptr), badArgument);
      expect(publicKeyCall(pkAt: ffi.nullptr), badArgument);
      expect(keypairCall(seedAt: ffi.nullptr), badArgument);
      expect(keypairCall(pkAt: ffi.nullptr), badArgument);
      expect(keypairCall(skAt: ffi.nullptr), badArgument);
    });

    test('a bad argument to signing', () {
      expect(keypairCall(), ok);
      for (final (name, function, key, goodLength) in [
        ('kmldsa_sign', signSeed, seed, 32),
        ('kmldsa_sign_with_secret_key', signSecretKey, sk, level.secretKeyLength),
      ]) {
        int call({
          int? set,
          _Bytes? keyAt,
          int? keyLength,
          _Bytes? messageAt,
          int length = messageLength,
          _Bytes? contextAt,
          int contextLength = 0,
          _Bytes? rndAt,
          int rndLength = 32,
          _Bytes? signatureAt,
          int? signatureLength,
        }) => signCall(
          function,
          key,
          goodLength,
          set: set,
          keyAt: keyAt,
          keyLength: keyLength,
          messageAt: messageAt,
          length: length,
          contextAt: contextAt,
          contextLength: contextLength,
          rndAt: rndAt,
          rndLength: rndLength,
          signatureAt: signatureAt,
          signatureLength: signatureLength,
        );

        expect(call(contextLength: 255), ok, reason: name);
        // A null pointer is allowed with length 0.
        expect(
          call(messageAt: ffi.nullptr, length: 0, contextAt: ffi.nullptr),
          ok,
          reason: name,
        );
        for (final set in [0, 43, 66, -1]) {
          expect(call(set: set), badArgument, reason: '$name, level $set');
        }
        expect(call(keyLength: goodLength - 1), badArgument, reason: name);
        expect(call(keyLength: goodLength + 1), badArgument, reason: name);
        expect(call(contextLength: 256), badArgument, reason: name);
        expect(call(rndLength: 31), badArgument, reason: name);
        expect(call(signatureLength: level.signatureLength - 1), badArgument, reason: name);
        expect(call(keyAt: ffi.nullptr), badArgument, reason: name);
        expect(call(messageAt: ffi.nullptr), badArgument, reason: name);
        expect(call(contextAt: ffi.nullptr, contextLength: 1), badArgument, reason: name);
        expect(call(rndAt: ffi.nullptr), badArgument, reason: name);
        expect(call(signatureAt: ffi.nullptr), badArgument, reason: name);
      }
    });

    test('a bad argument to verification', () {
      expect(keypairCall(), ok);
      expect(signCall(signSecretKey, sk, level.secretKeyLength), ok);
      expect(verifyCall(), ok);
      for (final set in [0, 43, 66, -1]) {
        expect(verifyCall(set: set), badArgument, reason: 'level $set');
      }
      expect(verifyCall(pkLength: level.publicKeyLength - 1), badArgument);
      expect(verifyCall(signatureLength: level.signatureLength + 1), badArgument);
      expect(verifyCall(contextLength: 256), badArgument);
      expect(verifyCall(pkAt: ffi.nullptr), badArgument);
      expect(verifyCall(messageAt: ffi.nullptr), badArgument);
      expect(verifyCall(contextAt: ffi.nullptr, contextLength: 1), badArgument);
      expect(verifyCall(signatureAt: ffi.nullptr), badArgument);
    });
  });
}

Uint8List _hex(Map<String, Object?> v, String field) {
  final text = v[field]! as String;
  return Uint8List.fromList([for (var i = 0; i < text.length; i += 2) int.parse(text.substring(i, i + 2), radix: 16)]);
}

void main() {
  late NativeMlDsa native;

  setUpAll(() {
    if (!File(_libraryPath).existsSync()) {
      fail(
        'no $_libraryPath: from mobile/, run `cmake -S native/mldsa -B build/mldsa-host` and '
        '`cmake --build build/mldsa-host`, or name the library in KLAVIDOR_MLDSA_LIBRARY',
      );
    }
    native = NativeMlDsa.open(_libraryPath);
  });

  for (final level in MlDsaLevel.values) {
    group('ML-DSA-${level.parameterSet}', () {
      test("gives NIST's known public keys", () {
        final cases = _objects(_acvp(level)['keyGen']);
        expect(cases, hasLength(3));
        for (final v in cases) {
          expect(native.publicKeyFromSeed(level, _hex(v, 'seed')), _hex(v, 'pk'), reason: 'tcId ${v['tcId']}');
        }
      });

      test("gives NIST's known signatures", () {
        final cases = _cases(level, 'sigGen');
        expect(cases, hasLength(12));
        for (final (group, v) in cases) {
          // The deterministic variant signs with 32 zero bytes of randomness.
          final rnd = group['deterministic']! as bool ? Uint8List(32) : _hex(v, 'rnd');
          final signature = native.signWithSecretKey(
            level,
            _hex(v, 'sk'),
            _hex(v, 'message'),
            context: _hex(v, 'context'),
            randomness: rnd,
          );
          expect(signature, _hex(v, 'signature'), reason: 'tcId ${v['tcId']}');
        }
      });

      test("gives NIST's verdicts", () {
        final cases = _cases(level, 'sigVer');
        expect(cases.where((c) => c.$2['testPassed'] == true), isNotEmpty);
        expect(cases.where((c) => c.$2['testPassed'] == false), isNotEmpty);
        for (final (_, v) in cases) {
          expect(
            native.verify(level, _hex(v, 'pk'), _hex(v, 'message'), _hex(v, 'signature'), context: _hex(v, 'context')),
            v['testPassed'],
            reason: 'tcId ${v['tcId']}: ${v['reason']}',
          );
        }
      });

      test('signs from a seed as the Dart code does', () {
        final seed = _hex(_objects(_acvp(level)['keyGen']).first, 'seed');
        final context = utf8.encode('a context');
        const dart = DartMlDsa();
        final expected = dart.sign(level, seed, _message, context: context, randomness: Uint8List(32));

        expect(native.sign(level, seed, _message, context: context, randomness: Uint8List(32)), expected);
        final key = native.expand(level, seed);
        expect(key.publicKey, dart.publicKeyFromSeed(level, seed));
        expect(key.sign(_message, context: context, randomness: Uint8List(32)), expected);
        key.dispose();
        key.dispose();
        expect(() => key.sign(_message), throwsStateError);
      });

      test('signs hedged when no randomness is given', () {
        final seed = Uint8List(32)..fillRange(0, 32, 9);
        final publicKey = native.publicKeyFromSeed(level, seed);
        final a = native.sign(level, seed, _message);
        final b = native.sign(level, seed, _message);
        expect(a, isNot(b));
        expect(native.verify(level, publicKey, _message, a), isTrue);
        expect(native.verify(level, publicKey, _message, b), isTrue);
        expect(const DartMlDsa().verify(level, publicKey, _message, a), isTrue);
      });

      test('refuses every wrong length before the library sees it', () {
        final seed = Uint8List(32);
        final publicKey = Uint8List(level.publicKeyLength);
        final signature = Uint8List(level.signatureLength);
        expect(() => native.publicKeyFromSeed(level, Uint8List(31)), throwsArgumentError);
        expect(() => native.sign(level, Uint8List(33), _message), throwsArgumentError);
        expect(() => native.sign(level, seed, _message, randomness: Uint8List(31)), throwsArgumentError);
        expect(() => native.sign(level, seed, _message, context: Uint8List(256)), throwsArgumentError);
        expect(() => native.expand(level, Uint8List(31)), throwsArgumentError);
        expect(() => native.signWithSecretKey(level, Uint8List(level.secretKeyLength - 1), _message), throwsArgumentError);
        expect(() => native.verify(level, Uint8List(level.publicKeyLength - 1), _message, signature), throwsArgumentError);
        expect(() => native.verify(level, publicKey, _message, Uint8List(level.signatureLength + 1)), throwsArgumentError);
        expect(() => native.verify(level, publicKey, _message, signature, context: Uint8List(256)), throwsArgumentError);
      });
    });
  }

  _refusedByC();

  group('in the app', () {
    final key = Uint8List(64)..fillRange(0, 64, 7);

    tearDown(() => mlDsaFactory = dartMlDsa);

    test('the Dart code signs on a phone whose library does not load', () {
      expect(NativeMlDsa.tryOpen(_missingLibrary), isNull);
      expect(_phoneWithoutLibrary(), isA<DartMlDsa>());
    });

    test('notes a phone that signs with the Dart code, and no other', () {
      final notes = <String>[];
      mlDsaFactory = _phoneWithoutLibrary;
      expect(signsWithDartMlDsa, isTrue);
      recordMlDsa(notes.add);
      expect(notes, [contains('not constant-time')]);

      mlDsaFactory = _hostMlDsa;
      expect(signsWithDartMlDsa, isFalse);
      recordMlDsa(notes.add);
      expect(notes, hasLength(1));
    });

    test('sig1 and sig2 are the same signatures with the library', () async {
      final randomness = Uint8List(32);
      final sig1 = await Sig1.sign(key, _message, context: SignContext.bundle, randomness: randomness);
      final sig2 = await Sig2.sign(key, _message, context: SignContext.bundle, randomness: randomness);

      mlDsaFactory = _hostMlDsa;
      expect(mlDsa, isA<NativeMlDsa>());
      expect(await Sig1.sign(key, _message, context: SignContext.bundle, randomness: randomness), sig1);
      expect(await Sig2.sign(key, _message, context: SignContext.bundle, randomness: randomness), sig2);
      expect(await Sig2.verify(await Sig2.publicKeyOf(key), _message, sig2, context: SignContext.bundle), isTrue);
    });

    test('a background signature uses the library', () async {
      // flutter_test_config.dart runs background work on the test's own isolate; this needs another one
      final here = runInBackgroundHere;
      runInBackgroundHere = false;
      addTearDown(() => runInBackgroundHere = here);
      mlDsaFactory = _hostMlDsa;

      expect(await _isNativeInBackground(), isTrue);
      final signature = await _signInBackground(key);
      expect(await Sig2.verify(await Sig2.publicKeyOf(key), _message, signature, context: SignContext.bundle), isTrue);
    });
  });
}
