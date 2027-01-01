// ML-DSA on mldsa-native (native/mldsa), through kmldsa.h. It is constant-time,
// unlike the Dart code of klavidor_core, which signs on a phone whose library
// does not load: a processor it was not built for. main.dart names
// [phoneMlDsa] as the factory, and every isolate that signs is handed it
// (klavidor_core's ml_dsa_provider.dart). A phone on the Dart code is noted in
// its log and in About's technical details; a release that lacks the library
// for a processor it ships to fails tool/release/check_mldsa.dart.
//
// Lengths are checked here before anything crosses into C, and again there.
// Seeds, secret keys and randomness are copied into kmldsa_alloc memory, which
// kmldsa_free wipes.

import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show debugPrint, visibleForTesting;
import 'package:klavidor_core/crypto/bytes.dart';
import 'package:klavidor_core/crypto/ml_dsa_provider.dart';

const _seedLength = 32;
const _randomnessLength = 32;
const _maxContextLength = 255;

// KMLDSA_OK and KMLDSA_INVALID_SIGNATURE of kmldsa.h
const _ok = 0;
const _invalidSignature = 1;

/// The ML-DSA of this phone. Tests name another [library], such as one that is missing.
MlDsaProvider phoneMlDsa([@visibleForTesting String? library]) => NativeMlDsa.tryOpen(library) ?? dartMlDsa();

/// Whether this phone signs with the Dart code, which is not constant-time:
/// the library did not load.
bool get signsWithDartMlDsa => mlDsa is DartMlDsa;

/// Notes [signsWithDartMlDsa] in the device's log. main() calls it once it has
/// named the factory.
void recordMlDsa([void Function(String message)? log]) {
  if (!signsWithDartMlDsa) return;
  (log ?? debugPrint)('ML-DSA: libklavidor_mldsa did not load, so this phone signs with the Dart code, which is not constant-time');
}

typedef _AllocNative = Pointer<Uint8> Function(Size length);
typedef _Alloc = Pointer<Uint8> Function(int length);
typedef _FreeNative = Void Function(Pointer<Void> pointer);
typedef _Free = void Function(Pointer<Void> pointer);
typedef _PublicKeyNative = Int32 Function(Int32 level, Pointer<Uint8> seed, Size seedLength, Pointer<Uint8> pk, Size pkLength);
typedef _PublicKey = int Function(int level, Pointer<Uint8> seed, int seedLength, Pointer<Uint8> pk, int pkLength);
typedef _KeypairNative = Int32 Function(
  Int32 level,
  Pointer<Uint8> seed,
  Size seedLength,
  Pointer<Uint8> pk,
  Size pkLength,
  Pointer<Uint8> sk,
  Size skLength,
);
typedef _Keypair = int Function(
  int level,
  Pointer<Uint8> seed,
  int seedLength,
  Pointer<Uint8> pk,
  int pkLength,
  Pointer<Uint8> sk,
  int skLength,
);
typedef _SignNative = Int32 Function(
  Int32 level,
  Pointer<Uint8> key,
  Size keyLength,
  Pointer<Uint8> message,
  Size messageLength,
  Pointer<Uint8> context,
  Size contextLength,
  Pointer<Uint8> randomness,
  Size randomnessLength,
  Pointer<Uint8> signature,
  Size signatureLength,
);
typedef _Sign = int Function(
  int level,
  Pointer<Uint8> key,
  int keyLength,
  Pointer<Uint8> message,
  int messageLength,
  Pointer<Uint8> context,
  int contextLength,
  Pointer<Uint8> randomness,
  int randomnessLength,
  Pointer<Uint8> signature,
  int signatureLength,
);
typedef _VerifyNative = Int32 Function(
  Int32 level,
  Pointer<Uint8> pk,
  Size pkLength,
  Pointer<Uint8> message,
  Size messageLength,
  Pointer<Uint8> context,
  Size contextLength,
  Pointer<Uint8> signature,
  Size signatureLength,
);
typedef _Verify = int Function(
  int level,
  Pointer<Uint8> pk,
  int pkLength,
  Pointer<Uint8> message,
  int messageLength,
  Pointer<Uint8> context,
  int contextLength,
  Pointer<Uint8> signature,
  int signatureLength,
);

/// [MlDsaProvider] on libklavidor_mldsa.
final class NativeMlDsa implements MlDsaProvider {
  NativeMlDsa._(DynamicLibrary library)
    : _alloc = library.lookupFunction<_AllocNative, _Alloc>('kmldsa_alloc'),
      _free = library.lookupFunction<_FreeNative, _Free>('kmldsa_free'),
      _finalizer = NativeFinalizer(library.lookup<NativeFinalizerFunction>('kmldsa_free')),
      _publicKey = library.lookupFunction<_PublicKeyNative, _PublicKey>('kmldsa_public_key'),
      _keypair = library.lookupFunction<_KeypairNative, _Keypair>('kmldsa_keypair'),
      _signFromSeed = library.lookupFunction<_SignNative, _Sign>('kmldsa_sign'),
      _signFromSecretKey = library.lookupFunction<_SignNative, _Sign>('kmldsa_sign_with_secret_key'),
      _verify = library.lookupFunction<_VerifyNative, _Verify>('kmldsa_verify');

  /// The library at [path], or the app's own: libklavidor_mldsa.so on Android,
  /// compiled into the app on iOS. Throws where there is none.
  factory NativeMlDsa.open([String? path]) => NativeMlDsa._(switch (path) {
    final path? => DynamicLibrary.open(path),
    null when Platform.isIOS => DynamicLibrary.process(),
    null => DynamicLibrary.open('libklavidor_mldsa.so'),
  });

  /// As [NativeMlDsa.open], or null where the library does not load, such as on
  /// a processor it was not built for.
  static NativeMlDsa? tryOpen([String? path]) {
    try {
      return NativeMlDsa.open(path);
    } on ArgumentError {
      return null;
    }
  }

  final _Alloc _alloc;
  final _Free _free;
  final NativeFinalizer _finalizer;
  final _PublicKey _publicKey;
  final _Keypair _keypair;
  final _Sign _signFromSeed;
  final _Sign _signFromSecretKey;
  final _Verify _verify;

  @override
  Uint8List publicKeyFromSeed(MlDsaLevel level, Uint8List seed) {
    _requireLength(seed, _seedLength, 'seed');
    return _withBuffers((buffers) {
      final publicKey = buffers.room(level.publicKeyLength);
      _check(_publicKey(level.parameterSet, buffers.copy(seed), seed.length, publicKey, level.publicKeyLength));
      return Uint8List.fromList(publicKey.asTypedList(level.publicKeyLength));
    });
  }

  @override
  Uint8List sign(MlDsaLevel level, Uint8List seed, Uint8List message, {Uint8List? context, Uint8List? randomness}) {
    _requireLength(seed, _seedLength, 'seed');
    return _withBuffers((buffers) => _sign(buffers, _signFromSeed, level, buffers.copy(seed), seed.length, message, context, randomness));
  }

  /// As [sign] with an expanded secret key, which is what NIST's signing
  /// vectors give.
  @visibleForTesting
  Uint8List signWithSecretKey(MlDsaLevel level, Uint8List secretKey, Uint8List message, {Uint8List? context, Uint8List? randomness}) {
    _requireLength(secretKey, level.secretKeyLength, 'secretKey');
    return _withBuffers(
      (buffers) => _sign(buffers, _signFromSecretKey, level, buffers.copy(secretKey), secretKey.length, message, context, randomness),
    );
  }

  @override
  bool verify(MlDsaLevel level, Uint8List publicKey, Uint8List message, Uint8List signature, {Uint8List? context}) {
    _requireLength(publicKey, level.publicKeyLength, 'publicKey');
    _requireLength(signature, level.signatureLength, 'signature');
    final ctx = _checkedContext(context);
    return _withBuffers((buffers) {
      final result = _verify(
        level.parameterSet,
        buffers.copy(publicKey),
        publicKey.length,
        buffers.copy(message),
        message.length,
        buffers.copy(ctx),
        ctx.length,
        buffers.copy(signature),
        signature.length,
      );
      if (result == _invalidSignature) return false;
      _check(result);
      return true;
    });
  }

  /// The secret key stays in native memory until the handle is disposed, or
  /// collected.
  @override
  MlDsaExpandedKey expand(MlDsaLevel level, Uint8List seed) {
    _requireLength(seed, _seedLength, 'seed');
    return _withBuffers((buffers) {
      final publicKey = buffers.room(level.publicKeyLength);
      // Copied before the secret key is allocated: a throw here would otherwise leave that key unfreed.
      final seedCopy = buffers.copy(seed);
      final secretKey = _allocate(level.secretKeyLength);
      final result = _keypair(
        level.parameterSet,
        seedCopy,
        seed.length,
        publicKey,
        level.publicKeyLength,
        secretKey,
        level.secretKeyLength,
      );
      if (result != _ok) {
        _free(secretKey.cast());
        _check(result);
      }
      return _NativeExpandedKey(this, level, Uint8List.fromList(publicKey.asTypedList(level.publicKeyLength)), secretKey);
    });
  }

  Uint8List _sign(
    _Buffers buffers,
    _Sign function,
    MlDsaLevel level,
    Pointer<Uint8> key,
    int keyLength,
    Uint8List message,
    Uint8List? context,
    Uint8List? randomness,
  ) {
    final ctx = _checkedContext(context);
    if (randomness != null) _requireLength(randomness, _randomnessLength, 'randomness');
    final rnd = buffers.room(_randomnessLength);
    if (randomness == null) {
      // Hedged, as the Dart code is
      final fresh = randomBytes(_randomnessLength);
      rnd.asTypedList(_randomnessLength).setAll(0, fresh);
      fresh.fillRange(0, fresh.length, 0);
    } else {
      rnd.asTypedList(_randomnessLength).setAll(0, randomness);
    }
    final signature = buffers.room(level.signatureLength);
    _check(
      function(
        level.parameterSet,
        key,
        keyLength,
        buffers.copy(message),
        message.length,
        buffers.copy(ctx),
        ctx.length,
        rnd,
        _randomnessLength,
        signature,
        level.signatureLength,
      ),
    );
    return Uint8List.fromList(signature.asTypedList(level.signatureLength));
  }

  Pointer<Uint8> _allocate(int length) {
    final pointer = _alloc(length);
    if (pointer == nullptr) throw StateError('no memory for ML-DSA');
    return pointer;
  }

  T _withBuffers<T>(T Function(_Buffers buffers) body) {
    final buffers = _Buffers(this);
    try {
      return body(buffers);
    } finally {
      buffers.free();
    }
  }
}

/// The native buffers of one call, wiped and freed together.
final class _Buffers {
  _Buffers(this._library);

  final NativeMlDsa _library;
  final _pointers = <Pointer<Uint8>>[];

  Pointer<Uint8> room(int length) {
    final pointer = _library._allocate(length);
    _pointers.add(pointer);
    return pointer;
  }

  Pointer<Uint8> copy(Uint8List bytes) {
    final pointer = room(bytes.length);
    pointer.asTypedList(bytes.length).setAll(0, bytes);
    return pointer;
  }

  void free() {
    for (final pointer in _pointers) {
      _library._free(pointer.cast());
    }
  }
}

final class _NativeExpandedKey implements MlDsaExpandedKey, Finalizable {
  _NativeExpandedKey(this._library, this._level, this.publicKey, this._secretKey) {
    _library._finalizer.attach(this, _secretKey.cast(), detach: this, externalSize: _level.secretKeyLength);
  }

  final NativeMlDsa _library;
  final MlDsaLevel _level;
  final Pointer<Uint8> _secretKey;
  bool _disposed = false;

  @override
  final Uint8List publicKey;

  @override
  Uint8List sign(Uint8List message, {Uint8List? context, Uint8List? randomness}) {
    if (_disposed) throw StateError('the ML-DSA key has been disposed');
    return _library._withBuffers(
      (buffers) =>
          _library._sign(buffers, _library._signFromSecretKey, _level, _secretKey, _level.secretKeyLength, message, context, randomness),
    );
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _library._finalizer.detach(this);
    _library._free(_secretKey.cast());
  }
}

void _requireLength(Uint8List bytes, int length, String name) {
  if (bytes.length != length) throw ArgumentError.value(bytes.length, name, 'expected $length bytes');
}

Uint8List _checkedContext(Uint8List? context) {
  final ctx = context ?? Uint8List(0);
  if (ctx.length > _maxContextLength) throw ArgumentError.value(ctx.length, 'context', 'expected at most $_maxContextLength bytes');
  return ctx;
}

void _check(int result) {
  if (result != _ok) throw StateError('ML-DSA failed ($result)');
}
