import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/misc.dart';
import 'package:klavidor/platform/call_verify.dart';

/// In-memory stand-in for [CallVerifyPlatform] matching native single-vault
/// ownership semantics for host and settings tests.
class FakeCallVerify implements CallVerifyPlatform {
  FakeCallVerify({this.supported = true, this.biometrics = true, this.deviceCredential = true, this.initialCodeId});

  bool supported;
  bool biometrics;
  bool deviceCredential;
  String? initialCodeId;

  String? activeVaultId;
  bool activeInstantReveal = false;
  Map<String, Object?>? activeCopy;
  Map<String, Object?>? activeIndex;

  final List<String> calls = [];

  /// The language last given to the native side.
  String? language;

  /// How many of the next writes the platform side refuses.
  int failingWrites = 0;
  final _incoming = StreamController<String>.broadcast();

  Override get asOverride => callVerifyPlatformProvider.overrideWithValue(this);

  void sendLaunchCodeId(String id) => _incoming.add(id);

  @override
  Future<CallVerifyStatus> status() async => CallVerifyStatus(
    supported: supported,
    biometrics: biometrics,
    deviceCredential: deviceCredential,
    activeVaultId: activeVaultId,
    instantReveal: activeInstantReveal,
  );

  @override
  Future<void> setLanguage(String code) async {
    language = code;
  }

  @override
  Future<bool> write({
    required String vaultId,
    required String vaultName,
    required String copyJson,
    required String indexJson,
    required bool instantReveal,
  }) async {
    calls.add('write $vaultId instant=$instantReveal');
    if (failingWrites > 0) {
      failingWrites--;
      return false;
    }
    activeVaultId = vaultId;
    activeInstantReveal = instantReveal;
    activeCopy = jsonDecode(copyJson) as Map<String, Object?>;
    activeIndex = jsonDecode(indexJson) as Map<String, Object?>;
    return true;
  }

  @override
  Future<void> removeVault(String vaultId) async {
    calls.add('remove $vaultId');
    if (activeVaultId == vaultId) {
      activeVaultId = null;
      activeInstantReveal = false;
      activeCopy = null;
      activeIndex = null;
    }
  }

  @override
  Future<void> removeAll() async {
    calls.add('removeAll');
    activeVaultId = null;
    activeInstantReveal = false;
    activeCopy = null;
    activeIndex = null;
  }

  @override
  Future<String?> initialLaunchCodeId() async {
    final id = initialCodeId;
    initialCodeId = null;
    return id;
  }

  @override
  Stream<String> get incomingLaunchCodeIds => _incoming.stream;
}
