// What the iOS WidgetKit extension / Control Center control and Android
// AppWidget / Quick Settings tile read: an isolated copy holding ONLY the
// opted-in vault's live Safe Codes, sealed natively on the phone's side of the
// method channel (never touching the main ML-KEM vault or autofill.copy), plus
// a non-secret index of names and ids for widget configuration pickers.
import 'dart:convert';
import 'dart:typed_data';

import 'package:klavidor_core/models/trash.dart';

import '../../models/safe_code.dart';
import '../accounts/otp.dart';

/// Format version of the call-verify sealed copy and non-secret index.
const callVerifyCopyVersion = 1;

/// One Safe Code entry written into `call_verify.copy`.
class CallVerifyEntry {
  const CallVerifyEntry({required this.id, required this.name, required this.key, required this.period, required this.wordlist});

  final String id;
  final String name;

  /// Raw secret bytes decoded from canonical base32.
  final Uint8List key;

  /// Rotation period in seconds (300 default, 30 compatibility mode).
  final int period;

  /// Wordlist identifier (e.g. `eff_en`).
  final String wordlist;

  Map<String, Object?> toJson() => {'id': id, 'name': name, 'key': base64.encode(key), 'period': period, 'wordlist': wordlist};

  /// Non-secret metadata for widget configuration pickers (never holds [key]).
  Map<String, Object?> toIndexJson() => {'id': id, 'name': name, 'period': period, 'wordlist': wordlist};
}

/// Converts a live [SafeCode] into a [CallVerifyEntry], or null if invalid.
CallVerifyEntry? callVerifyEntry(SafeCode code) {
  if (code.isTrashed || code.period <= 0 || !isValidSecret(code.secret)) return null;
  final Uint8List key;
  try {
    key = base32Decode(code.secret);
  } on FormatException {
    return null;
  }
  if (key.isEmpty) return null;
  return CallVerifyEntry(
    id: code.id,
    name: code.name.trim().isEmpty ? 'Safe Code' : code.name.trim(),
    key: key,
    period: code.period,
    wordlist: code.wordlist,
  );
}

/// Builds the sealed-copy JSON payload and non-secret index JSON for one vault.
({String copyJson, String indexJson}) buildCallVerifyCopy({
  required String vaultId,
  required String vaultName,
  required List<SafeCode> safeCodes,
  required bool instantReveal,
}) {
  final entries = [for (final code in safeCodes) ?callVerifyEntry(code)]
    ..sort((a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()));

  final copyJson = jsonEncode({
    'v': callVerifyCopyVersion,
    'vaultId': vaultId,
    'vaultName': vaultName,
    'instantReveal': instantReveal,
    'entries': [for (final entry in entries) entry.toJson()],
  });
  final indexJson = jsonEncode({
    'v': callVerifyCopyVersion,
    'vaultId': vaultId,
    'vaultName': vaultName,
    'instantReveal': instantReveal,
    'entries': [for (final entry in entries) entry.toIndexJson()],
  });
  return (copyJson: copyJson, indexJson: indexJson);
}
