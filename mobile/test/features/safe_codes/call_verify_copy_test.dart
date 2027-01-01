import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/safe_codes/call_verify_copy.dart';
import 'package:klavidor/models/safe_code.dart';

void main() {
  group('buildCallVerifyCopy', () {
    const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    test('includes live valid Safe Codes sorted by name and omits secrets from index', () {
      const a = SafeCode(id: 'id-2', name: 'Mom', secret: secret, period: 300, wordlist: 'eff_en', addedAt: 1);
      const b = SafeCode(id: 'id-1', name: 'Family', secret: secret, period: 30, wordlist: 'eff_en', addedAt: 2);
      const trashed = SafeCode(id: 'id-3', name: 'Old', secret: secret, period: 300, wordlist: 'eff_en', addedAt: 3, trashedAt: 100);
      const invalid = SafeCode(id: 'id-4', name: 'Bad', secret: '!!!', period: 300, wordlist: 'eff_en', addedAt: 4);

      final built = buildCallVerifyCopy(
        vaultId: 'main',
        vaultName: 'Personal',
        safeCodes: const [a, b, trashed, invalid],
        instantReveal: true,
      );

      final copy = jsonDecode(built.copyJson) as Map<String, Object?>;
      final index = jsonDecode(built.indexJson) as Map<String, Object?>;

      expect(copy['v'], callVerifyCopyVersion);
      expect(copy['vaultId'], 'main');
      expect(copy['instantReveal'], isTrue);
      final copyEntries = (copy['entries']! as List).cast<Map<String, Object?>>();
      expect(copyEntries.map((e) => e['name']), ['Family', 'Mom']);
      expect(copyEntries.first['key'], isA<String>());

      final indexEntries = (index['entries']! as List).cast<Map<String, Object?>>();
      expect(indexEntries.map((e) => e['name']), ['Family', 'Mom']);
      for (final entry in indexEntries) {
        expect(entry.containsKey('key'), isFalse);
        expect(entry.containsKey('secret'), isFalse);
      }
    });
  });
}
