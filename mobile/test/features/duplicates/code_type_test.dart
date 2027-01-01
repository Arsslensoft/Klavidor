import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/duplicates/duplicate_matcher.dart';
import 'package:klavidor/features/duplicates/duplicate_rules.dart' show DuplicateReason;
import 'package:klavidor/features/duplicates/duplicates_provider.dart';
import 'package:klavidor/models/otp_account.dart';
import 'package:klavidor_core/features/duplicates/dedup_tagger.dart' show DedupItem;

DedupItem _code(String id, [OtpType? type]) => DedupItem(
  OtpAccount(id: id, type: type, issuer: 'Larkspur', label: 'ada', secret: 'JBSWY3DPEHPK3PXP', addedAt: 0),
  id: id,
  changedAt: 0,
);

void main() {
  DuplicateGroup group(List<DedupItem> items) => DuplicateGroup(reason: DuplicateReason.values.first, items: items);

  test('a timed code and a counter code with one secret are not one item', () {
    expect(
      byCodeType([
        group([_code('a'), _code('b', OtpType.hotp)]),
      ]),
      isEmpty,
    );
  });

  test('keeps the codes of one type together, a missing type being timed', () {
    final found = byCodeType([
      group([_code('a'), _code('b', OtpType.totp), _code('c', OtpType.hotp)]),
    ]);

    expect([for (final item in found.single.items) item.id], ['a', 'b']);
  });
}
