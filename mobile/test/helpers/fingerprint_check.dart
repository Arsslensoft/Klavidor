/// Typing the groups a fingerprint check hides, as the other person would read them out.
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/spaces/fingerprint_check.dart';

/// Types the four hidden groups of the check on screen.
Future<void> typeAskedGroups(WidgetTester tester) async {
  final groups = tester.widget<FingerprintCheckFields>(find.byType(FingerprintCheckFields)).digits.split(' ');
  for (var number = 1; number <= groups.length; number++) {
    final field = find.byKey(fingerprintCheckKey(number));
    if (field.evaluate().isEmpty) continue;
    await tester.ensureVisible(field);
    await tester.enterText(field, groups[number - 1]);
  }
  await tester.pumpAndSettle();
}
