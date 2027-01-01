// The rule every form that sets a password follows: twelve characters and a score the estimator doesn't call weak.
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/lock/password_strength.dart';

import '../../helpers/test_app.dart';

void main() {
  setUpAll(() => useStrengthData(testStrengthData));

  test('a short password is refused as short, however hard to guess', () {
    expect(passwordRefusal(r'kL9#mQ2$v'), PasswordRefusal.short);
  });

  test('a long password that is easy to guess is refused as weak', () {
    for (final password in ['passwordpassword', 'Password1234', 'abcdefghijkl']) {
      expect(passwordRefusal(password), PasswordRefusal.weak, reason: password);
    }
  });

  test('the app’s name and the person’s own words add nothing, however they are joined', () {
    expect(passwordRefusal(r'Klavidor!Klavidor#2026'), PasswordRefusal.weak);
    expect(passwordRefusal('marguerite.delacroix', userInputs: ['marguerite.delacroix@example.com']), PasswordRefusal.weak);
    expect(passwordStrength(r'Klavidor!Klavidor#2026', master: true).level, lessThan(3));
  });

  test('a long password that is hard to guess is taken', () {
    for (final password in [r'kL9#mQ2$vR7!', 'correct horse battery staple']) {
      expect(passwordRefusal(password), isNull, reason: password);
    }
  });
}
