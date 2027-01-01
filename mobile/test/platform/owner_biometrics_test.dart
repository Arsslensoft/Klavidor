// The owner check's strong prompt over a fake channel: what the Dart side sends and how it reads the answers and the errors.
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/platform/owner_biometrics.dart';
import 'package:klavidor/platform/unlock_keys_interface.dart';

const _channel = MethodChannel('com.klavidor.app/unlock');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  late List<MethodCall> calls;

  void answer(Future<Object?> Function(MethodCall call) answer) {
    calls = [];
    messenger.setMockMethodCallHandler(_channel, (call) {
      calls.add(call);
      return answer(call);
    });
    addTearDown(() => messenger.setMockMethodCallHandler(_channel, null));
  }

  test('asks for the confirm call with the reason, vault, and wrap, and gives back its yes', () async {
    answer((_) async => true);

    expect(await const ChannelOwnerBiometrics().confirm('Confirm it’s you', vault: 'main', wrap: 'd3JhcA=='), isTrue);

    expect(calls.map((call) => call.method), ['confirm']);
    expect(calls.single.arguments, {'reason': 'Confirm it’s you', 'vault': 'main', 'wrap': 'd3JhcA=='});
  });

  test('fails closed with UnlockKeyUnavailable when vault id is empty', () async {
    answer((_) async => true);

    await expectLater(const ChannelOwnerBiometrics().confirm('why', vault: ''), throwsA(isA<UnlockKeyUnavailable>()));
    expect(calls, isEmpty);
  });

  test('takes a no, and an answer of nothing, as a no', () async {
    answer((_) async => false);
    expect(await const ChannelOwnerBiometrics().confirm('why', vault: 'main'), isFalse);

    answer((_) async => null);
    expect(await const ChannelOwnerBiometrics().confirm('why', vault: 'main'), isFalse);
  });

  test('takes the person cancelling as a no, not an error', () async {
    answer((_) async => throw PlatformException(code: 'cancelled'));

    expect(await const ChannelOwnerBiometrics().confirm('why', vault: 'main'), isFalse);
  });

  test('throws what stopped the prompt, to fall back on the master password', () async {
    final expected = <String, Matcher>{
      'unavailable': isA<UnlockKeyUnavailable>(),
      'invalidated': isA<UnlockKeyInvalidated>(),
      'prompt': isA<UnlockKeyPromptFailed>(),
      'failed': isA<UnlockKeyFailed>(),
    };
    for (final MapEntry(key: code, value: matcher) in expected.entries) {
      answer((_) async => throw PlatformException(code: code, message: 'No'));
      await expectLater(const ChannelOwnerBiometrics().confirm('why', vault: 'main'), throwsA(matcher), reason: code);
    }
  });

  test('says the phone has no strong prompt when nothing answers', () async {
    messenger.setMockMethodCallHandler(_channel, null);

    await expectLater(const ChannelOwnerBiometrics().confirm('why', vault: 'main'), throwsA(isA<UnlockKeyUnavailable>()));
  });
}
