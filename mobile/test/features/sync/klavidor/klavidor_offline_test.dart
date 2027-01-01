// Offline mode covers Klavidor Server beyond its requests (add-klavidor-server-sync, task 12.1): the browser sheet of
// SSO opens nothing, and the live socket makes no connection. The requests, the setup sheet and the on sheet are
// checked in km_gate_test.dart, klavidor_setup_test.dart and klavidor_sheet_test.dart, the socket's closing in
// klavidor_live_test.dart.
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/platform/browser_auth.dart';
import 'package:klavidor/platform/network.dart';

const _channel = MethodChannel('com.klavidor.app/browser_auth');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  tearDown(() => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(_channel, null));

  test('with offline mode on the browser sheet is not opened', () async {
    final calls = <String>[];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(_channel, (call) async {
      calls.add(call.method);
      return 'kemlock://sso?code=c&state=s';
    });

    await expectLater(
      ChannelBrowserAuth(NetworkGate(() => true)).authenticate(Uri.parse('https://kem.example.com/sso'), state: 's'),
      throwsA(isA<OfflineException>()),
    );

    expect(calls, isEmpty);
  });

  test('the refusal does not carry the request, which may hold a one-time secret', () async {
    final address = Uri.parse('https://kem.example.com/kem/v1/webauthn#mode=create&rs=one-time-secret');

    await expectLater(
      ChannelBrowserAuth(NetworkGate(() => true)).authenticate(address, state: 's'),
      throwsA(isA<OfflineException>().having((e) => '$e', 'text', isNot(contains('one-time-secret')))),
    );
  });

  test('with offline mode off the browser sheet is opened with the sign-in\'s state', () async {
    Object? sent;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(_channel, (call) async {
      sent = call.arguments;
      return 'kemlock://sso?code=c&state=s';
    });

    final redirect = await ChannelBrowserAuth(NetworkGate(() => false)).authenticate(Uri.parse('https://kem.example.com/sso'), state: 's');

    expect(redirect, Uri.parse('kemlock://sso?code=c&state=s'));
    expect(sent, {'url': 'https://kem.example.com/sso', 'state': 's'});
  });

  test('with offline mode on the live socket makes no connection', () async {
    await expectLater(
      connectLiveSocket(NetworkGate(() => true), Uri.parse('wss://kem.example.com/kem/v1/live')),
      throwsA(isA<OfflineException>()),
    );
  });
}
