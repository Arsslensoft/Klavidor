// "Sign in again" after the session ended: which problems offer it, and what stays of the settings.
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/klavidor/km_models.dart';
import 'package:klavidor/features/sync/klavidor_resume.dart';
import 'package:klavidor/features/sync/sync.dart';

KlavidorTarget _target({String account = 'a', String device = 'd1', String url = 'https://kem.example', bool push = true}) =>
    KlavidorTarget(
      accountId: account,
      email: 'me@example.org',
      servers: [KlavidorServer(url: url, role: KlavidorServer.home)],
      deviceId: device,
      push: push,
    );

void main() {
  test('a session that is over offers a new sign-in, another problem does not', () {
    for (final problem in [SyncProblem.sessionEnded, SyncProblem.sessionReused, SyncProblem.deviceKeyRefused]) {
      expect(needsSignIn(problem), isTrue);
    }
    expect(needsSignIn(SyncProblem.network), isFalse);
    // A key that is busy is tried again later
    expect(needsSignIn(SyncProblem.deviceKeyBusy), isFalse);
    expect(needsSignIn(null), isFalse);
  });

  test('the same account keeps its settings and takes the new device', () {
    final resumed = resumedTarget(_target(push: false), _target(device: 'd2'))!;

    expect(resumed.deviceId, 'd2');
    expect(resumed.push, isFalse);
    expect(resumed.home.url, 'https://kem.example');
  });

  test('another account, or another server, starts over', () {
    expect(resumedTarget(_target(), _target(account: 'b')), isNull);
    expect(resumedTarget(_target(), _target(url: 'https://other.example')), isNull);
  });
}
