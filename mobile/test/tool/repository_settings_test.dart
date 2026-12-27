import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// What tool/github/apply_settings.sh sends about Actions, run against a `gh` that answers from the environment and keeps what is sent
/// (the tests run from mobile/).
const _gh = r'''
#!/bin/sh
case "$*" in
  "secret list"*) [ -z "$UNLISTED" ] || exit 1; printf '%s\n' "$REPOSITORY_SECRETS" ;;
  *organization-secrets*) printf '%s\n' "$ORGANIZATION_SECRETS" ;;
  *actions/permissions/workflow*--input*) cat >"$SENT" ;;
  *--input*) cat >/dev/null ;;
esac
''';

/// Whether the script lets Actions open pull requests, and what it warns of.
Future<(bool, String)> _apply({String repository = '', String organization = '', bool unlisted = false}) async {
  final work = Directory.systemTemp.createTempSync('repository_settings');
  addTearDown(() => work.deleteSync(recursive: true));
  File('${work.path}/gh').writeAsStringSync(_gh.trimLeft());
  expect(Process.runSync('chmod', ['+x', '${work.path}/gh']).exitCode, 0);
  final sent = File('${work.path}/sent');
  final result = Process.runSync(
    'bash',
    ['../tool/github/apply_settings.sh', '--yes'],
    environment: {
      'PATH': '${work.path}:${Platform.environment['PATH']}',
      'SENT': sent.path,
      'REPOSITORY_SECRETS': repository,
      'ORGANIZATION_SECRETS': organization,
      'UNLISTED': unlisted ? '1' : '',
    },
  );
  expect(result.exitCode, 0, reason: '${result.stderr}');
  final permissions = jsonDecode(sent.readAsStringSync()) as Map<String, dynamic>;
  return (permissions['can_approve_pull_request_reviews'] as bool, '${result.stderr}');
}

void main() {
  test('Actions may open pull requests while release-please has no token of its own', () async {
    expect((await _apply(repository: 'OTHER')).$1, isTrue);
  }, testOn: '!windows');

  test('but not once it has one, as the repository\'s secret or the organization\'s', () async {
    expect((await _apply(repository: 'RELEASE_PLEASE_TOKEN')).$1, isFalse);
    expect((await _apply(organization: 'RELEASE_PLEASE_TOKEN')).$1, isFalse);
  }, testOn: '!windows');

  test('nor when the secrets cannot be listed, which it says', () async {
    final (mayOpen, warnings) = await _apply(unlisted: true);
    expect(mayOpen, isFalse);
    expect(warnings, contains('the secrets could not be listed'));
  }, testOn: '!windows');
}
