import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// mobile/tool/release/sign.sh, with stand-ins for the Android tools and the GitHub CLI.
final String? _noShell = Platform.isWindows ? 'needs bash' : null;

void _tool(String path, String script) {
  File(path).writeAsStringSync('#!/usr/bin/env bash\n$script');
  expect(Process.runSync('chmod', ['+x', path]).exitCode, 0);
}

void main() {
  late Directory work;

  setUp(() => work = Directory.systemTemp.createTempSync('sign_release'));
  tearDown(() => work.deleteSync(recursive: true));

  group('sign.sh', () {
    late String released;

    /// git in the clone the script is run from.
    String git(List<String> arguments) {
      final result = Process.runSync('git', [
        for (final setting in ['user.name=t', 'user.email=t@example.com', 'commit.gpgsign=false', 'tag.gpgsign=false']) ...['-c', setting],
        ...arguments,
      ], workingDirectory: '${work.path}/clone');
      expect(result.exitCode, 0, reason: 'git ${arguments.join(' ')}: ${result.stderr}');
      return (result.stdout as String).trim();
    }

    ProcessResult sign() => Process.runSync(
      'bash',
      ['${work.path}/clone/mobile/tool/release/sign.sh', '${work.path}/keystore', 'alias', '${work.path}/apks'],
      environment: {
        'APKSIGNER': '${work.path}/tools/apksigner',
        'ZIPALIGN': '${work.path}/tools/zipalign',
        'GH': '${work.path}/tools/gh',
        'FAKE_LOG': '${work.path}/log',
        'KLAVIDOR_KEYSTORE_PASSWORD': 'password',
        'KLAVIDOR_REPO': 'owner/app',
      },
    );

    void apk(String name, String content) => File('${work.path}/apks/$name').writeAsStringSync(content);

    List<String> signed() => [
      for (final file in Directory('${work.path}/apks').listSync())
        if (!file.path.endsWith('-unsigned.apk')) file.uri.pathSegments.last,
    ]..sort();

    setUp(() {
      Directory('${work.path}/clone/mobile/tool/release').createSync(recursive: true);
      File('tool/release/sign.sh').copySync('${work.path}/clone/mobile/tool/release/sign.sh');
      git(['init', '-q']);
      git(['commit', '-q', '--allow-empty', '-m', 'release']);
      released = git(['rev-parse', 'HEAD']);
      git(['update-ref', 'refs/remotes/origin/main', released]);
      git(['tag', 'v1.2.3', released]);
      git(['tag', 'v1.2.2', released]);
      Directory('${work.path}/apks').createSync();
      Directory('${work.path}/tools').createSync();
      File('${work.path}/tools/source.properties').writeAsStringSync('Pkg.Revision=34.0.0\n');
      _tool('${work.path}/tools/zipalign', 'exit 0\n');
      _tool('${work.path}/tools/apksigner', r'''
[ "$1" = sign ] || { echo "certificate SHA-256 digest: 00"; exit 0; }
while [ $# -gt 0 ]; do case "$1" in --in) in="$2" ;; --out) out="$2" ;; esac; shift; done
cp "$in" "$out"
''');
      // gh attestation verify <file>: everything but a swapped file is attested
      _tool('${work.path}/tools/gh', r'''
printf '%s\n' "$*" >> "$FAKE_LOG"
! grep -q swapped "$3"
''');
    });

    test('signs APKs that GitHub attests release.yml built from their tag', () {
      apk('klavidor-1.2.3-arm64-v8a-unsigned.apk', 'built');
      apk('klavidor-1.2.3-x86_64-unsigned.apk', 'built');
      final result = sign();
      expect(result.exitCode, 0, reason: '${result.stderr}');
      expect(signed(), ['SHA256SUMS', 'klavidor-1.2.3-arm64-v8a.apk', 'klavidor-1.2.3-x86_64.apk']);
      expect(
        File('${work.path}/log').readAsStringSync(),
        contains(
          '--repo owner/app --source-digest $released '
          '--cert-identity https://github.com/owner/app/.github/workflows/release.yml@refs/tags/v1.2.3',
        ),
      );
    }, skip: _noShell);

    test('signs nothing when the tag is not in the clone, or not on main', () {
      apk('klavidor-1.2.4-arm64-v8a-unsigned.apk', 'built');
      expect(sign().exitCode, isNot(0));
      git(['commit', '-q', '--allow-empty', '-m', 'aside']);
      git(['tag', 'v1.2.4']);
      expect(sign().exitCode, isNot(0));
      expect(signed(), isEmpty);
      expect(File('${work.path}/log').existsSync(), isFalse, reason: 'refused before asking GitHub');
    }, skip: _noShell);

    test('signs nothing when one APK is not attested, or two releases are mixed', () {
      apk('klavidor-1.2.3-arm64-v8a-unsigned.apk', 'built');
      apk('klavidor-1.2.3-x86_64-unsigned.apk', 'swapped');
      expect(sign().exitCode, isNot(0));
      expect(signed(), isEmpty);
      apk('klavidor-1.2.3-x86_64-unsigned.apk', 'built');
      apk('klavidor-1.2.2-armeabi-v7a-unsigned.apk', 'built');
      expect(sign().exitCode, isNot(0));
      expect(signed(), isEmpty);
    }, skip: _noShell);
  });
}
