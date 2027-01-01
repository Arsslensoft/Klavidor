import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// The scripts of the signing jobs (.github/workflows/store.yml), with stand-ins for jarsigner and codesign.
final String? _noShell = Platform.isWindows ? 'needs bash' : null;
final String? _noPython = Platform.isWindows || Process.runSync('bash', ['-c', 'command -v python3']).exitCode != 0
    ? 'needs python3'
    : null;

String _plist(Map<String, String> values) =>
    '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>'
    '${values.entries.map((e) => '<key>${e.key}</key><string>${e.value}</string>').join()}</dict></plist>\n';

void _tool(String path, String script) {
  File(path).writeAsStringSync('#!/usr/bin/env bash\n$script');
  expect(Process.runSync('chmod', ['+x', path]).exitCode, 0);
}

void main() {
  late Directory work;

  setUp(() => work = Directory.systemTemp.createTempSync('store_signing'));
  tearDown(() => work.deleteSync(recursive: true));

  group('sign_bundle.sh', () {
    const password = 'open sesame';
    final keystore = base64.encode(utf8.encode('the keystore itself'));

    ProcessResult sign({String verdict = 'jar verified.', Map<String, String> extra = const {}}) {
      _tool('${work.path}/jarsigner', r'''
printf '%s\n' "$*" >> "$FAKE_LOG"
case "$*" in
  *-verify*) echo "$FAKE_VERDICT" ;;
  *) while [ $# -gt 0 ]; do [ "$1" != -signedjar ] || { cp "$3" "$2"; exit 0; }; shift; done; exit 1 ;;
esac
''');
      File('${work.path}/app.aab').writeAsStringSync('bundle');
      return Process.runSync(
        'bash',
        ['tool/release/sign_bundle.sh', '${work.path}/app.aab', '${work.path}/signed.aab'],
        environment: {
          'JARSIGNER': '${work.path}/jarsigner',
          'RUNNER_TEMP': work.path,
          'FAKE_LOG': '${work.path}/log',
          'FAKE_VERDICT': verdict,
          'PLAY_UPLOAD_KEYSTORE': keystore,
          'PLAY_UPLOAD_KEYSTORE_PASSWORD': password,
          ...extra,
        },
      );
    }

    test('signs with the key from the environment, which reaches no argument and no output', () {
      final result = sign();
      expect(result.exitCode, 0, reason: '${result.stderr}');
      expect(File('${work.path}/signed.aab').readAsStringSync(), 'bundle');
      final seen = '${File('${work.path}/log').readAsStringSync()}${result.stdout}${result.stderr}';
      expect(seen, contains('-storepass:env PLAY_UPLOAD_KEYSTORE_PASSWORD'));
      expect(seen, isNot(contains(password)));
      expect(seen, isNot(contains(keystore)));
      expect(work.listSync().where((e) => e.path.contains('${Platform.pathSeparator}sign.')), isEmpty, reason: 'the key stays on disk');
    }, skip: _noShell);

    test('fails when the bundle does not verify, or a secret is missing', () {
      expect(sign(verdict: 'jar is unsigned.').exitCode, isNot(0));
      expect(sign(extra: {'PLAY_UPLOAD_KEYSTORE': ''}).exitCode, isNot(0));
    }, skip: _noShell);
  });

  group('ios_sign.py', () {
    const team = 'ABCDE12345';
    const bundles = {
      '': ('com.arsslensoft.kemlock', 'Runner'),
      'PlugIns/AutoFill.appex': ('com.arsslensoft.kemlock.autofill', 'AutoFill'),
      'PlugIns/CallVerifyWidget.appex': ('com.arsslensoft.kemlock.callverify', 'CallVerifyWidget'),
      'PlugIns/Share.appex': ('com.arsslensoft.kemlock.share', 'Share'),
    };
    late String app;

    /// An archive as `xcodebuild archive CODE_SIGNING_ALLOWED=NO` leaves it: the groups have no prefix.
    void archive() {
      app = '${work.path}/Klavidor.xcarchive/Products/Applications/Runner.app';
      Directory('$app/Frameworks/App.framework').createSync(recursive: true);
      File('${work.path}/Klavidor.xcarchive/Info.plist').writeAsStringSync(_plist({'Name': 'Runner'}));
      for (final MapEntry(key: path, value: (id, _)) in bundles.entries) {
        final folder = path.isEmpty ? app : '$app/$path';
        Directory(folder).createSync(recursive: true);
        File('$folder/Info.plist').writeAsStringSync(
          _plist({'CFBundleIdentifier': id, 'CFBundleVersion': '10011', 'KemlockKeychainGroup': 'com.arsslensoft.kemlock.shared'}),
        );
      }
      // codesign: keeps the entitlements it was given beside the bundle, and prints them back
      _tool('${work.path}/codesign', r'''
bundle="${!#}"
if [ "$1" = -d ]; then cat "$bundle/fake-entitlements.plist"; exit; fi
echo "${bundle##*/}" >> "$FAKE_LOG"
while [ $# -gt 0 ]; do [ "$1" != --entitlements ] || cp "$2" "$bundle/fake-entitlements.plist"; shift; done
''');
    }

    ProcessResult script(String command, List<String> arguments) => Process.runSync(
      'python3',
      ['-I', 'tool/release/ios_sign.py', command, ...arguments, '--ios', 'ios', '--team', team, '--prefix', '$team.'],
      environment: {'PATH': '${work.path}:${Platform.environment['PATH']}', 'FAKE_LOG': '${work.path}/log'},
    );

    ProcessResult prepare() => script('prepare', ['--archive', '${work.path}/Klavidor.xcarchive', '--build-number', '10011']);

    /// What export adds to each bundle's entitlements, then the package.
    ProcessResult checkExport({String buildNumber = '10011'}) {
      const export = r'''
import plistlib, sys
for path, bundle_id in zip(sys.argv[1::2], sys.argv[2::2]):
    with open(path, "rb") as file:
        entitlements = plistlib.load(file)
    entitlements["application-identifier"] = "ABCDE12345." + bundle_id
    with open(path, "wb") as file:
        plistlib.dump(entitlements, file)
''';
      final added = Process.runSync('python3', [
        '-I',
        '-c',
        export,
        for (final MapEntry(key: path, value: (id, _)) in bundles.entries) ...['$app/$path/fake-entitlements.plist', id],
      ]);
      expect(added.exitCode, 0, reason: '${added.stderr}');
      Directory('${work.path}/Payload').createSync();
      Directory(app).renameSync('${work.path}/Payload/Runner.app');
      final zipped = Process.runSync('python3', ['-I', '-m', 'zipfile', '-c', 'app.ipa', 'Payload'], workingDirectory: work.path);
      expect(zipped.exitCode, 0, reason: '${zipped.stderr}');
      return script('check', ['--ipa', '${work.path}/app.ipa', '--build-number', buildNumber]);
    }

    test('gives the archive the entitlements and Keychain groups, inside out, and accepts the export', () {
      archive();
      final prepared = prepare();
      expect(prepared.exitCode, 0, reason: '${prepared.stderr}');
      expect(File('${work.path}/log').readAsLinesSync(), [
        'App.framework',
        'AutoFill.appex',
        'CallVerifyWidget.appex',
        'Share.appex',
        'Runner.app',
      ]);
      final runner = File('$app/fake-entitlements.plist').readAsStringSync();
      expect(runner, contains('<string>$team.com.arsslensoft.kemlock</string>'));
      expect(runner, contains('<string>$team.com.arsslensoft.kemlock.shared</string>'));
      expect(runner, contains('<string>production</string>'));
      expect(runner, contains('com.apple.developer.authentication-services.autofill-credential-provider'));
      expect(File('$app/Info.plist').readAsStringSync(), contains('<string>$team.com.arsslensoft.kemlock.shared</string>'));
      final checked = checkExport();
      expect(checked.exitCode, 0, reason: '${checked.stderr}');
    }, skip: _noPython);

    test('refuses an export that lost an entitlement', () {
      archive();
      expect(prepare().exitCode, 0);
      File('$app/PlugIns/AutoFill.appex/fake-entitlements.plist').writeAsStringSync(_plist({}));
      final checked = checkExport();
      expect(checked.exitCode, isNot(0));
      expect(checked.stderr, contains('keychain-access-groups'));
    }, skip: _noPython);

    test('warns of the smartcard entitlement, which export leaves out, and refuses another value for it', () {
      const smartcard = 'com.apple.security.smartcard';
      final asked = RegExp('<key>$smartcard</key>\\s*<true/>');
      for (final (change, accepted) in [('', true), ('<key>$smartcard</key><false/>', false)]) {
        archive();
        expect(prepare().exitCode, 0);
        final signed = File('$app/fake-entitlements.plist');
        expect(signed.readAsStringSync(), contains(asked));
        signed.writeAsStringSync(signed.readAsStringSync().replaceFirst(asked, change));
        final checked = checkExport();
        expect(checked.exitCode == 0, accepted, reason: '${checked.stderr}');
        expect(accepted ? checked.stdout : checked.stderr, contains(smartcard));
        Directory('${work.path}/Payload').deleteSync(recursive: true);
        Directory('${work.path}/Klavidor.xcarchive').deleteSync(recursive: true);
      }
    }, skip: _noPython);

    test('refuses an extension the project does not have, and another build number', () {
      archive();
      expect(script('prepare', ['--archive', '${work.path}/Klavidor.xcarchive', '--build-number', '10012']).exitCode, isNot(0));
      Directory('$app/PlugIns/Other.appex').createSync();
      expect(prepare().exitCode, isNot(0));
      expect(File('${work.path}/log').existsSync(), isFalse, reason: 'nothing is signed');
    }, skip: _noPython);
  });
}
