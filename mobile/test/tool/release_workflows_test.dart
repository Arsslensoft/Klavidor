import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// What the repository's workflows and release files must hold to (the tests run from mobile/).
String _repo(String path) => File('../$path').readAsStringSync().replaceAll('\r\n', '\n');

/// The lines of [yaml] that are not comments.
String _code(String yaml) => yaml.split('\n').where((line) => !line.trimLeft().startsWith('#')).join('\n');

/// The steps of a workflow or composite action, each from its `- ` line to the next.
List<String> _steps(String yaml) => _code(yaml).split(RegExp(r'^(?= +- (?:name|uses|id):)', multiLine: true));

/// The jobs of a workflow by their keys.
Map<String, String> _jobs(String yaml) {
  final jobs = _code(yaml).split(RegExp(r'^jobs:\n', multiLine: true)).last;
  return {
    for (final job in jobs.split(RegExp(r'^(?=  [a-z0-9-]+:\n)', multiLine: true)))
      if (job.trim().isNotEmpty) job.trimLeft().split(':').first: job,
  };
}

/// The first word of each command in the `run:` blocks of [yaml]: what a runner starts.
List<String> _commands(String yaml) {
  final commands = <String>[];
  var block = -1;
  for (final line in _code(yaml).split('\n')) {
    final indent = line.length - line.trimLeft().length;
    final run = RegExp(r'^ *(?:- )?run: *(.*)$').firstMatch(line);
    var script = '';
    if (run != null) {
      final value = run.group(1)!;
      block = value.startsWith('|') || value.startsWith('>') ? line.indexOf('run:') : -1;
      if (block < 0) script = value;
    } else if (block >= 0 && (line.trim().isEmpty || indent > block)) {
      script = line;
    } else {
      block = -1;
    }
    for (final command in script.split(RegExp(r'&&|\|\||;|\||\$\('))) {
      final words = command.trim().split(RegExp(r'\s+'));
      final first = words.skipWhile((word) => RegExp(r'^(if|then|else|!|sudo|exec|time|env|\w+=.*)$').hasMatch(word));
      if (first.isNotEmpty) commands.add(first.first.replaceAll('"', '').replaceFirst(RegExp(r'^\./'), ''));
    }
  }
  return commands;
}

/// The scripts of the steps of [yaml] called [name], as a runner gets them.
List<String> _scripts(String yaml, String name) => [
  for (final step in _steps(yaml).where((step) => step.contains('- name: $name\n'))) _block(step),
];

String _block(String step) {
  final lines = step.split('\n');
  final start = lines.indexWhere((line) => line.trim() == 'run: |');
  final indent = lines[start].indexOf('run:') + 2;
  return [
    for (final line in lines.skip(start + 1).takeWhile((line) => line.trim().isEmpty || line.startsWith(' ' * indent)))
      line.length > indent ? line.substring(indent) : '',
  ].join('\n').trimRight();
}

void main() {
  group('the free build', () {
    test('builds its tag only when the tag is on the commit of the run', () {
      final release = _repo('.github/workflows/release.yml');
      final build = _jobs(release)['build']!;
      expect(build.indexOf("The tag is on this run's commit"), lessThan(build.indexOf('name: Build the tag')));
      final script = _scripts(release, "The tag is on this run's commit").single;
      final repo = Directory.systemTemp.createTempSync('tag_commit');
      addTearDown(() => repo.deleteSync(recursive: true));
      String git(List<String> arguments) {
        final result = Process.runSync('git', [
          for (final setting in ['user.name=t', 'user.email=t@example.com', 'commit.gpgsign=false', 'tag.gpgsign=false']) ...[
            '-c',
            setting,
          ],
          ...arguments,
        ], workingDirectory: repo.path);
        expect(result.exitCode, 0, reason: 'git ${arguments.join(' ')}: ${result.stderr}');
        return (result.stdout as String).trim();
      }

      int check(String tag, String commit) => Process.runSync(
        'bash',
        ['-e', '-c', script],
        workingDirectory: repo.path,
        environment: {'GITHUB_REF_NAME': tag, 'GITHUB_SHA': commit},
      ).exitCode;

      git(['init', '-q']);
      git(['commit', '-q', '--allow-empty', '-m', 'one']);
      final first = git(['rev-parse', 'HEAD']);
      git(['commit', '-q', '--allow-empty', '-m', 'two']);
      git(['tag', '-a', 'v1.0.0', '-m', 'one']);
      expect(check('v1.0.0', git(['rev-parse', 'HEAD'])), 0);
      expect(check('v1.0.0', first), isNot(0));
      expect(check('v2.0.0', first), isNot(0));
    }, testOn: '!windows');

    test('attests the APKs that compared equal, and drafts exactly those', () {
      final jobs = _jobs(_repo('.github/workflows/release.yml'));
      final compare = jobs['compare']!;
      expect(compare, contains('id-token: write'));
      expect(compare, contains('attestations: write'));
      expect(compare, contains('actions/attest-build-provenance@'));
      expect(compare, contains('files/*.apk'));
      expect(compare, contains('name: release-apks'));
      expect(jobs['draft'], contains('name: release-apks'));
      expect(jobs['draft'], isNot(contains('apks-first')));
    });

    test('adds the APKs to a draft only, and says what to do with a published release', () {
      final script = _scripts(_repo('.github/workflows/release.yml'), 'Draft the release').single;
      final work = Directory.systemTemp.createTempSync('draft');
      addTearDown(() => work.deleteSync(recursive: true));
      // gh, listing a release of the tag in the state asked for, and recording what else it is asked
      File('${work.path}/gh').writeAsStringSync(r'''
#!/usr/bin/env bash
case "$1 $2" in
  "release list") [ -z "$STATE" ] || echo "$STATE" ;;
  *) echo "$2" >>"$ASKED" ;;
esac
''');
      expect(Process.runSync('chmod', ['+x', '${work.path}/gh']).exitCode, 0);
      (ProcessResult, String) draft(String state) {
        final asked = File('${work.path}/asked')..writeAsStringSync('');
        final result = Process.runSync(
          'bash',
          ['-e', '-c', script],
          workingDirectory: work.path,
          environment: {
            'PATH': '${work.path}:${Platform.environment['PATH']}',
            'STATE': state,
            'ASKED': asked.path,
            'REPO': 'owner/app',
            'GITHUB_REF': 'refs/tags/v1.0.0',
            'GITHUB_REF_NAME': 'v1.0.0',
          },
        );
        return (result, asked.readAsStringSync().trim());
      }

      expect(draft('true').$2, 'upload');
      expect(draft('').$2, 'create');
      final (published, asked) = draft('false');
      expect(published.exitCode, isNot(0));
      expect(asked, isEmpty);
      expect(published.stdout, contains('gh release edit v1.0.0 --repo owner/app --draft=true'));
    }, testOn: '!windows');

    test('opens differing APKs only in a job with no permission', () {
      final jobs = _jobs(_repo('.github/workflows/release.yml'));
      expect(jobs['compare'], isNot(contains('diffoscope')));
      expect(jobs['differences'], contains('permissions: {}'));
      expect(jobs['differences'], contains("needs.compare.result == 'failure'"));
      expect(jobs['differences'], contains('diffoscope --text'));
    });

    test('takes no file that does not match its own build\'s sums', () {
      final script = _scripts(_repo('.github/workflows/release.yml'), 'Compare the two builds').single;
      final work = Directory.systemTemp.createTempSync('compare');
      addTearDown(() => work.deleteSync(recursive: true));
      ProcessResult compare(String first) {
        final run = Directory('${work.path}/run')..createSync();
        for (final (build, content) in [('first', first), ('second', 'built')]) {
          Directory('${run.path}/builds/apks-$build').createSync(recursive: true);
          File('${run.path}/builds/apks-$build/klavidor-1.0.0-x86_64-unsigned.apk').writeAsStringSync(content);
          final sum = Process.runSync('bash', ['-c', 'printf built | sha256sum | cut -d" " -f1']).stdout.toString().trim();
          File('${run.path}/builds/apks-$build/SHA256SUMS').writeAsStringSync('$sum  klavidor-1.0.0-x86_64-unsigned.apk\n');
        }
        return Process.runSync('bash', ['-e', '-c', script], workingDirectory: run.path);
      }

      final same = compare('built');
      expect(same.exitCode, 0, reason: '${same.stderr}');
      expect(File('${work.path}/run/files/klavidor-1.0.0-x86_64-unsigned.apk').readAsStringSync(), 'built');
      Directory('${work.path}/run').deleteSync(recursive: true);
      expect(compare('changed').exitCode, isNot(0));
      expect(Directory('${work.path}/run/files').existsSync(), isFalse);
    }, testOn: 'linux');
  });

  test('only a commit of main is built and signed, checked before any file of the repository runs', () {
    final store = _jobs(_repo('.github/workflows/store.yml'));
    final jobs = {...store, 'release build': _jobs(_repo('.github/workflows/release.yml'))['build']!};
    for (final MapEntry(key: name, value: job) in jobs.entries) {
      final steps = _steps(job);
      expect(steps[1], contains('actions/checkout@'), reason: name);
      expect(steps[1], contains('fetch-depth: 0'), reason: name);
      expect(steps[2], contains('- name: The commit is on main'), reason: name);
    }
  });

  test('and the check refuses a commit that is not on main, or a checkout without main', () {
    final scripts = {
      for (final workflow in ['store.yml', 'release.yml']) ..._scripts(_repo('.github/workflows/$workflow'), 'The commit is on main'),
    };
    expect(scripts, hasLength(1), reason: 'the same check everywhere');
    final repo = Directory.systemTemp.createTempSync('on_main');
    addTearDown(() => repo.deleteSync(recursive: true));
    String git(List<String> arguments) {
      final result = Process.runSync('git', [
        for (final setting in ['user.name=t', 'user.email=t@example.com', 'commit.gpgsign=false']) ...['-c', setting],
        ...arguments,
      ], workingDirectory: repo.path);
      expect(result.exitCode, 0, reason: 'git ${arguments.join(' ')}: ${result.stderr}');
      return (result.stdout as String).trim();
    }

    int check() => Process.runSync('bash', ['-e', '-c', scripts.single], workingDirectory: repo.path).exitCode;

    git(['init', '-q']);
    git(['commit', '-q', '--allow-empty', '-m', 'one']);
    final first = git(['rev-parse', 'HEAD']);
    expect(check(), isNot(0));
    git(['commit', '-q', '--allow-empty', '-m', 'two']);
    git(['update-ref', 'refs/remotes/origin/main', 'HEAD']);
    expect(check(), 0);
    git(['checkout', '-q', first]);
    expect(check(), 0);
    git(['commit', '-q', '--allow-empty', '-m', 'aside']);
    expect(check(), isNot(0));
  }, testOn: '!windows');

  test('every script a workflow runs by its path is executable in the repository', () {
    final listed = Process.runSync('git', ['ls-files', '-s'], workingDirectory: '..');
    expect(listed.exitCode, 0, reason: '${listed.stderr}');
    // "<mode> <hash> <stage>\t<path>"
    final modes = {for (final line in const LineSplitter().convert(listed.stdout as String)) line.split('\t').last: line.split(' ').first};
    final files = [
      for (final folder in ['../.github/workflows', '../.github/actions'])
        ...Directory(folder).listSync(recursive: true).whereType<File>().where((file) => file.path.endsWith('.yml')),
    ];
    final run = <String>{};
    for (final file in files) {
      for (final command in _commands(file.readAsStringSync().replaceAll('\r\n', '\n'))) {
        // A step's working directory is the repository's root or mobile/
        for (final path in [command, 'mobile/$command']) {
          // Scripts only: a list in a run block can start a line with any file's name
          if (modes.containsKey(path) && RegExp(r'\.(sh|py|mjs)$').hasMatch(path)) run.add(path);
        }
      }
    }
    expect(run, contains('tool/ci/check_release_version.sh'));
    expect(run, contains('mobile/tool/release/sign_bundle.sh'));
    expect({for (final path in run) path: modes[path]}..removeWhere((_, mode) => mode == '100755'), isEmpty);
  });

  test('the Flutter SDK is cloned in every job, never restored, and taken only at the pinned commit', () {
    final action = _repo('.github/actions/setup-flutter/action.yml');
    for (final step in _steps(action).where((step) => step.contains('actions/cache@'))) {
      expect(step, contains('path: ~/.pub-cache'));
    }
    final step = _steps(action).singleWhere((step) => step.contains('FLUTTER_COMMIT:'));
    final work = Directory.systemTemp.createTempSync('flutter_sdk');
    addTearDown(() => work.deleteSync(recursive: true));
    // git, cloning an SDK with a `flutter` that does nothing, at the commit AT names
    File('${work.path}/git').writeAsStringSync(r'''
#!/usr/bin/env bash
case "$*" in
  clone*)
    sdk="${!#}"
    mkdir -p "$sdk/bin"
    printf '#!/usr/bin/env bash\nexit 0\n' >"$sdk/bin/flutter"
    chmod +x "$sdk/bin/flutter"
    ;;
  *rev-parse*) echo "$AT" ;;
esac
''');
    expect(Process.runSync('chmod', ['+x', '${work.path}/git']).exitCode, 0);
    final left = File('${work.path}/sdk/bin/cache/dart')..createSync(recursive: true);
    int run(String at) => Process.runSync(
      'bash',
      ['-e', '-c', _block(step)],
      environment: {
        'PATH': '${work.path}:${Platform.environment['PATH']}',
        'SDK': '${work.path}/sdk',
        'AT': at,
        'FLUTTER_COMMIT': 'a' * 40,
        'GITHUB_PATH': '/dev/null',
      },
    ).exitCode;

    expect(run('a' * 40), 0);
    expect(left.existsSync(), isFalse, reason: 'nothing that was there before is kept');
    expect(run('b' * 40), isNot(0));
  }, testOn: '!windows');

  group('the jobs that sign the store builds', () {
    final store = _repo('.github/workflows/store.yml');

    test('are apart from the jobs that build: those have no environment and no secret', () {
      final jobs = _jobs(store);
      expect(jobs.keys, ['android-build', 'android', 'ios-build', 'ios']);
      for (final build in ['android-build', 'ios-build']) {
        expect(jobs[build], isNot(contains('environment:')), reason: build);
        expect(jobs[build], isNot(contains('secrets.')), reason: build);
      }
      for (final sign in ['android', 'ios']) {
        expect(jobs[sign], contains('environment: store'), reason: sign);
        expect(jobs[sign], contains('needs: $sign-build'), reason: sign);
        expect(jobs[sign], contains('sum -'), reason: '$sign checks what it was handed');
        expect(jobs[sign], contains('sparse-checkout:'), reason: sign);
        // Nothing is installed or built beside the keys
        final run = RegExp(r'\b(flutter|dart|pod|gradle|gradlew|npm|npx|pip3?|brew|gem|apt-get|setup-flutter|setup-java|setup-node)\b');
        expect(run.firstMatch(jobs[sign]!)?.group(0), isNull, reason: sign);
        expect(jobs[sign], isNot(contains('xcodebuild archive')), reason: sign);
      }
    });

    test('restore no cache of their own', () {
      expect(_code(store), isNot(contains('actions/cache')));
    });

    test('set up Flutter without its caches', () {
      final setups = _steps(store).where((step) => step.contains('uses: ./.github/actions/setup-flutter')).toList();
      expect(setups, hasLength(2));
      for (final step in setups) {
        expect(step, contains('cache: "false"'));
      }
    });

    test('and the action has no cache step that ignores that', () {
      final caches = _steps(_repo('.github/actions/setup-flutter/action.yml')).where((step) => step.contains('actions/cache@')).toList();
      expect(caches, isNotEmpty);
      for (final step in caches) {
        expect(step, contains("if: inputs.cache == 'true'"));
      }
    });
  });

  test('CI makes the release builds, and a failed iOS job fails the gate unless turned off', () {
    final ci = _code(_repo('.github/workflows/ci.yml'));
    expect(ci, contains('flutter build appbundle --release'));
    expect(ci, contains('flutter build apk --release --split-per-abi'));
    expect(ci, contains('xcodebuild archive'));
    expect(ci, contains(r'[ "$REQUIRE_IOS" = false ]'));
  });

  test('the settings script keeps the review rules the auto-merge workflows count on', () {
    final script = _repo('tool/github/apply_settings.sh');
    for (final rule in ['dismiss_stale_reviews_on_push', 'require_code_owner_review', 'require_last_push_approval']) {
      expect(script, contains('"$rule": true'), reason: rule);
    }
  });

  test('only an administrator makes a release tag, and the store environment asks a reviewer', () {
    final script = _repo('tool/github/apply_settings.sh');
    final tags = script.split('tag_rules=').last.split('JSON\n').elementAt(1);
    expect(tags, contains('{ "type": "creation" }'));
    expect(script, contains(r'api PUT "repos/$repo/environments/store"'));
    expect(script, contains(r'"reviewers": $reviewers'));
  });

  test('the settings script names the other refs a store environment already lets in', () {
    final work = Directory.systemTemp.createTempSync('apply_settings');
    addTearDown(() => work.deleteSync(recursive: true));
    // gh, answering what the store environment's part asks and nothing else
    File('${work.path}/gh').writeAsStringSync(r'''
#!/usr/bin/env bash
case "$*" in
  *--input*) cat >/dev/null ;;
  *environments/store/deployment-branch-policies*--jq*) printf 'branch main\nbranch release/*\ntag v*\n' ;;
  *environments/store*--jq*) echo '[{"type":"User","id":1}]' ;;
esac
''');
    expect(Process.runSync('chmod', ['+x', '${work.path}/gh']).exitCode, 0);
    final result = Process.runSync(
      'bash',
      ['../tool/github/apply_settings.sh', '--yes'],
      environment: {'PATH': '${work.path}:${Platform.environment['PATH']}'},
    );
    expect(result.stderr, contains('can also be used by branch release/*'));
    expect(result.stderr, isNot(contains('by branch main')));
    expect(result.stderr, isNot(contains('by tag v*')));
  }, testOn: '!windows');

  test('a merged release pull request drafts its release, and no other is opened until its tag is pushed', () {
    expect(_repo('release-please-config.json'), contains('"force-tag-creation": false'));
    expect(_repo('release-please-config.json'), contains('"draft": true'));
    final workflow = _repo('.github/workflows/release-please.yml');
    final actions = _steps(workflow).where((step) => step.contains('googleapis/release-please-action@')).toList();
    expect(actions, hasLength(2));
    expect(actions.first, contains('skip-github-pull-request: true'));
    expect(actions.last, contains('skip-github-release: true'));
    expect(actions.last, contains("if: steps.tag.outputs.present == 'true'"));

    final script = _scripts(workflow, 'Whether the released version has its tag').single;
    final work = Directory.systemTemp.createTempSync('release_tag_present');
    addTearDown(() => work.deleteSync(recursive: true));
    File('${work.path}/gh').writeAsStringSync(r'''
#!/usr/bin/env bash
case "$*" in
  *release-please-manifest.json*) printf '{\n  ".": "1.2.3"\n}\n' ;;
  *matching-refs*) printf '%s\n' $TAGS ;;
  "release view"*) echo abc123 ;;
esac
''');
    expect(Process.runSync('chmod', ['+x', '${work.path}/gh']).exitCode, 0);
    (ProcessResult, String) run(String tags) {
      final output = File('${work.path}/output')..writeAsStringSync('');
      final result = Process.runSync(
        'bash',
        ['-e', '-c', script],
        environment: {
          'PATH': '${work.path}:${Platform.environment['PATH']}',
          'TAGS': tags,
          'REPO': 'owner/app',
          'GITHUB_REF_NAME': 'main',
          'GITHUB_OUTPUT': output.path,
          'GITHUB_STEP_SUMMARY': '${work.path}/summary',
        },
      );
      expect(result.exitCode, 0, reason: '${result.stderr}');
      return (result, output.readAsStringSync());
    }

    expect(run('refs/tags/v1.2.3').$2, contains('present=true'));
    // A longer tag with the same start is not the tag
    final (result, output) = run('refs/tags/v1.2.30');
    expect(output, isNot(contains('present=true')));
    expect(result.stdout, contains('git push origin abc123:refs/tags/v1.2.3'));
  }, testOn: '!windows');

  test('the licence check runs no package fetched unpinned from PyPI', () {
    final licences = _code(_repo('.github/workflows/licences.yml'));
    expect(licences, isNot(matches(RegExp(r'\b(pipx|pip|pip3|uvx)\b'))));
  });
}
