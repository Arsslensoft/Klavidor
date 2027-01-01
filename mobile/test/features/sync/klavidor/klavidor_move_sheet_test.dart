// The move's screens: what moves and what stays before anything is written, the progress by step over a fake runner,
// the result, and that closing the sheet never stops the move.
import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/bytes.dart';
import 'package:klavidor/features/sync/klavidor/km_models.dart';
import 'package:klavidor/features/sync/klavidor/km_move.dart';
import 'package:klavidor/features/sync/klavidor/km_move_record.dart';
import 'package:klavidor/features/sync/klavidor/km_move_server.dart';
import 'package:klavidor/features/sync/klavidor_host_factory.dart';
import 'package:klavidor/features/sync/klavidor_move.dart';
import 'package:klavidor/features/sync/klavidor_move_sheet.dart';
import 'package:klavidor/features/sync/sync.dart';
import 'package:klavidor/features/sync/sync_merge.dart';
import 'package:klavidor/features/sync/vaultwarden/vw_access.dart' show keyVaultwardenSession;
import 'package:klavidor/features/sync/vaultwarden/vw_api.dart';
import 'package:klavidor/features/sync/vaultwarden/vw_models.dart';
import 'package:klavidor/features/sync/webdav.dart';
import 'package:klavidor/models/otp_account.dart';
import 'package:klavidor/models/secure_note.dart';

import '../../../helpers/test_app.dart';
import '../../export/transfer_harness.dart' show tapOn;
import '../sync_screen_kit.dart';

const _klavidor = KlavidorTarget(
  accountId: '00000000-0000-4000-8000-000000000001',
  email: 'me@example.com',
  servers: [KlavidorServer(url: 'https://kem.example.com:8443')],
  deviceId: '00000000-0000-4000-8000-0000000000d1',
);

VaultwardenTarget _home(VaultwardenMode mode) =>
    VaultwardenTarget(server: 'https://vault.example.com', email: 'me@example.com', home: 'home-1', mode: mode);

/// The vault of the tests: two codes and a note with one file.
Lists _vault() => Lists(
  accounts: [
    const OtpAccount(id: 'a1', issuer: 'Orbit', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1),
    const OtpAccount(id: 'a2', issuer: 'Delta', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1),
  ],
  notes: [
    SecureNote(
      id: 'n1',
      title: 'Passport',
      addedAt: 1,
      attachments: [NoteAttachment(id: 'f1', name: 'scan.txt', size: 13, key: b64(Uint8List(32)), addedAt: 1)],
    ),
  ],
);

/// A vault with [settings] and the move's sheet open. [run] stands for the move.
Future<SyncSheetKit> _open(WidgetTester tester, SyncSettings settings, {KmMoveRun? run}) async {
  final kit = SyncSheetKit();
  await kit.pump(
    tester,
    (context) => showKlavidorMoveSheet(context, _klavidor),
    overrides: [
      klavidorMoveRunProvider.overrideWithValue(run ?? (target, {onProgress, choice}) => throw StateError('the move must not run')),
    ],
  );
  await kit.vault.applySynced(_vault());
  await kit.save(settings);
  await kit.open(tester);
  return kit;
}

KmMoveStore _store(SyncSheetKit kit) => KmMoveStore(VaultKmValues(kit.vaultStore, kit.session));

void main() {
  testWidgets('says what moves by kind and that Vaultwarden is only read, and Not now writes nothing', (tester) async {
    final kit = await _open(tester, SyncSettings(vaultwarden: _home(VaultwardenMode.sealed)));

    expect(find.text(t('klavidor.move.kind.otp', {'n': 'other', 'count': 2})), findsOneWidget);
    expect(find.text(t('klavidor.move.kind.note', {'n': 'one', 'count': 1})), findsOneWidget);
    expect(find.text(t('klavidor.move.files', {'n': 'one', 'count': 1})), findsOneWidget);
    expect(find.text(t('klavidor.move.fate.vaultwarden')), findsOneWidget);

    await tapOn(tester, buttonWithText(t('klavidor.move.later')));

    expect(find.text(t('klavidor.move.title')), findsNothing);
    expect(await _store(kit).load(), isNull, reason: 'no record was written');
    expect(kit.settings!.klavidor, isNull);
    expect(kit.settings!.vaultwarden, isNotNull);
  });

  testWidgets('says a WebDAV file stays exactly as it is', (tester) async {
    final personal = SyncTarget(
      dav: const DavAccount(url: folder, username: 'me', password: 'app-pw'),
      file: syncFile,
      key: 'a2V5',
    );
    await _open(tester, SyncSettings(personal: personal));

    expect(find.text(t('klavidor.move.fate.webdav')), findsOneWidget);
  });

  testWidgets('shows the step with its counts, goes on when the sheet closes, and ends with the result', (tester) async {
    final gate = Completer<void>();
    late SyncSheetKit kit;
    Future<KmMoveOutcome> run(KlavidorTarget target, {void Function(KmMoveStep, int, int)? onProgress, Object? choice}) async {
      onProgress?.call(KmMoveStep.copy, 1, 3);
      await gate.future;
      final record = (await _store(kit).load())!;
      final done = record.copyWith(
        step: KmMoveStep.done,
        finishedAt: testNow.millisecondsSinceEpoch,
        result: {
          'moved': {'otp': 2, 'note': 1},
          'files': 1,
          'oldStore': 'homeLeft',
        },
      );
      await _store(kit).save(done);
      return KmMoveOutcome(record: done);
    }

    kit = await _open(tester, SyncSettings(vaultwarden: _home(VaultwardenMode.sealed)), run: run);

    // The run waits on the gate with its progress bar moving, so frames are pumped one at a time rather than settled
    final start = buttonWithText(t('klavidor.move.start'));
    await tester.ensureVisible(start);
    await tester.pump();
    await tester.tap(start);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.text(t('klavidor.move.progress.title')), findsOneWidget);
    expect(find.text(t('klavidor.move.step.copy')), findsOneWidget);
    expect(find.text(t('klavidor.move.step.count', {'done': 1, 'total': 3})), findsOneWidget);
    expect(kit.settings!.klavidor, isNotNull, reason: 'confirming saved the Klavidor target, after the record');
    expect(kit.container.read(klavidorMoveProvider).pausesSync, isTrue);

    // Closing the sheet leaves the move running, still with a moving progress bar, so again no settling
    final close = buttonWithText(t('export.close'));
    await tester.ensureVisible(close);
    await tester.pump();
    await tester.tap(close);
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(find.text(t('klavidor.move.progress.title')), findsNothing);
    expect(kit.container.read(klavidorMoveProvider).running, isTrue);

    gate.complete();
    await tester.pump(const Duration(seconds: 10));
    await tester.pumpAndSettle();

    final state = kit.container.read(klavidorMoveProvider);
    expect(state.running, isFalse);
    expect(state.record!.isDone, isTrue);
    expect(state.pausesSync, isFalse);
  });

  testWidgets('the result lists what moved and what happened to the old store', (tester) async {
    late SyncSheetKit kit;
    Future<KmMoveOutcome> run(KlavidorTarget target, {void Function(KmMoveStep, int, int)? onProgress, Object? choice}) async {
      final record = (await _store(kit).load())!;
      final done = record.copyWith(
        step: KmMoveStep.done,
        finishedAt: testNow.millisecondsSinceEpoch,
        result: {
          'moved': {'otp': 2, 'note': 1},
          'files': 1,
          'oldStore': 'homeLeft',
        },
      );
      await _store(kit).save(done);
      return KmMoveOutcome(record: done);
    }

    kit = await _open(tester, SyncSettings(vaultwarden: _home(VaultwardenMode.sealed)), run: run);

    await tapOn(tester, buttonWithText(t('klavidor.move.start')));
    await tester.pump(const Duration(seconds: 10));
    await tester.pumpAndSettle();

    expect(find.text(t('klavidor.move.result.title')), findsOneWidget);
    final moved = [
      t('klavidor.move.kind.otp', {'n': 'other', 'count': 2}),
      t('klavidor.move.kind.note', {'n': 'one', 'count': 1}),
      t('klavidor.move.files', {'n': 'one', 'count': 1}),
    ].join(', ');
    expect(find.text(t('klavidor.move.result.moved', {'list': moved})), findsOneWidget);
    expect(find.text(t('klavidor.move.result.homeLeft')), findsOneWidget);
    expect(kit.settings!.vaultwarden, isNotNull, reason: 'the run, not the sheet, drops the home once it is left');
  });

  testWidgets('a result of an older build, with an old store word this build no longer says, shows no old-store line', (tester) async {
    late SyncSheetKit kit;
    Future<KmMoveOutcome> run(KlavidorTarget target, {void Function(KmMoveStep, int, int)? onProgress, Object? choice}) async {
      final record = (await _store(kit).load())!;
      final done = record.copyWith(
        step: KmMoveStep.done,
        finishedAt: testNow.millisecondsSinceEpoch,
        result: {
          'moved': {'otp': 2},
          'oldStore': 'closed',
        },
      );
      await _store(kit).save(done);
      return KmMoveOutcome(record: done);
    }

    kit = await _open(tester, SyncSettings(vaultwarden: _home(VaultwardenMode.sealed)), run: run);

    await tapOn(tester, buttonWithText(t('klavidor.move.start')));
    await tester.pump(const Duration(seconds: 10));
    await tester.pumpAndSettle();

    expect(tester.takeException(), isNull);
    expect(find.text(t('klavidor.move.result.title')), findsOneWidget);
    expect(find.text(t('klavidor.move.result.homeLeft')), findsNothing);
  });

  testWidgets('a finished move that left its Vaultwarden home in the settings drops it, its scope and its session', (tester) async {
    final kit = SyncSheetKit();
    await kit.pump(tester, (context) async {});
    final record = KmMoveRecord(
      source: vaultwardenSource,
      server: 'https://vault.example.com',
      startedAt: 1,
      step: KmMoveStep.done,
      finishedAt: 2,
    );
    await KmMoveStore(VaultKmValues(kit.vaultStore, kit.session)).save(record);
    await kit.save(SyncSettings(vaultwarden: _home(VaultwardenMode.sealed), klavidor: _klavidor));
    await kit.sync.saveScopeStates({
      vaultwardenScope: const ScopeState(known: ['a1']),
    }, kit.session);
    await kit.vaultStore.saveEncryptedValue(keyVaultwardenSession, {'userId': 'u'}, kit.session);

    final move = kit.container.read(klavidorMoveProvider.notifier);
    // The move reads its record on a timer, and saves on others: they run only while the test's clock moves
    var resumed = false;
    unawaited(move.resume().then((_) => resumed = true));
    for (var i = 0; i < 50 && !resumed; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    expect(resumed, isTrue);
    await tester.pumpAndSettle();

    expect(kit.settings!.vaultwarden, isNull);
    expect(kit.settings!.klavidor, isNotNull);
    expect((await kit.sync.loadScopeStates(kit.session)).containsKey(vaultwardenScope), isFalse);
    expect(await kit.vaultStore.loadEncryptedValue(keyVaultwardenSession, kit.session), isNull);
  });

  testWidgets('a move that stopped says why, and Try again resumes it', (tester) async {
    var attempts = 0;
    late SyncSheetKit kit;
    Future<KmMoveOutcome> run(KlavidorTarget target, {void Function(KmMoveStep, int, int)? onProgress, Object? choice}) async {
      attempts++;
      if (attempts == 1) {
        throw const KmMoveError(KmMoveIssue.fileMissing, detail: 'Passport');
      }
      final record = (await _store(kit).load())!;
      final done = record.copyWith(
        step: KmMoveStep.done,
        finishedAt: testNow.millisecondsSinceEpoch,
        result: {
          'moved': {'otp': 2},
          'oldStore': 'homeLeft',
        },
      );
      await _store(kit).save(done);
      return KmMoveOutcome(record: done);
    }

    kit = await _open(tester, SyncSettings(vaultwarden: _home(VaultwardenMode.plain)), run: run);

    await tapOn(tester, buttonWithText(t('klavidor.move.start')));
    await tester.pump(const Duration(seconds: 10));
    await tester.pumpAndSettle();

    expect(find.text(t('klavidor.move.problem.fileMissing', {'note': ' (Passport)'})), findsOneWidget);
    expect(kit.container.read(klavidorMoveProvider).unfinished, isTrue, reason: 'the vault’s own sync stays held');

    await tapOn(tester, buttonWithText(t('klavidor.move.retry')));
    await tester.pump(const Duration(seconds: 10));
    await tester.pumpAndSettle();

    expect(attempts, 2);
    expect(find.text(t('klavidor.move.result.homeLeft')), findsOneWidget);
    expect(kit.container.read(klavidorMoveProvider).unfinished, isFalse);
  });

  testWidgets('a Vaultwarden session that ended says so, and offers to sign in again', (tester) async {
    Future<KmMoveOutcome> run(KlavidorTarget target, {void Function(KmMoveStep, int, int)? onProgress, Object? choice}) async =>
        throw const VwError(VwProblem.signedOut);

    await _open(tester, SyncSettings(vaultwarden: _home(VaultwardenMode.sealed)), run: run);

    await tapOn(tester, buttonWithText(t('klavidor.move.start')));
    await tester.pump(const Duration(seconds: 10));
    await tester.pumpAndSettle();

    expect(find.text(t('sync.problem.signedOut')), findsOneWidget);
    await tapOn(tester, buttonWithText(t('klavidor.move.vw.signInAgain')));

    expect(find.text(t('klavidor.move.vw.title')), findsOneWidget);
    expect(find.text(t('klavidor.move.vw.password')), findsOneWidget);
  });
}
