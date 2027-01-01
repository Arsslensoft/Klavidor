// Replacing the vault key (Settings > Sync > Account and security): what the sheet says and does around the engine. The
// replacement itself is the engine's, tested in Klavidor-core (km_rotation_test.dart); here a fake stands in for it.
import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/crypto/account/secret_key.dart';
import 'package:klavidor/features/spaces/fingerprint_check.dart' show fingerprintCheckKey;
import 'package:klavidor/features/sync/account/account_rotation.dart';
import 'package:klavidor/features/sync/account/klavidor_marks.dart';
import 'package:klavidor/features/sync/account/klavidor_replace_note.dart';
import 'package:klavidor/features/sync/account/klavidor_replace_offer.dart';
import 'package:klavidor/features/sync/account/klavidor_secret_keys.dart';
import 'package:klavidor/features/sync/klavidor/km_account.dart';
import 'package:klavidor/features/sync/klavidor/km_account_changes.dart';
import 'package:klavidor/features/sync/klavidor/km_api.dart' show KmConnection;
import 'package:klavidor/features/sync/klavidor/km_host.dart' show KmHost, KmVaultValues;
import 'package:klavidor/features/sync/klavidor/km_models.dart' show KlavidorTarget;
import 'package:klavidor/features/sync/klavidor/km_rotation.dart';
import 'package:klavidor/features/sync/klavidor/km_session.dart' show keyKlavidorAccount;
import 'package:klavidor/features/sync/klavidor/km_trust.dart';
import 'package:klavidor/features/sync/klavidor/km_unreadable.dart';
import 'package:klavidor/features/sync/klavidor_flow.dart';
import 'package:klavidor/features/sync/klavidor_host_factory.dart' show VaultKmValues;
import 'package:klavidor/features/sync/sync_store.dart';
import 'package:klavidor/features/vault/owner_check.dart';
import 'package:klavidor/platform/device_keys.dart';
import 'package:klavidor/vault/vault_registry.dart' show mainVault;
import 'package:material_ui/material_ui.dart';

import '../../../fakes/fake_device_keys.dart';
import '../../../fakes/fake_files.dart';
import '../../../helpers/fingerprint_check.dart';
import '../../../helpers/test_app.dart';
import '../sync_screen_kit.dart';
import 'account_kit.dart';

const _pieces = ['BMCKIT1-AAAA-1111', 'BMCKIT1-BBBB-2222', 'BMCKIT1-CCCC-3333'];
const _fingerprint = '10001 20002 30003 40004 50005 60006 70007 80008 90009 11011 12012 13013';
final _tag = kmTrustTag(mainVault, accountUserId);
final _server = Uri.parse('https://kem.example.com');

KmRotationPlan _plan({
  List<KmRotationContact> contacts = const [],
  List<KmRotationItem> unreadable = const [],
  bool previousKeys = false,
  bool hasPassword = true,
}) => KmRotationPlan(
  previousKeys: previousKeys,
  keyVersion: 1,
  hasPassword: hasPassword,
  secretKeyVersion: hasPassword ? 2 : 1,
  passkeys: hasPassword ? const [] : [(id: 'p1', credentialId: Uint8List(8))],
  items: 3,
  sends: 0,
  hasKit: true,
  spaces: 1,
  canNewSecretKey: hasPassword,
  contacts: contacts,
  unreadable: unreadable,
  blockers: [if (unreadable.isNotEmpty) (issue: KmRotationIssue.unreadableItems, space: null)],
);

final KmRotationPending _unfinished = (fromVersion: 1, toVersion: 2, createdAt: DateTime(2026), unreadable: false, otherAccount: false);

class _Engine implements KmRotation {
  var planned = _plan();
  KmRotationRequest? asked;
  Future<KmRotationResult> Function(KmRotationPrompts prompts)? rotates;
  Future<KmRotationResult?> Function()? abandons;
  Future<KmRotationResult> Function()? resumes;
  Future<KmRotationResult> Function()? finishes;

  /// What the sheet gave the engine to keep a new Secret Key and to tell of the new keys.
  late Future<void> Function(KmSecretKeyV2 key, int keyVersion) keepKey;
  late Future<void> Function(KmAccount account) toldKeys;

  /// Tells the sheet how far the run under way got.
  KmRotationReport? report;

  @override
  Future<KmRotationPlan> plan() async => planned;

  @override
  Future<KmRotationResult> rotate(KmRotationRequest request, KmRotationPrompts prompts, {KmRotationReport? onProgress}) {
    asked = request;
    report = onProgress;
    return rotates!(prompts);
  }

  @override
  Future<KmRotationResult?> abandon() => abandons!();

  @override
  Future<KmRotationResult> resume(
    KmRotationPrompts prompts, {
    String? password,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
    KmRotationReport? onProgress,
  }) => resumes!();

  @override
  Future<KmRotationResult> finishSpaces(
    KmRotationPrompts prompts, {
    String? password,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
    KmRotationReport? onProgress,
  }) => finishes!();

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _Rotations extends KlavidorRotations {
  _Rotations(this.fake);

  final _Engine fake;
  KmRotationPending? unfinished;
  var forgotten = 0;

  @override
  Future<KmRotationPending?> pending(KmVaultValues values) async => unfinished;

  @override
  Future<bool> spaceKeysToReplace(KmVaultValues values) async => false;

  @override
  Future<void> forget(KmVaultValues values) async {
    forgotten++;
    unfinished = null;
  }

  @override
  Future<void> deleteUnreadable(
    KmHost host,
    KlavidorTarget target,
    String id, {
    required int revision,
    String? hash,
    int? lastSyncAt,
  }) async {
    if (refusal case final problem?) throw KmUnreadableError(problem);
    deleted.add((id: id, revision: revision));
    fake.planned = _plan();
  }

  final deleted = <({String id, int revision})>[];
  KmUnreadableProblem? refusal;

  @override
  KmRotation engine({
    required KmConnection connection,
    required KmVaultValues values,
    required KmAccountChanges changes,
    required KmRotationSpaceSync spaceSync,
    required Future<void> Function(KmSecretKeyV2 key, int keyVersion) saveSecretKey,
    required Future<void> Function(KmAccount account) onKeys,
  }) => fake
    ..keepKey = saveSecretKey
    ..toldKeys = onKeys;
}

KmAccount _newAccount() => KmAccount(
  accountId: accountUserId,
  keyVersion: 2,
  rootKey: accountOwner.root,
  kx1PrivateKey: accountOwner.kx1.privateKey,
  sig1PrivateKey: accountOwner.sig1.privateKey,
  kx1PublicKey: accountOwner.kx1.publicKey,
  sig1PublicKey: accountOwner.sig1.publicKey,
);

/// Writes down that the signed-in account, whose keys are at version 1, owes a replacement made at version [noted]. The
/// app's host keeps its values in the open vault; the test's host has a memory of its own, so the account goes into both.
Future<void> _owe(SyncSheetKit kit, {int noted = 1}) async {
  final host = kit.container.read(klavidorHostProvider)!.values;
  final vault = VaultKmValues(kit.vaultStore, kit.session);
  await vault.save(keyKlavidorAccount, (await host.load(keyKlavidorAccount))!);
  await kmNoteReplaceKey(host, accountUserId, noted);
  await kmNoteReplaceKey(vault, accountUserId, noted);
}

void main() {
  setUpAll(makeAccountOwner);

  late _Engine engine;
  late _Rotations rotations;
  late FakeDeviceKeys deviceKeys;
  late FakeFiles files;
  var owner = true;

  setUp(() {
    engine = _Engine();
    rotations = _Rotations(engine);
    deviceKeys = FakeDeviceKeys(protection: 'keystore');
    files = FakeFiles();
    owner = true;
  });

  Future<SyncSheetKit> open(
    WidgetTester tester, {
    bool offered = false,
    Future<void> Function(SyncSheetKit kit)? before,
    Map<String, Object?>? config,
  }) {
    final routes = AccountRoutes()..on('GET /account/profile', profileJson({'secretKeyVersion': 2}));
    if (config != null) routes.on('GET /config', config);
    return openAccountWidget(
      tester,
      routes,
      () => KlavidorRotationSheet(newSecretKeyRequired: offered),
      overrides: [
        klavidorRotationsProvider.overrideWithValue(rotations),
        klavidorTrustProvider.overrideWithValue(KmTrust(wrapper: DeviceKeysWrapper(deviceKeys, protection: 'keystore'))),
        ownerCheckProvider.overrideWithValue((context, ref, reason) async => owner),
        files.asOverride,
      ],
      before: before,
    );
  }

  Future<void> tapKey(WidgetTester tester, String key) async {
    final found = find.byKey(ValueKey(key));
    await tester.ensureVisible(found);
    await tester.pump();
    await tester.tap(found);
    await tester.pumpAndSettle();
  }

  Future<void> start(WidgetTester tester) async {
    await tester.enterText(field(t('klavidor.acct.password.current')), 'the password');
    await tester.pump();
    await tapKey(tester, 'rotation-start');
  }

  SwitchListTile toggle(WidgetTester tester, String key) => tester.widget<SwitchListTile>(find.byKey(ValueKey(key)));

  Future<KmRotationResult> cancelled(KmRotationPrompts prompts) async => throw const KmRotationError(KmRotationIssue.cancelled);

  KmRotationResult done(KmSecretKeyV2? key) =>
      KmRotationResult(stage: KmRotationStage.done, keyVersion: 2, fingerprint: _fingerprint, kitPieces: _pieces, newSecretKey: key);

  testWidgets('says so when the server is too old to replace the vault key, and offers nothing to replace', (tester) async {
    // A server from before the replacement: it names no such feature and has no route for it
    final routes = AccountRoutes()
      ..on('GET /config', {
        'server': 'kemlock-server',
        'apiVersions': ['v1'],
        'version': '0.5.2',
        'serverId': '00000000-0000-4000-8000-0000000000a1',
        'domain': 'https://kem.example.com',
        'setup': 'complete',
        'signupsAllowed': false,
        'features': ['opaque', 'dpop', 'sync', 'account-keys'],
        'vaults': <Object?>[],
      })
      ..on('GET /account/profile', profileJson());
    await openAccountWidget(tester, routes, () => const KlavidorRotationSheet());

    expect(find.text(t('klavidor.rotate.problem.unsupportedServer')), findsOneWidget);
    expect(find.byKey(const ValueKey('rotation-start')), findsNothing);
    expect(find.byKey(const ValueKey('rotation-resume')), findsNothing);
    expect(find.byKey(const ValueKey('rotation-retry')), findsOneWidget);
  });

  testWidgets('a new Secret Key is on by itself, and fixed on when someone may have a copy', (tester) async {
    engine.rotates = cancelled;
    await open(tester);
    expect(toggle(tester, 'rotation-new-secret-key').value, isTrue);

    await tapKey(tester, 'rotation-new-secret-key');
    expect(find.text(t('klavidor.rotate.secretKey.keepHint')), findsOneWidget);
    await start(tester);
    expect(engine.asked!.newSecretKey, isFalse);
    expect(engine.asked!.mayBeCopied, isFalse);

    await tapKey(tester, 'rotation-someone');
    expect(toggle(tester, 'rotation-new-secret-key').value, isTrue);
    expect(toggle(tester, 'rotation-new-secret-key').onChanged, isNull);
    await tapKey(tester, 'rotation-start');
    expect(engine.asked!.newSecretKey, isTrue);
    expect(engine.asked!.mayBeCopied, isTrue);
  });

  testWidgets('with a copy that may be out, an account with no password keeps its passkeys under a new Secret Key', (tester) async {
    engine.planned = _plan(hasPassword: false);
    await open(tester);
    expect(find.text(t('klavidor.rotate.passkeysLost', {'count': 1})), findsOneWidget);

    await tapKey(tester, 'rotation-someone');

    expect(find.text(t('klavidor.rotate.passkeys', {'count': 1})), findsOneWidget);
  });

  testWidgets('while a replacement is owed, the new Secret Key is not a choice, however the sheet was opened', (tester) async {
    await open(tester, before: (kit) => kmNoteReplaceKey(kit.container.read(klavidorHostProvider)!.values, accountUserId, 1));

    expect(toggle(tester, 'rotation-someone').value, isTrue);
    expect(toggle(tester, 'rotation-someone').onChanged, isNull);
  });

  testWidgets('on a server that has to be updated first, an owed replacement can’t be started', (tester) async {
    await open(tester, config: configJson(const []), before: _owe);

    expect(find.text(t('klavidor.rotate.problem.unsupportedServer')), findsOneWidget);
    expect(field(t('klavidor.acct.password.current')), findsNothing);
    expect(tester.widget<FilledButton>(find.byKey(const ValueKey('rotation-start'))).onPressed, isNull);
    expect(toggle(tester, 'rotation-someone').onChanged, isNull);
  });

  testWidgets('on such a server, “Someone may have a copy” stops a replacement that would lose passkeys', (tester) async {
    engine
      ..planned = _plan(hasPassword: false)
      ..rotates = cancelled;
    await open(tester, config: configJson(const []));

    await tapKey(tester, 'rotation-someone');
    expect(find.text(t('klavidor.rotate.problem.unsupportedServer')), findsOneWidget);
    expect(tester.widget<FilledButton>(find.byKey(const ValueKey('rotation-start'))).onPressed, isNull);

    await tapKey(tester, 'rotation-someone');
    await tapKey(tester, 'rotation-start');
    expect(engine.asked!.mayBeCopied, isFalse);
  });

  testWidgets('an answer that never came keeps both sheets and kits, and calls nothing void', (tester) async {
    engine.rotates = (prompts) async {
      rotations.unfinished = _unfinished;
      throw const KmRotationError(KmRotationIssue.unconfirmed);
    };
    await open(tester);

    await start(tester);

    expect(find.text(t('klavidor.rotate.problem.unconfirmed')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.pending.body')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.notReplaced')), findsNothing);
    expect(find.text(t('klavidor.rotate.problem.cancelled')), findsNothing);
  });

  testWidgets('once the new keys are in, a failure does not say that nothing changed', (tester) async {
    engine.rotates = (prompts) async =>
        const KmRotationResult(stage: KmRotationStage.spacesPending, keyVersion: 2, issue: KmRotationIssue.failed);
    await open(tester);

    await start(tester);

    expect(find.text(t('klavidor.rotate.problem.failed.keysIn')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.problem.failed')), findsNothing);
  });

  testWidgets('offered after an old passkey copy, the new Secret Key is not a choice', (tester) async {
    await open(tester, offered: true);

    expect(toggle(tester, 'rotation-someone').value, isTrue);
    expect(toggle(tester, 'rotation-someone').onChanged, isNull);
    expect(toggle(tester, 'rotation-new-secret-key').onChanged, isNull);
  });

  testWidgets('an emergency contact is kept only with the bundle whose fingerprint was compared', (tester) async {
    engine
      ..planned = _plan(contacts: const [(grantId: 'g1', email: 'kin@example.com', bundle: 'BUNDLE', fingerprint: _fingerprint)])
      ..rotates = cancelled;
    await open(tester);

    await start(tester);
    expect(engine.asked!.emergencyKeep, isEmpty);

    await typeAskedGroups(tester);
    await tapKey(tester, 'rotation-start');
    expect(engine.asked!.emergencyKeep, {'g1': 'BUNDLE'});

    for (var number = 1; number <= 12; number++) {
      final changed = find.byKey(fingerprintCheckKey(number));
      if (changed.evaluate().isEmpty) continue;
      await tester.ensureVisible(changed);
      await tester.enterText(changed, '00000');
      break;
    }
    await tester.pumpAndSettle();
    await tapKey(tester, 'rotation-start');
    expect(engine.asked!.emergencyKeep, isEmpty);
  });

  testWidgets('a finished replacement keeps the new Secret Key for the next sign-in and notes the new keys', (tester) async {
    final key = KmSecretKeyV2.generate();
    engine.rotates = (prompts) async {
      rotations.unfinished = _unfinished;
      await engine.keepKey(key, 2);
      await engine.toldKeys(_newAccount());
      rotations.unfinished = null;
      return done(key);
    };
    final kit = await open(tester);

    await start(tester);

    final store = VaultKmSecretKeyStore(VaultKmValues(kit.vaultStore, kit.session));
    expect(await store.accountIdFor(_server, accountEmail), accountUserId);
    expect((await store.loadSecretKeyV2(_server, accountUserId))!.format(), key.format());
    expect(await store.secretKeyKeyVersion(_server, accountUserId), 2);
    expect(await store.minSecretKeyVersion(_server, accountEmail), 2);
    final values = kit.container.read(klavidorHostProvider)!.values;
    expect((await VaultKmMarks(values).keyMark(accountUserId))!.keyVersion, 2);
    expect(find.text(t('klavidor.rotate.valid.kit')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.valid.secretKey')), findsOneWidget);

    // The kit again takes the owner
    owner = false;
    await tapKey(tester, 'rotation-kit-show');
    expect(find.text(_pieces.first), findsNothing);
    owner = true;
    await tapKey(tester, 'rotation-kit-show');
    expect(find.text(_pieces.first), findsOneWidget);
  });

  testWidgets('leaving the kit step says that what was shown opens nothing, and each piece saves alone', (tester) async {
    engine.rotates = (prompts) async {
      if (!await prompts.confirmSaved((kitPieces: _pieces, secretKey: null))) return cancelled(prompts);
      return done(null);
    };
    await open(tester);
    await tester.enterText(field(t('klavidor.acct.password.current')), 'the password');
    await tester.pump();
    await tester.ensureVisible(find.byKey(const ValueKey('rotation-start')));
    await tester.tap(find.byKey(const ValueKey('rotation-start')));
    // The sheet underneath shows that it is working, so nothing settles until the step is left
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));

    final save = find.byKey(const ValueKey('rotation-kit-save-1'));
    await tester.ensureVisible(save);
    await tester.tap(save);
    await tester.pump(const Duration(seconds: 1));
    expect(files.saved.single.name, 'klavidor-recovery-kit-2.txt');
    expect(files.lastSavedText, '${_pieces[1]}\n');

    await tester.tap(find.byKey(const ValueKey('rotation-kit-cancel')));
    await tester.pumpAndSettle();
    expect(find.text(t('klavidor.rotate.notReplaced')), findsOneWidget);
  });

  testWidgets('each of the two confirmations says what it is for', (tester) async {
    engine.rotates = (prompts) async {
      await prompts.proof(KmRotationProofUse.install);
      await prompts.proof(KmRotationProofUse.previousKeys);
      return done(null);
    };
    await open(tester);
    await tester.enterText(field(t('klavidor.acct.password.current')), 'the password');
    await tester.pump();
    await tester.ensureVisible(find.byKey(const ValueKey('rotation-start')));
    await tester.tap(find.byKey(const ValueKey('rotation-start')));
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(find.text(t('klavidor.rotate.proof.install')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.proof.previousKeys')), findsNothing);

    await tester.tap(find.text(t('changePw.cancel')).last);
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(find.text(t('klavidor.rotate.proof.previousKeys')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.proof.install')), findsNothing);

    await tester.tap(find.text(t('changePw.cancel')).last);
    await tester.pumpAndSettle();
  });

  testWidgets('a key the server did not take can be finished or dropped, and says which kit counts', (tester) async {
    engine
      ..rotates = (prompts) async {
        rotations.unfinished = _unfinished;
        return const KmRotationResult(stage: KmRotationStage.notInstalled, keyVersion: 1, issue: KmRotationIssue.proofRefused);
      }
      ..abandons = () async {
        rotations.unfinished = null;
        return null;
      };
    await open(tester);

    await start(tester);
    expect(find.text(t('klavidor.rotate.notInstalled')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.problem.proofRefused')), findsOneWidget);
    expect(find.byKey(const ValueKey('rotation-resume')), findsOneWidget);

    await tapKey(tester, 'rotation-abandon');
    expect(find.text(t('klavidor.rotate.dropped')), findsOneWidget);
    expect(find.byKey(const ValueKey('rotation-start')), findsOneWidget);
  });

  testWidgets('dropping a key the server had already taken shows the new kit instead', (tester) async {
    rotations.unfinished = _unfinished;
    engine.abandons = () async {
      rotations.unfinished = null;
      return done(null);
    };
    await open(tester);

    await tapKey(tester, 'rotation-abandon');

    expect(find.text(t('klavidor.rotate.done')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.valid.kit')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.dropped')), findsNothing);
  });

  testWidgets('a kept run nothing can read is only forgotten, after a warning', (tester) async {
    rotations.unfinished = (fromVersion: 0, toVersion: 0, createdAt: DateTime(2026), unreadable: true, otherAccount: false);
    await open(tester);
    expect(find.byKey(const ValueKey('rotation-resume')), findsNothing);

    await tapKey(tester, 'rotation-forget');
    expect(find.text(t('klavidor.rotate.forget.body')), findsOneWidget);
    await tapKey(tester, 'rotation-forget-confirm');

    expect(rotations.forgotten, 1);
  });

  testWidgets('a try that fails leaves the phone trusted with the key it had', (tester) async {
    await deviceKeys.create(_tag, DeviceKeyUse.wrapping);
    engine.rotates = (prompts) async {
      expect(await prompts.deviceCopy!(accountOwner.root, accountUserId, 2), isNotNull);
      expect(deviceKeys.wrapping.keys, hasLength(2));
      throw const KmRotationError(KmRotationIssue.accountChanged);
    };
    await open(tester);

    await start(tester);

    expect(deviceKeys.wrapping.keys, [_tag]);
  });

  testWidgets('a finished replacement keeps the new trust key alone', (tester) async {
    await deviceKeys.create(_tag, DeviceKeyUse.wrapping);
    late SyncSheetKit kit;
    engine.rotates = (prompts) async {
      await prompts.deviceCopy!(accountOwner.root, accountUserId, 2);
      // As the engine keeps the new keys once the server took them
      final values = kit.container.read(klavidorHostProvider)!.values;
      await values.save(keyKlavidorAccount, _newAccount().toJson());
      return done(null);
    };
    kit = await open(tester);

    await start(tester);

    expect(deviceKeys.wrapping.keys, ['$_tag.2']);
    expect(find.text(t('klavidor.rotate.trustLost')), findsNothing);
  });

  testWidgets('an item that doesn’t open is deleted over its revision, once the person agreed', (tester) async {
    engine.planned = _plan(unreadable: const [(id: 'i1', kind: 'login', name: 'Old bank', revision: 4)]);
    await open(tester);
    expect(find.text('Old bank'), findsOneWidget);

    await tapKey(tester, 'rotation-delete-i1');
    expect(rotations.deleted, isEmpty);
    await tester.tap(find.widgetWithText(FilledButton, t('klavidor.rotate.unreadable.delete')));
    await tester.pumpAndSettle();

    expect(rotations.deleted, [(id: 'i1', revision: 4)]);
    expect(find.byKey(const ValueKey('rotation-delete-i1')), findsNothing);
  });

  testWidgets('an item that changed meanwhile stays, and it is said', (tester) async {
    engine.planned = _plan(unreadable: const [(id: 'i1', kind: 'note', name: null, revision: 4)]);
    rotations.refusal = KmUnreadableProblem.changed;
    await open(tester);

    await tapKey(tester, 'rotation-delete-i1');
    await tester.tap(find.widgetWithText(FilledButton, t('klavidor.rotate.unreadable.delete')));
    await tester.pumpAndSettle();

    expect(find.text(t('klavidor.rotate.unreadable.problem.changed')), findsOneWidget);
    expect(find.byKey(const ValueKey('rotation-delete-i1')), findsOneWidget);
  });

  testWidgets('a copy that could not be made is said, with a way to trust the phone again', (tester) async {
    engine.rotates = (prompts) async {
      expect(await prompts.deviceCopy!(accountOwner.root, accountUserId, 2), isNull);
      return done(null);
    };
    await open(tester);

    await start(tester);

    expect(find.text(t('klavidor.rotate.trustLost')), findsOneWidget);
    expect(find.byKey(const ValueKey('rotation-trust')), findsOneWidget);
  });

  testWidgets('says why a space still waits, and destroys nothing of a try the server may have taken', (tester) async {
    engine.rotates = (prompts) async => const KmRotationResult(
      stage: KmRotationStage.superseded,
      keyVersion: 3,
      mayHaveBeenInstalled: true,
      spaceIssues: [(space: 'space-1', reason: KmRotationSpaceReason.olderKeys, items: [])],
      spacesLosingKeys: ['space-2'],
      finishOnThisDevice: true,
    );
    await open(tester);

    await start(tester);

    expect(find.text(t('klavidor.rotate.superseded.keep')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.superseded')), findsNothing);
    expect(find.text(t('klavidor.rotate.spaces.thisPhone')), findsOneWidget);
    expect(find.textContaining('ask an owner to confirm you again'), findsOneWidget);
    expect(find.textContaining('until an owner or admin replaces their key'), findsOneWidget);
  });

  testWidgets('finishing the spaces later says nothing about destroying the Recovery Kit', (tester) async {
    engine
      ..planned = _plan(previousKeys: true)
      ..finishes = () async => const KmRotationResult(stage: KmRotationStage.done, keyVersion: 2);
    await open(tester);
    await tester.enterText(field(t('klavidor.acct.password.current')), 'the password');
    await tester.pump();

    await tapKey(tester, 'rotation-spaces');

    expect(find.text(t('klavidor.rotate.done')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.valid.unchanged')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.valid.noKit')), findsNothing);
    expect(find.text(t('klavidor.rotate.valid.kit')), findsNothing);
  });

  testWidgets('a run kept from before a restart is finished from the sheet, and says which kit counts', (tester) async {
    rotations.unfinished = _unfinished;
    engine.resumes = () async {
      rotations.unfinished = null;
      return done(null);
    };
    await open(tester);
    await tester.enterText(field(t('klavidor.acct.password.current')), 'the password');
    await tester.pump();

    await tapKey(tester, 'rotation-resume');

    expect(find.text(t('klavidor.rotate.done')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.valid.kit')), findsOneWidget);
    expect(find.text(t('klavidor.rotate.valid.unchanged')), findsNothing);
  });

  testWidgets('an unfinished run is said outside the sheet, with one button that goes on', (tester) async {
    rotations.unfinished = _unfinished;
    await openAccountWidget(
      tester,
      AccountRoutes()..on('GET /account/profile', profileJson({'secretKeyVersion': 2})),
      () => const KlavidorRotationNotice(),
      overrides: [klavidorRotationsProvider.overrideWithValue(rotations)],
    );
    expect(find.text(t('klavidor.rotate.unfinished')), findsOneWidget);

    await tapKey(tester, 'rotation-go-on');

    expect(find.byKey(const ValueKey('rotation-resume')), findsOneWidget);
  });

  testWidgets('spaces left to move are remembered until they have moved', (tester) async {
    engine.rotates = (prompts) async => const KmRotationResult(stage: KmRotationStage.spacesPending, keyVersion: 2);
    final kit = await open(tester);
    await start(tester);
    expect(await kit.container.read(klavidorRotationUnfinishedProvider.future), isTrue);
  });

  /// The notice of an owed replacement, beside another way to start one, as the sync sheet shows them.
  Future<SyncSheetKit> openOwed(WidgetTester tester) => openAccountWidget(
    tester,
    AccountRoutes()..on('GET /account/profile', profileJson({'secretKeyVersion': 2})),
    () => Builder(
      builder: (context) => Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const KlavidorReplaceOwed(),
          TextButton(key: const ValueKey('elsewhere'), onPressed: () => showKlavidorRotation(context), child: const Text('elsewhere')),
        ],
      ),
    ),
    overrides: [
      klavidorRotationsProvider.overrideWithValue(rotations),
      klavidorTrustProvider.overrideWithValue(KmTrust(wrapper: DeviceKeysWrapper(deviceKeys, protection: 'keystore'))),
      ownerCheckProvider.overrideWithValue((context, ref, reason) async => owner),
    ],
    before: _owe,
  );

  testWidgets('the notice of an owed replacement goes once one started elsewhere went through', (tester) async {
    late SyncSheetKit kit;
    engine.rotates = (prompts) async {
      await VaultKmValues(kit.vaultStore, kit.session).save(keyKlavidorAccount, _newAccount().toJson());
      return done(null);
    };
    kit = await openOwed(tester);
    expect(find.byKey(const ValueKey('klavidor-replace-owed')), findsOneWidget);

    await tapKey(tester, 'elsewhere');
    await start(tester);
    Navigator.of(tester.element(find.byType(KlavidorRotationSheet))).pop();
    await tester.pumpAndSettle();

    expect(find.byKey(const ValueKey('klavidor-replace-owed')), findsNothing);
    expect(find.text(t('klavidor.replaceVaultKey.owed')), findsNothing);
  });

  testWidgets('its button opens a replacement that makes a new Secret Key, and none once one was made', (tester) async {
    final kit = await openOwed(tester);
    await tapKey(tester, 'klavidor-replace-owed');
    expect(toggle(tester, 'rotation-someone').onChanged, isNull);
    Navigator.of(tester.element(find.byType(KlavidorRotationSheet))).pop();
    await tester.pumpAndSettle();

    // Replaced by another way than a sheet of this phone's, which the notice hears nothing of
    await VaultKmValues(kit.vaultStore, kit.session).save(keyKlavidorAccount, _newAccount().toJson());
    await tapKey(tester, 'klavidor-replace-owed');

    expect(find.byType(KlavidorRotationSheet), findsNothing);
    expect(find.byKey(const ValueKey('klavidor-replace-owed')), findsNothing);
  });

  testWidgets('a screen reader is told each phase as it begins and what the run came to', (tester) async {
    final semantics = tester.ensureSemantics();
    final run = Completer<KmRotationResult>();
    engine.rotates = (prompts) => run.future;
    await open(tester);
    await tester.enterText(field(t('klavidor.acct.password.current')), 'the password');
    await tester.pump();
    final begin = find.byKey(const ValueKey('rotation-start'));
    await tester.ensureVisible(begin);
    await tester.tap(begin);
    // The progress bar never settles
    for (var i = 0; i < 100 && engine.report == null; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }

    engine.report!((phase: KmRotationPhase.items, done: 1, total: 3));
    await tester.pump();

    expect(tester.getSemantics(find.bySemanticsLabel(t('klavidor.rotate.phaseName.items'))), isSemantics(isLiveRegion: true));
    expect(find.text(t('klavidor.rotate.phase.items', {'done': 1, 'total': 3})), findsOneWidget);

    run.complete(done(null));
    await tester.pumpAndSettle();

    expect(tester.getSemantics(find.text(t('klavidor.rotate.done'))), isSemantics(isLiveRegion: true));
    semantics.dispose();
  });

  testWidgets('nothing is said once a replacement went through', (tester) async {
    engine.rotates = (prompts) async => done(null);
    final kit = await open(tester);
    await start(tester);
    expect(await kit.container.read(klavidorRotationUnfinishedProvider.future), isFalse);
  });
}
