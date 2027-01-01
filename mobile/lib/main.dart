import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:klavidor_core/crypto/ml_dsa_provider.dart';
import 'package:material_ui/material_ui.dart';

import 'app.dart';
import 'app/app_closed_lock.dart';
import 'app/scratch_sweep.dart';
import 'app/storage_problem.dart';
import 'core/providers.dart';
import 'core/storage/key_value_store.dart';
import 'core/storage/preferences_backend.dart';
import 'features/lock/password_strength.dart' show loadStrengthData;
import 'features/mail/mail_service.dart';
import 'features/pgp/pgp_files.dart';
import 'features/settings/native_licenses.dart';
import 'i18n/messages.dart';
import 'platform/native_ml_dsa.dart';
import 'platform/network.dart';
import 'platform/scratch.dart';
import 'vault/vault_controller.dart';
import 'vault/vault_providers.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // sig1 and sig2 sign with mldsa-native, in every isolate that signs (platform/native_ml_dsa.dart)
  mlDsaFactory = phoneMlDsa;
  recordMlDsa();
  unawaited(SystemChrome.setEnabledSystemUIMode(SystemUiMode.edgeToEdge));
  registerNativeLicences();

  // A decrypted file that a killed app left waiting to be saved is gone before the lock screen shows.
  await sweepPgpTempAtStart();
  // So are the plain copies that picking, sharing or exporting a file left in the cache of a killed app.
  await sweepPhoneScratch();

  await _start(await MessageCatalog.load());
}

/// Reads the app's values and starts the app. Values that can't be read show a screen that says so, with nothing
/// deleted, never an app that starts empty and offers to set up a new vault.
Future<void> _start(MessageCatalog catalog) async {
  final PreferencesBackend? backend;
  final KeyValueStore store;
  // The vault is read synchronously, so native storage is loaded before the first frame, as persist.ts did.
  try {
    backend = await openPhonePreferences();
    store = await KeyValueStore.open(
      backend ?? MemoryPreferences(),
      onSaveError: (error) => debugPrint('Saving to native storage failed: $error'),
    );
  } catch (error) {
    debugPrint('Reading the app’s values failed: $error');
    final phone = WidgetsBinding.instance.platformDispatcher.locale.languageCode;
    runApp(
      StorageProblemApp(
        // A new one each time, so a try that failed again doesn't leave its buttons waiting
        key: UniqueKey(),
        messages: catalog.of(AppLocale.fromCode(phone) ?? AppLocale.fallback),
        retry: () => _start(catalog),
        setAside: error is DamagedValuesException
            ? () async {
                await error.setAside();
                await _start(catalog);
              }
            : null,
      ),
    );
    return;
  }
  final container = ProviderContainer(
    overrides: [
      keyValueStoreProvider.overrideWithValue(store),
      messageCatalogProvider.overrideWithValue(catalog),
      if (backend is FilePreferences) eraseOlderVaultsProvider.overrideWithValue(backend.eraseEarlier),
    ],
  );
  // The backstop of offline mode: while it is on, no dart:io HTTP client can be made, by this code or a
  // package's (openspec: add-offline-mode, decision 3). Here only, because flutter_test installs its own.
  HttpOverrides.global = GatedHttpOverrides(container.read(networkGateProvider));
  // An erase of every vault the app was killed in the middle of, or one that left something behind, is
  // finished before anything reads a vault: what it left would open, perhaps with the erase setting gone.
  container.read(vaultControllerProvider.notifier).finishCutShortErase();
  // So is the deletion of one vault
  container.read(vaultControllerProvider.notifier).finishCutShortDeletion();
  // A biometric entry an earlier version wrote keeps the key beside what it opens: it goes unopened before the lock
  // screen could offer it, and its vault asks for the master password once
  try {
    container.read(droppedBiometricsProvider).addAll(await container.read(vaultStoreProvider).dropOldBiometricEntries());
  } catch (error) {
    debugPrint('Deleting old biometric entries failed: $error');
  }
  // Said on the lock screen: an older version, put back for a while, saved a vault this one doesn't show
  if (backend is FilePreferences) container.read(olderVaultsProvider).addAll(backend.olderVaults);
  // Locks when Android's main screen is closed for good, which no longer ends the engine (openspec:
  // add-pgp-mail-provider, decision 2).
  container.read(appClosedLockProvider);
  // Sweeps those copies again whenever a vault locks, is deleted or is erased.
  container.read(scratchSweeperProvider);
  // Answers Android mail apps' OpenPGP requests from launch, locked or not (add-pgp-mail-provider).
  container.read(mailServiceProvider);

  // The strength meters and the weak-password report read the estimator's data, which is a few hundred kilobytes: read it in
  // the background, ready long before anyone types a password
  unawaited(loadStrengthData().then((_) {}, onError: (Object error) => debugPrint('Reading the strength data failed: $error')));

  runApp(UncontrolledProviderScope(container: container, child: const KlavidorApp()));
}
