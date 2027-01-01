import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/providers.dart';
import '../core/public_suffixes.dart';
import '../features/duplicates/duplicate_sites.dart';
import '../features/security/change_password_requests.dart';
import '../features/spaces/hidden_passwords.dart';
import '../features/spaces/remembered_export_policies.dart' show spaceAnchorStoreProvider;
import '../features/spaces/space_policies_provider.dart';
import '../features/spaces/space_scope.dart' show serverSpaceUuidOrNull;
import '../features/sync/account/account_emergency_access.dart' show emergencyRequestsProvider;
import '../features/sync/account/klavidor_secret_keys.dart';
import '../features/sync/attachment_downloads.dart';
import '../features/sync/attachment_sync.dart';
import '../features/sync/klavidor/km_host.dart' show KmHost;
import '../features/sync/klavidor/km_models.dart' show KlavidorTarget;
import '../features/sync/klavidor/km_reads.dart';
import '../features/sync/klavidor_home_change.dart';
import '../features/sync/klavidor_host_factory.dart';
import '../features/sync/klavidor_matching.dart';
import '../features/sync/klavidor_move.dart';
import '../features/sync/klavidor_push.dart';
import '../features/sync/klavidor_server_spaces.dart';
import '../features/sync/sync_scheduler.dart';
import '../features/sync/sync_store.dart';
import '../i18n/messages.dart';
import '../platform/device_keys.dart';
import '../platform/network.dart';
import '../vault/attachment_store.dart';
import '../vault/pending_deletions.dart';
import '../vault/vault_controller.dart';
import '../vault/vault_providers.dart';
import '../vault/vault_store.dart';
import 'klavidor_approvals_host.dart';
import 'klavidor_live_host.dart';

/// Keeps the open vault in sync while it is open, as `SyncController.tsx`
/// sat inside the unlocked app: one [SyncScheduler] per vault session,
/// told about each change the user makes and about the app coming to the
/// front or going to the back, and stopped on lock and while
/// the vault's key pair is replaced. While offline mode is on there is no
/// scheduler: the settings are loaded for the screens to show, and nothing
/// syncs until it is turned off.
class SyncHost extends ConsumerStatefulWidget {
  const SyncHost({super.key, required this.child});

  final Widget child;

  @override
  ConsumerState<SyncHost> createState() => _SyncHostState();
}

class _SyncHostState extends ConsumerState<SyncHost> {
  SyncScheduler? _scheduler;

  /// The host [_scheduler] runs, retired with it.
  KmHost? _klavidor;

  /// Takes back what [_restart] last asked a lock to call.
  VoidCallback? _unhook;

  /// Whether the sync settings are loaded with no scheduler, because offline mode is on.
  bool _paused = false;
  late final AppLifecycleListener _lifecycle;

  @override
  void initState() {
    super.initState();
    _lifecycle = AppLifecycleListener(onShow: () => _scheduler?.setVisible(true), onHide: () => _scheduler?.setVisible(false));
    ref.listenManual(vaultControllerProvider.select((s) => s.session), (previous, session) {
      // A lock or another vault: the files still to fetch go, with the folder's password and their keys
      if (previous != null) ref.read(attachmentDownloadsProvider.notifier).clear();
      _restart(session);
    }, fireImmediately: true);
    ref.listenManual(vaultControllerProvider.select((s) => s.revision), (previous, revision) {
      if (revision > (previous ?? 0)) _scheduler?.userChanged();
    });
    ref.listenManual(syncProvider.select((s) => s.running), (previous, running) {
      if (previous == true && !running) {
        // A member of a space is told at the next sync when an admin turned server matching on for it
        unawaited(ref.read(klavidorMatchingNoticesProvider.notifier).refresh());
        // And the editors of a login are shown the requests to change its password that managers made since
        final unchanged = {for (final id in ref.read(syncProvider).unchangedSpaces) ?serverSpaceUuidOrNull(id)};
        unawaited(ref.read(changePasswordRequestsProvider.notifier).refreshAll(unchanged: unchanged));
        // And the person is shown a contact's request for emergency access, which the server's nudge only hints at
        unawaited(ref.read(emergencyRequestsProvider.notifier).refresh());
      }
    });
    // A move that stopped resumes when the vault opens, once its sync settings are loaded
    ref.listenManual(syncProvider.select((s) => s.settings != null), (_, loaded) {
      if (!loaded) return;
      unawaited(ref.read(klavidorMoveProvider.notifier).resume());
      // A phone whose server moved before keys followed it finds them now
      final session = ref.read(vaultControllerProvider).session;
      final target = ref.read(syncProvider).settings?.klavidor;
      if (session != null && target != null) unawaited(_carryKeys(session, target));
    }, fireImmediately: true);
    // Sync stops while the vault's key pair is replaced, and runs once after, with whichever key pair
    // the vault then has (openspec: replace-vault-key-pair, decision 6)
    ref.listenManual(vaultControllerProvider.select((s) => s.replacingKey), (_, replacing) {
      if (replacing) {
        _stop();
      } else if (_scheduler == null) {
        _restart(ref.read(vaultControllerProvider).session);
      }
    });
    // Offline mode stops the scheduler without forgetting the settings, and turning it off starts one,
    // which syncs once as after an unlock (openspec: add-offline-mode, decision 4)
    ref.listenManual(offlineProvider, (_, offline) {
      final session = ref.read(vaultControllerProvider).session;
      if (offline) {
        if (_scheduler == null) return;
        _stop(unload: false);
        _paused = session != null;
      } else if (_scheduler == null) {
        _restart(session);
      }
    });
  }

  /// Brings the Secret Key and the pins of [target]'s account to the address of its home, when this phone kept them under
  /// one it had before.
  Future<void> _carryKeys(VaultSession session, KlavidorTarget target) async {
    try {
      await VaultKmSecretKeyStore(VaultKmValues(ref.read(vaultStoreProvider), session))
          .carry(Uri.parse(target.home.url), userId: target.accountId, email: target.email, listed: target.servers);
    } catch (_) {
      // A lock in the middle: nothing was taken from the old address, and the next unlock tries again
    }
  }

  /// Stops the run of the vault that was open, and lets go of its host: it holds the account's tokens.
  void _stop({bool unload = true}) {
    _scheduler?.dispose(unload: unload);
    _scheduler = null;
    final unhook = _unhook;
    _unhook = null;
    final host = _klavidor;
    _klavidor = null;
    if (host == null) return;
    // A lock while it still renews has to find the key kept for it, so what a lock calls for it stays until then
    if (unhook != null) unawaited(host.settle().whenComplete(unhook));
    kmRetire(host);
  }

  void _restart(VaultSession? session) {
    _stop();
    if (_paused) {
      // No scheduler held the settings that were loaded while paused, so none forgot them
      _paused = false;
      ref.read(syncProvider.notifier).unload();
    }
    if (session == null || ref.read(vaultControllerProvider).replacingKey) return;
    if (ref.read(offlineProvider)) {
      _paused = true;
      unawaited(_loadPaused(session));
      return;
    }
    final controller = ref.read(vaultControllerProvider.notifier);
    final vaultId = ref.read(vaultControllerProvider).vault.id;
    // The anchors of the account's server spaces ride the vault's own sync: its WebDAV file, or an item on Klavidor Server
    final anchors = ref.read(spaceAnchorStoreProvider);
    final registry = ref.read(vaultRegistryProvider);
    final pushToken = ref.read(klavidorPushTokenProvider);
    final klavidor = makeKmHost(
      vault: ref.read(vaultStoreProvider),
      session: session,
      // A renewal of the server's token that is out when the vault locks still saves what it gets
      sameVault: () => registry.active == vaultId,
      flush: ref.read(keyValueStoreProvider).flush,
      clientFor: ref.read(klavidorClientFactoryProvider),
      deviceKeys: ref.read(deviceKeysProvider),
      files: VaultKmFiles(ref.read(attachmentStoreProvider), vaultId),
      anchors: kmAnchorsOf(anchors, session),
      clock: ref.read(clockProvider),
      reads: KmReads(clock: ref.read(clockProvider)),
      pushToken: () => pushTokenWhile(() => mounted && (ref.read(syncProvider).settings?.klavidor?.push ?? false), pushToken),
      confirmHomeChange: (change) async => mounted && await ref.read(klavidorHomeChangeProvider.notifier).ask(change),
      onList: (next) {
        // The home gave a new server list that passed the checks: the settings keep it, so a restart still has it
        final settings = ref.read(syncProvider).settings;
        final current = settings?.klavidor;
        if (!mounted || settings == null || current == null || current.accountId != next.accountId) {
          return;
        }
        final kept = current.copyWith(servers: next.servers, homeEpoch: next.homeEpoch);
        if (kept.home.url == current.home.url) {
          unawaited(ref.read(syncProvider.notifier).saveSettings(settings.copyWith(klavidor: kept), session));
          return;
        }
        // The server moved: what this phone keeps of the account comes to the new address before the settings name it
        unawaited(
          _carryKeys(session, kept).then((_) async {
            final latest = ref.read(syncProvider).settings;
            if (!mounted || latest?.klavidor?.accountId != kept.accountId) return;
            final moved = latest!.klavidor!.copyWith(servers: kept.servers, homeEpoch: kept.homeEpoch);
            await ref.read(syncProvider.notifier).saveSettings(latest.copyWith(klavidor: moved), session);
          }),
        );
      },
      onAway: (away) {
        if (mounted) ref.read(klavidorAwayProvider.notifier).set(away);
      },
      dedupSites: () async => siteResolver(suffixes: await ref.read(publicSuffixListProvider.future)),
      onHints: (hints) {
        if (mounted) ref.read(klavidorHintsProvider.notifier).set(hints);
      },
      onMatching: (enabled) {
        // The home says server matching is off for the vault, as it is when it was turned off on another device: the
        // phone sends no tag from now on, and the cleaner forgets the server's groups
        final settings = ref.read(syncProvider).settings;
        final current = settings?.klavidor;
        if (!mounted || enabled || settings == null || current == null || !current.matching) {
          return;
        }
        ref.read(klavidorHintsProvider.notifier).set(null);
        unawaited(ref.read(syncProvider.notifier).saveSettings(settings.copyWith(klavidor: current.copyWith(matching: false)), session));
      },
    );
    _klavidor = klavidor;
    final hooks = ref.read(beforeLockProvider);
    void keep() {
      if (klavidor.values case final VaultKmValues values) values.keepForRenewal(klavidor.settle());
    }

    hooks.add(keep);
    _unhook = () => hooks.remove(keep);
    // The providers are set after this build, as they may not be changed while the tree builds
    scheduleMicrotask(() {
      if (mounted && _scheduler != null) ref.read(klavidorHostProvider.notifier).set(klavidor);
    });
    final scheduler = SyncScheduler(
      store: ref.read(syncProvider.notifier),
      webDav: ref.read(webDavProvider),
      session: session,
      getLists: () => ref.read(vaultControllerProvider).lists,
      applySynced: controller.applySynced,
      klavidor: klavidor,
      serverSpaces: KmSpacesBackend(
        host: klavidor,
        chainCrypto: ref.read(spaceChainCryptoProvider),
        unknownMember: () => mounted ? ref.read(messagesProvider).t('space.member.elsewhere') : '',
        loadHead: (space) async => mounted ? controller.chainHeadOf(space) : null,
        saveHead: (space, head) async {
          if (mounted) await controller.keepChainHead(space, head);
        },
        // Each chain a run of a space verified says which logins hide their password
        onChain: (space, account, chain, {collections}) {
          if (mounted) {
            ref.read(hiddenPasswordsProvider.notifier).report(space, account, chain, collections: collections);
          }
        },
        // Only a chain whose fingerprint this device compared says which policies apply
        onComparedChain: (space, account, chain, {collections}) {
          if (mounted) {
            ref
                .read(spacePoliciesProvider.notifier)
                .reportCompared(space, account, chain, email: ref.read(syncProvider).settings?.klavidor?.email, vault: vaultId);
          }
        },
      ),
      itemsSeen: klavidor.spaceItemsSeen,
      anchors: anchors,
      deletions: ref.read(pendingDeletionsProvider),
      afterSync: controller.purgeTrash,
      renewIds: (refused) => controller.renewRefused(refused, klavidor.copyKey),
      ownEntriesPaused: () => ref.read(klavidorMoveProvider).pausesSync,
      files: AttachmentSync(webDav: ref.read(webDavProvider), store: ref.read(attachmentStoreProvider), vaultId: vaultId),
      fetchFiles: (dav, files) => ref.read(attachmentDownloadsProvider.notifier).want(vaultId, dav, files),
      clock: ref.read(clockProvider),
    );
    _scheduler = scheduler;
    unawaited(scheduler.start());
  }

  /// Reads the vault's sync settings while offline mode is on, so the
  /// screens show what is paused; nothing is sent.
  Future<void> _loadPaused(VaultSession session) async {
    final store = ref.read(syncProvider.notifier);
    try {
      await store.load(session);
    } catch (_) {
      if (mounted && _paused) store.unload();
    }
  }

  @override
  void dispose() {
    // After the tree is unlocked: the sync status the scheduler clears is followed by providers (the hidden passwords, then the
    // security report the list-hit tracker listens to), and none may ask a rebuild while the tree is being taken down
    final scheduler = _scheduler;
    if (scheduler != null) scheduleMicrotask(scheduler.dispose);
    if (_klavidor case final host?) kmRetire(host);
    _unhook?.call();
    _lifecycle.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => KlavidorApprovalsHost(child: KlavidorLiveHost(child: widget.child));
}
