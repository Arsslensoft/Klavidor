import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/providers.dart';
import '../core/toasts.dart';
import '../crypto/account/encoding.dart' show uuidBytes;
import '../features/sync/account/account_rotation.dart' show klavidorRotationsProvider;
import '../features/sync/account/rotation_trust.dart';
import '../features/sync/klavidor/km_failover.dart' show failoverFailures;
import '../features/sync/klavidor/km_host.dart';
import '../features/sync/klavidor/km_live.dart';
import '../features/sync/klavidor/km_models.dart';
import '../features/sync/klavidor/km_trust.dart' show KmTrustUnavailable, kmTrustTag;
import '../features/sync/klavidor_approval.dart';
import '../features/sync/klavidor_flow.dart' show klavidorTrustProvider;
import '../features/sync/klavidor_nonces.dart';
import '../features/sync/sync.dart' show SyncProblem, klavidorScope;
import '../features/sync/sync_store.dart';
import '../i18n/messages.dart';
import '../platform/device_keys.dart';
import '../platform/network.dart';
import '../platform/pinned_http.dart' show CertificatePins;
import '../vault/vault_controller.dart';

/// Keeps Klavidor Server's live socket, `/kem/v1/live`, open while the app is in front with the vault unlocked and
/// Klavidor Server sync on (add-klavidor-server-sync, design 13). The server's `sync` frame runs the scheduler as a
/// push nudge does, and its `approval` frame reads the requests. Hiding the app, locking the vault, turning sync
/// off or turning offline mode on closes the socket; showing, unlocking or turning offline mode off opens it
/// again, with the back-off of [KmLive] after a failure. Each time it opens a sync runs, for what changed meanwhile, and
/// one runs when it can't be opened, which moves the phone to the vault's next server when the one in use is down. The
/// five-minute schedule is the floor under it.
class KlavidorLiveHost extends ConsumerStatefulWidget {
  const KlavidorLiveHost({super.key, required this.child});

  final Widget child;

  @override
  ConsumerState<KlavidorLiveHost> createState() => _KlavidorLiveHostState();
}

class _KlavidorLiveHostState extends ConsumerState<KlavidorLiveHost> {
  late final AppLifecycleListener _lifecycle;
  var _front = true;
  KmLive? _live;
  KmHost? _liveHost;
  String? _liveHome;
  String? _liveDevice;
  late final CertificatePins _pins;

  /// The attempts that failed since the socket was last open.
  var _lost = 0;

  /// The host whose phone's trust was looked at, once each.
  KmHost? _trustChecked;

  @override
  void initState() {
    super.initState();
    _pins = ref.read(certificatePinsProvider)..listen(_takenBack);
    final state = WidgetsBinding.instance.lifecycleState;
    _front = state == null || state == AppLifecycleState.resumed;
    _lifecycle = AppLifecycleListener(
      onShow: () {
        _front = true;
        _update();
      },
      // A host built while a system prompt still covered the app, as after a fingerprint unlock, is never shown:
      // it only resumes
      onResume: () {
        _front = true;
        _update();
      },
      onHide: () {
        _front = false;
        _update();
      },
    );
    ref.listenManual(klavidorHostProvider, (_, _) => _update());
    // The device too: signing in again makes another, and the socket doesn't sit out the back-off its dead one earned
    ref.listenManual(
      syncProvider.select((sync) => (sync.settings?.klavidor?.home.url, sync.settings?.klavidor?.deviceId)),
      (_, _) => _update(),
    );
    ref.listenManual(offlineProvider, (_, _) => _update());
    // A sync reached the server again: the socket doesn't wait out what it backed off by while there was no network
    ref.listenManual(syncProvider.select((sync) => sync.status[klavidorScope]?.problem), (before, now) {
      if (before == SyncProblem.network && now == null && _lost > 0) _restart();
    });
    WidgetsBinding.instance.addPostFrameCallback((_) => _update());
  }

  /// Opens the socket when everything is in place and none is open, and closes it when something is not.
  void _update() {
    if (!mounted) {
      return;
    }
    final host = ref.read(klavidorHostProvider);
    final target = ref.read(syncProvider).settings?.klavidor;
    final live = _live;
    final moved = target != null && (target.home.url != _liveHome || target.deviceId != _liveDevice);
    if (live != null && (!_front || host == null || target == null || !identical(host, _liveHost) || moved)) {
      _live = null;
      // A host that was retired is held no longer
      _liveHost = null;
      unawaited(live.stop());
    }
    if (_front && host != null && target != null && _live == null && !ref.read(offlineProvider)) {
      _liveHost = host;
      _liveHome = target.home.url;
      _liveDevice = target.deviceId;
      if (!identical(host, _trustChecked)) {
        _trustChecked = host;
        unawaited(_upgradeTrust(host, target));
      }
      _live = KmLive(
        upgrade: () => _noticing(host.liveUpgrade(_currentTarget(target))),
        connect: (url, {headers = const {}, pin}) async {
          final socket = await _noticing(
            connectWithServerNonce(
              ref.read(liveSocketConnectorProvider),
              url,
              headers: headers,
              // The certificate trusted on this phone since, in place of the saved target's
              pin: ref.read(certificatePinsProvider).trustedFor(url, pin),
              resign: () => host.liveUpgrade(_currentTarget(target)),
            ),
          );
          _lost = 0;
          // Whatever changed while no socket was open
          if (mounted) ref.read(syncProvider.notifier).requestSync();
          return socket;
        },
        onFrame: _frame,
        clock: ref.read(clockProvider),
      )..start();
    }
  }

  /// Looks after this phone's trust while the account is open. A phone trusted by an earlier version holds a key of an
  /// earlier kind: its copy of the account key moves to one of the kind made now, and the old key goes
  /// (`KmTrust.upgrade`). A key that stopped working, as one does when the screen lock is removed, is made again with a
  /// new copy. So is one that opens with no key here, as a server restored from an older backup holds: a phone that
  /// makes version 3 keys reads the copy each time to see. Only the home server holds that copy. Nothing is touched
  /// while a replacement of the vault key may still need one of the keys. A failure is tried again the next time the
  /// vault opens.
  Future<void> _upgradeTrust(KmHost host, KlavidorTarget target) async {
    try {
      final trust = ref.read(klavidorTrustProvider);
      final keys = ref.read(deviceKeysProvider);
      final rotations = ref.read(klavidorRotationsProvider);
      final tag = kmTrustTag(ref.read(vaultControllerProvider).vault.id, target.accountId);
      final reads = trust.wrapper.makesTrust3;
      // With a key that works there is nothing to ask the server about, on a phone that makes no version 3 key
      if (!reads && !await trust.needsUpgrade(tag) && await kmTrustKeyUsable(keys, tag)) return;
      Future<Object?> pending() => rotations.pending(host.values);
      Future<bool> mayMove() => rotationTrustFree(host.values, pending);
      await settleRotationTrustKeys(host.values, trust.wrapper, pending: pending);
      if (!await mayMove()) return;
      final older = await trust.needsUpgrade(tag);
      final works = await kmTrustKeyUsable(keys, tag);
      if (!older && works && !reads) return;
      var dead = false;
      await host.withAccount<void>(target, (connection, account) async {
        if (connection.server != Uri.parse(target.home.url)) return;
        final accountId = uuidBytes(account.accountId);
        final deviceId = uuidBytes(target.deviceId);
        // With a key that works, upgrade moves or mends the copy, and reads no more when there is nothing to do
        if (older || works) {
          await connection.call(
            (token) => trust.upgrade(
              api: connection.api,
              server: connection.server,
              token: token,
              tag: tag,
              rootKey: account.rootKey,
              accountId: accountId,
              deviceId: deviceId,
              keyVersion: account.keyVersion,
              mayMove: mayMove,
            ),
          );
          // It moved nothing and the keys it has don't work: the phone has no screen lock now
          dead = older && !await kmTrustKeyUsable(keys, tag) && await trust.holdsKey(tag);
          return;
        }
        // Only a phone the server keeps a copy for was trusted
        final copy = await connection.call((token) => connection.api.keyCopy(connection.server, token));
        if (copy == null) return;
        try {
          await connection.call(
            (token) => trust.trust(
              api: connection.api,
              server: connection.server,
              token: token,
              tag: tag,
              rootKey: account.rootKey,
              accountId: accountId,
              deviceId: deviceId,
              keyVersion: account.keyVersion,
              mayMove: mayMove,
            ),
          );
        } on KmTrustUnavailable {
          // No screen lock now: the copy stays, and the next open with one makes the key again
          dead = true;
        }
      });
      if (dead && mounted) {
        ref.read(toastsProvider.notifier).show(ref.read(messagesProvider).t('klavidor.trust.dead'), severity: ToastSeverity.error);
      }
    } on Object catch (error) {
      debugPrint('Looking after this phone’s trust failed: $error');
    }
  }

  /// Waits for one step of an attempt. The second attempt in a row that fails asks for one sync: only a sync finds out
  /// that the server is down and moves to the vault's next one, where the attempts after it then go.
  Future<T> _noticing<T>(Future<T> step) async {
    try {
      return await step;
    } on Object {
      if (++_lost == failoverFailures && mounted) ref.read(syncProvider.notifier).requestSync();
      rethrow;
    }
  }

  /// A certificate was taken back: the socket may rest on it, so it is closed and opened anew.
  void _takenBack(String _) => _restart();

  void _restart() {
    final live = _live;
    if (live == null) return;
    _live = null;
    _liveHost = null;
    unawaited(live.stop());
    _update();
  }

  /// The target as it is now, for an attempt made after the settings changed.
  KlavidorTarget _currentTarget(KlavidorTarget fallback) => ref.read(syncProvider).settings?.klavidor ?? fallback;

  void _frame(KmLiveFrame frame) {
    if (!mounted) {
      return;
    }
    switch (frame) {
      case KmLiveFrame.sync:
        // What the spaces were read as a moment ago may be what changed
        _liveHost?.reads?.forget();
        ref.read(syncProvider.notifier).requestSync(changed: true);
      case KmLiveFrame.approval:
        unawaited(ref.read(klavidorApprovalsProvider.notifier).refresh());
    }
  }

  @override
  void dispose() {
    _pins.unlisten(_takenBack);
    final live = _live;
    _live = null;
    if (live != null) {
      unawaited(live.stop());
    }
    _lifecycle.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
