// The items of the vault's own entries that sync holds back (`KmHost.heldItems`): no write signature of this account or no
// signed list of the vault vouches for them, so they are in no list the person sees. Each says why, shows what it holds
// before it can be kept, and can go back to the version accepted before or be deleted, as the held items of a space are in
// its sheet. Those that carry no signature at all are asked about together ([KlavidorHeldAll]) instead, where a name opens
// the item. Below them are the newer versions a key replacement displaced (`KmHost.lostVersions`).
// Nothing shows while there are none.
import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../settings/prefs.dart';
import '../spaces/held_content_view.dart';
import '../vault/owner_check.dart';
import 'klavidor/km_cache.dart' show KmHeldWhy, KmLostVersion;
import 'klavidor/km_models.dart';
import 'klavidor/km_sync.dart' show KmHeldContent, KmHeldError, KmHeldItem, KmHeldProblem;
import 'klavidor_held_all.dart';
import 'sync.dart';
import 'sync_store.dart';

/// The held items of the vault that syncs with [target], in its sync sheet.
class KlavidorHeldSection extends ConsumerStatefulWidget {
  const KlavidorHeldSection({super.key, required this.target, required this.disabled});

  final KlavidorTarget target;

  /// While the sheet is busy or offline: nothing is sent then.
  final bool disabled;

  static ValueKey<String> showKey(String id) => ValueKey('klavidor-held-show-$id');

  static ValueKey<String> keepKey(String id) => ValueKey('klavidor-held-keep-$id');

  static ValueKey<String> goBackKey(String id) => ValueKey('klavidor-held-back-$id');

  static ValueKey<String> deleteKey(String id) => ValueKey('klavidor-held-delete-$id');

  @override
  ConsumerState<KlavidorHeldSection> createState() => _KlavidorHeldSectionState();
}

class _KlavidorHeldSectionState extends ConsumerState<KlavidorHeldSection> {
  List<KmHeldItem> _held = const [];
  List<KmLostVersion> _lost = const [];

  /// What each held item looked at holds; null when it can't be opened.
  final _shown = <String, KmHeldContent?>{};

  /// The items the one question covers, each with the `seen` of the copy it had when it was listed, or null for one that
  /// can't be opened.
  Map<String, String?> _asked = const {};

  /// The `seen` already read of each item at its revision: there can be hundreds, and every run reads the list again.
  final _seenOf = <String, ({int revision, String? seen})>{};

  /// Items without a signature are not expected in this vault.
  var _unexpected = false;

  /// The items of the question that were opened.
  final _opened = <String>{};

  /// The person put the question off: it is asked again the next time the sheet opens.
  var _later = false;

  /// How many items "Keep all" could not keep.
  var _waiting = 0;

  /// The words for what went wrong, or null.
  String? _problem;
  var _busy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_read());
  }

  Future<void> _read() async {
    final host = ref.read(klavidorHostProvider);
    if (host == null) return;
    try {
      final held = await host.heldItems();
      final asked = <String, String?>{};
      for (final item in held) {
        if (item.deleted || item.why != KmHeldWhy.noSignature) continue;
        var known = _seenOf[item.id];
        if (known == null || known.revision != item.revision) {
          known = (revision: item.revision, seen: (await host.heldContent(item.id))?.seen);
          _seenOf[item.id] = known;
        }
        asked[item.id] = known.seen;
      }
      final unexpected = asked.isNotEmpty && await host.heldUnsignedUnexpected();
      if (mounted) {
        setState(() {
          _held = held;
          _asked = asked;
          _unexpected = unexpected;
        });
      }
      final lost = await host.lostVersions();
      if (mounted) setState(() => _lost = lost);
    } catch (_) {
      // The cache can't be read, as when the vault is locking: nothing is offered
    }
  }

  Future<void> _show(KmHeldItem item) async {
    final host = ref.read(klavidorHostProvider);
    if (host == null) return;
    setState(() => _problem = null);
    try {
      final content = await host.heldContent(item.id);
      if (mounted) setState(() => _shown[item.id] = content);
    } catch (_) {
      if (mounted) setState(() => _problem = 'klavidor.held.failed');
    }
  }

  /// Runs [action], says what went wrong, and reads the lists again.
  Future<void> _change(Future<void> Function() action) async {
    setState(() {
      _busy = true;
      _problem = null;
      _waiting = 0;
    });
    try {
      await action();
    } on KmHeldError catch (e) {
      // What is held changed since it was looked at: it is looked at again
      _shown.clear();
      _seenOf.clear();
      _opened.clear();
      if (mounted) setState(() => _problem = e.problem == KmHeldProblem.unread ? 'klavidor.held.unread' : 'klavidor.held.failed');
    } catch (_) {
      if (mounted) setState(() => _problem = 'klavidor.held.failed');
    }
    await _read();
    if (mounted) setState(() => _busy = false);
  }

  /// Keeps the item as it was looked at ([seen]), goes back to the version accepted before (neither), or deletes it.
  Future<void> _release(KmHeldItem item, {required bool keep, String? seen}) async {
    final host = ref.read(klavidorHostProvider);
    if (host == null) return;
    if (!keep) {
      final confirmed = await showConfirmDialog(
        context,
        title: context.t('space.held.delete'),
        body: Text(context.t('klavidor.held.deleteConfirm')),
        confirmLabel: context.t('space.held.delete'),
        cancelLabel: context.t('changePw.cancel'),
      );
      if (!confirmed || !mounted) return;
    }
    final lastSyncAt = ref.read(syncProvider).status[klavidorScope]?.lastSyncAt;
    final store = ref.read(syncProvider.notifier);
    await _change(() async {
      if (keep) {
        await host.keepHeld(widget.target, item.id, seen: seen, lastSyncAt: lastSyncAt);
      } else {
        await host.deleteHeld(widget.target, item.id, lastSyncAt: lastSyncAt);
      }
      // The next run merges what was kept, or removes this phone's copy of what was deleted
      store.requestSync();
    });
  }

  /// Writes every item of the question again, in one run, as it was when it was listed.
  Future<void> _keepAll() async {
    final host = ref.read(klavidorHostProvider);
    if (host == null) return;
    final shown = Map.of(_asked);
    final lastSyncAt = ref.read(syncProvider).status[klavidorScope]?.lastSyncAt;
    final store = ref.read(syncProvider.notifier);
    var left = const <String>[];
    await _change(() async {
      left = await host.keepAllHeld(widget.target, shown, lastSyncAt: lastSyncAt);
      // What stays held is read again
      _shown.clear();
      _seenOf.clear();
      _opened.clear();
      // The next run merges what was kept
      store.requestSync();
    });
    if (left.isNotEmpty && mounted) setState(() => _waiting = left.length);
  }

  void _open(KmHeldItem item) {
    setState(() {
      if (!_opened.remove(item.id)) _opened.add(item.id);
    });
    if (!item.deleted && _opened.contains(item.id) && !_shown.containsKey(item.id)) unawaited(_show(item));
  }

  Future<void> _saveLost(KmLostVersion version) async {
    final host = ref.read(klavidorHostProvider);
    final entry = lostEntry(version);
    if (host == null || entry == null) return;
    final vault = ref.read(vaultControllerProvider.notifier);
    var saved = false;
    await _change(() async {
      saved = await vault.saveLostVersion(entry);
      if (saved) await host.forgetLost(version.id);
    });
    if (!saved && mounted) setState(() => _problem = 'held.lost.cantSave');
  }

  bool _canSaveLost(KmLostVersion version) => switch (lostEntry(version)) {
    final entry? => ref.read(vaultControllerProvider.notifier).canSaveLostVersion(entry),
    null => false,
  };

  Future<void> _forgetLost(KmLostVersion version) async {
    final host = ref.read(klavidorHostProvider);
    if (host != null) await _change(() => host.forgetLost(version.id));
  }

  Future<bool> _mayReveal() async {
    if (!ref.read(prefsProvider).askBeforeSecret) return true;
    return mounted && await ref.read(ownerCheckProvider)(context, ref, context.t('history.reveal.confirm'));
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    // A run may hold an item, or take one in
    ref.listen(syncProvider.select((state) => state.status[klavidorScope]), (_, _) => unawaited(_read()));
    final running = ref.watch(syncProvider.select((state) => state.running));
    final disabled = _busy || widget.disabled || running;
    final asked = [
      for (final item in _held)
        if (!_later && _asked.containsKey(item.id)) item,
    ];
    final oneByOne = [
      for (final item in _held)
        if (!_asked.containsKey(item.id)) item,
    ];
    if (asked.isEmpty && oneByOne.isEmpty && _lost.isEmpty && _problem == null && _waiting == 0) return const SizedBox.shrink();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        if (asked.isNotEmpty || oneByOne.isNotEmpty)
          Text(
            context.t('space.held.title'),
            style: AppType.body1.copyWith(color: p.text, fontWeight: FontWeight.w600),
          ),
        if (_problem case final problem?) AppAlert(severity: AlertSeverity.error, child: Text(context.t(problem))),
        if (_waiting > 0) AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.held.all.left', {'count': _waiting}))),
        if (asked.isNotEmpty)
          KlavidorHeldAll(
            items: [for (final item in asked) (id: item.id, name: item.name)],
            opened: _opened,
            detail: (id) => _item(context, asked.firstWhere((item) => item.id == id), disabled, named: false),
            unexpected: _unexpected,
            disabled: disabled,
            onOpen: (id) => _open(asked.firstWhere((item) => item.id == id)),
            onKeepAll: () => unawaited(_keepAll()),
            onLater: () => setState(() => _later = true),
          ),
        if (oneByOne.isNotEmpty) ...[
          Text(context.t('klavidor.held.body'), style: AppType.caption.copyWith(color: p.textSecondary)),
          for (final item in oneByOne) ..._item(context, item, disabled),
        ],
        LostVersions(
          lost: _lost,
          busy: disabled,
          canSave: _canSaveLost,
          onSave: (version) => unawaited(_saveLost(version)),
          onForget: (version) => unawaited(_forgetLost(version)),
          hidden: false,
          mayReveal: _mayReveal,
        ),
      ],
    );
  }

  /// One held item: why, what it holds once shown, and what can be done with it. Its name is left to the question when not
  /// [named].
  List<Widget> _item(BuildContext context, KmHeldItem item, bool disabled, {bool named = true}) {
    final caption = AppType.caption.copyWith(color: context.palette.textSecondary);
    final looked = _shown.containsKey(item.id);
    final content = _shown[item.id];
    return [
      if (named) Text(context.t('space.held.item', {'named': item.name == null ? 'no' : 'yes', 'name': item.name ?? ''})),
      Text(heldWhyText(context, item.why), style: caption),
      if (item.deleted) Text(context.t('space.held.deletion'), style: caption),
      if (!item.deleted && !item.canKeep && !looked) Text(context.t('space.held.unseen'), style: caption),
      if (content != null)
        HeldContentView(
          // What was revealed of one copy isn't shown of another
          key: ValueKey('klavidor-held-content-${item.id}-${content.seen}'),
          kind: content.kind,
          entry: content.entry,
          footer: context.t('space.held.notChecked'),
          hidden: false,
          mayReveal: _mayReveal,
        ),
      if (content == null && (looked || item.deleted))
        if (!item.canKeep)
          Text(context.t('space.held.cantKeep'), style: caption)
        else if (looked)
          Text(context.t('space.held.unopened'), style: caption),
      if (!item.deleted && !looked)
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: OutlinedButton(
            key: KlavidorHeldSection.showKey(item.id),
            onPressed: disabled ? null : () => unawaited(_show(item)),
            child: Text(context.t('space.held.show')),
          ),
        ),
      OverflowBar(
        alignment: MainAxisAlignment.end,
        spacing: 8,
        overflowSpacing: 8,
        children: [
          TextButton(
            key: KlavidorHeldSection.deleteKey(item.id),
            onPressed: disabled ? null : () => unawaited(_release(item, keep: false)),
            child: Text(context.t('space.held.delete')),
          ),
          if (item.canKeep)
            OutlinedButton(
              key: KlavidorHeldSection.goBackKey(item.id),
              onPressed: disabled ? null : () => unawaited(_release(item, keep: true)),
              child: Text(context.t('space.held.goBack')),
            ),
          if (content != null)
            FilledButton(
              key: KlavidorHeldSection.keepKey(item.id),
              onPressed: disabled ? null : () => unawaited(_release(item, keep: true, seen: content.seen)),
              child: Text(context.t('space.held.keep')),
            ),
        ],
      ),
    ];
  }
}
