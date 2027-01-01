/// The screens of the move to Klavidor Server: the one before anything is written, which says what moves and what
/// stays; the progress by step with counts; and the result, which says what moved and what happened to the old store.
///
/// The sheet is a view of [klavidorMoveProvider]: closing it never stops the move, which the provider holds, and
/// opening it again shows where the move stands. Nothing is written by the first screen; Not now closes it.
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../crypto/account/encoding.dart' show Owner;
import '../../i18n/messages.dart';
import '../../platform/network.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import 'certificate_trust.dart';
import 'klavidor/km_models.dart';
import 'klavidor/km_move_end.dart';
import 'klavidor/km_move_old_store.dart';
import 'klavidor/km_move_plan.dart';
import 'klavidor/km_move_record.dart';
import 'klavidor/km_move_server.dart';
import 'klavidor_move.dart';
import 'removal_guard.dart';
import 'sync.dart';
import 'sync_merge.dart';
import 'sync_messages.dart';
import 'sync_sheet_frame.dart';
import 'sync_store.dart';
import 'vaultwarden/vaultwarden_sign_in_sheet.dart';
import 'vaultwarden/vw_move_read.dart' show VwSyncError, VwSyncIssue;

/// What the first screen counts: the vault's own entries by kind, and the files its notes name. The owner only
/// decides the items' ids, so counting needs none of the account.
({Map<String, int> byKind, int files}) kmMovePreview(Lists own) {
  final plan = planKmMove(own, Owner.user('00000000-0000-4000-8000-000000000000'));
  return (byKind: plan.byKind, files: plan.files.length);
}

/// "3 notes", "40 codes": [count] entries of [kind], with the word in the app's language.
String moveKindText(BuildContext context, String kind, int count) =>
    context.t('klavidor.move.kind.$kind', {'n': count == 1 ? 'one' : 'other', 'count': count});

String _filesText(BuildContext context, int count) => context.t('klavidor.move.files', {'n': count == 1 ? 'one' : 'other', 'count': count});

/// What a move that stopped says: a move's own refusal, or the old store's or the server's problem.
String kmMoveProblemText(BuildContext context, Object error) => switch (error) {
  KmMoveError(:final issue, :final detail) => context.t('klavidor.move.problem.${issue.name}', {
    'note': detail == null ? '' : ' ($detail)',
  }),
  KmMoveEdited() => context.t('klavidor.move.problem.edited'),
  _ => problemText(context, problemOf(error)),
};

/// The WebDAV folder a move reads may be what [error] couldn't reach, over a certificate that changed: it is asked about
/// here, and the move goes on once the person trusted it.
class KlavidorMoveCertificate extends ConsumerWidget {
  const KlavidorMoveCertificate({super.key, required this.error});

  final Object error;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final url = ref.watch(syncProvider.select((sync) => sync.settings?.personal?.dav.url));
    if (url == null || problemOf(error) != SyncProblem.network || ref.watch(offlineProvider)) return const SizedBox.shrink();
    return CertificateTrust(key: ObjectKey(error), url: url, onTrusted: () => unawaited(ref.read(klavidorMoveProvider.notifier).resume()));
  }
}

/// Opens the move's sheet for [target], the Klavidor Server the person just signed in to.
Future<void> showKlavidorMoveSheet(BuildContext context, KlavidorTarget target) => showAppBottomSheet<void>(
  context,
  label: context.t('klavidor.move.title'),
  builder: (context) => KlavidorMoveSheet(target: target),
);

const _steps = [KmMoveStep.sync, KmMoveStep.copy, KmMoveStep.files, KmMoveStep.check, KmMoveStep.oldStore];

class KlavidorMoveSheet extends ConsumerStatefulWidget {
  const KlavidorMoveSheet({super.key, required this.target});

  final KlavidorTarget target;

  @override
  ConsumerState<KlavidorMoveSheet> createState() => _KlavidorMoveSheetState();
}

class _KlavidorMoveSheetState extends ConsumerState<KlavidorMoveSheet> {
  var _confirmed = false;

  void _start() {
    setState(() => _confirmed = true);
    unawaited(ref.read(klavidorMoveProvider.notifier).start(widget.target));
  }

  @override
  Widget build(BuildContext context) {
    final move = ref.watch(klavidorMoveProvider);
    if (!_confirmed && !move.running && !move.unfinished) {
      return _before(context);
    }
    if (move.running || move.unfinished) {
      return _progress(context, move);
    }
    return SyncSheetFrame(
      icon: const Icon(Icons.check_circle_outline_rounded),
      title: context.t('klavidor.move.result.title'),
      actions: [FilledButton(onPressed: () => Navigator.of(context).pop(), child: Text(context.t('export.close')))],
      children: const [KlavidorMoveResult()],
    );
  }

  Widget _before(BuildContext context) {
    final settings = ref.watch(syncProvider).settings;
    final source = settings == null ? null : kmMoveSourceOf(settings);
    final preview = kmMovePreview(scopeLists(ref.watch(vaultControllerProvider.select((s) => s.lists)), null));
    final fate = switch (source?.name) {
      vaultwardenSource => 'klavidor.move.fate.vaultwarden',
      webdavSource => 'klavidor.move.fate.webdav',
      _ => null,
    };
    return SyncSheetFrame(
      icon: const Icon(Icons.drive_file_move_outline),
      title: context.t('klavidor.move.title'),
      actions: [
        TextButton(
          style: inheritButtonStyle(context),
          onPressed: () => Navigator.of(context).pop(),
          child: Text(context.t('klavidor.move.later')),
        ),
        FilledButton(onPressed: source == null ? null : _start, child: Text(context.t('klavidor.move.start'))),
      ],
      children: [
        SheetText(context.t('klavidor.move.body')),
        Text(context.t('klavidor.move.moves'), style: AppType.h6),
        if (preview.byKind.isEmpty && preview.files == 0)
          SheetText(context.t('klavidor.move.nothing'))
        else
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 4,
            children: [
              for (final MapEntry(:key, :value) in preview.byKind.entries) Text(moveKindText(context, key, value)),
              if (preview.files > 0) Text(_filesText(context, preview.files)),
            ],
          ),
        if (fate != null) SheetText(context.t(fate)),
      ],
    );
  }

  Widget _progress(BuildContext context, KmMoveState move) {
    final current = move.step ?? move.record?.step ?? KmMoveStep.sync;
    final index = _steps.indexOf(current);
    final error = move.error;
    return SyncSheetFrame(
      icon: const Icon(Icons.drive_file_move_outline),
      title: context.t('klavidor.move.progress.title'),
      actions: [
        if (error != null && !move.running)
          FilledButton(
            // [start] resumes, and keeps the target first when the settings lost it
            onPressed: () => unawaited(ref.read(klavidorMoveProvider.notifier).start(widget.target)),
            child: Text(context.t('klavidor.move.retry')),
          ),
        TextButton(
          style: inheritButtonStyle(context),
          onPressed: () => Navigator.of(context).pop(),
          child: Text(context.t('export.close')),
        ),
      ],
      children: [
        for (var i = 0; i < _steps.length; i++)
          Row(
            spacing: 8,
            children: [
              SizedBox(
                width: 20,
                height: 20,
                child: i < index
                    ? const Icon(Icons.check_rounded, size: 20)
                    : i == index && move.running
                    ? const CircularProgressIndicator(strokeWidth: 2)
                    : const SizedBox.shrink(),
              ),
              Expanded(
                child: Text(
                  context.t('klavidor.move.step.${_steps[i].name}'),
                  style: AppType.body1.copyWith(fontWeight: i == index ? FontWeight.w600 : FontWeight.w400),
                ),
              ),
              if (i == index && move.running && move.total > 1)
                Text(context.t('klavidor.move.step.count', {'done': move.done, 'total': move.total})),
            ],
          ),
        if (error != null) _error(context, error),
        SheetText(context.t('klavidor.move.progress.hint')),
      ],
    );
  }

  /// What stopped the move, and, for the removal guard's question, its two answers.
  Widget _error(BuildContext context, Object error) {
    final move = ref.read(klavidorMoveProvider.notifier);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        AppAlert(severity: AlertSeverity.error, child: Text(kmMoveProblemText(context, error))),
        KlavidorMoveCertificate(error: error),
        if (needsVaultwardenSignIn(error)) const VaultwardenSignInButton(),
        if (error is VwSyncError && error.issue == VwSyncIssue.removals) ...[
          SheetText(context.t('sync.removals.body', {'count': error.count})),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              FilledButton.tonal(
                onPressed: () => unawaited(move.resume(choice: RemovalChoice.keep)),
                child: Text(context.t('sync.removals.keep')),
              ),
              TextButton(
                style: TextButton.styleFrom(foregroundColor: context.palette.error),
                onPressed: () => unawaited(move.resume(choice: RemovalChoice.remove)),
                child: Text(context.t('sync.removals.remove')),
              ),
            ],
          ),
        ],
      ],
    );
  }
}

/// What a finished move left, in words: what moved by kind and files, what happened to the old store, and what was
/// left. Shown by the sheet and by Settings.
class KlavidorMoveResult extends ConsumerWidget {
  const KlavidorMoveResult({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final record = ref.watch(klavidorMoveProvider.select((s) => s.record));
    final result = record?.result;
    if (record == null || !record.isDone || result == null) {
      return const SizedBox.shrink();
    }
    final moved = result['moved'];
    final parts = [
      if (moved is Map<String, Object?>)
        for (final MapEntry(:key, :value) in moved.entries)
          if (value is int) moveKindText(context, key, value),
      if (result['files'] case final int files when files > 0) _filesText(context, files),
    ];
    final oldStore = result['oldStore'];
    final skipped = result['skipped'];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        if (parts.isNotEmpty) Text(context.t('klavidor.move.result.moved', {'list': parts.join(', ')})),
        if (KmOldStore.parse(oldStore) case final old?) SheetText(context.t('klavidor.move.result.${old.name}')),
        if (skipped is int && skipped > 0)
          SheetText(context.t('klavidor.move.result.skipped', {'n': skipped == 1 ? 'one' : 'other', 'count': skipped})),
      ],
    );
  }
}
