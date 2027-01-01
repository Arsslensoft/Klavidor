/// Whether to use new addresses of the person's server. The sync host asks (`KmHost.confirmHomeChange`) before it takes
/// any address it doesn't know, or a move of the vault's home: the old list stays, and nothing is sent to a new address,
/// until the person agrees. A question left open when the vault locks is a no, and so is a closed dialog; a change said no
/// to is not asked about again until the next unlock.
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import 'klavidor/km_failover.dart' show KmHomeChange;

/// The question waiting for the person's answer, or null.
class KmHomeQuestion {
  KmHomeQuestion(this.change);

  final KmHomeChange change;
  final _answer = Completer<bool>();

  void _complete(bool agreed) {
    if (!_answer.isCompleted) _answer.complete(agreed);
  }
}

final klavidorHomeChangeProvider = NotifierProvider<KlavidorHomeChanges, KmHomeQuestion?>(KlavidorHomeChanges.new);

class KlavidorHomeChanges extends Notifier<KmHomeQuestion?> {
  KmHomeQuestion? _open;
  final _refused = <String>{};

  @override
  KmHomeQuestion? build() {
    // Another vault, or a lock
    ref.watch(vaultControllerProvider.select((state) => state.session));
    ref.onDispose(() {
      _open?._complete(false);
      _open = null;
      _refused.clear();
    });
    return null;
  }

  /// Puts [change] to the person; true only when they agree. False at once for one they refused since the unlock, while
  /// another waits, and with the vault locked: it is asked again at a later sync.
  Future<bool> ask(KmHomeChange change) {
    if (ref.read(vaultControllerProvider).session == null || _open != null || _refused.contains(change.key)) {
      return Future.value(false);
    }
    final question = _open = KmHomeQuestion(change);
    state = question;
    return question._answer.future;
  }

  /// The person's answer to [question]; ignored once it no longer waits.
  void answer(KmHomeQuestion question, bool agreed) {
    if (!identical(_open, question)) return;
    _open = null;
    state = null;
    if (!agreed) _refused.add(question.change.key);
    question._complete(agreed);
  }
}

/// Shows which address the vault uses and which new ones the server names.
Future<bool> showKlavidorHomeChange(BuildContext context, KmHomeChange change) => showConfirmDialog(
  context,
  icon: const Icon(Icons.dns_outlined),
  title: context.t('klavidor.home.change.title'),
  body: Column(
    mainAxisSize: MainAxisSize.min,
    crossAxisAlignment: CrossAxisAlignment.start,
    spacing: 8,
    children: [
      Text(context.t('klavidor.home.change.current', {'address': '${change.oldHome}'})),
      if (change.movesHome) Text(context.t('klavidor.home.change.moves', {'address': '${change.newHome}'})),
      if (change.added.isNotEmpty) ...[
        Text(context.t('klavidor.home.change.added')),
        for (final address in change.added) Text('$address', style: AppType.mono(fontSize: 13, color: context.palette.text)),
      ],
      // A move in between wasn't seen, so this one can't be traced back to the home this phone knows
      if (!change.unbrokenChain)
        Text(context.t('klavidor.home.change.missed'), style: AppType.body2.copyWith(color: context.palette.error)),
      Text(context.t('klavidor.home.change.warning')),
    ],
  ),
  confirmLabel: context.t('klavidor.home.change.use'),
  cancelLabel: context.t('klavidor.home.change.keep'),
);
