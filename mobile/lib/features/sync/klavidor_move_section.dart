/// What Settings › Sync adds for a vault that moves to Klavidor Server: a move that hasn't finished, with Try again, and
/// the result of the last one.
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../ui/ui.dart';
import 'klavidor_move.dart';
import 'klavidor_move_sheet.dart';
import 'vaultwarden/vaultwarden_sign_in_sheet.dart';

class KlavidorMoveSection extends ConsumerWidget {
  const KlavidorMoveSection({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final move = ref.watch(klavidorMoveProvider);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        if (move.unfinished) ...[
          AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.move.unfinished'))),
          if (move.error case final error?) ...[
            AppAlert(severity: AlertSeverity.error, child: Text(kmMoveProblemText(context, error))),
            KlavidorMoveCertificate(error: error),
            if (needsVaultwardenSignIn(error)) const Align(alignment: AlignmentDirectional.centerStart, child: VaultwardenSignInButton()),
          ],
          if (move.running)
            LinearProgressIndicator(semanticsLabel: context.t('klavidor.move.progress.title'))
          else
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: FilledButton.tonal(
                onPressed: () => unawaited(ref.read(klavidorMoveProvider.notifier).resume()),
                child: Text(context.t('klavidor.move.retry')),
              ),
            ),
        ],
        const KlavidorMoveResult(),
      ],
    );
  }
}
