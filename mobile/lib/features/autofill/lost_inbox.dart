/// What AutoFill saved while the vault was locked that can't be read on this phone, as after a move to another one: a
/// notice on the vault's page that stays until the person removes them.
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../platform/autofill.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';

/// The inbox files of the open vault that are lost, or null with none.
typedef LostInboxFiles = ({String vaultId, List<String> names});

class LostInbox extends Notifier<LostInboxFiles?> {
  @override
  LostInboxFiles? build() {
    // Another vault, or a locked one, has nothing of this one to say
    ref.watch(vaultControllerProvider.select((state) => state.session));
    return null;
  }

  void found(String vaultId, List<String> names) => state = names.isEmpty ? null : (vaultId: vaultId, names: [...names]);

  /// Removes them, on the person's word.
  Future<void> remove() async {
    final lost = state;
    if (lost == null) return;
    await ref.read(autofillPlatformProvider).clearInbox(lost.vaultId, lost.names);
    if (ref.mounted) state = null;
  }
}

final lostInboxProvider = NotifierProvider<LostInbox, LostInboxFiles?>(LostInbox.new);

class LostInboxNotice extends ConsumerWidget {
  const LostInboxNotice({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final lost = ref.watch(lostInboxProvider);
    if (lost == null) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: AppAlert(
        severity: AlertSeverity.error,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(context.t('autofill.inbox.lost', {'count': lost.names.length})),
            TextButton(
              key: const ValueKey('inbox-lost-remove'),
              onPressed: () => unawaited(ref.read(lostInboxProvider.notifier).remove()),
              child: Text(context.t('autofill.inbox.lost.remove')),
            ),
          ],
        ),
      ),
    );
  }
}
