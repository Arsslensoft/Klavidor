import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/providers.dart';
import '../../core/toasts.dart';
import '../../i18n/messages.dart';
import '../../platform/call_verify.dart';
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import '../../vault/vault_providers.dart';
import '../settings/prefs.dart';

/// Current native Call Verify status, refreshed after every native sync.
final callVerifyStatusProvider = FutureProvider.autoDispose<CallVerifyStatus>((ref) {
  ref.watch(callVerifySyncRevisionProvider);
  return ref.watch(callVerifyPlatformProvider).status();
});

bool get _ios => defaultTargetPlatform == TargetPlatform.iOS;

/// Settings › Call verify: configures the isolated hardware-sealed widget copy
/// (`call_verify.copy`) for the active non-hidden vault, chooses between the
/// default biometric/device-lock reveal sheet and opt-in instant reveal while
/// unlocked, and explains how to add the Home Screen widget, Lock Screen
/// widget / Control Center control (iOS) or Quick Settings tile (Android).
Future<void> showCallVerifySettingsSheet(BuildContext context) =>
    showAppBottomSheet<void>(context, label: context.t('callVerify.title'), builder: (_) => const _CallVerifySettingsSheet());

class _CallVerifySettingsSheet extends ConsumerWidget {
  const _CallVerifySettingsSheet();

  /// Disables `callVerify` on any other stored vault so two vaults never
  /// silently ping-pong ownership of the phone's single widget slot.
  void _clearOtherVaults(WidgetRef ref, String keepVaultId) {
    final store = ref.read(keyValueStoreProvider);
    final registry = ref.read(vaultRegistryProvider);
    for (final id in registry.allVaultIds()) {
      if (id == keepVaultId) continue;
      final key = registry.vaultKey(prefsKey, id);
      final parsed = Prefs.parse(store.getItem(key));
      if (parsed.callVerify || parsed.callVerifyInstant) {
        store.setItem(key, jsonEncode(parsed.copyWith(callVerify: false, callVerifyInstant: false).toJson()));
      }
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final p = context.palette;
    final state = ref.watch(vaultControllerProvider);
    final vault = state.vault;
    final prefs = ref.watch(prefsProvider);
    final prefsNotifier = ref.read(prefsProvider.notifier);
    final status = ref.watch(callVerifyStatusProvider).value ?? CallVerifyStatus.unsupported;
    final hidden = vault.hidden;
    final anotherActive = status.activeVaultId != null && status.activeVaultId != vault.id;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DialogHeading(icon: const Icon(Icons.verified_user_outlined), title: context.t('callVerify.title')),
        Flexible(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                Text(context.t(_ios ? 'callVerify.intro.ios' : 'callVerify.intro'), style: AppType.body2.copyWith(color: p.textSecondary)),
                if (hidden)
                  AppAlert(severity: AlertSeverity.warning, child: Text(context.t('callVerify.hiddenBlocked')))
                else ...[
                  if (anotherActive && !prefs.callVerify)
                    AppAlert(severity: AlertSeverity.info, child: Text(context.t('callVerify.replacesOtherVault'))),
                  if (status.supported && !status.hasDeviceLock && !prefs.callVerifyInstant)
                    AppAlert(severity: AlertSeverity.warning, child: Text(context.t('callVerify.noDeviceLock')))
                  // iPhone has no reveal sheet to unlock with a PIN: a tap there opens the app
                  else if (!_ios && status.supported && !status.biometrics && status.deviceCredential)
                    AppAlert(severity: AlertSeverity.info, child: Text(context.t('callVerify.pinFallback'))),
                  Group(
                    children: [
                      GroupRow(
                        first: true,
                        icon: const Icon(Icons.widgets_outlined),
                        primary: context.t('callVerify.enable'),
                        secondary: context.t('callVerify.enable.hint', {'count': state.safeCodes.length}),
                        control: Switch(
                          value: prefs.callVerify,
                          onChanged: (on) {
                            if (on) {
                              _clearOtherVaults(ref, vault.id);
                              clearCallVerifyRemoval(ref.read(keyValueStoreProvider), vault.id);
                            }
                            prefsNotifier.update(
                              (cur) => cur.copyWith(callVerify: on, callVerifyInstant: on ? cur.callVerifyInstant : false),
                            );
                            if (!on) {
                              final platform = ref.read(callVerifyPlatformProvider);
                              final store = ref.read(keyValueStoreProvider);
                              final revision = ref.read(callVerifySyncRevisionProvider.notifier);
                              final toasts = ref.read(toastsProvider.notifier);
                              final errorMsg = context.t('callVerify.removeFailed');
                              unawaited(
                                removeCallVerifyVaultReliably(platform, store, vault.id, onDone: revision.bump).then((ok) {
                                  if (!ok) toasts.show(errorMsg, severity: ToastSeverity.error);
                                }),
                              );
                            }
                          },
                        ),
                      ),
                      if (prefs.callVerify)
                        GroupRow(
                          icon: const Icon(Icons.bolt_rounded),
                          primary: context.t('callVerify.instant'),
                          secondary: context.t('callVerify.instant.hint'),
                          control: Switch(
                            value: prefs.callVerifyInstant,
                            onChanged: (on) {
                              prefsNotifier.update((cur) => cur.copyWith(callVerifyInstant: on));
                            },
                          ),
                        ),
                    ],
                  ),
                  AppAlert(
                    severity: prefs.callVerifyInstant ? AlertSeverity.warning : AlertSeverity.info,
                    child: Text(
                      context.t(
                        prefs.callVerifyInstant
                            ? 'callVerify.securityInstant'
                            : _ios
                            ? 'callVerify.securityBiometric.ios'
                            : 'callVerify.securityBiometric',
                      ),
                    ),
                  ),
                  SectionLabel(context.t('callVerify.howToAdd')),
                  Text(
                    context.t(_ios ? 'callVerify.howToAdd.ios' : 'callVerify.howToAdd.android'),
                    style: AppType.body2.copyWith(color: p.textSecondary),
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }
}
