/// The account's devices, adapted from the design canvas's Devices sheet
/// (add-klavidor-server-sync, task 9.4): each device's name and its last use,
/// or "never"; this phone marked; the device that approved one, with both
/// signed out at once; any other device signed out from the list, or all of
/// them at once; and this phone's trust removed. Over them, the sign-in
/// requests that wait, each opened again in the approval sheet, and the switch
/// that turns such requests off.
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../platform/device_keys.dart';
import '../../platform/security_keys.dart' show SecurityKeyCancelled;
import '../../ui/ui.dart';
import '../../vault/vault_controller.dart';
import 'account/account_support.dart';
import 'klavidor/km_account_changes.dart' show KmAccountError, KmAccountIssue;
import 'klavidor/km_api.dart';
import 'klavidor/km_approvals.dart';
import 'klavidor/km_auth_api.dart';
import 'klavidor/km_models.dart';
import 'klavidor/km_trust.dart';
import 'klavidor/km_two_step_api.dart';
import 'klavidor_approval.dart';
import 'klavidor_flow.dart';
import 'sync_messages.dart';
import 'sync_sheet_frame.dart';
import 'sync_store.dart';

/// Shows the devices of [target]'s account.
Future<void> showKlavidorDevices(BuildContext context) =>
    showAppBottomSheet<void>(context, label: context.t('klavidor.devices.title'), builder: (context) => const KlavidorDevicesSheet());

/// The list, with the actions on it.
class KlavidorDevicesSheet extends ConsumerStatefulWidget {
  const KlavidorDevicesSheet({super.key});

  @override
  ConsumerState<KlavidorDevicesSheet> createState() => _KlavidorDevicesSheetState();
}

class _KlavidorDevicesSheetState extends ConsumerState<KlavidorDevicesSheet> {
  List<KmDevice>? _devices;
  Object? _error;
  String? _notice;
  var _busy = false;
  var _opening = false;

  /// Whether the account takes sign-in requests; null when the server doesn't say.
  bool? _allowRequests;

  /// What may prove the person turning sign-in requests on, while that is asked.
  KmProofWays? _ways;
  var _mode = ProofMode.password;
  var _sent = false;
  final _code = TextEditingController();
  final _password = TextEditingController();

  /// Whether this phone's key still opens the copy the server keeps for it: the server alone can't say "Trusted".
  var _keyWorks = false;

  @override
  void initState() {
    super.initState();
    for (final controller in [_code, _password]) {
      controller.addListener(() => setState(() {}));
    }
    unawaited(_load());
    // One asked since the last sync is listed too
    unawaited(ref.read(klavidorApprovalsProvider.notifier).refresh());
  }

  /// Shows the request [id] in the sheet it first showed in, read again so that one answered or expired since isn't
  /// offered. Opening it changes nothing on the server.
  Future<void> _openRequest(String id) async {
    if (_opening) return;
    _opening = true;
    try {
      await ref.read(klavidorApprovalsProvider.notifier).refresh();
      if (!mounted) return;
      final pending = ref.read(klavidorApprovalsProvider).where((pending) => pending.id == id).firstOrNull;
      if (pending == null) return;
      await showKlavidorApproval(context, pending);
      // A device that was approved is in the list now
      if (mounted) await _load();
    } finally {
      _opening = false;
    }
  }

  Widget _request(KmPendingApproval pending) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    spacing: 2,
    children: [
      Text(
        klavidorRequestTitle(context, pending.deviceKind),
        style: AppType.body1.copyWith(color: context.palette.text, fontWeight: FontWeight.w600),
      ),
      KlavidorCallsItself(name: pending.deviceName),
      SheetText(context.t('klavidor.approval.age', {'minutes': pending.age.inMinutes})),
      Align(
        alignment: AlignmentDirectional.centerStart,
        child: TextButton(
          key: ValueKey('request-${pending.id}'),
          onPressed: _busy ? null : () => _openRequest(pending.id),
          child: Text(context.t('klavidor.devices.request.open')),
        ),
      ),
    ],
  );

  KlavidorTarget? get _target => ref.read(syncProvider).settings?.klavidor;

  /// Runs [action] with a connection to the server in use, then reads the list again.
  Future<void> _run(Future<void> Function(KmConnection connection, KmAuthApi auth) action, {String? done}) async {
    final host = ref.read(klavidorHostProvider);
    final target = _target;
    if (host == null || target == null) return;
    setState(() {
      _busy = true;
      _error = null;
      _notice = null;
    });
    try {
      try {
        await host.withAccount(target, (connection, account) => action(connection, KmAuthApi(connection.api)));
        if (done != null && mounted) _notice = done;
      } catch (e) {
        if (mounted) setState(() => _error = e);
      }
      // Read again whatever happened: the step may have gone through in part
      await host.withAccount(target, (connection, account) async {
        final devices = await connection.call((token) => KmAuthApi(connection.api).devices(connection.server, token));
        final trusted = devices.any((device) => device.current && device.trusted);
        final works = trusted && await _trustKeyWorks(target);
        if (mounted) {
          setState(() {
            _devices = devices;
            _keyWorks = works;
          });
        }
      });
    } catch (e) {
      if (mounted) setState(() => _error ??= e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  void dispose() {
    _code.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<void> _load() => _run((connection, auth) async {
    try {
      final allow = (await klavidorAccountChanges(ref, connection).profile()).allowDeviceRequests;
      if (mounted) _allowRequests = allow;
    } catch (_) {
      // The switch isn't offered
    }
  });

  TypedProof get _typed =>
      switch (resolveProofMode(_mode, passwordAllowed: _ways?.password ?? false, passkeyAllowed: _ways?.passkey ?? false)) {
        ProofMode.password => TypedProof(password: _password.text),
        ProofMode.passkey => const TypedProof(passkey: true),
        ProofMode.code => TypedProof(code: _code.text),
      };

  /// Turning sign-in requests off is free; turning them on takes a proof of the account.
  Future<void> _setRequests(bool allow) async {
    if (!allow) return _applyRequests(false);
    KmProofWays? ways;
    await _run((connection, auth) async => ways = mounted ? await KmProofWays.read(ref, connection) : null);
    final found = ways;
    if (found == null || !mounted) return;
    if (found.none) return _applyRequests(true);
    setState(() {
      _ways = found;
      _mode = found.mode;
      _sent = false;
      _code.clear();
      _password.clear();
    });
  }

  Future<void> _applyRequests(bool allow, {TypedProof? typed}) => _run((connection, auth) async {
    try {
      await klavidorAccountChanges(
        ref,
        connection,
      ).setAllowDeviceRequests(allow, proof: typed != null && mounted ? freshProofOf(context, ref, connection, typed) : null);
    } on SecurityKeyCancelled {
      return;
    } on KmAccountError catch (e) {
      // A code or password that wasn't taken is typed again
      if (e.issue == KmAccountIssue.proofRefused) {
        _code.clear();
        _password.clear();
      }
      rethrow;
    }
    if (mounted) {
      _allowRequests = allow;
      _ways = null;
    }
  });

  Future<void> _mailProof() async {
    var sent = false;
    await _run((connection, auth) async {
      await KmTwoStepApi(connection).mailProof();
      sent = true;
    });
    if (sent && mounted) setState(() => _sent = true);
  }

  Future<bool> _trustKeyWorks(KlavidorTarget target) async {
    if (!mounted) return false;
    final tag = kmTrustTag(ref.read(vaultControllerProvider).vault.id, target.accountId);
    try {
      return await kmTrustKeyUsable(ref.read(deviceKeysProvider), tag);
    } on DeviceKeyError {
      // Not said to be trusted when the phone can't say
      return false;
    }
  }

  /// Signs [id] out. A device that is already gone is signed out.
  static Future<void> _end(KmConnection connection, KmAuthApi auth, String id) async {
    try {
      await connection.call((token) => auth.signOutDevice(connection.server, token, id));
    } on KmError catch (e) {
      if (e.status != 404) rethrow;
    }
  }

  Future<bool> _confirm(String title, String body) => showConfirmDialog(
    context,
    title: title,
    body: Text(body),
    confirmLabel: context.t('klavidor.devices.confirm'),
    cancelLabel: context.t('changePw.cancel'),
  );

  /// The name [device] gave itself, on one line, or that it gave none.
  String _name(KmDevice device) => klavidorDeviceName(device.name) ?? context.t('klavidor.devices.unnamed');

  Future<void> _signOut(KmDevice device) async {
    final sure = await _confirm(
      context.t('klavidor.devices.confirm.one', {'name': _name(device)}),
      context.t('klavidor.devices.confirm.oneBody'),
    );
    if (!sure || !mounted) return;
    await _run((connection, auth) => _end(connection, auth, device.id));
  }

  Future<void> _signOutBoth(KmDevice device, KmDevice approver) async {
    final sure = await _confirm(
      context.t('klavidor.devices.confirm.both', {'name': _name(device), 'approver': _name(approver)}),
      context.t('klavidor.devices.confirm.bothBody'),
    );
    if (!sure || !mounted) return;
    await _run((connection, auth) async {
      Object? failed;
      for (final id in [device.id, approver.id]) {
        try {
          await _end(connection, auth, id);
        } catch (e) {
          failed ??= e;
        }
      }
      if (failed != null) throw failed;
    });
  }

  Future<void> _signOutOthers() async {
    final sure = await _confirm(context.t('klavidor.devices.confirm.others'), context.t('klavidor.devices.confirm.othersBody'));
    if (!sure || !mounted) return;
    await _endOthers();
  }

  Future<void> _endOthers() => _run((connection, auth) async {
    // The list as it is now: a device that signed in since the sheet opened goes too
    final devices = await connection.call((token) => auth.devices(connection.server, token));
    Object? failed;
    for (final device in devices) {
      if (device.current) continue;
      try {
        await _end(connection, auth, device.id);
      } catch (e) {
        // One that fails leaves the others to be signed out all the same
        failed ??= e;
      }
    }
    if (failed != null) throw failed;
  });

  Future<void> _removeTrust() {
    final target = _target;
    final vaultId = ref.read(vaultControllerProvider).vault.id;
    final trust = ref.read(klavidorTrustProvider);
    final done = context.t('klavidor.devices.trustRemoved');
    return _run((connection, auth) async {
      if (target == null) return;
      // The hardware key goes first, so no copy can open again, then the copy on the server
      await connection.call(
        (token) =>
            trust.removeTrust(api: connection.api, server: connection.server, token: token, tag: kmTrustTag(vaultId, target.accountId)),
      );
    }, done: done);
  }

  String _when(DateTime? at) => at == null ? context.t('klavidor.devices.never') : syncTime(context, at.millisecondsSinceEpoch);

  Widget _device(KmDevice device) {
    final p = context.palette;
    final approver = _devices?.where((other) => other.id == device.approvedBy).firstOrNull;
    return ConstrainedBox(
      constraints: const BoxConstraints(minHeight: 64),
      child: Row(
        spacing: 8,
        children: [
          Expanded(
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 8),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                spacing: 2,
                children: [
                  Text(
                    _name(device),
                    style: AppType.body1.copyWith(color: p.text, fontWeight: FontWeight.w600),
                  ),
                  SheetText(context.t('klavidor.devices.lastSeen', {'when': _when(device.lastSeen)})),
                  if (device.trusted && (!device.current || _keyWorks))
                    Text(context.t('klavidor.devices.trusted'), style: AppType.caption.copyWith(color: p.textSecondary)),
                  if (device.approvedBy != null)
                    SheetText(switch (approver) {
                      null => context.t('klavidor.devices.approvedByGone'),
                      KmDevice(current: true) => context.t('klavidor.devices.approvedByThis'),
                      final other => context.t('klavidor.devices.approvedBy', {'name': _name(other)}),
                    }),
                  if (approver != null && !approver.current && !device.current)
                    TextButton(
                      key: ValueKey('sign-out-both-${device.id}'),
                      style: TextButton.styleFrom(foregroundColor: p.error, padding: EdgeInsets.zero),
                      onPressed: _busy ? null : () => _signOutBoth(device, approver),
                      child: Text(context.t('klavidor.devices.signOutBoth')),
                    ),
                ],
              ),
            ),
          ),
          if (device.current)
            Text(context.t('klavidor.devices.thisPhone'), style: AppType.caption.copyWith(color: context.bmc.accentText))
          else
            TextButton(
              style: TextButton.styleFrom(foregroundColor: p.error, padding: const EdgeInsetsDirectional.only(start: 8)),
              onPressed: _busy ? null : () => _signOut(device),
              child: Text(context.t('klavidor.devices.signOut')),
            ),
        ],
      ),
    );
  }

  /// The words for what stopped a step here. The account's own words for these speak of adding a first passkey.
  String _errorText(Object error) => switch (error) {
    KmAccountError(issue: KmAccountIssue.signInAgain) => context.t('klavidor.devices.requests.signInAgain'),
    KmAccountError(issue: KmAccountIssue.proofNeeded) => context.t('klavidor.devices.requests.proofNeeded'),
    KmAccountError(issue: KmAccountIssue.proofRefused) => context.t('klavidor.approval.problem.proofRefused'),
    _ => accountProblemText(context, error),
  };

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final devices = _devices;
    final mine = devices?.where((device) => device.current).firstOrNull;
    final others = devices?.where((device) => !device.current).length ?? 0;
    return PopScope(
      canPop: !_busy,
      child: SyncSheetFrame(
        icon: const Icon(Icons.devices_rounded),
        title: context.t('klavidor.devices.title'),
        actions: [FilledButton(onPressed: _busy ? null : () => Navigator.of(context).pop(), child: Text(context.t('export.close')))],
        children: [
          SheetText(context.t('klavidor.devices.body')),
          for (final pending in ref.watch(klavidorApprovalsProvider)) _request(pending),
          if (_allowRequests case final allow?)
            CheckRow(
              value: allow,
              onChanged: _busy ? null : (value) => unawaited(_setRequests(value)),
              title: context.t('klavidor.devices.requests.allow'),
              hint: context.t('klavidor.devices.requests.hint'),
            ),
          if (_ways case final ways?) ...[
            FreshProofFields(
              code: _code,
              password: _password,
              mode: _mode,
              onMode: (mode) => setState(() => _mode = mode),
              passwordAllowed: ways.password,
              passkeyAllowed: ways.passkey,
              enabled: !_busy,
              onSend: _mailProof,
              sent: _sent,
              canSend: ways.mail,
            ),
            Wrap(
              spacing: 8,
              children: [
                FilledButton(
                  key: const ValueKey('requests-allow-confirm'),
                  onPressed: _busy || _typed.isEmpty ? null : () => unawaited(_applyRequests(true, typed: _typed)),
                  child: Text(context.t('klavidor.devices.requests.confirm')),
                ),
                TextButton(onPressed: _busy ? null : () => setState(() => _ways = null), child: Text(context.t('changePw.cancel'))),
              ],
            ),
          ],
          if (_error != null)
            AppAlert(
              severity: AlertSeverity.error,
              child: Text(devices == null ? context.t('klavidor.devices.failed') : _errorText(_error!)),
            ),
          if (_notice case final notice?) AppAlert(severity: AlertSeverity.info, child: Text(notice)),
          if (_busy && devices == null) const LinearProgressIndicator(),
          if (devices != null && devices.isNotEmpty)
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                for (final (index, device) in devices.indexed) ...[if (index > 0) const Divider(height: 1), _device(device)],
              ],
            ),
          if (others > 0)
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: TextButton(
                style: TextButton.styleFrom(foregroundColor: p.error),
                onPressed: _busy ? null : _signOutOthers,
                child: Text(context.t('klavidor.devices.signOutOthers')),
              ),
            ),
          if (mine != null && mine.trusted && !_keyWorks && !_busy)
            AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.devices.trustDead'))),
          if (mine != null && mine.trusted)
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: TextButton(onPressed: _busy ? null : _removeTrust, child: Text(context.t('klavidor.devices.removeTrust'))),
            ),
          if (_busy && devices != null) const LinearProgressIndicator(),
        ],
      ),
    );
  }
}
