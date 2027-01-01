/// "Signed changes only" of the account's vault, or of a shared space: the server refuses a change that a device didn't
/// sign. It is turned on here and never off: the app has no way back, which the person is told before they agree. The
/// server doesn't say which app version a device has, so no device is named. Older changes are signed first; while some
/// can't be, it stays off and they are named.
library;

import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../ui/ui.dart';
import 'klavidor/km_api.dart' show KmError, KmProblem;
import 'klavidor/km_signed_writes.dart' show KmUnsignedItem, KmUnsignedLeft;

class KlavidorSignedChanges extends StatefulWidget {
  const KlavidorSignedChanges({
    super.key,
    required this.read,
    required this.require,
    this.space = false,
    this.enabled = true,
    this.editors,
  });

  /// Whether it is on (`KmHost.signedWritesRequired`): null when the server doesn't say.
  final Future<bool?> Function() read;

  /// Turns it on (`KmHost.requireSignedWrites`).
  final Future<void> Function() require;

  /// Whether this is a shared space's switch, where every member's devices are concerned.
  final bool space;

  /// False while the home server, which alone takes the change, can't be reached.
  final bool enabled;

  /// The names of the members who may edit a space's collection, for the items this device can't sign.
  final List<String> Function(String? collection)? editors;

  @override
  State<KlavidorSignedChanges> createState() => _KlavidorSignedChangesState();
}

class _KlavidorSignedChangesState extends State<KlavidorSignedChanges> {
  var _busy = true;
  bool? _on;
  Object? _problem;

  @override
  void initState() {
    super.initState();
    unawaited(_read());
  }

  Future<void> _read() async {
    try {
      final on = await widget.read();
      if (mounted) _on = on;
    } catch (e) {
      _problem = e;
    }
    if (mounted) setState(() => _busy = false);
  }

  void _again() {
    setState(() {
      _busy = true;
      _problem = null;
    });
    unawaited(_read());
  }

  Future<void> _turnOn() async {
    final agreed = await showConfirmDialog(
      context,
      title: context.t('klavidor.signedOnly.confirm.title'),
      body: Text(context.t(widget.space ? 'klavidor.signedOnly.confirm.space' : 'klavidor.signedOnly.confirm.own')),
      confirmLabel: context.t('klavidor.signedOnly.confirm.turnOn'),
      cancelLabel: context.t('export.cancel'),
    );
    if (!agreed || !mounted) return;
    setState(() {
      _busy = true;
      _problem = null;
    });
    try {
      await widget.require();
      _on = true;
    } catch (e) {
      _problem = e;
    }
    if (mounted) setState(() => _busy = false);
  }

  List<Widget> _left(List<KmUnsignedItem> items) => [
    AppAlert(severity: AlertSeverity.error, child: Text(context.t('klavidor.signedOnly.left'))),
    for (final item in items)
      Padding(
        padding: const EdgeInsets.only(top: 6),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(context.t('klavidor.signedOnly.left.item', {'named': item.name == null ? 'no' : 'yes', 'name': item.name ?? ''})),
            if (widget.editors?.call(item.collection) case final names? when names.isNotEmpty)
              Text(context.t('klavidor.signedOnly.left.by', {'names': names.join(', ')}), style: AppType.caption),
          ],
        ),
      ),
    Padding(
      padding: const EdgeInsets.only(top: 6),
      child: Text(context.t(widget.space ? 'klavidor.signedOnly.left.space' : 'klavidor.signedOnly.left.own')),
    ),
  ];

  String _problemKey(Object problem) => switch (problem) {
    KmError(problem: KmProblem.network) => 'klavidor.signedOnly.offline',
    KmError(status: 403) => 'klavidor.signedOnly.forbidden',
    KmError(status: 404) => 'klavidor.signedOnly.unsupported',
    _ => 'klavidor.signedOnly.failed',
  };

  @override
  Widget build(BuildContext context) {
    final problem = _problem;
    final state = _busy
        ? 'hint'
        : switch (_on) {
            true => 'on',
            false => 'off',
            // A read that failed says why below
            null => problem == null ? 'unknown' : 'hint',
          };
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SwitchListTile.adaptive(
          key: const ValueKey('signed-only'),
          contentPadding: EdgeInsets.zero,
          value: _on ?? false,
          onChanged: widget.enabled && !_busy && _on == false ? (_) => unawaited(_turnOn()) : null,
          title: Text(context.t('klavidor.signedOnly.title')),
          subtitle: Text(context.t('klavidor.signedOnly.$state')),
        ),
        if (problem case KmUnsignedLeft(:final items))
          ..._left(items)
        else if (problem != null)
          AppAlert(severity: AlertSeverity.error, child: Text(context.t(_problemKey(problem)))),
        if (problem != null && _on == null && !_busy)
          TextButton(key: const ValueKey('signed-only-retry'), onPressed: _again, child: Text(context.t('klavidor.signedOnly.retry'))),
      ],
    );
  }
}
