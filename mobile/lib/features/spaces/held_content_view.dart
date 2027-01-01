// What a copy of an item holds, for the person to see before they keep or save it: a held item's of a space or of the vault
// (`heldContent`), or a version a key replacement displaced (`lostVersions`). Its fields, secrets masked. Nothing here copies
// a value.

import 'dart:async';

import 'package:klavidor_core/models/backup_service.dart' show BackupService;
import 'package:klavidor_core/models/item_history.dart';
import 'package:klavidor_core/models/otp_account.dart' show OtpAccount;
import 'package:klavidor_core/models/vault_entry.dart' show VaultEntry;
import 'package:klavidor_core/vault/item_links.dart' show entriesOf;
import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../ui/ui.dart';
import '../history/item_history_section.dart' show fieldLabel;
import '../lock/gate_widgets.dart';
import '../sync/klavidor/km_cache.dart' show KmHeldWhy, KmLostVersion;
import '../sync/klavidor/km_kinds.dart' show kmDocOf;

/// Why an item is held, in words; [space] for one of a shared space, whose signed list it is then.
String heldWhyText(BuildContext context, KmHeldWhy why, {bool space = false}) =>
    context.t(space && why == KmHeldWhy.notListed ? 'held.why.notListedSpace' : 'held.why.${why.name}');

/// The item a displaced version holds, or null when this version of the app can't read it.
VaultEntry<Object?>? lostEntry(KmLostVersion version) {
  try {
    return entriesOf(kmDocOf([(kind: version.kind, json: version.entry)])).firstOrNull;
  } catch (_) {
    return null;
  }
}

/// What names an item of a kind that is shown by neither its history fields nor [_plainLines]; none of its secrets is
/// among them.
const _facts = ['issuer', 'label', 'name', 'title', 'rpId', 'userName', 'username'];

/// One line of an item: its field (null for one shown without a label), its value and whether it is a secret.
typedef _Line = ({String? key, String text, bool secret});

/// The fields of the codes, which keep no history: what has to be typed somewhere again is among them.
List<_Line>? _plainLines(VaultEntry<Object?> entry) => switch (entry) {
  final OtpAccount account => [
    (key: 'issuer', text: account.issuer, secret: false),
    (key: 'label', text: account.label, secret: false),
    (key: 'secret', text: account.secret, secret: true),
    (key: 'note', text: account.note ?? '', secret: false),
  ],
  final BackupService service => [
    (key: 'service', text: service.serviceName, secret: false),
    (key: 'codes', text: [for (final code in service.codes) code.code].join('\n'), secret: true),
    (key: 'note', text: service.note ?? '', secret: false),
  ],
  _ => null,
};

String _label(BuildContext context, String key) => switch (key) {
  'issuer' => context.t('addAccount.field.issuer'),
  'label' => context.t('addAccount.field.label'),
  'secret' => context.t('addAccount.field.secret'),
  'service' => context.t('addBackup.field.serviceName'),
  'codes' => context.t('addBackup.field.codes'),
  _ => fieldLabel(context, key),
};

/// Whether the view of [version] shows what is in it, so that the person can write it down.
bool _shows(KmLostVersion version) => switch (lostEntry(version)) {
  final entry? => historyKindOf(entry) != null || _plainLines(entry) != null,
  null => false,
};

({List<_Line> lines, bool partial}) _read(String kind, Map<String, Object?> held) {
  try {
    final entry = entriesOf(kmDocOf([(kind: kind, json: held)])).first;
    if (historyKindOf(entry) != null) {
      // Against a version that held nothing, every field the item has reads as added
      return (
        lines: [
          for (final change in changesSince(entry, const ItemVersion(at: 0, data: {})))
            if (change.after case final after? when after.isNotEmpty) (key: change.key, text: after, secret: change.secret),
        ],
        partial: held.containsKey('attachments'),
      );
    }
    if (_plainLines(entry) case final lines?) return (lines: [...lines.where((line) => line.text.isNotEmpty)], partial: true);
  } catch (_) {
    // An entry this version can't read shows what names it
  }
  return (
    lines: [
      for (final fact in _facts)
        if (held[fact] case final String text when text.isNotEmpty) (key: null, text: text, secret: false),
    ],
    partial: true,
  );
}

class HeldContentView extends StatefulWidget {
  const HeldContentView({
    super.key,
    required this.kind,
    required this.entry,
    this.header,
    this.footer,
    required this.hidden,
    required this.mayReveal,
  });

  /// The item's kind as the server names it, and what the copy holds.
  final String kind;
  final Map<String, Object?> entry;

  /// A line above the fields, as who wrote a space's copy, and one below them, as that nothing has checked it.
  final String? header;
  final String? footer;

  /// Whether the person's grant keeps the item's secrets from them: none is shown then.
  final bool hidden;

  /// Asked before a secret is shown; without it none is.
  final Future<bool> Function()? mayReveal;

  @override
  State<HeldContentView> createState() => _HeldContentViewState();
}

class _HeldContentViewState extends State<HeldContentView> {
  final _shown = <String>{};

  Future<void> _toggle(String key) async {
    if (_shown.remove(key)) {
      setState(() {});
      return;
    }
    final may = widget.mayReveal;
    if (widget.hidden || may == null || !await may() || !mounted) return;
    setState(() => _shown.add(key));
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final (:lines, :partial) = _read(widget.kind, widget.entry);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (widget.header case final header?) Text(header),
        for (final line in lines)
          Padding(
            padding: const EdgeInsets.only(top: 6),
            child: Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      if (line.key case final key?) Text(_label(context, key), style: AppType.caption.copyWith(color: p.textSecondary)),
                      Text(
                        line.secret && !_shown.contains(line.key) ? '••••••••••' : line.text,
                        style: (line.secret ? AppType.mono() : AppType.body2).copyWith(color: p.text),
                      ),
                    ],
                  ),
                ),
                if (line.key case final key? when line.secret && !widget.hidden && widget.mayReveal != null)
                  RevealPasswordButton(name: _label(context, key), shown: _shown.contains(key), onPressed: () => unawaited(_toggle(key))),
              ],
            ),
          ),
        const SizedBox(height: 8),
        if (partial) Text(context.t('space.held.partial')),
        if (widget.footer case final footer?) Text(footer),
      ],
    );
  }
}

/// The newer versions that a key replacement put an older one in the place of (`lostVersions`), each with what it holds, to
/// be saved again as an ordinary change or dismissed. One that can't be saved says so.
class LostVersions extends StatelessWidget {
  const LostVersions({
    super.key,
    required this.lost,
    required this.busy,
    required this.canSave,
    required this.onSave,
    required this.onForget,
    required this.hidden,
    required this.mayReveal,
  });

  final List<KmLostVersion> lost;
  final bool busy;

  /// Whether a version can be saved again from here.
  final bool Function(KmLostVersion version) canSave;
  final void Function(KmLostVersion version) onSave;
  final void Function(KmLostVersion version) onForget;
  final bool hidden;
  final Future<bool> Function()? mayReveal;

  static ValueKey<String> saveKey(String id) => ValueKey('lost-save-$id');

  static ValueKey<String> forgetKey(String id) => ValueKey('lost-forget-$id');

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    spacing: 8,
    children: [
      for (final version in lost) ...[
        Text(context.t('held.lost.body', {'named': version.name == null ? 'no' : 'yes', 'name': version.name ?? ''})),
        HeldContentView(
          // What was revealed of one version isn't shown of another
          key: ValueKey('lost-content-${version.id}-${version.revision}'),
          kind: version.kind,
          entry: version.entry,
          hidden: hidden,
          mayReveal: mayReveal,
        ),
        if (!canSave(version)) Text(context.t(!hidden && mayReveal != null && _shows(version) ? 'held.lost.writeDown' : 'held.lost.kept')),
        OverflowBar(
          alignment: MainAxisAlignment.end,
          spacing: 8,
          overflowSpacing: 8,
          children: [
            TextButton(
              key: forgetKey(version.id),
              onPressed: busy ? null : () => onForget(version),
              child: Text(context.t('held.lost.forget')),
            ),
            FilledButton(
              key: saveKey(version.id),
              onPressed: busy || !canSave(version) ? null : () => onSave(version),
              child: Text(context.t('held.lost.save')),
            ),
          ],
        ),
      ],
    ],
  );
}
