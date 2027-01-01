// Comparing a fingerprint before something is shared with its owner. Reading twelve groups and pressing "It matches" asks
// nothing of the person, so four groups are hidden, picked at random once the fingerprint is here, and typed from the other
// person's screen. Whoever made up keys could not know which four they would have to match.

import 'dart:math' show Random;

import 'package:flutter/services.dart' show FilteringTextInputFormatter, LengthLimitingTextInputFormatter;
import 'package:material_ui/material_ui.dart';

import '../../i18n/messages.dart';
import '../../ui/ui.dart';
import 'fingerprint_view.dart' show FingerprintGroupRows, fingerprintGroupKey;

/// How many of the twelve groups are typed.
const fingerprintCheckGroups = 4;

/// What a hidden group shows in place of its digits.
const fingerprintMasked = '•••••';

/// The key of the field for the group [number] (1 to 12), for tests.
ValueKey<String> fingerprintCheckKey(int number) => ValueKey('fingerprint-check-$number');

/// The twelve groups of [digits] with four hidden, and a field for each of the four. [onChecked] is told [digits] once the
/// four typed are the hidden ones, and null while they aren't. A screen confirms the very fingerprint it was told, so what was
/// compared can't be swapped for what arrived since.
class FingerprintCheckFields extends StatefulWidget {
  const FingerprintCheckFields({super.key, required this.digits, required this.onChecked, this.enabled = true});

  /// The fingerprint to compare: 12 groups of 5 digits, separated by spaces (`KeyBundle.fingerprintDigits`).
  final String digits;
  final ValueChanged<String?> onChecked;
  final bool enabled;

  @override
  State<FingerprintCheckFields> createState() => _FingerprintCheckFieldsState();
}

class _FingerprintCheckFieldsState extends State<FingerprintCheckFields> {
  final _typed = List.generate(fingerprintCheckGroups, (_) => TextEditingController());

  /// The hidden groups, numbered from 1, in ascending order.
  late List<int> _asked;
  var _checked = false;

  static List<int> _pick() {
    final groups = [for (var group = 1; group <= 12; group++) group]..shuffle(Random.secure());
    return groups.take(fingerprintCheckGroups).toList()..sort();
  }

  List<String> get _groups => widget.digits.split(' ');

  @override
  void initState() {
    super.initState();
    _asked = _pick();
  }

  @override
  void didUpdateWidget(FingerprintCheckFields old) {
    super.didUpdateWidget(old);
    if (old.digits == widget.digits) return;
    _asked = _pick();
    for (final field in _typed) {
      field.clear();
    }
    if (_checked) {
      _checked = false;
      // Told after the frame, as the parent is being built
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) widget.onChecked(null);
      });
    }
  }

  @override
  void dispose() {
    for (final field in _typed) {
      field.dispose();
    }
    super.dispose();
  }

  bool get _complete => _typed.every((field) => field.text.length == 5);

  void _changed() {
    final groups = _groups;
    final matches = _complete && _asked.indexed.every((asked) => _typed[asked.$1].text == groups[asked.$2 - 1]);
    setState(() {});
    if (matches != _checked) {
      _checked = matches;
      widget.onChecked(matches ? widget.digits : null);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final listed = context.t('klavidor.compare.list', {'head': _asked.sublist(0, _asked.length - 1).join(', '), 'last': _asked.last});
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        Text(context.t('fingerprint.check.ask', {'groups': listed}), style: AppType.body2.copyWith(color: p.textSecondary)),
        _grid(context),
        for (final (index, number) in _asked.indexed)
          TextField(
            key: fingerprintCheckKey(number),
            enableIMEPersonalizedLearning: false,
            controller: _typed[index],
            enabled: widget.enabled,
            keyboardType: TextInputType.number,
            inputFormatters: [FilteringTextInputFormatter.digitsOnly, LengthLimitingTextInputFormatter(5)],
            autocorrect: false,
            enableSuggestions: false,
            textInputAction: index < _asked.length - 1 ? TextInputAction.next : TextInputAction.done,
            decoration: InputDecoration(labelText: context.t('klavidor.compare.group', {'number': number})),
            onChanged: (_) => _changed(),
          ),
        if (_complete && !_checked) AppAlert(severity: AlertSeverity.error, child: Text(context.t('fingerprint.check.differ'))),
      ],
    );
  }

  /// The groups, numbered, in rows of four, with the asked ones hidden: the others can be read against the other screen.
  Widget _grid(BuildContext context) {
    final p = context.palette;
    final groups = _groups;
    return FingerprintGroupRows(
      count: groups.length,
      group: (index) {
        final number = index + 1;
        return Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ExcludeSemantics(
              child: Text('$number', style: AppType.mono(fontSize: 11, color: p.textSecondary)),
            ),
            Text(
              _asked.contains(number) ? fingerprintMasked : groups[index],
              key: fingerprintGroupKey(index),
              semanticsLabel: _asked.contains(number) ? context.t('klavidor.compare.hidden', {'number': number}) : null,
              style: AppType.mono(
                fontSize: 18,
                fontWeight: FontWeight.w500,
                color: _asked.contains(number) ? context.bmc.accentText : p.text,
              ),
            ),
          ],
        );
      },
    );
  }
}
