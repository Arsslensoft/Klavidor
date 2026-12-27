/// Editing a Send of the owner's list (`docs/plans/add-sends.md`, design 5 and task 6.2): the name, notes and text of a
/// text Send, when it is deleted, when the link stops, the open limit (never below the opens used), the password (kept,
/// changed or removed), "Hide my email" and an on/off switch. The server replaces every option, so [SendsService.update]
/// sends them all again; the key, the file and the open count never change.
///
/// A file Send's file and name can't change, and the sheet says to make a new Send.
///
/// A Send whose password protects what it holds (format 2) is read with that password only: the sheet asks for it
/// before it shows the text, and its name, text and password change with it only. Dates, limits, notes and the switches
/// change without it. Such a file Send's password can't change.
///
/// A password added to a text Send on a server that makes it part of the encryption, or removed from one that has it
/// there, changes the link. The sheet says so before it is saved, and shows the new link after.
library;

import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/providers.dart';
import '../../core/toasts.dart';
import '../../i18n/messages.dart';
import '../../platform/secret_selection.dart';
import '../../ui/ui.dart';
import '../fields/unsaved_guard.dart';
import '../lock/gate_widgets.dart';
import '../sync/sync_sheet_frame.dart';
import 'send_link_sheet.dart';
import 'sends_providers.dart';
import 'sends_service.dart';
import 'sends_support.dart';

/// Opens the edit sheet of [owned]; true once it was saved.
Future<bool?> showSendEditSheet(BuildContext context, OwnedSend owned) => showAppBottomSheet<bool>(
  context,
  label: context.t('sends.edit.title'),
  // A drag would close it without asking about what was typed
  enableDrag: false,
  builder: (_) => SendEditSheet(owned: owned),
);

enum _Password { keep, change, remove }

enum _Expiry { never, keep, days }

/// The edit sheet.
class SendEditSheet extends ConsumerStatefulWidget {
  const SendEditSheet({super.key, required this.owned});

  final OwnedSend owned;

  @override
  ConsumerState<SendEditSheet> createState() => _SendEditSheetState();
}

class _SendEditSheetState extends ConsumerState<SendEditSheet> {
  late final _name = TextEditingController(text: widget.owned.meta?.name ?? '');
  late final _notes = TextEditingController(text: widget.owned.meta?.notes ?? '');
  final _text = TextEditingController();
  final _password = TextEditingController();
  late final _opens = TextEditingController(text: '${widget.owned.send.maxAccess ?? _floor}');

  /// The least the open limit may be: the opens used, and 1.
  late final int _floor = widget.owned.send.accessCount < 1 ? 1 : widget.owned.send.accessCount;

  /// The text of a text Send, read from the Send; null until it is.
  String? _loadedText;

  /// The Send's current password, once it opened the text; only a format 2 Send takes it.
  String? _currentPassword;
  var _loading = false;
  var _keepDeletion = true;
  int _deleteDays = 7;
  late var _expiry = widget.owned.send.expiresAt == null ? _Expiry.never : _Expiry.keep;
  int _expiryDays = 1;
  late var _limitOpens = widget.owned.send.maxAccess != null;
  late var _hideEmail = widget.owned.send.hideEmail;
  late var _on = !widget.owned.send.disabled;
  late var _passwordMode = _Password.keep;
  var _showPassword = false;
  var _busy = false;
  String? _error;

  /// Whether this server makes a password part of the encryption; null until it has said.
  bool? _protects;

  /// The link that took the old one's place, once a save gave one.
  SendChange? _replaced;

  List<TextEditingController> get _fields => [_name, _notes, _text, _password, _opens];

  @override
  void initState() {
    super.initState();
    for (final field in _fields) {
      field.addListener(_changed);
    }
    if (!widget.owned.isFile && !_locked) unawaited(_load());
    unawaited(_askProtects());
  }

  /// Asks what a password does on this server. A server that can't be asked is asked again when one is saved.
  Future<Object?> _askProtects() async {
    final service = ref.read(sendsServiceProvider);
    if (service == null) return null;
    try {
      final protects = await service.passwordProtectsContents();
      if (mounted) {
        setState(() {
          _protects = protects;
          // The choice that goes with it leaves the sheet
          if (protects && widget.owned.isFile && _passwordMode == _Password.change) {
            _passwordMode = _Password.keep;
            _password.clear();
          }
        });
      }
      return null;
    } on Object catch (e) {
      return e;
    }
  }

  /// Whether a password is to be set or changed.
  bool get _setsPassword => _passwordMode == _Password.change || (!widget.owned.send.hasPassword && _password.text.isNotEmpty);

  /// Whether saving gives the Send another link.
  bool get _linkChanges =>
      !widget.owned.isFile && ((_setsPassword && _protects == true && !_locked) || (_passwordMode == _Password.remove && _locked));

  /// The payload didn't open without the password, whatever format the server names.
  var _needsPassword = false;

  /// Whether only the Send's password reads what it holds.
  bool get _locked => widget.owned.send.format == 2 || _needsPassword;

  Future<void> _unlock() async {
    final password = await askSendPassword(context);
    if (password != null && mounted) await _load(password: password);
  }

  void _changed() {
    if (mounted) {
      setState(() {});
    }
  }

  @override
  void dispose() {
    // The listeners go first, so emptying a field runs no setState on an element that is going away
    for (final field in _fields) {
      field.removeListener(_changed);
      field.clear();
      field.dispose();
    }
    super.dispose();
  }

  Future<void> _load({String? password}) async {
    final service = ref.read(sendsServiceProvider);
    if (service == null) return;
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final payload = await service.view(widget.owned, password: password);
      if (!mounted) return;
      _currentPassword = password;
      _loadedText = payload.text;
      _text.text = payload.text ?? '';
    } on Object catch (e) {
      if (!mounted) return;
      if (password == null && e is SendsInvalidInput && e.reason == SendsInvalid.passwordNeeded) {
        // The button that asks for it takes the place of an error
        setState(() => _needsPassword = true);
      } else {
        setState(() => _error = sendsErrorText(context, e));
      }
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  DateTime get _now => ref.read(clockProvider)();

  DateTime get _deletionAt => _keepDeletion ? widget.owned.send.deletionAt : _now.add(Duration(days: _deleteDays));

  /// The days the link may stop working after: those before the deletion.
  List<int> get _expiryChoices => [
    for (final days in sendDeleteDayChoices)
      if (_now.add(Duration(days: days)).isBefore(_deletionAt)) days,
  ];

  DateTime? get _expiresAt => switch (_expiry) {
    _Expiry.never => null,
    _Expiry.keep => widget.owned.send.expiresAt,
    _Expiry.days => _now.add(Duration(days: _expiryDays)),
  };

  int? get _opensNumber => int.tryParse(_opens.text.trim());

  bool get _opensOk => !_limitOpens || (_opensNumber != null && _opensNumber! >= _floor);

  bool get _passwordOk => _passwordMode != _Password.change || _password.text.isNotEmpty;

  bool get _valid {
    // What only its password reads stays as it is without it
    final text = widget.owned.isFile || (_loadedText == null ? _locked : _text.text.isNotEmpty);
    return (widget.owned.isFile || _name.text.trim().isNotEmpty) && text && _opensOk && _passwordOk && !_loading;
  }

  bool _changes() =>
      (!widget.owned.isFile && _name.text != (widget.owned.meta?.name ?? '')) ||
      _notes.text != (widget.owned.meta?.notes ?? '') ||
      (_loadedText != null && _text.text != _loadedText) ||
      _password.text.isNotEmpty ||
      _passwordMode != _Password.keep ||
      _limitOpens != (widget.owned.send.maxAccess != null) ||
      (_limitOpens && _opensNumber != (widget.owned.send.maxAccess ?? _floor)) ||
      _hideEmail != widget.owned.send.hideEmail ||
      _on == widget.owned.send.disabled ||
      !_keepDeletion ||
      _expiry != (widget.owned.send.expiresAt == null ? _Expiry.never : _Expiry.keep);

  Future<void> _save() async {
    final service = ref.read(sendsServiceProvider);
    if (service == null || _busy) return;
    if (_setsPassword && _protects == null) {
      setState(() {
        _busy = true;
        _error = null;
      });
      final failed = await _askProtects();
      if (!mounted) return;
      setState(() {
        _busy = false;
        if (failed != null) _error = sendsErrorText(context, failed);
      });
      // What the password does to this Send is said first
      if (_protects == null || (_protects == false && !_locked) || _linkChanges) return;
    }
    final expiresAt = _expiresAt;
    final deletionAt = _deletionAt;
    // A kept expiry that is after a new deletion isn't offered; a stale one stops here rather than at the server
    final edit = SendEdit(
      name: widget.owned.isFile ? (widget.owned.meta?.name ?? '') : _name.text.trim(),
      notes: _notes.text,
      text: widget.owned.isFile || _loadedText == null ? null : _text.text,
      deletionAt: deletionAt,
      expiresAt: expiresAt,
      maxAccess: _limitOpens ? _opensNumber : null,
      hideEmail: _hideEmail,
      disabled: !_on,
      newPassword: _setsPassword ? _password.text : null,
      removePassword: _passwordMode == _Password.remove,
      currentPassword: _currentPassword,
      acceptDownloadOnlyPassword: _protects == false,
    );
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final change = await service.update(widget.owned, edit);
      if (!mounted) return;
      ref.read(toastsProvider.notifier).show(context.t('sends.edit.saved'));
      if (change.newLink != null) {
        setState(() => _replaced = change);
      } else {
        Navigator.of(context).pop(true);
      }
    } on SendsInvalidInput catch (e) {
      if (!mounted) return;
      switch (e.reason) {
        case SendsInvalid.downloadOnlyPassword:
          // The notice goes up, and the password is saved on the next press
          setState(() => _protects = false);
        case SendsInvalid.passwordNeeded:
          setState(() => _error = sendsErrorText(context, e));
          await _unlock();
        default:
          setState(() => _error = sendsErrorText(context, e));
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = sendsErrorText(context, e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Widget _chips(String label, List<Widget> chips) => _labelled(label, Wrap(spacing: 8, runSpacing: 4, children: chips));

  Widget _labelled(String label, Widget child) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    spacing: 6,
    children: [
      Text(
        label,
        style: AppType.body2.copyWith(color: context.palette.textSecondary, fontWeight: FontWeight.w600),
      ),
      child,
    ],
  );

  @override
  Widget build(BuildContext context) {
    final p = context.palette;
    final send = widget.owned.send;
    final readable = widget.owned.readable;
    final service = ref.watch(sendsServiceProvider);
    final editing = !_busy && readable;
    // A file Send's password can be set or changed only where it isn't part of the encryption
    final noNewPassword = widget.owned.isFile && (_locked || _protects == true);
    if (_replaced case final change?) {
      return PopScope<bool>(
        canPop: false,
        // Back closes it as Done does, so the list is read again
        onPopInvokedWithResult: (didPop, _) {
          if (!didPop) Navigator.of(context).pop(true);
        },
        child: SendLinkSheet(
          link: change.newLink!,
          hasPassword: change.send.hasPassword,
          replaces: true,
          onDone: () => Navigator.of(context).pop(true),
        ),
      );
    }
    return UnsavedGuard(
      changed: _changes,
      busy: () => _busy,
      child: SyncSheetFrame(
        icon: const Icon(Icons.edit_rounded),
        title: context.t('sends.edit.title'),
        actions: [
          TextButton(
            style: inheritButtonStyle(context),
            onPressed: _busy ? null : () => Navigator.of(context).maybePop(),
            child: Text(context.t('changePw.cancel')),
          ),
          FilledButton(
            onPressed: service != null && editing && _valid ? () => unawaited(_save()) : null,
            child: Text(context.t('sends.edit.save')),
          ),
        ],
        children: [
          if (widget.owned.isFile) SheetText(context.t('sends.edit.fileNote')),
          if (!widget.owned.isFile) ...[
            TextField(
              enableIMEPersonalizedLearning: false,
              controller: _name,
              enabled: editing,
              textCapitalization: TextCapitalization.sentences,
              decoration: InputDecoration(labelText: context.t('sends.field.name'), helperText: context.t('sends.field.name.hint')),
            ),
            SecretSelection(
              child: TextField(
                enableIMEPersonalizedLearning: false,
                controller: _text,
                enabled: editing && !_loading && !(_locked && _loadedText == null),
                minLines: 3,
                maxLines: 8,
                autocorrect: false,
                enableSuggestions: false,
                contextMenuBuilder: secretTextMenu,
                decoration: InputDecoration(labelText: context.t('sends.field.text'), alignLabelWithHint: true),
              ),
            ),
            if (_loading) const LinearProgressIndicator(),
            if (_locked && _loadedText == null)
              Align(
                alignment: AlignmentDirectional.centerStart,
                child: TextButton(
                  onPressed: editing && !_loading ? () => unawaited(_unlock()) : null,
                  child: Text(context.t('sends.current.show')),
                ),
              ),
          ],
          TextField(
            enableIMEPersonalizedLearning: false,
            controller: _notes,
            enabled: editing,
            minLines: 1,
            maxLines: 4,
            textCapitalization: TextCapitalization.sentences,
            decoration: InputDecoration(labelText: context.t('sends.field.notes'), helperText: context.t('sends.field.notes.hint')),
          ),
          _chips(context.t('sends.deletes'), [
            ChoiceChip(
              label: Text(context.t('sends.edit.keepDate', {'date': sendsDate(context, send.deletionAt)})),
              selected: _keepDeletion,
              onSelected: editing ? (_) => setState(() => _keepDeletion = true) : null,
            ),
            for (final days in sendDeleteDayChoices)
              ChoiceChip(
                label: Text(sendsDays(context, days)),
                selected: !_keepDeletion && _deleteDays == days,
                onSelected: editing
                    ? (_) => setState(() {
                        _keepDeletion = false;
                        _deleteDays = days;
                        // An expiry after the deletion isn't offered
                        final expiry = _expiresAt;
                        if (expiry != null && expiry.isAfter(_deletionAt)) _expiry = _Expiry.never;
                      })
                    : null,
              ),
          ]),
          _chips(context.t('sends.expires'), [
            ChoiceChip(
              label: Text(context.t('sends.expires.never')),
              selected: _expiry == _Expiry.never,
              onSelected: editing ? (_) => setState(() => _expiry = _Expiry.never) : null,
            ),
            if (send.expiresAt case final kept? when !kept.isAfter(_deletionAt))
              ChoiceChip(
                label: Text(context.t('sends.edit.keepDate', {'date': sendsDate(context, kept)})),
                selected: _expiry == _Expiry.keep,
                onSelected: editing ? (_) => setState(() => _expiry = _Expiry.keep) : null,
              ),
            for (final days in _expiryChoices)
              ChoiceChip(
                label: Text(sendsDays(context, days)),
                selected: _expiry == _Expiry.days && _expiryDays == days,
                onSelected: editing
                    ? (_) => setState(() {
                        _expiry = _Expiry.days;
                        _expiryDays = days;
                      })
                    : null,
              ),
          ]),
          GroupRow(
            first: true,
            inset: 0,
            primary: context.t('sends.opens.limit'),
            secondary: context.t('sends.edit.opens.min', {'count': send.accessCount}),
            control: AppSwitch(value: _limitOpens, onChanged: editing ? (on) => setState(() => _limitOpens = on) : null),
          ),
          if (_limitOpens)
            TextField(
              enableIMEPersonalizedLearning: false,
              controller: _opens,
              enabled: editing,
              keyboardType: TextInputType.number,
              inputFormatters: [FilteringTextInputFormatter.digitsOnly, LengthLimitingTextInputFormatter(9)],
              decoration: InputDecoration(
                labelText: context.t('sends.opens.count'),
                errorText: _opensOk ? null : context.t('sends.error.maxAccess', {'min': _floor}),
              ),
            ),
          if (send.hasPassword && !(widget.owned.isFile && _locked))
            _labelled(
              context.t('sends.password'),
              SegmentedControl<_Password>(
                options: [
                  SegmentOption(value: _Password.keep, label: context.t('sends.edit.password.keep')),
                  if (!noNewPassword) SegmentOption(value: _Password.change, label: context.t('sends.edit.password.change')),
                  SegmentOption(value: _Password.remove, label: context.t('sends.edit.password.remove')),
                ],
                value: _passwordMode,
                onChanged: editing ? (mode) => setState(() => _passwordMode = mode) : (_) {},
                semanticLabel: context.t('sends.password'),
                size: SegmentSize.small,
              ),
            ),
          if (noNewPassword && !_locked) SheetText(context.t('sends.edit.filePassword.note')),
          if ((!send.hasPassword && !noNewPassword) || _passwordMode == _Password.change)
            SecretSelection(
              child: TextField(
                enableIMEPersonalizedLearning: false,
                controller: _password,
                enabled: editing,
                obscureText: !_showPassword,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: null,
                contextMenuBuilder: secretTextMenu,
                decoration: InputDecoration(
                  labelText: context.t(send.hasPassword ? 'sends.edit.password.new' : 'sends.password'),
                  helperText: send.hasPassword ? null : context.t('sends.password.hint'),
                  helperMaxLines: 3,
                  suffixIcon: RevealPasswordButton(shown: _showPassword, onPressed: () => setState(() => _showPassword = !_showPassword)),
                ),
              ),
            ),
          // A Send that only its password reads stays so on any server
          if (_setsPassword && _protects == false && !_locked)
            AppAlert(severity: AlertSeverity.warning, child: Text(context.t('sends.password.downloadOnly'))),
          if (_linkChanges) AppAlert(severity: AlertSeverity.warning, child: Text(context.t('sends.edit.linkChanges'))),
          GroupRow(
            first: true,
            inset: 0,
            primary: context.t('sends.hideEmail'),
            secondary: context.t('sends.hideEmail.hint'),
            control: AppSwitch(value: _hideEmail, onChanged: editing ? (on) => setState(() => _hideEmail = on) : null),
          ),
          GroupRow(
            first: true,
            inset: 0,
            primary: context.t('sends.edit.on'),
            secondary: context.t('sends.edit.on.hint'),
            control: AppSwitch(value: _on, onChanged: editing ? (on) => setState(() => _on = on) : null),
          ),
          if (_error case final error?) AppAlert(severity: AlertSeverity.error, child: Text(error)),
          if (_busy)
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 8,
              children: [
                const LinearProgressIndicator(),
                Text(
                  context.t(_password.text.isNotEmpty ? 'sends.deriving' : 'sends.making'),
                  style: AppType.caption.copyWith(color: p.textSecondary),
                ),
              ],
            ),
        ],
      ),
    );
  }
}
