/// Making a Klavidor Server account on the phone (`km_register.dart`), reached from the sync sheet's first step with the
/// server's address the person typed. The crypto is the web vault's and the browser extension's: the master key from the
/// password, OPAQUE's registration, a new root key wrapped under the password and a new Secret Key, the account's key
/// pairs. The password goes nowhere but into the key derivation. The Secret Key is made on the phone and its Emergency
/// Sheet is shown first: nothing is sent until the person typed its last group.
///
/// The server decides who may register. With sign-ups closed, the sheet asks for the invitation: the link the server mails,
/// or its token alone. A link also names the server, which is used only when the person typed no address; it is never sent
/// to another server than the one it names. A server that verifies new addresses holds the account back until its mailed
/// link is opened, and the sheet offers to mail it again. Afterwards the person is returned to the sign-in with the address
/// filled in.
///
/// One network call each: `GET /config` (are sign-ups open) when the sheet opens, then the two registration requests, then,
/// when asked, a new confirmation mail. None of them carries the password.
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';

import '../../../core/providers.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../i18n/messages.dart';
import '../../../ui/ui.dart';
import '../../lock/password_strength.dart';
import '../certificate_trust.dart';
import '../klavidor/km_api.dart';
import '../klavidor/km_register.dart';
import '../klavidor/km_secret_key_entry.dart';
import '../klavidor_flow.dart';
import '../sync_sheet_frame.dart';
import '../sync_store.dart';
import 'account_credentials.dart' show looksLikeEmail, passwordProblem;
import 'account_support.dart';
import 'emergency_sheet_step.dart';

/// What the invitation field holds: a bare token, or the link the server mails, `https://host/invite?token=…`, with
/// [server] the address it is for. Null for a link with no usable token.
({String token, Uri? server})? parseKmInvitation(String text) {
  final trimmed = text.trim();
  // A token is base64url, which has none of these
  if (!trimmed.contains('/') && !trimmed.contains('?')) return (token: trimmed, server: null);
  final url = Uri.tryParse(trimmed);
  if (url == null || url.scheme != 'https' || url.host.isEmpty || url.userInfo.isNotEmpty || url.hasFragment) return null;
  final path = [
    for (final segment in url.pathSegments)
      if (segment.isNotEmpty) segment,
  ];
  if (path.isEmpty || path.removeLast() != 'invite') return null;
  // Matched on the query as written: decoding a malformed one throws
  final token = RegExp(r'(?:^|&)token=([A-Za-z0-9_-]+)(?:&|$)').firstMatch(url.query)?.group(1);
  if (token == null) return null;
  return (token: token, server: Uri(scheme: 'https', host: url.host, port: url.hasPort ? url.port : null, pathSegments: path));
}

/// Whether the address [typed] is the server a link names. An address that can't be read is left to say so itself.
bool _sameServer(String typed, Uri link) {
  try {
    final url = kmServerUrl(typed);
    return url.host == link.host && url.port == link.port && url.path == link.path;
  } on KmError {
    return true;
  }
}

class KlavidorSignUp extends ConsumerStatefulWidget {
  const KlavidorSignUp({
    super.key,
    required this.server,
    required this.email,
    required this.onBack,
    required this.onDone,
    this.onServer,
    this.pin,
  });

  /// The server's address as typed; empty when an invitation link is to give it.
  final String server;

  /// Told the server of the account that was made, when an invitation link gave it.
  final ValueChanged<String>? onServer;

  /// The certificate the person trusted for the server, when the system doesn't: the sign-up goes over it as the sign-in does.
  final String? pin;

  /// The address typed on the first step.
  final String email;

  /// Back to the first step.
  final VoidCallback onBack;

  /// Back to the sign-in, with the email of the account that was made.
  final ValueChanged<String> onDone;

  @override
  ConsumerState<KlavidorSignUp> createState() => _KlavidorSignUpState();
}

class _KlavidorSignUpState extends ConsumerState<KlavidorSignUp> {
  late final TextEditingController _email = TextEditingController(text: widget.email);
  final _name = TextEditingController();
  final _password = TextEditingController();
  final _again = TextEditingController();
  final _token = TextEditingController();

  var _busy = false;
  var _deriving = false;
  Object? _error;
  String? _notice;

  /// Whether sign-ups are open; null until the server said.
  bool? _open;

  /// Set once the account was made: whether the server holds it back for the mailed link.
  KmRegistered? _made;
  var _madeFor = '';

  /// The server last asked whether sign-ups are open.
  var _asked = '';

  /// The new account's Secret Key, the server and address its Emergency Sheet names, and whether the person kept it.
  KmSecretKeyV2? _key;
  var _keyFor = '';
  var _sheetKept = false;

  /// The server and address that have an account this phone asked for before: the person signs in instead.
  var _madeAlready = '';

  /// Whether the person is confirming that the server was set up again.
  var _wayOut = false;

  bool get _signInInstead => _madeAlready == _sheetNames;

  ({String token, Uri? server})? get _invitation => parseKmInvitation(_token.text);

  /// The address typed on the first step, or else the one the invitation link names; empty while there is neither.
  String get _server => widget.server.trim().isNotEmpty ? widget.server : _invitation?.server?.toString() ?? '';

  /// The link's server when it is not the one typed: its token is not sent to another.
  Uri? get _otherServer {
    final link = _invitation?.server;
    return link == null || widget.server.trim().isEmpty || _sameServer(widget.server, link) ? null : link;
  }

  @override
  void initState() {
    super.initState();
    for (final controller in [_email, _name, _password, _again, _token]) {
      controller.addListener(() => setState(() {}));
    }
    _token.addListener(_askIfNewServer);
    if (_server.isNotEmpty) unawaited(_ask());
  }

  void _askIfNewServer() {
    final server = _server;
    if (server.isEmpty || server == _asked) return;
    _open = null;
    unawaited(_ask());
  }

  @override
  void dispose() {
    for (final controller in [_email, _name, _password, _again, _token]) {
      controller.dispose();
    }
    _key?.wipeKey();
    super.dispose();
  }

  /// Runs [action] with a client for the server, closed afterwards.
  Future<T?> _run<T>(Future<T> Function(KmApi api, Uri server) action) async {
    setState(() {
      _busy = true;
      _error = null;
      _notice = null;
      _wayOut = false;
    });
    final http.Client client = ref.read(klavidorClientFactoryProvider)(widget.pin);
    try {
      final server = kmServerUrl(_server);
      return await action(KmApi(client, clock: ref.read(clockProvider)), server);
    } catch (e) {
      if (mounted) setState(() => _error = e);
      return null;
    } finally {
      client.close();
      if (mounted) {
        setState(() {
          _busy = false;
          _deriving = false;
        });
      }
    }
  }

  Future<void> _ask() async {
    final server = _asked = _server;
    final open = await _run(kmSignupsOpen);
    // A link pasted meanwhile may name another server, whose own answer counts
    if (open != null && mounted && server == _server) setState(() => _open = open);
  }

  String get _passwordProblem => passwordProblem('', _password.text, _again.text, email: _email.text, words: [_name.text, _host]) ?? '';

  String get _host {
    try {
      return _server.isEmpty ? '' : kmServerUrl(_server).host;
    } on KmError {
      return '';
    }
  }

  bool get _ready =>
      !_busy &&
      looksLikeEmail(_email.text) &&
      _passwordProblem.isEmpty &&
      _server.isNotEmpty &&
      _invitation != null &&
      _otherServer == null &&
      (_open != false || _invitation!.token.isNotEmpty);

  String get _sheetNames => '$_server|${_email.text.trim().toLowerCase()}';

  /// Shows the Emergency Sheet of the account's Secret Key, or registers when the sheet for this server and address was
  /// kept already. A key made for them before, whose account the server may have made, is used again: its sheet stays
  /// good. A password the registration would refuse is said before there is a sheet to keep.
  Future<void> _create() async {
    final keys = klavidorSecretKeysOf(ref);
    if (keys == null) return;
    final Uri server;
    try {
      server = kmServerUrl(_server);
      final strength = await kmPasswordStrength();
      if (!mounted || !_ready) return;
      final inputs = [_email.text.trim(), _name.text.trim(), server.host];
      if (!kmNewPasswordAllowed(_password.text, strength: strength, userInputs: inputs)) {
        throw const KmRegisterError(KmRegisterIssue.weakPassword);
      }
    } catch (e) {
      if (mounted) setState(() => _error = e);
      return;
    }
    final names = _sheetNames;
    if (_sheetKept && _keyFor == names) return _register();
    final before = await keys.pending(server, _email.text.trim());
    if (!mounted || names != _sheetNames) return;
    setState(() {
      _key?.wipeKey();
      _key = before.isEmpty ? KmSecretKeyV2.generate() : before.removeLast();
      _keyFor = names;
      _sheetKept = false;
      _error = null;
    });
    for (final key in before) {
      key.wipeKey();
    }
  }

  Future<void> _register() async {
    final shown = _key;
    final keys = klavidorSecretKeysOf(ref);
    if (shown == null || keys == null) return;
    // A copy of its own: the sheet closing wipes the field's key while the registration may still be using it
    final key = KmSecretKeyV2.fromBytes(shown.bytes);
    final parts = ref.read(klavidorSetupPartsProvider);
    final email = _email.text.trim();
    final token = _invitation!.token;
    final address = _server;
    final names = _sheetNames;
    setState(() => _madeAlready = '');
    final made = await _run((api, server) async {
      setState(() => _deriving = true);
      final before = await keys.pending(server, email);
      final sentBefore = before.isNotEmpty;
      for (final other in before) {
        other.wipeKey();
      }
      // Kept aside before the server is asked, so a lost answer doesn't lose it
      await keys.savePending(server, email, key);
      final KmRegistered made;
      try {
        made = await registerKmAccount(
          api: api,
          server: server,
          email: email,
          name: _name.text,
          password: _password.text,
          secretKey: key,
          strength: await kmPasswordStrength(),
          inviteToken: token.isEmpty ? null : token,
          opaque: parts.opaque,
          opaque2: parts.opaque2,
          pinnedOpaque2ServerKey: await keys.identityKey(server, const []),
          argon2: parts.argon2,
        );
      } on KmRegisterError catch (e) {
        // An address that has an account is likely the one an earlier request made, or this one's own first copy where
        // it went out twice: its key is kept. Any other refusal of a first request means the server took nothing
        if (e.issue == KmRegisterIssue.accountExists && (sentBefore || e.sent)) {
          if (mounted) setState(() => _madeAlready = names);
        } else if (!sentBefore) {
          await keys.forgetPending(server, email, only: key);
        }
        rethrow;
      }
      await keys.keep(server, userId: made.userId, email: email, v2: key, keyVersion: 1);
      await keys.pinSecretKeyVersion(server, email, 2);
      return made;
    });
    key.wipeKey();
    if (made != null && mounted) {
      if (widget.server.trim().isEmpty) widget.onServer?.call(address);
      setState(() {
        _made = made;
        _madeFor = email;
        _password.clear();
        _again.clear();
      });
    }
  }

  /// The person said the server was set up again: its identity key is forgotten, and the account is asked for again.
  Future<void> _setUpAgain() async {
    final keys = klavidorSecretKeysOf(ref);
    if (keys == null) return;
    final forgot = await _run((_, server) => keys.forgetServerIdentity(server).then((_) => true));
    if (forgot == true && mounted) await _create();
  }

  Future<void> _resend() async {
    final ok = await _run((api, server) => resendKmConfirmation(api, server, _madeFor).then((_) => true));
    if (ok == true && mounted) setState(() => _notice = context.t('klavidor.acct.register.resent'));
  }

  /// Asks about the server's certificate where it may be why the server wasn't reached; looks again each time.
  Widget? get _certificate => switch (_error) {
    KmError(problem: KmProblem.network) when _server.isNotEmpty => CertificateTrust(
      key: ObjectKey(_error),
      url: _server,
      pin: widget.pin,
      onTrusted: () {
        setState(() => _error = null);
        unawaited(_ask());
      },
    ),
    _ => null,
  };

  Widget? get _alert {
    if (_signInInstead) return AppAlert(severity: AlertSeverity.warning, child: Text(context.t('klavidor.acct.register.signInInstead')));
    if (_error case KmRegisterError(issue: KmRegisterIssue.serverChanged) && final problem) {
      return KlavidorWayOut(
        wayOut: 'setUpAgain',
        problem: accountProblemText(context, problem),
        confirming: _wayOut,
        enabled: !_busy,
        onChoose: (chosen) => setState(() => _wayOut = chosen),
        onConfirm: () => unawaited(_setUpAgain()),
      );
    }
    if (_error case final problem?) return AppAlert(severity: AlertSeverity.error, child: Text(accountProblemText(context, problem)));
    if (_notice case final text?) return AppAlert(severity: AlertSeverity.info, child: Text(text));
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final made = _made;
    if (made != null) return _doneView(context, made);
    // The button follows the estimator, whose data may still be on its way
    ref.watch(strengthDataProvider);
    if (_key case final key? when !_sheetKept) {
      return EmergencySheetStep(
        sheet: KmEmergencySheetText(
          serverUrl: kmServerUrl(_server).toString(),
          email: _email.text.trim(),
          formattedSecretKey: key.format(),
          createdAt: ref.read(clockProvider)(),
        ),
        onDone: () {
          setState(() => _sheetKept = true);
          unawaited(_register());
        },
        onCancel: () => setState(() {
          _key?.wipeKey();
          _key = null;
        }),
      );
    }
    final problem = _password.text.isEmpty && _again.text.isEmpty ? null : _passwordProblem;
    return PopScope(
      canPop: !_busy,
      child: SyncSheetFrame(
        icon: const Icon(Icons.person_add_alt_1_outlined),
        title: context.t('klavidor.acct.register.title'),
        leading: TextButton(
          key: const ValueKey('signup-back'),
          style: inheritButtonStyle(context),
          onPressed: _busy ? null : widget.onBack,
          child: Text(context.t('klavidor.back')),
        ),
        actions: [
          FilledButton(
            key: const ValueKey('signup-create'),
            onPressed: _ready ? _create : null,
            child: Text(context.t('klavidor.acct.register.create')),
          ),
        ],
        children: [
          SheetText(
            _server.isEmpty
                ? context.t('klavidor.acct.register.bodyByLink')
                : context.t('klavidor.acct.register.body', {'host': kmHost(_server)}),
          ),
          ?_alert,
          if (_signInInstead)
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: OutlinedButton(
                key: const ValueKey('signup-sign-in'),
                onPressed: _busy ? null : () => widget.onDone(_email.text.trim()),
                child: Text(context.t('klavidor.acct.register.toSignIn')),
              ),
            ),
          ?_certificate,
          if (_open == false) AppAlert(severity: AlertSeverity.info, child: Text(context.t('klavidor.acct.register.closed'))),
          // Also with no address typed, which the link gives
          if (_open == false || widget.server.trim().isEmpty)
            accountField(
              context,
              controller: _token,
              label: context.t('klavidor.acct.register.invite'),
              enabled: !_busy,
              keyboard: TextInputType.url,
              fieldKey: const ValueKey('signup-invite'),
            ),
          if (_invitation == null) AppAlert(severity: AlertSeverity.error, child: Text(context.t('klavidor.acct.register.inviteBad'))),
          if (_otherServer case final link?)
            AppAlert(
              severity: AlertSeverity.warning,
              child: Text(
                context.t('klavidor.acct.register.inviteOtherServer', {'link': kmHost(link.toString()), 'server': kmHost(widget.server)}),
              ),
            ),
          accountField(
            context,
            controller: _email,
            label: context.t('klavidor.field.email'),
            enabled: !_busy,
            keyboard: TextInputType.emailAddress,
            fieldKey: const ValueKey('signup-email'),
          ),
          accountField(
            context,
            controller: _name,
            label: context.t('klavidor.acct.register.name'),
            enabled: !_busy,
            fieldKey: const ValueKey('signup-name'),
          ),
          accountField(
            context,
            controller: _password,
            label: context.t('klavidor.field.password'),
            enabled: !_busy,
            obscure: true,
            helper: context.t('klavidor.acct.register.passwordHelper', {'min': kmMasterPasswordMin}),
            fieldKey: const ValueKey('signup-password'),
          ),
          accountField(
            context,
            controller: _again,
            label: context.t('setup.field.confirm'),
            enabled: !_busy,
            obscure: true,
            fieldKey: const ValueKey('signup-again'),
          ),
          if (problem == 'unchecked')
            const StrengthUnavailable()
          else if (problem != null && problem.isNotEmpty)
            Text(
              context.t('klavidor.acct.password.problem.$problem', {'min': kmMasterPasswordMin}),
              key: const ValueKey('signup-problem'),
              style: AppType.caption.copyWith(color: context.palette.error),
            ),
          SheetText(context.t('klavidor.acct.register.noRecovery')),
          if (_busy)
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 8,
              children: [
                const LinearProgressIndicator(),
                if (_deriving) Text(context.t('klavidor.deriving'), style: AppType.caption.copyWith(color: context.palette.textSecondary)),
              ],
            ),
        ],
      ),
    );
  }

  Widget _doneView(BuildContext context, KmRegistered made) => PopScope(
    canPop: !_busy,
    child: SyncSheetFrame(
      icon: const Icon(Icons.mark_email_read_outlined),
      title: context.t('klavidor.acct.register.doneTitle'),
      actions: [
        FilledButton(
          key: const ValueKey('signup-continue'),
          onPressed: _busy ? null : () => widget.onDone(_madeFor),
          child: Text(context.t('klavidor.acct.register.toSignIn')),
        ),
      ],
      children: [
        AppAlert(
          severity: AlertSeverity.success,
          child: Text(
            context.t(made.confirmationRequired ? 'klavidor.acct.register.confirmMail' : 'klavidor.acct.register.ready', {
              'email': _madeFor,
            }),
          ),
        ),
        ?_alert,
        ?_certificate,
        if (made.confirmationRequired)
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: TextButton(
              key: const ValueKey('signup-resend'),
              onPressed: _busy ? null : _resend,
              child: Text(context.t('klavidor.acct.register.resend')),
            ),
          ),
        if (_busy) const LinearProgressIndicator(),
      ],
    ),
  );
}
