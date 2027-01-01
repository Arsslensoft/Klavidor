// What proves that a server didn't take the passkey just made, after which it is taken out of the vault.
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/account/refused_passkey.dart';
import 'package:klavidor/features/sync/klavidor/km_api.dart';
import 'package:klavidor/features/sync/klavidor/km_webauthn_create.dart';
import 'package:material_ui/material_ui.dart' show SizedBox;

class _Creator implements KmPasskeyCreator {
  /// The seal each request asked for.
  final seals = <bool>[];

  @override
  Future<KmNewCredential?> create(Map<String, Object?> options, Uri server, {required bool prf, required bool seal2}) async {
    seals.add(seal2);
    return (credential: <String, Object?>{'rawId': 'AAAA'}, prfOutput: null as Uint8List?);
  }
}

void main() {
  for (final (name, error, refused) in const [
    ('a refusal of the request', KmError(KmProblem.server, status: 400), true),
    ('a refused code', KmError(KmProblem.auth, status: 401), true),
    ('a refused proof of the device', KmError(KmProblem.auth, status: 401, slug: 'invalid-dpop-proof'), false),
    ('a refused token', KmError(KmProblem.auth, status: 401, invalidToken: true), false),
    ('a time limit', KmError(KmProblem.server, status: 408), false),
    ('a second copy’s answer', KmError(KmProblem.stale, status: 409), false),
    ('a server still writing', KmError(KmProblem.server, status: 503, slug: 'account-busy'), false),
  ]) {
    testWidgets(refused ? '$name proves the passkey wasn’t added' : '$name leaves open whether the passkey was added', (tester) async {
      late WidgetRef ref;
      await tester.pumpWidget(
        ProviderScope(
          child: Consumer(
            builder: (context, watched, _) {
              ref = watched;
              return const SizedBox();
            },
          ),
        ),
      );
      final inner = _Creator();
      final creator = RecordingPasskeyCreator(inner, held: () => const {});
      // Another site's, so that nothing of the vault is asked for
      await creator.create(
        {
          'rp': {'id': 'example.org'},
        },
        Uri.parse('https://kem.example.com'),
        prf: false,
        seal2: true,
      );
      expect(inner.seals, [true], reason: 'the seal asked for reaches the creator inside');

      final shown = await afterRefusedPasskey(ref, creator, error);

      expect(shown, refused ? isA<KmPasskeyNotAdded>() : same(error));
    });
  }
}
