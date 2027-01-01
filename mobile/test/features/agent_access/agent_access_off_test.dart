import 'package:flutter_riverpod/misc.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/agent_access/agent_access_flag.dart';
import 'package:klavidor/features/agent_access/agent_approver_service.dart';
import 'package:klavidor/features/agent_access/agent_home_screen.dart';
import 'package:klavidor/features/agent_access/agent_pairing_screen.dart';
import 'package:klavidor/router.dart';

import '../../helpers/app_harness.dart';
import '../../helpers/test_app.dart';

void main() {
  testWidgets('Agent Access has no Settings row and no route, and nothing of it is created', (tester) async {
    expect(agentAccessEnabled, isFalse, reason: 'see the list beside the constant before turning it on');

    final app = TestApp();
    await app.createVault('correct horse battery staple');
    await app.pump(tester);
    await app.unlock(tester, 'correct horse battery staple');

    final router = app.container.read(routerProvider);
    router.go('/settings');
    await tester.pumpAndSettle();
    expect(find.text(t('settings.agentAccess'), skipOffstage: false), findsNothing);

    for (final path in [agentAccessHomePath, agentAccessPairPath, agentAccessEnrollPhonePath]) {
      expect(router.configuration.findMatch(Uri.parse(path)).isError, isTrue, reason: path);
      router.go(path);
      await tester.pumpAndSettle();
      expect(find.byType(AgentHomeScreen, skipOffstage: false), findsNothing, reason: path);
      expect(find.byType(AgentPairingScreen, skipOffstage: false), findsNothing, reason: path);
    }

    for (final provider in <ProviderBase<Object?>>[
      agentCryptoWorkerProvider,
      approverKeyStoreProvider,
      agentReplayStoreProvider,
      agentBiometricGateProvider,
      agentSecretResolverProvider,
      agentAccessApiProvider,
      agentApproverServiceProvider,
      agentAccessControllerProvider,
    ]) {
      // Its replacement is not offered on a provider of any type
      // ignore: deprecated_member_use
      expect(app.container.exists(provider), isFalse, reason: '$provider');
    }
  });
}
