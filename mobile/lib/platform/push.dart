import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:klavidor_parts/klavidor_parts.dart' as parts;
import 'package:klavidor_ports/klavidor_ports.dart';

export 'package:klavidor_ports/klavidor_ports.dart'
    show PushDistributor, PushDistributors, PushMessage, PushNudge, PushToken, PushTokens, pushKindApns, pushKindUnifiedPush;

/// This phone's push token and the nudges from other devices: APNs on iOS in the store build, UnifiedPush on Android in
/// both builds, and none elsewhere (add-klavidor-server-sync, design 13; plan add-unifiedpush). Tests override it.
final pushTokensProvider = Provider<PushTokens>((ref) => parts.newPushTokens());
