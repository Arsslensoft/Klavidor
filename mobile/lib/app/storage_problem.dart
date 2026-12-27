import 'package:material_ui/material_ui.dart';

import '../i18n/messages.dart';
import '../ui/ui.dart';

/// What the app shows when it can't read its data on this phone: that nothing was deleted, and a way on. It runs
/// without the stored values, so in the phone's language and look.
class StorageProblemApp extends StatefulWidget {
  const StorageProblemApp({super.key, required this.messages, required this.retry, this.setAside});

  final Messages messages;

  /// Starts again.
  final Future<void> Function() retry;

  /// Sets the damaged files aside and starts again; null when it isn't a damaged file.
  final Future<void> Function()? setAside;

  @override
  State<StorageProblemApp> createState() => _StorageProblemAppState();
}

class _StorageProblemAppState extends State<StorageProblemApp> {
  var _busy = false;

  Future<void> _run(Future<void> Function() action) async {
    setState(() => _busy = true);
    try {
      await action();
    } catch (error) {
      debugPrint('Starting again failed: $error');
    }
    if (mounted) setState(() => _busy = false);
  }

  @override
  Widget build(BuildContext context) {
    String t(String id) => widget.messages.t(id);
    return MaterialApp(
      title: 'Klavidor',
      debugShowCheckedModeBanner: false,
      theme: buildAppTheme(Brightness.light),
      darkTheme: buildAppTheme(Brightness.dark),
      home: Scaffold(
        body: SafeArea(
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(24),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 440),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 16,
                  children: [
                    Text(t('start.unreadable.title'), textAlign: TextAlign.center, style: AppType.h2),
                    Text(t('start.unreadable.body'), textAlign: TextAlign.center),
                    if (widget.setAside != null) Text(t('start.unreadable.damaged'), textAlign: TextAlign.center),
                    FilledButton(onPressed: _busy ? null : () => _run(widget.retry), child: Text(t('start.unreadable.retry'))),
                    if (widget.setAside case final setAside?)
                      TextButton(onPressed: _busy ? null : () => _run(setAside), child: Text(t('start.unreadable.setAside'))),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
