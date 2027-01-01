import 'package:flutter_test/flutter_test.dart';
import 'package:klavidor/features/sync/sync_sheet_frame.dart';
import 'package:klavidor/ui/ui.dart';
import 'package:material_ui/material_ui.dart';

import '../../helpers/test_app.dart';

void main() {
  const problem = Text('The keys couldn’t be replaced.');

  /// A sheet longer than the screen, whose problem stands at its top or at its end. The answer shows or takes away the problem.
  Future<void Function(bool failed)> open(
    WidgetTester tester, {
    required bool top,
    bool failed = false,
    AlertSeverity severity = AlertSeverity.error,
  }) async {
    final fails = ValueNotifier(failed);
    addTearDown(fails.dispose);
    await pumpScreen(
      tester,
      Scaffold(
        body: ValueListenableBuilder(
          valueListenable: fails,
          builder: (context, failed, _) {
            final alert = [if (failed) AppAlert(severity: severity, child: problem)];
            return SyncSheetFrame(
              icon: const Icon(Icons.groups_rounded),
              title: 'Household',
              actions: const [],
              children: [if (top) ...alert, for (var i = 0; i < 40; i++) Text('Line $i'), if (!top) ...alert],
            );
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    return (bool failed) => fails.value = failed;
  }

  Finder shown() => find.byWidget(problem).hitTestable();
  ScrollPosition position(WidgetTester tester) => tester.state<ScrollableState>(find.byType(Scrollable).first).position;

  testWidgets('a problem that comes up above what is on screen is brought into view', (tester) async {
    final show = await open(tester, top: true);
    position(tester).jumpTo(position(tester).maxScrollExtent);
    await tester.pumpAndSettle();
    show(true);
    await tester.pumpAndSettle();
    expect(shown(), findsOneWidget);
  });

  testWidgets('and one that comes up below it', (tester) async {
    final show = await open(tester, top: false);
    show(true);
    await tester.pumpAndSettle();
    expect(shown(), findsOneWidget);
  });

  testWidgets('a sheet that opens with a problem starts at its top', (tester) async {
    await open(tester, top: false, failed: true);
    expect(position(tester).pixels, 0);
  });

  testWidgets('a warning moves nothing', (tester) async {
    final show = await open(tester, top: false, severity: AlertSeverity.warning);
    show(true);
    await tester.pumpAndSettle();
    expect(position(tester).pixels, 0);
  });
}
