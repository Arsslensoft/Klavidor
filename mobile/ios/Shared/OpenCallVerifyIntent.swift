import AppIntents
import Foundation

/// Opens Klavidor directly to the Safe Code verification sheet (used by the
/// iOS 18 Control Center control, Lock Screen corner, and Action Button).
///
/// Compiled into both `Runner` and `CallVerifyWidget` with `openAppWhenRun = true`
/// so iOS launches the host app directly and runs `perform()` in-process without
/// relying on `OpenURLIntent` (which only accepts Universal Links).
@available(iOS 18.0, *)
struct OpenCallVerifyIntent: AppIntent {
  static var title: LocalizedStringResource = "Verify Call"
  static var description = IntentDescription("Opens Klavidor to verify a family member or contact during a call.")
  static var openAppWhenRun: Bool = true

  /// Optional in-process hook registered by `CallVerifyChannel` when the main app launches.
  @MainActor static var onOpen: ((String) -> Void)?

  func perform() async throws -> some IntentResult {
    CallVerifyStore.shared().savePendingLaunchCodeId("__any__")
    await MainActor.run {
      Self.onOpen?("__any__")
    }
    return .result()
  }
}
