import AppIntents
import Foundation

/// Opens Klavidor directly to the Safe Code verification sheet (used by the
/// iOS 18 Home Screen widgets, Control Center control, Lock Screen corner,
/// and Action Button).
///
/// Compiled into both `Runner` and `CallVerifyWidget` with `openAppWhenRun = true`
/// and `authenticationPolicy = .requiresLocalDeviceAuthentication` so iOS
/// launches Klavidor directly (bundle-bound, immune to custom URL scheme
/// hijacking) and runs `perform()` in-process.
@available(iOS 18.0, *)
struct OpenCallVerifyIntent: AppIntent {
  static var title: LocalizedStringResource = "Verify Call"
  static var description = IntentDescription("Opens Klavidor to verify a family member or contact during a call.")
  static var openAppWhenRun: Bool = true
  static var authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

  @Parameter(title: "Safe Code ID", default: "__any__")
  var codeId: String

  init() {
    self.codeId = "__any__"
  }

  init(codeId: String) {
    self.codeId = codeId.isEmpty ? "__any__" : codeId
  }

  /// Optional in-process hook registered by `CallVerifyChannel` when the main app launches.
  @MainActor static var onOpen: ((String) -> Void)?

  func perform() async throws -> some IntentResult {
    let target = codeId.trimmingCharacters(in: .whitespacesAndNewlines)
    let id = target.isEmpty ? "__any__" : target
    let deliveredInProcess = await MainActor.run { () -> Bool in
      guard let onOpen = Self.onOpen else { return false }
      onOpen(id)
      return true
    }
    // Only persist pending launch file on cold start (before CallVerifyChannel registered onOpen),
    // preventing double delivery when UIApplication.didBecomeActiveNotification fires.
    if !deliveredInProcess {
      CallVerifyStore.shared().savePendingLaunchCodeId(id)
    }
    return .result()
  }
}
