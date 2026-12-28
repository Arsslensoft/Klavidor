import Flutter
import Foundation
import LocalAuthentication
import UIKit
import WidgetKit

/// Flutter MethodChannel (`com.kemlock.app/call_verify`) for iOS 18+ WidgetKit,
/// Lock Screen widgets, Control Center controls and Action Button shortcuts.
final class CallVerifyChannel {
  static let shared = CallVerifyChannel()

  private static let launchTtlSeconds: TimeInterval = 60

  private var channel: FlutterMethodChannel?
  private var pendingCodeId: String?
  private var pendingCodeExpiresAt: Date?
  private var asked = false
  private var wordlistAssetKey: String?
  private var activeObserver: NSObjectProtocol?
  private let store = CallVerifyStore.shared()
  private let queue = DispatchQueue(label: "com.arsslensoft.klavidor.callverify")

  private init() {}

  func register(with registrar: FlutterPluginRegistrar) {
    let ch = FlutterMethodChannel(name: "com.kemlock.app/call_verify", binaryMessenger: registrar.messenger())
    channel = ch
    wordlistAssetKey = registrar.lookupKey(forAsset: "assets/data/eff_large_wordlist.txt")
    if #available(iOS 18.0, *) {
      Task { @MainActor [weak self] in
        OpenCallVerifyIntent.onOpen = { [weak self] id in
          self?.deliverCodeId(id)
        }
      }
    }
    if activeObserver == nil {
      activeObserver = NotificationCenter.default.addObserver(
        forName: UIApplication.didBecomeActiveNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in
        if let pending = self?.store.consumePendingLaunchCodeId() {
          self?.deliverCodeId(pending)
        }
      }
    }
    ch.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
  }

  /// Handles `klavidor://call-verify?id=<safeCodeId>&t=<launchToken>` if invoked.
  /// Consumes and rotates the App Group launch token in constant time so tokens are
  /// single-use and unauthenticated callers cannot trigger Call Verify.
  @discardableResult
  func handleURL(_ url: URL) -> Bool {
    guard url.scheme?.lowercased() == "klavidor", url.host?.lowercased() == "call-verify" else { return false }
    let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
    let token = components?.queryItems?.first(where: { $0.name == "t" })?.value
    guard store.consumeLaunchToken(token) else { return true }
    let id = components?.queryItems?.first(where: { $0.name == "id" })?.value?.trimmingCharacters(in: .whitespacesAndNewlines)
    deliverCodeId(id?.isEmpty == false ? id! : "__any__")
    return true
  }

  func deliverCodeId(_ id: String) {
    DispatchQueue.main.async {
      // Clear any persisted pending launch file so didBecomeActiveNotification cannot double-deliver.
      self.store.clearPendingLaunchCodeId()
      if self.asked, let ch = self.channel {
        ch.invokeMethod("openSafeCode", arguments: id)
      } else {
        self.pendingCodeId = id
        self.pendingCodeExpiresAt = Date().addingTimeInterval(Self.launchTtlSeconds)
      }
    }
  }

  private func consumeInMemoryPending() -> String? {
    let id = pendingCodeId
    let exp = pendingCodeExpiresAt
    pendingCodeId = nil
    pendingCodeExpiresAt = nil
    guard let id, let exp, exp > Date() else { return nil }
    return id
  }

  private func resolveWordlistURL() -> URL? {
    if let key = wordlistAssetKey {
      if let url = Bundle.main.url(forResource: key, withExtension: nil) { return url }
      if let url = Bundle(identifier: "io.flutter.flutter.app")?.url(forResource: key, withExtension: nil) { return url }
    }
    return Bundle.main.url(
      forResource: "eff_large_wordlist",
      withExtension: "txt",
      subdirectory: "Frameworks/App.framework/flutter_assets/assets/data"
    )
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any] ?? [:]
    switch call.method {
    case "status":
      guard #available(iOS 18.0, *) else {
        result(["supported": false, "biometrics": false, "deviceCredential": false, "activeVaultId": "", "instantReveal": false])
        return
      }
      queue.async {
        let bio = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        let cred = LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
        let index = self.store.readIndex()
        DispatchQueue.main.async {
          result([
            "supported": true,
            "biometrics": bio,
            "deviceCredential": cred,
            "activeVaultId": index?.vaultId ?? "",
            "instantReveal": index?.instantReveal ?? false,
          ])
        }
      }
    case "write":
      guard #available(iOS 18.0, *),
        let copy = args["copy"] as? String,
        let index = args["index"] as? String
      else {
        result(false)
        return
      }
      let instantReveal = args["instantReveal"] as? Bool ?? false
      let wordlistURL = resolveWordlistURL()
      queue.async {
        if let assetURL = wordlistURL {
          self.store.ensureWordlistCopied(from: assetURL)
        }
        let ok = self.store.write(copyJson: copy, indexJson: index, instantReveal: instantReveal)
        if ok { self.reloadWidgets() }
        DispatchQueue.main.async { result(ok) }
      }
    case "removeVault":
      let vaultId = args["vaultId"] as? String ?? ""
      queue.async {
        let removal = self.store.removeVault(vaultId)
        if removal.removed { self.reloadWidgets() }
        DispatchQueue.main.async {
          if removal.ok {
            result(nil)
          } else {
            result(FlutterError(code: "removeFailed", message: "Could not remove Call Verify copy.", details: nil))
          }
        }
      }
    case "removeAll":
      queue.async {
        let ok = self.store.removeAll()
        self.reloadWidgets()
        DispatchQueue.main.async {
          if ok {
            result(nil)
          } else {
            result(FlutterError(code: "removeFailed", message: "Could not remove Call Verify copies.", details: nil))
          }
        }
      }
    case "initialLaunchCodeId":
      asked = true
      let id = consumeInMemoryPending() ?? store.consumePendingLaunchCodeId()
      result(id)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func reloadWidgets() {
    WidgetCenter.shared.reloadAllTimelines()
    if #available(iOS 18.0, *) {
      ControlCenter.shared.reloadAllControls()
    }
  }
}
