import CryptoKit
import Flutter
import UIKit
import UserNotifications

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  /// The ground colour laid over the app while it is inactive, so the app switcher snapshot shows
  /// no codes. Nothing shows through it, as large digits might through a blur.
  private var privacyCover: UIView?

  /// The app's ground colour for the phone's appearance: `Ground` in lib/ui/theme/tokens.dart.
  private static let ground = UIColor { traits in
    if traits.userInterfaceStyle == .dark {
      return UIColor(red: 10 / 255, green: 11 / 255, blue: 13 / 255, alpha: 1)
    }
    return UIColor(red: 244 / 255, green: 244 / 255, blue: 241 / 255, alpha: 1)
  }

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    // Notifications rather than SceneDelegate overrides, so FlutterSceneDelegate still tells plugins.
    let center = NotificationCenter.default
    center.addObserver(self, selector: #selector(coverCodes(_:)), name: UIScene.willDeactivateNotification, object: nil)
    center.addObserver(self, selector: #selector(uncoverCodes), name: UIScene.didActivateNotification, object: nil)
    // Key reminders: flutter_local_notifications shows and answers notifications through the app delegate.
    UNUserNotificationCenter.current().delegate = self as? UNUserNotificationCenterDelegate
    // Suggestions the version before saved for exact-host rules and remembered picks go, once
    if #available(iOS 18.0, *) { IdentitySync.refreshOnce() }
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  /// No keyboard of another app is shown in Klavidor: iOS keeps them out of hidden password fields
  /// only, and a secret typed by hand, a note or a password being shown would go through one that
  /// may send what is typed elsewhere. FlutterAppDelegate has no answer of its own to call.
  override func application(
    _ application: UIApplication,
    shouldAllowExtensionPointIdentifier extensionPointIdentifier: UIApplication.ExtensionPointIdentifier
  ) -> Bool {
    extensionPointIdentifier != .keyboard
  }

  /// APNs gave this phone its token (PushChannel). The plugins are told too, as FlutterAppDelegate does.
  override func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
    PushChannel.shared.registered(deviceToken)
    super.application(application, didRegisterForRemoteNotificationsWithDeviceToken: deviceToken)
  }

  override func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
    PushChannel.shared.registrationFailed()
    super.application(application, didFailToRegisterForRemoteNotificationsWithError: error)
  }

  /// A push from the relay: a `sync` or `approval` nudge, sent with `content-available` so it reaches the app in
  /// front or behind. Nothing is fetched here; Dart decides, and only while the vault is open.
  override func application(
    _ application: UIApplication,
    didReceiveRemoteNotification userInfo: [AnyHashable: Any],
    fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
  ) {
    PushChannel.shared.received(userInfo)
    super.application(application, didReceiveRemoteNotification: userInfo, fetchCompletionHandler: completionHandler)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorAutofill") {
      AutofillChannel.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorCallVerify") {
      CallVerifyChannel.shared.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorUnlockKeys") {
      UnlockKeyChannel.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorDeviceKeys") {
      DeviceKeyChannel.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorBrowserAuth") {
      BrowserAuthChannel.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorPush") {
      PushChannel.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorClipboard") {
      SecretPasteboard.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorScreenCapture") {
      ScreenCapture.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorSetupLinks") {
      SetupLinks.shared.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorSecurityKeys") {
      SecurityKeyChannel.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorSharedItems") {
      SharedItemsChannel.shared.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorCredentialExchange") {
      CredentialExchangeChannel.shared.register(with: registrar)
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KlavidorVaultFiles") {
      VaultFiles.register(with: registrar)
    }
  }

  /// iOS takes the app switcher snapshot after the scene resigns active, so the codes are covered now.
  @objc private func coverCodes(_ notification: Notification) {
    guard privacyCover == nil,
      let scene = notification.object as? UIWindowScene,
      let window = scene.windows.first(where: { $0.isKeyWindow }) ?? scene.windows.first
    else { return }
    let cover = UIView(frame: window.bounds)
    cover.backgroundColor = AppDelegate.ground
    cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    window.addSubview(cover)
    privacyCover = cover
  }

  @objc private func uncoverCodes() {
    privacyCover?.removeFromSuperview()
    privacyCover = nil
  }
}

/// The directory of the app's values (`FilePreferences`, lib/core/storage/preferences_backend.dart): the vaults and
/// the settings, a file each. Its files can't be opened while the phone is locked, which UserDefaults, where earlier
/// versions kept them, allows after the first unlock. They are in the phone's backups, as before.
enum VaultFiles {
  static var directory: URL? {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?.appendingPathComponent("values", isDirectory: true)
  }

  /// The value under [key] in [directory], or nil.
  static func value(of key: String, in directory: URL) -> String? {
    let name = SHA256.hash(data: Data(key.utf8)).map { String(format: "%02x", $0) }.joined() + ".json"
    guard let data = try? Data(contentsOf: directory.appendingPathComponent(name)),
      let stored = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
      stored["key"] as? String == key
    else { return nil }
    return stored["value"] as? String
  }

  static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(name: "klavidor/vault_files", binaryMessenger: registrar.messenger())
    channel.setMethodCallHandler { call, result in
      guard call.method == "directory" else { return result(FlutterMethodNotImplemented) }
      // Launched behind a locked phone, by a push: the files can be read once it is unlocked, and Dart waits
      guard !UIApplication.shared.isProtectedDataAvailable else { return prepare(result) }
      whenUnlocked { prepare(result) }
    }
  }

  /// [work] once, the first time the phone is found unlocked. The notification of that can be missed by an app iOS had
  /// suspended, so coming to the front asks again.
  static func whenUnlocked(
    available: @escaping () -> Bool = { UIApplication.shared.isProtectedDataAvailable }, center: NotificationCenter = .default,
    _ work: @escaping () -> Void
  ) {
    var observers: [NSObjectProtocol] = []
    var done = false
    let check: (Notification) -> Void = { _ in
      guard !done, available() else { return }
      done = true
      observers.forEach(center.removeObserver)
      observers = []
      work()
    }
    let names = [
      UIApplication.protectedDataDidBecomeAvailableNotification, UIApplication.didBecomeActiveNotification,
      UIApplication.willEnterForegroundNotification,
    ]
    observers = names.map { center.addObserver(forName: $0, object: nil, queue: .main, using: check) }
  }

  private static func prepare(_ result: FlutterResult) {
    guard let directory else { return result(FlutterError(code: "failed", message: "No directory", details: nil)) }
    let protection: [FileAttributeKey: Any] = [.protectionKey: FileProtectionType.completeUnlessOpen]
    do {
      let files = FileManager.default
      try files.createDirectory(at: directory, withIntermediateDirectories: true, attributes: protection)
      try files.setAttributes(protection, ofItemAtPath: directory.path)
      // One file that refuses doesn't keep the app from the others: it has the class it was made with
      for name in try files.contentsOfDirectory(atPath: directory.path) {
        try? files.setAttributes(protection, ofItemAtPath: directory.appendingPathComponent(name).path)
      }
      result(directory.path)
    } catch {
      result(FlutterError(code: "failed", message: error.localizedDescription, details: nil))
    }
  }
}
