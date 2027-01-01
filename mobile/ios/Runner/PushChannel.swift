import Flutter
import Foundation
import UIKit
import UserNotifications

/// What a push message may ask for, and the token's text. A message carries only its type, `sync` or `approval`,
/// as `PushNudge` in klavidor_ports reads it; anything else it carries is not read.
enum PushPayload {
  static let types: Set<String> = ["sync", "approval"]

  /// The nudge type of a remote notification's `userInfo`, or nil when it names none this build knows.
  static func nudgeType(_ userInfo: [AnyHashable: Any]) -> String? {
    guard let type = userInfo["type"] as? String, types.contains(type) else { return nil }
    return type
  }

  /// The token as lower-case hex, which is how the relay takes an APNs token.
  static func hex(_ token: Data) -> String {
    token.map { String(format: "%02x", $0) }.joined()
  }
}

/// The phone's side of `lib/platform/push.dart`, `com.klavidor.app/push`: this phone's APNs token, and the nudges
/// that arrive with it (add-klavidor-server-sync, design 13). `token` asks for permission to show alerts, then
/// registers with APNs and answers with the token; a refusal, or a failed registration, answers nil. `stop` ends the
/// registration, so that APNs refuses what a server still sends to the token. The app
/// delegate hands over the token and each remote notification; `nudge` goes to Dart with the type and nothing
/// else.
final class PushChannel {
  static let shared = PushChannel()

  static func register(with registrar: FlutterPluginRegistrar) {
    shared.attach(FlutterMethodChannel(name: "com.klavidor.app/push", binaryMessenger: registrar.messenger()))
  }

  private let authorize: (@escaping (Bool) -> Void) -> Void
  private let registerRemote: () -> Void
  private let unregisterRemote: () -> Void
  private let unlocked: () -> Bool
  private let post: (String, String) -> Void
  private let defaults: UserDefaults
  private var channel: FlutterMethodChannel?
  /// Whether Dart has started in this process, and so raises its own notice for a nudge.
  private var dartStarted = false
  private var token: String?
  private var waiting: [FlutterResult] = []
  /// Whether a token was asked for since the last `stop`: an answer that comes after it is not kept.
  private var wanted = false

  init(
    authorize: @escaping (@escaping (Bool) -> Void) -> Void = { done in
      UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, _ in done(granted) }
    },
    registerRemote: @escaping () -> Void = { UIApplication.shared.registerForRemoteNotifications() },
    unregisterRemote: @escaping () -> Void = { UIApplication.shared.unregisterForRemoteNotifications() },
    unlocked: @escaping () -> Bool = { UIApplication.shared.isProtectedDataAvailable },
    post: @escaping (String, String) -> Void = PushChannel.notify,
    defaults: UserDefaults = .standard
  ) {
    self.authorize = authorize
    self.registerRemote = registerRemote
    self.unregisterRemote = unregisterRemote
    self.unlocked = unlocked
    self.post = post
    self.defaults = defaults
  }

  private static let noticeKey = "com.kemlock.app.push.lockedNotice"

  /// The notice of a sign-in request, under the id Dart's own has (`PluginApprovalNotice`), so Dart takes it back.
  static func notify(_ title: String, _ body: String) {
    let content = UNMutableNotificationContent()
    content.title = title
    content.body = body
    content.sound = .default
    UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "19201", content: content, trigger: nil))
  }

  /// Dart is up and gives the notice's words in the app's language. They are kept for a start on a locked phone, when
  /// Dart waits for the unlock and can raise nothing.
  func lockedNotice(title: String, body: String) {
    dartStarted = true
    defaults.set([title, body], forKey: Self.noticeKey)
  }

  private func attach(_ channel: FlutterMethodChannel) {
    self.channel = channel
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return result(nil) }
      switch call.method {
      case "token": self.requestToken(result)
      case "lockedNotice":
        let arguments = call.arguments as? [String: Any]
        guard let title = arguments?["title"] as? String, let body = arguments?["body"] as? String else { return result(nil) }
        self.lockedNotice(title: title, body: body)
        result(nil)
      case "stop":
        self.stop()
        result(nil)
      default: result(FlutterMethodNotImplemented)
      }
    }
  }

  func requestToken(_ result: @escaping FlutterResult) {
    wanted = true
    if let token = token { return result(token) }
    authorize { [weak self] granted in
      let finish = {
        guard let self else { return result(nil) }
        guard granted, self.wanted else { return result(nil) }
        // Re-check token in case APNs delivered it while requestAuthorization was awaiting.
        if let token = self.token { return result(token) }
        self.waiting.append(result)
        self.registerRemote()
      }
      if Thread.isMainThread { finish() } else { DispatchQueue.main.async(execute: finish) }
    }
  }

  /// Ends the registration with APNs and forgets the token; the next `requestToken` registers again. Whoever waits for a
  /// token gets none.
  func stop() {
    wanted = false
    token = nil
    registrationFailed()
    unregisterRemote()
  }

  /// APNs gave this phone [data] as its token.
  func registered(_ data: Data) {
    guard wanted else { return }
    let text = PushPayload.hex(data)
    token = text
    let answers = waiting
    waiting = []
    for answer in answers { answer(text) }
  }

  /// APNs refused to register this phone: whoever waits for a token gets none.
  func registrationFailed() {
    let answers = waiting
    waiting = []
    for answer in answers { answer(nil) }
  }

  /// A remote notification arrived. It reaches Dart with its type only, and only a type this build knows.
  func received(_ userInfo: [AnyHashable: Any]) {
    guard let type = PushPayload.nudgeType(userInfo) else { return }
    if type == "approval", !dartStarted, !unlocked(), let text = defaults.stringArray(forKey: Self.noticeKey), text.count == 2 {
      post(text[0], text[1])
    }
    channel?.invokeMethod("nudge", arguments: ["type": type])
  }
}
