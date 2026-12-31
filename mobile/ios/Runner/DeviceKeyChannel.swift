import CryptoKit
import Flutter
import Foundation
import LocalAuthentication
import Security

/// Why a device key couldn't be made or used, as `lib/platform/device_keys.dart` reads the error codes.
enum DeviceKeyError: Error, Equatable {
  /// The phone has no Secure Enclave (a simulator, some older phones).
  case unavailable(String)
  /// There is no key under the tag.
  case missing
  /// The Keychain or the Secure Enclave failed.
  case failed(String)
  /// The person didn't confirm it's them.
  case cancelled

  var code: String {
    switch self {
    case .unavailable: return "unavailable"
    case .missing: return "missing"
    case .failed: return "failed"
    case .cancelled: return "cancelled"
    }
  }

  var message: String? {
    switch self {
    case .unavailable(let message), .failed(let message): return message
    case .missing, .cancelled: return nil
    }
  }

  static func from(_ error: Unmanaged<CFError>?, _ fallback: String) -> DeviceKeyError {
    guard let error = error?.takeRetainedValue() as Error? else { return .failed(fallback) }
    return isCancel(error as NSError) ? .cancelled : .failed(error.localizedDescription)
  }

  /// Whether [error] is the person not confirming it's them: a prompt closed, or an unlock that failed.
  static func isCancel(_ error: NSError) -> Bool {
    if error.domain == NSOSStatusErrorDomain { return error.code == Int(errSecUserCanceled) || error.code == Int(errSecAuthFailed) }
    guard error.domain == LAError.errorDomain else { return false }
    let codes: [LAError.Code] = [.userCancel, .systemCancel, .appCancel, .authenticationFailed, .userFallback]
    return codes.contains { $0.rawValue == error.code }
  }
}

/// The Secure Enclave keys behind the Klavidor Server session: one P-256 key per tag, kept as a permanent key
/// whose application tag is `com.kemlock.app.devicekey.<tag>`, on this phone only. A signing key signs DPoP
/// proofs (ECDSA, SHA-256, DER): it is accessible after the first unlock and needs no user presence
/// (`.privateKeyUsage` alone), so a sync needs no prompt. A wrapping key wraps the trusted-device key by ECIES
/// (X9.63, SHA-256, AES-GCM); that of a trusted phone (a `trust2.` tag) is usable on an unlocked phone only, and
/// opens nothing before Face ID, Touch ID or the passcode. The private half never leaves the Secure Enclave.
enum DeviceKeychain {
  static let prefix = "com.kemlock.app.devicekey."
  static let eciesAlgorithm = SecKeyAlgorithm.eciesEncryptionStandardVariableIVX963SHA256AESGCM

  /// The app's own Keychain access group from Info.plist's `KemlockUnlockKeychainGroup`, keeping
  /// Secure Enclave device keys isolated from the AutoFill extension. Nil on unsigned builds.
  static var accessGroup: String? {
    guard let group = Bundle.main.object(forInfoDictionaryKey: "KemlockUnlockKeychainGroup") as? String else { return nil }
    // "$(AppIdentifierPrefix)com.arsslensoft.kemlock" with an empty prefix leaves no team id in front.
    return group.hasPrefix("com.arsslensoft.kemlock") || group.isEmpty ? nil : group
  }

  /// The shared access group earlier builds wrote device keys into when `kSecAttrAccessGroup`
  /// was omitted, used only for migration lookups and clean deletion.
  static var legacyAccessGroup: String? {
    guard let group = Bundle.main.object(forInfoDictionaryKey: "KemlockKeychainGroup") as? String else { return nil }
    guard !group.hasPrefix("com.arsslensoft.kemlock"), !group.isEmpty, group != accessGroup else { return nil }
    return group
  }

  /// A tag of plain characters and a limited length, as the Android side takes.
  static func isValidTag(_ tag: String) -> Bool {
    guard (1...128).contains(tag.count) else { return false }
    return tag.unicodeScalars.allSatisfy { scalar in
      (scalar.value < 128) && (CharacterSet.alphanumerics.contains(scalar) || "_.:-".unicodeScalars.contains(scalar))
    }
  }

  static func applicationTag(_ tag: String) -> Data { Data((prefix + tag).utf8) }

  /// Whether the key under [tag] asks for the person: the wrapping key of a trusted phone (`km_trust.dart`).
  static func asksForPresence(_ tag: String) -> Bool { tag.hasPrefix("trust2.") }

  /// Whether the key under [tag] requires strong biometrics only with enrollment invalidation (`agentbio.`).
  static func asksForStrongBiometric(_ tag: String) -> Bool { tag.hasPrefix("agentbio.") }

  /// Whether the key under [tag] requires any interactive user authentication on unwrap.
  static func asksForAuth(_ tag: String) -> Bool { asksForPresence(tag) || asksForStrongBiometric(tag) }

  static func accessControl(presence: Bool = false, strongBiometric: Bool = false) throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    let accessible: CFString
    let flags: SecAccessControlCreateFlags
    if strongBiometric {
      accessible = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
      flags = [.privateKeyUsage, .biometryCurrentSet]
    } else if presence {
      accessible = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      flags = [.privateKeyUsage, .userPresence]
    } else {
      accessible = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
      flags = .privateKeyUsage
    }
    guard let access = SecAccessControlCreateWithFlags(kCFAllocatorDefault, accessible, flags, &error)
    else { throw DeviceKeyError.from(error, "Keychain error") }
    return access
  }

  /// What `SecKeyCreateRandomKey` is asked for: a permanent P-256 key in the Secure Enclave under [tag],
  /// explicitly scoped to the app-private [accessGroup] so the AutoFill extension cannot access it.
  static func creationAttributes(tag: String, access: SecAccessControl, accessGroup: String? = DeviceKeychain.accessGroup) -> [String: Any] {
    var attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: applicationTag(tag),
        kSecAttrAccessControl as String: access,
      ] as [String: Any],
    ]
    if let accessGroup { attributes[kSecAttrAccessGroup as String] = accessGroup }
    return attributes
  }

  static func lookup(_ tag: String, accessGroup: String? = DeviceKeychain.accessGroup) -> [String: Any] {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: applicationTag(tag),
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    ]
    if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
    return query
  }

  /// Makes the key under [tag], replacing any earlier one.
  static func create(_ tag: String) throws -> SecKey {
    guard SecureEnclave.isAvailable else { throw DeviceKeyError.unavailable("This phone has no Secure Enclave") }
    delete(tag)
    let strongBiometric = asksForStrongBiometric(tag)
    let presence = asksForPresence(tag)
    if strongBiometric, !LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) {
      throw DeviceKeyError.unavailable("This phone has no biometrics enrolled")
    }
    // A phone with no passcode can't ask for the person
    if presence, !LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) {
      throw DeviceKeyError.unavailable("This phone has no passcode")
    }
    var error: Unmanaged<CFError>?
    let access = try accessControl(presence: presence, strongBiometric: strongBiometric)
    guard let key = SecKeyCreateRandomKey(creationAttributes(tag: tag, access: access) as CFDictionary, &error) else {
      throw DeviceKeyError.from(error, "The Secure Enclave made no key")
    }
    return key
  }

  /// The private key under [tag], a reference into the Secure Enclave. Checks the app-private access
  /// group first, falling back to the legacy shared group for existing keys (attempting migration).
  static func privateKey(_ tag: String, context: LAContext? = nil) throws -> SecKey {
    if let key = try findKey(tag, in: accessGroup, context: context) { return key }
    if let legacy = legacyAccessGroup, let key = try findKey(tag, in: legacy, context: context) {
      if let target = accessGroup {
        _ = SecItemUpdate(lookup(tag, accessGroup: legacy) as CFDictionary, [kSecAttrAccessGroup as String: target] as CFDictionary)
      }
      return key
    }
    throw DeviceKeyError.missing
  }

  private static func findKey(_ tag: String, in group: String?, context: LAContext?) throws -> SecKey? {
    var query = lookup(tag, accessGroup: group)
    query[kSecReturnRef as String] = true
    if let context { query[kSecUseAuthenticationContext as String] = context }
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let item else {
      throw DeviceKeyError.failed((SecCopyErrorMessageString(status, nil) as String?) ?? "Keychain error \(status)")
    }
    return (item as! SecKey)  // swiftlint:disable:this force_cast
  }

  /// [key]'s public point, X9.63: 0x04, x, y.
  static func publicPoint(of key: SecKey) throws -> Data {
    guard let pub = SecKeyCopyPublicKey(key) else { throw DeviceKeyError.failed("The key has no public half") }
    var error: Unmanaged<CFError>?
    guard let data = SecKeyCopyExternalRepresentation(pub, &error) as Data? else {
      throw DeviceKeyError.from(error, "The public key can't be read")
    }
    return data
  }

  /// Whether the key under [tag] can still be used: a trusted phone's key opens nothing while the phone has no passcode,
  /// and an `agentbio.` key requires enrolled biometrics.
  static func usable(_ tag: String) throws -> Bool {
    do { _ = try privateKey(tag) } catch DeviceKeyError.missing { return false }
    if asksForStrongBiometric(tag) {
      return LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }
    return !asksForPresence(tag) || LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
  }

  static func sign(_ tag: String, message: Data) throws -> Data {
    let key = try privateKey(tag)
    var error: Unmanaged<CFError>?
    guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error) as Data? else {
      throw DeviceKeyError.from(error, "The Secure Enclave signed nothing")
    }
    return signature
  }

  static func wrap(_ tag: String, key: Data) throws -> Data {
    guard let pub = SecKeyCopyPublicKey(try privateKey(tag)) else { throw DeviceKeyError.failed("The key has no public half") }
    return try wrap(key, to: pub)
  }

  /// A presence or strong-biometric key shows the system's prompt first, with [reason].
  static func unwrap(_ tag: String, wrapped: Data, reason: String? = nil) throws -> Data {
    var context: LAContext?
    if asksForAuth(tag) {
      let la = LAContext()
      if let reason, !reason.isEmpty { la.localizedReason = reason }
      if asksForStrongBiometric(tag) { la.localizedFallbackTitle = "" }
      context = la
    }
    return try unwrap(wrapped, with: try privateKey(tag, context: context))
  }

  /// [key] wrapped by ECIES to [publicKey]: X9.63 key agreement and KDF with SHA-256, AES-GCM, the IV in the output. A
  /// key that isn't in the Secure Enclave wraps the same way, which is how the unit test runs it.
  static func wrap(_ key: Data, to publicKey: SecKey) throws -> Data {
    guard SecKeyIsAlgorithmSupported(publicKey, .encrypt, eciesAlgorithm) else { throw DeviceKeyError.failed("The key can't wrap") }
    var error: Unmanaged<CFError>?
    guard let wrapped = SecKeyCreateEncryptedData(publicKey, eciesAlgorithm, key as CFData, &error) as Data? else {
      throw DeviceKeyError.from(error, "The key wrapped nothing")
    }
    return wrapped
  }

  /// What [wrap(_:to:)] returned, opened with the private key: another key, or a changed byte, throws.
  static func unwrap(_ wrapped: Data, with privateKey: SecKey) throws -> Data {
    guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, eciesAlgorithm) else { throw DeviceKeyError.failed("The key can't unwrap") }
    var error: Unmanaged<CFError>?
    guard let opened = SecKeyCreateDecryptedData(privateKey, eciesAlgorithm, wrapped as CFData, &error) as Data? else {
      throw DeviceKeyError.from(error, "The wrapped key doesn't open")
    }
    return opened
  }

  /// False when the Keychain refused to delete the key.
  @discardableResult
  static func delete(_ tag: String) -> Bool {
    var removed = gone(SecItemDelete(lookup(tag, accessGroup: accessGroup) as CFDictionary))
    if let legacy = legacyAccessGroup {
      removed = gone(SecItemDelete(lookup(tag, accessGroup: legacy) as CFDictionary)) && removed
    }
    return removed
  }

  /// Deletes every Klavidor device key (application tag prefixed with [prefix]) across both the
  /// app-private and legacy shared access groups, leaving AutoFill and unlock keys untouched.
  /// False when the Keychain refused to list or delete a key.
  @discardableResult
  static func deleteAll() -> Bool {
    var removed = deleteAll(in: accessGroup)
    if let legacy = legacyAccessGroup {
      removed = deleteAll(in: legacy) && removed
    }
    return removed
  }

  /// Whether [status] leaves no key: a build with no Keychain, as an unsigned one, keeps none.
  private static func gone(_ status: OSStatus) -> Bool {
    status == errSecSuccess || status == errSecItemNotFound || status == errSecMissingEntitlement
  }

  private static func deleteAll(in group: String?) -> Bool {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnAttributes as String: true,
      kSecMatchLimit as String: kSecMatchLimitAll,
    ]
    if let group { query[kSecAttrAccessGroup as String] = group }
    var items: CFTypeRef?
    let listed = SecItemCopyMatching(query as CFDictionary, &items)
    guard listed == errSecSuccess, let list = items as? [[String: Any]] else { return gone(listed) }
    var removed = true
    let prefixData = Data(prefix.utf8)
    for item in list {
      guard let tagData = item[kSecAttrApplicationTag as String] as? Data, tagData.starts(with: prefixData) else {
        continue
      }
      var deleteQuery: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrApplicationTag as String: tagData,
      ]
      if let group { deleteQuery[kSecAttrAccessGroup as String] = group }
      removed = gone(SecItemDelete(deleteQuery as CFDictionary)) && removed
    }
    return removed
  }
}

/// The second device key, ML-DSA-87 in the Secure Enclave from iOS 26, beside the P-256 one. Nothing is put in the
/// Keychain: what finds the key again is its data representation, which only this phone's Secure Enclave opens and which
/// the app keeps sealed with the session. It signs after the first unlock with no user presence, as the P-256 key does.
enum SecondDeviceKey {
  /// The new key's public half (2592 bytes) and data representation. `unavailable` where the phone can't hold one, one
  /// that can't sign included.
  static func create() throws -> (publicKey: Data, blob: Data) {
    #if compiler(>=6.2)
      if #available(iOS 26.0, *), SecureEnclave.isAvailable {
        do {
          let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: try DeviceKeychain.accessControl())
          // A key that can't sign is found out now, not at the first refresh
          _ = try key.signature(for: Data([0]))
          return (key.publicKey.rawRepresentation, key.dataRepresentation)
        } catch {
          throw DeviceKeyError.unavailable(error.localizedDescription)
        }
      }
    #endif
    throw DeviceKeyError.unavailable("This phone's Secure Enclave holds no ML-DSA key")
  }

  static func publicKey(of blob: Data) throws -> Data {
    #if compiler(>=6.2)
      if #available(iOS 26.0, *) {
        do {
          return try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: blob).publicKey.rawRepresentation
        } catch {
          // A passing error of the Secure Enclave looks no different from a blob it will never open, and taking it for a
          // lost key would end the session: the key is only unusable for now
          throw DeviceKeyError.failed(error.localizedDescription)
        }
      }
    #endif
    throw DeviceKeyError.missing
  }

  /// A pure ML-DSA-87 signature of [message], with an empty context.
  static func sign(_ blob: Data, message: Data) throws -> Data {
    #if compiler(>=6.2)
      if #available(iOS 26.0, *) {
        return try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: blob).signature(for: message)
      }
    #endif
    throw DeviceKeyError.missing
  }
}

/// The phone's side of `lib/platform/device_keys.dart`, `com.kemlock.app/device_keys`. Secure Enclave work can
/// take a moment, so it runs off the main thread, one call at a time.
final class DeviceKeyChannel {
  static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(name: "com.kemlock.app/device_keys", binaryMessenger: registrar.messenger())
    let handler = DeviceKeyChannel()
    channel.setMethodCallHandler { call, result in handler.handle(call, result: result) }
  }

  private let queue = DispatchQueue(label: "com.kemlock.app.devicekeys")

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    if call.method == "hardware" { return result(SecureEnclave.isAvailable) }
    func answer(on other: DispatchQueue? = nil, _ work: @escaping () throws -> Any?) {
      (other ?? queue).async {
        let outcome = Result { try work() }
        DispatchQueue.main.async {
          switch outcome {
          case .success(let value): result(value)
          case .failure(let error):
            let failure = error as? DeviceKeyError ?? .failed(error.localizedDescription)
            result(FlutterError(code: failure.code, message: failure.message, details: nil))
          }
        }
      }
    }
    if call.method == "deleteAll" {
      return answer {
        guard DeviceKeychain.deleteAll() else { throw DeviceKeyError.failed("A key is still in the Keychain") }
        return nil
      }
    }
    let arguments = call.arguments as? [String: Any] ?? [:]
    guard let tag = arguments["tag"] as? String, DeviceKeychain.isValidTag(tag) else {
      return result(FlutterError(code: "failed", message: "No valid tag", details: nil))
    }
    func data(_ name: String) -> Data? { (arguments[name] as? FlutterStandardTypedData)?.data }
    switch call.method {
    case "create":
      answer {
        let key = try DeviceKeychain.create(tag)
        return ["protection": "secure-enclave", "point": FlutterStandardTypedData(bytes: try DeviceKeychain.publicPoint(of: key))] as [String: Any]
      }
    case "info":
      answer {
        do {
          let key = try DeviceKeychain.privateKey(tag)
          return ["protection": "secure-enclave", "point": FlutterStandardTypedData(bytes: try DeviceKeychain.publicPoint(of: key))] as [String: Any]
        } catch DeviceKeyError.missing {
          return nil
        }
      }
    case "usable":
      answer { try DeviceKeychain.usable(tag) }
    case "sign":
      guard let message = data("message") else { return result(FlutterError(code: "failed", message: "No message", details: nil)) }
      answer { FlutterStandardTypedData(bytes: try DeviceKeychain.sign(tag, message: message)) }
    case "wrap":
      guard let key = data("data") else { return result(FlutterError(code: "failed", message: "No data", details: nil)) }
      answer { FlutterStandardTypedData(bytes: try DeviceKeychain.wrap(tag, key: key)) }
    case "unwrap":
      guard let wrapped = data("data") else { return result(FlutterError(code: "failed", message: "No data", details: nil)) }
      let reason = arguments["reason"] as? String
      // A prompt waits for the person, so it takes another queue: requests are signed meanwhile
      answer(on: DeviceKeychain.asksForAuth(tag) ? DispatchQueue.global(qos: .userInitiated) : queue) {
        FlutterStandardTypedData(bytes: try DeviceKeychain.unwrap(tag, wrapped: wrapped, reason: reason))
      }
    case "createSecond":
      answer {
        let made = try SecondDeviceKey.create()
        return [
          "protection": "secure-enclave",
          "publicKey": FlutterStandardTypedData(bytes: made.publicKey),
          "blob": FlutterStandardTypedData(bytes: made.blob),
        ] as [String: Any]
      }
    case "secondInfo":
      guard let blob = data("blob") else { return result(nil) }
      answer {
        do {
          return FlutterStandardTypedData(bytes: try SecondDeviceKey.publicKey(of: blob))
        } catch DeviceKeyError.missing {
          return nil
        }
      }
    case "secondSign":
      guard let blob = data("blob"), let message = data("message") else {
        return result(FlutterError(code: "failed", message: "No key or message", details: nil))
      }
      answer { FlutterStandardTypedData(bytes: try SecondDeviceKey.sign(blob, message: message)) }
    case "delete":
      answer {
        guard DeviceKeychain.delete(tag) else { throw DeviceKeyError.failed("The key is still in the Keychain") }
        return nil
      }
    default:
      result(FlutterMethodNotImplemented)
    }
  }
}
