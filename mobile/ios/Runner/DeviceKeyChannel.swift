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
/// (X9.63, SHA-256, AES-GCM); that of a trusted phone (a `trust2.` or `trust3.` tag) is usable on an unlocked phone
/// only, and opens nothing before Face ID, Touch ID or the passcode. The private half never leaves the Secure Enclave.
///
/// A `trust3.` key's wrap needs a second secret, a random one in a Keychain item of the same tag that is never sent
/// anywhere, so it doesn't open with the private half alone, which could one day be worked out from the public one.
enum DeviceKeychain {
  static let prefix = "com.kemlock.app.devicekey."
  static let eciesAlgorithm = SecKeyAlgorithm.eciesEncryptionStandardVariableIVX963SHA256AESGCM

  /// The Keychain service of the secrets `trust3.` keys wrap with, one per tag.
  static let localService = "com.kemlock.app.trustlocal"

  /// A `trust3.` wrap: u8(3), u8(slot), ECIES(inner) (113), nonce (12), AES-256-GCM of the trusted-device key (48).
  static let trust3Length = 175
  static let trust3Info = "kemlock/v1/trust3"
  private static let eciesLength = 113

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

  /// Whether the wrap of the key under [tag] also needs a secret from the Keychain.
  static func isTrust3(_ tag: String) -> Bool { tag.hasPrefix("trust3.") }

  /// A `trust` tag of a version this one doesn't know: refused, never made or used as a key that asks for nothing.
  static func isUnknownTrust(_ tag: String) -> Bool {
    tag.hasPrefix("trust") && !["trust.", "trust2.", "trust3."].contains { tag.hasPrefix($0) }
  }

  /// Whether the key under [tag] asks for the person: the wrapping key of a trusted phone (`km_trust.dart`).
  static func asksForPresence(_ tag: String) -> Bool { tag.hasPrefix("trust2.") || isTrust3(tag) }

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

  /// The Keychain items of the `trust3.` secrets, or the one of [tag]. They are in the app's own access group, never
  /// the one shared with AutoFill, and are not synchronised.
  static func localQuery(_ tag: String?, accessGroup: String? = DeviceKeychain.accessGroup) -> [String: Any] {
    var query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: localService,
      kSecAttrSynchronizable as String: false,
    ]
    if let tag { query[kSecAttrAccount as String] = tag }
    if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
    return query
  }

  /// What `SecItemAdd` is asked for: [secret] kept on this phone only, for as long as it has a passcode.
  static func localAttributes(_ tag: String, secret: Data, accessGroup: String? = DeviceKeychain.accessGroup) -> [String: Any] {
    var attributes = localQuery(tag, accessGroup: accessGroup)
    attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
    attributes[kSecValueData as String] = secret
    return attributes
  }

  /// The secret of the `trust3.` key under [tag]. `missing` when there is none; a Keychain that can't be read, as on a
  /// locked phone, fails instead, so it is never taken for a lost key.
  static func localSecret(_ tag: String) throws -> Data {
    var query = localQuery(tag)
    query[kSecReturnData as String] = true
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { throw DeviceKeyError.missing }
    guard status == errSecSuccess, let secret = item as? Data, secret.count == 32 else {
      throw DeviceKeyError.failed(describe(status))
    }
    return secret
  }

  /// When the `trust3.` key under [tag] was made, as the Keychain dates its secret; nil when it has none.
  static func madeAt(_ tag: String) -> Date? {
    var query = localQuery(tag)
    query[kSecReturnAttributes as String] = true
    var item: CFTypeRef?
    guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let attributes = item as? [String: Any] else { return nil }
    return attributes[kSecAttrCreationDate as String] as? Date
  }

  static func wrapHash(_ wrapped: Data) -> Data { Data(SHA256.hash(data: wrapped)) }

  /// Whether [wrapped] is what the key whose secret carries [hash] sealed. With no hash, it is taken to be.
  static func isSealed(_ wrapped: Data, by hash: Data?) -> Bool {
    guard let hash, !hash.isEmpty else { return true }
    return hash == wrapHash(wrapped)
  }

  /// Whether the `trust3.` key under [tag] sealed [wrapped]: each seals one copy, whose hash is on its secret. Read with
  /// no prompt.
  static func sealed(_ tag: String, wrapped: Data) throws -> Bool {
    var query = localQuery(tag)
    query[kSecReturnAttributes as String] = true
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return false }
    guard status == errSecSuccess, let attributes = item as? [String: Any] else { throw DeviceKeyError.failed(describe(status)) }
    return isSealed(wrapped, by: attributes[kSecAttrGeneric as String] as? Data)
  }

  /// Notes on the secret of [tag] what its key sealed. A key that can't keep the note hands out no wrap.
  private static func noteSealed(_ tag: String, wrapped: Data) throws {
    let changes = [kSecAttrGeneric as String: wrapHash(wrapped)] as CFDictionary
    let status = SecItemUpdate(localQuery(tag) as CFDictionary, changes)
    guard status == errSecSuccess else { throw DeviceKeyError.failed(describe(status)) }
  }

  private static func makeLocalSecret(_ tag: String) throws {
    let attributes = localAttributes(tag, secret: try randomBytes(32))
    let status = SecItemAdd(attributes as CFDictionary, nil)
    guard status == errSecSuccess else { throw DeviceKeyError.failed(describe(status)) }
  }

  private static func describe(_ status: OSStatus) -> String {
    (SecCopyErrorMessageString(status, nil) as String?) ?? "Keychain error \(status)"
  }

  private static func randomBytes(_ count: Int) throws -> Data {
    var bytes = [UInt8](repeating: 0, count: count)
    guard SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess else { throw DeviceKeyError.failed("No random bytes") }
    return Data(bytes)
  }

  /// Makes the key under [tag], replacing any earlier one; for a `trust3.` tag, its secret with it.
  static func create(_ tag: String) throws -> SecKey {
    if isUnknownTrust(tag) { throw DeviceKeyError.unavailable("This version can't make that key") }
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
    if isTrust3(tag) {
      do {
        try makeLocalSecret(tag)
      } catch {
        delete(tag)
        throw error
      }
    }
    return key
  }

  /// The key under [tag] as long as it is whole: a `trust3.` key is none without its secret.
  static func wholeKey(_ tag: String) throws -> SecKey {
    let key = try privateKey(tag)
    if isTrust3(tag) { _ = try localSecret(tag) }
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
  static func usable(_ tag: String, wrapped: Data? = nil) throws -> Bool {
    if isUnknownTrust(tag) { return false }
    do { _ = try wholeKey(tag) } catch DeviceKeyError.missing { return false }
    if let wrapped, isTrust3(tag), !(try sealed(tag, wrapped: wrapped)) { return false }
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
    if isUnknownTrust(tag) { throw DeviceKeyError.failed("This version doesn't know that key") }
    guard let pub = SecKeyCopyPublicKey(try privateKey(tag)) else { throw DeviceKeyError.failed("The key has no public half") }
    if isTrust3(tag) {
      var local = try localSecret(tag)
      defer { local.resetBytes(in: 0..<local.count) }
      let wrapped = try wrapTrust3(key, to: pub, local: local, tag: tag)
      try noteSealed(tag, wrapped: wrapped)
      return wrapped
    }
    return try wrap(key, to: pub)
  }

  /// A presence or strong-biometric key shows the system's prompt first, with [reason]. A `trust3.` key's secret is read
  /// before that, so a key that lost it asks for nothing.
  static func unwrap(_ tag: String, wrapped: Data, reason: String? = nil) throws -> Data {
    if isUnknownTrust(tag) { throw DeviceKeyError.failed("This version doesn't know that key") }
    var local: Data?
    defer { local?.resetBytes(in: 0..<32) }
    if isTrust3(tag) { local = try localSecret(tag) }
    var context: LAContext?
    if asksForAuth(tag) {
      let la = LAContext()
      if let reason, !reason.isEmpty { la.localizedReason = reason }
      if asksForStrongBiometric(tag) { la.localizedFallbackTitle = "" }
      context = la
    }
    let key = try privateKey(tag, context: context)
    if let local { return try unwrapTrust3(wrapped, with: key, local: local, tag: tag) }
    return try unwrap(wrapped, with: key)
  }

  /// u8(3) and the slot [tag] is of: the first two bytes of its wrap, and with the tag its associated data.
  private static func trust3Header(_ tag: String) -> Data {
    Data([3, tag.hasSuffix(".2") ? 2 : 1])
  }

  private static func trust3Key(inner: Data, local: Data, tag: String) -> SymmetricKey {
    var material = inner + local
    defer { material.resetBytes(in: 0..<material.count) }
    return HKDF<SHA256>.deriveKey(
      inputKeyMaterial: SymmetricKey(data: material), info: Data((trust3Info + tag).utf8), outputByteCount: 32)
  }

  /// [key], the trusted-device key, sealed under a key from a fresh `inner` and [local], with `inner` wrapped by ECIES
  /// to [publicKey] before it.
  static func wrapTrust3(_ key: Data, to publicKey: SecKey, local: Data, tag: String) throws -> Data {
    var inner = try randomBytes(32)
    defer { inner.resetBytes(in: 0..<inner.count) }
    let header = trust3Header(tag)
    let sealed = try AES.GCM.seal(
      key, using: trust3Key(inner: inner, local: local, tag: tag), authenticating: header + Data(tag.utf8))
    var wrapped = header
    wrapped.append(try wrap(inner, to: publicKey))
    wrapped.append(contentsOf: sealed.nonce)
    wrapped.append(sealed.ciphertext)
    wrapped.append(sealed.tag)
    guard wrapped.count == trust3Length else { throw DeviceKeyError.failed("The wrap has another length") }
    return wrapped
  }

  /// What [wrapTrust3] returned, opened: it takes the private key and [local] both, and only under [tag].
  static func unwrapTrust3(_ wrapped: Data, with privateKey: SecKey, local: Data, tag: String) throws -> Data {
    let header = trust3Header(tag)
    guard wrapped.count == trust3Length, wrapped.prefix(header.count) == header else {
      throw DeviceKeyError.failed("The wrapped key isn't of this key")
    }
    var inner = try unwrap(Data(wrapped.dropFirst(header.count).prefix(eciesLength)), with: privateKey)
    defer { inner.resetBytes(in: 0..<inner.count) }
    do {
      let box = try AES.GCM.SealedBox(combined: Data(wrapped.dropFirst(header.count + eciesLength)))
      return try AES.GCM.open(box, using: trust3Key(inner: inner, local: local, tag: tag), authenticating: header + Data(tag.utf8))
    } catch {
      throw DeviceKeyError.failed("The wrapped key doesn't open")
    }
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

  /// Deletes the key under [tag] and the secret it wraps with. False when the Keychain refused to delete one.
  @discardableResult
  static func delete(_ tag: String) -> Bool {
    var removed = gone(SecItemDelete(lookup(tag, accessGroup: accessGroup) as CFDictionary))
    if let legacy = legacyAccessGroup {
      removed = gone(SecItemDelete(lookup(tag, accessGroup: legacy) as CFDictionary)) && removed
    }
    return gone(SecItemDelete(localQuery(tag) as CFDictionary)) && removed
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
    return gone(SecItemDelete(localQuery(nil) as CFDictionary)) && removed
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

/// The phone's side of `lib/platform/device_keys.dart`, `com.klavidor.app/device_keys`. Secure Enclave work can
/// take a moment, so it runs off the main thread, one call at a time.
final class DeviceKeyChannel {
  static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(name: "com.klavidor.app/device_keys", binaryMessenger: registrar.messenger())
    let handler = DeviceKeyChannel()
    channel.setMethodCallHandler { call, result in handler.handle(call, result: result) }
  }

  private let queue = DispatchQueue(label: "com.klavidor.app.devicekeys")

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
          let key = try DeviceKeychain.wholeKey(tag)
          var info: [String: Any] = [
            "protection": "secure-enclave", "point": FlutterStandardTypedData(bytes: try DeviceKeychain.publicPoint(of: key)),
          ]
          if DeviceKeychain.isTrust3(tag), let made = DeviceKeychain.madeAt(tag) {
            info["madeAt"] = Int64(made.timeIntervalSince1970 * 1000)
          }
          return info
        } catch DeviceKeyError.missing {
          return nil
        }
      }
    case "usable":
      let wrapped = data("data")
      answer { try DeviceKeychain.usable(tag, wrapped: wrapped) }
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
