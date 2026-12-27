import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Why the key couldn't be made or used.
enum AutofillKeyError: Error, Equatable {
  /// The phone has no Face ID or Touch ID set up, which the key needs.
  case noBiometrics
  /// The key is gone, or biometrics changed since it was made, so it opens nothing.
  case stale
  /// The person cancelled the prompt.
  case cancelled
  case failed(String)
}

/// The key the autofill copy is sealed to (openspec: add-passwords, the code-autofill spec): a
/// P-256 key in the Secure Enclave, in a Keychain access group the app and
/// the extension share. Sealing needs only its public half, so the app
/// writes the copy without a prompt; opening needs Face ID or Touch ID,
/// with the biometrics enrolled when the key was made. It never leaves the
/// phone. A seal also takes the phone's binder key (`BoundSeal`).
enum AutofillKey {
  static let tag = Data("com.kemlock.app.autofill.key".utf8)
  static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

  /// The shared access group from Info.plist's `KemlockKeychainGroup`, or nil
  /// when the build has no team prefix to make it from (an unsigned build).
  static var accessGroup: String? {
    guard let group = Bundle.main.object(forInfoDictionaryKey: "KemlockKeychainGroup") as? String else { return nil }
    // "$(AppIdentifierPrefix)com.arsslensoft.kemlock.shared" with an empty prefix leaves no team id in front.
    return group.hasPrefix("com.arsslensoft.kemlock") || group.isEmpty ? nil : group
  }

  /// The private key's reference, without using it; [context] answers its prompt when it is used.
  static func find(context: LAContext? = nil) -> SecKey? {
    lookup(context: context).key
  }

  /// The private key, or nil when the Keychain says there is none. Throws when the Keychain can't
  /// answer, as while the phone is locked: that is no reason to make another.
  static func existing() throws -> SecKey? {
    let (key, status) = lookup(context: nil)
    if let key { return key }
    guard status == errSecItemNotFound else { throw AutofillKeyError.failed("Keychain status \(status)") }
    return nil
  }

  private static func lookup(context: LAContext?) -> (key: SecKey?, status: OSStatus) {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
    ]
    if let context { query[kSecUseAuthenticationContext as String] = context }
    var item: CFTypeRef?
    var status = SecItemCopyMatching(withGroup(query) as CFDictionary, &item)
    if status == errSecMissingEntitlement { status = SecItemCopyMatching(query as CFDictionary, &item) }
    guard status == errSecSuccess, let item else { return (nil, status) }
    return ((item as! SecKey), status)  // swiftlint:disable:this force_cast
  }

  /// Makes a new key, replacing any earlier one.
  static func create() throws -> SecKey {
    delete()
    var error: Unmanaged<CFError>?
    #if targetEnvironment(simulator)
      // The simulator has no Secure Enclave: a key in the Keychain, behind the same biometrics.
      let flags: SecAccessControlCreateFlags = [.biometryCurrentSet]
    #else
      let flags: SecAccessControlCreateFlags = [.privateKeyUsage, .biometryCurrentSet]
    #endif
    guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, &error) else {
      throw AutofillKeyError.failed(describe(error))
    }
    var attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tag,
        kSecAttrAccessControl as String: access,
      ] as [String: Any],
    ]
    #if !targetEnvironment(simulator)
      attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
    #endif
    if let key = SecKeyCreateRandomKey(withGroup(attributes) as CFDictionary, &error) { return key }
    // An unsigned or ad hoc build has no access group: the app's own Keychain then. Any other
    // failure is reported, since a key outside the group would be one the extension can't see.
    let failure = error?.takeRetainedValue()
    guard let failure, CFErrorGetCode(failure) == Int(errSecMissingEntitlement) else {
      throw AutofillKeyError.failed((failure as Error?)?.localizedDescription ?? "Keychain error")
    }
    error = nil
    if let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) { return key }
    throw AutofillKeyError.failed(describe(error))
  }

  /// False when the Keychain refused to delete the key.
  @discardableResult
  static func delete() -> Bool {
    let query: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag]
    let grouped = SecItemDelete(withGroup(query) as CFDictionary)
    let plain = SecItemDelete(query as CFDictionary)
    // A build with no Keychain, as an unsigned one, keeps no key either
    return [grouped, plain].allSatisfy { [errSecSuccess, errSecItemNotFound, errSecMissingEntitlement].contains($0) }
  }

  /// [data] sealed to [publicKey] and to [binder]; no prompt.
  static func seal(_ data: Data, toPublicKey publicKey: SecKey, binder: SealBinder) throws -> Data {
    try BoundSeal.seal(data, to: try point(publicKey), purpose: BoundSeal.copyPurpose, version: BoundSeal.copyVersion, binder: binder)
  }

  /// [sealed] opened with [privateKey], which prompts unless its context was already evaluated, and
  /// the binder key [binder] answers, nil when the phone has none. What an earlier version sealed to
  /// the hardware key alone is opened as it was (`isBound` tells them apart).
  static func open(_ sealed: Data, with privateKey: SecKey, binder: () throws -> SealBinder?) throws -> Data {
    guard isBound(sealed) else { return try decrypt(sealed, with: privateKey) }
    guard let publicKey = SecKeyCopyPublicKey(privateKey) else { throw AutofillKeyError.failed("No public key") }
    guard let held = try binder() else { throw AutofillKeyError.stale }
    return try BoundSeal.open(
      sealed, recipient: try point(publicKey), purpose: BoundSeal.copyPurpose, version: BoundSeal.copyVersion, binder: held,
      agree: { try agree(privateKey, with: $0) })
  }

  /// Whether [sealed] is of a form that takes the binder key: JSON, where the earlier form starts with a point.
  static func isBound(_ sealed: Data) -> Bool { sealed.first == UInt8(ascii: "{") }

  private static func point(_ publicKey: SecKey) throws -> Data {
    var error: Unmanaged<CFError>?
    guard let point = SecKeyCopyExternalRepresentation(publicKey, &error) else { throw AutofillKeyError.failed(describe(error)) }
    return point as Data
  }

  /// The ECDH secret of [privateKey], in the hardware, and the ephemeral [point].
  private static func agree(_ privateKey: SecKey, with point: Data) throws -> Data {
    var error: Unmanaged<CFError>?
    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
      kSecAttrKeySizeInBits as String: 256,
    ]
    guard let ephemeral = SecKeyCreateWithData(point as CFData, attributes as CFDictionary, &error),
      let shared = SecKeyCopyKeyExchangeResult(privateKey, .ecdhKeyExchangeStandard, ephemeral, [String: Any]() as CFDictionary, &error)
    else { throw failure(error) }
    return shared as Data
  }

  /// The earlier form: ECIES to the hardware key alone.
  private static func decrypt(_ data: Data, with privateKey: SecKey) throws -> Data {
    var error: Unmanaged<CFError>?
    guard let plain = SecKeyCreateDecryptedData(privateKey, algorithm, data as CFData, &error) else { throw failure(error) }
    return plain as Data
  }

  private static func failure(_ error: Unmanaged<CFError>?) -> AutofillKeyError {
    let nsError = error?.takeRetainedValue() as Error? as NSError?
    if nsError?.code == Int(errSecUserCanceled) || nsError?.code == LAError.userCancel.rawValue { return .cancelled }
    return .failed(nsError?.localizedDescription ?? "Decryption failed")
  }

  /// Whether the phone has Face ID or Touch ID set up.
  static func biometricsAvailable() -> Bool {
    LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
  }

  /// A fingerprint of the enrolled biometrics, which changes when a face or finger is added or removed.
  static func biometricState() -> Data? {
    let context = LAContext()
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
    if #available(iOS 18.0, *) { return context.domainState.biometry.stateHash }
    return context.evaluatedPolicyDomainState
  }

  /// Whether Face ID or Touch ID is locked after too many failed tries, until the passcode is
  /// typed. The enrolled biometrics can't be read meanwhile, and are as they were.
  static func biometricsLockedOut() -> Bool {
    var error: NSError?
    if LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) { return false }
    return isLockout(error)
  }

  /// Whether [error], given for biometrics that can't be used, says they are locked.
  static func isLockout(_ error: NSError?) -> Bool {
    error?.domain == LAError.errorDomain && error?.code == LAError.biometryLockout.rawValue
  }

  fileprivate static func withGroup(_ query: [String: Any]) -> [String: Any] {
    guard let group = accessGroup else { return query }
    var grouped = query
    grouped[kSecAttrAccessGroup as String] = group
    return grouped
  }

  private static func describe(_ error: Unmanaged<CFError>?) -> String {
    (error?.takeRetainedValue() as Error?)?.localizedDescription ?? "Keychain error"
  }
}

/// The part of a seal only this phone can compute: HMAC-SHA-256 of the ephemeral point under a key
/// that stays on it. It asks for nobody, so sealing stays silent and opening still asks what the
/// private key asks.
struct SealBinder {
  let key: SymmetricKey

  private static let bindLabel = Data("kemlock-seal-binder-v1".utf8)
  private static let idLabel = Data("kemlock-seal-binder-id-v1".utf8)

  /// Which binder key this is, in 8 bytes.
  var id: Data { Data(Data(HMAC<SHA256>.authenticationCode(for: Self.idLabel, using: key)).prefix(8)) }

  /// The binder of [ephemeral].
  func bind(_ ephemeral: Data) -> Data { Data(HMAC<SHA256>.authenticationCode(for: Self.bindLabel + ephemeral, using: key)) }
}

/// Where the phone's binder key is kept.
protocol SealBinders {
  /// The binder, or nil when there is none. Throws when it can't be told, as while the phone is locked.
  func existing() throws -> SealBinder?
  /// The binder, its key made first when there is none.
  func made() throws -> SealBinder
  /// False when the key is still there.
  @discardableResult func delete() -> Bool
}

/// The binder key: 32 random bytes in the Keychain, in the group the app and the extension share,
/// never synchronised nor moved to another phone, and read only while the phone is unlocked. One
/// serves the copy and the inboxes: what waits in an inbox outlives a change of biometrics, so it
/// goes only with everything sealed under it.
struct KeychainSealBinders: SealBinders {
  private var query: [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "com.kemlock.app.autofill.binder",
      kSecAttrAccount as String: "binder",
    ]
  }

  func existing() throws -> SealBinder? {
    var search = query
    search[kSecReturnData as String] = true
    var item: CFTypeRef?
    var status = SecItemCopyMatching(AutofillKey.withGroup(search) as CFDictionary, &item)
    // An unsigned or ad hoc build has no access group: the app's own Keychain then
    if status == errSecMissingEntitlement { status = SecItemCopyMatching(search as CFDictionary, &item) }
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = item as? Data, data.count == 32 else { throw AutofillKeyError.failed("Keychain status \(status)") }
    return SealBinder(key: SymmetricKey(data: data))
  }

  func made() throws -> SealBinder {
    if let binder = try existing() { return binder }
    var attributes = query
    attributes[kSecValueData as String] = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    attributes[kSecAttrSynchronizable as String] = false
    var status = SecItemAdd(AutofillKey.withGroup(attributes) as CFDictionary, nil)
    if status == errSecMissingEntitlement { status = SecItemAdd(attributes as CFDictionary, nil) }
    // The app or the extension made one meanwhile: that one
    guard status == errSecSuccess || status == errSecDuplicateItem, let binder = try existing() else {
      throw AutofillKeyError.failed("Keychain status \(status)")
    }
    return binder
  }

  @discardableResult
  func delete() -> Bool {
    let grouped = SecItemDelete(AutofillKey.withGroup(query) as CFDictionary)
    let plain = SecItemDelete(query as CFDictionary)
    return [grouped, plain].allSatisfy { [errSecSuccess, errSecItemNotFound, errSecMissingEntitlement].contains($0) }
  }
}

/// A seal to a P-256 key that also takes this phone's binder key, so that breaking P-256 alone
/// opens nothing of it (as Kotlin's `BoundSeal` and lib/features/passkeys/passkey_inbox.dart):
///
/// ```text
/// {"v": n, ("kind": k,) "bid": base64(8 bytes), "epk": base64(ephemeral point, 65 bytes),
///  "nonce": base64(12 bytes), "ct": base64(AES-256-GCM ciphertext || tag)}
/// binder = HMAC-SHA-256(binder key, "kemlock-seal-binder-v1" || epk)
/// key    = HKDF-SHA-256(ikm = ECDH(ephemeral, recipient) (32 bytes) || binder (32 bytes),
///                       salt = epk || recipient point, info = the purpose, 32 bytes)
/// ```
///
/// test/fixtures/passkeys/bound.json pins it.
enum BoundSeal {
  static let copyPurpose = Data("kemlock-autofill-v3".utf8)
  static let copyVersion = 3

  /// The AES key; both inputs are 32 bytes, so where one ends and the other starts is fixed.
  static func derive(shared: Data, binder: Data, epk: Data, recipient: Data, purpose: Data) throws -> SymmetricKey {
    guard shared.count == 32, binder.count == 32 else { throw AutofillKeyError.failed("The secret and the binder are 32 bytes each") }
    return HKDF<SHA256>.deriveKey(
      inputKeyMaterial: SymmetricKey(data: shared + binder), salt: epk + recipient, info: purpose, outputByteCount: 32)
  }

  /// [plain] sealed to [recipient] (X9.63) and [binder]; the ephemeral key and the nonce are fresh unless given.
  static func seal(
    _ plain: Data, to recipient: Data, purpose: Data, version: Int, kind: String? = nil, binder: SealBinder,
    ephemeral: P256.KeyAgreement.PrivateKey = .init(), nonce: Data? = nil
  ) throws -> Data {
    let recipientKey = try P256.KeyAgreement.PublicKey(x963Representation: recipient)
    let epk = ephemeral.publicKey.x963Representation
    let shared = try ephemeral.sharedSecretFromKeyAgreement(with: recipientKey).withUnsafeBytes { Data($0) }
    let key = try derive(shared: shared, binder: binder.bind(epk), epk: epk, recipient: recipient, purpose: purpose)
    let box = try AES.GCM.seal(plain, using: key, nonce: try nonce.map(AES.GCM.Nonce.init(data:)) ?? AES.GCM.Nonce())
    var pairs: [(String, JSONValue)] = [("v", .integer(Int64(version)))]
    if let kind { pairs.append(("kind", .string(kind))) }
    pairs += [
      ("bid", .string(binder.id.base64EncodedString())),
      ("epk", .string(epk.base64EncodedString())),
      ("nonce", .string(Data(box.nonce).base64EncodedString())),
      ("ct", .string((box.ciphertext + box.tag).base64EncodedString())),
    ]
    return JSONValue.object(pairs)
  }

  /// Opens [file], sealed to [recipient]; [agree] is ECDH with its private half. Throws
  /// `PasskeyInbox.Failure.notInboxFile` for another form, and `AutofillKeyError.stale` when it
  /// names a binder key this one isn't.
  static func open(
    _ file: Data, recipient: Data, purpose: Data, version: Int, kind: String? = nil, binder: SealBinder, agree: (Data) throws -> Data
  ) throws -> Data {
    guard let root = (try? JSONSerialization.jsonObject(with: file)) as? [String: Any], root["v"] as? Int == version,
      root["kind"] as? String == kind,
      let named = binderId(file),
      let epk = (root["epk"] as? String).flatMap({ Data(base64Encoded: $0) }),
      let nonce = (root["nonce"] as? String).flatMap({ Data(base64Encoded: $0) }),
      let sealed = (root["ct"] as? String).flatMap({ Data(base64Encoded: $0) }), sealed.count >= 16
    else { throw PasskeyInbox.Failure.notInboxFile }
    guard named == binder.id else { throw AutofillKeyError.stale }
    let key = try derive(shared: try agree(epk), binder: binder.bind(epk), epk: epk, recipient: recipient, purpose: purpose)
    let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: nonce), ciphertext: sealed.dropLast(16), tag: sealed.suffix(16))
    return try AES.GCM.open(box, using: key)
  }

  /// The binder key [file] names, or nil for one that names none, as one from before.
  static func binderId(_ file: Data) -> Data? {
    guard let root = (try? JSONSerialization.jsonObject(with: file)) as? [String: Any], let text = root["bid"] as? String else { return nil }
    return Data(base64Encoded: text)
  }
}
