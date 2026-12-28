import CryptoKit
import Foundation
import Security

/// Isolated App Group + Keychain storage for the single opted-in vault's
/// Safe Codes (`CallVerify/` in `group.com.arsslensoft.kemlock`).
///
/// Strictly separate from the main ML-KEM vault and from `AutofillStore`.
///
/// Security model:
/// - Vault-derived App Group files (`active.index.json`, `active.copy`,
///   `reveal.state.json`, `pending.launch.json`) use `.completeFileProtection`
///   (never readable while locked) and propagate `isExcludedFromBackup = true`.
/// - Non-user-data support files (`launch.token`, `eff_wordlist.txt`) use
///   `.completeFileProtectionUntilFirstUserAuthentication` (excluded from backup)
///   so Lock Screen accessory URLs and wordlist lookups stay available after
///   first unlock without exposing any vault or Safe Code metadata.
/// - Default mode (`instantReveal == false`): ONLY the non-secret index
///   (`active.index.json`) and a random Lock Screen launch token (`launch.token`)
///   are stored in the App Group. No Safe Code secrets and no Keychain sealing
///   key exist in the extension container.
/// - Opt-in instant reveal mode (`instantReveal == true`): secrets are sealed
///   under a dedicated AES-256-GCM key in the shared Keychain access group with
///   `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, wiped immediately when
///   instant reveal is turned off or the vault is removed/hidden.
struct CallVerifyStore {
  static let appGroup = "group.com.arsslensoft.kemlock"
  static let formatVersion = 1
  static let minPeriod = 15
  static let maxPeriod = 86_400
  private static let keyAccount = "com.arsslensoft.klavidor.callverify.aes.v1"
  private static let keyService = "com.arsslensoft.klavidor.callverify"

  private static let wordlistLock = NSLock()
  private static var cachedWordlistPath: String?
  private static var cachedWordlist: [String] = []

  struct IndexEntry: Codable, Equatable, Hashable {
    let id: String
    let name: String
    let period: Int
    let wordlist: String
  }

  struct Index: Codable, Equatable {
    let v: Int
    let vaultId: String
    let vaultName: String
    let instantReveal: Bool
    let entries: [IndexEntry]
  }

  struct SecretEntry {
    let id: String
    let name: String
    var key: Data
    let period: Int
    let wordlist: String

    mutating func wipe() {
      if !key.isEmpty {
        key.resetBytes(in: 0..<key.count)
      }
    }
  }

  struct RevealState: Codable, Equatable {
    let codeId: String
    let expiresAt: TimeInterval
  }

  private struct Envelope: Codable {
    let v: Int
    let combined: String
  }

  private struct SecretPayload: Codable {
    let v: Int
    let entries: [RawEntry]

    struct RawEntry: Codable {
      let id: String
      let name: String
      let key: String
      let period: Int
      let wordlist: String
    }
  }

  let folder: URL

  static func shared() -> CallVerifyStore {
    let base =
      FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
      ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    return CallVerifyStore(folder: base.appendingPathComponent("CallVerify", isDirectory: true))
  }

  private static var accessGroup: String? {
    guard let group = Bundle.main.object(forInfoDictionaryKey: "KemlockKeychainGroup") as? String else { return nil }
    return group.hasPrefix("com.arsslensoft.kemlock") || group.isEmpty ? nil : group
  }

  var copyURL: URL { folder.appendingPathComponent("active.copy") }
  var indexURL: URL { folder.appendingPathComponent("active.index.json") }
  var revealURL: URL { folder.appendingPathComponent("reveal.state.json") }
  var pendingLaunchURL: URL { folder.appendingPathComponent("pending.launch.json") }
  var launchTokenURL: URL { folder.appendingPathComponent("launch.token") }
  var wordlistURL: URL { folder.appendingPathComponent("eff_wordlist.txt") }

  private func ensureFolder() throws {
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    var mutable = folder
    try mutable.setResourceValues(values)
  }

  private func atomicWrite(
    _ data: Data,
    to url: URL,
    protection: Data.WritingOptions = .completeFileProtection
  ) throws {
    try ensureFolder()
    try data.write(to: url, options: [.atomic, protection])
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    var mutable = url
    try mutable.setResourceValues(values)
  }

  // ─── Keychain AES-256 key ──────────────────────────────────────────────────

  private static func withGroup(_ query: [String: Any]) -> [String: Any] {
    var out = query
    if let group = accessGroup { out[kSecAttrAccessGroup as String] = group }
    return out
  }

  enum IndexReadStatus {
    case loaded(Index)
    case missing
    case locked
    case corrupt
  }

  private static func loadKey() -> (key: SymmetricKey?, status: OSStatus) {
    let base: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: keyService,
      kSecAttrAccount as String: keyAccount,
      kSecReturnData as String: true,
    ]
    var item: CFTypeRef?
    var status = SecItemCopyMatching(withGroup(base) as CFDictionary, &item)
    if status == errSecMissingEntitlement {
      status = SecItemCopyMatching(base as CFDictionary, &item)
    }
    guard status == errSecSuccess else { return (nil, status) }
    guard let cfData = item, CFGetTypeID(cfData) == CFDataGetTypeID() else { return (nil, errSecSuccess) }
    let raw = cfData as! CFData
    let count = CFDataGetLength(raw)
    guard count == 32, let ptr = CFDataGetBytePtr(raw) else { return (nil, errSecSuccess) }
    let key = withExtendedLifetime(raw) {
      SymmetricKey(data: UnsafeRawBufferPointer(start: ptr, count: count))
    }
    return (key, errSecSuccess)
  }

  private static func getOrCreateKey() throws -> SymmetricKey {
    let loaded = loadKey()
    if let existing = loaded.key { return existing }
    // Only recreate if the key is genuinely missing or corrupt; never delete a healthy
    // key on errSecInteractionNotAllowed (locked device) or transient Keychain errors.
    guard loaded.status == errSecItemNotFound || loaded.status == errSecSuccess else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(loaded.status))
    }
    if loaded.status == errSecSuccess {
      _ = deleteKey()
    }
    let key = SymmetricKey(size: .bits256)
    var raw = key.withUnsafeBytes { Data($0) }
    defer { raw.resetBytes(in: 0..<raw.count) }
    let base: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: keyService,
      kSecAttrAccount as String: keyAccount,
      kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      kSecValueData as String: raw,
    ]
    var status = SecItemAdd(withGroup(base) as CFDictionary, nil)
    if status == errSecMissingEntitlement {
      status = SecItemAdd(base as CFDictionary, nil)
    }
    guard status == errSecSuccess else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
    return key
  }

  @discardableResult
  private static func deleteKey() -> Bool {
    let base: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: keyService,
      kSecAttrAccount as String: keyAccount,
    ]
    let s1 = SecItemDelete(withGroup(base) as CFDictionary)
    let s2 = SecItemDelete(base as CFDictionary)
    let ok1 = s1 == errSecSuccess || s1 == errSecItemNotFound || s1 == errSecMissingEntitlement
    let ok2 = s2 == errSecSuccess || s2 == errSecItemNotFound || s2 == errSecMissingEntitlement
    return ok1 && ok2
  }

  // ─── Copy, index, launch token, wordlist, ephemeral reveal state ──────────

  private static func generateLaunchToken() throws -> String {
    var bytes = [UInt8](repeating: 0, count: 16)
    let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    guard status == errSecSuccess else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
    return bytes.map { String(format: "%02x", $0) }.joined()
  }

  @discardableResult
  func rotateLaunchToken() throws -> String {
    let token = try Self.generateLaunchToken()
    try atomicWrite(
      Data(token.utf8),
      to: launchTokenURL,
      protection: .completeFileProtectionUntilFirstUserAuthentication
    )
    return token
  }

  func readLaunchToken() -> String? {
    guard let text = try? String(contentsOf: launchTokenURL, encoding: .utf8) else { return nil }
    let token = text.trimmingCharacters(in: .whitespacesAndNewlines)
    return token.count >= 32 ? token : nil
  }

  func verifyLaunchToken(_ candidate: String?) -> Bool {
    guard let expected = readLaunchToken(), let candidate, expected.utf8.count == candidate.utf8.count else {
      return false
    }
    var diff: UInt8 = 0
    for (a, b) in zip(expected.utf8, candidate.utf8) {
      diff |= a ^ b
    }
    return diff == 0
  }

  /// Verifies [candidate] in constant time and immediately rotates `launch.token` on success so
  /// any consumed token is single-use and cannot be replayed.
  func consumeLaunchToken(_ candidate: String?) -> Bool {
    guard verifyLaunchToken(candidate) else { return false }
    if (try? rotateLaunchToken()) == nil {
      try? FileManager.default.removeItem(at: launchTokenURL)
    }
    return true
  }

  func write(copyJson: String, indexJson: String, instantReveal: Bool) -> Bool {
    do {
      if instantReveal {
        let key = try Self.getOrCreateKey()
        var plain = Data(copyJson.utf8)
        defer { plain.resetBytes(in: 0..<plain.count) }
        let sealed = try AES.GCM.seal(plain, using: key)
        guard let combined = sealed.combined else { return false }
        let env = Envelope(v: Self.formatVersion, combined: combined.base64EncodedString())
        try atomicWrite(try JSONEncoder().encode(env), to: copyURL, protection: .completeFileProtection)
      } else {
        // Default biometric mode never stores secrets in the App Group or Keychain.
        // Fail the write if instant artifacts cannot be removed so CallVerifyHost retries.
        if FileManager.default.fileExists(atPath: copyURL.path) {
          try FileManager.default.removeItem(at: copyURL)
        }
        guard !FileManager.default.fileExists(atPath: copyURL.path), Self.deleteKey() else {
          return false
        }
      }
      _ = try rotateLaunchToken()
      try atomicWrite(Data(indexJson.utf8), to: indexURL, protection: .completeFileProtection)
      try? FileManager.default.removeItem(at: revealURL)
      return true
    } catch {
      return false
    }
  }

  func ensureWordlistCopied(from source: URL) {
    if FileManager.default.fileExists(atPath: wordlistURL.path) {
      try? FileManager.default.setAttributes(
        [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
        ofItemAtPath: wordlistURL.path
      )
      return
    }
    guard let data = try? Data(contentsOf: source), !data.isEmpty else { return }
    try? atomicWrite(data, to: wordlistURL, protection: .completeFileProtectionUntilFirstUserAuthentication)
  }

  func loadWordlist() -> [String] {
    let path = wordlistURL.path
    Self.wordlistLock.lock()
    if Self.cachedWordlistPath == path && !Self.cachedWordlist.isEmpty {
      let hit = Self.cachedWordlist
      Self.wordlistLock.unlock()
      return hit
    }
    Self.wordlistLock.unlock()

    guard let text = try? String(contentsOf: wordlistURL, encoding: .utf8) else { return [] }
    let parsed = SafeCodeOtp.parseEffWordlist(text)
    if !parsed.isEmpty {
      Self.wordlistLock.lock()
      Self.cachedWordlistPath = path
      Self.cachedWordlist = parsed
      Self.wordlistLock.unlock()
    }
    return parsed
  }

  func readIndexStatus() -> IndexReadStatus {
    guard FileManager.default.fileExists(atPath: indexURL.path) else { return .missing }
    let data: Data
    do {
      data = try Data(contentsOf: indexURL)
    } catch let error as NSError {
      if (error.domain == NSCocoaErrorDomain && error.code == NSFileReadNoSuchFileError)
        || (error.domain == NSPOSIXErrorDomain && error.code == Int(ENOENT))
      {
        return .missing
      }
      // File exists under .completeFileProtection while locked (NSFileReadNoPermissionError / EPERM).
      return .locked
    }
    guard let index = try? JSONDecoder().decode(Index.self, from: data),
      index.v == Self.formatVersion
    else { return .corrupt }
    let validEntries = index.entries.filter { !$0.id.isEmpty && $0.period >= Self.minPeriod && $0.period <= Self.maxPeriod }
    return .loaded(
      Index(
        v: index.v,
        vaultId: index.vaultId,
        vaultName: index.vaultName,
        instantReveal: index.instantReveal,
        entries: validEntries
      )
    )
  }

  func readIndex() -> Index? {
    if case .loaded(let index) = readIndexStatus() {
      return index
    }
    return nil
  }

  func readSecrets() -> [SecretEntry]? {
    guard let data = try? Data(contentsOf: copyURL),
      let env = try? JSONDecoder().decode(Envelope.self, from: data),
      env.v == Self.formatVersion,
      let combined = Data(base64Encoded: env.combined),
      let key = Self.loadKey().key,
      let box = try? AES.GCM.SealedBox(combined: combined),
      var plain = try? AES.GCM.open(box, using: key)
    else { return nil }
    defer { plain.resetBytes(in: 0..<plain.count) }

    guard let payload = try? JSONDecoder().decode(SecretPayload.self, from: plain),
      payload.v == Self.formatVersion
    else { return nil }

    return payload.entries.compactMap { entry in
      guard !entry.id.isEmpty,
        entry.period >= Self.minPeriod,
        entry.period <= Self.maxPeriod,
        let keyData = Data(base64Encoded: entry.key),
        !keyData.isEmpty
      else { return nil }
      return SecretEntry(id: entry.id, name: entry.name, key: keyData, period: entry.period, wordlist: entry.wordlist)
    }
  }

  func saveRevealState(_ state: RevealState?) {
    if let state {
      if let data = try? JSONEncoder().encode(state) {
        try? atomicWrite(data, to: revealURL, protection: .completeFileProtection)
      }
    } else {
      try? FileManager.default.removeItem(at: revealURL)
    }
  }

  func readRevealState(now: Date = Date()) -> RevealState? {
    guard let data = try? Data(contentsOf: revealURL),
      let state = try? JSONDecoder().decode(RevealState.self, from: data),
      state.expiresAt > now.timeIntervalSince1970
    else { return nil }
    return state
  }

  /// Stores a short-lived pending Safe Code launch target written by `OpenCallVerifyIntent`.
  func savePendingLaunchCodeId(_ codeId: String, now: Date = Date()) {
    let state = RevealState(codeId: codeId, expiresAt: now.addingTimeInterval(60).timeIntervalSince1970)
    if let data = try? JSONEncoder().encode(state) {
      try? atomicWrite(data, to: pendingLaunchURL, protection: .completeFileProtection)
    }
  }

  /// Clears any pending launch target without reading it.
  func clearPendingLaunchCodeId() {
    try? FileManager.default.removeItem(at: pendingLaunchURL)
  }

  /// Reads and immediately clears any fresh pending Safe Code launch target.
  func consumePendingLaunchCodeId(now: Date = Date()) -> String? {
    defer { try? FileManager.default.removeItem(at: pendingLaunchURL) }
    guard let data = try? Data(contentsOf: pendingLaunchURL),
      let state = try? JSONDecoder().decode(RevealState.self, from: data),
      state.expiresAt > now.timeIntervalSince1970,
      !state.codeId.isEmpty
    else { return nil }
    return state.codeId
  }

  /// Removes the active copy only if it belongs to `vaultId` (or is corrupt/missing index).
  /// Returns `(removed: false, ok: true)` when nothing is stored or another vault owns it,
  /// and `(removed: false, ok: false)` when the index is temporarily unreadable while locked
  /// so another vault's copy is never wiped and Flutter retries once unlocked.
  @discardableResult
  func removeVault(_ vaultId: String) -> (removed: Bool, ok: Bool) {
    let fm = FileManager.default
    let hasAny = fm.fileExists(atPath: folder.path)
    if !hasAny { return (false, true) }
    switch readIndexStatus() {
    case .loaded(let index):
      if !index.vaultId.isEmpty && index.vaultId != vaultId {
        return (false, true)
      }
      return (true, removeAll())
    case .locked:
      return (false, false)
    case .missing, .corrupt:
      return (true, removeAll())
    }
  }

  /// Removes the entire Call Verify directory (including wordlist and launch token)
  /// and Keychain key, returning true only if every artifact is gone and Keychain
  /// deletion succeeded.
  @discardableResult
  func removeAll() -> Bool {
    let fm = FileManager.default
    if fm.fileExists(atPath: folder.path) {
      try? fm.removeItem(at: folder)
    }
    Self.wordlistLock.lock()
    Self.cachedWordlistPath = nil
    Self.cachedWordlist = []
    Self.wordlistLock.unlock()

    let keyDeleted = Self.deleteKey()
    let folderGone = !fm.fileExists(atPath: folder.path)
    return keyDeleted && folderGone
  }
}
