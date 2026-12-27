import CryptoKit
import Foundation
import Security

/// Isolated App Group + Keychain storage for the single opted-in vault's
/// Safe Codes (`CallVerify/` in `group.com.arsslensoft.kemlock`).
///
/// Strictly separate from the main ML-KEM vault and from `AutofillStore`.
///
/// Security model:
/// - Default mode (`instantReveal == false`): ONLY the non-secret index
///   (`active.index.json`) is stored in the App Group. No Safe Code secrets and
///   no Keychain sealing key exist in the extension container; tapping a widget
///   or Control Center control opens the main app to authenticate and reveal.
/// - Opt-in instant reveal mode (`instantReveal == true`): secrets are sealed
///   under a dedicated AES-256-GCM key in the shared Keychain access group with
///   `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (never synced to iCloud,
///   never readable while the iPhone is locked), written with
///   `.completeFileProtection`, and wiped immediately when instant reveal is
///   turned off or the vault is removed/hidden.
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
  var wordlistURL: URL { folder.appendingPathComponent("eff_wordlist.txt") }

  private func ensureFolder() throws {
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    var mutable = folder
    try? mutable.setResourceValues(values)
  }

  private func atomicWrite(
    _ data: Data,
    to url: URL,
    protection: Data.WritingOptions = .completeFileProtectionUntilFirstUserAuthentication
  ) throws {
    try ensureFolder()
    try data.write(to: url, options: [.atomic, protection])
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    var mutable = url
    try? mutable.setResourceValues(values)
  }

  // ─── Keychain AES-256 key ──────────────────────────────────────────────────

  private static func withGroup(_ query: [String: Any]) -> [String: Any] {
    var out = query
    if let group = accessGroup { out[kSecAttrAccessGroup as String] = group }
    return out
  }

  private static func loadKey() -> SymmetricKey? {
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
    guard status == errSecSuccess, var data = item as? Data, data.count == 32 else { return nil }
    defer { data.resetBytes(in: 0..<data.count) }
    return SymmetricKey(data: data)
  }

  private static func getOrCreateKey() throws -> SymmetricKey {
    if let existing = loadKey() { return existing }
    // Clear any stale or corrupt entry before adding a fresh key.
    _ = deleteKey()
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
    let ok2 = s2 == errSecSuccess || s2 == errSecItemNotFound
    return ok1 && ok2
  }

  // ─── Copy, index, wordlist, ephemeral reveal state ─────────────────────────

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
        try? FileManager.default.removeItem(at: copyURL)
        Self.deleteKey()
      }
      try atomicWrite(Data(indexJson.utf8), to: indexURL)
      try? FileManager.default.removeItem(at: revealURL)
      return true
    } catch {
      return false
    }
  }

  func ensureWordlistCopied(from source: URL) {
    guard !FileManager.default.fileExists(atPath: wordlistURL.path) else { return }
    guard let data = try? Data(contentsOf: source), !data.isEmpty else { return }
    try? atomicWrite(data, to: wordlistURL)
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

  func readIndex() -> Index? {
    guard let data = try? Data(contentsOf: indexURL),
      let index = try? JSONDecoder().decode(Index.self, from: data),
      index.v == Self.formatVersion
    else { return nil }
    let validEntries = index.entries.filter { !$0.id.isEmpty && $0.period >= Self.minPeriod && $0.period <= Self.maxPeriod }
    return Index(
      v: index.v,
      vaultId: index.vaultId,
      vaultName: index.vaultName,
      instantReveal: index.instantReveal,
      entries: validEntries
    )
  }

  func readSecrets() -> [SecretEntry]? {
    guard let data = try? Data(contentsOf: copyURL),
      let env = try? JSONDecoder().decode(Envelope.self, from: data),
      env.v == Self.formatVersion,
      let combined = Data(base64Encoded: env.combined),
      let key = Self.loadKey(),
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
      try? atomicWrite(data, to: pendingLaunchURL)
    }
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

  /// Removes the active copy only if it belongs to `vaultId` (or is unreadable).
  /// Returns `(removed: false, ok: true)` when nothing is stored or another vault owns it.
  @discardableResult
  func removeVault(_ vaultId: String) -> (removed: Bool, ok: Bool) {
    let fm = FileManager.default
    let hasAny = [copyURL, indexURL, revealURL].contains { fm.fileExists(atPath: $0.path) }
    if !hasAny { return (false, true) }
    if let index = readIndex(), !index.vaultId.isEmpty, index.vaultId != vaultId {
      return (false, true)
    }
    return (true, removeAll())
  }

  /// Removes all Call Verify files and Keychain key, returning true only if
  /// every file is gone and Keychain deletion succeeded.
  @discardableResult
  func removeAll() -> Bool {
    let fm = FileManager.default
    let targets = [copyURL, indexURL, revealURL, pendingLaunchURL]
    for url in targets {
      if fm.fileExists(atPath: url.path) {
        try? fm.removeItem(at: url)
      }
    }
    let keyDeleted = Self.deleteKey()
    let filesGone = targets.allSatisfy { !fm.fileExists(atPath: $0.path) }
    return keyDeleted && filesGone
  }
}
