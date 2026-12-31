import CryptoKit
import Foundation

/// A passkey the extension made, as it seals it: what the site registered,
/// and its key. The JSON of lib/features/passkeys/passkey_inbox.dart's
/// `InboxRecord`, its keys in the same order.
struct PasskeyRecord: Equatable {
  /// base64url, no padding.
  let credentialId: String
  let rpId: String
  let rpName: String?
  /// base64url, no padding.
  let userHandle: String
  let userName: String
  let userDisplayName: String?
  /// PKCS#8 DER, base64.
  let privateKey: String
  /// The key's COSE algorithm. A record without the member is ES256, and an ES256 record is written without it.
  let algorithm: Int
  /// Epoch ms the passkey was made.
  let createdAt: Int64

  init(
    credentialId: String, rpId: String, rpName: String? = nil, userHandle: String, userName: String, userDisplayName: String? = nil,
    privateKey: String, algorithm: Int = PasskeyBytes.es256, createdAt: Int64
  ) {
    self.credentialId = credentialId
    self.rpId = rpId
    self.rpName = rpName
    self.userHandle = userHandle
    self.userName = userName
    self.userDisplayName = userDisplayName
    self.privateKey = privateKey
    self.algorithm = algorithm
    self.createdAt = createdAt
  }

  init(item: [String: Any]) throws {
    func text(_ key: String) throws -> String {
      guard let value = item[key] as? String, !value.isEmpty else { throw AutofillFormatError.field(key) }
      return value
    }
    func optional(_ key: String) -> String? { (item[key] as? String).flatMap { $0.isEmpty ? nil : $0 } }
    credentialId = try text("credentialId")
    rpId = try text("rpId")
    rpName = optional("rpName")
    userHandle = try text("userHandle")
    userName = item["userName"] as? String ?? ""
    userDisplayName = optional("userDisplayName")
    privateKey = try text("privateKey")
    algorithm = (item["algorithm"] as? NSNumber)?.intValue ?? PasskeyBytes.es256
    createdAt = (item["createdAt"] as? NSNumber)?.int64Value ?? 0
  }

  init(json data: Data) throws {
    guard let item = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { throw AutofillFormatError.notJSON }
    try self.init(item: item)
  }

  /// The JSON Dart's `jsonEncode(record.toJson())` writes, byte for byte.
  func json() -> Data {
    var pairs: [(String, JSONValue)] = [("credentialId", .string(credentialId)), ("rpId", .string(rpId))]
    if let rpName { pairs.append(("rpName", .string(rpName))) }
    pairs += [("userHandle", .string(userHandle)), ("userName", .string(userName))]
    if let userDisplayName { pairs.append(("userDisplayName", .string(userDisplayName))) }
    pairs.append(("privateKey", .string(privateKey)))
    if algorithm != PasskeyBytes.es256 { pairs.append(("algorithm", .integer(Int64(algorithm)))) }
    pairs.append(("createdAt", .integer(createdAt)))
    return JSONValue.object(pairs)
  }
}

/// The inbox a passkey made while the vault is locked waits in, until the
/// app opens it with the vault's inbox key (lib/features/passkeys/passkey_inbox.dart),
/// sealed to that key and to the phone's binder key (`BoundSeal`):
///
/// ```text
/// {"v": 2, "bid": …, "epk": …, "nonce": …, "ct": …}
/// info = "kemlock-passkey-inbox-v2"
/// ```
///
/// A file of version 1 took the inbox key alone, with the info
/// "kemlock-passkey-inbox-v1". The extension only seals; opening is for the tests.
enum PasskeyInbox {
  static let info = Data("kemlock-passkey-inbox-v2".utf8)
  static let oldInfo = Data("kemlock-passkey-inbox-v1".utf8)
  static let version = 2
  static let oldVersion = 1

  enum Failure: Error, Equatable {
    case notInboxFile
    case doesNotOpen
  }

  /// [record] sealed to the inbox key whose public point is [recipient] (X9.63, 65 bytes) and to
  /// [binder]. The [ephemeral] key and [nonce] are fresh unless given, as the fixtures do.
  static func seal(
    _ record: PasskeyRecord, to recipient: Data, binder: SealBinder, ephemeral: P256.KeyAgreement.PrivateKey = .init(), nonce: Data? = nil
  ) throws -> Data {
    try BoundSeal.seal(record.json(), to: recipient, purpose: info, version: version, binder: binder, ephemeral: ephemeral, nonce: nonce)
  }

  /// Opens an inbox [file] with the inbox [key], and [binder] for one that takes it.
  static func open(_ file: Data, with key: P256.KeyAgreement.PrivateKey, binder: SealBinder? = nil) throws -> PasskeyRecord {
    try PasskeyRecord(json: try openInbox(file, with: key, binder: binder, kind: nil, info: info, oldInfo: oldInfo))
  }

  /// The plaintext of an inbox [file] of [kind], a passkey's when nil, of either version.
  static func openInbox(
    _ file: Data, with key: P256.KeyAgreement.PrivateKey, binder: SealBinder?, kind: String?, info: Data, oldInfo: Data
  ) throws -> Data {
    guard let root = (try? JSONSerialization.jsonObject(with: file)) as? [String: Any], let found = root["v"] as? Int,
      found == version || found == oldVersion, found == oldVersion && kind == nil || root["kind"] as? String == kind,
      let epk = (root["epk"] as? String).flatMap({ Data(base64Encoded: $0) }),
      let nonce = (root["nonce"] as? String).flatMap({ Data(base64Encoded: $0) }),
      let sealed = (root["ct"] as? String).flatMap({ Data(base64Encoded: $0) }), sealed.count >= 16
    else { throw Failure.notInboxFile }
    let recipient = key.publicKey.x963Representation
    let agree: (Data) throws -> SharedSecret = {
      try key.sharedSecretFromKeyAgreement(with: try P256.KeyAgreement.PublicKey(x963Representation: $0))
    }
    do {
      if found == version {
        guard let binder else { throw Failure.doesNotOpen }
        return try BoundSeal.open(
          file, recipient: recipient, purpose: info, version: version, kind: kind, binder: binder,
          agree: { try agree($0).withUnsafeBytes { Data($0) } })
      }
      let oldKey = fileKey(try agree(epk), epk: epk, recipient: recipient, info: oldInfo)
      let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: nonce), ciphertext: sealed.dropLast(16), tag: sealed.suffix(16))
      return try AES.GCM.open(box, using: oldKey)
    } catch {
      throw Failure.doesNotOpen
    }
  }

  /// The AES key of a version 1 inbox file whose ephemeral point is [epk], for the inbox key at
  /// [recipient], with the HKDF [info] of its kind: a passkey's unless given.
  static func fileKey(_ shared: SharedSecret, epk: Data, recipient: Data, info: Data = PasskeyInbox.oldInfo) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: epk + recipient, sharedInfo: info, outputByteCount: 32)
  }
}

/// The app a login was saved in: on Android its package and the SHA-256 of
/// its original signing certificate, in hex; on iOS its identifier, with no
/// certificate. Written as the other two write it.
struct InboxApp: Equatable {
  let packageName: String
  let cert: String
}

/// What waits in a vault's inbox for the app besides passkeys
/// (lib/features/logins/login_inbox.dart's `LoginInboxRecord`): a login saved
/// or updated after a form was sent, or a password generated and filled,
/// kept even if no save follows. `at` is epoch milliseconds.
enum LoginRecord: Equatable {
  /// A login, with the id it takes in the vault so a pick remembered for it finds it;
  /// [generated] says its password was one Klavidor made.
  case login(id: String, name: String, username: String?, password: String, site: String?, app: InboxApp?, generated: Bool, at: Int64)
  /// A password generated and filled for [site], which no save may follow.
  case generated(password: String, site: String?, at: Int64)

  /// A record as [json] writes it; throws for one that is neither kind, or misses what it needs.
  init(item: [String: Any]) throws {
    func text(_ key: String) throws -> String {
      guard let value = item[key] as? String, !value.isEmpty else { throw AutofillFormatError.field(key) }
      return value
    }
    func optional(_ key: String) -> String? { (item[key] as? String).flatMap { $0.isEmpty ? nil : $0 } }
    let at = (item["at"] as? NSNumber)?.int64Value ?? 0
    switch item["kind"] as? String {
    case "login":
      let app = (item["app"] as? [String: Any]).flatMap { app in
        (app["package"] as? String).flatMap { name in (app["cert"] as? String).map { InboxApp(packageName: name, cert: $0) } }
      }
      self = .login(
        id: try text("id"), name: try text("name"), username: optional("username"), password: try text("password"), site: optional("site"),
        app: app, generated: item["generated"] as? Bool == true, at: at)
    case "generated":
      self = .generated(password: try text("password"), site: optional("site"), at: at)
    default:
      throw AutofillFormatError.field("kind")
    }
  }

  init(json data: Data) throws {
    guard let item = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { throw AutofillFormatError.notJSON }
    try self.init(item: item)
  }

  /// The JSON Dart's `jsonEncode(record.toJson())` writes, byte for byte: keys in its order, none for a nil value.
  func json() -> Data {
    var pairs: [(String, JSONValue)]
    switch self {
    case let .login(id, name, username, password, site, app, generated, at):
      pairs = [("kind", .string("login")), ("id", .string(id)), ("name", .string(name))]
      if let username { pairs.append(("username", .string(username))) }
      pairs.append(("password", .string(password)))
      if let site { pairs.append(("site", .string(site))) }
      if let app { pairs.append(("app", .nested([("package", .string(app.packageName)), ("cert", .string(app.cert))]))) }
      pairs += [("generated", .bool(generated)), ("at", .integer(at))]
    case let .generated(password, site, at):
      pairs = [("kind", .string("generated")), ("password", .string(password))]
      if let site { pairs.append(("site", .string(site))) }
      pairs.append(("at", .integer(at)))
    }
    return JSONValue.object(pairs)
  }
}

/// The login files of a vault's inbox, beside its passkey files, sealed to
/// the same inbox key with another HKDF info, so the two kinds never share a
/// key (openspec: add-passwords, design decision 9), and to the phone's binder
/// key (`BoundSeal`):
///
/// ```text
/// {"v": 2, "kind": "login", "bid": …, "epk": …, "nonce": …, "ct": …}
/// info = "kemlock-login-inbox-v2"
/// plaintext = the record's JSON, see `LoginRecord`
/// ```
///
/// The outer `kind` lets the app pick the info before opening a file. A file of
/// version 1 has the info "kemlock-login-inbox-v1". The extension only seals;
/// opening is for the tests.
enum LoginInbox {
  static let info = Data("kemlock-login-inbox-v2".utf8)
  static let oldInfo = Data("kemlock-login-inbox-v1".utf8)
  static let kind = "login"

  /// A new file's name, `login-<uuid>.json`.
  static func fileName() -> String { "login-\(UUID().uuidString.lowercased()).json" }

  /// [record] sealed to the inbox key whose public point is [recipient] (X9.63, 65 bytes) and to
  /// [binder]. The [ephemeral] key and [nonce] are fresh unless given, as the fixtures do.
  static func seal(
    _ record: LoginRecord, to recipient: Data, binder: SealBinder, ephemeral: P256.KeyAgreement.PrivateKey = .init(), nonce: Data? = nil
  ) throws -> Data {
    try BoundSeal.seal(
      record.json(), to: recipient, purpose: info, version: PasskeyInbox.version, kind: kind, binder: binder, ephemeral: ephemeral, nonce: nonce)
  }

  /// Opens a login [file] with the inbox [key], and [binder] for one that takes it.
  static func open(_ file: Data, with key: P256.KeyAgreement.PrivateKey, binder: SealBinder? = nil) throws -> LoginRecord {
    try LoginRecord(json: try PasskeyInbox.openInbox(file, with: key, binder: binder, kind: kind, info: info, oldInfo: oldInfo))
  }
}

/// The JSON values the inbox needs, written as Dart's `jsonEncode` writes
/// them: keys in the order given, `/` and non-ASCII left as they are.
enum JSONValue {
  case string(String)
  case integer(Int64)
  case bool(Bool)
  /// An object inside another, its keys in the order given.
  case nested([(String, JSONValue)])

  static func object(_ pairs: [(String, JSONValue)]) -> Data { Data(objectText(pairs).utf8) }

  private static func objectText(_ pairs: [(String, JSONValue)]) -> String {
    var out = "{"
    for (index, (key, value)) in pairs.enumerated() {
      if index > 0 { out += "," }
      out += quoted(key) + ":"
      switch value {
      case .string(let text): out += quoted(text)
      case .integer(let number): out += String(number)
      case .bool(let flag): out += flag ? "true" : "false"
      case .nested(let inner): out += objectText(inner)
      }
    }
    return out + "}"
  }

  private static func quoted(_ text: String) -> String {
    var out = "\""
    for scalar in text.unicodeScalars {
      switch scalar {
      case "\"": out += "\\\""
      case "\\": out += "\\\\"
      case "\u{08}": out += "\\b"
      case "\u{09}": out += "\\t"
      case "\u{0A}": out += "\\n"
      case "\u{0C}": out += "\\f"
      case "\u{0D}": out += "\\r"
      case _ where scalar.value < 0x20: out += String(format: "\\u%04x", scalar.value)
      default: out.unicodeScalars.append(scalar)
      }
    }
    return out + "\""
  }
}
