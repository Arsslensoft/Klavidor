import CryptoKit
import Foundation

/// What the AutoFill extension decides and makes for a passkey request,
/// apart from its screens, so the tests reach it.
enum PasskeyProvider {
  /// Why a registration is refused.
  enum Refusal: Equatable {
    /// The site takes no kind of passkey Klavidor makes.
    case algorithm
    /// The site lists a passkey Klavidor already holds for it.
    case excluded
  }

  /// Whether the extension makes ML-DSA passkeys. It signs in with them, and
  /// makes ES256 ones only.
  static let makesMlDsa = false

  /// The kind of passkey to make for a site that offers the COSE
  /// [algorithms]: Klavidor's own order, whatever the site's, with ML-DSA only
  /// when [mlDsa] allows it. An empty list is WebAuthn's default, which takes
  /// ES256. Nil when the site takes none Klavidor makes.
  static func choose(_ algorithms: [Int], mlDsa: Bool) -> PasskeyAlgorithm? {
    if algorithms.isEmpty { return .es256 }
    return PasskeyAlgorithm.allCases.first { (mlDsa || $0 == .es256) && algorithms.contains($0.rawValue) }
  }

  /// Why a registration for [rpId] is refused, or nil to go ahead: no kind
  /// Klavidor makes among [algorithms], or one of the [excluded] credentials
  /// among the passkeys Klavidor [held] for that site, of any kind.
  static func refusal(algorithms: [Int], excluded: [Data], rpId: String, held: [VaultPasskey]) -> Refusal? {
    if choose(algorithms, mlDsa: makesMlDsa) == nil { return .algorithm }
    let site = HostMatch.normalize(rpId)
    let mine = Set(held.filter { HostMatch.normalize($0.passkey.rpId) == site }.map(\.passkey.credentialId))
    return excluded.contains(where: mine.contains) ? .excluded : nil
  }

  /// A new passkey and what the site gets back for it.
  struct Registration {
    /// What the inbox and the extension's own record keep.
    let record: PasskeyRecord
    let credentialId: Data
    let attestationObject: Data
  }

  /// A new passkey for [userName] on [rpId], of [key]'s kind: a fresh ES256
  /// [key] and 16-byte [credentialId] unless given.
  static func register(
    rpId: String, userName: String, userHandle: Data, key: PasskeyKey = PasskeyKey(.init()),
    credentialId: Data = PasskeyBytes.randomBytes(PasskeyBytes.credentialIdLength), at date: Date = Date()
  ) -> Registration {
    let authData = PasskeyBytes.registrationAuthData(rpId: rpId, credentialId: credentialId, coseKey: key.coseKey())
    let record = PasskeyRecord(
      credentialId: credentialId.base64URL, rpId: rpId, userHandle: userHandle.base64URL, userName: userName,
      privateKey: key.toPkcs8().base64EncodedString(), algorithm: key.algorithm.rawValue,
      createdAt: Int64((date.timeIntervalSince1970 * 1000).rounded(.down)))
    return Registration(record: record, credentialId: credentialId, attestationObject: PasskeyBytes.attestationObject(authData: authData))
  }

  /// The passkeys offered to [rpId]: its own, matched exactly, never a parent
  /// domain's or a subdomain's, and only those [allowed] lists when it lists some.
  /// A passkey of a kind Klavidor doesn't know, from a newer version, is left
  /// out: it can't sign with it.
  static func passkeys(_ all: [VaultPasskey], for rpId: String, allowed: [Data] = []) -> [VaultPasskey] {
    let site = HostMatch.normalize(rpId)
    guard !site.isEmpty else { return [] }
    return all.filter {
      HostMatch.normalize($0.passkey.rpId) == site && PasskeyAlgorithm(rawValue: $0.passkey.algorithm) != nil
        && (allowed.isEmpty || allowed.contains($0.passkey.credentialId))
    }
  }

  /// The passkey [chosen] names among [opened], with its key: the same vault, credential id and site.
  static func find(_ chosen: VaultPasskey, in opened: [VaultPasskey]) -> AutofillPasskey? {
    opened.first {
      $0.vault == chosen.vault && $0.passkey.credentialId == chosen.passkey.credentialId
        && HostMatch.normalize($0.passkey.rpId) == HostMatch.normalize(chosen.passkey.rpId) && $0.passkey.privateKey != nil
    }?.passkey
  }

  /// What a site gets back for a sign-in.
  struct Assertion {
    let authenticatorData: Data
    /// Over the authenticator data and the client data's hash: ES256 as DER, ML-DSA as its raw bytes.
    let signature: Data
  }

  /// Signs in with [passkey], which needs its key, for the client data whose SHA-256 is [clientDataHash].
  static func assert(_ passkey: AutofillPasskey, clientDataHash: Data) throws -> Assertion {
    guard let der = passkey.privateKey else { throw AutofillFormatError.field("privateKey") }
    let key = try PasskeyKey.read(der, cose: passkey.algorithm)
    let authData = PasskeyBytes.assertionAuthData(rpId: passkey.rpId)
    let signed = PasskeyBytes.assertionSignedBytes(authData: authData, clientDataHash: clientDataHash)
    return Assertion(authenticatorData: authData, signature: try key.sign(signed))
  }
}
