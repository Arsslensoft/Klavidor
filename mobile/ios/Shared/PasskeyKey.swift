import CryptoKit
import Foundation

// The kinds of passkey Klavidor signs with and their keys, as Klavidor-core's
// features/passkeys/passkey_algorithm.dart has them and pinned by
// mobile/test/fixtures/passkeys: ML-DSA-87, -65 and -44 (FIPS 204; RFC 9964
// for COSE, RFC 9881 for PKCS#8) and ES256.
//
// - A private key is PKCS#8. An ML-DSA one holds the 32-byte seed alone, 54
//   bytes in all.
// - An ML-DSA public key is the COSE key `{1: 7, 3: alg, -1: public key}`.
// - An ML-DSA signature is pure ML-DSA with an empty context over the
//   authenticator data and the client data's hash, as raw bytes. ES256
//   signatures are DER.

/// A kind of passkey, the one Klavidor prefers first, by its COSE number.
enum PasskeyAlgorithm: Int, CaseIterable {
  case mlDsa87 = -50
  case mlDsa65 = -49
  case mlDsa44 = -48
  case es256 = -7

  /// The ML-DSA parameter set, or nil for ES256.
  var level: MlDsa.Level? {
    switch self {
    case .mlDsa87: return .l87
    case .mlDsa65: return .l65
    case .mlDsa44: return .l44
    case .es256: return nil
    }
  }
}

/// A passkey's private key. An ML-DSA seed is overwritten when the key goes.
final class PasskeyKey {
  private static let seedBytes = 32

  let algorithm: PasskeyAlgorithm
  /// ES256's key; nil for ML-DSA.
  private let p256: P256.Signing.PrivateKey?
  /// ML-DSA's seed; empty for ES256.
  private var seed: Data
  /// ES256's point, or ML-DSA's public key.
  private let publicKey: Data

  /// The ES256 key [key].
  init(_ key: P256.Signing.PrivateKey) {
    algorithm = .es256
    p256 = key
    seed = Data()
    publicKey = key.publicKey.x963Representation
  }

  /// The ML-DSA key of [seed], 32 bytes.
  init(_ algorithm: PasskeyAlgorithm, seed: Data) throws {
    guard let level = algorithm.level, seed.count == Self.seedBytes else { throw AutofillFormatError.field("privateKey") }
    self.algorithm = algorithm
    p256 = nil
    self.seed = seed
    do {
      publicKey = try MlDsa.publicKeyFromSeed(level, seed: seed)
    } catch {
      // No deinit runs for a key that was never made
      self.seed.resetBytes(in: self.seed.startIndex..<self.seed.endIndex)
      throw error
    }
  }

  deinit { seed.resetBytes(in: seed.startIndex..<seed.endIndex) }

  /// A new key of [algorithm], from the system's secure random source.
  static func make(_ algorithm: PasskeyAlgorithm) throws -> PasskeyKey {
    if algorithm == .es256 { return PasskeyKey(P256.Signing.PrivateKey()) }
    return try PasskeyKey(algorithm, seed: PasskeyBytes.randomBytes(seedBytes))
  }

  /// The key a passkey record holds: [pkcs8] as the vault keeps it, for the
  /// COSE algorithm [cose] the record names. Throws when the two disagree, or
  /// the file isn't such a key. An ML-DSA file must be the 54 bytes `toPkcs8`
  /// writes, to the byte.
  static func read(_ pkcs8: Data, cose: Int) throws -> PasskeyKey {
    guard let algorithm = PasskeyAlgorithm(rawValue: cose) else { throw AutofillFormatError.field("algorithm") }
    if algorithm == .es256 { return PasskeyKey(try P256.Signing.PrivateKey(derRepresentation: pkcs8)) }
    let prefix = seedPrefix(algorithm)
    guard pkcs8.count == prefix.count + seedBytes, pkcs8.starts(with: prefix) else { throw AutofillFormatError.field("privateKey") }
    return try PasskeyKey(algorithm, seed: Data(pkcs8.suffix(seedBytes)))
  }

  /// The key as the vault keeps it: PKCS#8, of ML-DSA's seed alone.
  func toPkcs8() -> Data {
    if let p256 { return p256.derRepresentation }
    return Self.seedPrefix(algorithm) + seed
  }

  /// The public key as the COSE key a registration's authenticator data holds.
  func coseKey() -> Data {
    if algorithm == .es256 { return PasskeyBytes.coseKey(point: publicKey) }
    return CBOR.map([
      (CBOR.integer(1), CBOR.integer(7)),
      (CBOR.integer(3), CBOR.integer(algorithm.rawValue)),
      (CBOR.integer(-1), CBOR.bytes(publicKey)),
    ])
  }

  /// The signature of [data], as WebAuthn wants it. ML-DSA is hedged with
  /// fresh random bytes; [randomness] is for tests alone, which give 32 zero
  /// bytes to get a vector's signature.
  func sign(_ data: Data, randomness: Data? = nil) throws -> Data {
    if let p256 { return try PasskeyBytes.sign(data, with: p256) }
    guard let level = algorithm.level else { throw AutofillFormatError.field("algorithm") }
    return try MlDsa.sign(level, seed: seed, message: data, randomness: randomness)
  }

  /// An ML-DSA PKCS#8 file of the seed alone (RFC 9881), up to the seed:
  /// version 0, the object identifier 2.16.840.1.101.3.4.3.17 to .19, then
  /// `seed [0]`.
  private static func seedPrefix(_ algorithm: PasskeyAlgorithm) -> Data {
    let last: UInt8 = algorithm == .mlDsa44 ? 0x11 : algorithm == .mlDsa65 ? 0x12 : 0x13
    return Data([
      0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last, 0x04, 0x22, 0x80, 0x20,
    ])
  }
}
