import Foundation
import Security

/// ML-DSA (FIPS 204, pure) on mldsa-native (mobile/native/mldsa), compiled
/// into the app and into the AutoFill extension. A signing key is its 32-byte
/// seed, which stays the caller's to wipe.
enum MlDsa {
  enum Level: Int32, CaseIterable {
    case l44 = 44
    case l65 = 65
    case l87 = 87

    var publicKeyBytes: Int {
      switch self {
      case .l44: return 1312
      case .l65: return 1952
      case .l87: return 2592
      }
    }

    var secretKeyBytes: Int {
      switch self {
      case .l44: return 2560
      case .l65: return 4032
      case .l87: return 4896
      }
    }

    var signatureBytes: Int {
      switch self {
      case .l44: return 2420
      case .l65: return 3309
      case .l87: return 4627
      }
    }
  }

  enum Failure: Error, Equatable {
    case badLength
    case failed
  }

  private static let seedBytes = 32
  private static let randomnessBytes = 32
  private static let contextMaxBytes = 255

  static func publicKeyFromSeed(_ level: Level, seed: Data) throws -> Data {
    guard seed.count == seedBytes else { throw Failure.badLength }
    var publicKey = Data(count: level.publicKeyBytes)
    let result = publicKey.withUnsafeMutableBytes { (pk: UnsafeMutableRawBufferPointer) -> Int32 in
      seed.withUnsafeBytes { (s: UnsafeRawBufferPointer) -> Int32 in
        kmldsa_public_key(level.rawValue, s.uint8, s.count, pk.uint8, pk.count)
      }
    }
    guard result == KMLDSA_OK else { throw Failure.failed }
    return publicKey
  }

  /// Signs `message` in `context`: hedged with fresh random bytes when
  /// `randomness` is nil, else with the 32 bytes given, all zeros for FIPS
  /// 204's deterministic variant.
  static func sign(_ level: Level, seed: Data, message: Data, context: Data = Data(), randomness: Data? = nil) throws -> Data {
    guard seed.count == seedBytes else { throw Failure.badLength }
    return try signature(level, key: seed, expanded: false, message: message, context: context, randomness: randomness)
  }

  /// As `sign` with an expanded secret key, which is what NIST's signing
  /// vectors give.
  static func signWithSecretKey(
    _ level: Level, secretKey: Data, message: Data, context: Data = Data(), randomness: Data? = nil
  ) throws -> Data {
    guard secretKey.count == level.secretKeyBytes else { throw Failure.badLength }
    return try signature(level, key: secretKey, expanded: true, message: message, context: context, randomness: randomness)
  }

  /// False for a signature that does not verify.
  static func verify(_ level: Level, publicKey: Data, message: Data, signature: Data, context: Data = Data()) throws -> Bool {
    guard publicKey.count == level.publicKeyBytes, signature.count == level.signatureBytes, context.count <= contextMaxBytes else {
      throw Failure.badLength
    }
    let result = publicKey.withUnsafeBytes { (pk: UnsafeRawBufferPointer) -> Int32 in
      message.withUnsafeBytes { (m: UnsafeRawBufferPointer) -> Int32 in
        context.withUnsafeBytes { (c: UnsafeRawBufferPointer) -> Int32 in
          signature.withUnsafeBytes { (s: UnsafeRawBufferPointer) -> Int32 in
            kmldsa_verify(level.rawValue, pk.uint8, pk.count, m.uint8, m.count, c.uint8, c.count, s.uint8, s.count)
          }
        }
      }
    }
    if result == KMLDSA_INVALID_SIGNATURE { return false }
    guard result == KMLDSA_OK else { throw Failure.failed }
    return true
  }

  /// Signs with the seed or, when `expanded`, with the secret key in `key`.
  private static func signature(
    _ level: Level, key: Data, expanded: Bool, message: Data, context: Data, randomness: Data?
  ) throws -> Data {
    guard context.count <= contextMaxBytes, randomness == nil || randomness?.count == randomnessBytes else {
      throw Failure.badLength
    }
    var rnd = try randomness ?? freshRandomness()
    defer { rnd.resetBytes(in: rnd.startIndex..<rnd.endIndex) }
    var out = Data(count: level.signatureBytes)
    let result = out.withUnsafeMutableBytes { (o: UnsafeMutableRawBufferPointer) -> Int32 in
      key.withUnsafeBytes { (k: UnsafeRawBufferPointer) -> Int32 in
        message.withUnsafeBytes { (m: UnsafeRawBufferPointer) -> Int32 in
          context.withUnsafeBytes { (c: UnsafeRawBufferPointer) -> Int32 in
            rnd.withUnsafeBytes { (r: UnsafeRawBufferPointer) -> Int32 in
              if expanded {
                return kmldsa_sign_with_secret_key(
                  level.rawValue, k.uint8, k.count, m.uint8, m.count, c.uint8, c.count, r.uint8, r.count, o.uint8, o.count)
              }
              return kmldsa_sign(
                level.rawValue, k.uint8, k.count, m.uint8, m.count, c.uint8, c.count, r.uint8, r.count, o.uint8, o.count)
            }
          }
        }
      }
    }
    guard result == KMLDSA_OK else { throw Failure.failed }
    return out
  }

  private static func freshRandomness() throws -> Data {
    var bytes = Data(count: randomnessBytes)
    let status = bytes.withUnsafeMutableBytes { (b: UnsafeMutableRawBufferPointer) -> OSStatus in
      SecRandomCopyBytes(kSecRandomDefault, b.count, b.baseAddress!)
    }
    guard status == errSecSuccess else { throw Failure.failed }
    return bytes
  }
}

extension UnsafeRawBufferPointer {
  fileprivate var uint8: UnsafePointer<UInt8>? { bindMemory(to: UInt8.self).baseAddress }
}

extension UnsafeMutableRawBufferPointer {
  fileprivate var uint8: UnsafeMutablePointer<UInt8>? { bindMemory(to: UInt8.self).baseAddress }
}
