import XCTest

@testable import Runner

/// NIST's ACVP cases for the three parameter sets
/// (mobile/test/fixtures/keys/acvp) against the library the app and the
/// AutoFill extension compile in.
final class MlDsaTests: XCTestCase {
  private static let message = Data("a message".utf8)

  private func acvp(_ level: MlDsa.Level, _ suffix: String = "") throws -> [String: Any] {
    let url = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent()
      .appendingPathComponent("../../test/fixtures/keys/acvp/ml-dsa-\(level.rawValue)\(suffix).json")
    return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
  }

  private func list(_ object: [String: Any], _ field: String) throws -> [[String: Any]] {
    try XCTUnwrap(object[field] as? [[String: Any]])
  }

  private func hex(_ object: [String: Any], _ field: String) throws -> Data {
    let text = try XCTUnwrap(object[field] as? String)
    var data = Data(capacity: text.count / 2)
    var index = text.startIndex
    while index < text.endIndex {
      let next = text.index(index, offsetBy: 2)
      data.append(try XCTUnwrap(UInt8(text[index..<next], radix: 16)))
      index = next
    }
    return data
  }

  func testGivesNistsKnownPublicKeys() throws {
    for level in MlDsa.Level.allCases {
      let cases = try list(acvp(level), "keyGen")
      XCTAssertEqual(cases.count, 3)
      for v in cases {
        XCTAssertEqual(try MlDsa.publicKeyFromSeed(level, seed: hex(v, "seed")), try hex(v, "pk"), "\(level) \(v["tcId"] ?? "")")
      }
    }
  }

  func testGivesNistsKnownSignatures() throws {
    for level in MlDsa.Level.allCases {
      var count = 0
      for group in try list(acvp(level, "-sigGen"), "testGroups") {
        let deterministic = try XCTUnwrap(group["deterministic"] as? Bool)
        for v in try list(group, "tests") {
          // The deterministic variant signs with 32 zero bytes of randomness
          let signature = try MlDsa.signWithSecretKey(
            level, secretKey: hex(v, "sk"), message: hex(v, "message"), context: hex(v, "context"),
            randomness: deterministic ? Data(count: 32) : hex(v, "rnd"))
          XCTAssertEqual(signature, try hex(v, "signature"), "\(level) \(v["tcId"] ?? "")")
          count += 1
        }
      }
      XCTAssertEqual(count, 12)
    }
  }

  func testGivesNistsVerdicts() throws {
    for level in MlDsa.Level.allCases {
      var verdicts = Set<Bool>()
      for group in try list(acvp(level, "-sigVer"), "testGroups") {
        for v in try list(group, "tests") {
          let expected = try XCTUnwrap(v["testPassed"] as? Bool)
          let verdict = try MlDsa.verify(
            level, publicKey: hex(v, "pk"), message: hex(v, "message"), signature: hex(v, "signature"), context: hex(v, "context"))
          XCTAssertEqual(verdict, expected, "\(level) \(v["tcId"] ?? "")")
          verdicts.insert(expected)
        }
      }
      XCTAssertEqual(verdicts, [true, false])
    }
  }

  func testSignsFromASeed() throws {
    for level in MlDsa.Level.allCases {
      let v = try XCTUnwrap(list(acvp(level), "keyGen").first)
      let seed = try hex(v, "seed")
      let publicKey = try hex(v, "pk")
      let context = Data("a context".utf8)
      let zeros = Data(count: 32)

      XCTAssertEqual(
        try MlDsa.sign(level, seed: seed, message: Self.message, context: context, randomness: zeros),
        try MlDsa.signWithSecretKey(level, secretKey: hex(v, "sk"), message: Self.message, context: context, randomness: zeros))

      // Hedged when no randomness is given
      let first = try MlDsa.sign(level, seed: seed, message: Self.message)
      let second = try MlDsa.sign(level, seed: seed, message: Self.message)
      XCTAssertNotEqual(first, second)
      XCTAssertTrue(try MlDsa.verify(level, publicKey: publicKey, message: Self.message, signature: first))
      XCTAssertTrue(try MlDsa.verify(level, publicKey: publicKey, message: Self.message, signature: second))
      XCTAssertFalse(try MlDsa.verify(level, publicKey: publicKey, message: Self.message, signature: first, context: context))
    }
  }

  func testRefusesWrongLengths() throws {
    let level = MlDsa.Level.l65
    let seed = Data(count: 32)
    let publicKey = try MlDsa.publicKeyFromSeed(level, seed: seed)
    let signature = try MlDsa.sign(level, seed: seed, message: Self.message)

    func refused<T>(_ call: @autoclosure () throws -> T, line: UInt = #line) {
      XCTAssertThrowsError(try call(), line: line) { XCTAssertEqual($0 as? MlDsa.Failure, .badLength, line: line) }
    }

    refused(try MlDsa.publicKeyFromSeed(level, seed: Data(count: 31)))
    refused(try MlDsa.sign(level, seed: Data(count: 33), message: Self.message))
    refused(try MlDsa.sign(level, seed: seed, message: Self.message, context: Data(count: 256)))
    refused(try MlDsa.sign(level, seed: seed, message: Self.message, randomness: Data(count: 31)))
    refused(try MlDsa.verify(level, publicKey: publicKey.dropLast(), message: Self.message, signature: signature))
    refused(try MlDsa.verify(level, publicKey: publicKey, message: Self.message, signature: signature + Data([0])))
  }
}
