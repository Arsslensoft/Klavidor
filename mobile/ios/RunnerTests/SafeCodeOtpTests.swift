import Foundation
import XCTest
@testable import Runner

final class SafeCodeOtpTests: XCTestCase {
  private let rfcKey = Data("12345678901234567890".utf8)

  func testMatchesRfc6238SixDigitVectors() {
    XCTAssertEqual(SafeCodeOtp.digits(key: rfcKey, period: 30, nowSec: 59), "287082")
    XCTAssertEqual(SafeCodeOtp.digits(key: rfcKey, period: 30, nowSec: 1_111_111_109), "081804")
    XCTAssertEqual(SafeCodeOtp.digits(key: rfcKey, period: 30, nowSec: 1_234_567_890), "005924")
    XCTAssertEqual(SafeCodeOtp.formatDigits("287082"), "287 082")
  }

  func testMatchesDartGoldenWordVectors() {
    // Pinned cross-platform vectors matching klavidor-core safe_code_otp_test.dart and Android SafeCodeOtpTest.kt
    let v0 = SafeCodeOtp.wordIndices(key: rfcKey, counter: 1, wordlistCount: 7776)
    let v1 = SafeCodeOtp.wordIndices(key: rfcKey, counter: 5_666_667, wordlistCount: 7776)
    XCTAssertEqual(v0?.0, 2997)
    XCTAssertEqual(v0?.1, 5786)
    XCTAssertEqual(v1?.0, 4413)
    XCTAssertEqual(v1?.1, 6530)
  }

  func testAlwaysProducesDistinctWordIndices() {
    for c: Int64 in 0..<500 {
      let pair = SafeCodeOtp.wordIndices(key: rfcKey, counter: c, wordlistCount: 16)
      XCTAssertNotNil(pair)
      XCTAssertNotEqual(pair?.0, pair?.1, "counter \(c) must produce distinct words")
    }
  }

  func testRolloverGraceLogic() {
    XCTAssertTrue(SafeCodeOtp.showPrevious(period: 300, nowSec: 300))
    XCTAssertTrue(SafeCodeOtp.showPrevious(period: 300, nowSec: 344))
    XCTAssertFalse(SafeCodeOtp.showPrevious(period: 300, nowSec: 345))
    XCTAssertTrue(SafeCodeOtp.showPrevious(period: 30, nowSec: 59))
  }

  func testParsesEffWordlistLines() {
    let sample = "11111\tabacus\n11112\tabdomen\n\nbareword\n"
    XCTAssertEqual(SafeCodeOtp.parseEffWordlist(sample), ["abacus", "abdomen", "bareword"])
  }
}
