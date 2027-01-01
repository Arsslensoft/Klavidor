import CommonCrypto
import Foundation

/// Pure-Swift 6-digit RFC 6238 TOTP (HMAC-SHA1) and deterministic 2-word spoken
/// code derivation (HMAC-SHA256) matching `klavidor-core/lib/features/safe_codes/safe_code_otp.dart`
/// and Android's `SafeCodeOtp.kt` byte for byte.
enum SafeCodeOtp {
  static let wordsDomain = Data("kemlock-safe-words-v1".utf8)
  static let rolloverGraceSeconds = 45
  static let compatPeriod = 30

  struct Snapshot: Equatable {
    let digits: String
    let formattedDigits: String
    let words: (String, String)?
    let formattedWords: String?
    let secondsRemaining: Int
    let period: Int
    let previousDigits: String?
    let previousWords: String?

    static func == (lhs: Snapshot, rhs: Snapshot) -> Bool {
      lhs.digits == rhs.digits
        && lhs.formattedDigits == rhs.formattedDigits
        && lhs.words?.0 == rhs.words?.0
        && lhs.words?.1 == rhs.words?.1
        && lhs.formattedWords == rhs.formattedWords
        && lhs.secondsRemaining == rhs.secondsRemaining
        && lhs.period == rhs.period
        && lhs.previousDigits == rhs.previousDigits
        && lhs.previousWords == rhs.previousWords
    }
  }

  static func counter(period: Int, nowSec: Int64, offset: Int64 = 0) -> Int64 {
    guard period > 0 else { return 0 }
    return floorDiv(nowSec, Int64(period)) + offset
  }

  static func elapsedSeconds(period: Int, nowSec: Int64) -> Int {
    guard period > 0 else { return 0 }
    return Int(nowSec - floorDiv(nowSec, Int64(period)) * Int64(period))
  }

  static func secondsRemaining(period: Int, nowSec: Int64) -> Int {
    guard period > 0 else { return 0 }
    return period - elapsedSeconds(period: period, nowSec: nowSec)
  }

  static func showPrevious(period: Int, nowSec: Int64) -> Bool {
    guard period > 0 else { return false }
    if period <= compatPeriod { return true }
    return elapsedSeconds(period: period, nowSec: nowSec) < rolloverGraceSeconds
  }

  /// Standard RFC 6238 6-digit TOTP (HMAC-SHA1).
  static func digits(key: Data, period: Int, nowSec: Int64, offset: Int64 = 0) -> String {
    guard period > 0, !key.isEmpty else { return "------" }
    let c = counter(period: period, nowSec: nowSec, offset: offset)
    var msg = [UInt8](repeating: 0, count: 8)
    var rest = UInt64(bitPattern: c)
    for i in (0..<8).reversed() {
      msg[i] = UInt8(rest & 0xff)
      rest >>= 8
    }
    let mac = hmac(algorithm: CCHmacAlgorithm(kCCHmacAlgSHA1), length: Int(CC_SHA1_DIGEST_LENGTH), key: key, message: msg)
    let o = Int(mac[mac.count - 1] & 0x0f)
    let value =
      (UInt64(mac[o] & 0x7f) << 24)
      | (UInt64(mac[o + 1]) << 16)
      | (UInt64(mac[o + 2]) << 8)
      | UInt64(mac[o + 3])
    let code = String(value % 1_000_000)
    return String(repeating: "0", count: max(0, 6 - code.count)) + code
  }

  static func formatDigits(_ digits: String) -> String {
    guard digits.count == 6 else { return digits }
    let split = digits.index(digits.startIndex, offsetBy: 3)
    return "\(digits[..<split]) \(digits[split...])"
  }

  /// Derives two distinct, uniformly distributed word indices in `0..<wordlistCount`
  /// using domain-separated HMAC-SHA256 with unbiased rejection sampling.
  static func wordIndices(key: Data, counter: Int64, wordlistCount: Int) -> (Int, Int)? {
    guard wordlistCount >= 2, !key.isEmpty else { return nil }
    let maxUint32: UInt64 = 0x1_0000_0000
    let n = UInt64(wordlistCount)
    let limitFirst = maxUint32 - (maxUint32 % n)
    let secondRange = n - 1
    let limitSecond = maxUint32 - (maxUint32 % secondRange)

    var first: Int?
    for block in 0..<256 {
      let mac = wordsMac(key: key, counter: counter, block: block)
      for offset in stride(from: 0, to: 32, by: 4) {
        let draw =
          (UInt64(mac[offset]) << 24)
          | (UInt64(mac[offset + 1]) << 16)
          | (UInt64(mac[offset + 2]) << 8)
          | UInt64(mac[offset + 3])
        if let f = first {
          if draw < limitSecond {
            let raw = Int(draw % secondRange)
            let second = raw >= f ? raw + 1 : raw
            return (f, second)
          }
        } else if draw < limitFirst {
          first = Int(draw % n)
        }
      }
    }
    return nil
  }

  static func words(key: Data, period: Int, nowSec: Int64, wordlist: [String], offset: Int64 = 0) -> (String, String)? {
    guard period > 0, !key.isEmpty, wordlist.count >= 2 else { return nil }
    let c = counter(period: period, nowSec: nowSec, offset: offset)
    guard let (a, b) = wordIndices(key: key, counter: c, wordlistCount: wordlist.count) else { return nil }
    return (wordlist[a], wordlist[b])
  }

  static func formatWords(_ words: (String, String)) -> String {
    "\(words.0) · \(words.1)"
  }

  static func snapshot(key: Data, period: Int, nowSec: Int64, wordlist: [String]) -> Snapshot {
    let rawDigits = digits(key: key, period: period, nowSec: nowSec)
    let w = words(key: key, period: period, nowSec: nowSec, wordlist: wordlist)
    let includePrev = showPrevious(period: period, nowSec: nowSec)
    let prevDigits = includePrev ? formatDigits(digits(key: key, period: period, nowSec: nowSec, offset: -1)) : nil
    let prevWords = includePrev ? words(key: key, period: period, nowSec: nowSec, wordlist: wordlist, offset: -1).map(formatWords) : nil
    return Snapshot(
      digits: rawDigits,
      formattedDigits: formatDigits(rawDigits),
      words: w,
      formattedWords: w.map(formatWords),
      secondsRemaining: secondsRemaining(period: period, nowSec: nowSec),
      period: period,
      previousDigits: prevDigits,
      previousWords: prevWords
    )
  }

  static func parseEffWordlist(_ text: String) -> [String] {
    var out: [String] = []
    out.reserveCapacity(7776)
    text.enumerateLines { raw, _ in
      let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !line.isEmpty else { return }
      let word: String
      if let tab = line.lastIndex(of: "\t") {
        word = String(line[line.index(after: tab)...]).trimmingCharacters(in: .whitespaces)
      } else {
        word = line
      }
      if !word.isEmpty { out.append(word) }
    }
    return out
  }

  private static func wordsMac(key: Data, counter: Int64, block: Int) -> [UInt8] {
    var msg = [UInt8](wordsDomain)
    var rest = UInt64(bitPattern: counter)
    var counterBytes = [UInt8](repeating: 0, count: 8)
    for i in (0..<8).reversed() {
      counterBytes[i] = UInt8(rest & 0xff)
      rest >>= 8
    }
    msg.append(contentsOf: counterBytes)
    if block != 0 {
      msg.append(UInt8(block & 0xff))
    }
    return hmac(algorithm: CCHmacAlgorithm(kCCHmacAlgSHA256), length: Int(CC_SHA256_DIGEST_LENGTH), key: key, message: msg)
  }

  private static func hmac(algorithm: CCHmacAlgorithm, length: Int, key: Data, message: [UInt8]) -> [UInt8] {
    var mac = [UInt8](repeating: 0, count: length)
    key.withUnsafeBytes { keyBytes in
      CCHmac(algorithm, keyBytes.baseAddress, key.count, message, message.count, &mac)
    }
    return mac
  }

  private static func floorDiv(_ a: Int64, _ b: Int64) -> Int64 {
    let q = a / b
    return (a % b != 0 && (a < 0) != (b < 0)) ? q - 1 : q
  }
}
