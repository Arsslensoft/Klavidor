import Foundation
import Security
import XCTest

@testable import Runner

/// The attributes a device key is made with (DeviceKeychain), and the errors the channel sends. Making the key
/// needs a Secure Enclave, which the simulator lacks, so the key itself is made and used on a phone (the plan's
/// task 13.4); here the request to make it is checked.
final class DeviceKeyChannelTests: XCTestCase {
  func testTheKeyIsMadeInTheSecureEnclaveAsAPermanentP256Key() throws {
    let access = try DeviceKeychain.accessControl()

    let attributes = DeviceKeychain.creationAttributes(tag: "dpop.main", access: access)

    XCTAssertEqual(attributes[kSecAttrKeyType as String] as! CFString, kSecAttrKeyTypeECSECPrimeRandom)
    XCTAssertEqual(attributes[kSecAttrKeySizeInBits as String] as? Int, 256)
    XCTAssertEqual(attributes[kSecAttrTokenID as String] as! CFString, kSecAttrTokenIDSecureEnclave)
    let privateAttributes = try XCTUnwrap(attributes[kSecPrivateKeyAttrs as String] as? [String: Any])
    XCTAssertEqual(privateAttributes[kSecAttrIsPermanent as String] as? Bool, true)
    XCTAssertEqual(privateAttributes[kSecAttrApplicationTag as String] as? Data, Data("com.kemlock.app.devicekey.dpop.main".utf8))
  }

  func testCreationAndLookupScopeToExplicitAccessGroup() throws {
    let access = try DeviceKeychain.accessControl()
    let group = "TEAM123456.com.arsslensoft.kemlock"

    let attributes = DeviceKeychain.creationAttributes(tag: "dpop.main", access: access, accessGroup: group)
    let query = DeviceKeychain.lookup("dpop.main", accessGroup: group)

    XCTAssertEqual(attributes[kSecAttrAccessGroup as String] as? String, group)
    XCTAssertEqual(query[kSecAttrAccessGroup as String] as? String, group)
  }

  func testOnlyTagsOfPlainCharactersAndALimitedLengthAreTaken() {
    XCTAssertTrue(DeviceKeychain.isValidTag("dpop.0a1b:vault-1_x"))
    XCTAssertFalse(DeviceKeychain.isValidTag(""))
    XCTAssertFalse(DeviceKeychain.isValidTag("a/b"))
    XCTAssertFalse(DeviceKeychain.isValidTag("a b"))
    XCTAssertFalse(DeviceKeychain.isValidTag("é"))
    XCTAssertFalse(DeviceKeychain.isValidTag(String(repeating: "x", count: 129)))
  }

  func testSendsTheCodesTheDartSideReads() {
    XCTAssertEqual(
      [DeviceKeyError.unavailable("x"), DeviceKeyError.missing, DeviceKeyError.failed("x"), DeviceKeyError.cancelled].map { $0.code },
      ["unavailable", "missing", "failed", "cancelled"])
    XCTAssertEqual(DeviceKeyError.failed("Keychain said no").message, "Keychain said no")
    XCTAssertNil(DeviceKeyError.missing.message)
  }

  func testAKeyThatIsNotThereIsMissingNotAFailure() throws {
    // The CI simulator runs an unsigned build, whose Keychain lookups fail instead of finding nothing, and it has no
    // Secure Enclave. The same lookup is made on a phone with the key itself (task 13.4), which covers this.
    #if targetEnvironment(simulator)
      let onSimulator = true
    #else
      let onSimulator = false
    #endif
    try XCTSkipIf(onSimulator, "The simulator can't look a device key up; the check on a phone covers this")
    DeviceKeychain.delete("no-such-key")

    XCTAssertThrowsError(try DeviceKeychain.privateKey("no-such-key")) { error in
      XCTAssertEqual(error as? DeviceKeyError, DeviceKeyError.missing)
    }
  }

  // The trusted-device key's wrap (add-account-crypto task 7.4): ECIES to the wrapping key's public half, opened only
  // with its private half. The unit test runs it with a software P-256 key, as a simulator has no Secure Enclave; the
  // Secure Enclave key is the same algorithm and is tried on a phone (task 13.4).

  private func softwareKey() throws -> SecKey {
    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
    ]
    var error: Unmanaged<CFError>?
    return try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, &error))
  }

  func testAWrappedKeyOpensWithThePrivateHalfOfTheKeyItWasWrappedTo() throws {
    let key = try softwareKey()
    let trusted = Data((0..<32).map { UInt8($0) })

    let wrapped = try DeviceKeychain.wrap(trusted, to: try XCTUnwrap(SecKeyCopyPublicKey(key)))

    XCTAssertGreaterThan(wrapped.count, trusted.count)
    XCTAssertNil(wrapped.range(of: trusted), "the key is not in the wrap in the clear")
    XCTAssertEqual(try DeviceKeychain.unwrap(wrapped, with: key), trusted)
  }

  func testTheSameKeyWrappedTwiceDiffers() throws {
    let key = try softwareKey()
    let pub = try XCTUnwrap(SecKeyCopyPublicKey(key))
    let trusted = Data(repeating: 7, count: 32)

    XCTAssertNotEqual(try DeviceKeychain.wrap(trusted, to: pub), try DeviceKeychain.wrap(trusted, to: pub))
  }

  func testAnotherKeyOpensNothing() throws {
    let wrapped = try DeviceKeychain.wrap(Data(repeating: 1, count: 32), to: try XCTUnwrap(SecKeyCopyPublicKey(try softwareKey())))

    XCTAssertThrowsError(try DeviceKeychain.unwrap(wrapped, with: try softwareKey())) { error in
      XCTAssertEqual((error as? DeviceKeyError)?.code, "failed")
    }
  }

  func testAChangedByteOpensNothing() throws {
    let key = try softwareKey()
    var wrapped = try DeviceKeychain.wrap(Data(repeating: 1, count: 32), to: try XCTUnwrap(SecKeyCopyPublicKey(key)))
    wrapped[wrapped.count - 1] ^= 1

    XCTAssertThrowsError(try DeviceKeychain.unwrap(wrapped, with: key))
  }

  // A `trust3.` key's wrap: ECIES of a fresh `inner`, then the trusted-device key under a key from `inner` and a secret
  // kept in the Keychain. The unit test gives the secret and a software P-256 key, as above.

  private let trusted = Data((0..<32).map { UInt8($0) })
  private let secret = Data(repeating: 9, count: 32)

  private func wrapTrust3(_ key: SecKey, tag: String = "trust3.main.account") throws -> Data {
    try DeviceKeychain.wrapTrust3(trusted, to: try XCTUnwrap(SecKeyCopyPublicKey(key)), local: secret, tag: tag)
  }

  func testTrust3IsNeverMadeWithoutAPrompt() {
    for tag in ["trust3.main.account", "trust3.main.account.2", "trust2.main.account"] {
      XCTAssertTrue(DeviceKeychain.asksForPresence(tag), tag)
      XCTAssertTrue(DeviceKeychain.asksForAuth(tag), tag)
      XCTAssertFalse(DeviceKeychain.isUnknownTrust(tag), tag)
    }
    XCTAssertFalse(DeviceKeychain.asksForAuth("trust.main.account"))
    XCTAssertFalse(DeviceKeychain.isUnknownTrust("trust.main.account"))
    XCTAssertFalse(DeviceKeychain.isUnknownTrust("dpop.main"))
    XCTAssertTrue(DeviceKeychain.isUnknownTrust("trust4.main.account"))
    // Refused before anything of the Secure Enclave, so the simulator runs it
    XCTAssertThrowsError(try DeviceKeychain.create("trust4.main.account")) { error in
      XCTAssertEqual((error as? DeviceKeyError)?.code, "unavailable")
    }
  }

  func testATrust3WrapIsOfItsOneLengthNamesItsSlotAndOpensAgain() throws {
    let key = try softwareKey()
    for (tag, slot) in [("trust3.main.account", UInt8(1)), ("trust3.main.account.2", UInt8(2))] {
      let wrapped = try wrapTrust3(key, tag: tag)

      XCTAssertEqual(wrapped.count, 175)
      XCTAssertEqual(Array(wrapped.prefix(2)), [3, slot])
      XCTAssertEqual(try DeviceKeychain.unwrapTrust3(wrapped, with: key, local: secret, tag: tag), trusted)
    }
  }

  func testATrust3WrapDoesNotOpenWithThePrivateKeyAlone() throws {
    let key = try softwareKey()
    let wrapped = try wrapTrust3(key)

    let inner = try DeviceKeychain.unwrap(Data(wrapped.dropFirst(2).prefix(113)), with: key)

    XCTAssertNotEqual(inner, trusted)
    XCTAssertThrowsError(
      try DeviceKeychain.unwrapTrust3(wrapped, with: key, local: Data(repeating: 8, count: 32), tag: "trust3.main.account")
    ) { error in XCTAssertEqual((error as? DeviceKeyError)?.code, "failed") }
  }

  func testAChangedByteOrAnotherTagOpensNoTrust3Wrap() throws {
    let key = try softwareKey()
    let wrapped = try wrapTrust3(key)

    for index in [0, 1, 2, 114, 115, 130, 174] {
      var changed = wrapped
      changed[index] ^= 1
      XCTAssertThrowsError(try DeviceKeychain.unwrapTrust3(changed, with: key, local: secret, tag: "trust3.main.account"), "\(index)")
    }
    XCTAssertThrowsError(try DeviceKeychain.unwrapTrust3(wrapped, with: key, local: secret, tag: "trust3.main.other"))
    XCTAssertThrowsError(try DeviceKeychain.unwrapTrust3(wrapped.dropLast(), with: key, local: secret, tag: "trust3.main.account"))
  }

  func testAKeySealedOnlyTheWrapWhoseHashItKeeps() {
    let wrapped = Data([3, 1, 4])
    let hash = DeviceKeychain.wrapHash(wrapped)

    XCTAssertEqual(hash.count, 32)
    XCTAssertTrue(DeviceKeychain.isSealed(wrapped, by: hash))
    XCTAssertFalse(DeviceKeychain.isSealed(Data([3, 1, 5]), by: hash))
    XCTAssertTrue(DeviceKeychain.isSealed(wrapped, by: nil))
    XCTAssertTrue(DeviceKeychain.isSealed(wrapped, by: Data()))
  }

  func testTheSecretStaysOnThisPhoneAndIsNotSynchronised() {
    let group = "TEAM123456.com.arsslensoft.kemlock"

    let attributes = DeviceKeychain.localAttributes("trust3.main.account", secret: secret, accessGroup: group)

    XCTAssertEqual(attributes[kSecAttrSynchronizable as String] as? Bool, false)
    XCTAssertEqual(attributes[kSecAttrAccessible as String] as? String, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String)
    XCTAssertEqual(attributes[kSecAttrAccessGroup as String] as? String, group)
    XCTAssertEqual(attributes[kSecAttrService as String] as? String, DeviceKeychain.localService)
    XCTAssertEqual(attributes[kSecAttrAccount as String] as? String, "trust3.main.account")
  }

  func testATrust3KeyIsNoneWithoutItsSecretAndDeletingItRemovesBoth() throws {
    #if targetEnvironment(simulator)
      let onSimulator = true
    #else
      let onSimulator = false
    #endif
    try XCTSkipIf(onSimulator, "The simulator has no Secure Enclave; a phone with a passcode runs this")
    let tag = "trust3.test.account"
    defer { DeviceKeychain.delete(tag) }
    _ = try DeviceKeychain.create(tag)
    XCTAssertEqual(try DeviceKeychain.localSecret(tag).count, 32)

    SecItemDelete(DeviceKeychain.localQuery(tag) as CFDictionary)
    XCTAssertThrowsError(try DeviceKeychain.wholeKey(tag)) { error in XCTAssertEqual(error as? DeviceKeyError, DeviceKeyError.missing) }
    XCTAssertFalse(try DeviceKeychain.usable(tag))

    _ = try DeviceKeychain.create(tag)
    let wrapped = try DeviceKeychain.wrap(tag, key: trusted)
    XCTAssertTrue(try DeviceKeychain.usable(tag, wrapped: wrapped))
    XCTAssertFalse(try DeviceKeychain.usable(tag, wrapped: Data(wrapped.reversed())))
    XCTAssertTrue(DeviceKeychain.delete(tag))
    XCTAssertThrowsError(try DeviceKeychain.privateKey(tag))
    XCTAssertThrowsError(try DeviceKeychain.localSecret(tag))
  }

  func testAgentBioTagsUseBiometryCurrentSetWithoutPasscodeFallback() throws {
    XCTAssertTrue(DeviceKeychain.asksForStrongBiometric("agentbio.agent.main.approver-1"))
    XCTAssertTrue(DeviceKeychain.asksForAuth("agentbio.agent.main.approver-1"))
    XCTAssertFalse(DeviceKeychain.asksForPresence("agentbio.agent.main.approver-1"))
    XCTAssertFalse(DeviceKeychain.asksForStrongBiometric("trust2.main.account"))

    let access = try DeviceKeychain.accessControl(strongBiometric: true)
    let desc = String(describing: access)
    XCTAssertTrue(desc.contains("cbio"), desc)
    XCTAssertFalse(desc.contains("cpo") || desc.contains("cup"), desc)
  }
}
