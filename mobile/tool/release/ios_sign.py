#!/usr/bin/env python3
"""The signing job's part of the iOS store build (.github/workflows/store.yml).

The build job archives without signing, so the archive has no entitlements, and its Info.plist files
have no team prefix in the Keychain access groups.

  ios_sign.py prepare --archive <Klavidor.xcarchive> --ios <mobile/ios> --team T --prefix P. --build-number N
      checks what the archive holds, writes the Keychain groups into the built Info.plist files and
      signs everything ad hoc, inside out, with the repository's entitlements, which
      `xcodebuild -exportArchive` then carries over to the distribution signature.

  ios_sign.py check --ipa <file.ipa> --ios <mobile/ios> --team T --prefix P. --build-number N
      checks that the exported app and its extensions have their ids, version, Keychain groups and
      entitlements, before anything is uploaded.

Standard library and the system's codesign only. It reads no key.
"""

import argparse
import os
import plistlib
import subprocess
import sys
import tempfile
import zipfile

# Each bundle, deepest first: where it is in the app, its id, and its folder under mobile/ios
EXTENSIONS = (
    ("PlugIns/AutoFill.appex", "com.arsslensoft.kemlock.autofill", "AutoFill"),
    ("PlugIns/CallVerifyWidget.appex", "com.arsslensoft.kemlock.callverify", "CallVerifyWidget"),
    ("PlugIns/Share.appex", "com.arsslensoft.kemlock.share", "Share"),
)
APP = ("", "com.arsslensoft.kemlock", "Runner")
PREFIX_VARIABLE = "$(AppIdentifierPrefix)"
# Asked for by the project, and left out by Xcode's export of a store build without a word: no build
# on App Store Connect has it, those archived with the team's signature included. Its loss is told
# as a warning; the loss of any other entitlement, or another value for this one, stops the upload.
LEFT_OUT_BY_EXPORT = {("Runner", "com.apple.security.smartcard")}


def fail(message):
    sys.exit(f"ios_sign.py: {message}")


def load(path):
    with open(path, "rb") as file:
        return plistlib.load(file)


def resolve(value, prefix, bundle_id):
    """[value] with the two build settings the plists use filled in, as Xcode's signing would."""
    if isinstance(value, str):
        value = value.replace(PREFIX_VARIABLE, prefix).replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bundle_id)
        if "$(" in value:
            fail(f"a setting this script does not fill in: {value}")
        return value
    if isinstance(value, list):
        return [resolve(item, prefix, bundle_id) for item in value]
    if isinstance(value, dict):
        return {key: resolve(item, prefix, bundle_id) for key, item in value.items()}
    return value


def entitlements_of(ios, folder, prefix, bundle_id):
    entitlements = resolve(load(os.path.join(ios, folder, f"{folder}.entitlements")), prefix, bundle_id)
    # The project says development; a store profile signs for production
    if "aps-environment" in entitlements:
        entitlements["aps-environment"] = "production"
    return entitlements


def groups_of(ios, folder, prefix, bundle_id):
    """The Info.plist values made from the team's prefix, which an unsigned build leaves without it."""
    source = load(os.path.join(ios, folder, "Info.plist"))
    groups = {}
    for key, value in source.items():
        if isinstance(value, str) and PREFIX_VARIABLE in value:
            groups[key] = resolve(value, prefix, bundle_id)
        elif PREFIX_VARIABLE in repr(value):
            fail(f"{folder}/Info.plist uses {PREFIX_VARIABLE} inside {key}, which is not filled in")
    return groups


def bundles_of(app):
    """The app and its extensions, and nothing else that would be an extension."""
    plugins = os.path.join(app, "PlugIns")
    found = sorted(os.listdir(plugins)) if os.path.isdir(plugins) else []
    expected = sorted(os.path.basename(path) for path, _, _ in EXTENSIONS)
    if found != expected:
        fail(f"PlugIns holds {found}, not {expected}")
    for other in ("Watch", "Extensions", "AppClips"):
        if os.path.exists(os.path.join(app, other)):
            fail(f"the app holds {other}, which this script does not sign")
    return [(os.path.join(app, path) if path else app, bundle_id, folder) for path, bundle_id, folder in (*EXTENSIONS, APP)]


def check_info(bundle, bundle_id, build_number):
    info = load(os.path.join(bundle, "Info.plist"))
    if info.get("CFBundleIdentifier") != bundle_id:
        fail(f"{os.path.basename(bundle)} is {info.get('CFBundleIdentifier')}, not {bundle_id}")
    if info.get("CFBundleVersion") != build_number:
        fail(f"{os.path.basename(bundle)} is build {info.get('CFBundleVersion')}, not {build_number}")
    return info


def save(path, value):
    with open(path, "rb") as file:
        binary = file.read(8).startswith(b"bplist")
    with open(path, "wb") as file:
        plistlib.dump(value, file, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML)


def inside(root, path):
    return os.path.commonpath([root, os.path.realpath(path)]) == root


def nested_code(app):
    """Frameworks and libraries, anywhere in the app, the deepest first."""
    found = []
    for folder, folders, files in os.walk(app):
        found += [os.path.join(folder, name) for name in folders if name.endswith(".framework")]
        found += [os.path.join(folder, name) for name in files if name.endswith(".dylib")]
    return sorted(found, key=lambda path: (-path.count(os.sep), path))


def codesign(*arguments):
    return subprocess.run(["codesign", *arguments], check=True, stdout=subprocess.PIPE).stdout


def prepare(args):
    archive = os.path.realpath(args.archive)
    for folder, folders, files in os.walk(archive):
        for name in folders + files:
            path = os.path.join(folder, name)
            if os.path.islink(path) and not inside(archive, path):
                fail(f"a link that leaves the archive: {os.path.relpath(path, archive)}")
    applications = os.path.join(archive, "Products", "Applications")
    apps = os.listdir(applications)
    if apps != ["Runner.app"]:
        fail(f"the archive holds {apps}, not Runner.app")
    app = os.path.join(applications, "Runner.app")
    bundles = bundles_of(app)

    for bundle, bundle_id, folder in bundles:
        info = check_info(bundle, bundle_id, args.build_number)
        info.update(groups_of(args.ios, folder, args.prefix, bundle_id))
        save(os.path.join(bundle, "Info.plist"), info)

    # Export looks for the team in the archive, which an unsigned one does not name
    archive_info = load(os.path.join(archive, "Info.plist"))
    archive_info.setdefault("ApplicationProperties", {})["Team"] = args.team
    save(os.path.join(archive, "Info.plist"), archive_info)

    for path in nested_code(app):
        codesign("--force", "--sign", "-", path)
    with tempfile.TemporaryDirectory() as work:
        for bundle, bundle_id, folder in bundles:
            file = os.path.join(work, f"{folder}.entitlements")
            with open(file, "wb") as out:
                plistlib.dump(entitlements_of(args.ios, folder, args.prefix, bundle_id), out)
            codesign("--force", "--sign", "-", "--entitlements", file, bundle)
    print(f"The archive has its entitlements and Keychain groups, for {args.prefix}com.arsslensoft.kemlock")


def check(args):
    with tempfile.TemporaryDirectory() as work:
        with zipfile.ZipFile(args.ipa) as ipa:
            ipa.extractall(work)
        payload = os.path.join(work, "Payload")
        apps = os.listdir(payload)
        if len(apps) != 1 or not apps[0].endswith(".app"):
            fail(f"the package holds {apps}, not one app")
        problems = []
        for bundle, bundle_id, folder in bundles_of(os.path.join(payload, apps[0])):
            info = check_info(bundle, bundle_id, args.build_number)
            for key, value in groups_of(args.ios, folder, args.prefix, bundle_id).items():
                if info.get(key) != value:
                    problems.append(f"{folder}: Info.plist {key} is {info.get(key)!r}, not {value!r}")
            signed = plistlib.loads(codesign("-d", "--entitlements", "-", "--xml", bundle))
            expected = {"application-identifier": args.prefix + bundle_id}
            expected.update(entitlements_of(args.ios, folder, args.prefix, bundle_id))
            for key, value in expected.items():
                if key not in signed and (folder, key) in LEFT_OUT_BY_EXPORT:
                    print(f"::warning::{folder}: Xcode's export left out the entitlement {key}")
                elif signed.get(key) != value:
                    problems.append(f"{folder}: entitlement {key} is {signed.get(key)!r}, not {value!r}")
            if signed.get("get-task-allow"):
                problems.append(f"{folder}: signed for debugging (get-task-allow)")
        if problems:
            fail("the exported app is not the one the project describes:\n  " + "\n  ".join(problems))
    print("The app and its extensions have the entitlements a store build gets; uploading.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("prepare", "check"))
    parser.add_argument("--archive")
    parser.add_argument("--ipa")
    parser.add_argument("--ios", required=True)
    parser.add_argument("--team", required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--build-number", required=True)
    args = parser.parse_args()
    if not args.team or not args.prefix.endswith(".") or len(args.prefix) < 2:
        fail("the team and its app id prefix (ending in a dot) are needed")
    if args.command == "prepare":
        if not args.archive:
            fail("prepare needs --archive")
        prepare(args)
    else:
        if not args.ipa:
            fail("check needs --ipa")
        check(args)


if __name__ == "__main__":
    main()
