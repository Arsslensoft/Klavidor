# Additional permission under section 7 of the GNU AGPL v3

Klavidor is free software under the [GNU Affero General Public License, version 3 only](LICENSE) (the
"AGPL"). Its copyright holders add the following permission, as section 7 of the AGPL allows.

## The permission

If you modify Klavidor, or any covered work, by linking or combining it with one or more of the Google
Libraries (or a modified version of them), containing parts covered by the terms of their own
licences, the copyright holders of Klavidor grant you additional permission to convey the resulting
work. The Corresponding Source for a non-source form of such a combination does not have to include
the source code of the Google Libraries.

The "Google Libraries" are:

- Google ML Kit: the libraries that Google publishes as `com.google.mlkit`, and the libraries and models
  they depend on that Google publishes under the ML Kit Terms of Service or the Android Software
  Development Kit License;
- the client libraries of Google Play services: those that Google publishes as `com.google.android.gms`.

## What stays as it is

- The AGPL covers everything else in full. Whoever conveys such a combination still has to offer the
  source code of Klavidor, with their changes.
- This grants no right to the Google Libraries themselves: Google's terms apply to them.
- The code of other people in this repository keeps its own licence ([REUSE.toml](REUSE.toml) names it).
- When you convey a copy of Klavidor, you may remove this permission from that copy, or from any
  part of it (section 7 of the AGPL). You may leave it out of your own changes to a copy of yours. A change
  sent to this repository comes with it: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Why it is here

The version of the app for Google Play reads QR codes, and recovery codes in pictures, with ML Kit, and
uses Google Play services. Both are closed: nobody but Google can give their source code, which the
AGPL would otherwise ask of whoever distributes the combination. The free build, for F-Droid and the
releases page, contains neither of them.
