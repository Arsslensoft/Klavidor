import '../sync/klavidor/km_register.dart' show kmMasterPasswordMin, kmMasterPasswordMinScore;

/// The fewest characters a master password may have, the same as an account's. Someone with a copy of
/// the phone's files guesses it offline, where only scrypt and the
/// password's own length slow them down.
const masterPasswordMinLength = kmMasterPasswordMin;

/// The lowest score of the strength estimator a password may be set with.
const masterPasswordMinScore = kmMasterPasswordMinScore;

/// Whether [password] is long enough to be set as a vault's master
/// password: at setup, when it is changed, for a new vault, after a
/// Recovery Kit unlock and when a vault that opened with its key gets one.
/// Every form that sets a master password asks `passwordRefusal`
/// (`password_strength.dart`), which asks this and the estimator's score,
/// so they agree.
///
/// Nothing asks it at unlock: a vault made before this rule keeps opening
/// with the password it has.
bool masterPasswordLongEnough(String password) => password.runes.length >= masterPasswordMinLength;
