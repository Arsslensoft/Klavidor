/// Whether Agent Access can be reached at all: its row in Settings and its routes. Off while the feature is unfinished.
///
/// Before turning it on:
/// - enabling needs the loaded server API and a fresh proof of the account password;
/// - the service must be rebuilt and locked whenever the API provider changes;
/// - runners, agents and grants must be persisted as signed `agent-*` items;
/// - something must call `fetchPendingRequests`, `openPendingRequest` and `fetchNotices`, which nothing does yet;
/// - every string needs English and French, with no technical words;
/// - the approval screen must show the name of the item being released;
/// - duplicate grant handles must be refused or told apart;
/// - command profile changes must be rendered before they are approved;
/// - pairing and revoking need a fallback on a phone without biometric unlock;
/// - enrolling a backup phone uses a random device id and saves nothing;
/// - the iPhone's push handling reads `type`, not `kind`.
const agentAccessEnabled = false;
