import AppIntents
import SwiftUI
import WidgetKit

// ─── Widget configuration entities & intents ─────────────────────────────────

@available(iOS 18.0, *)
enum SafeCodeLayoutStyle: String, AppEnum {
  case largeSingle
  case multiList

  static var typeDisplayRepresentation: TypeDisplayRepresentation { "Widget Layout" }
  static var caseDisplayRepresentations: [SafeCodeLayoutStyle: DisplayRepresentation] {
    [
      .largeSingle: "Extra-large card (1 code)",
      .multiList: "Multiple codes (up to 3)",
    ]
  }
}

@available(iOS 18.0, *)
struct SafeCodeEntity: AppEntity {
  static var typeDisplayRepresentation: TypeDisplayRepresentation { "Safe Code" }
  static var defaultQuery = SafeCodeEntityQuery()

  let id: String
  let name: String

  var displayRepresentation: DisplayRepresentation {
    DisplayRepresentation(title: "\(name)")
  }
}

@available(iOS 18.0, *)
struct SafeCodeEntityQuery: EntityQuery {
  func entities(for identifiers: [String]) async throws -> [SafeCodeEntity] {
    let entries = CallVerifyStore.shared().readIndex()?.entries ?? []
    let wanted = Set(identifiers)
    return entries.filter { wanted.contains($0.id) }.map { SafeCodeEntity(id: $0.id, name: $0.name) }
  }

  func suggestedEntities() async throws -> [SafeCodeEntity] {
    let entries = CallVerifyStore.shared().readIndex()?.entries ?? []
    return entries.map { SafeCodeEntity(id: $0.id, name: $0.name) }
  }

  func defaultResult() async -> SafeCodeEntity? {
    guard let first = CallVerifyStore.shared().readIndex()?.entries.first else { return nil }
    return SafeCodeEntity(id: first.id, name: first.name)
  }
}

@available(iOS 18.0, *)
struct SelectSafeCodeIntent: WidgetConfigurationIntent {
  static var title: LocalizedStringResource = "Choose Safe Code"
  static var description = IntentDescription("Pick which family or contact Safe Code to pin to this widget.")

  @Parameter(title: "Primary Safe Code")
  var primary: SafeCodeEntity?

  @Parameter(title: "Medium Layout", default: .largeSingle)
  var layout: SafeCodeLayoutStyle
}

/// Interactive Tap-to-Verify intent used in opt-in Instant Reveal mode: requires
/// an unlocked device (`requiresLocalDeviceAuthentication`) and verifies active
/// Keychain/secret readability before writing `reveal.state.json`, then hides
/// automatically after 60 seconds and flushes the timeline snapshot.
@available(iOS 18.0, *)
struct RevealSafeCodeIntent: AppIntent {
  static var title: LocalizedStringResource = "Reveal Safe Code"
  static var description = IntentDescription("Shows the live family verification code in the widget for 60 seconds.")
  static var openAppWhenRun: Bool = false
  static var isDiscoverable: Bool = false
  static var authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

  @Parameter(title: "Safe Code ID")
  var codeId: String

  init() { self.codeId = "" }
  init(codeId: String) { self.codeId = codeId }

  func perform() async throws -> some IntentResult {
    let store = CallVerifyStore.shared()
    // Verify unlocked Keychain and secret copy access before arming reveal.state.json
    // so a locked Today View / StandBy tap can never arm a pending reveal.
    guard let index = store.readIndex(), index.instantReveal, var secrets = store.readSecrets(), !secrets.isEmpty else {
      return .result()
    }
    for i in secrets.indices {
      secrets[i].wipe()
    }
    let expiresAt = Date().addingTimeInterval(60).timeIntervalSince1970
    store.saveRevealState(CallVerifyStore.RevealState(codeId: codeId, expiresAt: expiresAt))
    WidgetCenter.shared.reloadAllTimelines()
    return .result()
  }
}

@available(iOS 18.0, *)
struct HideSafeCodeIntent: AppIntent {
  static var title: LocalizedStringResource = "Hide Safe Code"
  static var openAppWhenRun: Bool = false
  static var isDiscoverable: Bool = false

  func perform() async throws -> some IntentResult {
    CallVerifyStore.shared().saveRevealState(nil)
    WidgetCenter.shared.reloadAllTimelines()
    return .result()
  }
}

// ─── Timeline Provider ───────────────────────────────────────────────────────

@available(iOS 18.0, *)
struct SafeCodeEntry: TimelineEntry {
  let date: Date
  let configured: Bool
  let instantReveal: Bool
  let layout: SafeCodeLayoutStyle
  let items: [CallVerifyStore.IndexEntry]
  let launchToken: String?
  let revealedName: String?
  let revealedWords: String?
  let revealedDigits: String?
  let revealedExpiry: Date?
  let previousHint: String?
}

@available(iOS 18.0, *)
struct SafeCodeTimelineProvider: AppIntentTimelineProvider {
  typealias Entry = SafeCodeEntry
  typealias Intent = SelectSafeCodeIntent

  func placeholder(in context: Context) -> SafeCodeEntry {
    SafeCodeEntry(
      date: Date(),
      configured: true,
      instantReveal: false,
      layout: .largeSingle,
      items: [CallVerifyStore.IndexEntry(id: "placeholder", name: "Family", period: 300, wordlist: "eff_en")],
      launchToken: nil,
      revealedName: nil,
      revealedWords: nil,
      revealedDigits: nil,
      revealedExpiry: nil,
      previousHint: nil
    )
  }

  func snapshot(for configuration: SelectSafeCodeIntent, in context: Context) async -> SafeCodeEntry {
    hiddenEntry(for: configuration, date: Date())
  }

  func timeline(for configuration: SelectSafeCodeIntent, in context: Context) async -> Timeline<SafeCodeEntry> {
    let now = Date()
    let store = CallVerifyStore.shared()
    let index: CallVerifyStore.Index
    switch store.readIndexStatus() {
    case .loaded(let loaded) where !loaded.entries.isEmpty:
      index = loaded
    case .locked:
      // Active index exists under .completeFileProtection while the device is locked
      // (for example, when WidgetKit runs the post-reveal auto-hide refresh while locked).
      // Keep the widget configured with a locked fallback and schedule a retry instead of
      // permanently emitting `configured: false` with `.never`.
      let locked = SafeCodeEntry(
        date: now,
        configured: true,
        instantReveal: false,
        layout: configuration.layout,
        items: [],
        launchToken: store.readLaunchToken(),
        revealedName: nil,
        revealedWords: nil,
        revealedDigits: nil,
        revealedExpiry: nil,
        previousHint: nil
      )
      return Timeline(entries: [locked], policy: .after(now.addingTimeInterval(300)))
    case .loaded, .missing, .corrupt:
      return Timeline(entries: [hiddenEntry(for: configuration, date: now)], policy: .never)
    }

    let visibleItems = orderedItems(index.entries, primaryId: configuration.primary?.id)
    let isHomeScreen = context.family == .systemSmall || context.family == .systemMedium
    let token = store.readLaunchToken()

    // If opt-in Instant Reveal was just tapped on a Home Screen widget showing this code,
    // emit the live entry now, auto-hide at expiry (<= 60s), and request a fresh hidden
    // reload right after hideAt to flush the temporary code from WidgetKit's timeline cache.
    if isHomeScreen,
      index.instantReveal,
      let reveal = store.readRevealState(now: now),
      visibleItems.contains(where: { $0.id == reveal.codeId }),
      var secrets = store.readSecrets()
    {
      defer {
        for i in secrets.indices {
          secrets[i].wipe()
        }
      }

      if let secret = secrets.first(where: { $0.id == reveal.codeId }) ?? secrets.first {
        let nowSec = Int64(now.timeIntervalSince1970)
        let wordlist = store.loadWordlist()
        let snap = SafeCodeOtp.snapshot(key: secret.key, period: secret.period, nowSec: nowSec, wordlist: wordlist)
        let windowExpiry = now.addingTimeInterval(TimeInterval(snap.secondsRemaining))
        let hideAt = min(Date(timeIntervalSince1970: reveal.expiresAt), windowExpiry)
        let prevHint: String?
        if let prevDigits = snap.previousDigits {
          if let prevWords = snap.previousWords {
            prevHint = "Prev: \(prevWords) (\(prevDigits))"
          } else {
            prevHint = "Prev: \(prevDigits)"
          }
        } else {
          prevHint = nil
        }

        let liveEntry = SafeCodeEntry(
          date: now,
          configured: true,
          instantReveal: true,
          layout: configuration.layout,
          items: visibleItems,
          launchToken: token,
          revealedName: secret.name,
          revealedWords: snap.formattedWords,
          revealedDigits: snap.formattedDigits,
          revealedExpiry: windowExpiry,
          previousHint: prevHint
        )
        let resetEntry = hiddenEntry(for: configuration, date: hideAt)
        return Timeline(entries: [liveEntry, resetEntry], policy: .after(hideAt.addingTimeInterval(2)))
      }
    }

    return Timeline(entries: [hiddenEntry(for: configuration, date: now)], policy: .never)
  }

  private func hiddenEntry(for configuration: SelectSafeCodeIntent, date: Date) -> SafeCodeEntry {
    let store = CallVerifyStore.shared()
    let status = store.readIndexStatus()
    let configured: Bool
    let instantReveal: Bool
    let entries: [CallVerifyStore.IndexEntry]
    switch status {
    case .loaded(let index):
      entries = orderedItems(index.entries, primaryId: configuration.primary?.id)
      configured = !entries.isEmpty
      instantReveal = index.instantReveal
    case .locked:
      entries = []
      configured = true
      instantReveal = false
    case .missing, .corrupt:
      entries = []
      configured = false
      instantReveal = false
    }
    return SafeCodeEntry(
      date: date,
      configured: configured,
      instantReveal: instantReveal,
      layout: configuration.layout,
      items: entries,
      launchToken: store.readLaunchToken(),
      revealedName: nil,
      revealedWords: nil,
      revealedDigits: nil,
      revealedExpiry: nil,
      previousHint: nil
    )
  }

  private func orderedItems(_ all: [CallVerifyStore.IndexEntry], primaryId: String?) -> [CallVerifyStore.IndexEntry] {
    guard let primaryId, let idx = all.firstIndex(where: { $0.id == primaryId }) else {
      return Array(all.prefix(3))
    }
    var reordered = all
    let picked = reordered.remove(at: idx)
    reordered.insert(picked, at: 0)
    return Array(reordered.prefix(3))
  }
}

// ─── Views ───────────────────────────────────────────────────────────────────

@available(iOS 18.0, *)
struct SafeCodeWidgetView: View {
  @Environment(\.widgetFamily) private var family
  let entry: SafeCodeEntry

  /// Lock Screen accessory URL authenticated by the App Group launch token.
  private func accessoryOpenURL(for id: String) -> URL? {
    guard let token = entry.launchToken else { return nil }
    var components = URLComponents()
    components.scheme = "klavidor"
    components.host = "call-verify"
    components.queryItems = [
      URLQueryItem(name: "id", value: id),
      URLQueryItem(name: "t", value: token),
    ]
    return components.url
  }

  var body: some View {
    switch family {
    case .accessoryCircular:
      ZStack {
        AccessoryWidgetBackground()
        Image(systemName: "checkmark.shield.fill")
          .font(.title3)
      }
      .widgetURL(accessoryOpenURL(for: entry.items.first?.id ?? "__any__"))
      .privacySensitive()
      .containerBackground(for: .widget) { Color.clear }

    case .accessoryRectangular:
      VStack(alignment: .leading, spacing: 2) {
        Label(entry.items.first?.name ?? "Safe Code", systemImage: "checkmark.shield.fill")
          .font(.headline)
          .lineLimit(1)
        Text("Tap to verify")
          .font(.caption)
          .foregroundStyle(.secondary)
      }
      .widgetURL(accessoryOpenURL(for: entry.items.first?.id ?? "__any__"))
      .privacySensitive()
      .containerBackground(for: .widget) { Color.clear }

    default:
      homeScreenBody
        .privacySensitive()
        .containerBackground(for: .widget) {
          Color(red: 22 / 255, green: 24 / 255, blue: 29 / 255)
        }
    }
  }

  @ViewBuilder
  private var homeScreenBody: some View {
    if !entry.configured {
      Button(intent: OpenCallVerifyIntent(codeId: "__any__")) {
        VStack(spacing: 6) {
          Image(systemName: "checkmark.shield")
            .font(.title2)
            .foregroundStyle(.secondary)
          Text("Klavidor Safe Code")
            .font(.headline)
            .foregroundStyle(.white)
          Text("Enable Call Verify in Settings")
            .font(.caption2)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      }
      .buttonStyle(.plain)
    } else if entry.items.isEmpty {
      Button(intent: OpenCallVerifyIntent(codeId: "__any__")) {
        VStack(spacing: 8) {
          Image(systemName: "checkmark.shield.fill")
            .font(family == .systemMedium ? .title : .title2)
            .foregroundStyle(Color(red: 90 / 255, green: 169 / 255, blue: 255 / 255))
          Text("Klavidor Safe Code")
            .font(family == .systemMedium ? .title3.bold() : .headline)
            .foregroundStyle(.white)
            .lineLimit(1)
          Text("Tap to verify")
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      }
      .buttonStyle(.plain)
    } else if let digits = entry.revealedDigits {
      revealedView(digits: digits)
    } else if family == .systemMedium && entry.layout == .multiList && entry.items.count > 1 {
      multiListView
    } else if let primary = entry.items.first {
      singleHiddenView(primary: primary)
    }
  }

  private func singleHiddenView(primary: CallVerifyStore.IndexEntry) -> some View {
    let content = VStack(spacing: 8) {
      Image(systemName: "checkmark.shield.fill")
        .font(family == .systemMedium ? .title : .title2)
        .foregroundStyle(Color(red: 90 / 255, green: 169 / 255, blue: 255 / 255))
      Text(primary.name)
        .font(family == .systemMedium ? .title3.bold() : .headline)
        .foregroundStyle(.white)
        .lineLimit(1)
      Text("Tap to verify")
        .font(.caption)
        .foregroundStyle(.secondary)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)

    return Group {
      if entry.instantReveal {
        Button(intent: RevealSafeCodeIntent(codeId: primary.id)) { content }
          .buttonStyle(.plain)
      } else {
        // Bundle-bound AppIntent avoids custom URL scheme hijacking on Home Screen widgets.
        Button(intent: OpenCallVerifyIntent(codeId: primary.id)) { content }
          .buttonStyle(.plain)
      }
    }
  }

  private var multiListView: some View {
    VStack(alignment: .leading, spacing: 6) {
      Label("Safe Codes", systemImage: "checkmark.shield.fill")
        .font(.caption.bold())
        .foregroundStyle(.secondary)
      ForEach(entry.items.prefix(3), id: \.id) { item in
        if entry.instantReveal {
          Button(intent: RevealSafeCodeIntent(codeId: item.id)) {
            rowLabel(item.name)
          }
          .buttonStyle(.plain)
        } else {
          Button(intent: OpenCallVerifyIntent(codeId: item.id)) {
            rowLabel(item.name)
          }
          .buttonStyle(.plain)
        }
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
  }

  private func rowLabel(_ name: String) -> some View {
    HStack {
      Text(name)
        .font(.subheadline.weight(.semibold))
        .foregroundStyle(.white)
        .lineLimit(1)
      Spacer()
      Text("Verify")
        .font(.caption.weight(.semibold))
        .foregroundStyle(Color(red: 90 / 255, green: 169 / 255, blue: 255 / 255))
    }
    .padding(.vertical, 3)
  }

  private func revealedView(digits: String) -> some View {
    Button(intent: HideSafeCodeIntent()) {
      VStack(spacing: 4) {
        Text(entry.revealedName ?? "Safe Code")
          .font(.caption.bold())
          .foregroundStyle(.secondary)
          .lineLimit(1)
        if let words = entry.revealedWords {
          Text(words)
            .font(family == .systemMedium ? .title2.bold() : .headline.bold())
            .foregroundStyle(.white)
            .multilineTextAlignment(.center)
            .lineLimit(2)
        }
        Text(digits)
          .font(.system(family == .systemMedium ? .title2 : .headline, design: .monospaced).bold())
          .foregroundStyle(Color(red: 90 / 255, green: 169 / 255, blue: 255 / 255))
        if let expiry = entry.revealedExpiry {
          Text(expiry, style: .timer)
            .font(.caption2.monospacedDigit())
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
        }
        if let prev = entry.previousHint {
          Text(prev)
            .font(.caption2)
            .foregroundStyle(.secondary)
            .lineLimit(1)
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    .buttonStyle(.plain)
    .privacySensitive()
  }
}

@available(iOS 18.0, *)
struct SafeCodeWidget: Widget {
  let kind = "com.arsslensoft.klavidor.CallVerifyWidget"

  var body: some WidgetConfiguration {
    AppIntentConfiguration(kind: kind, intent: SelectSafeCodeIntent.self, provider: SafeCodeTimelineProvider()) { entry in
      SafeCodeWidgetView(entry: entry)
    }
    .configurationDisplayName("Safe Code")
    .description("Verify a family member or contact during a phone or VoIP call.")
    .supportedFamilies([.systemSmall, .systemMedium, .accessoryCircular, .accessoryRectangular])
  }
}

/// iOS 18 Control Center, Lock Screen corner, and Action Button control.
@available(iOS 18.0, *)
struct VerifyCallControl: ControlWidget {
  let kind = "com.arsslensoft.klavidor.VerifyCallControl"

  var body: some ControlWidgetConfiguration {
    StaticControlConfiguration(kind: kind) {
      ControlWidgetButton(action: OpenCallVerifyIntent()) {
        Label("Verify Call", systemImage: "checkmark.shield.fill")
      }
    }
    .displayName("Verify Call")
    .description("Open your family Safe Code during an active call.")
  }
}

@available(iOS 18.0, *)
@main
struct CallVerifyWidgetBundle: WidgetBundle {
  var body: some Widget {
    SafeCodeWidget()
    VerifyCallControl()
  }
}
