// Leakky.app: a menu bar icon and a window around the local dashboard.
//
// It runs as you, with no special rights, and holds no Leakky data itself.
// Watching is done by the background monitor, which keeps going whether or
// not this app is open.
import AppKit
import ServiceManagement
import UserNotifications
import WebKit

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate,
    WKNavigationDelegate, WKScriptMessageHandler
{
    private(set) var window: NSWindow!
    private(set) var web: WKWebView!
    let notice = Notice()
    private var item: NSStatusItem!
    let statusLine = NSMenuItem(title: "Starting…", action: nil, keyEquivalent: "")
    let signInItem = NSMenuItem(title: "Sign In…", action: #selector(signInFromMenu), keyEquivalent: "")
    private let loginItem = NSMenuItem(title: "Open at Login", action: #selector(toggleLogin), keyEquivalent: "")
    private var loaded = false
    private var checking = false
    private var downSince: Date?
    private var hiddenTicks = 0
    /// Page to go to once the dashboard has opened.
    private var goTo: String?
    private(set) var lastAnswer = Date()
    /// Until macOS has answered, assume so: no warning without a reason.
    var canNotify = true
    /// Longer than two refreshes with the window closed.
    static let staleAfter: TimeInterval = 90
    /// Where the page comes from. Only the test build can change it.
    var base = URL(string: "http://127.0.0.1:\(Monitor.port)/")!
    var verifyOwner = true

    // MARK: Start

    /// The delegate must be set before launching ends, or a click that
    /// started the app is lost. The click needs the window, so that's first.
    func applicationWillFinishLaunching(_: Notification) {
        buildMenus()
        buildWindow()
        UNUserNotificationCenter.current().delegate = self
    }

    func applicationDidFinishLaunching(_: Notification) {
        #if DEV
        return DevHooks.start(self)
        #else
        let e = NSAppleEventManager.shared().currentAppleEvent
        let atLogin = e?.eventID == kAEOpenApplication
            && e?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
        if !atLogin { showWindow() }
        askToNotify()
        check()
        Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in self?.timerFired() }
        #endif
    }

    func applicationShouldHandleReopen(_: NSApplication, hasVisibleWindows _: Bool) -> Bool {
        showWindow()
        return false
    }

    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { false }
    func applicationSupportsSecureRestorableState(_: NSApplication) -> Bool { true }

    private func buildWindow() {
        let config = WKWebViewConfiguration()
        config.userContentController.add(self, name: "leakky")
        #if DEV
        config.websiteDataStore = .nonPersistent()
        #endif
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        config.applicationNameForUserAgent = "LeakkyApp/\(version)"
        // Keep the menu bar up to date while the window is closed.
        if #available(macOS 14, *) { config.preferences.inactiveSchedulingPolicy = .none }
        web = WKWebView(frame: .zero, configuration: config)
        web.navigationDelegate = self
        web.allowsBackForwardNavigationGestures = true
        web.setAccessibilityLabel("Leakky")

        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1180, height: 800),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: true)
        window.title = "Leakky"
        window.minSize = NSSize(width: 420, height: 480)
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        window.setFrameAutosaveName("main")
        let content = NSView()
        for v in [web!, notice] {
            v.frame = content.bounds
            v.autoresizingMask = [.width, .height]
            content.addSubview(v)
        }
        window.contentView = content
        showNotice("shield", "Starting…", "")
    }

    private func buildMenus() {
        let main = NSMenu()
        func add(_ title: String, _ items: [NSMenuItem]) {
            let m = NSMenu(title: title)
            items.forEach(m.addItem)
            let top = NSMenuItem()
            top.submenu = m
            main.addItem(top)
        }
        add("Leakky", [
            NSMenuItem(title: "About Leakky", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: ""),
            .separator(),
            NSMenuItem(title: "Uninstall Leakky…", action: #selector(uninstall), keyEquivalent: ""),
            .separator(),
            NSMenuItem(title: "Quit Leakky", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"),
        ])
        add("Edit", [
            NSMenuItem(title: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x"),
            NSMenuItem(title: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c"),
            NSMenuItem(title: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v"),
            NSMenuItem(title: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"),
        ])
        add("Window", [
            NSMenuItem(title: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"),
            NSMenuItem(title: "Minimise", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m"),
        ])
        NSApp.mainMenu = main

        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        let menu = NSMenu()
        menu.delegate = self
        menu.autoenablesItems = false
        statusLine.isEnabled = false
        let still = NSMenuItem(title: "Quitting doesn't stop the monitoring", action: nil, keyEquivalent: "")
        still.isEnabled = false
        signInItem.isHidden = true
        for i in [statusLine, signInItem, .separator(),
                  NSMenuItem(title: "Open Leakky", action: #selector(showWindow), keyEquivalent: ""),
                  loginItem, .separator(),
                  NSMenuItem(title: "Quit", action: #selector(NSApplication.terminate(_:)), keyEquivalent: ""), still] {
            menu.addItem(i)
        }
        item.menu = menu
        setStatus("Starting…", symbol: "shield")
    }

    func menuWillOpen(_: NSMenu) {
        loginItem.state = SMAppService.mainApp.status == .enabled ? .on : .off
    }

    // MARK: Window

    @objc func showWindow() {
        // A Dock icon only while there is a window to go with it.
        NSApp.setActivationPolicy(.regular)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Show one alert, or the list of them.
    func openAlerts(_ id: Int?) {
        showWindow()
        goTo = id.map { "#/alerts/\($0)" } ?? "#/alerts"
        check()
    }

    /// Fetches the latest first: the alert may be newer than the open page.
    private func goThere(_ page: String) {
        goTo = nil
        web.callAsyncJavaScript("return await appOpen(page)", arguments: ["page": page], in: nil, in: .page) { [weak self] _ in
            self?.refresh()
        }
    }

    /// Update the open page, or take it where a notification points.
    private func update() {
        if let page = goTo { goThere(page) } else { refresh() }
    }

    func windowWillClose(_: Notification) { NSApp.setActivationPolicy(.accessory) }

    private func showNotice(_ symbol: String, _ title: String, _ text: String, button: String? = nil, act: (() -> Void)? = nil) {
        notice.show(symbol: symbol, title: title, text: text, button: button, act: act)
        notice.isHidden = false
        web.isHidden = true
    }

    private func setStatus(_ title: String, symbol: String, signedOut: Bool = false) {
        statusLine.title = title
        signInItem.isHidden = !signedOut
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: "Leakky: \(title)")
        image?.isTemplate = true
        item.button?.image = image
        item.button?.toolTip = "Leakky: \(title)"
    }

    // MARK: Is the monitor there?

    /// Every 5 s, or every 30 s while the window is closed.
    private func timerFired() {
        if loaded && !window.isVisible {
            hiddenTicks += 1
            guard hiddenTicks % 6 == 0 else { return }
        }
        check()
    }

    /// Find out who is on Leakky's port, then act on it. While the page is
    /// open this comes before every refresh: the page never refreshes by
    /// itself in the app, so it doesn't keep talking to whatever took over.
    func check() {
        guard verifyOwner else { return apply(.leakky) }
        guard !checking else { return }
        checking = true
        updateCanNotify()
        DispatchQueue.global(qos: .userInitiated).async {
            let owner = Monitor.owner()
            let watching = owner == .nobody && Monitor.isWatching()
            DispatchQueue.main.async {
                self.checking = false
                self.apply(owner, watching: watching)
            }
        }
    }

    /// Have the page fetch the latest and say what the menu bar should show.
    func refresh() {
        checkStale()
        web.callAsyncJavaScript("return await appTick(canNotify)", arguments: ["canNotify": canNotify], in: nil, in: .page) { [weak self] r in
            guard let self, self.loaded, case .success(let value) = r, let s = value as? [String: Any],
                  let title = s["title"] as? String else { return }
            self.lastAnswer = Date()
            let urgent = s["urgent"] as? Bool == true
            switch s["state"] as? String {
            case "ok": self.setStatus(title, symbol: urgent ? "exclamationmark.shield.fill" : "shield.fill")
            case "partial": self.setStatus(title, symbol: urgent ? "exclamationmark.shield.fill" : "shield.lefthalf.filled")
            case "signed-out": self.setStatus("Sign in to see alerts", symbol: "shield", signedOut: true)
            default: self.setStatus(title, symbol: "shield.slash")
            }
        }
    }

    /// Old news must not keep saying "All quiet".
    func checkStale(now: Date = Date()) {
        if now.timeIntervalSince(lastAnswer) > Self.staleAfter {
            setStatus("No recent news from Leakky", symbol: "shield.slash")
        }
    }

    private func load() {
        guard !loaded else { return }
        loaded = true
        lastAnswer = Date()
        web.load(URLRequest(url: base))
    }

    private func unload() {
        guard loaded else { return }
        loaded = false
        web.loadHTMLString("", baseURL: nil)
    }

    func apply(_ owner: Monitor.Owner, watching: Bool = false) {
        if owner != .leakky { unload() }
        if owner != .nobody { downSince = nil }
        switch owner {
        case .leakky:
            // Until the page has opened, there is nothing to refresh.
            if !loaded { load() } else if !web.isHidden { update() }
        case .other(let who):
            setStatus("Another program is posing as Leakky", symbol: "exclamationmark.shield.fill")
            showNotice("exclamationmark.shield", "Another program is using Leakky's address",
                       "\(who) is listening where Leakky's pages should be. Leakky won't show that page, because it could be pretending to be Leakky. If you know the program, quit it.")
        case .unknown:
            setStatus("Can't check Leakky's address", symbol: "shield.slash")
            showNotice("questionmark.circle", "Leakky couldn't check its own address",
                       "Until it can tell that no other program is posing as Leakky, it won't show the page. You can still run “sudo leakky ui” in Terminal.")
        case .nobody where !Monitor.isInstalled:
            setStatus("Not installed", symbol: "shield.slash")
            showNotice("shippingbox", "The monitoring part isn't installed",
                       "This app only shows what Leakky's monitor finds. Open the Leakky installer to add it.")
        case .nobody:
            let since = downSince ?? Date()
            downSince = since
            if Date().timeIntervalSince(since) < 20 {
                setStatus("Starting…", symbol: "shield")
                showNotice("shield", "Starting…", "Waiting for Leakky's monitor.")
            } else if watching {
                setStatus("Watching, but can't show alerts", symbol: "shield.lefthalf.filled")
                showNotice("shield.lefthalf.filled", "Leakky is watching, but its page isn't opening",
                           "The monitor is still running and records what it finds. It tries to open the page again every 30 seconds.")
            } else {
                setStatus("Not running", symbol: "shield.slash")
                showNotice("shield.slash", "Leakky isn't running",
                           "Nothing is being watched right now. Starting it needs your Mac password.",
                           button: "Start Leakky…") { [weak self] in self?.startMonitor() }
            }
        }
    }

    // MARK: Actions

    /// Requests from the page: names only, never data. The page is checked
    /// to be ours, and each action still needs the user's password or click.
    func userContentController(_: WKUserContentController, didReceive m: WKScriptMessage) {
        let from = m.frameInfo.securityOrigin
        guard m.frameInfo.isMainFrame, from.host == base.host, from.port == base.port ?? 0 else { return }
        switch m.body as? String {
        case "sign-in": signIn()
        case "open-access":
            NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
        case "allow-notifications": allowNotifications()
        case "choose-folder": chooseFolder()
        case "reveal":
            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: Monitor.binary)])
        default: break
        }
    }

    /// For a decoy. The page gets the path as data; the monitor checks it.
    private func chooseFolder() {
        let p = NSOpenPanel()
        (p.canChooseDirectories, p.canChooseFiles, p.canCreateDirectories) = (true, false, false)
        p.directoryURL = FileManager.default.homeDirectoryForCurrentUser
        p.prompt = "Choose"
        p.message = "Where should the decoy go?"
        p.beginSheetModal(for: window) { [weak self] r in
            guard r == .OK, let path = p.url?.path else { return }
            self?.web.callAsyncJavaScript("appFolder(path)", arguments: ["path": path], in: nil, in: .page)
        }
    }

    @objc private func signInFromMenu() {
        showWindow()
        signIn()
    }

    private func signIn() {
        switch Monitor.asAdmin(.signIn, why: "Leakky needs your password to show your alerts.") {
        case .failure(let f): if !f.cancelled { say("Couldn't sign in", f.message) }
        case .success(let out):
            guard let nonce = Monitor.nonce(in: out) else {
                return say("Couldn't sign in", "Leakky's monitor gave an answer this app doesn't understand. Install the latest version of Leakky.")
            }
            web.callAsyncJavaScript("return await appSignIn(nonce)", arguments: ["nonce": nonce], in: nil, in: .page) { [weak self] r in
                if case .success(let ok) = r, ok as? Bool == true { self?.check() } else {
                    self?.say("Couldn't sign in", "The sign-in didn't go through. Try again.")
                }
            }
        }
    }

    private func startMonitor() {
        if case .failure(let f) = Monitor.asAdmin(.start, why: "Leakky needs your password to start watching this Mac."), !f.cancelled {
            say("Couldn't start Leakky", f.message)
        }
        downSince = nil
        check()
    }

    @objc private func toggleLogin() {
        do {
            if SMAppService.mainApp.status == .enabled { try SMAppService.mainApp.unregister() } else { try SMAppService.mainApp.register() }
        } catch { say("Couldn't change that", error.localizedDescription) }
    }

    @objc private func uninstall() {
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = "Uninstall Leakky?"
        a.informativeText = "This stops the monitoring and removes the app. Afterwards you can remove leakky from Full Disk Access in System Settings."
        let delete = NSButton(checkboxWithTitle: "Also delete my alerts and history (can't be undone)", target: nil, action: nil)
        delete.sizeToFit()
        a.accessoryView = delete
        a.addButton(withTitle: "Uninstall…")
        a.addButton(withTitle: "Cancel").keyEquivalent = "\u{1b}"
        guard a.runModal() == .alertFirstButtonReturn else { return }
        switch Monitor.asAdmin(delete.state == .on ? .uninstallAndDelete : .uninstall, why: "Leakky needs your password to uninstall itself.") {
        case .failure(let f): if !f.cancelled { say("Couldn't uninstall", f.message) }
        case .success:
            if SMAppService.mainApp.status == .enabled { try? SMAppService.mainApp.unregister() }
            NSApp.terminate(nil)
        }
    }

    private func say(_ title: String, _ text: String) {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        a.runModal()
    }

    // MARK: Web view

    func webView(_: WKWebView, didFinish _: WKNavigation!) {
        guard loaded else { return }
        web.isHidden = false
        notice.isHidden = true
        update()
    }

    func webView(_: WKWebView, didFail _: WKNavigation!, withError _: Error) { failed() }
    func webView(_: WKWebView, didFailProvisionalNavigation _: WKNavigation!, withError _: Error) { failed() }
    func webViewWebContentProcessDidTerminate(_: WKWebView) { failed() }
    /// Try again at the next tick.
    private func failed() { loaded = false }

    /// The window only ever shows Leakky's own page.
    func webView(_: WKWebView, decidePolicyFor a: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let u = a.request.url
        let ours = u?.scheme == base.scheme && u?.host == base.host && u?.port == base.port
        decisionHandler(ours || u?.absoluteString == "about:blank" ? .allow : .cancel)
    }
}
