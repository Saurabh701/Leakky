// Only in the test build (macos/test.sh): checks the app against a dashboard
// serving bundled scenarios, off screen, then quits.
#if DEV
import AppKit
import WebKit

enum DevHooks {
    static var failed = 0
    static func check(_ name: String, _ ok: Bool, _ got: Any = "") {
        if !ok { failed += 1 }
        print(ok ? "ok    \(name)" : "FAIL  \(name): \(got)")
    }

    static func start(_ app: AppDelegate) {
        let args = CommandLine.arguments
        guard args.count == 3, let link = URL(string: args[1]), let port = link.port else {
            print("usage: Leakky LINK SHOTS_DIR")
            exit(2)
        }
        let shots = URL(fileURLWithPath: args[2])
        DispatchQueue.main.asyncAfter(deadline: .now() + 40) { print("FAIL  timed out"); exit(1) }
        units(port: port)
        Task { @MainActor in
            await ui(app, link: link, port: port, shots: shots)
            print(failed == 0 ? "app checks passed" : "\(failed) app checks failed")
            exit(failed == 0 ? 0 : 1)
        }
    }

    static func units(port: Int) {
        let new = """
        Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options
        tcp4       0      0  127.0.0.1.7878         *.*                    LISTEN             0            0  131072  131072          leakky:501     00100 00000006
        tcp4       0      0  127.0.0.1.17878        *.*                    LISTEN             0            0  131072  131072            node:777     00100 00000006
        tcp46      0      0  *.7878                 *.*                    LISTEN             0            0  131072  131072    Evil 12:34 App:666   00100 00000006
        tcp4       0      0  127.0.0.1.7878         127.0.0.1.50000        ESTABLISHED        0            0  131072  131072          leakky:502     00100 00000006
        """
        let old = """
        Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)     rhiwat shiwat    pid   epid  state    options
        tcp4       0      0  127.0.0.1.7878         *.*                    LISTEN      131072 131072    501      0 0x0100 0x00000006
        """
        let a = Monitor.listeners(netstat: new, port: 7878)
        check("netstat: every listener on the port", a == [501, 666], a as Any)
        let b = Monitor.listeners(netstat: old, port: 7878)
        check("netstat: older macOS", b == [501], b as Any)
        check("netstat: unknown output isn't trusted", Monitor.listeners(netstat: "something else", port: 7878) == nil)
        check("sign-in link is read", Monitor.nonce(in: "note\nhttp://127.0.0.1:7878/#nonce=0a1b\n") == "0a1b")
        check("other links are refused", Monitor.nonce(in: "http://evil.example/#nonce=0a1b") == nil
            && Monitor.nonce(in: "http://127.0.0.1:7878/#nonce=0a');x('") == nil)
        let env = ProcessInfo.processInfo.environment
        check("the environment is cleaned before anything runs as root", env["BASH_ENV"] == nil && env["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin", env)
        check("system files count as root-only", Monitor.onlyRootCanChange("/usr/bin/true"))
        check("files you can change don't", !Monitor.onlyRootCanChange(Bundle.main.executablePath!)
            && !Monitor.onlyRootCanChange("/usr/bin/missing"))
        let note = Note(arguments: ["Leakky", "--notify", "T", "S", "--notify; $(x)", "7"])
        check("a notification's text stays text", note?.text == "--notify; $(x)" && note?.alert == 7, note as Any)
        check("a normal start isn't a notification", Note(arguments: ["Leakky"]) == nil && Note(arguments: ["Leakky", "--notify"]) == nil)
        // The test dashboard runs as you, exactly like an impostor would.
        if case .other = Monitor.owner(of: port) { check("a real program running as you isn't trusted", true) } else {
            check("a real program running as you isn't trusted", false, Monitor.owner(of: port))
        }
        check("a free port has no owner", Monitor.owner(of: 1) == .nobody, Monitor.owner(of: 1))
    }

    @MainActor static func ui(_ app: AppDelegate, link: URL, port: Int, shots: URL) async {
        func sleep(_ s: Double) async { try? await Task.sleep(nanoseconds: UInt64(s * 1e9)) }
        func js(_ s: String) async -> Any? {
            try? await app.web.callAsyncJavaScript(s, arguments: [:], in: nil, contentWorld: .page)
        }
        func save(_ rep: NSBitmapImageRep?, _ name: String) {
            try? rep?.representation(using: .png, properties: [:])?.write(to: shots.appendingPathComponent(name))
        }
        app.window.setFrame(NSRect(x: -5000, y: -5000, width: 1180, height: 800), display: false)
        app.window.appearance = NSAppearance(named: .aqua)

        app.apply(.other("/tmp/fake (process 666)"))
        check("an impostor is never shown", app.web.isHidden && app.web.url == nil && app.statusLine.title.contains("posing"))
        app.apply(.nobody, watching: true)
        check("a missing page isn't called a stopped monitor", !app.statusLine.title.contains("Not running"), app.statusLine.title)
        app.apply(.other("/tmp/fake (process 666)"))
        app.notice.layoutSubtreeIfNeeded()
        if let rep = app.notice.bitmapImageRepForCachingDisplay(in: app.notice.bounds) {
            app.notice.cacheDisplay(in: app.notice.bounds, to: rep)
            save(rep, "app-impostor.png")
        }
        app.apply(.nobody)
        check("nothing listening isn't shown as fine", app.web.isHidden && app.statusLine.title != "All quiet", app.statusLine.title)

        app.base = URL(string: "http://127.0.0.1:\(port)/")!
        app.verifyOwner = false
        app.openAlerts(3) // clicked while the page isn't there yet
        app.window.setFrameOrigin(NSPoint(x: -5000, y: -5000))
        for _ in 0..<50 where app.web.isHidden { await sleep(0.1) }
        await sleep(0.8)
        check("page opens signed out", await js("return !$('signin').hidden") as? Bool == true)
        check("a clicked alert waits for the page", await js("return location.hash") as? String == "#/alerts/3", app.web.url as Any)
        _ = await js("localStorage.setItem('lk.session', 'old'); location.reload(); return 1")
        await sleep(1)
        check("a sign-in saved by 0.1.0 is deleted on opening", await js("return localStorage.getItem('lk.session') === null") as? Bool == true)
        app.canNotify = false
        app.refresh()
        await sleep(0.5)
        check("no warning about notifications while signed out", await js("return !$('no-notify').hidden && !$('pages').hidden") as? Bool == false)
        app.check()
        await sleep(0.3)
        check("the menu bar offers sign-in", app.statusLine.title == "Sign in to see alerts" && !app.signInItem.isHidden, app.statusLine.title)
        let buttons = await js("return [...document.querySelectorAll('#signin button')].map(b => b.textContent).join()")
        check("page offers the app's sign-in", buttons as? String == "Sign in…", buttons as Any)
        check("no Terminal instructions in the app", await js("return $('signin').textContent.includes('sudo')") as? Bool == false)
        let nonce = (link.fragment ?? "").replacingOccurrences(of: "nonce=", with: "")
        check("sign-in works", await js("return await appSignIn('\(nonce)')") as? Bool == true)
        let kept = await js("return [localStorage.getItem('lk.session'), (sessionStorage.getItem('lk.session') || '').length].join()")
        check("the sign-in is never saved in a file", kept as? String == ",64", kept as Any)
        check("a used link doesn't work twice", await js("return await signInWith('\(nonce)')") as? Bool == false)
        await sleep(0.5)
        app.check()
        await sleep(0.5)
        let warned = await js("return $('no-notify').hidden ? '' : $('no-notify').textContent") as? String ?? ""
        check("it says when macOS blocks notifications", warned.contains("isn't letting Leakky notify you") && warned.contains("Allow notifications…"), warned)
        app.canNotify = true
        app.check()
        await sleep(0.4)
        check("the warning goes away once they're allowed", await js("return $('no-notify').hidden") as? Bool == true)
        _ = await js("appFolder('/Users/x/Documents/My taxes'); return 1")
        check("a chosen folder reaches the page", await js("return $('decoy-where').value + ' ' + $('decoy-folder').value") as? String == "other ~/Documents/My taxes")
        check("menu bar says what Home says", app.statusLine.title == "Act now" && app.signInItem.isHidden, app.statusLine.title)
        let story = await js("return location.hash + ' ' + (document.querySelector('#story .story-title')?.textContent || '')") as? String ?? ""
        check("the alert is shown after signing in", story.hasPrefix("#/alerts/3 ") && story.count > 12, story)
        // A click on an alert the open page hasn't heard of yet, last left on
        // another tab: the page must fetch it and switch, not call it removed.
        _ = await js("""
            location.hash = '#/alerts'; await new Promise((r) => setTimeout(r, 50));
            const d = state.data;
            for (const k of ['alerts', 'attention', 'muted', 'done']) d[k] = d[k].filter((a) => a.id !== 3);
            state.alertTab = 'ack'; paint(true); return 1
            """)
        app.openAlerts(3)
        await sleep(0.6)
        let fresh = await js("return state.alertTab + ' ' + (document.querySelector('#story .story-title')?.textContent || 'missing')") as? String ?? ""
        check("a brand-new alert opens too", fresh == "open " + story.dropFirst("#/alerts/3 ".count), fresh)
        app.openAlerts(nil)
        await sleep(0.5)
        check("a summary opens the list of alerts", await js("return location.hash") as? String == "#/alerts")
        _ = await js("location.hash = '#/home'; return 1")
        app.checkStale(now: app.lastAnswer.addingTimeInterval(AppDelegate.staleAfter + 1))
        check("old news isn't shown as current", app.statusLine.title == "No recent news from Leakky", app.statusLine.title)
        // The page must ask only when the app has checked the server.
        _ = await js("window.calls = 0; const f = window.fetch; window.fetch = (...a) => { window.calls += 1; return f(...a); }; state.mode = 'live'; return 1")
        await sleep(6)
        check("the page never refreshes by itself in the app", await js("return window.calls") as? Int == 0)
        app.check()
        await sleep(0.5)
        check("the app's check refreshes it", (await js("return window.calls") as? Int ?? 0) > 0 && app.statusLine.title == "Act now", app.statusLine.title)
        _ = await js("setTheme('light'); return 1")
        if let image = try? await app.web.takeSnapshot(configuration: nil), let t = image.tiffRepresentation {
            save(NSBitmapImageRep(data: t), "app-home.png")
        }
        _ = await js("location.href = 'https://example.com/'; return 1")
        await sleep(0.7)
        check("the window can't leave Leakky", app.web.url?.host == "127.0.0.1", app.web.url as Any)
        app.apply(.other("/tmp/fake (process 666)"))
        await sleep(0.5)
        check("a later impostor closes the page", app.web.isHidden && app.web.url?.host == nil, app.web.url as Any)
    }
}
#endif
