// Desktop notifications in Leakky's own name, so clicking one opens Leakky.
//
// The background monitor runs as root and can't post them itself. It opens a
// second, invisible copy of this app for each one:
//   Leakky --notify TITLE SUBTITLE TEXT [ALERT_ID]
import AppKit
import UserNotifications

struct Note: Equatable {
    let title, subtitle, text: String
    let alert: Int?

    /// nil: not asked to post anything, so this is the normal app.
    init?(arguments a: [String]) {
        guard a.count == 5 || a.count == 6, a[1] == "--notify" else { return nil }
        (title, subtitle, text) = (a[2], a[3], a[4])
        alert = a.count == 6 ? Int(a[5]) : nil
    }

    /// Post it, say so, and quit. The monitor waits for "posted", and logs the
    /// reason if macOS doesn't allow it. The open app warns about that itself.
    func postAndQuit() -> Never {
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { s in
            guard s.authorizationStatus == .authorized else {
                print(s.authorizationStatus == .denied ? "denied" : "not asked")
                exit(1)
            }
            let c = UNMutableNotificationContent()
            (c.title, c.subtitle, c.body, c.sound) = (title, subtitle, text, .default)
            if let alert { c.userInfo = ["alert": alert] }
            center.add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil)) { error in
                if error == nil { print("posted") }
                exit(error == nil ? 0 : 1)
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { exit(1) }
        NSApplication.shared.setActivationPolicy(.prohibited)
        NSApplication.shared.run()
        exit(1)
    }
}

extension AppDelegate: UNUserNotificationCenterDelegate {
    /// macOS asks the first time only.
    func askToNotify() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { [weak self] _, _ in
            self?.updateCanNotify()
        }
    }

    /// Remember whether macOS lets Leakky notify; the page warns if not.
    func updateCanNotify() {
        UNUserNotificationCenter.current().getNotificationSettings { s in
            let can = s.authorizationStatus == .authorized
            DispatchQueue.main.async { self.canNotify = can }
        }
    }

    /// macOS only asks once. After a no, its settings are the only way.
    func allowNotifications() {
        UNUserNotificationCenter.current().getNotificationSettings { s in
            DispatchQueue.main.async {
                if s.authorizationStatus == .notDetermined { return self.askToNotify() }
                let id = Bundle.main.bundleIdentifier ?? ""
                NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=\(id)")!)
            }
        }
    }

    /// Clicked. macOS starts the app first if it isn't open.
    func userNotificationCenter(_: UNUserNotificationCenter, didReceive r: UNNotificationResponse,
                                withCompletionHandler done: @escaping () -> Void) {
        openAlerts(r.notification.request.content.userInfo["alert"] as? Int)
        done()
    }

    /// Show them while Leakky is in front, too.
    func userNotificationCenter(_: UNUserNotificationCenter, willPresent _: UNNotification,
                                withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) {
        done([.banner, .list, .sound])
    }
}
