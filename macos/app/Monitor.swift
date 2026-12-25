// Talking to the background monitor, without trusting anything a normal
// program on this Mac could have replaced.
import AppKit

enum Monitor {
    static let port = 7878
    static let folder = "/usr/local/libexec/leakky"
    static let binary = folder + "/leakky"
    static let account = "_leakky"

    /// Who listens on the dashboard's port. Another program could take it
    /// while Leakky is stopped and pose as the dashboard, so the app only
    /// loads the page when every listener runs as Leakky's own account
    /// (which takes admin rights to do).
    enum Owner: Equatable {
        case leakky, nobody, other(String), unknown
    }

    /// Is the background monitor itself running? It can be while its page
    /// isn't. Runs launchctl, so call it off the main thread.
    static func isWatching() -> Bool {
        run("/bin/launchctl", ["print", "system/dev.leakky.daemon"])?.contains("\n\tstate = running\n") ?? false
    }

    static var isInstalled: Bool { FileManager.default.fileExists(atPath: binary) }

    /// Runs netstat, so call it off the main thread.
    static func owner(of port: Int = Monitor.port) -> Owner {
        guard let out = run("/usr/sbin/netstat", ["-anv", "-p", "tcp"]),
              let pids = listeners(netstat: out, port: port) else { return .unknown }
        if pids.isEmpty { return .nobody }
        guard let account = getpwnam(account) else { return .other(name(of: pids[0])) }
        let uid = account.pointee.pw_uid
        for pid in pids where user(of: pid) != uid { return .other(name(of: pid)) }
        return .leakky
    }

    /// Process ids listening on `port` in `netstat -anv` output; nil if the
    /// output isn't understood (then nothing is trusted).
    static func listeners(netstat: String, port: Int) -> [pid_t]? {
        let lines = netstat.split(separator: "\n")
        guard let header = lines.first(where: { $0.hasPrefix("Proto") }) else { return nil }
        let names = header.split(separator: " ")
        // Newer macOS prints "name:pid" (names can contain spaces); older
        // versions have a plain pid column. "Local Address" and "Foreign
        // Address" are two words each in the header, one value each below.
        let combined = names.contains("process:pid")
        let column = names.firstIndex(of: "pid").map { $0 - 2 }
        guard combined || column != nil else { return nil }
        var pids: [pid_t] = []
        for line in lines where line.hasPrefix("tcp") {
            let f = line.split(separator: " ")
            guard f.count > 5, f[5] == "LISTEN", f[3].hasSuffix(".\(port)") else { continue }
            var pid: pid_t?
            if combined {
                if let r = line.range(of: #":\d+ +[0-9a-f]{5} "#, options: .regularExpression) {
                    pid = pid_t(line[r].dropFirst().prefix { $0.isNumber })
                }
            } else if let c = column, c < f.count {
                pid = pid_t(f[c])
            }
            guard let pid else { return nil }
            pids.append(pid)
        }
        return pids
    }

    private static func user(of pid: pid_t) -> uid_t? {
        var info = proc_bsdshortinfo()
        let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size else { return nil }
        return info.pbsi_uid
    }

    private static func name(of pid: pid_t) -> String {
        var buf = [CChar](repeating: 0, count: 4096)
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        return n > 0 ? "\(String(cString: buf)) (process \(pid))" : "process \(pid)"
    }

    private static func run(_ path: String, _ args: [String]) -> String? {
        let p = Process()
        let pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return p.terminationStatus == 0 ? String(decoding: data, as: UTF8.self) : nil
    }

    // MARK: Things that need an administrator

    /// The only commands the app ever runs as root. Fixed text: nothing from
    /// the page or the user is ever put into them.
    enum AdminCommand: String {
        case signIn = "/usr/local/libexec/leakky/leakky ui --no-open"
        case start = "/usr/local/libexec/leakky/start-monitor.sh"
        case uninstall = "/usr/local/libexec/leakky/uninstall.sh"
        case uninstallAndDelete = "/usr/local/libexec/leakky/uninstall.sh --delete-data"
    }

    struct Failure: Error {
        let message: String
        let cancelled: Bool
    }

    /// Shows macOS's own password prompt; the app never sees the password.
    static func asAdmin(_ command: AdminCommand, why: String) -> Result<String, Failure> {
        let program = String(command.rawValue.split(separator: " ")[0])
        guard onlyRootCanChange(program) else {
            return .failure(Failure(
                message: "\(program) is missing, or other programs can change it, so Leakky won't run it as an administrator. Run the Leakky installer again.",
                cancelled: false))
        }
        let source = "do shell script \"\(command.rawValue)\" with prompt \"\(why)\" with administrator privileges"
        var error: NSDictionary?
        let result = NSAppleScript(source: source)?.executeAndReturnError(&error)
        if let error {
            return .failure(Failure(
                message: error[NSAppleScript.errorMessage] as? String ?? "Something went wrong.",
                cancelled: error[NSAppleScript.errorNumber] as? Int == -128))
        }
        return .success(result?.stringValue ?? "")
    }

    /// True if the file and every folder above it belong to root and nobody
    /// else can write to them.
    static func onlyRootCanChange(_ path: String) -> Bool {
        var at = path
        while true {
            var s = stat()
            guard lstat(at, &s) == 0, s.st_uid == 0, s.st_mode & 0o022 == 0,
                  s.st_mode & S_IFMT != S_IFLNK else { return false }
            if at == "/" { return true }
            at = (at as NSString).deletingLastPathComponent
        }
    }

    /// The one-time code in the link `leakky ui --no-open` prints.
    static func nonce(in output: String) -> String? {
        let prefix = "http://127.0.0.1:\(port)/#nonce="
        for line in output.split(whereSeparator: \.isNewline) where line.hasPrefix(prefix) {
            let code = line.dropFirst(prefix.count)
            if !code.isEmpty, code.allSatisfy({ $0.isASCII && $0.isHexDigit }) { return String(code) }
        }
        return nil
    }
}
