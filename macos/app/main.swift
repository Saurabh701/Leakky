import AppKit

// Commands run as administrator could inherit this app's environment, which
// whoever started it chose. Keep only what macOS itself needs.
for name in ProcessInfo.processInfo.environment.keys
where !["HOME", "USER", "LOGNAME", "TMPDIR", "SHELL", "__CF_USER_TEXT_ENCODING", "XPC_SERVICE_NAME", "XPC_FLAGS"].contains(name) {
    unsetenv(name)
}
setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1)

if let note = Note(arguments: CommandLine.arguments) { note.postAndQuit() }

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
