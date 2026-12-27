// What the window shows when there is no dashboard to show.
import AppKit

final class Notice: NSView {
    private let icon = NSImageView()
    private let title = NSTextField(wrappingLabelWithString: "")
    private let text = NSTextField(wrappingLabelWithString: "")
    private let button = NSButton(title: "", target: nil, action: nil)
    private var act: (() -> Void)?

    override init(frame: NSRect) {
        super.init(frame: frame)
        icon.symbolConfiguration = .init(pointSize: 40, weight: .regular)
        icon.contentTintColor = .secondaryLabelColor
        title.font = .systemFont(ofSize: 20, weight: .semibold)
        text.font = .systemFont(ofSize: 14)
        text.textColor = .secondaryLabelColor
        for t in [title, text] { t.alignment = .center }
        button.bezelStyle = .rounded
        button.controlSize = .large
        button.keyEquivalent = "\r"
        button.target = self
        button.action = #selector(press)
        let stack = NSStackView(views: [icon, title, text, button])
        stack.orientation = .vertical
        stack.spacing = 12
        stack.setCustomSpacing(20, after: text)
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: centerXAnchor),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor),
            title.widthAnchor.constraint(lessThanOrEqualToConstant: 460),
            text.widthAnchor.constraint(lessThanOrEqualToConstant: 460),
        ])
    }

    required init?(coder: NSCoder) { fatalError("not used") }

    func show(symbol: String, title: String, text: String, button label: String? = nil, act: (() -> Void)? = nil) {
        icon.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)
        self.title.stringValue = title
        self.text.stringValue = text
        button.title = label ?? ""
        button.isHidden = label == nil
        self.act = act
    }

    @objc private func press() { act?() }
}
