// Draws the app icon: swift macos/icon.swift OUT.iconset
import AppKit

let out = URL(fileURLWithPath: CommandLine.arguments[1])
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
for size in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let px = CGFloat(size * scale)
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(px), pixelsHigh: Int(px), bitsPerSample: 8,
                                   samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                   colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        let tile = NSRect(x: px * 0.1, y: px * 0.1, width: px * 0.8, height: px * 0.8)
        let shape = NSBezierPath(roundedRect: tile, xRadius: px * 0.18, yRadius: px * 0.18)
        NSGradient(starting: NSColor(srgbRed: 0.29, green: 0.52, blue: 0.98, alpha: 1),
                   ending: NSColor(srgbRed: 0.10, green: 0.31, blue: 0.82, alpha: 1))!.draw(in: shape, angle: -90)
        // The dashboard's shield (24-unit box, y down).
        let u = px * 0.5 / 24
        func p(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: px / 2 + (x - 12) * u, y: px / 2 - (y - 12) * u) }
        let s = NSBezierPath()
        s.move(to: p(12, 2))
        s.line(to: p(4, 5))
        s.line(to: p(4, 11))
        s.curve(to: p(12, 22), controlPoint1: p(4, 16), controlPoint2: p(7.4, 20.4))
        s.curve(to: p(20, 11), controlPoint1: p(16.6, 20.4), controlPoint2: p(20, 16))
        s.line(to: p(20, 5))
        s.close()
        NSColor.white.setFill()
        s.fill()
        NSGraphicsContext.current!.flushGraphics()
        try rep.representation(using: .png, properties: [:])!
            .write(to: out.appendingPathComponent("icon_\(size)x\(size)\(scale == 2 ? "@2x" : "").png"))
    }
}
