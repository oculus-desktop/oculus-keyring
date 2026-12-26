/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// The QR code a phone scans: always dark on light, with its quiet zone, whatever the theme
namespace Passkeys.QrCode {
    private const int QUIET = 4;
    private const int SCALE = 5;

    public Gdk.Texture? texture (string text) {
        var code = Qr.Code.encode (text, 0, Qr.Level.M, Qr.Mode.BYTES, 1);
        if (code == null) {
            return null;
        }
        var side = (code.width + 2 * QUIET) * SCALE;
        var pixels = new uint8[side * side * 3];
        Memory.set (pixels, 0xff, pixels.length);
        for (int y = 0; y < code.width * SCALE; y++) {
            for (int x = 0; x < code.width * SCALE; x++) {
                if ((code.data[(y / SCALE) * code.width + x / SCALE] & 1) != 0) {
                    var at = ((y + QUIET * SCALE) * side + x + QUIET * SCALE) * 3;
                    Memory.set ((uint8*) pixels + at, 0, 3);
                }
            }
        }
        return new Gdk.MemoryTexture (side, side, Gdk.MemoryFormat.R8G8B8, new Bytes (pixels), side * 3);
    }
}
