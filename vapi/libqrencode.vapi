// The part of libqrencode that draws the phone's QR code
[CCode (cheader_filename = "qrencode.h")]
namespace Qr {
    [CCode (cname = "QRecLevel", cprefix = "QR_ECLEVEL_", has_type_id = false)]
    public enum Level { L, M, Q, H }

    [CCode (cname = "QRencodeMode", cprefix = "QR_MODE_", has_type_id = false)]
    public enum Mode { NUL, NUM, AN, [CCode (cname = "QR_MODE_8")] BYTES }

    [Compact]
    [CCode (cname = "QRcode", free_function = "QRcode_free")]
    public class Code {
        public int version;
        public int width;
        // width * width modules, the low bit set where dark
        [CCode (array_length = false)]
        public uint8* data;

        [CCode (cname = "QRcode_encodeString")]
        public static Code? encode (string text, int version, Level level, Mode hint, int case_sensitive);
    }
}
