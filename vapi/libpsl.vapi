// The part of libpsl used here: which names are public suffixes (no one site may claim them)
[CCode (cheader_filename = "libpsl.h")]
namespace Psl {
    [Compact]
    [CCode (cname = "psl_ctx_t", free_function = "psl_free")]
    public class List {
        [CCode (cname = "psl_latest")]
        public static List? latest (string? file = null);

        [CCode (cname = "psl_is_public_suffix")]
        public bool is_public_suffix (string domain);
    }
}
