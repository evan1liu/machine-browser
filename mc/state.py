"""Global runtime State struct offsets (pinned in register X28 / STATE) and arena map."""

ARENA_SIZE = 0x2000000  # 32 MB virtual anonymous mmap (demand-paged!)

# Fixed offsets inside the 32 MB arena
OFF_BUF_URL        = 0x001000   # 4 KB  current URL
OFF_BUF_HOST       = 0x002000   # 1 KB  parsed host
OFF_BUF_PATH       = 0x002400   # 4 KB  parsed path + query
OFF_BUF_TITLE      = 0x003400   # 512 B page <title>
OFF_BUF_STATUS     = 0x003600   # 512 B status bar message
OFF_BUF_URL_INPUT  = 0x003800   # 2 KB  editable URL bar buffer
OFF_BUF_SCRATCH    = 0x004000   # 64 KB general scratch (DNS, HTTP req, X11, layout)
OFF_BUF_HISTORY    = 0x014000   # 64 KB 32 * 2048 B navigation history
OFF_BUF_TLS        = 0x024000   # 64 KB TLS 1.3 state + record buffers
OFF_BUF_CSS_VARS   = 0x034000   # 32 KB CSS custom properties (256 * 128 B)
OFF_BUF_CSS_RULES  = 0x03C000   # 512 KB parsed CSS rules (2048 * 256 B)
OFF_BUF_LINKS      = 0x0BC000   # 256 KB clickable links (1024 * 256 B)
OFF_BUF_DRAW_CMDS  = 0x0FC000   # 2 MB  display list (32768 * 64 B)
OFF_BUF_TEXT_POOL  = 0x2FC000   # 2 MB  decoded text & entity pool
OFF_BUF_HTTP_RAW   = 0x4FC000   # 4 MB  raw HTTP/HTTPS receive buffer
OFF_BUF_HTTP_BODY  = 0x8FC000   # 4 MB  decoded HTTP body (dechunked)
OFF_BUF_FB         = 0xCFC000   # 10 MB 32bpp XRGB framebuffer (up to 1440x1440+)
OFF_BUF_IMG_POOL   = 0x16FC000  # 5 MB  decoded inline image pool

# Capacities
CAP_HTTP_RAW       = 0x400000 - 4096
CAP_HTTP_BODY      = 0x400000 - 4096
CAP_TEXT_POOL      = 0x200000 - 4096
CAP_DRAW_CMDS      = 32768
CAP_LINKS          = 1024
CAP_CSS_RULES      = 2048
CAP_CSS_VARS       = 256
CAP_HISTORY        = 32
HIST_ENTRY_SIZE    = 2048

# Header struct fields at [STATE + 0x000 .. 0x3FF] (all 8-byte aligned for single LDR/STR)
ST_ARGC            = 0x000
ST_ARGV            = 0x008
ST_ENVP            = 0x010
ST_START_MS        = 0x018
ST_LOAD_MS         = 0x020
ST_RENDER_MS       = 0x028
ST_BIN_SIZE        = 0x030
ST_MODE            = 0x038  # 0=x11, 1=dump-http, 2=dump-text, 3=dump-layout, 4=dump-ppm, 5=selftest
ST_DUMP_PATH       = 0x040  # char* for --dump-ppm
ST_WIN_W           = 0x048  # default 1280
ST_WIN_H           = 0x050  # default 820
ST_HTTP_WIRE_LEN   = 0x058  # raw wire body bytes before gzip decompression

# Network / HTTP state
ST_URL_SCHEME      = 0x060  # 0=http, 1=https, 2=file
ST_URL_PORT        = 0x068
ST_URL_IP          = 0x070  # u32 IPv4 in network byte order (low 32 bits)
ST_DNS_IP          = 0x078  # u32 DNS server IPv4 in network byte order
ST_HTTP_STATUS     = 0x080
ST_HTTP_RAW_LEN    = 0x088
ST_HTTP_BODY_LEN   = 0x090
ST_HTTP_BODY_PTR   = 0x098
ST_HTTP_CHUNKED    = 0x0A0
ST_HTTP_CLEN       = 0x0A8  # -1 if unknown
ST_REDIRECT_CNT    = 0x0B0
ST_NET_FD          = 0x0B8
ST_NET_IS_TLS      = 0x0C0
ST_IS_HTTPS        = 0x0C8
ST_CONTENT_TYPE    = 0x0D0  # 0=html, 1=text/plain, 2=image
ST_HTTP_GZIP       = 0x0D8  # 1 if Content-Encoding: gzip was decompressed

# HTML / CSS / Layout state
ST_DOC_HEIGHT      = 0x0E0
ST_SCROLL_Y        = 0x0E8
ST_DRAW_CNT        = 0x0F0
ST_TEXT_POOL_POS   = 0x0F8
ST_LINK_CNT        = 0x100
ST_CSS_RULE_CNT    = 0x108
ST_TITLE_LEN       = 0x110
ST_PAGE_BG         = 0x118  # u32 0x00RRGGBB default page background
ST_HOVER_LINK      = 0x120  # -1 if none
ST_URL_EDITING     = 0x128  # 0 or 1
ST_URL_EDIT_LEN    = 0x130
ST_HIST_CNT        = 0x138
ST_HIST_POS        = 0x140
ST_IMG_POOL_POS    = 0x148
ST_FIND_MODE       = 0x150  # 0=off, 1=typing query, 2=active highlight
ST_FIND_LEN        = 0x158  # query byte length (stored at BUF_STATUS + FIND_Q_OFF)

# X11 state
ST_X11_FD          = 0x160
ST_X11_RID_BASE    = 0x168
ST_X11_RID_MASK    = 0x170
ST_X11_ROOT_WIN    = 0x178
ST_X11_ROOT_VIS    = 0x180
ST_X11_WIN_ID      = 0x188
ST_X11_GC_ID       = 0x190
ST_X11_DEPTH       = 0x198
ST_X11_RUNNING     = 0x1A0
ST_X11_DIRTY       = 0x1A8
ST_X11_SCR_W       = 0x1B0
ST_X11_SCR_H       = 0x1B8
ST_X11_SHIFT       = 0x1C0  # shift modifier bit
ST_X11_MAX_REQ     = 0x1C8
ST_X11_WM_DELETE   = 0x1D0
ST_X11_WM_PROTO    = 0x1D8
ST_FIND_MATCHES    = 0x1E0  # total matching CMD_TEXT entries
ST_FIND_CUR        = 0x1E8  # 0-based active match index
FIND_Q_OFF         = 256    # byte offset inside BUF_STATUS (256..511) for Find query string
ST_INP_CNT         = 0x1F0  # count of registered HTML <input> form controls (0..4)
ST_INP_FOCUS       = 0x1F8  # focused text <input> index (-1 if none)
FORM_INP_OFF       = 1024   # offset inside BUF_URL_INPUT (1024..2047: 4 * 256B widgets)
CAP_FORM_INP       = 4
INP_OFF_X          = 0x00   # s32
INP_OFF_Y          = 0x04   # s32
INP_OFF_W          = 0x08   # s32
INP_OFF_H          = 0x0C   # s32
INP_OFF_VLEN       = 0x10   # u32
INP_OFF_SUBMIT     = 0x14   # u32 (0=text, 1=submit)
INP_OFF_NAME       = 0x18   # char[24]
INP_OFF_ACTION     = 0x30   # char[96]
INP_OFF_VAL        = 0x90   # char[112]

# Pre-computed buffer base pointers (loaded via single LDR [STATE, #ST_PTR_*])
ST_PTR_URL         = 0x200
ST_PTR_HOST        = 0x208
ST_PTR_PATH        = 0x210
ST_PTR_TITLE       = 0x218
ST_PTR_STATUS      = 0x220
ST_PTR_URL_INPUT   = 0x228
ST_PTR_SCRATCH     = 0x230
ST_PTR_HISTORY     = 0x238
ST_PTR_TLS         = 0x240
ST_PTR_CSS_RULES   = 0x248
ST_PTR_LINKS       = 0x250
ST_PTR_DRAW_CMDS   = 0x258
ST_PTR_TEXT_POOL   = 0x260
ST_PTR_HTTP_RAW    = 0x268
ST_PTR_HTTP_BODY   = 0x270
ST_PTR_FB          = 0x278
ST_PTR_IMG_POOL    = 0x280
ST_POST_PTR        = 0x288  # optional HTTP POST body ptr (0 = GET)
ST_POST_LEN        = 0x290  # optional HTTP POST body byte length (0 = GET)
ST_TLS_FORCE_AES   = 0x298  # 1 = offer only TLS_AES_128_GCM_SHA256 (0x1301)
ST_IMG_FETCH_CNT   = 0x2A0  # remote images fetched on current page (capped at 8)
ST_DNS_CACHE_IP    = 0x2A8  # cached IPv4 for last resolved host (stored at BUF_HOST+512)
ST_CSS_VAR_CNT     = 0x2B0  # count of parsed CSS custom properties (--*)
ST_CSS_FETCH_CNT   = 0x2B8  # count of fetched external <link rel="stylesheet"> files
ST_PTR_CSS_VARS    = 0x2C0  # base pointer to BUF_CSS_VARS (256 * 128 B)
ST_FONT_READY      = 0x3F8  # 1 once DEFLATE-compressed 8x16 font is inflated into STATE+0x400
ST_FONT_BUF        = 0x400  # 1,520 B inflated 8x16 bitmap font inside page 0 of arena (0x400..0x9EF)

# Mode enum
MODE_X11         = 0
MODE_DUMP_HTTP   = 1
MODE_DUMP_TEXT   = 2
MODE_DUMP_LAYOUT = 3
MODE_DUMP_PPM    = 4
MODE_SELFTEST    = 5

# UI Chrome dimensions
CHROME_TOP_H     = 52   # top toolbar (back/fwd/reload + URL bar)
CHROME_BOT_H     = 26   # bottom status bar
DEFAULT_WIN_W    = 1280
DEFAULT_WIN_H    = 820
