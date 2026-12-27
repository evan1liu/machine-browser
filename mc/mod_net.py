"""Stage 2: Raw Linux syscall networking — IPv4, /etc/resolv.conf, UDP DNS, TCP, HTTP/1.1 & URL resolution.

100% pure AArch64 machine code using raw `svc #0` syscalls (`openat`, `socket`,
`setsockopt`, `sendto`, `recvfrom`, `connect`, `read`, `write`, `close`).
Cleanly hooks into `tls_handshake` / `tls_send` / `tls_recv` / `tls_close`
for Stage 5 HTTPS / TLS 1.3!
"""

from __future__ import annotations
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W19, W20, W21, W22, W23, W24, W25, WZR,
)
from .program import Program
from .syscalls import (
    SYS_openat, SYS_close, SYS_read, SYS_write, SYS_socket, SYS_connect,
    SYS_sendto, SYS_recvfrom, SYS_setsockopt,
    AT_FDCWD, O_RDONLY, AF_INET, SOCK_STREAM, SOCK_DGRAM,
    SOL_SOCKET, SO_RCVTIMEO, SO_SNDTIMEO,
)
from .state import (
    ST_PTR_URL, ST_PTR_HOST, ST_PTR_PATH, ST_PTR_SCRATCH,
    ST_PTR_HTTP_RAW, ST_PTR_HTTP_BODY, ST_LOAD_MS,
    ST_URL_SCHEME, ST_URL_PORT, ST_URL_IP, ST_DNS_IP, ST_DNS_CACHE_IP,
    ST_HTTP_STATUS, ST_HTTP_RAW_LEN, ST_HTTP_BODY_LEN, ST_HTTP_BODY_PTR,
    ST_HTTP_CHUNKED, ST_HTTP_CLEN, ST_HTTP_GZIP, ST_HTTP_WIRE_LEN, ST_REDIRECT_CNT,
    ST_NET_FD, ST_NET_IS_TLS, ST_IS_HTTPS, ST_CONTENT_TYPE,
    ST_POST_PTR, ST_POST_LEN,
    CAP_HTTP_RAW, CAP_HTTP_BODY,
)


def emit_net(p: Program, has_tls: bool = False, has_gzip: bool = False) -> None:
    """Emit all networking, DNS, URL, and HTTP/1.1 machine-code routines."""

    s_resolv      = p.cstr("/etc/resolv.conf")
    s_nameserver  = p.cstr("nameserver")
    s_localhost   = p.cstr("localhost")
    s_http_pfx    = p.cstr("http://")
    s_https_pfx   = p.cstr("https://")
    s_file_pfx    = p.cstr("file://")
    s_slash       = p.cstr("/")
    s_get         = p.cstr("GET ")
    s_post        = p.cstr("POST ")
    s_http11      = p.cstr(" HTTP/1.1\r\nHost: ")
    enc_hdr       = "Accept-Encoding: gzip, identity\r\n" if has_gzip else "Accept-Encoding: identity\r\n"
    s_req_mid     = p.cstr(
        "\r\nUser-Agent: AArch64-MachineBrowser/1.0 (Linux aarch64; PureMachineCode)\r\n"
        "Accept: text/html,text/plain,*/*\r\n"
        + enc_hdr +
        "Connection: close\r\n"
    )
    s_post_hdr    = p.cstr("Content-Type: application/x-www-form-urlencoded\r\nContent-Length: ")
    s_crlf2       = p.cstr("\r\n\r\n")
    s_crlf        = p.cstr("\r\n")
    s_clen_hdr    = p.cstr("content-length:")
    s_te_hdr      = p.cstr("transfer-encoding:")
    s_chunked     = p.cstr("chunked")
    s_cenc_hdr    = p.cstr("content-encoding:")
    s_gzip        = p.cstr("gzip")
    s_loc_hdr     = p.cstr("location:")
    s_ctype_hdr   = p.cstr("content-type:")
    s_text_plain  = p.cstr("text/plain")
    s_image_pfx   = p.cstr("image/")

    if not has_tls:
        # Stage 2-4 stubs; replaced by full pure machine-code TLS 1.3 in Stage 5
        with p.func("tls_handshake"):
            p.mov_imm(X0, -1)
            p.ret()
        with p.func("tls_send"):
            p.mov_imm(X0, -1)
            p.ret()
        with p.func("tls_recv"):
            p.mov_imm(X0, -1)
            p.ret()
        with p.func("tls_close"):
            p.ret()

    # ------------------------------------------------------------------
    # parse_ipv4(s=X0) -> X0: u32 IPv4 (network byte order), X1: 1=ok 0=fail
    # Stops at NUL, whitespace, ':', '/', or newline.
    # ------------------------------------------------------------------
    with p.func("parse_ipv4"):
        p.mov(X2, X0)                  # ptr
        p.mov_imm(X3, 0)               # result u32
        p.mov_imm(X4, 0)               # octet index 0..3
        p.label(".octet")
        p.mov_imm(X5, 0)               # octet val
        p.mov_imm(X6, 0)               # digit count
        p.label(".digit")
        p.ldrb(W7, X2, 0)
        p.sub_imm(W8, W7, ord("0"))
        p.cmp_imm(W8, 9)
        p.bhi(".end_octet")
        p.mov_imm(X9, 10)
        p.mul(X5, X5, X9)
        p.add(X5, X5, X8)
        p.cmp_imm(X5, 255)
        p.bhi(".fail")
        p.add_imm(X2, X2, 1)
        p.add_imm(X6, X6, 1)
        p.b(".digit")

        p.label(".end_octet")
        p.cbz(X6, ".fail")             # need >= 1 digit
        # Shift octet into byte position (X4 * 8)
        p.lsl_imm(X9, X4, 3)
        p.lsl(X5, X5, X9)
        p.orr(X3, X3, X5)
        p.add_imm(X4, X4, 1)
        p.cmp_imm(X4, 4)
        p.beq(".check_end")
        # Expect '.'
        p.cmp_imm(W7, ord("."))
        p.bne(".fail")
        p.add_imm(X2, X2, 1)
        p.b(".octet")

        p.label(".check_end")
        # Valid terminators: NUL, space, \t, \r, \n, ':', '/'
        p.cbz(W7, ".ok")
        p.cmp_imm(W7, ord(" "))
        p.beq(".ok")
        p.cmp_imm(W7, ord("\t"))
        p.beq(".ok")
        p.cmp_imm(W7, ord("\r"))
        p.beq(".ok")
        p.cmp_imm(W7, ord("\n"))
        p.beq(".ok")
        p.cmp_imm(W7, ord(":"))
        p.beq(".ok")
        p.cmp_imm(W7, ord("/"))
        p.beq(".ok")

        p.label(".fail")
        p.mov_imm(X0, 0)
        p.mov_imm(X1, 0)
        p.ret()

        p.label(".ok")
        p.mov(X0, X3)
        p.mov_imm(X1, 1)
        p.ret()

    # ------------------------------------------------------------------
    # read_resolv_conf() -> X0: u32 nameserver IPv4 (network byte order)
    # ------------------------------------------------------------------
    with p.func("read_resolv_conf"):
        p.prologue([X19, X20, X21, X22])
        p.ldr(X20, STATE, ST_PTR_SCRATCH)

        # openat(AT_FDCWD, "/etc/resolv.conf", O_RDONLY, 0)
        p.mov_imm(X0, AT_FDCWD)
        p.adr(X1, s_resolv)
        p.mov_imm(X2, O_RDONLY)
        p.mov_imm(X3, 0)
        p.syscall(SYS_openat)
        p.cmp_imm(X0, 0)
        p.blt(".fallback")
        p.mov(X19, X0)                 # fd

        p.mov(X0, X19)
        p.mov(X1, X20)
        p.mov_imm(X2, 4095)
        p.syscall(SYS_read)
        p.mov(X21, X0)                 # bytes read

        p.mov(X0, X19)
        p.syscall(SYS_close)

        p.cmp_imm(X21, 0)
        p.ble(".fallback")
        p.strb_reg(WZR, X20, X21)      # NUL terminate

        # Scan lines for "nameserver"
        p.mov(X22, X20)                # cur line ptr
        p.label(".line_loop")
        p.ldrb(W0, X22, 0)
        p.cbz(W0, ".fallback")
        # Skip leading spaces/tabs
        p.label(".skip_ws")
        p.ldrb(W0, X22, 0)
        p.cmp_imm(W0, ord(" "))
        p.beq(".ws_adv")
        p.cmp_imm(W0, ord("\t"))
        p.bne(".check_ns")
        p.label(".ws_adv")
        p.add_imm(X22, X22, 1)
        p.b(".skip_ws")

        p.label(".check_ns")
        p.mov(X0, X22)
        p.adr(X1, s_nameserver)
        p.mov_imm(X2, 10)
        p.bl("strncmp")
        p.cbnz(X0, ".next_line")

        # Advance past "nameserver" and spaces/tabs
        p.add_imm(X22, X22, 10)
        p.ldrb(W0, X22, 0)
        p.cmp_imm(W0, ord(" "))
        p.beq(".ns_ws")
        p.cmp_imm(W0, ord("\t"))
        p.bne(".next_line")
        p.label(".ns_ws")
        p.ldrb(W0, X22, 0)
        p.cmp_imm(W0, ord(" "))
        p.beq(".ns_ws_adv")
        p.cmp_imm(W0, ord("\t"))
        p.bne(".try_ip")
        p.label(".ns_ws_adv")
        p.add_imm(X22, X22, 1)
        p.b(".ns_ws")

        p.label(".try_ip")
        p.mov(X0, X22)
        p.bl("parse_ipv4")
        p.cbnz(X1, ".found")

        p.label(".next_line")
        p.ldrb_post(W0, X22, 1)
        p.cbz(W0, ".fallback")
        p.cmp_imm(W0, ord("\n"))
        p.bne(".next_line")
        p.b(".line_loop")

        p.label(".fallback")
        p.mov_imm(X0, 0x01010101)      # 1.1.1.1 fallback
        p.label(".found")
        p.str(X0, STATE, ST_DNS_IP)
        p.epilogue([X19, X20, X21, X22])

    # ------------------------------------------------------------------
    # _dns_query_server(host=X0, dns_ip=W1) -> X0: u32 IPv4 or 0
    # ------------------------------------------------------------------
    with p.func("_dns_query_server"):
        p.prologue([X19, X20, X21, X22, X23, X24], stack_bytes=64)
        p.mov(X19, X0)                 # host
        p.mov(W20, W1)                 # dns_ip (network byte order)
        p.ldr(X21, STATE, ST_PTR_SCRATCH)  # query pkt at scratch+0, resp at scratch+1024

        # Generate 2-byte txid from clock_us
        p.bl("clock_us")
        p.and_imm(W22, W0, 0xFFFF)
        p.orr_imm(W22, W22, 1)         # non-zero txid

        # Build 12-byte DNS header
        p.lsr_imm(W1, W22, 8)
        p.strb(W1, X21, 0)             # txid hi
        p.strb(W22, X21, 1)            # txid lo
        p.mov_imm(W1, 0x01)            # flags hi: RD=1
        p.strb(W1, X21, 2)
        p.strb(WZR, X21, 3)            # flags lo
        p.strb(WZR, X21, 4)
        p.strb(W1, X21, 5)             # qdcount = 1
        p.strh(WZR, X21, 6)            # ancount = 0
        p.strh(WZR, X21, 8)            # nscount = 0
        p.strh(WZR, X21, 10)           # arcount = 0

        # Encode QNAME labels starting at X23 = X21 + 12
        p.add_imm(X23, X21, 12)
        p.mov(X2, X19)                 # src host ptr
        p.label(".lbl_loop")
        p.ldrb(W3, X2, 0)
        p.cbz(W3, ".lbl_done")
        p.mov(X4, X23)                 # length byte slot
        p.add_imm(X23, X23, 1)
        p.mov_imm(X5, 0)               # label len
        p.label(".char_loop")
        p.ldrb(W3, X2, 0)
        p.cbz(W3, ".char_end")
        p.cmp_imm(W3, ord("."))
        p.beq(".char_dot")
        p.strb_post(W3, X23, 1)
        p.add_imm(X2, X2, 1)
        p.add_imm(X5, X5, 1)
        p.cmp_imm(X5, 63)
        p.bhi(".fail_early")
        p.b(".char_loop")
        p.label(".char_dot")
        p.add_imm(X2, X2, 1)
        p.label(".char_end")
        p.strb(W5, X4, 0)
        p.b(".lbl_loop")

        p.label(".lbl_done")
        p.strb_post(WZR, X23, 1)       # root 0-length label
        # QTYPE = 1 (A), QCLASS = 1 (IN)
        p.strb_post(WZR, X23, 1)
        p.mov_imm(W1, 1)
        p.strb_post(W1, X23, 1)
        p.strb_post(WZR, X23, 1)
        p.strb_post(W1, X23, 1)

        p.sub(X24, X23, X21)           # X24 = query packet length

        # Create UDP socket(AF_INET, SOCK_DGRAM, 0)
        p.mov_imm(X0, AF_INET)
        p.mov_imm(X1, SOCK_DGRAM)
        p.mov_imm(X2, 0)
        p.syscall(SYS_socket)
        p.cmp_imm(X0, 0)
        p.blt(".fail_early")
        p.mov(X19, X0)                 # X19 = udp fd

        # Set SO_RCVTIMEO = 3 sec at [SP, #0..15]
        p.mov_imm(X0, 3)
        p.str(X0, SP, 0)
        p.str(XZR, SP, 8)
        p.mov(X0, X19)
        p.mov_imm(X1, SOL_SOCKET)
        p.mov_imm(X2, SO_RCVTIMEO)
        p.mov(X3, SP)
        p.mov_imm(X4, 16)
        p.syscall(SYS_setsockopt)

        # sockaddr_in at [SP, #16..31]
        p.mov_imm(W0, AF_INET)
        p.strh(W0, SP, 16)
        p.mov_imm(W0, 0x3500)          # htons(53)
        p.strh(W0, SP, 18)
        p.str(W20, SP, 20)             # sin_addr
        p.str(XZR, SP, 24)             # sin_zero

        # sendto(fd, pkt, pkt_len, 0, &sockaddr, 16)
        p.mov(X0, X19)
        p.mov(X1, X21)
        p.mov(X2, X24)
        p.mov_imm(X3, 0)
        p.add_imm(X4, SP, 16)
        p.mov_imm(X5, 16)
        p.syscall(SYS_sendto)
        p.cmp_imm(X0, 0)
        p.ble(".fail_close")

        # recvfrom(fd, resp=X21+1024, 1024, 0, NULL, NULL)
        p.add_imm(X23, X21, 1024)
        p.mov(X0, X19)
        p.mov(X1, X23)
        p.mov_imm(X2, 1024)
        p.mov_imm(X3, 0)
        p.mov_imm(X4, 0)
        p.mov_imm(X5, 0)
        p.syscall(SYS_recvfrom)
        p.mov(X24, X0)                 # resp_len

        p.mov(X0, X19)
        p.syscall(SYS_close)

        # Validate response
        p.cmp_imm(X24, 12)
        p.blt(".fail_early")
        p.add(X10, X23, X24)           # X10 = resp_end

        # Verify txid
        p.ldrb(W1, X23, 0)
        p.ldrb(W2, X23, 1)
        p.orr(W1, W2, W1, "lsl", 8)
        p.cmp(W1, W22)
        p.bne(".fail_early")

        # qdcount (X11), ancount (X12)
        p.ldrb(W1, X23, 4)
        p.ldrb(W2, X23, 5)
        p.orr(W11, W2, W1, "lsl", 8)
        p.ldrb(W1, X23, 6)
        p.ldrb(W2, X23, 7)
        p.orr(W12, W2, W1, "lsl", 8)
        p.cbz(W12, ".fail_early")

        p.add_imm(X9, X23, 12)         # X9 = cursor

        # Skip qdcount questions
        p.label(".skip_q")
        p.cbz(X11, ".parse_ans")
        p.label(".skip_qname")
        p.cmp(X9, X10)
        p.bhs(".fail_early")
        p.ldrb_post(W1, X9, 1)
        p.cbz(W1, ".skip_q_end")
        p.and_imm(W2, W1, 0xC0)
        p.cmp_imm(W2, 0xC0)
        p.bne(".skip_q_lbl")
        p.add_imm(X9, X9, 1)           # compression pointer takes 2 bytes total
        p.b(".skip_q_end")
        p.label(".skip_q_lbl")
        p.add(X9, X9, X1)
        p.b(".skip_qname")
        p.label(".skip_q_end")
        p.add_imm(X9, X9, 4)           # skip QTYPE + QCLASS
        p.sub_imm(X11, X11, 1)
        p.b(".skip_q")

        # Parse ancount answer RRs
        p.label(".parse_ans")
        p.cbz(X12, ".fail_early")
        # Skip RR NAME
        p.label(".skip_aname")
        p.cmp(X9, X10)
        p.bhs(".fail_early")
        p.ldrb_post(W1, X9, 1)
        p.cbz(W1, ".aname_done")
        p.and_imm(W2, W1, 0xC0)
        p.cmp_imm(W2, 0xC0)
        p.bne(".aname_lbl")
        p.add_imm(X9, X9, 1)
        p.b(".aname_done")
        p.label(".aname_lbl")
        p.add(X9, X9, X1)
        p.b(".skip_aname")

        p.label(".aname_done")
        # Need 10 bytes: type(2), class(2), ttl(4), rdlen(2)
        p.add_imm(X1, X9, 10)
        p.cmp(X1, X10)
        p.bhi(".fail_early")
        p.ldrb(W1, X9, 0)
        p.ldrb(W2, X9, 1)
        p.orr(W3, W2, W1, "lsl", 8)    # W3 = rtype
        p.ldrb(W1, X9, 2)
        p.ldrb(W2, X9, 3)
        p.orr(W4, W2, W1, "lsl", 8)    # W4 = rclass
        p.ldrb(W1, X9, 8)
        p.ldrb(W2, X9, 9)
        p.orr(W5, W2, W1, "lsl", 8)    # W5 = rdlen
        p.add_imm(X9, X9, 10)

        p.add(X1, X9, X5)
        p.cmp(X1, X10)
        p.bhi(".fail_early")

        # Check rtype==1 (A), rclass==1 (IN), rdlen==4
        p.cmp_imm(W3, 1)
        p.bne(".next_ans")
        p.cmp_imm(W4, 1)
        p.bne(".next_ans")
        p.cmp_imm(W5, 4)
        p.bne(".next_ans")

        # Load 4 bytes as little-endian u32 (network byte order IPv4!)
        p.ldrb(W0, X9, 0)
        p.ldrb(W1, X9, 1)
        p.ldrb(W2, X9, 2)
        p.ldrb(W3, X9, 3)
        p.orr(W0, W0, W1, "lsl", 8)
        p.orr(W0, W0, W2, "lsl", 16)
        p.orr(W0, W0, W3, "lsl", 24)
        p.b(".ret_ok")

        p.label(".next_ans")
        p.add(X9, X9, X5)
        p.sub_imm(X12, X12, 1)
        p.b(".parse_ans")

        p.label(".fail_close")
        p.mov(X0, X19)
        p.syscall(SYS_close)
        p.label(".fail_early")
        p.mov_imm(X0, 0)
        p.label(".ret_ok")
        p.epilogue([X19, X20, X21, X22, X23, X24], stack_bytes=64)

    # ------------------------------------------------------------------
    # dns_resolve(host=X0) -> X0: u32 IPv4 (network byte order) or 0
    # ------------------------------------------------------------------
    with p.func("dns_resolve"):
        p.prologue([X19])
        p.mov(X19, X0)

        # 1. Try literal IPv4 first
        p.bl("parse_ipv4")
        p.cbnz(X1, ".done")

        # 2. Check "localhost" (case-insensitive)
        p.mov(X0, X19)
        p.adr(X1, s_localhost)
        p.mov_imm(X2, 10)
        p.bl("strncasecmp")
        p.cbnz(X0, ".do_dns")
        p.mov_imm(X0, 0x0100007F)      # 127.0.0.1
        p.b(".done")

        p.label(".do_dns")
        # Single-entry DNS host cache at BUF_HOST + 512 (avoids repeated UDP lookups per page!)
        p.ldr(X0, STATE, ST_DNS_CACHE_IP); p.cbz(X0, ".dns_miss")
        p.ldr(X1, STATE, ST_PTR_HOST); p.add_imm(X1, X1, 512)
        p.mov(X0, X19); p.bl("strcmp")
        p.cbnz(X0, ".dns_miss")
        p.ldr(X0, STATE, ST_DNS_CACHE_IP); p.b(".done")

        p.label(".dns_miss")
        # Ensure ST_DNS_IP is populated
        p.ldr(X1, STATE, ST_DNS_IP)
        p.cbnz(X1, ".have_ns")
        p.bl("read_resolv_conf")
        p.mov(X1, X0)
        p.label(".have_ns")
        p.mov(X0, X19)
        p.bl("_dns_query_server")
        p.cbnz(X0, ".dns_store")

        # Fallback retry with 1.1.1.1
        p.mov(X0, X19)
        p.mov_imm(W1, 0x01010101)
        p.bl("_dns_query_server")
        p.cbz(X0, ".done")

        p.label(".dns_store")
        p.str(X0, STATE, ST_DNS_CACHE_IP)
        p.mov(X2, X0)
        p.ldr(X0, STATE, ST_PTR_HOST); p.add_imm(X0, X0, 512)
        p.mov(X1, X19)
        p.sub_imm(SP, SP, 16); p.str(X2, SP, 0)
        p.bl("strcpy_end")
        p.ldr(X0, SP, 0); p.add_imm(SP, SP, 16)

        p.label(".done")
        p.epilogue([X19])

    # ------------------------------------------------------------------
    # parse_url(url=X0) -> X0: 0=ok, -1=err
    # Populates ST_URL_SCHEME, ST_URL_PORT, BUF_URL, BUF_HOST, BUF_PATH.
    # ------------------------------------------------------------------
    with p.func("parse_url"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)

        # Skip leading whitespace
        p.label(".skip_ws")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" "))
        p.beq(".ws_inc")
        p.cmp_imm(W0, ord("\t"))
        p.beq(".ws_inc")
        p.cmp_imm(W0, ord("\r"))
        p.beq(".ws_inc")
        p.cmp_imm(W0, ord("\n"))
        p.bne(".ws_done")
        p.label(".ws_inc")
        p.add_imm(X19, X19, 1)
        p.b(".skip_ws")
        p.label(".ws_done")
        p.cbz(W0, ".err")

        # Check schemes: https://, http://, file://
        p.mov(X0, X19)
        p.adr(X1, s_https_pfx)
        p.mov_imm(X2, 8)
        p.bl("strncasecmp")
        p.cbnz(X0, ".try_http")
        p.mov_imm(X0, 1)
        p.str(X0, STATE, ST_URL_SCHEME)
        p.mov_imm(X0, 443)
        p.str(X0, STATE, ST_URL_PORT)
        p.add_imm(X20, X19, 8)         # X20 = after scheme
        p.b(".save_url")

        p.label(".try_http")
        p.mov(X0, X19)
        p.adr(X1, s_http_pfx)
        p.mov_imm(X2, 7)
        p.bl("strncasecmp")
        p.cbnz(X0, ".try_file")
        p.str(XZR, STATE, ST_URL_SCHEME)
        p.mov_imm(X0, 80)
        p.str(X0, STATE, ST_URL_PORT)
        p.add_imm(X20, X19, 7)
        p.b(".save_url")

        p.label(".try_file")
        p.mov(X0, X19)
        p.adr(X1, s_file_pfx)
        p.mov_imm(X2, 7)
        p.bl("strncasecmp")
        p.cbnz(X0, ".default_http")
        p.mov_imm(X0, 2)
        p.str(X0, STATE, ST_URL_SCHEME)
        p.str(XZR, STATE, ST_URL_PORT)
        # Copy full URL to BUF_URL (if not already BUF_URL)
        p.ldr(X0, STATE, ST_PTR_URL)
        p.cmp(X0, X19)
        p.beq(".file_path")
        p.mov(X1, X19)
        p.bl("strcpy_end")
        p.label(".file_path")
        p.ldr(X0, STATE, ST_PTR_HOST)
        p.strb(WZR, X0, 0)
        p.ldr(X0, STATE, ST_PTR_PATH)
        p.add_imm(X1, X19, 7)
        p.bl("strcpy_end")
        p.mov_imm(X0, 0)
        p.b(".done")

        # Default scheme: http://
        p.label(".default_http")
        p.str(XZR, STATE, ST_URL_SCHEME)
        p.mov_imm(X0, 80)
        p.str(X0, STATE, ST_URL_PORT)
        p.mov(X20, X19)
        # Build "http://" + X19 into BUF_SCRATCH then copy to BUF_URL
        p.ldr(X21, STATE, ST_PTR_SCRATCH)
        p.mov(X0, X21)
        p.adr(X1, s_http_pfx)
        p.bl("strcpy_end")
        p.mov(X1, X19)
        p.bl("strcpy_end")
        p.ldr(X0, STATE, ST_PTR_URL)
        p.mov(X1, X21)
        p.bl("strcpy_end")
        p.ldr(X20, STATE, ST_PTR_URL)
        p.add_imm(X20, X20, 7)
        p.b(".parse_host")

        p.label(".save_url")
        p.ldr(X0, STATE, ST_PTR_URL)
        p.cmp(X0, X19)
        p.beq(".parse_host")
        p.mov(X1, X19)
        p.bl("strcpy_end")
        # Recalculate X20 inside BUF_URL so aliasing is never an issue
        p.ldr(X0, STATE, ST_URL_SCHEME)
        p.ldr(X20, STATE, ST_PTR_URL)
        p.cmp_imm(X0, 1)
        p.bne(".off7")
        p.add_imm(X20, X20, 8)
        p.b(".parse_host")
        p.label(".off7")
        p.add_imm(X20, X20, 7)

        # Parse host up to ':', '/', '?', '#', or NUL/whitespace
        p.label(".parse_host")
        p.ldr(X21, STATE, ST_PTR_HOST)
        p.mov_imm(X22, 0)
        p.label(".hloop")
        p.ldrb(W0, X20, 0)
        p.cbz(W0, ".hend")
        p.cmp_imm(W0, ord(":"))
        p.beq(".hend")
        p.cmp_imm(W0, ord("/"))
        p.beq(".hend")
        p.cmp_imm(W0, ord("?"))
        p.beq(".hend")
        p.cmp_imm(W0, ord("#"))
        p.beq(".hend")
        p.cmp_imm(W0, ord(" "))
        p.bls(".hend")
        p.cmp_imm(X22, 1000)
        p.bhs(".err")
        p.strb_post(W0, X21, 1)
        p.add_imm(X20, X20, 1)
        p.add_imm(X22, X22, 1)
        p.b(".hloop")
        p.label(".hend")
        p.cbz(X22, ".err")
        p.strb(WZR, X21, 0)

        # Optional :port
        p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord(":"))
        p.bne(".parse_path")
        p.add_imm(X20, X20, 1)
        p.mov(X0, X20)
        p.mov_imm(X1, 0)
        p.bl("atoi_u64")
        p.cbz(X1, ".err")
        p.str(X0, STATE, ST_URL_PORT)
        p.add(X20, X20, X1)

        # Parse path + query (stop at '#' or NUL or whitespace)
        p.label(".parse_path")
        p.ldr(X21, STATE, ST_PTR_PATH)
        p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord("/"))
        p.beq(".copy_path")
        # Prepend '/' if empty or starts with '?'
        p.mov_imm(W1, ord("/"))
        p.strb_post(W1, X21, 1)
        p.cmp_imm(W0, ord("?"))
        p.bne(".term_path")

        p.label(".copy_path")
        p.mov_imm(X22, 0)
        p.label(".ploop")
        p.ldrb(W0, X20, 0)
        p.cbz(W0, ".term_path")
        p.cmp_imm(W0, ord("#"))
        p.beq(".term_path")
        p.cmp_imm(W0, ord("\r"))
        p.beq(".term_path")
        p.cmp_imm(W0, ord("\n"))
        p.beq(".term_path")
        p.cmp_imm(X22, 3900)
        p.bhs(".term_path")
        p.strb_post(W0, X21, 1)
        p.add_imm(X20, X20, 1)
        p.add_imm(X22, X22, 1)
        p.b(".ploop")
        p.label(".term_path")
        p.strb(WZR, X21, 0)
        p.mov_imm(X0, 0)
        p.b(".done")

        p.label(".err")
        p.mov_imm(X0, -1)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22])

    # ------------------------------------------------------------------
    # resolve_url(href=X0, out=X1) -> X0: out
    # Resolves relative/protocol-relative/root-relative href against current URL.
    # ------------------------------------------------------------------
    with p.func("resolve_url"):
        p.prologue([X19, X20, X21, X22])
        p.mov(X19, X0)                 # href
        p.mov(X20, X1)                 # out start
        p.mov(X21, X1)                 # out cursor

        # Skip leading spaces
        p.label(".skip_sp")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" "))
        p.bne(".check_abs")
        p.add_imm(X19, X19, 1)
        p.b(".skip_sp")

        # 1. Absolute http:// or https:// or file://
        p.label(".check_abs")
        p.mov(X0, X19)
        p.adr(X1, s_http_pfx)
        p.mov_imm(X2, 7)
        p.bl("strncasecmp")
        p.cbz(X0, ".copy_raw")

        p.mov(X0, X19)
        p.adr(X1, s_https_pfx)
        p.mov_imm(X2, 8)
        p.bl("strncasecmp")
        p.cbz(X0, ".copy_raw")

        p.mov(X0, X19)
        p.adr(X1, s_file_pfx)
        p.mov_imm(X2, 7)
        p.bl("strncasecmp")
        p.cbz(X0, ".copy_raw")

        # 2. Protocol-relative "//host/..."
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("/"))
        p.bne(".check_hash")
        p.ldrb(W1, X19, 1)
        p.cmp_imm(W1, ord("/"))
        p.bne(".root_rel")
        # Emit "https:" or "http:" then href
        p.ldr(X2, STATE, ST_URL_SCHEME)
        p.cmp_imm(X2, 1)
        p.bne(".pr_http")
        p.adr(X1, s_https_pfx)
        p.mov_imm(X22, 6)              # "https:"
        p.b(".pr_emit")
        p.label(".pr_http")
        p.adr(X1, s_http_pfx)
        p.mov_imm(X22, 5)              # "http:"
        p.label(".pr_emit")
        p.mov(X0, X21)
        p.mov(X2, X22)
        p.bl("memcpy")
        p.add(X21, X21, X22)
        p.mov(X0, X21)
        p.mov(X1, X19)
        p.bl("strcpy_end")
        p.b(".done")

        # 3. Fragment-only "#..." -> keep current URL
        p.label(".check_hash")
        p.cmp_imm(W0, ord("#"))
        p.bne(".check_query")
        p.mov(X0, X21)
        p.ldr(X1, STATE, ST_PTR_URL)
        p.bl("strcpy_end")
        p.b(".done")

        # Helper to emit origin "<scheme>://<host>[:nondefault_port]" into X21
        p.label(".root_rel")
        p.mov_imm(X22, 1)              # mode 1 = root-relative
        p.b(".emit_origin")

        p.label(".check_query")
        p.cmp_imm(W0, ord("?"))
        p.bne(".dir_rel")
        p.mov_imm(X22, 2)              # mode 2 = query-relative
        p.b(".emit_origin")

        p.label(".dir_rel")
        p.mov_imm(X22, 3)              # mode 3 = directory-relative

        p.label(".emit_origin")
        p.ldr(X0, STATE, ST_URL_SCHEME)
        p.cmp_imm(X0, 1)
        p.bne(".orig_http")
        p.adr(X1, s_https_pfx)
        p.b(".orig_pfx")
        p.label(".orig_http")
        p.adr(X1, s_http_pfx)
        p.label(".orig_pfx")
        p.mov(X0, X21)
        p.bl("strcpy_end")
        p.mov(X21, X0)

        p.mov(X0, X21)
        p.ldr(X1, STATE, ST_PTR_HOST)
        p.bl("strcpy_end")
        p.mov(X21, X0)

        # Append :port if non-default
        p.ldr(X0, STATE, ST_URL_SCHEME)
        p.ldr(X1, STATE, ST_URL_PORT)
        p.cmp_imm(X0, 1)
        p.beq(".chk443")
        p.cmp_imm(X1, 80)
        p.beq(".orig_done")
        p.b(".emit_port")
        p.label(".chk443")
        p.cmp_imm(X1, 443)
        p.beq(".orig_done")
        p.label(".emit_port")
        p.mov_imm(W2, ord(":"))
        p.strb_post(W2, X21, 1)
        p.mov(X0, X21)
        # X1 = port
        p.bl("itoa_u64")
        p.add(X21, X21, X0)

        p.label(".orig_done")
        p.cmp_imm(X22, 1)
        p.beq(".append_href")

        p.cmp_imm(X22, 2)
        p.bne(".do_dir")
        # Mode 2: copy current path up to '?' then append href
        p.ldr(X1, STATE, ST_PTR_PATH)
        p.label(".qpath_loop")
        p.ldrb_post(W2, X1, 1)
        p.cbz(W2, ".append_href")
        p.cmp_imm(W2, ord("?"))
        p.beq(".append_href")
        p.strb_post(W2, X21, 1)
        p.b(".qpath_loop")

        p.label(".do_dir")
        # Mode 3: copy current path up to and including last '/' (before any '?')
        p.ldr(X1, STATE, ST_PTR_PATH)
        p.mov(X2, X1)                  # last slash ptr
        p.mov(X3, X1)
        p.label(".find_sl")
        p.ldrb(W4, X3, 0)
        p.cbz(W4, ".found_sl")
        p.cmp_imm(W4, ord("?"))
        p.beq(".found_sl")
        p.cmp_imm(W4, ord("/"))
        p.bne(".fsl_next")
        p.mov(X2, X3)
        p.label(".fsl_next")
        p.add_imm(X3, X3, 1)
        p.b(".find_sl")
        p.label(".found_sl")
        # Copy from X1..X2 inclusive
        p.sub(X22, X2, X1)
        p.add_imm(X22, X22, 1)
        p.mov(X0, X21)
        # X1 already src
        p.mov(X2, X22)
        p.bl("memcpy")
        p.add(X21, X21, X22)

        p.label(".append_href")
        p.mov(X0, X21)
        p.mov(X1, X19)
        p.bl("strcpy_end")
        p.b(".done")

        p.label(".copy_raw")
        p.mov(X0, X21)
        p.mov(X1, X19)
        p.bl("strcpy_end")

        p.label(".done")
        # Strip trailing \r or \n
        p.mov(X0, X20)
        p.epilogue([X19, X20, X21, X22])

    # ------------------------------------------------------------------
    # tcp_connect(ip=W0, port=W1) -> X0: fd >= 0 or <0
    # ------------------------------------------------------------------
    with p.func("tcp_connect"):
        p.prologue([X19, X20, X21], stack_bytes=48)
        p.mov(W19, W0)                 # ip (net byte order)
        p.mov(W20, W1)                 # port (host byte order)

        p.mov_imm(X0, AF_INET)
        p.mov_imm(X1, SOCK_STREAM)
        p.mov_imm(X2, 0)
        p.syscall(SYS_socket)
        p.cmp_imm(X0, 0)
        p.blt(".done")
        p.mov(X21, X0)                 # fd

        # Set 8-second send & receive timeouts
        p.mov_imm(X0, 8)
        p.str(X0, SP, 0)
        p.str(XZR, SP, 8)
        p.mov(X0, X21)
        p.mov_imm(X1, SOL_SOCKET)
        p.mov_imm(X2, SO_RCVTIMEO)
        p.mov(X3, SP)
        p.mov_imm(X4, 16)
        p.syscall(SYS_setsockopt)

        p.mov(X0, X21)
        p.mov_imm(X1, SOL_SOCKET)
        p.mov_imm(X2, SO_SNDTIMEO)
        p.mov(X3, SP)
        p.mov_imm(X4, 16)
        p.syscall(SYS_setsockopt)

        # sockaddr_in at [SP, #16..31]
        p.mov_imm(W0, AF_INET)
        p.strh(W0, SP, 16)
        p.rev16(W1, W20)               # htons(port)
        p.strh(W1, SP, 18)
        p.str(W19, SP, 20)
        p.str(XZR, SP, 24)

        p.mov(X0, X21)
        p.add_imm(X1, SP, 16)
        p.mov_imm(X2, 16)
        p.syscall(SYS_connect)
        p.cmp_imm(X0, 0)
        p.bge(".ok")

        p.mov(X0, X21)
        p.syscall(SYS_close)
        p.mov_imm(X0, -1)
        p.b(".done")

        p.label(".ok")
        p.mov(X0, X21)
        p.label(".done")
        p.epilogue([X19, X20, X21], stack_bytes=48)

    # ------------------------------------------------------------------
    # net_send_all(buf=X0, len=X1) -> X0: bytes or <0
    # ------------------------------------------------------------------
    with p.func("net_send_all"):
        p.prologue([X19, X20])
        p.mov(X19, X0)
        p.mov(X20, X1)
        p.ldr(X2, STATE, ST_NET_IS_TLS)
        p.cbnz(X2, ".do_tls")
        p.ldr(X0, STATE, ST_NET_FD)
        p.mov(X1, X19)
        p.mov(X2, X20)
        p.bl("write_all")
        p.b(".done")
        p.label(".do_tls")
        p.mov(X0, X19)
        p.mov(X1, X20)
        p.bl("tls_send")
        p.label(".done")
        p.epilogue([X19, X20])

    # ------------------------------------------------------------------
    # net_recv_some(buf=X0, max_len=X1) -> X0: >0 bytes, 0=EOF, <0=err
    # ------------------------------------------------------------------
    with p.func("net_recv_some"):
        p.prologue([X19, X20])
        p.mov(X19, X0)
        p.mov(X20, X1)
        p.ldr(X2, STATE, ST_NET_IS_TLS)
        p.cbnz(X2, ".do_tls")
        p.label(".rloop")
        p.ldr(X0, STATE, ST_NET_FD)
        p.mov(X1, X19)
        p.mov(X2, X20)
        p.syscall(SYS_read)
        p.cmp_imm(X0, -4)              # EINTR
        p.beq(".rloop")
        p.b(".done")
        p.label(".do_tls")
        p.mov(X0, X19)
        p.mov(X1, X20)
        p.bl("tls_recv")
        p.label(".done")
        p.epilogue([X19, X20])

    # ------------------------------------------------------------------
    # dechunk_body(src=X0, src_len=X1, dst=X2, dst_cap=X3) -> X0: decoded len
    # Decodes HTTP/1.1 Transfer-Encoding: chunked.
    # ------------------------------------------------------------------
    with p.func("dechunk_body"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        p.mov(X19, X0)                 # cur src
        p.add(X20, X0, X1)             # src end
        p.mov(X21, X2)                 # dst start
        p.mov(X22, X2)                 # dst cur
        p.add(X23, X2, X3)             # dst end

        p.label(".chunk_loop")
        p.cmp(X19, X20)
        p.bhs(".done")
        # Skip any stray \r or \n or spaces before chunk size
        p.label(".skip_lead")
        p.cmp(X19, X20)
        p.bhs(".done")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord("\r"))
        p.beq(".sl_adv")
        p.cmp_imm(W0, ord("\n"))
        p.beq(".sl_adv")
        p.cmp_imm(W0, ord(" "))
        p.bne(".parse_sz")
        p.label(".sl_adv")
        p.add_imm(X19, X19, 1)
        p.b(".skip_lead")

        p.label(".parse_sz")
        p.mov(X0, X19)
        p.sub(X1, X20, X19)
        p.bl("parse_hex_u64")          # X0 = chunk_size, X1 = digits
        p.cbz(X1, ".done")
        p.mov(X24, X0)                 # X24 = chunk_size
        p.add(X19, X19, X1)

        # Skip until \n (past any ;chunk-ext and \r)
        p.label(".skip_nl")
        p.cmp(X19, X20)
        p.bhs(".done")
        p.ldrb_post(W0, X19, 1)
        p.cmp_imm(W0, ord("\n"))
        p.bne(".skip_nl")

        p.cbz(X24, ".done")            # 0-length final chunk!

        # Clamp X24 to available src & dst space
        p.sub(X1, X20, X19)
        p.cmp(X24, X1)
        p.csel(X24, X24, X1, "lo")
        p.sub(X1, X23, X22)
        p.cmp(X24, X1)
        p.csel(X24, X24, X1, "lo")

        p.mov(X0, X22)
        p.mov(X1, X19)
        p.mov(X2, X24)
        p.bl("memcpy")
        p.add(X22, X22, X24)
        p.add(X19, X19, X24)
        p.b(".chunk_loop")

        p.label(".done")
        p.strb(WZR, X22, 0)
        p.sub(X0, X22, X21)
        p.epilogue([X19, X20, X21, X22, X23, X24])

    # ------------------------------------------------------------------
    # find_crlfcrlf(buf=X0, len=X1) -> X0: offset of body start (after \r\n\r\n), or -1
    # ------------------------------------------------------------------
    with p.func("find_crlfcrlf"):
        p.cmp_imm(X1, 4)
        p.blo(".not_found")
        p.mov_imm(X2, 0)
        p.sub_imm(X3, X1, 3)
        p.label(".loop")
        p.cmp(X2, X3)
        p.bhs(".not_found")
        p.ldrb_reg(W4, X0, X2)
        p.cmp_imm(W4, 13)
        p.bne(".next")
        p.add_imm(X5, X2, 1)
        p.ldrb_reg(W4, X0, X5)
        p.cmp_imm(W4, 10)
        p.bne(".next")
        p.add_imm(X5, X2, 2)
        p.ldrb_reg(W4, X0, X5)
        p.cmp_imm(W4, 13)
        p.bne(".next")
        p.add_imm(X5, X2, 3)
        p.ldrb_reg(W4, X0, X5)
        p.cmp_imm(W4, 10)
        p.bne(".next")
        p.add_imm(X0, X2, 4)
        p.ret()
        p.label(".next")
        p.add_imm(X2, X2, 1)
        p.b(".loop")
        p.label(".not_found")
        p.mov_imm(X0, -1)
        p.ret()

    # ------------------------------------------------------------------
    # http_fetch(url=X0) -> X0: HTTP status code (e.g. 200) or <0 on error
    # Follows up to 8 redirects, decodes chunked encoding, supports file://, http://, https://.
    # ------------------------------------------------------------------
    with p.func("http_fetch"):
        p.prologue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=64)
        p.mov(X19, X0)                 # initial url

        p.bl("clock_ms")
        p.str(X0, SP, 0)               # [SP, #0] = fetch_start_ms

        p.str(XZR, STATE, ST_REDIRECT_CNT)
        p.str(XZR, STATE, ST_HTTP_STATUS)
        p.str(XZR, STATE, ST_HTTP_BODY_LEN)
        p.str(XZR, STATE, ST_HTTP_WIRE_LEN)
        p.str(XZR, STATE, ST_HTTP_GZIP)
        p.str(XZR, STATE, ST_IS_HTTPS)

        # Copy initial URL to BUF_URL (if different)
        p.ldr(X0, STATE, ST_PTR_URL)
        p.cmp(X0, X19)
        p.beq(".fetch_loop")
        p.mov(X1, X19)
        p.bl("strcpy_end")

        p.label(".fetch_loop")
        p.ldr(X0, STATE, ST_PTR_URL)
        p.bl("parse_url")
        p.cmp_imm(X0, 0)
        p.blt(".err_parse")

        # Handle file:// directly
        p.ldr(X0, STATE, ST_URL_SCHEME)
        p.cmp_imm(X0, 2)
        p.bne(".net_fetch")

        p.mov_imm(X0, AT_FDCWD)
        p.ldr(X1, STATE, ST_PTR_PATH)
        p.mov_imm(X2, O_RDONLY)
        p.mov_imm(X3, 0)
        p.syscall(SYS_openat)
        p.cmp_imm(X0, 0)
        p.blt(".err_file")
        p.mov(X20, X0)                 # file fd
        p.ldr(X21, STATE, ST_PTR_HTTP_BODY)
        p.mov_imm(X22, 0)
        p.mov_imm(X23, CAP_HTTP_BODY)
        p.label(".floop")
        p.sub(X2, X23, X22)
        p.cbz(X2, ".fdone")
        p.mov(X0, X20)
        p.add(X1, X21, X22)
        p.syscall(SYS_read)
        p.cmp_imm(X0, 0)
        p.ble(".fdone")
        p.add(X22, X22, X0)
        p.b(".floop")
        p.label(".fdone")
        p.mov(X0, X20)
        p.syscall(SYS_close)
        p.strb_reg(WZR, X21, X22)
        p.str(X21, STATE, ST_HTTP_BODY_PTR)
        p.str(X22, STATE, ST_HTTP_BODY_LEN)
        p.mov_imm(X0, 200)
        p.str(X0, STATE, ST_HTTP_STATUS)
        p.str(XZR, STATE, ST_CONTENT_TYPE)
        p.b(".finish_ok")

        # Network fetch (http:// or https://)
        p.label(".net_fetch")
        p.ldr(X0, STATE, ST_URL_SCHEME)
        p.str(X0, STATE, ST_IS_HTTPS)

        # Resolve DNS
        p.ldr(X0, STATE, ST_PTR_HOST)
        p.bl("dns_resolve")
        p.cbz(X0, ".err_dns")
        p.str(X0, STATE, ST_URL_IP)

        # TCP connect
        p.ldr(X1, STATE, ST_URL_PORT)
        p.bl("tcp_connect")
        p.cmp_imm(X0, 0)
        p.blt(".err_conn")
        p.str(X0, STATE, ST_NET_FD)
        p.str(XZR, STATE, ST_NET_IS_TLS)

        # If HTTPS, run pure AArch64 machine-code TLS 1.3 handshake!
        p.ldr(X1, STATE, ST_URL_SCHEME)
        p.cmp_imm(X1, 1)
        p.bne(".build_req")
        p.ldr(X0, STATE, ST_NET_FD)
        p.ldr(X1, STATE, ST_PTR_HOST)
        p.bl("tls_handshake")
        p.cmp_imm(X0, 0)
        p.blt(".err_tls")
        p.mov_imm(X0, 1)
        p.str(X0, STATE, ST_NET_IS_TLS)

        # Build HTTP/1.1 GET or POST request in BUF_SCRATCH
        p.label(".build_req")
        p.ldr(X20, STATE, ST_PTR_SCRATCH)
        p.mov(X0, X20)
        p.ldr(X2, STATE, ST_POST_LEN)
        p.adr(X1, s_get); p.adr(X3, s_post)
        p.cmp_imm(X2, 0); p.csel(X1, X3, X1, "ne")
        p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_PATH)
        p.bl("strcpy_end")
        p.adr(X1, s_http11)
        p.bl("strcpy_end")
        p.ldr(X1, STATE, ST_PTR_HOST)
        p.bl("strcpy_end")
        p.mov(X21, X0)

        # Append :port to Host header if non-default
        p.ldr(X0, STATE, ST_URL_SCHEME)
        p.ldr(X1, STATE, ST_URL_PORT)
        p.cmp_imm(X0, 1)
        p.beq(".rchk443")
        p.cmp_imm(X1, 80)
        p.beq(".req_tail")
        p.b(".req_port")
        p.label(".rchk443")
        p.cmp_imm(X1, 443)
        p.beq(".req_tail")
        p.label(".req_port")
        p.mov_imm(W2, ord(":"))
        p.strb_post(W2, X21, 1)
        p.mov(X0, X21)
        p.bl("itoa_u64")
        p.add(X21, X21, X0)

        p.label(".req_tail")
        p.mov(X0, X21)
        p.adr(X1, s_req_mid)
        p.bl("strcpy_end")
        p.mov(X21, X0)
        p.ldr(X23, STATE, ST_POST_LEN)
        p.cbz(X23, ".req_get_end")
        # Append POST Content-Type + Content-Length + \r\n\r\n + body, then consume ST_POST_LEN!
        p.mov(X0, X21); p.adr(X1, s_post_hdr); p.bl("strcpy_end"); p.mov(X21, X0)
        p.mov(X1, X23); p.bl("itoa_u64"); p.add(X21, X21, X0)
        p.mov(X0, X21); p.adr(X1, s_crlf2); p.bl("strcpy_end"); p.mov(X21, X0)
        p.ldr(X1, STATE, ST_POST_PTR); p.mov(X2, X23); p.bl("memcpy")
        p.add(X21, X21, X23)
        p.str(XZR, STATE, ST_POST_LEN)
        p.b(".req_send")

        p.label(".req_get_end")
        p.mov(X0, X21); p.adr(X1, s_crlf); p.bl("strcpy_end"); p.mov(X21, X0)

        p.label(".req_send")
        p.sub(X22, X21, X20)           # X22 = total request length

        # Send HTTP request
        p.mov(X0, X20)
        p.mov(X1, X22)
        p.bl("net_send_all")
        p.cmp_imm(X0, 0)
        p.blt(".err_io")

        # Receive response into BUF_HTTP_RAW
        p.ldr(X20, STATE, ST_PTR_HTTP_RAW)
        p.mov_imm(X21, 0)              # total received
        p.mov_imm(X22, CAP_HTTP_RAW)
        p.mov_imm(X23, -1)             # body_start (-1 until headers complete)
        p.mov_imm(X24, -1)             # expected total bytes (-1 if unknown)

        p.label(".recv_loop")
        p.sub(X1, X22, X21)
        p.cbz(X1, ".recv_done")
        # Read up to min(remaining, 16384)
        p.mov_imm(X2, 16384)
        p.cmp(X1, X2)
        p.csel(X1, X1, X2, "lo")
        p.add(X0, X20, X21)
        p.bl("net_recv_some")
        p.cmp_imm(X0, 0)
        p.ble(".recv_done")
        p.add(X21, X21, X0)

        # If we don't know body_start yet, check for \r\n\r\n
        p.cmp_imm(X23, 0)
        p.bge(".check_clen")
        p.mov(X0, X20)
        p.mov(X1, X21)
        p.bl("find_crlfcrlf")
        p.cmp_imm(X0, 0)
        p.blt(".recv_loop")
        p.mov(X23, X0)                 # X23 = header_end / body_start
        # Quick scan headers for Content-Length to avoid waiting on keep-alive
        p.mov(X25, X20)
        p.add(X26, X20, X23)
        p.label(".qcl_loop")
        p.cmp(X25, X26)
        p.bhs(".check_clen")
        p.mov(X0, X25)
        p.adr(X1, s_clen_hdr)
        p.mov_imm(X2, 15)
        p.bl("memcasecmp")
        p.cbnz(X0, ".qcl_next")
        p.add_imm(X25, X25, 15)
        p.label(".qcl_sp")
        p.ldrb(W0, X25, 0)
        p.cmp_imm(W0, ord(" "))
        p.bne(".qcl_num")
        p.add_imm(X25, X25, 1)
        p.b(".qcl_sp")
        p.label(".qcl_num")
        p.mov(X0, X25)
        p.mov_imm(X1, 0)
        p.bl("atoi_u64")
        p.cbz(X1, ".check_clen")
        p.add(X24, X23, X0)            # total expected bytes = body_start + content_length
        p.b(".check_clen")
        p.label(".qcl_next")
        p.cmp(X25, X26)
        p.bhs(".check_clen")
        p.ldrb_post(W0, X25, 1)
        p.cmp_imm(W0, ord("\n"))
        p.bne(".qcl_next")
        p.b(".qcl_loop")

        p.label(".check_clen")
        p.cmp_imm(X24, 0)
        p.blt(".recv_loop")
        p.cmp(X21, X24)
        p.blo(".recv_loop")

        p.label(".recv_done")
        p.strb_reg(WZR, X20, X21)
        p.str(X21, STATE, ST_HTTP_RAW_LEN)

        # Close TLS & TCP socket cleanly
        p.ldr(X0, STATE, ST_NET_IS_TLS)
        p.cbz(X0, ".close_sock")
        p.bl("tls_close")
        p.str(XZR, STATE, ST_NET_IS_TLS)
        p.label(".close_sock")
        p.ldr(X0, STATE, ST_NET_FD)
        p.syscall(SYS_close)

        # Must have headers
        p.cmp_imm(X23, 0)
        p.blt(".err_proto")

        # Parse HTTP status code from first line: skip past first space
        p.mov(X25, X20)
        p.add(X26, X20, X23)
        p.label(".st_sp")
        p.cmp(X25, X26)
        p.bhs(".err_proto")
        p.ldrb_post(W0, X25, 1)
        p.cmp_imm(W0, ord(" "))
        p.bne(".st_sp")
        p.mov(X0, X25)
        p.mov_imm(X1, 3)
        p.bl("atoi_u64")
        p.str(X0, STATE, ST_HTTP_STATUS)
        p.mov(X27, X0)                 # X27 = status code

        # Skip rest of status line
        p.label(".skip_stline")
        p.cmp(X25, X26)
        p.bhs(".hdrs_done")
        p.ldrb_post(W0, X25, 1)
        p.cmp_imm(W0, ord("\n"))
        p.bne(".skip_stline")

        # Reset per-response header flags
        p.str(XZR, STATE, ST_HTTP_CHUNKED)
        p.str(XZR, STATE, ST_HTTP_GZIP)
        p.mov_imm(X0, -1)
        p.str(X0, STATE, ST_HTTP_CLEN)
        p.str(XZR, STATE, ST_CONTENT_TYPE)
        # Location buffer at BUF_SCRATCH + 4096 (clear first byte)
        p.ldr(X0, STATE, ST_PTR_SCRATCH)
        p.add_imm(X0, X0, 4096)
        p.strb(WZR, X0, 0)

        # Parse all response headers
        p.label(".hdr_loop")
        p.cmp(X25, X26)
        p.bhs(".hdrs_done")
        p.ldrb(W0, X25, 0)
        p.cmp_imm(W0, 13)              # \r -> blank line
        p.beq(".hdrs_done")
        p.cmp_imm(W0, 10)
        p.beq(".hdrs_done")

        # Find end of this header line -> X24
        p.mov(X24, X25)
        p.label(".find_hl_end")
        p.cmp(X24, X26)
        p.bhs(".got_hl_end")
        p.ldrb(W0, X24, 0)
        p.cmp_imm(W0, 10)
        p.beq(".got_hl_end")
        p.add_imm(X24, X24, 1)
        p.b(".find_hl_end")
        p.label(".got_hl_end")

        # Check Content-Length:
        p.mov(X0, X25)
        p.adr(X1, s_clen_hdr)
        p.mov_imm(X2, 15)
        p.bl("memcasecmp")
        p.cbnz(X0, ".chk_te")
        p.add_imm(X0, X25, 15)
        p.label(".cl_ws")
        p.ldrb(W1, X0, 0)
        p.cmp_imm(W1, ord(" "))
        p.bne(".cl_val")
        p.add_imm(X0, X0, 1)
        p.b(".cl_ws")
        p.label(".cl_val")
        p.mov_imm(X1, 0)
        p.bl("atoi_u64")
        p.cbz(X1, ".hdr_next")
        p.str(X0, STATE, ST_HTTP_CLEN)
        p.b(".hdr_next")

        # Check Transfer-Encoding: chunked
        p.label(".chk_te")
        p.mov(X0, X25)
        p.adr(X1, s_te_hdr)
        p.mov_imm(X2, 18)
        p.bl("memcasecmp")
        p.cbnz(X0, ".chk_cenc")
        # Search for "chunked" between X25+18 and X24
        p.add_imm(X19, X25, 18)
        p.label(".te_scan")
        p.add_imm(X1, X19, 7)
        p.cmp(X1, X24)
        p.bhi(".hdr_next")
        p.mov(X0, X19)
        p.adr(X1, s_chunked)
        p.mov_imm(X2, 7)
        p.bl("memcasecmp")
        p.cbnz(X0, ".te_adv")
        p.mov_imm(X0, 1)
        p.str(X0, STATE, ST_HTTP_CHUNKED)
        p.b(".hdr_next")
        p.label(".te_adv")
        p.add_imm(X19, X19, 1)
        p.b(".te_scan")

        # Check Content-Encoding: gzip
        p.label(".chk_cenc")
        p.mov(X0, X25)
        p.adr(X1, s_cenc_hdr)
        p.mov_imm(X2, 17)
        p.bl("memcasecmp")
        p.cbnz(X0, ".chk_loc")
        p.add_imm(X19, X25, 17)
        p.label(".ce_scan")
        p.add_imm(X1, X19, 4)
        p.cmp(X1, X24)
        p.bhi(".hdr_next")
        p.mov(X0, X19)
        p.adr(X1, s_gzip)
        p.mov_imm(X2, 4)
        p.bl("memcasecmp")
        p.cbnz(X0, ".ce_adv")
        p.mov_imm(X0, 1)
        p.str(X0, STATE, ST_HTTP_GZIP)
        p.b(".hdr_next")
        p.label(".ce_adv")
        p.add_imm(X19, X19, 1)
        p.b(".ce_scan")

        # Check Location:
        p.label(".chk_loc")
        p.mov(X0, X25)
        p.adr(X1, s_loc_hdr)
        p.mov_imm(X2, 9)
        p.bl("memcasecmp")
        p.cbnz(X0, ".chk_ct")
        p.add_imm(X19, X25, 9)
        p.label(".loc_ws")
        p.cmp(X19, X24)
        p.bhs(".hdr_next")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" "))
        p.beq(".loc_wsa")
        p.cmp_imm(W0, ord("\t"))
        p.bne(".loc_copy")
        p.label(".loc_wsa")
        p.add_imm(X19, X19, 1)
        p.b(".loc_ws")
        p.label(".loc_copy")
        p.ldr(X22, STATE, ST_PTR_SCRATCH)
        p.add_imm(X22, X22, 4096)
        p.mov_imm(X3, 0)
        p.label(".loc_cloop")
        p.cmp(X19, X24)
        p.bhs(".loc_term")
        p.ldrb_post(W0, X19, 1)
        p.cmp_imm(W0, 13)
        p.beq(".loc_term")
        p.cmp_imm(W0, 10)
        p.beq(".loc_term")
        p.cmp_imm(X3, 2000)
        p.bhs(".loc_term")
        p.strb_post(W0, X22, 1)
        p.add_imm(X3, X3, 1)
        p.b(".loc_cloop")
        p.label(".loc_term")
        p.strb(WZR, X22, 0)
        p.b(".hdr_next")

        # Check Content-Type:
        p.label(".chk_ct")
        p.mov(X0, X25)
        p.adr(X1, s_ctype_hdr)
        p.mov_imm(X2, 13)
        p.bl("memcasecmp")
        p.cbnz(X0, ".hdr_next")
        p.add_imm(X19, X25, 13)
        p.label(".ct_ws")
        p.cmp(X19, X24)
        p.bhs(".hdr_next")
        p.ldrb(W0, X19, 0)
        p.cmp_imm(W0, ord(" "))
        p.bne(".ct_chk")
        p.add_imm(X19, X19, 1)
        p.b(".ct_ws")
        p.label(".ct_chk")
        p.mov(X0, X19)
        p.adr(X1, s_text_plain)
        p.mov_imm(X2, 10)
        p.bl("memcasecmp")
        p.cbnz(X0, ".ct_img")
        p.mov_imm(X0, 1)
        p.str(X0, STATE, ST_CONTENT_TYPE)
        p.b(".hdr_next")
        p.label(".ct_img")
        p.mov(X0, X19)
        p.adr(X1, s_image_pfx)
        p.mov_imm(X2, 6)
        p.bl("memcasecmp")
        p.cbnz(X0, ".hdr_next")
        p.mov_imm(X0, 2)
        p.str(X0, STATE, ST_CONTENT_TYPE)

        p.label(".hdr_next")
        p.add_imm(X25, X24, 1)
        p.b(".hdr_loop")

        p.label(".hdrs_done")
        # Check for redirect (301, 302, 303, 307, 308)
        p.cmp_imm(X27, 301)
        p.beq(".try_redir")
        p.cmp_imm(X27, 302)
        p.beq(".try_redir")
        p.cmp_imm(X27, 303)
        p.beq(".try_redir")
        p.cmp_imm(X27, 307)
        p.beq(".try_redir")
        p.cmp_imm(X27, 308)
        p.bne(".extract_body")

        p.label(".try_redir")
        p.ldr(X0, STATE, ST_REDIRECT_CNT)
        p.cmp_imm(X0, 8)
        p.bhs(".extract_body")
        p.ldr(X1, STATE, ST_PTR_SCRATCH)
        p.add_imm(X1, X1, 4096)        # Location string
        p.ldrb(W2, X1, 0)
        p.cbz(W2, ".extract_body")
        p.add_imm(X0, X0, 1)
        p.str(X0, STATE, ST_REDIRECT_CNT)
        # Resolve Location into BUF_SCRATCH + 8192, then copy into BUF_URL
        p.mov(X0, X1)
        p.ldr(X1, STATE, ST_PTR_SCRATCH)
        p.add_imm(X1, X1, 8192)
        p.bl("resolve_url")
        p.mov(X1, X0)
        p.ldr(X0, STATE, ST_PTR_URL)
        p.bl("strcpy_end")
        p.b(".fetch_loop")

        # Extract body into BUF_HTTP_BODY
        p.label(".extract_body")
        p.add(X0, X20, X23)            # raw body ptr
        p.sub(X1, X21, X23)            # raw body len
        p.ldr(X2, STATE, ST_PTR_HTTP_BODY)

        p.ldr(X3, STATE, ST_HTTP_CHUNKED)
        p.cbz(X3, ".plain_body")
        p.mov_imm(X3, CAP_HTTP_BODY)
        p.bl("dechunk_body")
        p.str(X0, STATE, ST_HTTP_BODY_LEN)
        p.ldr(X2, STATE, ST_PTR_HTTP_BODY)
        p.str(X2, STATE, ST_HTTP_BODY_PTR)
        p.b(".maybe_gunzip")

        p.label(".plain_body")
        # Clamp raw body len to Content-Length if set and smaller
        p.ldr(X3, STATE, ST_HTTP_CLEN)
        p.cmp_imm(X3, 0)
        p.blt(".no_clamp")
        p.cmp(X1, X3)
        p.csel(X1, X3, X1, "hi")
        p.label(".no_clamp")
        p.mov_imm(X4, CAP_HTTP_BODY)
        p.cmp(X1, X4)
        p.csel(X1, X4, X1, "hi")
        p.mov(X22, X1)                 # save final body len
        p.mov(X25, X2)                 # save dst
        # memcpy(dst=X2, src=X0, n=X1)
        p.mov(X3, X0)
        p.mov(X0, X2)
        p.mov(X1, X3)
        p.mov(X2, X22)
        p.bl("memcpy")
        p.strb_reg(WZR, X25, X22)
        p.str(X25, STATE, ST_HTTP_BODY_PTR)
        p.str(X22, STATE, ST_HTTP_BODY_LEN)

        p.label(".maybe_gunzip")
        p.ldr(X1, STATE, ST_HTTP_BODY_LEN)
        p.str(X1, STATE, ST_HTTP_WIRE_LEN)
        if has_gzip:
            p.ldr(X0, STATE, ST_HTTP_GZIP)
            p.cbz(X0, ".finish_ok")
            p.ldr(X0, STATE, ST_PTR_HTTP_BODY)
            p.ldr(X2, STATE, ST_PTR_HTTP_RAW)      # BUF_HTTP_RAW (4 MB) is free as temp inflate dst!
            p.mov_imm(X3, CAP_HTTP_BODY)
            p.bl("gzip_decompress")
            p.cmp_imm(X0, 0)
            p.bge(".gunzip_ok")
            p.str(XZR, STATE, ST_HTTP_GZIP)        # fallback if server lied / corrupt gzip
            p.b(".finish_ok")
            p.label(".gunzip_ok")
            p.mov(X22, X0)                         # inflated len
            p.ldr(X25, STATE, ST_PTR_HTTP_BODY)
            p.mov(X0, X25)
            p.ldr(X1, STATE, ST_PTR_HTTP_RAW)
            p.mov(X2, X22)
            p.bl("memcpy")
            p.strb_reg(WZR, X25, X22)
            p.str(X25, STATE, ST_HTTP_BODY_PTR)
            p.str(X22, STATE, ST_HTTP_BODY_LEN)

        p.label(".finish_ok")
        p.bl("clock_ms")
        p.ldr(X1, SP, 0)
        p.sub(X0, X0, X1)
        p.str(X0, STATE, ST_LOAD_MS)
        p.ldr(X0, STATE, ST_HTTP_STATUS)
        p.b(".ret")

        p.label(".err_parse")
        p.mov_imm(X0, -1)
        p.b(".ret")
        p.label(".err_file")
        p.mov_imm(X0, -2)
        p.b(".ret")
        p.label(".err_dns")
        p.mov_imm(X0, -3)
        p.b(".ret")
        p.label(".err_conn")
        p.mov_imm(X0, -4)
        p.b(".ret")
        p.label(".err_tls")
        p.ldr(X0, STATE, ST_NET_FD)
        p.syscall(SYS_close)
        p.mov_imm(X0, -5)
        p.b(".ret")
        p.label(".err_io")
        p.ldr(X0, STATE, ST_NET_FD)
        p.syscall(SYS_close)
        p.mov_imm(X0, -6)
        p.b(".ret")
        p.label(".err_proto")
        p.mov_imm(X0, -7)

        p.label(".ret")
        p.epilogue([X19, X20, X21, X22, X23, X24, X25, X26, X27], stack_bytes=64)
