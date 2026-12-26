"""Linux AArch64 (asm-generic) syscall numbers and constants.

All syscalls execute natively via `mov x8, #SYS_*; svc #0` (0xD4000001).
"""

# File / I/O
SYS_fcntl = 25
SYS_ioctl = 29
SYS_openat = 56
SYS_close = 57
SYS_lseek = 62
SYS_read = 63
SYS_write = 64
SYS_pread64 = 67
SYS_ppoll = 73
SYS_fstat = 80

# Process / time / entropy
SYS_exit = 93
SYS_exit_group = 94
SYS_nanosleep = 101
SYS_clock_gettime = 113
SYS_rt_sigaction = 134
SYS_getrandom = 278

# Sockets (Networking & X11 Unix domain socket)
SYS_socket = 198
SYS_bind = 200
SYS_connect = 203
SYS_sendto = 206
SYS_recvfrom = 207
SYS_setsockopt = 208
SYS_shutdown = 210

# Memory
SYS_brk = 214
SYS_munmap = 215
SYS_mmap = 222
SYS_mprotect = 226

# openat constants
AT_FDCWD = -100
O_RDONLY = 0
O_WRONLY = 1
O_RDWR = 2
O_CREAT = 0o100
O_TRUNC = 0o1000
O_NONBLOCK = 0o4000

# mmap constants
PROT_READ = 1
PROT_WRITE = 2
PROT_EXEC = 4
MAP_PRIVATE = 0x02
MAP_ANONYMOUS = 0x20

# Socket constants
AF_UNIX = 1
AF_INET = 2
SOCK_STREAM = 1
SOCK_DGRAM = 2
SOCK_NONBLOCK = 0o4000
SOL_SOCKET = 1
SO_RCVTIMEO = 20
SO_SNDTIMEO = 21
SHUT_RDWR = 2

# poll constants
POLLIN = 0x0001

# clock_gettime constants
CLOCK_MONOTONIC = 1

# signals
SIGPIPE = 13
SIG_IGN = 1
SA_RESTORER = 0x04000000
