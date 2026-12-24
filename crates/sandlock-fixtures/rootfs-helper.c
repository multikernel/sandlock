/*
 * rootfs-helper — minimal static binary for chroot integration tests.
 *
 * Compiled with: musl-gcc -static -O2 -o rootfs-helper rootfs-helper.c
 *
 * Implements a subset of coreutils commands needed by tests:
 *   echo, cat, ls, pwd, readlink, stat, mkdir, rmdir, true,
 *   sh (minimal: "echo ... > file", "cat file", chaining with && and ;)
 *
 * Also supports legacy syscall variants for testing the chroot dispatcher:
 *   legacy-stat, legacy-lstat, legacy-open, legacy-access, legacy-readlink
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

/* ── echo ───────────────────────────────────────────────────── */
static int cmd_echo(int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        if (i > 0) putchar(' ');
        fputs(argv[i], stdout);
    }
    putchar('\n');
    return 0;
}

/* ── cat ────────────────────────────────────────────────────── */
static int cmd_cat(int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        int fd = open(argv[i], O_RDONLY);
        if (fd < 0) {
            fprintf(stderr, "cat: %s: %s\n", argv[i], strerror(errno));
            return 1;
        }
        char buf[4096];
        ssize_t n;
        while ((n = read(fd, buf, sizeof(buf))) > 0)
            write(STDOUT_FILENO, buf, n);
        close(fd);
    }
    return 0;
}

/* ── ls ─────────────────────────────────────────────────────── */
static int cmd_ls(int argc, char **argv) {
    const char *path = argc > 0 ? argv[0] : ".";
    DIR *d = opendir(path);
    if (!d) {
        fprintf(stderr, "ls: %s: %s\n", path, strerror(errno));
        return 1;
    }
    struct dirent *ent;
    while ((ent = readdir(d)))
        if (ent->d_name[0] != '.' || (ent->d_name[1] && ent->d_name[1] != '.'))
            puts(ent->d_name);
    closedir(d);
    return 0;
}

/* ── pwd ────────────────────────────────────────────────────── */
static int cmd_pwd(void) {
    char buf[4096];
    if (getcwd(buf, sizeof(buf))) {
        puts(buf);
        return 0;
    }
    perror("pwd");
    return 1;
}

/* ── readlink ───────────────────────────────────────────────── */
static int cmd_readlink(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "readlink: missing operand\n"); return 1; }
    char buf[4096];
    ssize_t n = readlink(argv[0], buf, sizeof(buf) - 1);
    if (n < 0) {
        fprintf(stderr, "readlink: %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    buf[n] = '\0';
    puts(buf);
    return 0;
}

/* ── stat ───────────────────────────────────────────────────── */
static int cmd_stat(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "stat: missing operand\n"); return 1; }
    struct stat st;
    if (stat(argv[0], &st) < 0) {
        fprintf(stderr, "stat: %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    printf("size=%ld mode=%o\n", (long)st.st_size, st.st_mode & 07777);
    return 0;
}

/* Open path and print OPEN:<bytes> or FAIL:<errno>. */
static void probe_open(const char *label, const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("%s FAIL:%d\n", label, errno);
        return;
    }
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf));
    printf("%s OPEN:", label);
    if (n > 0)
        fwrite(buf, 1, (size_t)n, stdout);
    printf("\n");
    close(fd);
}

/* probe-bytes VIRTUAL HOSTROOT
 * VIRTUAL is a directory in the chroot view. HOSTROOT is the host path of
 * the chroot root. Opens the UTF-8 and 0xff names under VIRTUAL, then the
 * same files by their host paths under HOSTROOT. The 0xff name cannot be
 * passed on argv, so the helper builds it. */
static int cmd_probe_bytes(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "probe-bytes: need virtual dir and host root\n");
        return 1;
    }
    char path[4096];
    snprintf(path, sizeof(path), "%s/plain", argv[0]);
    probe_open("virtual-plain", path);
    snprintf(path, sizeof(path), "%s/", argv[0]);
    size_t n = strlen(path);
    if (n + 2 >= sizeof(path))
        return 1;
    path[n] = (char)0xff;
    path[n + 1] = '\0';
    probe_open("virtual-hidden", path);

    snprintf(path, sizeof(path), "%s%s/plain", argv[1], argv[0]);
    probe_open("host-plain", path);
    snprintf(path, sizeof(path), "%s%s/", argv[1], argv[0]);
    n = strlen(path);
    if (n + 2 >= sizeof(path))
        return 1;
    path[n] = (char)0xff;
    path[n + 1] = '\0';
    probe_open("host-hidden", path);
    return 0;
}

/* ── fstat-fd: open a file, then fstat the fd (AT_EMPTY_PATH) ── */
static int cmd_fstat_fd(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "fstat-fd: missing operand\n"); return 1; }
    int fd = open(argv[0], O_RDONLY);
    if (fd < 0) {
        printf("ERR open %d\n", errno);
        return 1;
    }
    struct stat st;
    if (fstat(fd, &st) < 0) {
        printf("ERR fstat %d\n", errno);
        close(fd);
        return 1;
    }
    close(fd);
    printf("OK size=%ld ino=%ld\n", (long)st.st_size, (long)st.st_ino);
    return 0;
}

/* ── mkdir ──────────────────────────────────────────────────── */
static int cmd_mkdir(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "mkdir: missing operand\n"); return 1; }
    if (mkdir(argv[0], 0755) < 0) {
        fprintf(stderr, "mkdir: %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    return 0;
}

/* ── rmdir ──────────────────────────────────────────────────── */
static int cmd_rmdir(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "rmdir: missing operand\n"); return 1; }
    if (rmdir(argv[0]) < 0) {
        fprintf(stderr, "rmdir: %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    return 0;
}

/* ── chmod ──────────────────────────────────────────────────── */
/* chmod2 MODE PATH [nofollow]: fchmodat2(2), issued by number (452 on every
   arch) so the test does not depend on the libc wrapper. */
static int cmd_chmod2(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "chmod2: missing operand\n"); return 1; }
    unsigned mode;
    if (sscanf(argv[0], "%o", &mode) != 1) {
        fprintf(stderr, "chmod2: invalid mode '%s'\n", argv[0]);
        return 1;
    }
    int flags = (argc >= 3 && strcmp(argv[2], "nofollow") == 0) ? AT_SYMLINK_NOFOLLOW : 0;
    if (syscall(452, AT_FDCWD, argv[1], mode, flags) < 0) {
        fprintf(stderr, "chmod2: %s: %s\n", argv[1], strerror(errno));
        return 1;
    }
    return 0;
}

static int cmd_chmod(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "chmod: missing operand\n"); return 1; }
    unsigned mode;
    if (sscanf(argv[0], "%o", &mode) != 1) {
        fprintf(stderr, "chmod: invalid mode '%s'\n", argv[0]);
        return 1;
    }
    if (chmod(argv[1], mode) < 0) {
        fprintf(stderr, "chmod: %s: %s\n", argv[1], strerror(errno));
        return 1;
    }
    return 0;
}

/* ── write (non-standard: write content to file) ────────────── */
static int cmd_write(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "write: usage: write <file> <content>\n"); return 1; }
    int fd = open(argv[0], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        fprintf(stderr, "write: %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    for (int i = 1; i < argc; i++) {
        if (i > 1) write(fd, " ", 1);
        write(fd, argv[i], strlen(argv[i]));
    }
    write(fd, "\n", 1);
    close(fd);
    return 0;
}

/* create UMASK MODE FILE DIR: both made with MODE under UMASK (octal). */
static int cmd_create(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "create: usage: create <umask> <mode> <file> <dir>\n"); return 1; }
    mode_t mode = (mode_t)strtoul(argv[1], NULL, 8);
    umask((mode_t)strtoul(argv[0], NULL, 8));
    int fd = open(argv[2], O_WRONLY | O_CREAT, mode);
    if (fd < 0) {
        fprintf(stderr, "create: %s: %s\n", argv[2], strerror(errno));
        return 1;
    }
    close(fd);
    if (mkdir(argv[3], mode) < 0) {
        fprintf(stderr, "create: %s: %s\n", argv[3], strerror(errno));
        return 1;
    }
    return 0;
}

/* ── rm (unlink) ────────────────────────────────────────────── */
static int cmd_rm(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "rm: missing operand\n"); return 1; }
    if (unlink(argv[0]) < 0) {
        fprintf(stderr, "rm: %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    return 0;
}

/* ── mv (rename) ────────────────────────────────────────────── */
static int cmd_mv(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "mv: missing operand\n"); return 1; }
    if (rename(argv[0], argv[1]) < 0) {
        fprintf(stderr, "mv: %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    return 0;
}

/* ── ln -s (symlink) ────────────────────────────────────────── */
static int cmd_ln_s(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "ln: missing operand\n"); return 1; }
    if (symlink(argv[0], argv[1]) < 0) {
        fprintf(stderr, "ln: %s: %s\n", argv[1], strerror(errno));
        return 1;
    }
    return 0;
}

/* ── ln (hard link) ─────────────────────────────────────────── */
/* link(2). On architectures that still carry the legacy syscall this
 * reaches the dispatcher through SYS_link; elsewhere the libc maps it
 * onto linkat(2). Use the "linkat" command to pin the *at form. */
static int cmd_ln(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "ln: missing operand\n"); return 1; }
    if (link(argv[0], argv[1]) < 0) {
        fprintf(stderr, "ln: %s: %s\n", argv[1], strerror(errno));
        return 1;
    }
    return 0;
}

/* ── linkat (hard link via the *at syscall) ─────────────────── */
/* linkat target link [follow]. The optional third word sets
 * AT_SYMLINK_FOLLOW, which is the only way to ask for the inode a
 * symlink points at: link(2) and plain linkat(2) always take the
 * source name itself. */
static int cmd_linkat(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "linkat: missing operand\n"); return 1; }
    int flags = 0;
    if (argc >= 3) {
        if (strcmp(argv[2], "follow") != 0) {
            fprintf(stderr, "linkat: unknown flag: %s\n", argv[2]);
            return 1;
        }
        flags = AT_SYMLINK_FOLLOW;
    }
    if (linkat(AT_FDCWD, argv[0], AT_FDCWD, argv[1], flags) < 0) {
        fprintf(stderr, "linkat: %s: %s\n", argv[1], strerror(errno));
        return 1;
    }
    return 0;
}

/* ── access ─────────────────────────────────────────────────── */
static int cmd_access(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "access: missing operand\n"); return 1; }
    int mode = F_OK;
    if (argc >= 2) {
        mode = 0;
        for (const char *p = argv[1]; *p; p++) {
            if (*p == 'r') mode |= R_OK;
            else if (*p == 'w') mode |= W_OK;
            else if (*p == 'x') mode |= X_OK;
        }
    }
    if (access(argv[0], mode) < 0) {
        fprintf(stderr, "access: %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    printf("OK\n");
    return 0;
}

/* ── getxattr (non-standard: print an extended attribute value) ── */
static int cmd_getxattr(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "getxattr: usage: getxattr <file> <name>\n"); return 1; }
    char buf[4096];
    ssize_t n = getxattr(argv[0], argv[1], buf, sizeof(buf));
    if (n < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    fputs("OK ", stdout);
    fflush(stdout);
    write(STDOUT_FILENO, buf, n);
    putchar('\n');
    return 0;
}

/* ── setxattr (non-standard: set an extended attribute) ──────── */
/* An optional <size> is passed as is instead of the value's length. */
static int cmd_setxattr(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "setxattr: usage: setxattr <file> <name> <value> [size]\n"); return 1; }
    size_t size = argc >= 4 ? (size_t)strtoull(argv[3], NULL, 0) : strlen(argv[2]);
    if (setxattr(argv[0], argv[1], argv[2], size, 0) < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

/* ── setxattr-tail (non-standard: value that runs into a hole) ── */
/*
 * Places <value> at the very end of a page whose next page is unmapped and
 * calls setxattr with <size>. A size larger than the value's length makes
 * the value cross into the hole, so only part of it can be copied: the
 * kernel fails such a call with EFAULT. The page is unmapped rather than
 * PROT_NONE because /proc/<pid>/mem reads through PROT_NONE.
 */
static int cmd_setxattr_tail(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "setxattr-tail: usage: setxattr-tail <file> <name> <value> <size>\n"); return 1; }
    size_t n = strlen(argv[2]);
    size_t size = (size_t)strtoull(argv[3], NULL, 0);
    long pg = sysconf(_SC_PAGESIZE);
    if (n > (size_t)pg) { fprintf(stderr, "setxattr-tail: value too long\n"); return 1; }
    char *map = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED) { perror("setxattr-tail: mmap"); return 1; }
    if (munmap(map + pg, pg) != 0) { perror("setxattr-tail: munmap"); return 1; }
    char *value = map + pg - n;
    memcpy(value, argv[2], n);
    if (setxattr(argv[0], argv[1], value, size, 0) < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

/* ── listxattr (non-standard: print attribute names, NUL -> ',') ─ */
static int cmd_listxattr(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "listxattr: usage: listxattr <file>\n"); return 1; }
    char buf[4096];
    ssize_t n = listxattr(argv[0], buf, sizeof(buf));
    if (n < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    fputs("OK ", stdout);
    for (ssize_t i = 0; i < n; i++)
        putchar(buf[i] ? buf[i] : ',');
    putchar('\n');
    return 0;
}

/* ── legacy syscall wrappers (for testing chroot handler) ──── */

#if defined(SYS_stat) && defined(SYS_lstat) && defined(SYS_open) && \
    defined(SYS_access) && defined(SYS_readlink) && defined(SYS_mkdir) && \
    defined(SYS_rmdir) && defined(SYS_unlink) && defined(SYS_rename) && \
    defined(SYS_symlink) && defined(SYS_chmod)
#define HAVE_LEGACY_PATH_SYSCALLS 1
#endif

#ifdef HAVE_LEGACY_PATH_SYSCALLS
static int cmd_legacy_stat(int argc, char **argv) {
    if (argc < 1) return 1;
    struct stat st;
    long ret = syscall(SYS_stat, argv[0], &st);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK size=%ld mode=%o\n", (long)st.st_size, st.st_mode & 07777);
    return 0;
}

static int cmd_legacy_lstat(int argc, char **argv) {
    if (argc < 1) return 1;
    struct stat st;
    long ret = syscall(SYS_lstat, argv[0], &st);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK size=%ld mode=%o type=%s\n", (long)st.st_size, st.st_mode & 07777,
           S_ISDIR(st.st_mode) ? "dir" : S_ISLNK(st.st_mode) ? "link" : "file");
    return 0;
}

static int cmd_legacy_open(int argc, char **argv) {
    if (argc < 1) return 1;
    int fd = (int)syscall(SYS_open, argv[0], O_RDONLY);
    if (fd < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    printf("OK ");
    if (n > 0) {
        write(STDOUT_FILENO, buf, n);
    }
    return 0;
}

static int cmd_legacy_access(int argc, char **argv) {
    if (argc < 1) return 1;
    long ret = syscall(SYS_access, argv[0], F_OK);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_readlink(int argc, char **argv) {
    if (argc < 1) return 1;
    char buf[4096];
    long n = syscall(SYS_readlink, argv[0], buf, sizeof(buf) - 1);
    if (n < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    buf[n] = '\0';
    printf("OK %s\n", buf);
    return 0;
}

static int cmd_legacy_mkdir(int argc, char **argv) {
    if (argc < 1) return 1;
    long ret = syscall(SYS_mkdir, argv[0], 0755);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_rmdir(int argc, char **argv) {
    if (argc < 1) return 1;
    long ret = syscall(SYS_rmdir, argv[0]);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_unlink(int argc, char **argv) {
    if (argc < 1) return 1;
    long ret = syscall(SYS_unlink, argv[0]);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_rename(int argc, char **argv) {
    if (argc < 2) return 1;
    long ret = syscall(SYS_rename, argv[0], argv[1]);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_symlink(int argc, char **argv) {
    if (argc < 2) return 1;
    long ret = syscall(SYS_symlink, argv[0], argv[1]);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_chmod(int argc, char **argv) {
    if (argc < 2) return 1;
    unsigned mode;
    if (sscanf(argv[0], "%o", &mode) != 1) return 1;
    long ret = syscall(SYS_chmod, argv[1], mode);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}
#else
static int cmd_legacy_stat(int argc, char **argv) {
    if (argc < 1) return 1;
    struct stat st;
    long ret = syscall(SYS_newfstatat, AT_FDCWD, argv[0], &st, 0);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK size=%ld mode=%o\n", (long)st.st_size, st.st_mode & 07777);
    return 0;
}

static int cmd_legacy_lstat(int argc, char **argv) {
    if (argc < 1) return 1;
    struct stat st;
    long ret = syscall(SYS_newfstatat, AT_FDCWD, argv[0], &st, AT_SYMLINK_NOFOLLOW);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK size=%ld mode=%o type=%s\n", (long)st.st_size, st.st_mode & 07777,
           S_ISDIR(st.st_mode) ? "dir" : S_ISLNK(st.st_mode) ? "link" : "file");
    return 0;
}

static int cmd_legacy_open(int argc, char **argv) {
    if (argc < 1) return 1;
    int fd = (int)syscall(SYS_openat, AT_FDCWD, argv[0], O_RDONLY);
    if (fd < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    printf("OK ");
    if (n > 0) {
        write(STDOUT_FILENO, buf, n);
    }
    return 0;
}

static int cmd_legacy_access(int argc, char **argv) {
    if (argc < 1) return 1;
    long ret = syscall(SYS_faccessat, AT_FDCWD, argv[0], F_OK, 0);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_readlink(int argc, char **argv) {
    if (argc < 1) return 1;
    char buf[4096];
    long n = syscall(SYS_readlinkat, AT_FDCWD, argv[0], buf, sizeof(buf) - 1);
    if (n < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    buf[n] = '\0';
    printf("OK %s\n", buf);
    return 0;
}

static int cmd_legacy_mkdir(int argc, char **argv) {
    if (argc < 1) return 1;
    long ret = syscall(SYS_mkdirat, AT_FDCWD, argv[0], 0755);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_rmdir(int argc, char **argv) {
    if (argc < 1) return 1;
    long ret = syscall(SYS_unlinkat, AT_FDCWD, argv[0], AT_REMOVEDIR);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_unlink(int argc, char **argv) {
    if (argc < 1) return 1;
    long ret = syscall(SYS_unlinkat, AT_FDCWD, argv[0], 0);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_rename(int argc, char **argv) {
    if (argc < 2) return 1;
    long ret = syscall(SYS_renameat2, AT_FDCWD, argv[0], AT_FDCWD, argv[1], 0);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_symlink(int argc, char **argv) {
    if (argc < 2) return 1;
    long ret = syscall(SYS_symlinkat, argv[0], AT_FDCWD, argv[1]);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int cmd_legacy_chmod(int argc, char **argv) {
    if (argc < 2) return 1;
    unsigned mode;
    if (sscanf(argv[0], "%o", &mode) != 1) return 1;
    long ret = syscall(SYS_fchmodat, AT_FDCWD, argv[1], mode, 0);
    if (ret < 0) {
        printf("ERR %d\n", errno);
        return 1;
    }
    printf("OK\n");
    return 0;
}
#endif

/* ── spawn-loop (non-standard: fork a background worker, then pause) ──────── */
/*
 * Models a container whose main process spawns a long-lived background worker.
 * The forked child opens <file> once and loops publishing an incrementing
 * counter (single fixed-width 21-byte overwrite, never truncating, so a reader
 * always sees a complete value); the parent blocks forever in pause(). Used by
 * the OCI process-group-collapse test: when the container's main process is
 * killed, the worker must be reaped with the group rather than left running.
 */
static int cmd_spawn_loop(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "spawn-loop: missing file operand\n"); return 1; }
    const char *path = argv[0];
    pid_t pid = fork();
    if (pid < 0) { perror("spawn-loop: fork"); return 1; }
    if (pid == 0) {
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) _exit(1);
        unsigned long i = 0;
        char buf[24];
        struct timespec t = { 0, 20000000 };
        for (;;) {
            i++;
            unsigned long v = i;
            for (int d = 19; d >= 0; d--) { buf[d] = '0' + (v % 10); v /= 10; }
            buf[20] = '\n';
            lseek(fd, 0, SEEK_SET);
            if (write(fd, buf, 21) < 0) _exit(1);
            nanosleep(&t, NULL);
        }
    }
    for (;;) pause();
    return 0;
}

/* ── clock-loop (non-standard: single-process vDSO counter loop) ──────────── */
/*
 * Opens <file> once, then loops forever calling clock_gettime(CLOCK_MONOTONIC)
 * — the canonical vDSO fast path — and publishing an incrementing counter
 * through that kept-open fd (single fixed-width 21-byte overwrite, never
 * truncating, so a reader always sees a complete value), sleeping via nanosleep
 * between writes. Unlike spawn-loop it never forks, so the whole process is a
 * single thread with one open fd: exactly the shape the checkpoint/restore
 * engine supports. Used by the restore test to prove a restored process keeps
 * making vDSO calls (which requires the engine to relocate the vDSO onto the
 * checkpoint-recorded base) and keeps reaching its thread-local storage (which
 * requires the engine to restore the thread pointer); as a static binary its
 * clock_gettime routes through the kernel vDSO just as a dynamic program's would.
 */
/* Thread-local, so the loop below exercises %fs-relative addressing. */
static __thread unsigned long tls_ticks;

static int cmd_clock_loop(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "clock-loop: missing file operand\n"); return 1; }
    int fd = open(argv[0], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { perror("clock-loop: open"); return 1; }
    unsigned long i = 0;
    char buf[24];
    struct timespec t = { 0, 20000000 };
    struct timespec now;
    for (;;) {
        i++;
        /* Read and write thread-local storage every iteration, so the loop
         * faults if a restore did not put the thread pointer back. The x86_64
         * signal frame cannot carry fs_base, so a restore engine that resumes
         * through rt_sigreturn has to set it separately; without that, %fs is
         * whatever the restoring code had. Which libc this is built against
         * decides whether the rest of the loop would notice on its own (glibc
         * reads the stack-protector canary at %fs:0x28 on nearly every call,
         * musl here would not), so touch TLS explicitly rather than depend on
         * the toolchain to expose the bug. */
        tls_ticks++;
        if (tls_ticks != i) _exit(3);
        clock_gettime(CLOCK_MONOTONIC, &now); /* vDSO fast path */
        unsigned long v = i;
        for (int d = 19; d >= 0; d--) { buf[d] = '0' + (v % 10); v /= 10; }
        buf[20] = '\n';
        /* Touch `now` so the vDSO call cannot be optimized away. */
        if (now.tv_sec < 0) buf[0] = '?';
        lseek(fd, 0, SEEK_SET);
        if (write(fd, buf, 21) < 0) _exit(1);
        nanosleep(&t, NULL);
    }
    return 0;
}

/* ── chdir (non-standard: chdir from a READ-ONLY path buffer) ─── */
/*
 * Copies the target path onto a freshly mmap'd page, flips it to PROT_READ,
 * then chdir()s through that read-only pointer. This reproduces how real
 * programs (e.g. busybox `top`'s chdir("/proc")) pass a .rodata string
 * literal: the chroot chdir handler must not assume the child's path buffer
 * is writable, since rewriting it in place would fault. On success prints the
 * resulting cwd so the caller can confirm the directory actually changed.
 */
static int cmd_chdir(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "chdir: missing operand\n"); return 1; }
    size_t n = strlen(argv[0]) + 1;
    long pg = sysconf(_SC_PAGESIZE);
    size_t maplen = ((n + pg - 1) / pg) * pg;
    char *ro = mmap(NULL, maplen, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro == MAP_FAILED) { perror("chdir: mmap"); return 1; }
    memcpy(ro, argv[0], n);
    if (mprotect(ro, maplen, PROT_READ) != 0) { perror("chdir: mprotect"); return 1; }
    if (chdir(ro) != 0) {
        fprintf(stderr, "chdir: %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    char buf[4096];
    if (!getcwd(buf, sizeof(buf))) { perror("chdir: getcwd"); return 1; }
    printf("OK %s\n", buf);
    return 0;
}

/* ── openat2 (the newest open spelling, via raw syscall) ──────── */
/*
 * openat2(2) carries flags, mode and resolve in a struct open_how in user
 * memory instead of in registers, so a supervisor that reads open arguments
 * positionally misreads its third argument as flags when it is really a
 * pointer. Opens <path> read-only and dumps it, so a test can tell which
 * file the path actually resolved to. musl has no wrapper for it.
 */
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
struct helper_open_how {
    unsigned long long flags;
    unsigned long long mode;
    unsigned long long resolve;
};

static int cmd_openat2(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "openat2: missing operand\n"); return 1; }
    /* Second operand, when present, is a RESOLVE_* mask (decimal). */
    struct helper_open_how how = { .flags = O_RDONLY, .mode = 0, .resolve = 0 };
    if (argc >= 2) how.resolve = strtoull(argv[1], NULL, 0);
    long fd = syscall(__NR_openat2, AT_FDCWD, argv[0], &how, sizeof(how));
    if (fd < 0) {
        fprintf(stderr, "openat2: %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    char buf[4096];
    ssize_t n;
    while ((n = read((int)fd, buf, sizeof(buf))) > 0)
        write(STDOUT_FILENO, buf, n);
    close((int)fd);
    return 0;
}

/* ── opath (open with O_PATH and stat through the descriptor) ──── */
static int cmd_opath(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "opath: missing operand\n"); return 1; }
    int fd = open(argv[0], O_PATH | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "opath: %s: errno=%d\n", argv[0], errno);
        return 1;
    }
    struct stat st;
    if (fstat(fd, &st) < 0) {
        fprintf(stderr, "opath: fstat: errno=%d\n", errno);
        return 1;
    }
    printf("%s\n", S_ISDIR(st.st_mode) ? "dir" : S_ISREG(st.st_mode) ? "file" : "other");
    close(fd);
    return 0;
}

/* ── fchdir (change directory through an already-open dirfd) ──── */
/*
 * fchdir() carries no path for the supervisor to inspect, so a supervisor
 * that tracks the cwd itself has to notice this spelling too or its notion
 * goes stale and later relative paths resolve somewhere else. Prints the
 * resulting cwd like `chdir` does.
 */
static int cmd_fchdir(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "fchdir: missing operand\n"); return 1; }
    int fd = open(argv[0], O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        fprintf(stderr, "fchdir: open %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    if (fchdir(fd) != 0) {
        fprintf(stderr, "fchdir: %s: %s\n", argv[0], strerror(errno));
        close(fd);
        return 1;
    }
    close(fd);
    char buf[4096];
    if (!getcwd(buf, sizeof(buf))) { perror("fchdir: getcwd"); return 1; }
    printf("OK %s\n", buf);
    return 0;
}

/* ── chdir-self (chdir into a /proc/self path, confirm it is OUR dir) ─ */
/*
 * chdir(argv[0]) (e.g. "/proc/self"), then getcwd() and check its final
 * component equals our own getpid(). This proves "self" resolved to the CHILD,
 * not the supervisor that services /proc on-behalf: if it mis-resolved, the cwd
 * would render as the supervisor's /proc/<pid> and the basename would not match
 * our pid. Robust to the exec-via-/proc/self/fd/N comm artifact and to pid
 * namespaces (getcwd and getpid share the child's own view). Prints "OK <cwd>"
 * on match, "MISMATCH ..." otherwise (returns 0 either way so the caller can
 * assert on stdout).
 */
static int cmd_chdir_self(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "chdir-self: missing operand\n"); return 1; }
    if (chdir(argv[0]) != 0) {
        fprintf(stderr, "chdir-self: chdir %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    char buf[4096];
    if (!getcwd(buf, sizeof(buf))) { perror("chdir-self: getcwd"); return 1; }
    const char *slash = strrchr(buf, '/');
    const char *base = slash ? slash + 1 : buf;
    char expect[32];
    snprintf(expect, sizeof(expect), "%d", getpid());
    if (strcmp(base, expect) == 0) {
        printf("OK %s\n", buf);
    } else {
        printf("MISMATCH cwd=%s pid=%s\n", buf, expect);
    }
    return 0;
}

/* ── proc-dirfd (non-standard: read /proc/<name> via a proc dirfd) ─ */
/*
 * Opens /proc as a directory, then openat()s <name> RELATIVE to that fd and
 * dumps it. This is the dirfd-relative spelling of a /proc access: the open
 * shims must resolve it to the virtual /proc path (not the real
 * <chroot>/proc) so virtualization/synthesis applies the same as an absolute
 * open. Prints the file contents on success.
 */
static int cmd_proc_dirfd(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "proc-dirfd: missing operand\n"); return 1; }
    int dfd = open("/proc", O_RDONLY | O_DIRECTORY);
    if (dfd < 0) { fprintf(stderr, "proc-dirfd: open /proc: %s\n", strerror(errno)); return 1; }
    int fd = openat(dfd, argv[0], O_RDONLY);
    if (fd < 0) { fprintf(stderr, "proc-dirfd: openat %s: %s\n", argv[0], strerror(errno)); return 1; }
    char buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0) { fprintf(stderr, "proc-dirfd: read: %s\n", strerror(errno)); return 1; }
    write(STDOUT_FILENO, buf, n);
    close(fd);
    close(dfd);
    return 0;
}

/* ── write-fd-link (open a path that resolves to a magic fd link) ─ */
/*
 * Open <path> for writing and write <text> to it. Used to exercise paths that
 * resolve (directly or through symlinks) to a `/proc/self/fd/N` magic link, as
 * container images do with `error.log -> /dev/stderr`. openat2(RESOLVE_IN_ROOT)
 * cannot traverse such a link, so the chroot open handler must recognize the fd
 * reference and hand back a dup of the child's own fd instead of failing.
 */
static int cmd_write_fd_link(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "write-fd-link: need <path> <text>\n"); return 1; }
    int fd = open(argv[0], O_WRONLY | O_APPEND);
    if (fd < 0) {
        fprintf(stderr, "write-fd-link: open %s: %s\n", argv[0], strerror(errno));
        return 1;
    }
    ssize_t n = write(fd, argv[1], strlen(argv[1]));
    if (n < 0) { fprintf(stderr, "write-fd-link: write: %s\n", strerror(errno)); return 1; }
    close(fd);
    fprintf(stdout, "wrote %zd bytes\n", n);
    return 0;
}

/* ── fexecve (exec an image by fd, no path) ─────────────────── */
/*
 * fexecve <path> fd|memfd <args...>: exec <path> through an fd rather than its
 * name, either the file itself or a memfd copy of it, with argv <args...>.
 */
static int cmd_fexecve(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "fexecve: need <path> fd|memfd <args...>\n"); return 1; }
    int fd = open(argv[0], O_RDONLY);
    if (fd < 0) { fprintf(stderr, "fexecve: open %s: %s\n", argv[0], strerror(errno)); return 1; }
    if (strcmp(argv[1], "memfd") == 0) {
        int mfd = syscall(SYS_memfd_create, "fexecve-copy", 0);
        if (mfd < 0) { fprintf(stderr, "fexecve: memfd_create: %s\n", strerror(errno)); return 1; }
        char buf[65536];
        ssize_t n;
        while ((n = read(fd, buf, sizeof(buf))) > 0) {
            if (write(mfd, buf, n) != n) { fprintf(stderr, "fexecve: copy: %s\n", strerror(errno)); return 1; }
        }
        close(fd);
        fd = mfd;
    }
    extern char **environ;
    syscall(SYS_execveat, fd, "", &argv[2], environ, AT_EMPTY_PATH);
    fprintf(stderr, "fexecve: execveat: %s\n", strerror(errno));
    return 1;
}

/* ── unix-send (deliver a payload to a named unix socket) ───── */
/*
 * unix-send stream|dgram <dir> <path> <payload>: chdir(<dir>) so a relative
 * <path> has a cwd to resolve against, then connect+send (stream) or sendto
 * (dgram) <payload>.
 */
static int cmd_unix_send(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "unix-send: need stream|dgram <dir> <path> <payload>\n"); return 1; }
    int dgram = strcmp(argv[0], "dgram") == 0;
    if (chdir(argv[1]) != 0) { fprintf(stderr, "unix-send: chdir %s: %s\n", argv[1], strerror(errno)); return 1; }
    struct sockaddr_un sun = { .sun_family = AF_UNIX };
    strncpy(sun.sun_path, argv[2], sizeof(sun.sun_path) - 1);
    int s = socket(AF_UNIX, dgram ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (s < 0) { fprintf(stderr, "unix-send: socket: %s\n", strerror(errno)); return 1; }
    size_t len = strlen(argv[3]);
    ssize_t n;
    if (dgram) {
        n = sendto(s, argv[3], len, 0, (struct sockaddr *)&sun, sizeof(sun));
    } else {
        if (connect(s, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
            fprintf(stderr, "unix-send: connect %s: %s\n", argv[2], strerror(errno));
            return 1;
        }
        n = send(s, argv[3], len, 0);
    }
    if (n != (ssize_t)len) { fprintf(stderr, "unix-send: send %s: %s\n", argv[2], strerror(errno)); return 1; }
    close(s);
    return 0;
}

/* ── dispatch ───────────────────────────────────────────────── */

static int dispatch(const char *cmd, int argc, char **argv) {
    if (strcmp(cmd, "chdir") == 0)          return cmd_chdir(argc, argv);
    if (strcmp(cmd, "unix-send") == 0)      return cmd_unix_send(argc, argv);
    if (strcmp(cmd, "fchdir") == 0)         return cmd_fchdir(argc, argv);
    if (strcmp(cmd, "openat2") == 0)        return cmd_openat2(argc, argv);
    if (strcmp(cmd, "opath") == 0)          return cmd_opath(argc, argv);
    if (strcmp(cmd, "chdir-self") == 0)     return cmd_chdir_self(argc, argv);
    if (strcmp(cmd, "proc-dirfd") == 0)     return cmd_proc_dirfd(argc, argv);
    if (strcmp(cmd, "write-fd-link") == 0)  return cmd_write_fd_link(argc, argv);
    if (strcmp(cmd, "echo") == 0)           return cmd_echo(argc, argv);
    if (strcmp(cmd, "cat") == 0)            return cmd_cat(argc, argv);
    if (strcmp(cmd, "ls") == 0)             return cmd_ls(argc, argv);
    if (strcmp(cmd, "pwd") == 0)            return cmd_pwd();
    if (strcmp(cmd, "readlink") == 0)       return cmd_readlink(argc, argv);
    if (strcmp(cmd, "stat") == 0)           return cmd_stat(argc, argv);
    if (strcmp(cmd, "mkdir") == 0)          return cmd_mkdir(argc, argv);
    if (strcmp(cmd, "rmdir") == 0)          return cmd_rmdir(argc, argv);
    if (strcmp(cmd, "chmod") == 0)          return cmd_chmod(argc, argv);
    if (strcmp(cmd, "chmod2") == 0)         return cmd_chmod2(argc, argv);
    if (strcmp(cmd, "write") == 0)          return cmd_write(argc, argv);
    if (strcmp(cmd, "create") == 0)         return cmd_create(argc, argv);
    if (strcmp(cmd, "rm") == 0)             return cmd_rm(argc, argv);
    if (strcmp(cmd, "mv") == 0)             return cmd_mv(argc, argv);
    if (strcmp(cmd, "ln") == 0) {
        /* ln -s target link (symlink), ln target link (hard link) */
        if (argc >= 1 && strcmp(argv[0], "-s") == 0)
            return cmd_ln_s(argc - 1, argv + 1);
        return cmd_ln(argc, argv);
    }
    if (strcmp(cmd, "linkat") == 0)         return cmd_linkat(argc, argv);
    if (strcmp(cmd, "access") == 0)         return cmd_access(argc, argv);
    if (strcmp(cmd, "getxattr") == 0)       return cmd_getxattr(argc, argv);
    if (strcmp(cmd, "setxattr") == 0)       return cmd_setxattr(argc, argv);
    if (strcmp(cmd, "setxattr-tail") == 0)  return cmd_setxattr_tail(argc, argv);
    if (strcmp(cmd, "listxattr") == 0)      return cmd_listxattr(argc, argv);
    if (strcmp(cmd, "fstat-fd") == 0)      return cmd_fstat_fd(argc, argv);
    if (strcmp(cmd, "probe-bytes") == 0)    return cmd_probe_bytes(argc, argv);
    if (strcmp(cmd, "spawn-loop") == 0)     return cmd_spawn_loop(argc, argv);
    if (strcmp(cmd, "clock-loop") == 0)     return cmd_clock_loop(argc, argv);
    if (strcmp(cmd, "fexecve") == 0)        return cmd_fexecve(argc, argv);
    if (strcmp(cmd, "true") == 0)           return 0;
    if (strcmp(cmd, "false") == 0)          return 1;

    /* Legacy syscall variants on x86_64; equivalent raw *at ABI elsewhere. */
    if (strcmp(cmd, "legacy-stat") == 0)    return cmd_legacy_stat(argc, argv);
    if (strcmp(cmd, "legacy-lstat") == 0)   return cmd_legacy_lstat(argc, argv);
    if (strcmp(cmd, "legacy-open") == 0)    return cmd_legacy_open(argc, argv);
    if (strcmp(cmd, "legacy-access") == 0)  return cmd_legacy_access(argc, argv);
    if (strcmp(cmd, "legacy-readlink") == 0) return cmd_legacy_readlink(argc, argv);
    if (strcmp(cmd, "legacy-mkdir") == 0)   return cmd_legacy_mkdir(argc, argv);
    if (strcmp(cmd, "legacy-rmdir") == 0)   return cmd_legacy_rmdir(argc, argv);
    if (strcmp(cmd, "legacy-unlink") == 0)  return cmd_legacy_unlink(argc, argv);
    if (strcmp(cmd, "legacy-rename") == 0)  return cmd_legacy_rename(argc, argv);
    if (strcmp(cmd, "legacy-symlink") == 0) return cmd_legacy_symlink(argc, argv);
    if (strcmp(cmd, "legacy-chmod") == 0)   return cmd_legacy_chmod(argc, argv);

    fprintf(stderr, "rootfs-helper: unknown command '%s'\n", cmd);
    return 127;
}

/* ── minimal sh -c ──────────────────────────────────────────── */

/* Tokenize a command string into argv. Handles simple quoting. */
static int tokenize(char *s, char **tokens, int max) {
    int n = 0;
    while (*s && n < max - 1) {
        while (*s == ' ' || *s == '\t') s++;
        if (!*s || *s == '>' || *s == '&' || *s == ';') break;
        if (*s == '"') {
            s++;
            tokens[n++] = s;
            while (*s && *s != '"') s++;
            if (*s) *s++ = '\0';
        } else {
            tokens[n++] = s;
            while (*s && *s != ' ' && *s != '\t' && *s != '>'
                   && *s != '&' && *s != ';') s++;
            if (*s == ' ' || *s == '\t') *s++ = '\0';
        }
    }
    tokens[n] = NULL;
    return n;
}

/* Execute a single simple command, possibly with > redirection. */
static int exec_simple(char *cmdline) {
    /* Trim leading/trailing whitespace */
    while (*cmdline == ' ' || *cmdline == '\t') cmdline++;
    char *end = cmdline + strlen(cmdline) - 1;
    while (end > cmdline && (*end == ' ' || *end == '\t')) *end-- = '\0';
    if (!*cmdline) return 0;

    /* Check for > redirection */
    char *redir = NULL;
    for (char *p = cmdline; *p; p++) {
        if (*p == '>' && (p == cmdline || *(p-1) != '\\')) {
            *p = '\0';
            redir = p + 1;
            while (*redir == ' ') redir++;
            /* Trim trailing space from redirect target */
            char *re = redir + strlen(redir) - 1;
            while (re > redir && (*re == ' ' || *re == '\t')) *re-- = '\0';
            break;
        }
    }

    int saved_stdout = -1;
    if (redir && *redir) {
        int fd = open(redir, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            fprintf(stderr, "sh: cannot open %s: %s\n", redir, strerror(errno));
            return 1;
        }
        saved_stdout = dup(STDOUT_FILENO);
        dup2(fd, STDOUT_FILENO);
        close(fd);
    }

    char *tokens[64];
    int n = tokenize(cmdline, tokens, 64);
    int ret = (n > 0) ? dispatch(tokens[0], n - 1, tokens + 1) : 0;

    if (saved_stdout >= 0) {
        fflush(stdout);
        dup2(saved_stdout, STDOUT_FILENO);
        close(saved_stdout);
    }
    return ret;
}

/* Minimal shell: supports && and ; chaining. */
static int cmd_sh(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[0], "-c") != 0) {
        fprintf(stderr, "sh: only -c supported\n");
        return 1;
    }
    char *script = strdup(argv[1]);
    if (!script) return 1;

    int ret = 0;
    char *rest = script;
    while (rest && *rest) {
        /* Split on && or ; */
        char *and = strstr(rest, "&&");
        char *semi = strchr(rest, ';');
        char *split = NULL;
        int is_and = 0;

        if (and && (!semi || and < semi)) {
            split = and;
            is_and = 1;
        } else if (semi) {
            split = semi;
            is_and = 0;
        }

        char *cmd;
        if (split) {
            *split = '\0';
            cmd = rest;
            rest = split + (is_and ? 2 : 1);
        } else {
            cmd = rest;
            rest = NULL;
        }

        ret = exec_simple(cmd);
        if (is_and && ret != 0) break;
    }

    free(script);
    return ret;
}

/* ── main ───────────────────────────────────────────────────── */
int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: rootfs-helper <command> [args...]\n");
        return 1;
    }

    /* Busybox-style: if invoked as "sh", "echo", etc., use argv[0] */
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    if (strcmp(base, "rootfs-helper") != 0 && strcmp(base, "helper") != 0) {
        if (strcmp(base, "sh") == 0)
            return cmd_sh(argc - 1, argv + 1);
        return dispatch(base, argc - 1, argv + 1);
    }

    /* Normal dispatch: first arg is the command */
    const char *cmd = argv[1];
    if (strcmp(cmd, "sh") == 0)
        return cmd_sh(argc - 2, argv + 2);
    return dispatch(cmd, argc - 2, argv + 2);
}
