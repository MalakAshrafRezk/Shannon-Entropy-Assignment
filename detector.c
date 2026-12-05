#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_READ ((size_t)1 << 20) /* first 1 MiB of a file */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};
    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0)
            continue;
        double p = (double)freq[i] / (double)len;
        h -= p * log2(p);
    }
    return h < 0.0 ? 0.0 : h; /* avoid -0.0 */
}

/* Entropy of the first 1 MiB of a regular file. Returns 0 on success
 * (empty file gives *out = 0.0), -1 on error / non-regular / symlink. */
static int file_entropy(const char *path, double *out)
{
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW: fails with ELOOP if path is a symlink.
     * O_NONBLOCK: don't hang on FIFOs/devices before we check the type. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(MAX_READ);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < MAX_READ) {
        ssize_t n = read(fd, buf + total, MAX_READ - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    close(fd);

    *out = shannon_entropy(buf, total); /* 0.0 when total == 0 */
    free(buf);
    return 0;
}

int looks_encrypted(const char *path, double threshold)
{
    double h;
    if (file_entropy(path, &h) != 0)
        return -1;
    return h >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    size_t dirlen = strlen(dir);
    struct dirent *ent;

    while (count < max && (ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

        size_t namelen = strlen(ent->d_name);
        int need_slash = (dirlen > 0 && dir[dirlen - 1] != '/');
        char *full = malloc(dirlen + (size_t)need_slash + namelen + 1);
        if (full == NULL)
            break;

        memcpy(full, dir, dirlen);
        if (need_slash)
            full[dirlen] = '/';
        memcpy(full + dirlen + need_slash, ent->d_name, namelen + 1);

        /* lstat so symlinks and subdirectories are skipped */
        struct stat st;
        if (lstat(full, &st) == 0 && S_ISREG(st.st_mode) &&
            looks_encrypted(full, threshold) == 1) {
            flagged[count++] = full;
        } else {
            free(full);
        }
    }

    closedir(d);
    return count;
}

/* ------------------------------------------------------------------ *
 * Bonus: burst detector.
 *
 * Call dir_entropy_burst() repeatedly (e.g. every few seconds) on the
 * same directory. It remembers the last entropy seen for each regular
 * file. A "jump" is a file that was <= low_thresh on an earlier call and
 * is >= high_thresh now. Jump timestamps are kept, and the directory is
 * flagged (returns 1) when at least min_files jumps happened within the
 * last window_sec seconds. Returns 0 if not flagged, -1 on error.
 * State is kept per process (one watched directory at a time).
 * ------------------------------------------------------------------ */

struct seen { char *path; double ent; };

static struct seen *g_seen;
static size_t g_seen_n, g_seen_cap;
static char *g_dir;
static time_t *g_jumps;
static size_t g_jumps_n, g_jumps_cap;

static void burst_reset(void)
{
    for (size_t i = 0; i < g_seen_n; i++)
        free(g_seen[i].path);
    free(g_seen);
    free(g_jumps);
    free(g_dir);
    g_seen = NULL; g_jumps = NULL; g_dir = NULL;
    g_seen_n = g_seen_cap = g_jumps_n = g_jumps_cap = 0;
}

static struct seen *burst_find(const char *path)
{
    for (size_t i = 0; i < g_seen_n; i++)
        if (strcmp(g_seen[i].path, path) == 0)
            return &g_seen[i];
    return NULL;
}

static int burst_remember(const char *path, double ent)
{
    if (g_seen_n == g_seen_cap) {
        size_t cap = g_seen_cap ? g_seen_cap * 2 : 16;
        struct seen *p = realloc(g_seen, cap * sizeof *p);
        if (p == NULL)
            return -1;
        g_seen = p;
        g_seen_cap = cap;
    }
    char *copy = strdup(path);
    if (copy == NULL)
        return -1;
    g_seen[g_seen_n].path = copy;
    g_seen[g_seen_n].ent = ent;
    g_seen_n++;
    return 0;
}

static int burst_add_jump(time_t t)
{
    if (g_jumps_n == g_jumps_cap) {
        size_t cap = g_jumps_cap ? g_jumps_cap * 2 : 16;
        time_t *p = realloc(g_jumps, cap * sizeof *p);
        if (p == NULL)
            return -1;
        g_jumps = p;
        g_jumps_cap = cap;
    }
    g_jumps[g_jumps_n++] = t;
    return 0;
}

int dir_entropy_burst(const char *dir, double low_thresh, double high_thresh,
                      time_t window_sec, size_t min_files)
{
    if (dir == NULL || min_files == 0)
        return -1;

    /* watching a different directory: start fresh */
    if (g_dir == NULL || strcmp(g_dir, dir) != 0) {
        burst_reset();
        g_dir = strdup(dir);
        if (g_dir == NULL)
            return -1;
    }

    DIR *d = opendir(dir);
    if (d == NULL)
        return -1;

    time_t now = time(NULL);
    size_t dirlen = strlen(dir);
    int need_slash = (dirlen > 0 && dir[dirlen - 1] != '/');
    struct dirent *ent;
    int err = 0;

    while (!err && (ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

        size_t namelen = strlen(ent->d_name);
        char *full = malloc(dirlen + (size_t)need_slash + namelen + 1);
        if (full == NULL) { err = 1; break; }
        memcpy(full, dir, dirlen);
        if (need_slash)
            full[dirlen] = '/';
        memcpy(full + dirlen + need_slash, ent->d_name, namelen + 1);

        struct stat st;
        double h;
        if (lstat(full, &st) == 0 && S_ISREG(st.st_mode) &&
            file_entropy(full, &h) == 0) {
            struct seen *s = burst_find(full);
            if (s == NULL) {
                if (burst_remember(full, h) != 0)
                    err = 1;
            } else {
                if (s->ent <= low_thresh && h >= high_thresh &&
                    burst_add_jump(now) != 0)
                    err = 1;
                s->ent = h;
            }
        }
        free(full);
    }
    closedir(d);
    if (err)
        return -1;

    /* drop jumps that fell out of the time window, then count */
    size_t keep = 0;
    for (size_t i = 0; i < g_jumps_n; i++)
        if (now - g_jumps[i] <= window_sec)
            g_jumps[keep++] = g_jumps[i];
    g_jumps_n = keep;

    return g_jumps_n >= min_files ? 1 : 0;
}