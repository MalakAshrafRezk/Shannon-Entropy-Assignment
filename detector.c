#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

int looks_encrypted(const char *path, double threshold)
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

    if (total == 0) {
        free(buf);
        return 0; /* empty file */
    }

    double h = shannon_entropy(buf, total);
    free(buf);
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