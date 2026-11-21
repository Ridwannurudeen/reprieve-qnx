/*
 * evidence_sign - seal an evidence pack with a vehicle's Herd key.
 *
 *   evidence_sign -n <signer> -k <keyfile> <dir> <file>...
 *
 * Writes <dir>/MANIFEST, the line "REPRIEVE-EVIDENCE 1", the line
 * "signer: <signer>", then "<sha256>  <file>" for each file, and
 * <dir>/MANIFEST.sig, the Ed25519 signature over the MANIFEST bytes in hex.
 * The key is the vehicle's own Herd key, so a roster that pins it is all a
 * verifier needs (evidence/verify.py). A Herd key otherwise signs handshake
 * transcripts, which begin "REPRIEVE-HERD 2": a manifest begins differently, so
 * one can never be taken for the other. Neither output file may exist already.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/evp.h>
#include "herd.h"

#define MANIFEST_MAX 8192
#define FILE_NAME_MAX 64

static void usage(void) {
    fprintf(stderr, "usage: evidence_sign -n <signer> -k <keyfile> <dir> <file>...\n");
    exit(2);
}

/* A file directly inside the pack: [A-Za-z0-9._-], not "." or "..". */
static int valid_file_name(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > FILE_NAME_MAX || strcmp(s, ".") == 0 || strcmp(s, "..") == 0) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
              c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int file_sha256(const char *path, char hex[65]) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return -1;
    }
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c != NULL && EVP_DigestInit_ex(c, EVP_sha256(), NULL) == 1;
    unsigned char buf[8192];
    size_t n;
    while (ok && (n = fread(buf, 1, sizeof(buf), f)) > 0) {
        ok = EVP_DigestUpdate(c, buf, n) == 1;
    }
    ok = ok && !ferror(f);
    unsigned char md[32];
    unsigned mdlen = 0;
    ok = ok && EVP_DigestFinal_ex(c, md, &mdlen) == 1 && mdlen == sizeof(md);
    EVP_MD_CTX_free(c);
    fclose(f);
    if (!ok) {
        errno = EIO;
        return -1;
    }
    herd_hex(md, sizeof(md), hex);
    return 0;
}

/* <dir>/<name> into path, or -1 (ENAMETOOLONG) when it does not fit. */
static int pack_path(char path[PATH_MAX], const char *dir, const char *name) {
    int l = snprintf(path, PATH_MAX, "%s/%s", dir, name);
    if (l < 0 || l >= PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

/* Create path, which must not exist, holding exactly n bytes of data. On
 * failure nothing is left at path. */
static int write_new(const char *path, const char *data, size_t n) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd == -1) {
        return -1;
    }
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, data + done, n - done);
        if (w == -1) {
            int saved = errno;
            close(fd);
            unlink(path);
            errno = saved;
            return -1;
        }
        done += (size_t)w;
    }
    if (close(fd) == -1) {
        int saved = errno;
        unlink(path);
        errno = saved;
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *signer = NULL, *keyfile = NULL;
    int opt;
    while ((opt = getopt(argc, argv, "n:k:")) != -1) {
        if (opt == 'n') {
            signer = optarg;
        } else if (opt == 'k') {
            keyfile = optarg;
        } else {
            usage();
        }
    }
    if (signer == NULL || keyfile == NULL || argc - optind < 2 || !herd_valid_name(signer)) {
        usage();
    }
    const char *dir = argv[optind];
    char text[MANIFEST_MAX];
    int n = snprintf(text, sizeof(text), "REPRIEVE-EVIDENCE 1\nsigner: %s\n", signer);
    if (n < 0 || (size_t)n >= sizeof(text)) {
        usage();
    }
    for (int i = optind + 1; i < argc; i++) {
        if (!valid_file_name(argv[i])) {
            fprintf(stderr, "evidence_sign: %s: not a plain file name\n", argv[i]);
            return 2;
        }
        char path[PATH_MAX], hex[65];
        if (pack_path(path, dir, argv[i]) == -1 || file_sha256(path, hex) == -1) {
            fprintf(stderr, "evidence_sign: %s: %s\n", path, strerror(errno));
            return 1;
        }
        int l = snprintf(text + n, sizeof(text) - (size_t)n, "%s  %s\n", hex, argv[i]);
        if (l < 0 || (size_t)l >= sizeof(text) - (size_t)n) {
            fprintf(stderr, "evidence_sign: more files than a manifest holds\n");
            return 2;
        }
        n += l;
    }
    EVP_PKEY *key = herd_load_key(keyfile);
    if (key == NULL) {
        fprintf(stderr, "evidence_sign: %s: %s\n", keyfile, strerror(errno));
        return 1;
    }
    unsigned char sig[64];
    size_t siglen = sizeof(sig);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c != NULL && EVP_DigestSignInit(c, NULL, NULL, NULL, key) == 1 &&
             EVP_DigestSign(c, sig, &siglen, (const unsigned char *)text, (size_t)n) == 1 && siglen == sizeof(sig);
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(key);
    if (!ok) {
        fprintf(stderr, "evidence_sign: signing failed\n");
        return 1;
    }
    char sighex[HERD_SIG_HEX + 2];
    herd_hex(sig, sizeof(sig), sighex);
    strcat(sighex, "\n");
    char path[PATH_MAX], sigpath[PATH_MAX];
    if (pack_path(path, dir, "MANIFEST") == -1 || pack_path(sigpath, dir, "MANIFEST.sig") == -1) {
        fprintf(stderr, "evidence_sign: %s: %s\n", dir, strerror(errno));
        return 1;
    }
    if (write_new(path, text, (size_t)n) == -1) {
        fprintf(stderr, "evidence_sign: %s: %s\n", path, strerror(errno));
        return 1;
    }
    if (write_new(sigpath, sighex, strlen(sighex)) == -1) {
        fprintf(stderr, "evidence_sign: %s: %s\n", sigpath, strerror(errno));
        /* a manifest without its signature is not a sealed pack */
        unlink(path);
        return 1;
    }
    printf("SIGNED %d file(s) in %s as %s\n", argc - optind - 1, dir, signer);
    return 0;
}
