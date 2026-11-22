#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define ERR_EXIT(...)                 \
    do                                \
    {                                 \
        fprintf(stderr, __VA_ARGS__); \
        exit(1);                      \
    } while (0)

/* Generic byte-sequence find & replace, meant for patching a hardcoded
 * key/hash blob (e.g. sprd_get_vboot_key()'s stock_vboot_key[32]) inside
 * a compiled binary. Both sequences must be the same length, so the file
 * size never changes and no wrapper/signature header needs to be
 * re-parsed or resized. */

static uint8_t *loadfile(const char *fn, size_t *num)
{
    size_t n = 0;
    uint8_t *buf = NULL;
    FILE *fi = fopen(fn, "rb");
    if (!fi)
        return NULL;
    fseek(fi, 0, SEEK_END);
    n = ftell(fi);
    fseek(fi, 0, SEEK_SET);
    buf = (uint8_t *)malloc(n);
    if (buf && fread(buf, 1, n, fi) != n)
    {
        free(buf);
        buf = NULL;
    }
    fclose(fi);
    if (num)
        *num = n;
    return buf;
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    size_t hlen = strlen(hex);
    if (hlen != out_len * 2)
        return 0;
    for (size_t i = 0; i < out_len; i++)
    {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1)
            return 0;
        out[i] = (uint8_t)v;
    }
    return 1;
}

int main(int argc, char **argv)
{
    if (argc < 5)
        ERR_EXIT("Usage: %s <input.bin> <output.bin> <old_hex> <new_hex> [--force]\n"
                  "  old_hex / new_hex: hex string, same byte length (e.g. 64 hex chars for a 32-byte hash)\n"
                  "  --force: patch even if more than one match is found (default: abort and list offsets)\n",
                  argv[0]);

    const char *in_path = argv[1];
    const char *out_path = argv[2];
    const char *old_hex = argv[3];
    const char *new_hex = argv[4];
    int force = (argc >= 6 && strcmp(argv[5], "--force") == 0);

    size_t hex_len = strlen(old_hex);
    if (hex_len == 0 || hex_len % 2 != 0 || hex_len != strlen(new_hex))
        ERR_EXIT("old_hex and new_hex must be non-empty, even-length, and the same length\n");

    size_t needle_len = hex_len / 2;
    uint8_t *old_bytes = (uint8_t *)malloc(needle_len);
    uint8_t *new_bytes = (uint8_t *)malloc(needle_len);
    if (!hex_to_bytes(old_hex, old_bytes, needle_len) ||
        !hex_to_bytes(new_hex, new_bytes, needle_len))
        ERR_EXIT("Failed to parse hex input\n");

    size_t size = 0;
    uint8_t *mem = loadfile(in_path, &size);
    if (!mem)
        ERR_EXIT("loadfile(\"%s\") failed\n", in_path);
    if (size < needle_len)
        ERR_EXIT("File smaller than the search pattern\n");

    /* Find every occurrence first, so we never patch blind. */
    size_t matches[64];
    int match_count = 0;
    for (size_t i = 0; i + needle_len <= size; i++)
    {
        if (memcmp(&mem[i], old_bytes, needle_len) == 0)
        {
            if (match_count < 64)
                matches[match_count] = i;
            match_count++;
            printf("match at offset 0x%zx\n", i);
        }
    }

    if (match_count == 0)
    {
        printf("No match found -- old_hex not present in \"%s\" as given.\n", in_path);
        free(mem);
        return 1;
    }
    if (match_count > 1 && !force)
    {
        printf("%d matches found -- refusing to patch automatically.\n"
               "Inspect the offsets above by hand, then re-run with --force if they're all legitimate.\n",
               match_count);
        free(mem);
        return 1;
    }

    int to_patch = match_count < 64 ? match_count : 64;
    for (int i = 0; i < to_patch; i++)
    {
        memcpy(&mem[matches[i]], new_bytes, needle_len);
        printf("patched offset 0x%zx\n", matches[i]);
    }

    FILE *out = fopen(out_path, "wb");
    if (!out)
        ERR_EXIT("Failed to create \"%s\"\n", out_path);
    if (fwrite(mem, 1, size, out) != size)
        ERR_EXIT("Failed to write \"%s\"\n", out_path);
    fclose(out);

    printf("Wrote %zu bytes to \"%s\" (%d replacement%s).\n",
           size, out_path, to_patch, to_patch == 1 ? "" : "s");

    free(mem);
    free(old_bytes);
    free(new_bytes);
    return 0;
}
