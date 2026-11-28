#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#pragma pack(4)

#define AVB_MAGIC_LEN 4
#define AVB_RELEASE_STRING_SIZE 48

// Generic AVB descriptor header, common to EVERY descriptor type
// (property, hash, hashtree, kernel cmdline, chain partition).
typedef struct AvbDescriptor {
    uint64_t tag;
    uint64_t num_bytes_following;
} AvbDescriptor;

#define AVB_DESCRIPTOR_TAG_PROPERTY        0
#define AVB_DESCRIPTOR_TAG_HASHTREE        1
#define AVB_DESCRIPTOR_TAG_HASH            2
#define AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE  3
#define AVB_DESCRIPTOR_TAG_CHAIN_PARTITION 4

typedef struct AvbVBMetaImageHeader {
    uint8_t magic[AVB_MAGIC_LEN];
    uint32_t required_libavb_version_major;
    uint32_t required_libavb_version_minor;
    uint64_t authentication_data_block_size;
    uint64_t auxiliary_data_block_size;
    uint32_t algorithm_type;
    uint64_t hash_offset;
    uint64_t hash_size;
    uint64_t signature_offset;
    uint64_t signature_size;
    uint64_t public_key_offset;
    uint64_t public_key_size;
    uint64_t public_key_metadata_offset;
    uint64_t public_key_metadata_size;
    uint64_t descriptors_offset;
    uint64_t descriptors_size;
    uint64_t rollback_index;
    uint32_t flags;
    uint32_t rollback_index_location;
    uint8_t release_string[AVB_RELEASE_STRING_SIZE];
    uint8_t reserved[80];
} AvbVBMetaImageHeader;

typedef struct AvbChainPartitionDescriptor {
    uint64_t tag;
    uint64_t num_bytes_following;
    uint32_t rollback_index_location;
    uint32_t partition_name_len;
    uint32_t public_key_len;
    uint32_t flags;
    uint8_t reserved[60];
} AvbChainPartitionDescriptor;

uint32_t reverse_uint32(uint32_t x) {
    uint32_t result = 0;

    result |= (x & 0x000000FF) << 24;
    result |= (x & 0x0000FF00) << 8;
    result |= (x & 0x00FF0000) >> 8;
    result |= (x & 0xFF000000) >> 24;
    return result;
}

uint64_t reverse_uint64(uint64_t x) {
    uint64_t result = 0;

    result |= (x & 0x00000000000000FF) << 56;
    result |= (x & 0x000000000000FF00) << 40;
    result |= (x & 0x0000000000FF0000) << 24;
    result |= (x & 0x00000000FF000000) << 8;
    result |= (x & 0x000000FF00000000) >> 8;
    result |= (x & 0x0000FF0000000000) >> 24;
    result |= (x & 0x00FF000000000000) >> 40;
    result |= (x & 0xFF00000000000000) >> 56;
    return result;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        fprintf(stderr, "No input file\n");
        return 0;
    }
    char* meta_path = argv[1];
    // Read the file content into a byte array
    FILE* file = fopen(meta_path, "rb");
    if (file == NULL) {
        fprintf(stderr, "Cannot open file\n");
        return 0;
    }
    fseek(file, 0, SEEK_END);
    long file_size = ftell(file);
    fseek(file, 0, SEEK_SET);
    unsigned char* buffer0 = (unsigned char*)malloc(file_size);
    unsigned char* buffer = buffer0;
    fread(buffer0, 1, file_size, file);
    fclose(file);

    FILE* fo = fopen("sign_vbmeta.sh", "wb");
    if (fo == NULL) {
        fprintf(stderr, "Cannot create file\n");
        return 0;
    }

    if (*(uint32_t*)buffer0 == 0x42544844) buffer += 0x200;
    AvbVBMetaImageHeader* vbheader = (AvbVBMetaImageHeader*)buffer;
    uint32_t algorithm_type = reverse_uint32(vbheader->algorithm_type);
    int rsa = 256 * (algorithm_type < 4 ? 1 : 2);
    if (algorithm_type < 1 || algorithm_type > 6) return 1;
    int algorithm = 1024 * (int)pow(2, algorithm_type < 4 ? algorithm_type : (algorithm_type - 3));
    fprintf(fo, "python avbtool make_vbmeta_image --key rsa%d_vbmeta.pem --algorithm SHA%d_RSA%d \\\n", algorithm, rsa, algorithm);

    // Walk the descriptor list generically: every descriptor starts with the
    // same 16-byte [tag][num_bytes_following] header, so this is the only
    // reliable way to know how many bytes to skip for each entry, whatever
    // its type is (property, hash, hashtree, kernel cmdline, chain partition).
    // avbtool normally writes Property descriptors BEFORE Chain Partition
    // descriptors, so the original "assume everything is a chain partition
    // until the tag changes" logic misparsed property entries as corrupted
    // chain partitions. This version switches on the real tag instead.
    unsigned char* desc_ptr = buffer + sizeof(AvbVBMetaImageHeader) + reverse_uint64(vbheader->authentication_data_block_size);
    unsigned char* desc_end = desc_ptr + reverse_uint64(vbheader->descriptors_size);

    while (desc_ptr < desc_end) {
        AvbDescriptor* generic = (AvbDescriptor*)desc_ptr;
        uint64_t desc_tag = reverse_uint64(generic->tag);
        uint64_t num_bytes_following = reverse_uint64(generic->num_bytes_following);

        if (desc_tag == AVB_DESCRIPTOR_TAG_PROPERTY) {
            // Layout: [AvbDescriptor][key_num_bytes][value_num_bytes][key]\0[value]\0
            uint64_t key_len = reverse_uint64(*(uint64_t*)(desc_ptr + sizeof(AvbDescriptor)));
            uint64_t val_len = reverse_uint64(*(uint64_t*)(desc_ptr + sizeof(AvbDescriptor) + 8));
            unsigned char* key_bytes = desc_ptr + sizeof(AvbDescriptor) + 16;
            unsigned char* val_bytes = key_bytes + key_len + 1; // +1 skips the NUL after the key

            char* key = (char*)malloc(key_len + 1);
            char* val = (char*)malloc(val_len + 1);
            if (!key || !val) return 1;
            memcpy(key, key_bytes, key_len);
            key[key_len] = '\0';
            memcpy(val, val_bytes, val_len);
            val[val_len] = '\0';

            fprintf(fo, "--prop %s:%s \\\n", key, val);
            printf("found property %s = %s\n", key, val);
            free(key);
            free(val);
        }
        else if (desc_tag == AVB_DESCRIPTOR_TAG_CHAIN_PARTITION) {
            AvbChainPartitionDescriptor* chainheader = (AvbChainPartitionDescriptor*)desc_ptr;
            uint32_t rollback_index_location = reverse_uint32(chainheader->rollback_index_location);
            uint32_t partition_name_len = reverse_uint32(chainheader->partition_name_len);
            uint32_t public_key_len = reverse_uint32(chainheader->public_key_len);

            char* name = (char*)malloc(partition_name_len + 1);
            if (name == 0) return 1;
            memcpy(name, (unsigned char*)chainheader + sizeof(AvbChainPartitionDescriptor), partition_name_len);
            name[partition_name_len] = '\0';

            char* key_path = (char*)malloc(partition_name_len + 64);
            if (key_path == 0) return 1;
            sprintf(key_path, "rsa%d_%s_pub.bin", algorithm, name);
            printf("extracted rsa%d_%s_pub.bin\n", algorithm, name);

            FILE* key_file = fopen(key_path, "wb");
            if (key_file == NULL) {
                fprintf(stderr, "Cannot create file\n");
                return 0;
            }
            fwrite((unsigned char*)chainheader + sizeof(AvbChainPartitionDescriptor) + partition_name_len, 1, public_key_len, key_file);
            fclose(key_file);
            fprintf(fo, "--chain_partition %s:%u:keys/%s \\\n", name, rollback_index_location, key_path);

            free(name);
            free(key_path);
        }
        else {
            // Hash / Hashtree / Kernel cmdline descriptors: not needed to
            // rebuild the signing command, just skip over them.
            printf("skipping descriptor tag %llu (%llu bytes)\n",
                (unsigned long long)desc_tag, (unsigned long long)num_bytes_following);
        }

        uint64_t advance = sizeof(AvbDescriptor) + num_bytes_following;
        advance = (advance + 7) & ~((uint64_t)7); // defensive 8-byte alignment
        desc_ptr += advance;
    }

    int padding = 0x1000;
    const char* script_path = "padding.py";
    FILE* script_file = fopen(script_path, "wb");
    if (!script_file) {
        printf("Error: Cannot create script file %s\n", script_path);
        return 1;
    }
    fprintf(script_file,
        "import hashlib\n"
        "f = open('vbmeta-sign-custom.img', 'rb')\n"
        "b = f.read()\n"
        "sha = hashlib.sha256(b).digest()\n"
        "f.close()\n"
        "f = open('vbmeta-sign-custom.img', 'wb')\n");
    if (*(uint32_t*)buffer0 == 0x42544844)
    {
        padding = *(uint32_t*)(buffer0 + 0x30);
        fprintf(script_file,
            "f.write(b'\\x44\\x48\\x54\\x42\\x01\\x00\\x00\\x00')\n"
            "f.write(sha)\n"
            "f.write(b'\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00')\n"
            "f.write(b'\\x%02X\\x%02X\\x00\\x00')\n"
            "f.seek(512)\n"
            "f.write(b)\n"
            "f.close()\n",
            padding & 0xff, (padding >> 8) & 0xff);
    }
    else if (*(uint32_t*)(buffer0 + 0xFFE00) == 0x42544844)
    {
        padding = *(uint32_t*)(buffer0 + 0xFFE30);
        fprintf(script_file,
            "f.write(b)\n"
            "f.seek(1048576 - 512)\n"
            "f.write(b'\\x44\\x48\\x54\\x42\\x01\\x00\\x00\\x00')\n"
            "f.write(sha)\n");
        uint8_t marker[] = { 0xcc,0xcc,0xcc,0xcc,0xaa,0xaa,0xaa,0xaa };
        if (!memcmp(buffer0 + 0xFFE28, marker, 8))
        {
            fprintf(script_file,
                "f.write(b'\\xCC\\xCC\\xCC\\xCC\\xAA\\xAA\\xAA\\xAA')\n");
            fprintf(script_file,
                "f.write(b'\\x%02X\\x%02X\\x00\\x00')\n",
                padding & 0xff, (padding >> 8) & 0xff);
            fprintf(script_file,
                "f.seek(0xFFE4C)\n"
                "f.write(b'\\x%02X\\x%02X\\x00\\x00')\n"
                "f.write(b'\\x60\\x52')\n",
                padding & 0xff, (padding >> 8) & 0xff);
        }
        else
        {
            fprintf(script_file,
                "f.write(b'\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00')\n");
            fprintf(script_file,
                "f.write(b'\\x%02X\\x%02X\\x00\\x00')\n",
                padding & 0xff, (padding >> 8) & 0xff);
            if (*(uint32_t*)(buffer0 + 0xFFE3C))
                fprintf(script_file,
                    "f.seek(0xFFE3C)\n"
                    "f.write(b'\\x%02X\\x%02X\\x00\\x00')\n",
                    padding & 0xff, (padding >> 8) & 0xff);
        }
        fprintf(script_file,
            "f.seek(1048576 - 1)\n"
            "f.write(b'\\x00')\n"
            "f.close()\n");
    }
    else printf("Warning: \"DHTB\" header not found.\n");
    fprintf(fo, "--padding_size %d --output vbmeta-sign-custom.img", padding);
    printf("padding_size %d\n", padding);
    fclose(script_file);
    fclose(fo);
    free(buffer0);
    return 0;
}
