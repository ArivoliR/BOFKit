/* Dump ADDR64 relocations from a Windows x64 COFF object. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma pack(push, 1)

typedef struct {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} CoffFileHeader;

typedef struct {
    char     Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
} CoffSectionHeader;

typedef struct {
    uint32_t VirtualAddress;
    uint32_t SymbolTableIndex;
    uint16_t Type;
} CoffRelocation;

typedef struct {
    union {
        char ShortName[8];
        struct {
            uint32_t Zeroes;
            uint32_t Offset;
        } Long;
    } Name;
    uint32_t Value;
    int16_t  SectionNumber;
    uint16_t Type;
    uint8_t  StorageClass;
    uint8_t  NumberOfAuxSymbols;
} CoffSymbol;

#pragma pack(pop)

#define IMAGE_FILE_MACHINE_AMD64       0x8664

#define IMAGE_REL_AMD64_ABSOLUTE       0x0000
#define IMAGE_REL_AMD64_ADDR64         0x0001
#define IMAGE_REL_AMD64_ADDR32         0x0002
#define IMAGE_REL_AMD64_ADDR32NB       0x0003
#define IMAGE_REL_AMD64_REL32          0x0004

static const char *reloc_type_name(uint16_t type)
{
    switch (type) {
    case IMAGE_REL_AMD64_ABSOLUTE: return "ABSOLUTE";
    case IMAGE_REL_AMD64_ADDR64:   return "ADDR64";
    case IMAGE_REL_AMD64_ADDR32:   return "ADDR32";
    case IMAGE_REL_AMD64_ADDR32NB: return "ADDR32NB";
    case IMAGE_REL_AMD64_REL32:    return "REL32";
    default:                       return "UNKNOWN";
    }
}

static const char *symbol_name(const CoffSymbol *sym,
                               const uint8_t *data, size_t size,
                               const CoffFileHeader *hdr)
{
    static char buf[9];

    if (sym->Name.Long.Zeroes != 0) {
        memcpy(buf, sym->Name.ShortName, 8);
        buf[8] = '\0';
        return buf;
    }

    uint32_t strtab_offset = hdr->PointerToSymbolTable +
                             (uint32_t)(hdr->NumberOfSymbols * sizeof(CoffSymbol));
    uint32_t name_offset   = strtab_offset + sym->Name.Long.Offset;
    if (name_offset >= size)
        return "<out-of-bounds>";
    return (const char *)(data + name_offset);
}

int main(int argc, char **argv)
{
    int all_sections = 0;
    const char *filename = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--all-sections") == 0 || strcmp(argv[i], "-a") == 0)
            all_sections = 1;
        else
            filename = argv[i];
    }

    if (!filename) {
        fprintf(stderr, "Usage: %s [-a | --all-sections] <coff_x64.o>\n", argv[0]);
        fprintf(stderr, "  -a  Scan all sections, not just .text\n");
        return 1;
    }

    FILE *fp = fopen(filename, "rb");
    if (!fp) {
        perror("fopen");
        return 1;
    }
    fseek(fp, 0, SEEK_END);
    long file_len = ftell(fp);
    if (file_len <= 0) {
        fprintf(stderr, "error: empty or unreadable file\n");
        fclose(fp);
        return 1;
    }
    size_t size = (size_t)file_len;
    rewind(fp);

    uint8_t *data = malloc(size);
    if (!data) {
        perror("malloc");
        fclose(fp);
        return 1;
    }
    if (fread(data, 1, size, fp) != size) {
        fprintf(stderr, "error: short read\n");
        free(data);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    if (size < sizeof(CoffFileHeader)) {
        fprintf(stderr, "error: file too small for COFF header\n");
        free(data);
        return 1;
    }

    const CoffFileHeader *hdr = (const CoffFileHeader *)data;

    if (hdr->Machine != IMAGE_FILE_MACHINE_AMD64) {
        fprintf(stderr, "error: not an x64 COFF object (Machine = 0x%04x)\n",
                hdr->Machine);
        free(data);
        return 1;
    }

    printf("COFF x64 object — %u section(s), %u symbol(s)\n\n",
           hdr->NumberOfSections, hdr->NumberOfSymbols);

    const CoffSectionHeader *sections =
        (const CoffSectionHeader *)(data + sizeof(CoffFileHeader)
                                         + hdr->SizeOfOptionalHeader);

    int found_text = 0;

    for (uint16_t i = 0; i < hdr->NumberOfSections; i++) {
        const CoffSectionHeader *sec = &sections[i];

        char name[9];
        memcpy(name, sec->Name, 8);
        name[8] = '\0';

        if (!all_sections && strcmp(name, ".text") != 0)
            continue;

        found_text = 1;

        printf("Section [%u]: %s  (%u bytes, %u relocation(s))\n",
               i, name, sec->SizeOfRawData, sec->NumberOfRelocations);

        if (sec->NumberOfRelocations == 0) {
            printf("  (no relocations)\n");
            if (!all_sections) break;
            continue;
        }

        size_t relocs_end = (size_t)sec->PointerToRelocations +
                            (size_t)sec->NumberOfRelocations * sizeof(CoffRelocation);
        if (relocs_end > size) {
            fprintf(stderr, "  error: relocation table extends past end of file\n");
            break;
        }

        const CoffRelocation *relocs =
            (const CoffRelocation *)(data + sec->PointerToRelocations);

        unsigned addr64_count = 0;

        printf("\n  IMAGE_REL_AMD64_ADDR64 relocations:\n");
        printf("  %-10s  %-8s  %-8s  %s\n",
               "Offset", "SymIdx", "Type", "Symbol");
        printf("  %-10s  %-8s  %-8s  %s\n",
               "------", "------", "------", "------");

        for (uint16_t r = 0; r < sec->NumberOfRelocations; r++) {
            const CoffRelocation *rel = &relocs[r];

            if (rel->Type != IMAGE_REL_AMD64_ADDR64)
                continue;

            addr64_count++;

            const char *sym_name = "<unknown>";
            if (rel->SymbolTableIndex < hdr->NumberOfSymbols) {
                const CoffSymbol *syms =
                    (const CoffSymbol *)(data + hdr->PointerToSymbolTable);
                sym_name = symbol_name(&syms[rel->SymbolTableIndex],
                                       data, size, hdr);
            }

            printf("  0x%08x  %-8u  %-8s  %s\n",
                   rel->VirtualAddress,
                   rel->SymbolTableIndex,
                   reloc_type_name(rel->Type),
                   sym_name);
        }

        printf("\n  Total ADDR64 relocations: %u / %u\n",
               addr64_count, sec->NumberOfRelocations);

        if (!all_sections)
            break; /* only care about the first .text */
    }

    if (!found_text)
        printf("No .text section found.\n");

    free(data);
    return 0;
}
