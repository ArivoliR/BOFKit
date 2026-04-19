/* Static BOF compatibility checker for Windows x64 COFF objects. */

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
} CoffHdr;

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
} CoffSecHdr;

typedef struct {
    uint32_t VirtualAddress;
    uint32_t SymbolTableIndex;
    uint16_t Type;
} CoffReloc;

typedef struct {
    union {
        char     ShortName[8];
        struct { uint32_t Zeroes; uint32_t Offset; } Long;
    } Name;
    uint32_t Value;
    int16_t  SectionNumber;
    uint16_t Type;
    uint8_t  StorageClass;
    uint8_t  NumberOfAuxSymbols;
} CoffSym;

#pragma pack(pop)

#define IMAGE_FILE_MACHINE_AMD64  0x8664
#define IMAGE_REL_AMD64_ADDR64    0x0001
#define IMAGE_REL_AMD64_ADDR32NB  0x0003
#define IMAGE_REL_AMD64_REL32     0x0004

static const char *k_beacon_api[] = {
    "BeaconPrintf",
    "BeaconOutput",
    "BeaconDataParse",
    "BeaconDataInt",
    "BeaconDataShort",
    "BeaconDataLength",
    "BeaconDataExtract",
    "BeaconFormatAlloc",
    "BeaconFormatReset",
    "BeaconFormatAppend",
    "BeaconFormatPrintf",
    "BeaconFormatToString",
    "BeaconFormatFree",
    "BeaconFormatInt",
    "BeaconIsAdmin",
    "toWideChar",
    NULL
};

typedef enum {
    SYM_BEACON_API,
    SYM_DLL_FUNC,
    SYM_UNKNOWN
} SymClass;

static SymClass classify(const char *raw)
{
    const char *name = raw;
    if (strncmp(name, "__imp_", 6) == 0) name += 6;

    for (int i = 0; k_beacon_api[i]; i++)
        if (strcmp(name, k_beacon_api[i]) == 0)
            return SYM_BEACON_API;

    if (strchr(name, '$'))
        return SYM_DLL_FUNC;

    return SYM_UNKNOWN;
}

static const char *class_label(SymClass c) {
    switch (c) {
    case SYM_BEACON_API: return " OK  ";
    case SYM_DLL_FUNC:   return "STUB ";
    case SYM_UNKNOWN:    return " ERR ";
    }
    return "?????";
}

static const char *class_note(SymClass c) {
    switch (c) {
    case SYM_BEACON_API: return "Beacon API — supported";
    case SYM_DLL_FUNC:   return "DLL$Func   — no-op stub";
    case SYM_UNKNOWN:    return "UNKNOWN    — will fail to resolve";
    }
    return "";
}

static const char *sym_name(const CoffSym *s,
                             const uint8_t *file, size_t fsize,
                             const CoffHdr  *hdr)
{
    static char buf[9];
    if (s->Name.Long.Zeroes != 0) {
        memcpy(buf, s->Name.ShortName, 8);
        buf[8] = '\0';
        return buf;
    }
    uint32_t base = hdr->PointerToSymbolTable
                  + hdr->NumberOfSymbols * (uint32_t)sizeof(CoffSym);
    uint32_t off  = base + s->Name.Long.Offset;
    if (off >= (uint32_t)fsize) return "<oob>";
    return (const char *)(file + off);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <bof.o>\n", argv[0]);
        return 1;
    }

    FILE *fp = fopen(argv[1], "rb");
    if (!fp) { perror("fopen"); return 1; }
    fseek(fp, 0, SEEK_END);
    size_t fsize = (size_t)ftell(fp); rewind(fp);
    uint8_t *file = malloc(fsize);
    if (!file) { perror("malloc"); fclose(fp); return 1; }
    if (fread(file, 1, fsize, fp) != fsize) {
        fprintf(stderr, "short read\n"); free(file); fclose(fp); return 1;
    }
    fclose(fp);

    if (fsize < sizeof(CoffHdr)) { fprintf(stderr, "file too small\n"); free(file); return 1; }
    const CoffHdr *hdr = (const CoffHdr *)file;
    if (hdr->Machine != IMAGE_FILE_MACHINE_AMD64) {
        fprintf(stderr, "not AMD64 COFF\n"); free(file); return 1;
    }

    const CoffSecHdr *shdrs =
        (const CoffSecHdr *)(file + sizeof(CoffHdr) + hdr->SizeOfOptionalHeader);
    const CoffSym *symtab =
        (const CoffSym *)(file + hdr->PointerToSymbolTable);
    uint16_t nsec = hdr->NumberOfSections;
    uint32_t nsym = hdr->NumberOfSymbols;

    #define MAX_EXT 256
    char     ext_names[MAX_EXT][256];
    SymClass ext_class[MAX_EXT];
    int      ext_refs [MAX_EXT];
    int      ext_n = 0;

    unsigned cnt_addr64 = 0, cnt_rel32 = 0, cnt_addr32nb = 0, cnt_other = 0;

    for (uint16_t i = 0; i < nsec; i++) {
        if (!shdrs[i].NumberOfRelocations) continue;
        const CoffReloc *relocs =
            (const CoffReloc *)(file + shdrs[i].PointerToRelocations);

        for (uint16_t r = 0; r < shdrs[i].NumberOfRelocations; r++) {
            switch (relocs[r].Type) {
            case IMAGE_REL_AMD64_ADDR64:    cnt_addr64++;   break;
            case IMAGE_REL_AMD64_REL32:     cnt_rel32++;    break;
            case IMAGE_REL_AMD64_ADDR32NB:  cnt_addr32nb++; break;
            default:                        cnt_other++;    break;
            }

            uint32_t sidx = relocs[r].SymbolTableIndex;
            if (sidx >= nsym) continue;

            const CoffSym *s = &symtab[sidx];
            if (s->SectionNumber != 0 || s->StorageClass != 2) continue;

            const char *name = sym_name(s, file, fsize, hdr);

            int found = 0;
            for (int e = 0; e < ext_n; e++)
                if (strcmp(ext_names[e], name) == 0) { ext_refs[e]++; found = 1; break; }
            if (!found && ext_n < MAX_EXT) {
                strncpy(ext_names[ext_n], name, 255);
                ext_names[ext_n][255] = '\0';
                ext_class[ext_n] = classify(name);
                ext_refs [ext_n] = 1;
                ext_n++;
            }
        }
    }

    printf("BOF Compatibility Report\n");
    printf("========================\n");
    printf("File   : %s\n", argv[1]);
    printf("Sections: %u   Symbols: %u\n\n", nsec, nsym);

    printf("External symbols (%d unique):\n", ext_n);
    printf("  %-6s %-5s  %-40s  %s\n", "Status", "Refs", "Symbol", "Notes");
    printf("  %-6s %-5s  %-40s  %s\n", "------", "----", "------", "-----");

    int n_ok = 0, n_stub = 0, n_err = 0;
    for (int e = 0; e < ext_n; e++) {
        SymClass c = ext_class[e];
        printf("  [%s] %-5d  %-40s  %s\n",
               class_label(c), ext_refs[e], ext_names[e], class_note(c));
        switch (c) {
        case SYM_BEACON_API: n_ok++;   break;
        case SYM_DLL_FUNC:   n_stub++; break;
        case SYM_UNKNOWN:    n_err++;  break;
        }
    }
    if (ext_n == 0)
        printf("  (none — fully self-contained)\n");

    printf("\nRelocation types used:\n");
    printf("  ADDR64   : %u\n", cnt_addr64);
    printf("  REL32    : %u\n", cnt_rel32);
    printf("  ADDR32NB : %u  (exception tables — skipped at runtime)\n", cnt_addr32nb);
    if (cnt_other)
        printf("  OTHER    : %u  [WARN: unhandled by loader]\n", cnt_other);

    printf("\nSummary : %d OK, %d stubbed, %d unresolved\n",
           n_ok, n_stub, n_err);

    printf("Verdict : ");
    if (n_err > 0)
        printf("WILL FAIL  — %d unresolved symbol(s) must be added to loader\n", n_err);
    else if (n_stub > 0)
        printf("LOADS WITH STUBS  — DLL$Func calls will no-op on Linux\n");
    else if (ext_n == 0)
        printf("FULLY SELF-CONTAINED\n");
    else
        printf("FULLY LOADABLE\n");

    free(file);
    return (n_err > 0) ? 2 : 0;
}
