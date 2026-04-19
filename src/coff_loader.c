/* Load and run a Windows x64 BOF object on Linux. */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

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

#define MAX_SECS  64
#define MAX_SYMS  4096
#define MAX_EXT   128

typedef struct {
    char *original;
    char *buffer;
    int   length;
    int   size;
} datap;

typedef datap formatp;

/* Fixed-arg ms_abi wrappers cover the Beacon calls used by test BOFs. */
static void __attribute__((ms_abi))
bstub_Printf(int type, char *fmt,
             uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3)
{
    (void)type;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-security"
    printf(fmt, a0, a1, a2, a3);
#pragma GCC diagnostic pop
    fflush(stdout);
}

static void __attribute__((ms_abi))
bstub_Output(int type, char *data, int len)
{
    (void)type;
    fwrite(data, 1, (size_t)len, stdout);
    fflush(stdout);
}

static void __attribute__((ms_abi))
bstub_DataParse(datap *p, char *buf, int size)
{
    if (!p) return;
    p->original = p->buffer = buf;
    p->length   = p->size   = size;
}

static int __attribute__((ms_abi))
bstub_DataInt(datap *p)
{
    if (!p || p->length < 4) return 0;
    int v; memcpy(&v, p->buffer, 4);
    p->buffer += 4; p->length -= 4;
    return v;
}

static short __attribute__((ms_abi))
bstub_DataShort(datap *p)
{
    if (!p || p->length < 2) return 0;
    short v; memcpy(&v, p->buffer, 2);
    p->buffer += 2; p->length -= 2;
    return v;
}

static int __attribute__((ms_abi))
bstub_DataLength(datap *p)
{
    return p ? p->length : 0;
}

static char * __attribute__((ms_abi))
bstub_DataExtract(datap *p, int *size)
{
    if (!p || p->length < 4) return NULL;
    int len; memcpy(&len, p->buffer, 4);
    p->buffer += 4; p->length -= 4;
    if (len > p->length) return NULL;
    char *ret = p->buffer;
    p->buffer += len; p->length -= len;
    if (size) *size = len;
    return ret;
}

static void __attribute__((ms_abi))
bstub_FormatAlloc(formatp *f, int maxsz)
{
    if (!f) return;
    f->original = f->buffer = (char *)calloc(1, (size_t)maxsz);
    f->length   = 0;
    f->size     = maxsz;
}

static void __attribute__((ms_abi))
bstub_FormatReset(formatp *f)
{
    if (!f || !f->original) return;
    f->buffer = f->original;
    f->length = 0;
}

static void __attribute__((ms_abi))
bstub_FormatAppend(formatp *f, char *text, int len)
{
    if (!f || !f->buffer) return;
    int rem = f->size - f->length;
    if (len > rem) len = rem;
    memcpy(f->buffer + f->length, text, (size_t)len);
    f->length += len;
}

static void __attribute__((ms_abi))
bstub_FormatPrintf(formatp *f, char *fmt,
                   uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3)
{
    if (!f || !f->buffer) return;
    int rem = f->size - f->length;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-security"
    int n = snprintf(f->buffer + f->length, (size_t)rem, fmt, a0, a1, a2, a3);
#pragma GCC diagnostic pop
    if (n > 0) f->length += (n < rem ? n : rem);
}

static char * __attribute__((ms_abi))
bstub_FormatToString(formatp *f, int *size)
{
    if (!f) return NULL;
    if (size) *size = f->length;
    return f->original;
}

static void __attribute__((ms_abi))
bstub_FormatFree(formatp *f)
{
    if (!f || !f->original) return;
    free(f->original);
    f->original = f->buffer = NULL;
    f->length = f->size = 0;
}

static void __attribute__((ms_abi))
bstub_FormatInt(formatp *f, int value)
{
    if (!f || !f->buffer) return;
    int rem = f->size - f->length;
    if (rem < 4) return;
    memcpy(f->buffer + f->length, &value, 4);
    f->length += 4;
}

static int  __attribute__((ms_abi)) bstub_IsAdmin(void)    { return 0; }
static void __attribute__((ms_abi)) bstub_Noop(void)       {}
static char * __attribute__((ms_abi)) bstub_toWideChar(int cp, char *src, int *sz)
{
    (void)cp; (void)src; (void)sz; return NULL;
}

typedef struct { const char *name; void *fn; } SymEntry;

static const SymEntry k_api[] = {
    { "BeaconPrintf",        bstub_Printf        },
    { "BeaconOutput",        bstub_Output        },
    { "BeaconDataParse",     bstub_DataParse     },
    { "BeaconDataInt",       bstub_DataInt       },
    { "BeaconDataShort",     bstub_DataShort     },
    { "BeaconDataLength",    bstub_DataLength    },
    { "BeaconDataExtract",   bstub_DataExtract   },
    { "BeaconFormatAlloc",   bstub_FormatAlloc   },
    { "BeaconFormatReset",   bstub_FormatReset   },
    { "BeaconFormatAppend",  bstub_FormatAppend  },
    { "BeaconFormatPrintf",  bstub_FormatPrintf  },
    { "BeaconFormatToString",bstub_FormatToString},
    { "BeaconFormatFree",    bstub_FormatFree    },
    { "BeaconFormatInt",     bstub_FormatInt     },
    { "BeaconIsAdmin",       bstub_IsAdmin       },
    { "toWideChar",          bstub_toWideChar    },
    { NULL, NULL }
};

static void *resolve(const char *raw)
{
    const char *name = raw;
    if (strncmp(name, "__imp_", 6) == 0) name += 6;

    for (int i = 0; k_api[i].name; i++)
        if (strcmp(name, k_api[i].name) == 0)
            return k_api[i].fn;

    if (strchr(name, '$'))
        fprintf(stderr, "  [stub] DLL$Func   : %s\n", name);
    else
        fprintf(stderr, "  [stub] unknown    : %s\n", raw);

    return (void *)bstub_Noop;
}

#define GOT_SLOT 16

static void got_write(uint8_t *slot, void *fn)
{
    memcpy(slot, &fn, 8);
    /* jmp [rip-14] lands on the function pointer stored at slot[0]. */
    slot[8]  = 0xff; slot[9]  = 0x25;
    slot[10] = 0xf2; slot[11] = 0xff; slot[12] = 0xff; slot[13] = 0xff;
    slot[14] = 0x00; slot[15] = 0x00;
}

typedef struct {
    uintptr_t addr;
    int       is_ext;
    int       is_imp;
} SInfo;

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
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <bof.o> [arg_string]\n", argv[0]);
        return 1;
    }

    const char *path    = argv[1];
    char       *arg_buf = argc >= 3 ? argv[2] : NULL;
    int         arg_len = arg_buf   ? (int)strlen(arg_buf) : 0;

    FILE *fp = fopen(path, "rb");
    if (!fp) { perror("fopen"); return 1; }
    fseek(fp, 0, SEEK_END);
    size_t fsize = (size_t)ftell(fp);
    rewind(fp);
    uint8_t *file = malloc(fsize);
    if (!file) { perror("malloc"); fclose(fp); return 1; }
    if (fread(file, 1, fsize, fp) != fsize) {
        fprintf(stderr, "short read\n"); free(file); fclose(fp); return 1;
    }
    fclose(fp);

    if (fsize < sizeof(CoffHdr)) {
        fprintf(stderr, "file too small\n"); free(file); return 1;
    }
    const CoffHdr *hdr = (const CoffHdr *)file;
    if (hdr->Machine != IMAGE_FILE_MACHINE_AMD64) {
        fprintf(stderr, "not AMD64 COFF (Machine=0x%04x)\n", hdr->Machine);
        free(file); return 1;
    }
    if (hdr->NumberOfSections > MAX_SECS) {
        fprintf(stderr, "too many sections (%u)\n", hdr->NumberOfSections);
        free(file); return 1;
    }
    if (hdr->NumberOfSymbols > MAX_SYMS) {
        fprintf(stderr, "too many symbols (%u)\n", hdr->NumberOfSymbols);
        free(file); return 1;
    }

    const CoffSecHdr *shdrs =
        (const CoffSecHdr *)(file + sizeof(CoffHdr) + hdr->SizeOfOptionalHeader);
    const CoffSym *symtab =
        (const CoffSym *)(file + hdr->PointerToSymbolTable);
    uint16_t nsec = hdr->NumberOfSections;
    uint32_t nsym = hdr->NumberOfSymbols;

    size_t sec_off[MAX_SECS] = {0};
    size_t total = 0;

    for (uint16_t i = 0; i < nsec; i++) {
        size_t s = shdrs[i].SizeOfRawData;
        if (s == 0) s = shdrs[i].VirtualSize;
        s        = (s + 15) & ~(size_t)15;
        sec_off[i] = total;
        total     += s;
    }
    size_t got_off = total;
    total += (size_t)MAX_EXT * GOT_SLOT;
    total  = (total + 4095) & ~(size_t)4095;

    uint8_t *base = mmap(NULL, total,
                         PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) { perror("mmap"); free(file); return 1; }
    memset(base, 0, total);

    for (uint16_t i = 0; i < nsec; i++) {
        if (shdrs[i].PointerToRawData && shdrs[i].SizeOfRawData)
            memcpy(base + sec_off[i],
                   file + shdrs[i].PointerToRawData,
                   shdrs[i].SizeOfRawData);
    }

    char got_names[MAX_EXT][256];
    int  got_slots_idx[MAX_EXT];
    int  got_n     = 0;
    int  got_count = 0;
    uint8_t *got   = base + got_off;

    SInfo sinfo[MAX_SYMS];
    memset(sinfo, 0, sizeof(sinfo));

    for (uint32_t si = 0; si < nsym; si++) {
        const CoffSym *s  = &symtab[si];
        int            sn = (int)s->SectionNumber;

        if (sn > 0 && sn <= nsec) {
            sinfo[si].addr   = (uintptr_t)(base + sec_off[sn - 1]) + s->Value;
            sinfo[si].is_ext = 0;
            sinfo[si].is_imp = 0;

        } else if (sn == 0 && s->StorageClass == 2) {
            const char *name = sym_name(s, file, fsize, hdr);
            int is_imp       = (strncmp(name, "__imp_", 6) == 0);

            int slot = -1;
            for (int g = 0; g < got_n; g++)
                if (strcmp(got_names[g], name) == 0) { slot = got_slots_idx[g]; break; }

            if (slot == -1) {
                if (got_count >= MAX_EXT) {
                    fprintf(stderr, "too many external symbols (max %d)\n", MAX_EXT);
                    munmap(base, total); free(file); return 1;
                }
                slot = got_count++;
                strncpy(got_names[got_n], name, 255);
                got_names[got_n][255] = '\0';
                got_slots_idx[got_n]  = slot;
                got_n++;

                got_write(got + slot * GOT_SLOT, resolve(name));
            }

            sinfo[si].addr   = (uintptr_t)(got + slot * GOT_SLOT);
            sinfo[si].is_ext = 1;
            sinfo[si].is_imp = is_imp;
        }

        si += s->NumberOfAuxSymbols;
    }

    for (uint16_t i = 0; i < nsec; i++) {
        if (!shdrs[i].NumberOfRelocations) continue;

        const CoffReloc *relocs =
            (const CoffReloc *)(file + shdrs[i].PointerToRelocations);

        for (uint16_t r = 0; r < shdrs[i].NumberOfRelocations; r++) {
            uint32_t sidx = relocs[r].SymbolTableIndex;
            if (sidx >= nsym) continue;

            SInfo     *s     = &sinfo[sidx];
            uintptr_t  patch = (uintptr_t)(base + sec_off[i] + relocs[r].VirtualAddress);

            switch (relocs[r].Type) {

            case IMAGE_REL_AMD64_ADDR64: {
                int64_t addend; memcpy(&addend, (void *)patch, 8);
                uint64_t val;
                if (s->is_ext) {
                    uint64_t fn; memcpy(&fn, (void *)s->addr, 8);
                    val = fn + (uint64_t)addend;
                } else {
                    val = (uint64_t)(s->addr) + (uint64_t)addend;
                }
                memcpy((void *)patch, &val, 8);
                break;
            }

            case IMAGE_REL_AMD64_REL32: {
                int32_t addend; memcpy(&addend, (void *)patch, 4);
                intptr_t tgt;
                if (s->is_ext && !s->is_imp)
                    tgt = (intptr_t)(s->addr + 8);
                else
                    tgt = (intptr_t)s->addr;
                int32_t val = (int32_t)(tgt + addend - (intptr_t)patch - 4);
                memcpy((void *)patch, &val, 4);
                break;
            }

            case IMAGE_REL_AMD64_ADDR32NB:
                break;

            default:
                fprintf(stderr, "[warn] unhandled reloc type 0x%04x "
                        "(section %d, offset 0x%x)\n",
                        relocs[r].Type, i, relocs[r].VirtualAddress);
                break;
            }
        }
    }

    uintptr_t go_addr = 0;
    for (uint32_t si = 0; si < nsym && !go_addr; si++) {
        const CoffSym *s = &symtab[si];
        if (s->SectionNumber > 0 && s->StorageClass == 2) {
            const char *name = sym_name(s, file, fsize, hdr);
            if (strcmp(name, "go") == 0)
                go_addr = sinfo[si].addr;
        }
        si += s->NumberOfAuxSymbols;
    }

    if (!go_addr) {
        fprintf(stderr, "error: 'go' entry point not found\n");
        munmap(base, total); free(file); return 1;
    }

    printf("[loader] %s — go() @ %p\n\n", path, (void *)go_addr);
    fflush(stdout);

    typedef void (*go_fn_t)(char *, int) __attribute__((ms_abi));
    ((go_fn_t)go_addr)(arg_buf, arg_len);

    printf("\n[loader] exited cleanly.\n");
    munmap(base, total);
    free(file);
    return 0;
}
