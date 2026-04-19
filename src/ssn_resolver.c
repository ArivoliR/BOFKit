/* Extract syscall numbers from ntdll exports by parsing the PE image. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma pack(push, 1)

typedef struct {
    uint16_t e_magic;
    uint8_t  _pad[58];
    int32_t  e_lfanew;
} DosHeader;

typedef struct {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} PeFileHeader;

typedef struct {
    uint32_t VirtualAddress;
    uint32_t Size;
} DataDir;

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
} PeSectionHeader;

typedef struct {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;
    uint32_t AddressOfNames;
    uint32_t AddressOfNameOrdinals;
} ExportDir;

#pragma pack(pop)

#define MZ_MAGIC                0x5A4D
#define PE_SIGNATURE            0x00004550
#define PE32_MAGIC              0x010b
#define PE32PLUS_MAGIC          0x020b
#define IMAGE_FILE_MACHINE_AMD64 0x8664
#define IMAGE_FILE_MACHINE_I386  0x014c

typedef struct {
    char     name[256];
    uint32_t ssn;
    uint32_t rva;
    int      hooked;
} SyscallEntry;

#define MAX_SYSCALLS 1024

static uint32_t rva_to_foff(uint32_t rva,
                             const PeSectionHeader *secs, uint16_t nsec)
{
    for (uint16_t i = 0; i < nsec; i++) {
        uint32_t va   = secs[i].VirtualAddress;
        uint32_t size = secs[i].SizeOfRawData;
        if (rva >= va && rva < va + size)
            return rva - va + secs[i].PointerToRawData;
    }
    return 0;
}

static int cmp_ssn(const void *a, const void *b)
{
    uint32_t sa = ((const SyscallEntry *)a)->ssn;
    uint32_t sb = ((const SyscallEntry *)b)->ssn;
    return (sa > sb) - (sa < sb);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr,
            "Usage: %s <ntdll.dll>\n\n"
            "Extracts System Service Numbers from a Windows ntdll.dll\n"
            "by parsing the PE export table and reading syscall stubs.\n"
            "Works on Linux -- no Wine or Windows runtime required.\n",
            argv[0]);
        return 1;
    }

    FILE *fp = fopen(argv[1], "rb");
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

    if (fsize < sizeof(DosHeader)) {
        fprintf(stderr, "not a PE file (too small)\n"); free(file); return 1;
    }
    const DosHeader *dos = (const DosHeader *)file;
    if (dos->e_magic != MZ_MAGIC) {
        fprintf(stderr, "not a PE file (bad MZ magic 0x%04x)\n",
                dos->e_magic); free(file); return 1;
    }

    uint32_t pe_off = (uint32_t)dos->e_lfanew;
    if (pe_off + 4 > fsize) {
        fprintf(stderr, "invalid e_lfanew\n"); free(file); return 1;
    }
    uint32_t pe_sig;
    memcpy(&pe_sig, file + pe_off, 4);
    if (pe_sig != PE_SIGNATURE) {
        fprintf(stderr, "bad PE signature (0x%08x)\n", pe_sig);
        free(file); return 1;
    }

    uint32_t fh_off = pe_off + 4;
    if (fh_off + sizeof(PeFileHeader) > fsize) {
        fprintf(stderr, "truncated file header\n"); free(file); return 1;
    }
    const PeFileHeader *fh = (const PeFileHeader *)(file + fh_off);

    const char *arch_str = "unknown";
    if (fh->Machine == IMAGE_FILE_MACHINE_AMD64) arch_str = "x64";
    else if (fh->Machine == IMAGE_FILE_MACHINE_I386) arch_str = "x86";

    uint32_t opt_off = fh_off + (uint32_t)sizeof(PeFileHeader);
    if (opt_off + 2 > fsize) {
        fprintf(stderr, "truncated optional header\n"); free(file); return 1;
    }
    uint16_t opt_magic;
    memcpy(&opt_magic, file + opt_off, 2);

    uint32_t dd_off;
    uint32_t num_dd;
    if (opt_magic == PE32PLUS_MAGIC) {
        if (opt_off + 112 > fsize) {
            fprintf(stderr, "truncated PE32+ optional header\n");
            free(file); return 1;
        }
        memcpy(&num_dd, file + opt_off + 108, 4);
        dd_off = opt_off + 112;
    } else if (opt_magic == PE32_MAGIC) {
        if (opt_off + 96 > fsize) {
            fprintf(stderr, "truncated PE32 optional header\n");
            free(file); return 1;
        }
        memcpy(&num_dd, file + opt_off + 92, 4);
        dd_off = opt_off + 96;
    } else {
        fprintf(stderr, "unrecognised optional header (magic=0x%04x)\n",
                opt_magic); free(file); return 1;
    }

    if (num_dd < 1) {
        fprintf(stderr, "no data directories\n"); free(file); return 1;
    }

    DataDir export_dd;
    memcpy(&export_dd, file + dd_off, sizeof(DataDir));
    if (export_dd.VirtualAddress == 0 || export_dd.Size == 0) {
        fprintf(stderr, "no export directory in this PE\n");
        free(file); return 1;
    }

    uint32_t sec_table_off = opt_off + fh->SizeOfOptionalHeader;
    if (sec_table_off + fh->NumberOfSections * sizeof(PeSectionHeader) > fsize) {
        fprintf(stderr, "truncated section table\n"); free(file); return 1;
    }
    const PeSectionHeader *secs =
        (const PeSectionHeader *)(file + sec_table_off);
    uint16_t nsec = fh->NumberOfSections;

    uint32_t exp_foff = rva_to_foff(export_dd.VirtualAddress, secs, nsec);
    if (!exp_foff || exp_foff + sizeof(ExportDir) > fsize) {
        fprintf(stderr, "cannot map export directory to file\n");
        free(file); return 1;
    }
    const ExportDir *expd = (const ExportDir *)(file + exp_foff);

    uint32_t dllname_foff = rva_to_foff(expd->Name, secs, nsec);
    const char *dll_name = dllname_foff ? (const char *)(file + dllname_foff)
                                        : "<unknown>";

    printf("PE file  : %s\n", argv[1]);
    printf("DLL name : %s\n", dll_name);
    printf("Arch     : %s\n", arch_str);
    printf("Exports  : %u named, %u total\n\n",
           expd->NumberOfNames, expd->NumberOfFunctions);

    uint32_t fn_off  = rva_to_foff(expd->AddressOfFunctions,    secs, nsec);
    uint32_t nm_off  = rva_to_foff(expd->AddressOfNames,        secs, nsec);
    uint32_t ord_off = rva_to_foff(expd->AddressOfNameOrdinals, secs, nsec);

    if (!fn_off || !nm_off || !ord_off) {
        fprintf(stderr, "cannot map export arrays\n"); free(file); return 1;
    }

    const uint32_t *fn_rvas   = (const uint32_t *)(file + fn_off);
    const uint32_t *name_rvas = (const uint32_t *)(file + nm_off);
    const uint16_t *ordinals  = (const uint16_t *)(file + ord_off);

    SyscallEntry syscalls[MAX_SYSCALLS];
    int sc_count = 0;
    int hooked   = 0;
    int skipped  = 0;

    for (uint32_t i = 0; i < expd->NumberOfNames && sc_count < MAX_SYSCALLS; i++) {
        uint32_t n_foff = rva_to_foff(name_rvas[i], secs, nsec);
        if (!n_foff) continue;
        const char *fname = (const char *)(file + n_foff);

        int is_nt = (fname[0] == 'N' && fname[1] == 't');
        int is_zw = (fname[0] == 'Z' && fname[1] == 'w');
        if (!is_nt && !is_zw) continue;

        uint16_t ord = ordinals[i];
        if (ord >= expd->NumberOfFunctions) continue;
        uint32_t fn_rva  = fn_rvas[ord];
        uint32_t fn_foff = rva_to_foff(fn_rva, secs, nsec);
        if (!fn_foff || fn_foff + 8 > fsize) continue;

        const uint8_t *stub = file + fn_foff;

        uint32_t ssn = 0;
        int found    = 0;
        int is_hook  = 0;

        if (stub[0] == 0x4c && stub[1] == 0x8b && stub[2] == 0xd1 &&
            stub[3] == 0xb8) {
            memcpy(&ssn, stub + 4, 4);
            found = 1;
        } else if (stub[0] == 0x49 && stub[1] == 0x89 && stub[2] == 0xca &&
                   stub[3] == 0xb8) {
            /* gas sometimes emits this alternate mov r10, rcx encoding. */
            memcpy(&ssn, stub + 4, 4);
            found = 1;
        } else if (stub[0] == 0xb8) {
            memcpy(&ssn, stub + 1, 4);
            found = 1;
        } else if (stub[0] == 0xe9) {
            is_hook = 1;
            hooked++;
        } else {
            skipped++;
        }

        if (found || is_hook) {
            SyscallEntry *e = &syscalls[sc_count++];
            strncpy(e->name, fname, 255);
            e->name[255] = '\0';
            e->ssn    = found ? ssn : 0xFFFFFFFF;
            e->rva    = fn_rva;
            e->hooked = is_hook;
        }
    }

    qsort(syscalls, (size_t)sc_count, sizeof(SyscallEntry), cmp_ssn);

    printf("%-6s  %-8s  %-6s  %s\n",
           "SSN", "RVA", "Status", "Function");
    printf("%-6s  %-8s  %-6s  %s\n",
           "-----", "--------", "------", "--------");

    int clean_count = 0;
    for (int i = 0; i < sc_count; i++) {
        if (syscalls[i].hooked) {
            printf("  ????  0x%06x  HOOKED  %s\n",
                   syscalls[i].rva, syscalls[i].name);
        } else {
            printf("0x%04x  0x%06x  clean   %s\n",
                   syscalls[i].ssn, syscalls[i].rva, syscalls[i].name);
            clean_count++;
        }
    }

    printf("\n-------- Summary --------\n");
    printf("Total Nt/Zw exports : %d\n", sc_count + skipped);
    printf("Resolved SSNs         : %d\n", clean_count);
    if (hooked)
        printf("Hooked (EDR detour)   : %d\n", hooked);
    if (skipped)
        printf("Unrecognised stubs    : %d\n", skipped);
    if (clean_count > 0) {
        printf("SSN range             : 0x%04x -- 0x%04x\n",
               syscalls[0].ssn,
               syscalls[sc_count - 1].hooked ? 0 : syscalls[sc_count - 1].ssn);
    }

    free(file);
    return 0;
}
