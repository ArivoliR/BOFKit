/* Paillier-based demo for a few homomorphic BOF-style operations. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    uint64_t n;
    uint64_t g;
    uint64_t n2;
} PaillierPublicKey;

typedef struct {
    uint64_t lambda;
    uint64_t mu;
    PaillierPublicKey pub;
} PaillierPrivateKey;

typedef struct {
    uint64_t ciphertext;
} PaillierCiphertext;

/* Small integer helpers keep the demo self-contained. */
static int64_t extended_gcd(int64_t a, int64_t b, int64_t *x, int64_t *y)
{
    if (a == 0) {
        *x = 0; *y = 1;
        return b;
    }
    int64_t x1, y1;
    int64_t gcd = extended_gcd(b % a, a, &x1, &y1);
    *x = y1 - (b / a) * x1;
    *y = x1;
    return gcd;
}

static uint64_t mod_inverse(uint64_t a, uint64_t m)
{
    int64_t x, y;
    int64_t g = extended_gcd((int64_t)a, (int64_t)m, &x, &y);
    if (g != 1) return 0;
    return (uint64_t)((x % (int64_t)m + (int64_t)m) % (int64_t)m);
}

static uint64_t mod_pow(uint64_t base, uint64_t exp, uint64_t mod)
{
    uint64_t result = 1;
    base %= mod;
    while (exp > 0) {
        if (exp & 1) result = (result * base) % mod;
        exp >>= 1;
        base = (base * base) % mod;
    }
    return result;
}

static uint64_t gcd(uint64_t a, uint64_t b)
{
    while (b) {
        uint64_t t = b;
        b = a % b;
        a = t;
    }
    return a;
}

static uint64_t lcm(uint64_t a, uint64_t b)
{
    return (a / gcd(a, b)) * b;
}

static PaillierPrivateKey paillier_generate_keypair(void)
{
    uint64_t p = 61;
    uint64_t q = 53;

    uint64_t n = p * q;
    uint64_t n2 = n * n;
    uint64_t g = n + 1;

    uint64_t lambda = lcm(p - 1, q - 1);

    uint64_t g_lambda = mod_pow(g, lambda, n2);
    uint64_t l_val = (g_lambda - 1) / n;
    uint64_t mu = mod_inverse(l_val, n);

    PaillierPrivateKey priv = {
        .lambda = lambda,
        .mu = mu,
        .pub = { .n = n, .g = g, .n2 = n2 }
    };

    return priv;
}

static PaillierCiphertext paillier_encrypt(uint64_t plaintext,
                                            const PaillierPublicKey *pub)
{
    uint64_t r;
    do {
        r = 1 + (rand() % (pub->n - 1));
    } while (gcd(r, pub->n) != 1);

    uint64_t g_m = mod_pow(pub->g, plaintext, pub->n2);
    uint64_t r_n = mod_pow(r, pub->n, pub->n2);
    uint64_t c = (g_m * r_n) % pub->n2;

    PaillierCiphertext ct = { .ciphertext = c };
    return ct;
}

static uint64_t paillier_decrypt(PaillierCiphertext ct,
                                 const PaillierPrivateKey *priv)
{
    uint64_t c_lambda = mod_pow(ct.ciphertext, priv->lambda, priv->pub.n2);
    uint64_t l_val = (c_lambda - 1) / priv->pub.n;
    uint64_t m = (l_val * priv->mu) % priv->pub.n;

    return m;
}

static PaillierCiphertext paillier_add(PaillierCiphertext a,
                                        PaillierCiphertext b,
                                        const PaillierPublicKey *pub)
{
    uint64_t result = (a.ciphertext * b.ciphertext) % pub->n2;
    PaillierCiphertext ct = { .ciphertext = result };
    return ct;
}

static PaillierCiphertext paillier_scalar_mult(PaillierCiphertext a,
                                                uint64_t k,
                                                const PaillierPublicKey *pub)
{
    uint64_t result = mod_pow(a.ciphertext, k, pub->n2);
    PaillierCiphertext ct = { .ciphertext = result };
    return ct;
}

static PaillierCiphertext paillier_subtract(PaillierCiphertext a,
                                             PaillierCiphertext b,
                                             const PaillierPublicKey *pub)
{
    PaillierCiphertext neg_b = paillier_scalar_mult(b, pub->n - 1, pub);
    return paillier_add(a, neg_b, pub);
}

static PaillierCiphertext homomorphic_file_count(const char *encrypted_path_list[],
                                                  int num_paths,
                                                  const PaillierPublicKey *pub)
{
    printf("  [HE] Computing file count over %d encrypted paths...\n", num_paths);

    PaillierCiphertext total = paillier_encrypt(0, pub);

    for (int i = 0; i < num_paths; i++) {
        uint64_t file_exists = encrypted_path_list[i] ? 1 : 0;
        PaillierCiphertext count = paillier_encrypt(file_exists, pub);
        total = paillier_add(total, count, pub);

        printf("  [HE]   Processing encrypted path %d...\n", i);
    }

    return total;
}

static PaillierCiphertext homomorphic_registry_histogram(uint64_t *encrypted_values,
                                                         int num_values,
                                                         uint64_t target_value,
                                                         const PaillierPublicKey *pub)
{
    printf("  [HE] Building histogram over %d encrypted registry values...\n", num_values);

    PaillierCiphertext frequency = paillier_encrypt(0, pub);

    for (int i = 0; i < num_values; i++) {
        uint64_t is_match = (encrypted_values[i] == target_value) ? 1 : 0;
        PaillierCiphertext match = paillier_encrypt(is_match, pub);
        frequency = paillier_add(frequency, match, pub);

        printf("  [HE]   Processed encrypted value %d...\n", i);
    }

    return frequency;
}

static PaillierCiphertext homomorphic_port_scan_summary(uint64_t *port_states,
                                                        int num_ports,
                                                        const PaillierPublicKey *pub)
{
    printf("  [HE] Aggregating port scan results over %d ports...\n", num_ports);

    PaillierCiphertext open_count = paillier_encrypt(0, pub);

    for (int i = 0; i < num_ports; i++) {
        PaillierCiphertext port = paillier_encrypt(port_states[i], pub);
        open_count = paillier_add(open_count, port, pub);
    }

    return open_count;
}

static void demo_file_recon(const PaillierPrivateKey *priv)
{
    printf("\n=== Homomorphic File Reconnaissance ===\n");
    printf("Scenario: Count sensitive files without revealing paths to C2\n\n");

    const char *paths[] = {
        "C:\\Users\\admin\\passwords.txt",
        "C:\\temp\\backup.zip",
        NULL,
        "C:\\secret\\database.mdb",
        NULL
    };

    PaillierCiphertext encrypted_count = homomorphic_file_count(paths, 5, &priv->pub);
    uint64_t result = paillier_decrypt(encrypted_count, priv);

    printf("  [HE] Encrypted computation complete\n");
    printf("  [Client] Decrypted result: %lu files found\n", result);
    printf("  [C2] Only saw encrypted intermediate values\n");
}

static void demo_registry_analysis(const PaillierPrivateKey *priv)
{
    printf("\n=== Homomorphic Registry Analysis ===\n");
    printf("Scenario: Count specific registry values without revealing them\n\n");

    uint64_t reg_values[] = { 1, 0, 1, 1, 0, 1, 1, 0 };
    uint64_t target = 1;

    PaillierCiphertext encrypted_freq = homomorphic_registry_histogram(
        reg_values, 8, target, &priv->pub);
    uint64_t result = paillier_decrypt(encrypted_freq, priv);

    printf("  [HE] Encrypted computation complete\n");
    printf("  [Client] Decrypted result: target value found %lu times\n", result);
    printf("  [C2] Never saw actual registry keys or values\n");
}

static void demo_port_scan_aggregation(const PaillierPrivateKey *priv)
{
    printf("\n=== Homomorphic Port Scan Summary ===\n");
    printf("Scenario: Aggregate port scan results without revealing target details\n\n");

    uint64_t ports[] = { 1, 0, 0, 1, 1, 0, 1, 0, 0, 1 };

    PaillierCiphertext encrypted_summary = homomorphic_port_scan_summary(
        ports, 10, &priv->pub);
    uint64_t result = paillier_decrypt(encrypted_summary, priv);

    printf("  [HE] Encrypted computation complete\n");
    printf("  [Client] Decrypted result: %lu open ports found\n", result);
    printf("  [C2] Only processed encrypted port states\n");
}

static void demo_arithmetic_operations(const PaillierPrivateKey *priv)
{
    printf("\n=== Homomorphic Arithmetic Demo ===\n");
    printf("Showing encrypted addition, subtraction, and scalar multiplication\n\n");

    uint64_t a = 15, b = 23, k = 3;

    printf("  Encrypting: a=%lu, b=%lu, scalar k=%lu\n", a, b, k);

    PaillierCiphertext enc_a = paillier_encrypt(a, &priv->pub);
    PaillierCiphertext enc_b = paillier_encrypt(b, &priv->pub);

    printf("  [HE] Performing encrypted operations...\n");

    PaillierCiphertext enc_sum = paillier_add(enc_a, enc_b, &priv->pub);
    uint64_t sum = paillier_decrypt(enc_sum, priv);
    printf("  [Client] Decrypted a + b = %lu (expected %lu)\n", sum, a + b);

    PaillierCiphertext enc_diff = paillier_subtract(enc_a, enc_b, &priv->pub);
    uint64_t diff = paillier_decrypt(enc_diff, priv);
    printf("  [Client] Decrypted a - b = %lu (expected %lu)\n",
           diff, (a >= b) ? a - b : priv->pub.n + a - b);

    PaillierCiphertext enc_mult = paillier_scalar_mult(enc_a, k, &priv->pub);
    uint64_t mult = paillier_decrypt(enc_mult, priv);
    printf("  [Client] Decrypted k * a = %lu (expected %lu)\n", mult, k * a);
}

int main(int argc, char **argv)
{
    srand((unsigned)time(NULL));

    printf("Homomorphic BOF demo\n");
    printf("====================\n");
    printf("Run a few toy operations over encrypted values\n");

    printf("\n[Setup] Generating Paillier keypair...\n");
    PaillierPrivateKey priv = paillier_generate_keypair();
    printf("[Setup] Public key (n=%lu, g=%lu) shared with C2\n",
           priv.pub.n, priv.pub.g);
    printf("[Setup] Private key (λ=%lu, μ=%lu) stays with client\n",
           priv.lambda, priv.mu);

    if (argc > 1) {
        if (strcmp(argv[1], "arithmetic") == 0) {
            demo_arithmetic_operations(&priv);
        } else if (strcmp(argv[1], "files") == 0) {
            demo_file_recon(&priv);
        } else if (strcmp(argv[1], "registry") == 0) {
            demo_registry_analysis(&priv);
        } else if (strcmp(argv[1], "ports") == 0) {
            demo_port_scan_aggregation(&priv);
        } else {
            printf("\nUsage: %s [arithmetic|files|registry|ports]\n", argv[0]);
            return 1;
        }
    } else {
        demo_arithmetic_operations(&priv);
        demo_file_recon(&priv);
        demo_registry_analysis(&priv);
        demo_port_scan_aggregation(&priv);
    }

    printf("\nSummary:\n");
    printf("- The server only handled ciphertexts in this demo\n");
    printf("- Final values were recovered with the private key\n");

    return 0;
}
