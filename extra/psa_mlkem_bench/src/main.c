/* PSA (CRACEN) ML-KEM-768 + X25519 benchmark on nRF54L15. */
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <psa/crypto.h>

#define T0() uint32_t _t = k_cycle_get_32()
#define US() k_cyc_to_us_floor32(k_cycle_get_32() - _t)

static uint8_t ek[1184], ct[1088];

static psa_key_attributes_t ss_attr(void)
{
	psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_type(&a, PSA_KEY_TYPE_DERIVE);
	psa_set_key_bits(&a, 256);
	psa_set_key_usage_flags(&a, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&a, PSA_ALG_HKDF(PSA_ALG_SHA_256));
	return a;
}

int main(void)
{
	psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT, pa = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_attributes_t sa = ss_attr();
	psa_key_id_t kp = 0, pub = 0, ss1 = 0, ss2 = 0, x1 = 0, x2 = 0;
	uint8_t s1[32], s2[32], xp1[32], xp2[32], xs1[32], xs2[32];
	size_t l, l2;
	psa_status_t st;
	uint32_t kg, en, de, xkg, xsh;

	printk("PSA bench: init %d\n", psa_crypto_init());

	psa_set_key_type(&a, PSA_KEY_TYPE_ML_KEM_KEY_PAIR);
	psa_set_key_bits(&a, 768);
	psa_set_key_usage_flags(&a, PSA_KEY_USAGE_DECRYPT | PSA_KEY_USAGE_EXPORT);
	psa_set_key_algorithm(&a, PSA_ALG_ML_KEM);
	{ T0(); st = psa_generate_key(&a, &kp); kg = US(); }
	printk("ML-KEM-768 keygen: %d, %u us\n", st, kg);
	{ T0(); st = psa_export_public_key(kp, ek, sizeof(ek), &l); kg = US(); }
	printk("export ek (expands seed): %d len %u, %u us\n", st, (unsigned)l, kg);

	psa_set_key_type(&pa, PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY);
	psa_set_key_bits(&pa, 768);
	psa_set_key_usage_flags(&pa, PSA_KEY_USAGE_ENCRYPT);
	psa_set_key_algorithm(&pa, PSA_ALG_ML_KEM);
	st = psa_import_key(&pa, ek, l, &pub);
	printk("import ek: %d\n", st);
	{ T0(); st = psa_encapsulate(pub, PSA_ALG_ML_KEM, &sa, &ss1, ct, sizeof(ct), &l2); en = US(); }
	printk("ML-KEM-768 encaps: %d, %u us, ct %u\n", st, en, (unsigned)l2);
	{ T0(); st = psa_decapsulate(kp, PSA_ALG_ML_KEM, ct, l2, &sa, &ss2); de = US(); }
	printk("ML-KEM-768 decaps: %d, %u us\n", st, de);
	psa_export_key(ss1, s1, 32, &l);
	psa_export_key(ss2, s2, 32, &l);
	printk("ML-KEM shared secrets match: %s\n", memcmp(s1, s2, 32) ? "NO" : "yes");

	psa_key_attributes_t xa = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_type(&xa, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
	psa_set_key_bits(&xa, 255);
	psa_set_key_usage_flags(&xa, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&xa, PSA_ALG_ECDH);
	{ T0(); st = psa_generate_key(&xa, &x1); xkg = US(); }
	psa_generate_key(&xa, &x2);
	psa_export_public_key(x1, xp1, 32, &l);
	psa_export_public_key(x2, xp2, 32, &l);
	{ T0(); st = psa_raw_key_agreement(PSA_ALG_ECDH, x1, xp2, 32, xs1, 32, &l); xsh = US(); }
	psa_raw_key_agreement(PSA_ALG_ECDH, x2, xp1, 32, xs2, 32, &l);
	printk("X25519 keygen %u us, shared %d %u us, match %s\n", xkg, st, xsh,
	       memcmp(xs1, xs2, 32) ? "NO" : "yes");

	size_t unused;
	k_thread_stack_space_get(k_current_get(), &unused);
	printk("main stack used: %u of %u B\n", (unsigned)(CONFIG_MAIN_STACK_SIZE - unused),
	       CONFIG_MAIN_STACK_SIZE);
	printk("PSA bench done\n");
	return 0;
}
