/*
 * tamanhos.c — expõe para o Python (ctypes) os tamanhos que as bibliotecas
 * de referência definem como macros (Falcon) ou calculam em runtime (XMSS).
 * Assim o wrapper Python não precisa reimplementar as fórmulas.
 *
 * Compilado junto com cada biblioteca por build_libs_host.sh:
 *   -DTAMANHOS_FALCON  -> entra em libfalcon_host.so
 *   -DTAMANHOS_XMSS    -> entra em libxmss_host.so
 */
#include <stddef.h>
#include <stdint.h>

#ifdef TAMANHOS_FALCON
#include "falcon.h"

size_t tam_falcon_pubkey(unsigned logn) { return FALCON_PUBKEY_SIZE(logn); }
size_t tam_falcon_privkey(unsigned logn) { return FALCON_PRIVKEY_SIZE(logn); }
size_t tam_falcon_sig_padded(unsigned logn) { return FALCON_SIG_PADDED_SIZE(logn); }
size_t tam_falcon_tmp_keygen(unsigned logn) { return FALCON_TMPSIZE_KEYGEN(logn); }
size_t tam_falcon_tmp_signdyn(unsigned logn) { return FALCON_TMPSIZE_SIGNDYN(logn); }
size_t tam_falcon_tmp_verify(unsigned logn) { return FALCON_TMPSIZE_VERIFY(logn); }
size_t tam_falcon_shake256_ctx(void) { return sizeof(shake256_context); }
#endif

#ifdef TAMANHOS_XMSS
#include "params.h"

/* Retorna 0 se o OID é válido; preenche os tamanhos SEM o prefixo de OID. */
int tam_xmss(uint32_t oid, unsigned long long *sig_bytes,
             unsigned long long *pk_bytes, unsigned long long *sk_bytes,
             unsigned long long *total_sigs)
{
    xmss_params p;
    if (xmss_parse_oid(&p, oid) != 0) {
        return -1;
    }
    *sig_bytes = p.sig_bytes;
    *pk_bytes = p.pk_bytes;
    *sk_bytes = p.sk_bytes;
    *total_sigs = 1ULL << p.full_height;
    return 0;
}
#endif
