/*
 * randombytes_esp32.c — substitui terceiros/xmss-reference/randombytes.c
 * (que lê /dev/urandom) no build do ESP32.
 *
 * Só é usado por xmss_core_keypair(), que o spike de verificação NÃO chama;
 * existe para o link fechar. Usa o RNG de hardware do ESP32. Atenção: o
 * esp_fill_random só é criptograficamente forte com RF (Wi-Fi/BT) ativo ou
 * com o bootloader RNG habilitado — irrelevante aqui, pois o ESP32 não gera
 * chaves XMSS neste projeto (quem assina é o emissor).
 */
#include <stddef.h>
#include "esp_random.h"
#include "randombytes.h"

void randombytes(unsigned char *x, unsigned long long xlen)
{
    esp_fill_random(x, (size_t)xlen);
}
