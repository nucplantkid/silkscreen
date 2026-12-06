/* Demo "bare-metal" firmware: one source tree, two SKUs.
 * SKU_PRO additionally uses TLS and the radio driver. */
void hal_gpio_init(void);
void hal_uart_write(const char *s);
int mbedtls_sha256(const unsigned char *in, unsigned long len, unsigned char *out, int is224);
#ifdef SKU_PRO
int hal_radio_send(const unsigned char *buf, int len);
int mbedtls_ssl_handshake(void *ssl);
#endif

void _start(void)
{
    unsigned char digest[32];
    hal_gpio_init();
    mbedtls_sha256((const unsigned char *)"fw", 2, digest, 0);
    hal_uart_write("boot\n");
#ifdef SKU_PRO
    mbedtls_ssl_handshake(0);
    hal_radio_send(digest, 32);
#endif
    for (;;) {
    }
}
