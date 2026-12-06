int mbedtls_x509_crt_parse(void *chain, const unsigned char *buf, unsigned long len);
int mbedtls_ssl_handshake(void *ssl)
{
    static const unsigned char cert[] = "-----BEGIN CERTIFICATE-----";
    return mbedtls_x509_crt_parse(ssl, cert, sizeof cert);
}
