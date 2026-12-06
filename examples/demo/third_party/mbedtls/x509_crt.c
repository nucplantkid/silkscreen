int mbedtls_x509_crt_parse(void *chain, const unsigned char *buf, unsigned long len)
{
    return chain && buf && len ? 0 : -1;
}
