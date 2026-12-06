int mbedtls_sha256(const unsigned char *in, unsigned long len, unsigned char *out, int is224)
{
    for (int i = 0; i < 32; i++) out[i] = (unsigned char)(len + i + is224 + (in ? in[0] : 0));
    return 0;
}
