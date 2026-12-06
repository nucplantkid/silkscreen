static volatile unsigned char radio_fifo;
int hal_radio_send(const unsigned char *buf, int len)
{
    for (int i = 0; i < len; i++) radio_fifo = buf[i];
    return len;
}
