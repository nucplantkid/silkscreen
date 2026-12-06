static volatile char uart_dr;
void hal_uart_write(const char *s) { while (*s) uart_dr = *s++; }
