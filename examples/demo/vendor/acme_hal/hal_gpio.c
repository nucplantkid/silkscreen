static volatile unsigned int gpio_reg;
void hal_gpio_init(void) { gpio_reg = 0x1; }
