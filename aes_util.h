#ifndef AES_UTIL_H
#define AES_UTIL_H

#include <stdint.h>

void convertSessionKeyToAESKey(unsigned long sessionKey, uint8_t aesKey[16]);
void encryptWithAES(unsigned int value, unsigned long sessionKey, uint8_t output[16]);
unsigned int decryptWithAES(uint8_t input[16], unsigned long sessionKey);

#endif