#include <string.h>
#include <stdint.h>
#include "aes.h"
#include "aes_util.h"

//Utility functions for encrypting and decrypting with AES 


// convert the session key to a 16 byte AES key
void convertSessionKeyToAESKey(unsigned long sessionKey, uint8_t aesKey[16])
{
    int i;

    for (i = 0; i < 16; i++)
    {
        aesKey[i] = ((uint8_t *)&sessionKey)[i % sizeof(sessionKey)];
    }
}

void encryptWithAES(unsigned int value, unsigned long sessionKey, uint8_t output[16])
{
    struct AES_ctx ctx;
    uint8_t aesKey[16];
    uint8_t block[16];

    // fill the block with zeros
    memset(block, 0, sizeof(block));

    // store the integer value in the last 4 bytes
    block[12] = (value >> 24) & 0xFF;
    block[13] = (value >> 16) & 0xFF;
    block[14] = (value >> 8) & 0xFF;
    block[15] = value & 0xFF;

    convertSessionKeyToAESKey(sessionKey, aesKey);
    AES_init_ctx(&ctx, aesKey);
    AES_ECB_encrypt(&ctx, block);

    memcpy(output, block, 16);
}

unsigned int decryptWithAES(uint8_t input[16], unsigned long sessionKey)
{
    struct AES_ctx ctx;
    uint8_t aesKey[16];
    uint8_t block[16];
    unsigned int value;

    memcpy(block, input, 16);

    convertSessionKeyToAESKey(sessionKey, aesKey);
    AES_init_ctx(&ctx, aesKey);
    AES_ECB_decrypt(&ctx, block);

    value = 0;
    value |= ((unsigned int)block[12] << 24);
    value |= ((unsigned int)block[13] << 16);
    value |= ((unsigned int)block[14] << 8);
    value |= ((unsigned int)block[15]);

    return value;
}