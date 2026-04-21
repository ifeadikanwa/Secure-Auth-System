#ifndef SHARED_H
#define SHARED_H

#include <stdio.h>
#include <stdint.h>

// shared header file for defining constants, data structures, and message formats that are used by multiple files in the project.

#define PRIME_NUMBER 977
#define ALPHA 7

#define SERVER_PORT 8000
#define TOTPA_PORT 8001
#define LOCALHOST "127.0.0.1"

// UA to SA or TOTPA to SA
typedef enum
{
    registerTOTPA,
    acknowledgeRegister,
    createAccount,
    login,
    responsePassword,
    responseNewKey,
    logout
} MessageTypeToSA;

typedef struct
{
    MessageTypeToSA messageType;
    unsigned int userID;
    unsigned int publicKey;
    uint8_t encryptedUserID[16];
    uint8_t encryptedPassword[16];
} OPTAorUAtoSA;

// SA to TOTPA
typedef enum
{
    confirmRegister,
    requestNewKey
} MessageTypeToTOTPA;

typedef struct
{
    MessageTypeToTOTPA messageTypeToTOTPA;
    unsigned int userID;
    unsigned long publicKey;
} SAtoTOTPA;

// SA to UA
typedef enum
{
    success,
    fail
} Status;

typedef enum
{
    confirmCreateAccount,
    requestPassword,
    confirmLogin
} MessageTypeToUA;

typedef struct
{
    MessageTypeToUA messageTypeToUA;
    unsigned int userID;
    Status status;
} SAtoUA;

// UA to TOTPA
// for sending session key to UA from TOTPA after DHKE is completed between server app and TOTPA app
typedef enum
{
    getSessionKey,
    sessionKeyResponse
} MessageTypeUAtoTOTPA;

typedef struct
{
    MessageTypeUAtoTOTPA messageTypeUAtoTOTPA;
    unsigned int userID;
    unsigned long sessionKey;
} UAtoTOTPA;

#endif