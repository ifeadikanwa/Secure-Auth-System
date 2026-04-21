#include <stdio.h>      /* for printf() and fprintf() */
#include <sys/socket.h> /* for socket() and bind() */
#include <arpa/inet.h>  /* for sockaddr_in and inet_ntoa() */
#include <stdlib.h>     /* for atoi() and exit() */
#include <string.h>     /* for memset() */
#include <unistd.h>     /* for close() */
#include <netinet/in.h>
#include <time.h>
#include "quit_with_error.h"
#include "dhke.h"
#include "shared.h"

int main()
{
    int totpaSocket;
    OPTAorUAtoSA msgToServer;
    SAtoTOTPA msgFromServer;

    struct sockaddr_in totpaAddr;
    struct sockaddr_in serverAddr;
    struct sockaddr_in fromAddr;

    socklen_t fromAddrSize;
    int recvMsgSize;

    unsigned int userID;

    unsigned long totpaPrivateKey = 0;
    unsigned long totpaPublicKey = 0;
    unsigned long sessionKey = 0;

    UAtoTOTPA msgFromUA;
    UAtoTOTPA msgToUA;

    printf("TOTPA App: starting...\n");

    // to make sure we get different random numbers each time the program runs I am seeding with the current time
    srand(time(NULL));

    // setup socket
    totpaSocket = socket(AF_INET, SOCK_DGRAM, 0);
    if (totpaSocket < 0)
    {
        QuitWithError("TOTPA App: socket() failed");
    }

    printf("TOTPA App: socket created successfully.\n");

    // bind TOTPA socket to its own port
    memset(&totpaAddr, 0, sizeof(totpaAddr));
    totpaAddr.sin_family = AF_INET;
    totpaAddr.sin_addr.s_addr = htonl(INADDR_ANY);
    totpaAddr.sin_port = htons(TOTPA_PORT);

    if (bind(totpaSocket, (struct sockaddr *)&totpaAddr, sizeof(totpaAddr)) < 0)
    {
        close(totpaSocket);
        QuitWithError("TOTPA App: bind() failed");
    }

    printf("TOTPA App: listening on port %d...\n", TOTPA_PORT);

    // set up server address
    memset(&serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(SERVER_PORT);
    serverAddr.sin_addr.s_addr = inet_addr(LOCALHOST);

    // ask for userID
    printf("TOTPA App: enter userID to register: ");
    scanf("%u", &userID);

    // create registerTOTPA message
    msgToServer.messageType = registerTOTPA;
    msgToServer.userID = userID;
    msgToServer.publicKey = 0;
    memset(msgToServer.encryptedUserID, 0, sizeof(msgToServer.encryptedUserID));
    memset(msgToServer.encryptedPassword, 0, sizeof(msgToServer.encryptedPassword));

    // send registerTOTPA to server
    if (sendto(totpaSocket, &msgToServer, sizeof(msgToServer), 0,
               (struct sockaddr *)&serverAddr, sizeof(serverAddr)) < 0)
    {
        close(totpaSocket);
        QuitWithError("TOTPA App: sendto() failed for registerTOTPA");
    }

    printf("TOTPA App: sent registerTOTPA for userID %u\n", userID);
    printf("TOTPA App: waiting for confirmRegister...\n");

    // receive confirmRegister from server
    fromAddrSize = sizeof(fromAddr);
    recvMsgSize = recvfrom(totpaSocket, &msgFromServer, sizeof(msgFromServer), 0,
                           (struct sockaddr *)&fromAddr, &fromAddrSize);

    if (recvMsgSize < 0)
    {
        close(totpaSocket);
        QuitWithError("TOTPA App: recvfrom() failed for confirmRegister");
    }

    // check if received message is confirmRegister for the correct userID
    if (msgFromServer.messageTypeToTOTPA == confirmRegister &&
        msgFromServer.userID == userID)
    {
        printf("TOTPA App: received confirmRegister for userID %u\n", msgFromServer.userID);
    }
    else
    {
        printf("TOTPA App: expected confirmRegister but received a different message.\n");
        close(totpaSocket);
        return 1;
    }

    // build acknowledgeRegister message
    msgToServer.messageType = acknowledgeRegister;
    msgToServer.userID = userID;
    msgToServer.publicKey = 0;
    memset(msgToServer.encryptedPassword, 0, sizeof(msgToServer.encryptedPassword));
    memset(msgToServer.encryptedUserID, 0, sizeof(msgToServer.encryptedUserID));

    // send acknowledgeRegister to server
    if (sendto(totpaSocket, &msgToServer, sizeof(msgToServer), 0,
               (struct sockaddr *)&serverAddr, sizeof(serverAddr)) < 0)
    {
        close(totpaSocket);
        QuitWithError("TOTPA App: sendto() failed for acknowledgeRegister");
    }

    printf("TOTPA App: sent acknowledgeRegister for userID %u\n", userID);
    printf("TOTPA App: three-way handshake completed.\n");

    // now wait indefinitely for requestNewKey from server or getSessionKey from user app
    for (;;)
    {
        // we may receive either a requestNewKey from the server app or a getSessionKey from the user app
        // so we read the message into a buffer first and then check which type it is
        uint8_t recvBuffer[256];

        printf("\nTOTPA App: waiting for requestNewKey or getSessionKey...\n");

        fromAddrSize = sizeof(fromAddr);
        recvMsgSize = recvfrom(totpaSocket, recvBuffer, sizeof(recvBuffer), 0,
                               (struct sockaddr *)&fromAddr, &fromAddrSize);

        if (recvMsgSize < 0)
        {
            close(totpaSocket);
            QuitWithError("TOTPA App: recvfrom() failed inside main loop");
        }

        // first try reading it as SAtoTOTPA
        memcpy(&msgFromServer, recvBuffer, sizeof(SAtoTOTPA));

        if (recvMsgSize >= sizeof(SAtoTOTPA) &&
            msgFromServer.messageTypeToTOTPA == requestNewKey &&
            msgFromServer.userID == userID)
        {
            printf("TOTPA App: received requestNewKey for userID %u\n", msgFromServer.userID);
            printf("TOTPA App: received server public key = %lu\n", msgFromServer.publicKey);

            // generate TOTPA private key and public key
            totpaPrivateKey = generatePrivateKey();
            printf("TOTPA App: generated TOTPA private key = %lu\n", totpaPrivateKey);

            totpaPublicKey = generatePublicKey(totpaPrivateKey);
            printf("TOTPA App: generated TOTPA public key = %lu\n", totpaPublicKey);

            // build responseNewKey message to server with TOTPA public key
            msgToServer.messageType = responseNewKey;
            msgToServer.userID = userID;
            msgToServer.publicKey = totpaPublicKey;
            memset(msgToServer.encryptedUserID, 0, sizeof(msgToServer.encryptedUserID));
            memset(msgToServer.encryptedPassword, 0, sizeof(msgToServer.encryptedPassword));

            // send responseNewKey to server
            if (sendto(totpaSocket, &msgToServer, sizeof(msgToServer), 0,
                       (struct sockaddr *)&serverAddr, sizeof(serverAddr)) < 0)
            {
                close(totpaSocket);
                QuitWithError("TOTPA App: sendto() failed for responseNewKey");
            }

            printf("TOTPA App: sent responseNewKey for userID %u with TOTPA public key %lu\n",
                   userID, totpaPublicKey);

            // generate the shared session key using DHKE
            sessionKey = generateSessionKey(msgFromServer.publicKey, totpaPrivateKey);
            printf("TOTPA App: generated session key = %lu\n", sessionKey);

            continue;
        }

        // if it was not an SAtoTOTPA requestNewKey then try reading it as UAtoTOTPA getSessionKey
        memcpy(&msgFromUA, recvBuffer, sizeof(UAtoTOTPA));

        if (recvMsgSize >= sizeof(UAtoTOTPA) &&
            msgFromUA.messageTypeUAtoTOTPA == getSessionKey &&
            msgFromUA.userID == userID)
        {
            printf("TOTPA App: received getSessionKey request from User App for userID %u\n", msgFromUA.userID);

            // build sessionKeyResponse message to UA with the session key
            msgToUA.messageTypeUAtoTOTPA = sessionKeyResponse;
            msgToUA.userID = userID;
            msgToUA.sessionKey = sessionKey;

            // send sessionKeyResponse to UA
            if (sendto(totpaSocket, &msgToUA, sizeof(msgToUA), 0,
                       (struct sockaddr *)&fromAddr, sizeof(fromAddr)) < 0)
            {
                close(totpaSocket);
                QuitWithError("TOTPA App: sendto() failed for sessionKeyResponse");
            }

            printf("TOTPA App: sent sessionKeyResponse to User App for userID %u\n", userID);
        }
        else
        {
            printf("TOTPA App: received an unexpected message.\n");
        }
    }

    close(totpaSocket);
    return 0;
}