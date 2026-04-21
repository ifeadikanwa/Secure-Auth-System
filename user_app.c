#include <stdio.h>      /* for printf() and fprintf() */
#include <sys/socket.h> /* for socket(), connect(), sendto(), and recvfrom() */
#include <arpa/inet.h>  /* for sockaddr_in and inet_addr() */
#include <stdlib.h>     /* for atoi() and exit() */
#include <string.h>     /* for memset() */
#include <unistd.h>     /* for close() */
#include "quit_with_error.h"
#include "shared.h"
#include "aes_util.h"

int main()
{
    int userSocket;
    struct sockaddr_in userAddr;
    struct sockaddr_in serverAddr;
    struct sockaddr_in fromAddr;
    struct sockaddr_in totpaAddr;
    socklen_t fromAddrSize;
    int recvMsgSize;

    OPTAorUAtoSA msgToServer;
    SAtoUA msgFromServer;

    unsigned int userID;

    UAtoTOTPA msgToTOTPA;
    UAtoTOTPA msgFromTOTPA;
    unsigned long sessionKey;

    int choice;
    unsigned int password;

    unsigned int loggedInUserID = 0;
    int isLoggedIn = 0;

    printf("User App: starting...\n");

    // setup socket
    userSocket = socket(AF_INET, SOCK_DGRAM, 0);
    if (userSocket < 0)
    {
        QuitWithError("User App: socket() failed");
    }

    printf("User App: socket created successfully.\n");

    // bind user socket to its own port
    memset(&userAddr, 0, sizeof(userAddr));
    userAddr.sin_family = AF_INET;
    userAddr.sin_addr.s_addr = htonl(INADDR_ANY);
    userAddr.sin_port = htons(0);

    if (bind(userSocket, (struct sockaddr *)&userAddr, sizeof(userAddr)) < 0)
    {
        close(userSocket);
        QuitWithError("User App: bind() failed");
    }

    // set up TOTPA address
    memset(&totpaAddr, 0, sizeof(totpaAddr));
    totpaAddr.sin_family = AF_INET;
    totpaAddr.sin_port = htons(TOTPA_PORT);
    totpaAddr.sin_addr.s_addr = inet_addr(LOCALHOST);

    // set up server address
    memset(&serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(SERVER_PORT);
    serverAddr.sin_addr.s_addr = inet_addr(LOCALHOST);

    // main menu loop
    for (;;)
    {
        // menu
        printf("\nUser App Menu:\n");

        // show all options if there is no logged in user
        if (!isLoggedIn)
        {
            printf("1. Create Account\n");
            printf("2. Login\n");
            printf("3. Exit\n");
        }
        // show only exit option if there is logged in user
        else
        {
            printf("3. Exit\n");
        }

        // ask user for choice
        printf("Enter choice: ");
        scanf("%d", &choice);

        // exit the session if user chooses 3
        if (choice == 3)
        {
            // if the user is not logged in, we can just return to main menu without sending a logout message to the server
            if (!isLoggedIn)
            {
                printf("User App: no active session to exit.\n");
                continue;
            }

            // if the user is logged in we should send a logout message to the server before exiting

            printf("User App: ending session for userID %u...\n", loggedInUserID);

            msgToServer.messageType = logout;
            msgToServer.userID = loggedInUserID;
            msgToServer.publicKey = 0;
            memset(msgToServer.encryptedUserID, 0, sizeof(msgToServer.encryptedUserID));
            memset(msgToServer.encryptedPassword, 0, sizeof(msgToServer.encryptedPassword));

            // send logout message to server
            if (sendto(userSocket, &msgToServer, sizeof(msgToServer), 0,
                       (struct sockaddr *)&serverAddr, sizeof(serverAddr)) < 0)
            {
                close(userSocket);
                QuitWithError("User App: sendto() failed for logout");
            }

            printf("User App: sent logout for userID %u\n", loggedInUserID);

            // set isLoggedIn to 0 and currentUserID to 0 before exiting
            isLoggedIn = 0;
            loggedInUserID = 0;

            continue;
        }

        // we want to reprompt if the user enters an invalid choice
        if (choice != 1 && choice != 2)
        {
            printf("User App: invalid choice. Please try again.\n");
            continue;
        }

        // if the user chooses to create an account or login:

        // ask user for userID
        printf("User App: enter userID: ");
        scanf("%u", &userID);

        // build createAccount or login message to server
        if (choice == 1)
        {
            msgToServer.messageType = createAccount;
            printf("User App: starting create account for userID %u\n", userID);
        }
        else
        {
            msgToServer.messageType = login;
            printf("User App: starting login for userID %u\n", userID);
        }

        msgToServer.userID = userID;
        msgToServer.publicKey = 0;
        memset(msgToServer.encryptedUserID, 0, sizeof(msgToServer.encryptedUserID));
        memset(msgToServer.encryptedPassword, 0, sizeof(msgToServer.encryptedPassword));

        // send createAccount/login to server
        if (sendto(userSocket, &msgToServer, sizeof(msgToServer), 0,
                   (struct sockaddr *)&serverAddr, sizeof(serverAddr)) < 0)
        {
            close(userSocket);
            if (choice == 1)
            {
                QuitWithError("User App: sendto() failed for createAccount");
            }
            else
            {
                QuitWithError("User App: sendto() failed for login");
            }
        }

        if (choice == 1)
        {
            printf("User App: sent createAccount for userID %u\n", userID);
        }
        else
        {
            printf("User App: sent login for userID %u\n", userID);
        }

        printf("User App: waiting for requestPassword...\n");

        // keep handling server messages for createAccount/login request until we get a final confirm message
        for (;;)
        {
            // receive next message from server
            fromAddrSize = sizeof(fromAddr);
            recvMsgSize = recvfrom(userSocket, &msgFromServer, sizeof(msgFromServer), 0,
                                   (struct sockaddr *)&fromAddr, &fromAddrSize);

            if (recvMsgSize < 0)
            {
                close(userSocket);
                QuitWithError("User App: recvfrom() failed while waiting for server message");
            }

            // check if the message is requestPassword for the correct userID
            // remember: server may ask for the password again after a timeout and new DHKE run
            if (msgFromServer.messageTypeToUA == requestPassword &&
                msgFromServer.userID == userID)
            {
                printf("User App: received requestPassword for userID %u\n", msgFromServer.userID);

                // ask user  for password
                printf("User App: enter integer password: ");
                scanf("%u", &password);

                // ask TOTPA for latest session key
                msgToTOTPA.messageTypeUAtoTOTPA = getSessionKey;
                msgToTOTPA.userID = userID;
                msgToTOTPA.sessionKey = 0;

                if (sendto(userSocket, &msgToTOTPA, sizeof(msgToTOTPA), 0,
                           (struct sockaddr *)&totpaAddr, sizeof(totpaAddr)) < 0)
                {
                    close(userSocket);
                    QuitWithError("User App: sendto() failed for getSessionKey");
                }

                printf("User App: sent getSessionKey to TOTPA for userID %u\n", userID);
                printf("User App: waiting for sessionKeyResponse...\n");

                // receive sessionKeyResponse from TOTPA
                // we may receive other messages from the server while waiting for the sessionKeyResponse
                // so we need to keep receiving until we get the sessionKeyResponse from TOTPA for our userID
                for (;;)
                {

                    // receive message buffer so we can check if it is from TOTPA or the server app
                    // since both could be sending messages to the user app at this time 
                    // (TOTPA will send sessionKeyResponse and server may resend requestPassword)
                    uint8_t recvBuffer[256];

                    // receive next message (could be from server or TOTPA)
                    fromAddrSize = sizeof(fromAddr);
                    recvMsgSize = recvfrom(userSocket, recvBuffer, sizeof(recvBuffer), 0,
                                           (struct sockaddr *)&fromAddr, &fromAddrSize);

                    if (recvMsgSize < 0)
                    {
                        close(userSocket);
                        QuitWithError("User App: recvfrom() failed for sessionKeyResponse");
                    }

                    // first try reading it as a TOTPA message
                    memcpy(&msgFromTOTPA, recvBuffer, sizeof(UAtoTOTPA));

                    // make sure this packet is actually from TOTPA
                    if (recvMsgSize >= sizeof(UAtoTOTPA) &&
                        fromAddr.sin_port == htons(TOTPA_PORT) &&
                        fromAddr.sin_addr.s_addr == totpaAddr.sin_addr.s_addr &&
                        msgFromTOTPA.messageTypeUAtoTOTPA == sessionKeyResponse &&
                        msgFromTOTPA.userID == userID)
                    {
                        // if it is from TOTPA then it should be the session key
                        // store and exit loop
                        sessionKey = msgFromTOTPA.sessionKey;
                        printf("User App: received sessionKeyResponse from TOTPA for userID %u\n", msgFromTOTPA.userID);
                        printf("User App: received session key = %lu\n", sessionKey);
                        break;
                    }

                    // if it was not from TOTPA, try reading it as a server message
                    memcpy(&msgFromServer, recvBuffer, sizeof(SAtoUA));

                    // if we got another requestPassword from the server while already waiting for the session key,
                    // it is a duplicate request for the same step, so ignore it and keep waiting for TOTPA
                    if (recvMsgSize >= sizeof(SAtoUA) &&
                        fromAddr.sin_port == htons(SERVER_PORT) &&
                        fromAddr.sin_addr.s_addr == serverAddr.sin_addr.s_addr &&
                        msgFromServer.messageTypeToUA == requestPassword &&
                        msgFromServer.userID == userID)
                    {
                        printf("User App: received duplicate requestPassword while waiting for sessionKeyResponse, ignoring...\n");
                        continue;
                    }

                    // ignore any other unexpected message while waiting for TOTPA
                    printf("User App: received a different message while waiting for sessionKeyResponse, ignoring...\n");
                }

                // build responsePassword with the fresh session key
                msgToServer.messageType = responsePassword;
                msgToServer.userID = userID;
                msgToServer.publicKey = 0;
                encryptWithAES(userID, sessionKey, msgToServer.encryptedUserID);
                encryptWithAES(password, sessionKey, msgToServer.encryptedPassword);

                printf("User App: encrypted userID and password with session key.\n");

                // send responsePassword to server
                if (sendto(userSocket, &msgToServer, sizeof(msgToServer), 0,
                           (struct sockaddr *)&serverAddr, sizeof(serverAddr)) < 0)
                {
                    close(userSocket);
                    QuitWithError("User App: sendto() failed for responsePassword");
                }

                printf("User App: sent responsePassword for userID %u\n", userID);

                if (choice == 1)
                {
                    printf("User App: waiting for confirmCreateAccount or another requestPassword...\n");
                }
                else
                {
                    printf("User App: waiting for confirmLogin or another requestPassword...\n");
                }

                continue;
            }

            // check if the message is confirmCreateAccount or confirmLogin for the correct userID
            if (choice == 1)
            {
                if (msgFromServer.messageTypeToUA == confirmCreateAccount &&
                    msgFromServer.userID == userID)
                {
                    // check if account creation was successful or not based on the status field and print message
                    if (msgFromServer.status == success)
                    {
                        printf("User App: account creation successful for userID %u\n", userID);
                    }
                    else
                    {
                        printf("User App: account creation failed for userID %u\n", userID);
                    }
                    break;
                }
                else
                {
                    printf("User App: expected confirmCreateAccount or requestPassword but received a different message.\n");
                    break;
                }
            }
            else
            {
                // check if login was successful or not based on the status field and print message
                if (msgFromServer.messageTypeToUA == confirmLogin &&
                    msgFromServer.userID == userID)
                {
                    if (msgFromServer.status == success)
                    {
                        printf("User App: login successful for userID %u\n", userID);

                        // set the user as logged in by storing their userID and setting isLoggedIn to 1
                        loggedInUserID = userID;
                        isLoggedIn = 1;
                    }
                    else
                    {
                        printf("User App: login failed for userID %u\n", userID);
                    }
                    break;
                }
                else
                {
                    printf("User App: expected confirmLogin or requestPassword but received a different message.\n");
                    break;
                }
            }
        }
    }

    close(userSocket);
    return 0;
}