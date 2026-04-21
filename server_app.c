#include <stdio.h>      /* for printf() and fprintf() */
#include <sys/socket.h> /* for socket() and bind() */
#include <arpa/inet.h>  /* for sockaddr_in and inet_ntoa() */
#include <stdlib.h>     /* for atoi() and exit() */
#include <string.h>     /* for memset() */
#include <unistd.h>     /* for close() */
#include <netinet/in.h>
#include <time.h>
#include <errno.h>
#include "quit_with_error.h"
#include "dhke.h"
#include "shared.h"
#include "aes_util.h"
#include "db.h"

int main()
{
    int serverSocket;
    OPTAorUAtoSA msgFromClient;
    SAtoTOTPA msgToTOTPA;
    struct sockaddr_in servAddr;
    struct sockaddr_in clientAddr;
    socklen_t clientAddrSize;
    struct sockaddr_in totpaAddr;
    int recvMsgSize;

    // 0 means no TOTPA registered yet
    int hasRegisteredTOTPA = 0;
    unsigned int registeredUserID = 0;

    // variables to keep track of pending user registration/login while waiting for TOTPA responses
    struct sockaddr_in pendingUserAddr;
    int hasPendingUserAddr = 0;
    int waitingForKey = 0;

    // variables to keep track of whether we are waiting for a responsePassword from the user app and which userID we are waiting for
    int waitingForResponsePassword = 0;
    unsigned int pendingUserID = 0;

    unsigned long serverPrivateKey = 0;
    unsigned long serverPublicKey = 0;
    unsigned long sessionKey = 0;

    SAtoUA msgToUser;
    unsigned int decryptedUserID = 0;
    unsigned int decryptedPassword = 0;

    // I added this variable to keep track of whether we are in the login flow or not
    // so that we can generate a new session key for login
    int isLoginMode = 0;

    printf("Server App: starting...\n");

    // to make sure we get different random numbers each time the program runs I am seeding with the current time
    srand(time(NULL));

    // setup my server socket
    serverSocket = socket(AF_INET, SOCK_DGRAM, 0);
    if (serverSocket < 0)
    {
        QuitWithError("Server App: socket() failed");
    }

    printf("Server App: socket created successfully.\n");

    // set up server address
    memset(&servAddr, 0, sizeof(servAddr));
    servAddr.sin_family = AF_INET;
    servAddr.sin_addr.s_addr = htonl(INADDR_ANY);
    servAddr.sin_port = htons(SERVER_PORT);

    // bind the socket to the port
    if (bind(serverSocket, (struct sockaddr *)&servAddr, sizeof(servAddr)) < 0)
    {
        close(serverSocket);
        QuitWithError("Server App: bind() failed");
    }

    printf("Server App: listening on port %d...\n", SERVER_PORT);

    //
    struct timeval timeout;

    // run the server indefinitely
    for (;;)
    {
        printf("\nServer App: waiting to receive message...\n");

        clientAddrSize = sizeof(clientAddr);

        // receive message from client
        recvMsgSize = recvfrom(serverSocket, &msgFromClient, sizeof(msgFromClient), 0,
                               (struct sockaddr *)&clientAddr, &clientAddrSize);

        // if there was an error with recvfrom
        if (recvMsgSize < 0)
        {

            // check if the recvfrom error was a timeout while waiting for the responsePassword from the user app
            // we want to restart the DHKE with TOTPA to get a fresh session key and ask the user app for the password again
            if ((errno == EAGAIN || errno == EWOULDBLOCK) && waitingForResponsePassword)
            {
                // this was a timeout while waiting for responsePassword
                printf("\nServer App: timeout waiting for responsePassword for userID %u\n", pendingUserID);

                // restart DHKE by asking TOTPA for a fresh key again
                serverPrivateKey = generatePrivateKey();
                printf("Server App: generated new server private key = %lu\n", serverPrivateKey);

                serverPublicKey = generatePublicKey(serverPrivateKey);
                printf("Server App: generated new server public key = %lu\n", serverPublicKey);

                // build requestNewKey message to send to TOTPA
                msgToTOTPA.messageTypeToTOTPA = requestNewKey;
                msgToTOTPA.userID = pendingUserID;
                msgToTOTPA.publicKey = serverPublicKey;

                if (sendto(serverSocket, &msgToTOTPA, sizeof(msgToTOTPA), 0,
                           (struct sockaddr *)&totpaAddr, sizeof(totpaAddr)) < 0)
                {
                    close(serverSocket);
                    QuitWithError("Server App: sendto() failed for requestNewKey after timeout");
                }

                printf("Server App: resent requestNewKey after timeout for userID %u\n", pendingUserID);

                waitingForKey = 1;
                waitingForResponsePassword = 0;
                hasPendingUserAddr = 1;

                continue;
            }

            close(serverSocket);
            QuitWithError("Server App: recvfrom() failed");
        }

        // message was received successfully, process it based on the message type:

        // check if message type is registerTOTPA
        if (msgFromClient.messageType == registerTOTPA)
        {
            printf("Server App: received registerTOTPA. userID = %u, TOTPA address:port = %s:%d\n",
                   msgFromClient.userID,
                   inet_ntoa(clientAddr.sin_addr),
                   ntohs(clientAddr.sin_port));

            // storing TOTPA address and userID so we can use later
            totpaAddr = clientAddr;
            hasRegisteredTOTPA = 1;
            registeredUserID = msgFromClient.userID;

            // setup message to send to TOTPA to confirm registration
            msgToTOTPA.messageTypeToTOTPA = confirmRegister;
            msgToTOTPA.userID = msgFromClient.userID;
            msgToTOTPA.publicKey = 0;

            // send the confirmRegister message to TOTPA
            if (sendto(serverSocket, &msgToTOTPA, sizeof(msgToTOTPA), 0,
                       (struct sockaddr *)&totpaAddr, sizeof(totpaAddr)) < 0)
            {
                close(serverSocket);
                QuitWithError("Server App: sendto() failed for confirmRegister");
            }
            else
            {
                printf("Server App: sent confirmRegister to TOTPA for userID %u\n", msgToTOTPA.userID);
            }
        }

        // check if message type is acknowledgeRegister
        else if (msgFromClient.messageType == acknowledgeRegister)
        {
            printf("Server App: received acknowledgeRegister from userID %u\n", msgFromClient.userID);

            // check if we have a registered TOTPA and the userID matches
            if (hasRegisteredTOTPA && msgFromClient.userID == registeredUserID)
            {
                printf("Server App: TOTPA registration completed successfully for userID %u\n",
                       msgFromClient.userID);
            }
            else
            {
                printf("Server App: acknowledgeRegister received but no matching TOTPA registration was found.\n");
            }
        }

        // check if message type is responseNewKey
        // TOTPA will send the responseNewKey message to the server app with its public key after the server app sends the requestNewKey message
        else if (msgFromClient.messageType == responseNewKey)
        {
            printf("Server App: received responseNewKey from userID %u\n", msgFromClient.userID);
            printf("Server App: received TOTPA public key = %u\n", msgFromClient.publicKey);

            // generate the shared session key
            sessionKey = generateSessionKey(msgFromClient.publicKey, serverPrivateKey);

            printf("Server App: generated session key = %lu\n", sessionKey);

            // if we were waiting for the session key to come back from TOTPA before we could respond to the user app
            // now is the time to respond to the user app with requestPassword so that it can send us the encrypted password to verify for login or account creation
            if (waitingForKey && hasPendingUserAddr)
            {
                // build requestPassword message to send to user app
                msgToUser.messageTypeToUA = requestPassword;
                msgToUser.userID = msgFromClient.userID;
                msgToUser.status = fail;

                if (sendto(serverSocket, &msgToUser, sizeof(msgToUser), 0,
                           (struct sockaddr *)&pendingUserAddr, sizeof(pendingUserAddr)) < 0)
                {
                    close(serverSocket);
                    QuitWithError("Server App: sendto() failed for requestPassword after responseNewKey");
                }

                printf("Server App: sent requestPassword after session key was generated for userID %u\n",
                       msgToUser.userID);

                // clear waiting for key flag since we have now responded to the user app
                waitingForKey = 0;

                // set the flag so we konw we are waiting for the responsePassword from the user app and store the userID we are waiting for
                waitingForResponsePassword = 1;
                pendingUserID = msgToUser.userID;

                // set timeout for 30 seconds to wait for the responsePassword from the user app
                timeout.tv_sec = 30;
                timeout.tv_usec = 0;

                // start the receive timeout for future recieve call
                if (setsockopt(serverSocket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
                {
                    close(serverSocket);
                    QuitWithError("Server App: setsockopt() failed for receive timeout");
                }
            }
        }

        // check if message type is createAccount
        else if (msgFromClient.messageType == createAccount)
        {
            // set the login mode flag to 0 because we are in the account creation flow not login flow
            isLoginMode = 0;

            printf("Server App: received createAccount from userID %u\n", msgFromClient.userID);

            // for account creation we need to have a registered TOTPA with matching userID
            if (!hasRegisteredTOTPA || msgFromClient.userID != registeredUserID)
            {
                printf("Server App: cannot continue createAccount because no matching TOTPA is registered.\n");
            }
            // if registered TOTPA exists with matching userID then we can continue with the DHKE to get a session key
            else
            {

                // genrete private key and public key for DHKE
                serverPrivateKey = generatePrivateKey();
                printf("Server App: generated server private key = %lu\n", serverPrivateKey);

                serverPublicKey = generatePublicKey(serverPrivateKey);
                printf("Server App: generated server public key = %lu\n", serverPublicKey);

                // build requestNewKey message to send to TOTPA
                msgToTOTPA.messageTypeToTOTPA = requestNewKey;
                msgToTOTPA.userID = msgFromClient.userID;
                msgToTOTPA.publicKey = serverPublicKey;

                // send requestNewKey to TOTPA to ask for a new session key for this createAccount request
                if (sendto(serverSocket, &msgToTOTPA, sizeof(msgToTOTPA), 0,
                           (struct sockaddr *)&totpaAddr, sizeof(totpaAddr)) < 0)
                {
                    close(serverSocket);
                    QuitWithError("Server App: sendto() failed for requestNewKey during createAccount");
                }

                printf("Server App: sent requestNewKey during createAccount for userID %u\n",
                       msgToTOTPA.userID);

                // store the user app address and set the waitingForKey flag so that we can continue when the responseNewKey comes back from TOTPA
                pendingUserAddr = clientAddr;
                hasPendingUserAddr = 1;
                waitingForKey = 1;

                printf("Server App: stored pending User App address for createAccount\n");
            }
        }

        // check if message type is responsePassword
        else if (msgFromClient.messageType == responsePassword)
        {
            printf("Server App: received responsePassword from userID %u\n", msgFromClient.userID);

            // ignore if we are not currently waiting for a responsePassword
            if (!waitingForResponsePassword)
            {
                printf("Server App: received responsePassword but not expecting one, ignoring...\n");
                continue;
            }

            // ignore if it's not coming from the userID we're waiting for
            if (msgFromClient.userID != pendingUserID)
            {
                printf("Server App: responsePassword userID mismatch, ignoring...\n");
                continue;
            }

            // decrypt the encrypted userID and password sent by the user app
            decryptedUserID = decryptWithAES(msgFromClient.encryptedUserID, sessionKey);
            decryptedPassword = decryptWithAES(msgFromClient.encryptedPassword, sessionKey);

            printf("Server App: decrypted userID = %u\n", decryptedUserID);
            printf("Server App: decrypted password = %u\n", decryptedPassword);

            // if decrypted userID does not match, this is likely a stale packet from an older session key
            // so ignore it and keep waiting for the correct responsePassword
            if (decryptedUserID != pendingUserID)
            {
                printf("Server App: decrypted userID does not match original userID.\n");
                printf("Server App: ignoring old or invalid responsePassword.\n");
                continue;
            }

            printf("Server App: decrypted userID matches original userID.\n");

            // clear the receive timeout since we got a correct responsePassword from the user app
            // this is so that we don't accidentally timeout while waiting for future messages
            timeout.tv_sec = 0;
            timeout.tv_usec = 0;

            if (setsockopt(serverSocket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
            {
                close(serverSocket);
                QuitWithError("Server App: setsockopt() failed while clearing receive timeout");
            }

            // build response message to send to user app
            if (isLoginMode)
            {
                msgToUser.messageTypeToUA = confirmLogin;
            }
            else
            {
                msgToUser.messageTypeToUA = confirmCreateAccount;
            }

            msgToUser.userID = msgFromClient.userID;

            // check if we are in login flow or account creation flow
            if (isLoginMode)
            {
                // we are in login flow, so we need to verify the password against the database
                int index = findUserIndex(msgFromClient.userID);

                if (index == -1)
                {
                    printf("Server App: user not found in database.\n");
                    msgToUser.status = fail;
                }
                else
                {
                    // use the index to get the salt and hash from the database
                    unsigned int salt = getUserSalt(index);
                    unsigned int storedHash = getUserHash(index);
                    unsigned int calculatedHash = simpleHash(decryptedPassword, salt);

                    // compare the calculated hash with the stored hash to verify the password
                    if (calculatedHash == storedHash)
                    {
                        printf("Server App: login successful.\n");
                        msgToUser.status = success;

                        // set the user's login status to 1 (logged in) in the database
                        setUserLoginStatus(index, 1);
                    }
                    else
                    {
                        printf("Server App: login failed because of incorrect password.\n");
                        msgToUser.status = fail;
                    }
                }
            }
            else
            {
                // we are in account creation flow, so we need to add the user to the database

                // check if user already exists in database, if so fail because we don't want duplicate users
                if (findUserIndex(msgFromClient.userID) != -1)
                {
                    printf("Server App: createAccount failed because user already exists.\n");
                    msgToUser.status = fail;
                }
                // add user to database
                else
                {
                    // store in database (handles the salting and hashing of the password)
                    int addToDatabaseResult;
                    addToDatabaseResult = addUserWithPassword(msgFromClient.userID, decryptedPassword);

                    // if successfully added to database, report success
                    if (addToDatabaseResult)
                    {
                        printf("Server App: stored userID %u to database\n", msgFromClient.userID);
                        msgToUser.status = success;
                    }
                    // else if failed, report failure
                    else
                    {
                        printf("Server App: failed to store user in database\n");
                        msgToUser.status = fail;
                    }
                }
            }

            // send confirmCreateAccount or confirmLogin to user app
            if (sendto(serverSocket, &msgToUser, sizeof(msgToUser), 0,
                       (struct sockaddr *)&clientAddr, sizeof(clientAddr)) < 0)
            {
                close(serverSocket);
                QuitWithError("Server App: sendto() failed for confirmCreateAccount or confirmLogin");
            }

            if (isLoginMode)
            {
                printf("Server App: sent confirmLogin for userID %u with status %d\n",
                       msgToUser.userID, msgToUser.status);
            }
            else
            {
                printf("Server App: sent confirmCreateAccount for userID %u with status %d\n",
                       msgToUser.userID, msgToUser.status);
            }

            // clear state related to waiting for responsePassword since we have now processed the correct responsePassword message
            waitingForResponsePassword = 0;
            pendingUserID = 0;
            hasPendingUserAddr = 0;
        }

        // check if message type is login
        else if (msgFromClient.messageType == login)
        {
            // set the login flow flag to 1 so that we know
            isLoginMode = 1;

            printf("Server App: received login from userID %u\n", msgFromClient.userID);

            // check if we have a registered TOTPA and the userID matches
            if (!hasRegisteredTOTPA || msgFromClient.userID != registeredUserID)
            {
                printf("Server App: login failed because no matching TOTPA registered.\n");
                continue;
            }

            // generate NEW DHKE keys (fresh session key for login)
            serverPrivateKey = generatePrivateKey();
            printf("Server App: generated server private key = %lu\n", serverPrivateKey);
            serverPublicKey = generatePublicKey(serverPrivateKey);
            printf("Server App: generated server public key = %lu\n", serverPublicKey);

            // ask TOTPA for new key
            msgToTOTPA.messageTypeToTOTPA = requestNewKey;
            msgToTOTPA.userID = msgFromClient.userID;
            msgToTOTPA.publicKey = serverPublicKey;

            if (sendto(serverSocket, &msgToTOTPA, sizeof(msgToTOTPA), 0,
                       (struct sockaddr *)&totpaAddr, sizeof(totpaAddr)) < 0)
            {
                close(serverSocket);
                QuitWithError("Server App: sendto() failed for requestNewKey during login");
            }

            printf("Server App: sent requestNewKey for login\n");

            pendingUserAddr = clientAddr;
            hasPendingUserAddr = 1;
            waitingForKey = 1;

            printf("Server App: stored pending User App address for login\n");
        }

        else if (msgFromClient.messageType == logout)
        {
            int index;

            printf("Server App: received logout from userID %u\n", msgFromClient.userID);

            // reset the server app session key because we are logging out
            sessionKey = 0;
            isLoginMode = 0;

            // reset timeout state because we are logging out
            waitingForResponsePassword = 0;
            pendingUserID = 0;

            timeout.tv_sec = 0;
            timeout.tv_usec = 0;

            if (setsockopt(serverSocket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
            {
                close(serverSocket);
                QuitWithError("Server App: setsockopt() failed while clearing timeout on logout");
            }

            index = findUserIndex(msgFromClient.userID);

            if (index == -1)
            {
                printf("Server App: logout received for unknown userID %u\n", msgFromClient.userID);
            }
            // if we found the user in the database, set their login status to 0 (logged out)
            else
            {
                setUserLoginStatus(index, 0);
                printf("Server App: userID %u logged out successfully\n", msgFromClient.userID);
            }

            // clear state related to waiting for responsePassword since we have now processed the logout message
            waitingForResponsePassword = 0;
            pendingUserID = 0;
            hasPendingUserAddr = 0;
        }

        // for other message types
        else
        {
            printf("Server App: received message type %d from userID %u\n",
                   msgFromClient.messageType, msgFromClient.userID);
        }
    }

    close(serverSocket);
    return 0;
}