#include <stdio.h>
#include <stdlib.h>
#include "db.h"

// This is a simple database for storing user data and utility functions to help manage it.


UserData userDB[DATABASE_SIZE];

int userCount = 0;

// add a user to the database
int addUserWithPassword(unsigned int userID, unsigned int password)
{
    unsigned int salt = rand() % 1000;
    unsigned int hash = simpleHash(password, salt);

    if (userCount >= DATABASE_SIZE)
    {
        printf("Database: database is full, cannot add more users.\n");
        return 0;
    }

    if (findUserIndex(userID) != -1)
    {
        printf("Database: user already exists.\n");
        return 0;
    }

    userDB[userCount].userID = userID;
    userDB[userCount].salt = salt;
    userDB[userCount].passwordHash = hash;
    userDB[userCount].isLoggedIn = 0;
    userCount++;

    printf("Database: added userID %u with salt %u and hash %u\n", userID, salt, hash);

    return 1;
}

// set the login status for a user by index, 1 for logged in, 0 for logged out
void setUserLoginStatus(int index, int status)
{
    userDB[index].isLoggedIn = status;
}

// find the index of a user in the database by userID, return -1 if not found
int findUserIndex(unsigned int userID)
{
    int i;
    for (i = 0; i < userCount; i++)
    {
        if (userDB[i].userID == userID)
        {
            return i;
        }
    }
    return -1;
}

// get the salt for a user by index
unsigned int getUserSalt(int index)
{
    return userDB[index].salt;
}

// get the password hash for a user by index
unsigned int getUserHash(int index)
{
    return userDB[index].passwordHash;
}

// simple hash function for password hashing
unsigned int simpleHash(unsigned int password, unsigned int salt)
{
    return (password + salt) % 100000;
}