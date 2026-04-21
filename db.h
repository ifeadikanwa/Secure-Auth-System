#ifndef DB_H
#define DB_H

#define DATABASE_SIZE 10

typedef struct
{
    unsigned int userID;
    unsigned int salt;
    unsigned int passwordHash;
    int isLoggedIn;
} UserData;

int addUserWithPassword(unsigned int userID, unsigned int password);
void setUserLoginStatus(int index, int status);
int findUserIndex(unsigned int userID);
unsigned int getUserSalt(int index);
unsigned int getUserHash(int index);
unsigned int simpleHash(unsigned int password, unsigned int salt);
#endif