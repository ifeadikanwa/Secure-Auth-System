#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "dhke.h"


//DHKE functions for generating private keys, public keys, and session keys using the square and multiply algorithm for modular exponentiation

unsigned long generatePrivateKey()
{
    // generate a random number in the range (2, prime number - 2)
    return (rand() % (PRIME_NUMBER - 3)) + 2;
}

unsigned long generatePublicKey(unsigned long privateKey)
{
    // calculate (alpha^privateKey) mod prime number
    return squareAndMultiply(ALPHA, privateKey, PRIME_NUMBER);
}

unsigned long generateSessionKey(unsigned long receivedPublicKey, unsigned long privateKey)
{
    // this is the shared key that both parties will calculate and it should be the same
    // calculate (receivedPublicKey^privateKey) mod prime number
    return squareAndMultiply(receivedPublicKey, privateKey, PRIME_NUMBER);
}


// for doing accurate exponentiation with modulus
/*
author: Philippe Cesar Ramos (PhilCR)
source: https://github.com/PhilCR/Cryptography-Square-and-Multiply-modular-Exponentiation/blob/master/SMA.c

Input:  base element x, Exponent H, Modulus n
Output: Y = xˆH mod n 
Initialization: r = x 
*/
unsigned long squareAndMultiply(long x, long H, long n)
{

    unsigned long long r;
    int bin[32];
    int i;

    r = x;
    i = 0;

    /* Converts H in Binary */
    while (H > 0)
    {

        if (H % 2 == 0)
        {
            bin[i] = 0;
        }
        else
        {
            bin[i] = 1;
        }

        H = H / 2;
        i++;
    }

    i--; // t-1

    while (i > 0)
    {

        r = (r * r) % n;

        if (bin[--i] == 1)
        {
            r = (r * x) % n;
        }
    }

    return r;
}

