#ifndef DHKE_H
#define DHKE_H

#include "shared.h"

unsigned long squareAndMultiply(long x, long H, long n);
unsigned long generatePrivateKey();
unsigned long generatePublicKey(unsigned long privateKey);
unsigned long generateSessionKey(unsigned long receivedPublicKey, unsigned long privateKey);

#endif