#include <stdio.h>
#include <stdlib.h>

// This is a simple utility function for printing an error message and exiting the program when a fatal error occurs.

void QuitWithError(char *errorMessage)
{
    perror(errorMessage);
    exit(1);
}