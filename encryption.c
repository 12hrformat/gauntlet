
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>

#define MAX_INT 50

// Function declarations
int is_prime(int n);
int power1(int prime1);
int power2(int prime2);
int mult(int num1, int num2);
int message(char input[], int encoded[]);
void encrypt(int encoded[], int length, int prime_mult);

int main(void) {

    int prime1 = 0;
    int prime2 = 0;

    int prime_sq1;
    int prime_sq2;
    int prime_mult;

    char input[MAX_INT];
    int encoded[MAX_INT] = {0};

    int length;

    //clrsrc();

    printf("================================\n");
    printf("       GAUNTLET ENCRYPTION\n");
    printf("================================\n");

    // Prime input
    do {
        printf("Enter first prime: ");

        if (scanf("%d", &prime1) != 1) {
            printf("Invalid input.\n");
            return 1;
        }

        if (!is_prime(prime1)) {
            printf("Number is not prime. Try again.\n");
        }

    } while (!is_prime(prime1));

    do {
        printf("Enter second prime: ");

        if (scanf("%d", &prime2) != 1) {
            printf("Invalid input.\n");
            return 1;
        }

        if (!is_prime(prime2)) {
            printf("Number is not prime. Try again.\n");
        }

    } while (!is_prime(prime2));

    // Clear input buffer
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF);

    // Message input
    length = message(input, encoded);

    // Prime calculations
    prime_sq1 = power1(prime1);
    prime_sq2 = power2(prime2);
    
    sleep(1);

    printf("\nPrime 1 squared: %d\n", prime_sq1);
    sleep(2);
    printf("Prime 2 squared: %d\n", prime_sq2);
    sleep(2);

    prime_mult = mult(prime_sq1, prime_sq2);

    printf("Prime multiplication: %d\n", prime_mult);
    sleep(2);

    // Display substitution
    printf("\nAlphabet substitution:\n");

    for (int i = 0; i < length; i++) {
        printf("%d ", encoded[i]);
    }

    printf("\n");

    // Encryption
    encrypt(encoded, length, prime_mult);

    printf("\nEncrypted message:\n");

    for (int i = 0; i < length; i++) {
        printf("%d ", encoded[i]);
    }

    printf("\nPress enter to continue.");

    getchar();

    return 0;
}

// Prime validation
int is_prime(int n) {

    if (n < 2)
        return 0;

    for (int i = 2; i <= n / i; i++) {
        if (n % i == 0)
            return 0;
    }

    return 1;
}

// Square first prime
int power1(int prime1) {
    return prime1 * prime1;
}

// Square second prime
int power2(int prime2) {
    return prime2 * prime2;
}

// Multiply squared primes
int mult(int num1, int num2) {
    return num1 * num2;
}

// Read and encode message
int message(char input[], int encoded[]) {

    printf("\nEnter your message: ");

    if (fgets(input, MAX_INT, stdin) == NULL)
        return 0;

    int length = strcspn(input, "\n");
    input[length] = '\0';

    for (int i = 0; i < length; i++) {

        if (isalpha((unsigned char)input[i])) {

            encoded[i] = tolower((unsigned char)input[i]) - 'a' + 1;

        }
        else if (input[i] == ' ') {

            encoded[i] = 0;

        }
        else {

            encoded[i] = 0;

        }
    }

    return length;
}

// Encryption
void encrypt(int encoded[], int length, int prime_mult) {

    for (int i = 0; i < length; i++) {

        encoded[i] = encoded[i] * prime_mult;

    }
}
