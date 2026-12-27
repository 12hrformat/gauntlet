#include <stdio.h>
#include <string.h>
#define MAX_INT 50
int power1(prime1);
int power2(prime2);
int mult(prime1, prime2);
int message(enter_num);
int encrypt(message);
int main(){
    int prime1;
    int prime2;
    int prime_sq1;
    int prime_sq2;
    int prime_mult
    char message[MAX_INT] = '\0';
    prime1 = prime2 = 0;
    prime_sq1 = prime_sq2 = 0;
    printf("Gauntlet ver1 encryption---\n");
    while (strlen(prime1) = 0 || strlen(prime2) ==0){
        printf("enter prime (first): ");
        scanf("%d", %prime1);
        printf("enter prime (second): ");
        scanf("%d", &prime2);
    }
    //printf("enter your message: ");
    //fgets(message, stdin);
    //message[strlen(message - 1)] = '\0';
    message();
    prime_sq1 = power1(prime1);
    prime_sq2 = power2(prime2);
    printf("square of prime1: %d", prime_sq1);
    printf("square of prime2: %d", prime_sq2);
    prime_mult = mult(prime_sq1, prime_sq2);
    printf("the mult of both primes is: %d", prime_mult);
    encrypt(message);
    printf("encrypted string is: %d", encrypt);
    return 0;
}

int power(prime1){
    b = prime1 * prime1;
    return b;
}
int power2(prime2){
    d = prime2 *prime2;
    return d;
}
int mult(prime_sq1, prime_sq2){
    c = num1 * num2;
    return c;
}
int message(){
    printf("which message do you want encoded? [hi, lol] (1, 2): ");
    switch{
        case 1{
            return 91;
            break;
        }
        case 2{
            return 81;
            break;
        }
    }
}
int encrypt(message, prime_mult){
    encrypt_to = message * prime_mult;
    return encrypt_to;

}
