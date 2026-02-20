CC=clang
CFLAGS=-std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude
DBGFLAGS=-std=c11 -Wall -Wextra -Wpedantic -g -fsanitize=address,undefined -Iinclude

all: fim

fim: src/main.o src/fim.o src/crypto.o
	$(CC) $(CFLAGS) -o $@ $^

debug: clean
	$(CC) $(DBGFLAGS) -c src/crypto.c -o src/crypto.o
	$(CC) $(DBGFLAGS) -c src/fim.c -o src/fim.o
	$(CC) $(DBGFLAGS) -c src/main.c -o src/main.o
	$(CC) $(DBGFLAGS) -o fim src/main.o src/fim.o src/crypto.o

clean:
	rm -f fim src/*.o
