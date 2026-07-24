CC = gcc
CFLAGS = -Wall -Wextra -O2 -D_GNU_SOURCE -Iinclude
LDFLAGS = -lm

SRC = src/main.c src/detectors.c src/walker.c
BIN = fwpt

all: $(BIN)

$(BIN): $(SRC) include/fwpt.h
	$(CC) $(CFLAGS) -o $(BIN) $(SRC) $(LDFLAGS)

clean:
	rm -f $(BIN)
