CC = gcc
CFLAGS = -Wall -Wextra -O2 -D_GNU_SOURCE
LDFLAGS = -lm

SRC = src/main.c src/walker.c src/registry.c \
      src/detector_passwd.c src/detector_privkeys.c \
      src/detector_known_configs.c src/detector_entropy.c

BIN = fwpt

all: $(BIN)

$(BIN): $(SRC)
	$(CC) $(CFLAGS) -o $(BIN) $(SRC) $(LDFLAGS)

clean:
	rm -f $(BIN)

.PHONY: all clean
