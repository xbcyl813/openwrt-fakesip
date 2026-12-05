CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS ?=
LIBS ?= -lnetfilter_queue

TARGET = fakesip
SRCS = \
	globvar.c \
	ipv4ipt.c \
	ipv4nft.c \
	ipv4pkt.c \
	ipv6ipt.c \
	ipv6nft.c \
	ipv6pkt.c \
	logging.c \
	mainfun.c \
	nfqueue.c \
	nfrules.c \
	payload.c \
	process.c \
	rawsend.c \
	signals.c \
	srcinfo.c

OBJS = $(SRCS:.c=.o)

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS) $(LIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)