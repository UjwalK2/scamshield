CC      := gcc
CFLAGS  := -Wall -Wextra -std=c11 -O2
GTK_FLAGS := $(shell pkg-config --cflags --libs gtk+-3.0 2>/dev/null)

.PHONY: all cli ui test clean

all: cli ui

cli: scamshield.c
	$(CC) $(CFLAGS) scamshield.c -o scamshield

ui: scamshield_ui.c scamshield_core.c scamshield_core.h
	@if [ -z "$(GTK_FLAGS)" ]; then \
		echo "Error: GTK 3 dev headers not found. Install with: sudo apt install libgtk-3-dev (Debian/Ubuntu) or sudo dnf install gtk3-devel (Fedora)"; \
		exit 1; \
	fi
	$(CC) $(CFLAGS) scamshield_ui.c scamshield_core.c -o scamshield-ui $(GTK_FLAGS)

test: test_core.c scamshield_core.c scamshield_core.h
	$(CC) $(CFLAGS) -Werror test_core.c scamshield_core.c -o test_core
	./test_core

clean:
	rm -f scamshield scamshield-ui test_core
