# ==============================================================================
# Cross-Platform Makefile: Windows & Ubuntu / Linux
# ==============================================================================

ifeq ($(OS),Windows_NT)
    BIN_NAME = wifi-auto-login.exe
    BUILD = cargo build --release && copy target\release\wifi-auto-login.exe wifi-auto-login.exe /Y >nul
    RUN = start wifi-auto-login.exe
    DAEMON = start wifi-auto-login.exe --daemon
    CLEAN = cargo clean && if exist wifi-auto-login.exe del /f wifi-auto-login.exe && if exist wifi-auto-login.old.exe del /f wifi-auto-login.old.exe
else
    BIN_NAME = wifi-auto-login
    BUILD = cargo build --release && cp target/release/wifi-auto-login wifi-auto-login && chmod +x wifi-auto-login
    RUN = ./wifi-auto-login
    DAEMON = ./wifi-auto-login --daemon
    CLEAN = cargo clean && rm -f wifi-auto-login
endif

all: build

build:
	@echo [BUILDING] Compiling Rust release binary...
	@$(BUILD)
	@echo [SUCCESS] Binary created: $(BIN_NAME)

run: build
	@echo [RUNNING] Launching application...
	@$(RUN)

daemon: build
	@echo [RUNNING] Launching in background daemon mode...
	@$(DAEMON)

install: build
	@echo "Installing $(BIN_NAME) to /usr/local/bin/..."
	@sudo cp target/release/wifi-auto-login /usr/local/bin/wifi-auto-login
	@sudo chmod +x /usr/local/bin/wifi-auto-login
	@sudo /usr/local/bin/wifi-auto-login --daemon-start
	@echo "[SUCCESS] Installed and background service started in systemd."

uninstall:
	@echo "Stopping service and removing binary..."
	@sudo /usr/local/bin/wifi-auto-login --daemon-stop
	@sudo rm -f /usr/local/bin/wifi-auto-login
	@echo "[SUCCESS] Uninstalled."

clean:
	@$(CLEAN)
	@echo [CLEAN] Cleaned build artifacts.

.PHONY: all build run daemon install uninstall clean
