.PHONY: build-server build-client build-agent build-win64 build-linux build-all clean

APP_CLIENT := portway-client
APP_SERVER := portway-server
APP_AGENT := portway-agent
DIST := dist

# ==========================================
# SERVER BUILDS (Pure Go, multi-arch)
# ==========================================
build-server-linux-amd64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
	go build -o $(DIST)/$(APP_SERVER)-linux-amd64 ./server/main

build-server-linux-arm64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
	go build -o $(DIST)/$(APP_SERVER)-linux-arm64 ./server/main

build-server-win64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
	go build -o $(DIST)/$(APP_SERVER)-windows-amd64.exe ./server/main

build-server-win-arm64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 \
	go build -o $(DIST)/$(APP_SERVER)-windows-arm64.exe ./server/main

build-server-linux: build-server-linux-amd64 build-server-linux-arm64

build-server: build-server-linux build-server-win64 build-server-win-arm64


# ==========================================
# AGENT BUILDS (Pure Go, multi-arch)
# ==========================================
build-agent-linux-amd64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
	go build -o $(DIST)/$(APP_AGENT)-linux-amd64 ./agent/main

build-agent-linux-arm64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
	go build -o $(DIST)/$(APP_AGENT)-linux-arm64 ./agent/main

build-agent-win64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
	go build -o $(DIST)/$(APP_AGENT)-windows-amd64.exe ./agent/main

build-agent-win-arm64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 \
	go build -o $(DIST)/$(APP_AGENT)-windows-arm64.exe ./agent/main

build-agent-linux: build-agent-linux-amd64 build-agent-linux-arm64

build-agent: build-agent-linux build-agent-win64 build-agent-win-arm64


# ==========================================
# CLIENT BUILDS (Fyne GUI, requires CGo)
# ==========================================
build-client-linux-amd64:
	mkdir -p $(DIST)
	CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
	go build -o $(DIST)/$(APP_CLIENT)-linux-amd64 ./client/main

build-client-linux-arm64:
	mkdir -p $(DIST)
	CGO_ENABLED=1 GOOS=linux GOARCH=arm64 \
	go build -o $(DIST)/$(APP_CLIENT)-linux-arm64 ./client/main

build-client-linux: build-client-linux-amd64

build-client-win64:
	mkdir -p $(DIST)
	GOOS=windows GOARCH=amd64 CC=x86_64-w64-mingw32-gcc CGO_ENABLED=1 GOFLAGS="-ldflags=-extldflags=-static" \
	go build -o $(DIST)/$(APP_CLIENT)-windows-amd64.exe ./client/main


# ==========================================
# COMPOSITE TARGETS
# ==========================================
build-linux: build-server-linux build-agent-linux build-client-linux

build-win64: build-server-win64 build-server-win-arm64 build-agent-win64 build-agent-win-arm64 build-client-win64

build-all: build-linux build-win64

clean:
	rm -rf $(DIST)
