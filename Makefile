.PHONY: build-server build-client build-agent build-win64 build-linux build-all clean

APP_CLIENT := portway-client
APP_SERVER := portway-server
APP_AGENT := portway-agent
DIST := dist

# ==========================================
# SERVER BUILDS
# ==========================================
build-server-linux:
	mkdir -p $(DIST)
	CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
	go build -o $(DIST)/$(APP_SERVER)-linux-amd64 ./server/main

build-server-win64:
	mkdir -p $(DIST)
	CC=x86_64-w64-mingw32-gcc CGO_ENABLED=1 GOOS=windows GOARCH=amd64 \
	go build -o $(DIST)/$(APP_SERVER)-windows-amd64.exe ./server/main


# ==========================================
# CLIENT BUILDS (Fyne GUI)
# ==========================================
build-client-linux:
	mkdir -p $(DIST)
	CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
	go build -o $(DIST)/$(APP_CLIENT)-linux-amd64 ./client/main

build-client-win64:
	mkdir -p dist
	GOOS=windows GOARCH=amd64 CC=x86_64-w64-mingw32-gcc CGO_ENABLED=1 GOFLAGS="-ldflags=-extldflags=-static" \
	go build -o $(DIST)/$(APP_CLIENT)-windows-amd64.exe ./client/main


# ==========================================
# AGENT BUILDS (Reverse mTLS Tunnel Agent)
# ==========================================
build-agent-linux:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
	go build -o $(DIST)/$(APP_AGENT)-linux-amd64 ./agent/main

build-agent-win64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
	go build -o $(DIST)/$(APP_AGENT)-windows-amd64.exe ./agent/main


# ==========================================
# COMPOSITE TARGETS
# ==========================================
build-linux: build-server-linux build-client-linux build-agent-linux

build-win64: build-server-win64 build-client-win64 build-agent-win64

build-all: build-linux build-win64

clean:
	rm -rf $(DIST)