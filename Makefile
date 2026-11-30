.PHONY: build build-windows test test-fuzz check-windows clean

build:
	mkdir -p bin
	go build -o bin/certops ./cmd/certops
	go build -o bin/certops-probe ./cmd/certops-probe

build-windows:
	mkdir -p bin
	GOOS=windows GOARCH=amd64 go build -o bin/certops.exe ./cmd/certops
	GOOS=windows GOARCH=amd64 go build -o bin/certops-probe.exe ./cmd/certops-probe

test:
	go test -race ./...

test-fuzz:
	go test -fuzz=FuzzParseApplicationHostConfig -fuzztime=5s ./internal/collectors/windows/iis
	go test -fuzz=FuzzParseNetshPortProxy -fuzztime=5s ./internal/collectors/network
	go test -fuzz=FuzzParseRenewalFile -fuzztime=5s ./internal/collectors/winacme

check-windows:
	GOOS=windows GOARCH=amd64 go vet ./...
	GOOS=windows GOARCH=amd64 go build ./...

clean:
	rm -rf bin/
