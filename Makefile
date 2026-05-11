
.PHONY: test

test:
	@go test -count=1 -timeout=1s -v ./...
