# Contributing

Issues and pull requests are welcome.

## Before you open a pull request

```bash
gofmt -l .                       # must print nothing
go vet ./...
go test ./...
shellcheck install.sh scripts/*.sh
python3 -m unittest discover -s tests
```

Tests that create real network interfaces run only in a private network
namespace (root needed):

```bash
sudo unshare --net --mount --propagation private bash tests/netns/kernel-matrix.sh
```

## Guidelines

- Keep changes small and focused; explain *why* in the commit message.
- The dashboard is one self-contained HTML file (`pkg/hub/ui/index.html`):
  no frameworks, no CDN.
- Keep the `ctunnel://` setup links and the stand-alone mode working.
- Never commit secrets, server addresses or test credentials.
- By contributing you agree that your work is licensed under AGPL-3.0, and you
  keep the attribution lines in `NOTICE` and the README intact.
