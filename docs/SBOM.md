# SBOM

`docs/sbom.cdx.json` (CycloneDX 1.5) and `docs/SBOM-table.md` list every Go module linked into the shipped binaries
(enforix-service, enforix-desktop, enforixctl, enforix-consolidator, licence-manager). All licences are MIT / BSD / ISC.

Regenerate for every release, from the exact binaries being shipped:

    go build -trimpath -o /tmp/lm ./cmd/licence-manager
    python3 scripts/sbom.py docs dist/windows-amd64/*.exe /tmp/lm

The MSI also bundles nothing third-party beyond these binaries. WebView2 is installed from Microsoft at setup time and is not redistributed.
