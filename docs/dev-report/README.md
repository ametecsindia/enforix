# Development report + test-case specification

    ENFX_TEST_PG=... go test -p 1 -json ./... > /tmp/gotest.json
    go test -json ./... > /tmp/gotest-nopg.json          # (or Windows CI run)
    gh api repos/ametecsindia/enforix/actions/jobs/<windows job>/logs > /tmp/wlast.txt
    python3 docs/dev-report/gen.py /tmp/gotest.json /tmp/gotest-nopg.json /tmp/wlast.txt <run url> <commit> /tmp/devrep
    node docs/dev-report/pdf.js /tmp/devrep/dev-report.html out.pdf "Development Report · <date> · Confidential"
    python3 docs/dev-report/xlsx.py <same 5 args> ENFORIX-Test-Cases.xlsx
