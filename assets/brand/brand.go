// Package brand embeds the official ENFORIX artwork, unmodified.
package brand

import _ "embed"

//go:embed ENFORIX_Logo.png
var Logo []byte

//go:embed ENFORIX_Shield.png
var Shield []byte

const (
	MidnightNavy = "#102A43"
	SecurityTeal = "#24C7AD"
	Tagline      = "Enforce. Protect. Comply."
	Company      = "Ametecs India Private Limited"
	Website      = "https://enforix.in"
)
