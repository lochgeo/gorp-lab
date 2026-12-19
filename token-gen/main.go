// Command token-gen prints one compact JWS access token on stdout. All
// diagnostics go to stderr; stdout contains only the token line.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"gorp-lab/internal/labkeys"
	"gorp-lab/internal/tokens"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("token-gen", flag.ContinueOnError)
	fs.SetOutput(stderr)

	alg := fs.String("alg", tokens.DefaultAlg, "JWS algorithm (PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87, EdDSA)")
	sub := fs.String("sub", tokens.DefaultSub, "subject claim")
	aud := fs.String("aud", tokens.DefaultAud, "audience claim")
	issuer := fs.String("issuer", tokens.DefaultIssuer, "issuer claim")
	expiresIn := fs.Duration("expires-in", tokens.DefaultExpiresIn, "token lifetime (positive duration)")
	scope := fs.String("scope", tokens.DefaultScope, "scope claim; split on whitespace and commas")
	clientID := fs.String("client-id", tokens.DefaultClientID, "client_id claim")
	tenantID := fs.String("tenant-id", "", "optional tenant_id claim")
	keysDir := fs.String("keys-dir", "keys", "directory containing private/ signing keys")
	invalidSignature := fs.Bool("invalid-signature", false, "tamper one signature byte while keeping valid JWS structure and length")
	expired := fs.Bool("expired", false, "emit a token that expired 5 minutes ago")
	wrongAudience := fs.Bool("wrong-audience", false, "set aud to wrong-audience")
	wrongIssuer := fs.Bool("wrong-issuer", false, "set iss to https://wrong-issuer.invalid")
	notYetValid := fs.Bool("not-yet-valid", false, "set nbf to now+5m and exp to nbf+expires-in")
	payloadPadBytes := fs.Int("payload-pad-bytes", 0, "add a synthetic app_data claim of this many bytes (fat-JWT scenario; 1024 = 1 KiB)")

	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: token-gen [flags]\n\nPrints one compact JWS token on stdout.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "token-gen: unexpected arguments: %v\n", fs.Args())
		return 2
	}

	spec, ok := labkeys.Lookup(*alg)
	if !ok {
		fmt.Fprintf(stderr, "token-gen: unsupported algorithm %q (supported: %s)\n", *alg, strings.Join(labkeys.SupportedAlgorithms(), ", "))
		return 1
	}
	if *expiresIn <= 0 {
		fmt.Fprintf(stderr, "token-gen: --expires-in must be positive, got %s\n", *expiresIn)
		return 1
	}
	if *payloadPadBytes < 0 {
		fmt.Fprintf(stderr, "token-gen: --payload-pad-bytes must be >= 0, got %d\n", *payloadPadBytes)
		return 1
	}
	if *expired && *notYetValid {
		fmt.Fprintln(stderr, "token-gen: --expired and --not-yet-valid are mutually exclusive")
		return 1
	}

	key, err := labkeys.LoadPrivate(*keysDir, spec.Name)
	if err != nil {
		fmt.Fprintf(stderr, "token-gen: load %s key: %v\n", spec.Name, err)
		return 1
	}

	token, err := tokens.Generate(key, tokens.GenerateOptions{
		Alg:              spec.Name,
		Sub:              *sub,
		Aud:              *aud,
		Issuer:           *issuer,
		ClientID:         *clientID,
		TenantID:         *tenantID,
		Scope:            tokens.ParseScope(*scope),
		ExpiresIn:        *expiresIn,
		InvalidSignature: *invalidSignature,
		Expired:          *expired,
		WrongAudience:    *wrongAudience,
		WrongIssuer:      *wrongIssuer,
		NotYetValid:      *notYetValid,
		PayloadPadBytes:  *payloadPadBytes,
	})
	if err != nil {
		fmt.Fprintf(stderr, "token-gen: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, token)
	return 0
}
