// Command keys generates the nine deterministic-name development signing keys
// used by the gorp-lab fixtures, then writes their public JWKS.
//
// Usage:
//
//	cd gorp-lab && go run ./keys [--keys-dir keys] [--force]
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gorp-lab/internal/labkeys"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keysDir := fs.String("keys-dir", "keys", "directory containing private/ and public/ key material")
	force := fs.Bool("force", false, "regenerate all signing keys even if valid keys already exist")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: keys [--keys-dir keys] [--force]\n\n")
		fmt.Fprintf(fs.Output(), "Generates 9 signing keys (PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87, EdDSA)\n")
		fmt.Fprintf(fs.Output(), "under keys-dir/private and writes the public JWKS to keys-dir/public/jwks.json.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "keys: unexpected arguments: %v\n", fs.Args())
		return 2
	}

	reused := false
	var keys []*labkeys.Key
	if !*force {
		existing, err := labkeys.LoadAll(*keysDir)
		if err == nil {
			keys = existing
			reused = true
		} else if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "keys: existing keys are invalid (%v); regenerating all keys\n", err)
		}
	}

	if !reused {
		specs := labkeys.Specs()
		keys = make([]*labkeys.Key, 0, len(specs))
		for _, spec := range specs {
			key, err := labkeys.GenerateKey(spec)
			if err != nil {
				fmt.Fprintf(stderr, "keys: %v\n", err)
				return 1
			}
			keys = append(keys, key)
		}
	}

	// Build and validate the public JWKS before touching any files.
	publicSet, err := labkeys.BuildPublicSet(keys)
	if err != nil {
		fmt.Fprintf(stderr, "keys: build public JWKS: %v\n", err)
		return 1
	}

	if !reused {
		for _, key := range keys {
			if err := labkeys.WritePrivateFile(*keysDir, key); err != nil {
				fmt.Fprintf(stderr, "keys: write private key: %v\n", err)
				return 1
			}
		}
	}
	labkeys.RestrictPrivatePermissions(*keysDir)

	jwksChanged, err := labkeys.WritePublicJWKS(*keysDir, publicSet)
	if err != nil {
		fmt.Fprintf(stderr, "keys: write public JWKS: %v\n", err)
		return 1
	}

	if reused {
		fmt.Fprintf(stdout, "Reusing %d valid signing keys in %s\n", len(keys), filepath.Clean(labkeys.PrivateDir(*keysDir)))
	} else {
		fmt.Fprintf(stdout, "Generated %d signing keys in %s\n", len(keys), filepath.Clean(labkeys.PrivateDir(*keysDir)))
	}
	for _, key := range keys {
		fmt.Fprintf(stdout, "  %-10s kid=%-14s type=%-10s file=%s\n",
			key.Spec.Name, key.Spec.Kid, key.Spec.Describe(), filepath.Clean(labkeys.PrivateKeyPath(*keysDir, key.Spec)))
	}
	if jwksChanged {
		fmt.Fprintf(stdout, "Wrote public JWKS with %d keys to %s\n", len(publicSet.Keys), filepath.Clean(labkeys.PublicJWKSPath(*keysDir)))
	} else {
		fmt.Fprintf(stdout, "Public JWKS unchanged with %d keys at %s\n", len(publicSet.Keys), filepath.Clean(labkeys.PublicJWKSPath(*keysDir)))
	}
	return 0
}
