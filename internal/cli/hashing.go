package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/axrorback/server-setup/internal/hashing"
	"github.com/axrorback/server-setup/internal/ui"
)

func newHashingCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "hashing",
		Aliases: []string{"hash"},
		Short:   "Hash text and files, verify hashes, generate passwords",
		Example: "  axror hashing text 'hello' --algo sha256\n" +
			"  axror hashing text 'S3cret!' --algo argon2\n" +
			"  axror hashing file ./backup.tar.gz --algo sha512\n" +
			"  axror hashing verify '$2a$12$...' 'S3cret!'\n" +
			"  axror hashing genpass --length 32 --symbols",
		RunE: func(cmd *cobra.Command, _ []string) error { return runMenu(app, cmd, "Hashing") },
	}
	cmd.AddCommand(newHashTextCmd(app), newHashFileCmd(app), newVerifyCmd(app), newGenpassCmd(app))
	return cmd
}

func newHashTextCmd(app *App) *cobra.Command {
	var algo string
	cmd := &cobra.Command{
		Use:         "text <string>",
		Short:       "Hash text (md5, sha1, sha256, sha512, bcrypt, argon2)",
		Long:        "Hash text. Use \"-\" to read the text from stdin (avoids shell history).",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{"prompt": "Text to hash"},
		RunE: func(cmd *cobra.Command, args []string) error {
			text := args[0]
			if text == "-" {
				b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
				if err != nil {
					return err
				}
				text = strings.TrimRight(string(b), "\r\n")
			}
			h, err := hashing.HashText(algo, text)
			if err != nil {
				return err
			}
			if app.JSON {
				return app.PrintJSON(map[string]string{"algo": strings.ToLower(algo), "hash": h})
			}
			fmt.Fprintln(app.Out, h)
			return nil
		},
	}
	cmd.Flags().StringVarP(&algo, "algo", "a", hashing.SHA256, "algorithm: "+strings.Join(hashing.TextAlgorithms(), "|"))
	return cmd
}

func newHashFileCmd(app *App) *cobra.Command {
	var algo string
	cmd := &cobra.Command{
		Use:         "file <path>",
		Short:       "Compute a file checksum (md5, sha1, sha256, sha512)",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{"prompt": "File path"},
		RunE: func(_ *cobra.Command, args []string) error {
			sum, err := hashing.HashFile(algo, args[0])
			if err != nil {
				return err
			}
			if app.JSON {
				return app.PrintJSON(map[string]string{"algo": strings.ToLower(algo), "file": args[0], "hash": sum})
			}
			// sha256sum-compatible output
			fmt.Fprintf(app.Out, "%s  %s\n", sum, args[0])
			return nil
		},
	}
	cmd.Flags().StringVarP(&algo, "algo", "a", hashing.SHA256, "algorithm: "+strings.Join(hashing.DigestAlgorithms(), "|"))
	return cmd
}

// ErrMismatch makes `verify` exit non-zero on mismatch.
var ErrMismatch error = exitError{"hash does not match"}

func newVerifyCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "verify <hash> <input>",
		Short: "Verify a bcrypt/argon2 password or a file/text checksum",
		Long: "Verify input against a hash. bcrypt ($2a$/$2b$/$2y$) and argon2id ($argon2id$)\n" +
			"hashes are checked as passwords. Hex digests (md5/sha1/sha256/sha512) are\n" +
			"compared against the file at <input> when it exists, otherwise against the\n" +
			"text itself. Exits with status 1 on mismatch.",
		Args:        cobra.ExactArgs(2),
		Annotations: map[string]string{"prompt": "Hash|Password, text or file path"},
		RunE: func(_ *cobra.Command, args []string) error {
			v, err := hashing.Verify(args[0], args[1])
			if err != nil {
				return err
			}
			if app.JSON {
				if err := app.PrintJSON(v); err != nil {
					return err
				}
			} else if v.Match {
				ui.Success(app.Out, "match (%s%s)", v.Method, sourceSuffix(v.Source))
			} else {
				ui.Failure(app.Out, "no match (%s%s)", v.Method, sourceSuffix(v.Source))
			}
			if !v.Match {
				return ErrMismatch
			}
			return nil
		},
	}
}

func sourceSuffix(s string) string {
	if s == "" {
		return ""
	}
	return ", " + s
}

func newGenpassCmd(app *App) *cobra.Command {
	var (
		length  int
		symbols bool
		count   int
		token   int
	)
	cmd := &cobra.Command{
		Use:   "genpass",
		Short: "Generate secure random passwords or hex tokens",
		Args:  cobra.NoArgs,
		Example: "  axror hashing genpass --length 32 --symbols --count 3\n" +
			"  axror hashing genpass --token 32   # 64 hex chars",
		RunE: func(*cobra.Command, []string) error {
			if count < 1 || count > 1000 {
				return errors.New("--count must be between 1 and 1000")
			}
			out := make([]string, 0, count)
			for i := 0; i < count; i++ {
				var (
					s   string
					err error
				)
				if token > 0 {
					s, err = hashing.GenerateToken(token)
				} else {
					s, err = hashing.GeneratePassword(length, symbols)
				}
				if err != nil {
					return err
				}
				out = append(out, s)
			}
			if app.JSON {
				return app.PrintJSON(map[string]any{"passwords": out})
			}
			for _, s := range out {
				fmt.Fprintln(app.Out, s)
			}
			return nil
		},
	}
	cmd.Flags().IntVarP(&length, "length", "l", 24, "password length")
	cmd.Flags().BoolVarP(&symbols, "symbols", "s", false, "include symbols")
	cmd.Flags().IntVarP(&count, "count", "c", 1, "how many to generate")
	cmd.Flags().IntVar(&token, "token", 0, "generate a hex token of N random bytes instead")
	return cmd
}
