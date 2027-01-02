package cmd

import (
	"fmt"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/reporters"
	"github.com/cerberauth/jwtop/jwt"
	"github.com/cerberauth/jwtop/jwt/crack"
	"github.com/cerberauth/jwtop/jwt/crack/checkbase"
	"github.com/cerberauth/jwtop/jwt/exploit"
	jwtfuzz "github.com/cerberauth/jwtop/jwt/fuzz"
	"github.com/cerberauth/reportx"
	cobrareportx "github.com/cerberauth/x/cobrax/reportx"
	"github.com/cerberauth/x/reportx/harnessreport"
	"github.com/cerberauth/x/telemetryx"
	"github.com/cerberauth/x/telemetryx/scanmetrics"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel"
)

var (
	crackURL            string
	crackExpectedStatus int
	crackKey            string
	crackWordlist       string
	crackSecrets        []string
	crackWorkers        int
	crackDelay          time.Duration
	crackKidSQLTable    string
	crackKidPath        string
	crackTokenIn        string
	crackTokenName      string
	crackTokenPrefix    string
	crackExternalTools  externalToolFlags
	crackJKUServerAddr  string
	crackX5UServerAddr  string
	crackFuzz           bool
	crackFuzzMaxStrLen  int
	crackOtherAudToken  string
	crackOtherIssToken  string
	crackSigningKey     string
	crackMaxLifetime    time.Duration
	crackShortCircuit   string
	crackBudget         int
)

var crackOtelName = "github.com/cerberauth/jwtop/cmd/crack"

var crackCmd = &cobra.Command{
	Use:   "crack [token]",
	Short: "Analyse a JWT for vulnerabilities, optionally probing a live server",
	Long: `Analyse a JWT token for known vulnerabilities.

Without --url (offline mode), the token is analysed cryptographically:
  • alg=none        detect if the token already uses algorithm none
  • blank secret    detect if the token is signed with an empty HMAC secret
  • null signature  detect if the token has an empty signature segment
  • weak secret     dictionary brute-force of the HMAC signing secret

With --url (online mode), a probe is sent to the target URL for each exploit
technique and the server response determines whether the token is vulnerable:

  Authorization: Bearer <exploited-token>

A technique is VULNERABLE when the server responds with a status code that
differs from the baseline (the status returned for an invalid JWT).

--expected-status sets the baseline manually (e.g. 401). When omitted, a
first request is sent with the original token; if the server already rejects
it (non-2xx), --expected-status is required. Otherwise the baseline is
auto-detected by sending a deliberately invalid token.

Additional online-only techniques:
  algnone (×4)    alg=none with four common capitalisations
  hmacconfusion   re-sign using a public key as HMAC secret (requires --key)
  kidinjection    SQL injection and path traversal via the kid header
  jwkinjection    self-signed JWK embedded in the header (RSA/ECDSA only)
  jkuinjection    jku header pointed at a locally-served JWKS (requires
                  --jku-server-addr; RSA/ECDSA only)
  x5cinjection    self-signed certificate embedded in the header (RSA/ECDSA
                  only)
  x5uinjection    x5u header pointed at a locally-served certificate
                  (requires --x5u-server-addr; RSA/ECDSA only)

--fuzz adds claim-mutation fuzzing (online only), complementing the fixed
techniques above: every claim is mutated in turn — type confusion (number,
float, boolean, array, object), an oversized string, special characters
(SQL/command/template injection, XSS, path traversal, null bytes, CRLF,
format strings, Unicode overrides), and an explicit null — and each
response is compared against a reference response captured from the
original token. A mutation is flagged when the response diverges: a 5xx
status, a leaked stack trace/exception, or a body length far from the
reference's. --fuzz-max-string-len controls the oversized-string payload
length (default 10000).

By default the exploited JWT is sent as "Authorization: Bearer <token>".
Use --token-in/--token-name/--token-prefix to place it elsewhere, e.g. a
custom header, a cookie, a query parameter, or a form-encoded body field.

The token can be supplied as a positional argument or piped via stdin:

  jwtop crack <token> --url https://api.example.com/profile
  echo <token> | jwtop crack --url https://api.example.com/profile
  jwtop find --file page.html | jwtop crack

Use only against systems you own or have explicit written permission to test.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {

		ctx := cmd.Context()
		tokenString, err := readTokenArg(args)
		if err != nil {
			return telemetryx.Reason(err, "no-token")
		}

		reportExternalToolAvailability(cmd.Context(), crackExternalTools)

		var pemData []byte
		if crackKey != "" {
			var err error
			pemData, err = readKeyData(crackKey)
			if err != nil {
				return telemetryx.Reason(fmt.Errorf("reading key: %w", err), "key-read-error")
			}
		}

		var signingKey interface{}
		if crackSigningKey != "" {
			keyData, err := readKeyData(crackSigningKey)
			if err != nil {
				return telemetryx.Reason(fmt.Errorf("reading signing key: %w", err), "signing-key-read-error")
			}
			if signingKey, err = jwt.LoadPrivateKeyFromPEM(keyData); err != nil {
				return telemetryx.Reason(fmt.Errorf("parsing signing key: %w", err), "signing-key-read-error")
			}
		}

		candidates := exploit.WeakSecrets()
		if crackWordlist != "" {
			fromFile, err := exploit.SecretsFromFile(crackWordlist)
			if err != nil {
				return telemetryx.Reason(fmt.Errorf("reading wordlist: %w", err), "wordlist-read-error")
			}
			candidates = append(candidates, fromFile...)
		}
		candidates = append(candidates, crackSecrets...)

		// OpenTelemetry keeps the scan and check spans and timings for
		// observability; the product metrics go to Argvio.
		otelReporter, _ := reporters.NewOTelReporter(
			ctx,
			otel.Tracer(crackOtelName),
			telemetryx.GetMeterProvider().Meter(crackOtelName),
			reporters.WithPrefix("jwt.crack"),
		)

		sinks, cleanup, err := cobrareportx.SinksFromFlags(cmd)
		if err != nil {
			return err
		}
		defer cleanup()

		showAllFindings, err := cobrareportx.ShowAllFindingsFromFlags(cmd)
		if err != nil {
			return err
		}

		minConfidence, err := cobrareportx.MinConfidenceFromFlags(cmd)
		if err != nil {
			return err
		}

		switch harnessx.ShortCircuitMode(crackShortCircuit) {
		case harnessx.ShortCircuitOff, harnessx.ShortCircuitShadow, harnessx.ShortCircuitOn:
		default:
			return fmt.Errorf("invalid --short-circuit %q: want off, shadow or on", crackShortCircuit)
		}

		reportxReporter := harnessreport.New(ctx, harnessreport.Config{
			ToolName:        name,
			ToolVersion:     toolVersion,
			Title:           "JWT Security Scan",
			Sinks:           sinks,
			Checks:          crack.ReportChecks(),
			BaselineCheckID: crack.BaselineCheckID,
			ShowAllFindings: showAllFindings,
			MinConfidence:   minConfidence,
		})

		metricsReporter := scanmetrics.New(ctx, scanmetrics.Config{
			Checks:          crack.ReportChecks(),
			BaselineCheckID: crack.BaselineCheckID,
		})

		var externalEvents []checkbase.ExternalToolEvent
		results, _, err := crack.ProbeAll(ctx, tokenString, crack.ProbeOptions{
			URL:                crackURL,
			ExpectedStatus:     crackExpectedStatus,
			PublicKeyPEM:       pemData,
			Candidates:         candidates,
			Workers:            crackWorkers,
			Delay:              crackDelay,
			Reporters:          []harnessx.Reporter{otelReporter, reportxReporter, metricsReporter},
			KidSQLTable:        crackKidSQLTable,
			KidPath:            crackKidPath,
			ExternalTools:      crackExternalTools.toOptions(),
			ExternalToolEvents: &externalEvents,
			JKUServerAddr:      crackJKUServerAddr,
			X5UServerAddr:      crackX5UServerAddr,
			Fuzz:               crackFuzz,
			FuzzMaxStringLen:   crackFuzzMaxStrLen,
			OtherAudienceToken: crackOtherAudToken,
			OtherIssuerToken:   crackOtherIssToken,
			SigningKey:         signingKey,
			MaxTokenLifetime:   crackMaxLifetime,
			ShortCircuit:       harnessx.ShortCircuitMode(crackShortCircuit),
			Budget:             crackBudget,
			TokenLocation: crack.TokenLocation{
				In:     crackTokenIn,
				Name:   crackTokenName,
				Prefix: crackTokenPrefix,
			},
		})
		recordExternalToolEvents(ctx, otel.Tracer(crackOtelName), "crack.weaksecret", externalEvents)
		if err != nil {
			return telemetryx.Reason(fmt.Errorf("probing token: %w", err), "probe-error")
		}

		for _, r := range results {
			if r.Err != nil {
				cobrareportx.WriteStatus(cmd, fmt.Sprintf("[!] %s: %v\n", r.Name, r.Err))
			}
		}

		if err := reportxReporter.Err(); err != nil {
			return fmt.Errorf("reporting: %w", err)
		}

		vulnerable := 0
		for _, r := range results {
			if r.Vulnerable && reportx.Confidence(r.Confidence).AtLeast(minConfidence) {
				vulnerable++
			}
		}
		if vulnerable > 0 {
		} else {
			telemetryx.Exit(cmd, 1)
		}
		return nil
	},
}

func init() {
	crackCmd.Flags().StringVar(&crackURL, "url", "", "Target URL to probe (omit for offline analysis)")
	crackCmd.Flags().IntVar(&crackExpectedStatus, "expected-status", 0, "HTTP status the server returns for an invalid JWT (required when the token is already rejected)")
	crackCmd.Flags().StringVar(&crackKey, "key", "", "Path or URL to PEM public key for hmacconfusion (optional)")
	crackCmd.Flags().StringVar(&crackWordlist, "wordlist", "", "Path to newline-delimited wordlist for secret brute-force")
	crackCmd.Flags().StringArrayVar(&crackSecrets, "secret", nil, "Explicit candidate secret for brute-force (repeatable)")
	crackCmd.Flags().IntVar(&crackWorkers, "workers", 8, "Concurrent workers for secret brute-force")
	crackCmd.Flags().DurationVar(&crackDelay, "delay", 0, "Delay between probe requests to the target URL, e.g. \"200ms\" (default: no delay)")
	crackCmd.Flags().StringVar(&crackKidSQLTable, "kid-sql-table", "", "Table name for the kid SQL injection payload (default \""+exploit.DefaultKidSQLTable+"\")")
	crackCmd.Flags().StringVar(&crackKidPath, "kid-path", "", "File path for the kid path traversal payload (default \""+exploit.DefaultKidPathTraversalPayload+"\")")
	crackCmd.Flags().StringVar(&crackTokenIn, "token-in", "", "Where to place the exploited JWT: header, cookie, query, or body (default \"header\")")
	crackCmd.Flags().StringVar(&crackTokenName, "token-name", "", "Header/cookie/query/form-field name for the JWT (default \"Authorization\" for header, \"token\" otherwise)")
	crackCmd.Flags().StringVar(&crackTokenPrefix, "token-prefix", "", "Value prefix before the token, e.g. \"Bearer \" (default \"Bearer \" only for the default Authorization header)")
	crackCmd.Flags().StringVar(&crackJKUServerAddr, "jku-server-addr", "", "Bind address for a local JWKS server used by the jkuinjection check, e.g. \"0.0.0.0:8089\" (must be reachable by the target; check is skipped if unset)")
	crackCmd.Flags().StringVar(&crackX5UServerAddr, "x5u-server-addr", "", "Bind address for a local certificate server used by the x5uinjection check, e.g. \"0.0.0.0:8090\" (must be reachable by the target; check is skipped if unset)")
	crackCmd.Flags().BoolVar(&crackFuzz, "fuzz", false, "Enable claim-mutation fuzzing (type confusion, oversized strings, special characters, null) and flag responses that diverge from the baseline (requires --url)")
	crackCmd.Flags().IntVar(&crackFuzzMaxStrLen, "fuzz-max-string-len", jwtfuzz.DefaultMaxStringLen, "Length of the oversized-string payload used by --fuzz")
	crackCmd.Flags().StringVar(&crackOtherAudToken, "other-audience-token", "", "Validly signed token issued for another audience, sent by the audience_not_validated check")
	crackCmd.Flags().StringVar(&crackOtherIssToken, "other-issuer-token", "", "Validly signed token issued by another issuer of the same identity provider, sent by the issuer_not_validated check")
	crackCmd.Flags().StringVar(&crackSigningKey, "signing-key", "", "Path or URL to the PEM private key matching the token, used to re-sign tokens with modified claims (HMAC tokens use the cracked secret)")
	crackCmd.Flags().DurationVar(&crackMaxLifetime, "max-token-lifetime", checkbase.DefaultMaxTokenLifetime, "Token lifetime above which the long_lifetime check reports the token")
	crackCmd.Flags().StringVar(&crackShortCircuit, "short-circuit", string(harnessx.ShortCircuitOff), "Skip checks whose findings are already found: off, shadow (run everything and record what would be skipped) or on")
	crackCmd.Flags().IntVar(&crackBudget, "budget", 0, "Maximum number of requests the scan may send, cheapest and most useful checks first (0: no limit)")
	registerExternalToolFlags(crackCmd, &crackExternalTools)
	cobrareportx.RegisterFormatFlags(crackCmd)
	cobrareportx.RegisterTransportFlags(crackCmd)
	cobrareportx.RegisterConfidenceFlag(crackCmd)
}
