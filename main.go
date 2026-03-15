package main

// =============================================================================
// Aviator Platform — Black-Box Security Simulation (Go)
// =============================================================================
// PURPOSE : Simulate what a real attacker discovers starting from only a
//           public URL. Identifies weaknesses before real attackers do.
//
// PHASES  :
//   1. Endpoint Reconnaissance  — discover public API surface
//   2. WebSocket Recon          — passively collect live round data
//   3. Seed Analysis            — test crash predictability from public data
//   4. Bet Manipulation         — race conditions, boundary abuse
//   5. Information Leak         — sensitive data visible publicly
//   6. Report                   — ranked by exploitability
//
// USAGE   :
//   go run blackbox_sim.go -url https://yoursite.com
//   go run blackbox_sim.go -url https://yoursite.com -ws wss://yoursite.com/socket.io/?game=aviator -collect 500
//
// IMPORTANT : Run only against platforms you own or have written
//             authorisation to test.
// =============================================================================

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/ioutil"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

type Config struct {
	TargetURL string
	WSURL     string
	OutDir    string
	CollectN  int
	Verbose   bool
}

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

type ObservedRound struct {
	RoundID        string  `json:"roundId"`
	CrashPoint     float64 `json:"crashPoint"`
	ServerSeedHash string  `json:"serverSeedHash"`
	ServerSeed     string  `json:"serverSeed"`
	ClientSeed     string  `json:"clientSeed"`
	Nonce          int     `json:"nonce"`
	Timestamp      int64   `json:"timestamp"`
}

type AttackFinding struct {
	Phase        int    `json:"phase"`
	Severity     string `json:"severity"`
	Exploitable  bool   `json:"exploitable"`
	Title        string `json:"title"`
	HowToExploit string `json:"howToExploit"`
	Evidence     string `json:"evidence,omitempty"`
	Remediation  string `json:"remediation"`
}

type BlackBoxReport struct {
	Target         string          `json:"target"`
	RunAt          string          `json:"runAt"`
	RoundsObserved int             `json:"roundsObserved"`
	Findings       []AttackFinding `json:"findings"`
	ExploitableN   int             `json:"exploitableCount"`
	RiskScore      string          `json:"riskScore"`
	Passed         bool            `json:"passed"`
}

// ---------------------------------------------------------------------------
// PHASE 1 — ENDPOINT RECONNAISSANCE
// Discover what API surface is publicly visible with no credentials.
// ---------------------------------------------------------------------------

var commonEndpoints = []string{
	"/api/rounds/history",
	"/api/round/current",
	"/api/round/commitment",
	"/api/round/result",
	"/api/bet",
	"/api/bets",
	"/api/player/balance",
	"/api/player/history",
	"/api/stats",
	"/api/leaderboard",
	"/api/config",
	"/api/game/config",
	"/api/game/state",
	"/api/seed",
	"/api/seeds",
	"/api/provably-fair",
	"/api/fairness",
	"/socket.io/",
	"/ws",
	"/game",
	"/health",
	"/status",
	"/debug",
	"/admin",
	"/metrics",
	"/.env",
	"/config.json",
	"/app.js",
	"/main.js",
}

func phaseRecon(cfg Config) []AttackFinding {
	var findings []AttackFinding
	client := &http.Client{Timeout: 5 * time.Second}

	fmt.Println("\n  Probing public endpoints (no credentials)...")

	type result struct {
		path   string
		status int
		body   string
	}

	var mu sync.Mutex
	var results []result
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	for _, path := range commonEndpoints {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			url := cfg.TargetURL + p
			req, _ := http.NewRequest("GET", url, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; SecurityAudit/1.0)")
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()

			bodyBytes, _ := ioutil.ReadAll(resp.Body)
			body := string(bodyBytes)
			if len(body) > 300 {
				body = body[:300] + "..."
			}

			mu.Lock()
			results = append(results, result{p, resp.StatusCode, body})
			mu.Unlock()
		}(path)
	}
	wg.Wait()

	// Analyse results
	for _, r := range results {
		if r.status == 200 || r.status == 201 {
			sev := "INFO"
			exploitable := false
			howTo := ""
			remediation := ""

			// Sensitive endpoints
			switch {
			case strings.Contains(r.path, ".env"):
				sev = "CRITICAL"
				exploitable = true
				howTo = ".env file is publicly readable. Contains API keys, DB credentials, secrets."
				remediation = "Block .env via web server config. Never serve dotfiles."

			case strings.Contains(r.path, "admin"):
				sev = "HIGH"
				exploitable = true
				howTo = "Admin panel is publicly reachable. Attacker can attempt credential stuffing."
				remediation = "Restrict admin routes to internal network / VPN only."

			case strings.Contains(r.path, "debug") || strings.Contains(r.path, "metrics"):
				sev = "HIGH"
				exploitable = true
				howTo = "Debug/metrics endpoint exposes internal state, memory, stack traces."
				remediation = "Disable debug endpoints in production. Gate metrics behind auth."

			case strings.Contains(r.path, "config"):
				sev = "MEDIUM"
				exploitable = true
				howTo = "Config endpoint may expose house edge, seed config, or internal parameters."
				remediation = "Remove public config endpoints or strip sensitive fields."

			case strings.Contains(r.path, "seed"):
				sev = "HIGH"
				exploitable = true
				howTo = "Seed endpoint is public. If it returns current server seed (not just hash), crash points are predictable."
				remediation = "Only expose SHA256(serverSeed) pre-round. Never expose raw serverSeed before reveal."

			case strings.Contains(r.path, "history"):
				sev = "INFO"
				howTo = "Round history is public — expected for provably fair. Check for sensitive player data in response."
				remediation = "Ensure history endpoint strips player IDs, bet amounts, and session data."

			default:
				sev = "LOW"
				howTo = "Endpoint is publicly accessible. Review response for sensitive data."
				remediation = "Audit what data this endpoint returns. Add authentication if not needed publicly."
			}

			// Check for sensitive data in body
			sensitiveKeywords := []string{"seed", "password", "secret", "token", "key", "balance", "playerId", "email"}
			for _, kw := range sensitiveKeywords {
				if strings.Contains(strings.ToLower(r.body), kw) && sev == "INFO" {
					sev = "MEDIUM"
					exploitable = true
					howTo = fmt.Sprintf("Response contains sensitive keyword '%s'. May leak player or system data.", kw)
				}
			}

			findings = append(findings, AttackFinding{
				Phase:        1,
				Severity:     sev,
				Exploitable:  exploitable,
				Title:        fmt.Sprintf("Endpoint accessible: %s (HTTP %d)", r.path, r.status),
				HowToExploit: howTo,
				Evidence:     fmt.Sprintf("status=%d body_preview=%s", r.status, r.body[:min(100, len(r.body))]),
				Remediation:  remediation,
			})
		}
	}

	fmt.Printf("  Found %d accessible endpoints\n", len(findings))
	return findings
}

// ---------------------------------------------------------------------------
// PHASE 2 — WEBSOCKET PASSIVE RECON
// Connect as a normal player and collect round data passively.
// ---------------------------------------------------------------------------

var (
	observedRounds []ObservedRound
	roundsMu       sync.Mutex
	roundsReady    = make(chan struct{})
)

func phaseWebSocketRecon(cfg Config) []AttackFinding {
	var findings []AttackFinding

	if cfg.WSURL == "" {
		// Try to guess common WS URLs
		cfg.WSURL = strings.Replace(cfg.TargetURL, "https://", "wss://", 1)
		cfg.WSURL += "/socket.io/?game=aviator&EIO=4&transport=websocket"
	}

	fmt.Printf("\n  Connecting to WebSocket: %s\n", cfg.WSURL)
	fmt.Printf("  Collecting %d rounds passively...\n", cfg.CollectN)

	conn, _, err := websocket.DefaultDialer.Dial(cfg.WSURL, nil)
	if err != nil {
		findings = append(findings, AttackFinding{
			Phase:        2,
			Severity:     "INFO",
			Exploitable:  false,
			Title:        "WebSocket connection failed or not available at guessed URL",
			HowToExploit: "Attacker would manually find WS URL via browser DevTools Network tab.",
			Evidence:     fmt.Sprintf("tried=%s err=%v", cfg.WSURL, err),
			Remediation:  "Use -ws flag to specify exact WebSocket URL.",
		})
		return findings
	}
	defer conn.Close()

	// Try joining game
	joinMsg := map[string]interface{}{"event": "join_game", "game": "aviator"}
	conn.WriteJSON(joinMsg)

	// Check if WS requires auth
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var firstMsg map[string]interface{}
	err = conn.ReadJSON(&firstMsg)
	if err != nil {
		findings = append(findings, AttackFinding{
			Phase:        2,
			Severity:     "INFO",
			Exploitable:  false,
			Title:        "WebSocket requires authentication or uses different protocol",
			Remediation:  "Verify WS URL and protocol. If auth required — good, that reduces attack surface.",
		})
		return findings
	}

	// Check if auth was required
	if errMsg, ok := firstMsg["error"].(string); ok {
		if strings.Contains(strings.ToLower(errMsg), "auth") || strings.Contains(strings.ToLower(errMsg), "token") {
			findings = append(findings, AttackFinding{
				Phase:        2,
				Severity:     "INFO",
				Exploitable:  false,
				Title:        "WebSocket requires authentication — good",
				Evidence:     fmt.Sprintf("error=%s", errMsg),
				Remediation:  "Confirm token validation is server-side and cannot be bypassed.",
			})
			return findings
		}
	}

	// No auth required — collect rounds
	findings = append(findings, AttackFinding{
		Phase:        2,
		Severity:     "MEDIUM",
		Exploitable:  true,
		Title:        "WebSocket accessible without authentication",
		HowToExploit: "Attacker can connect anonymously and collect unlimited round data for seed analysis.",
		Remediation:  "Require a session token to join the game WebSocket. Even a guest token limits bulk scraping.",
	})

	// Collect rounds
	conn.SetReadDeadline(time.Now().Add(120 * time.Second))
	collected := 0
	seedHashSeen := false
	seedRevealedEarly := false

	for collected < cfg.CollectN {
		var msg map[string]interface{}
		if err := conn.ReadJSON(&msg); err != nil {
			break
		}

		event, _ := msg["event"].(string)

		switch event {
		case "round_result", "game_result", "crash":
			round := ObservedRound{
				Timestamp: time.Now().Unix(),
			}
			if id, ok := msg["roundId"].(string); ok {
				round.RoundID = id
			}
			if cp, ok := msg["crashPoint"].(float64); ok {
				round.CrashPoint = cp
			}
			if ss, ok := msg["serverSeed"].(string); ok {
				round.ServerSeed = ss
				// Server seed revealed at round end — expected for provably fair
			}
			if cs, ok := msg["clientSeed"].(string); ok {
				round.ClientSeed = cs
			}
			if n, ok := msg["nonce"].(float64); ok {
				round.Nonce = int(n)
			}
			if hash, ok := msg["serverSeedHash"].(string); ok {
				round.ServerSeedHash = hash
				seedHashSeen = true
			}

			roundsMu.Lock()
			observedRounds = append(observedRounds, round)
			roundsMu.Unlock()
			collected++
			fmt.Printf("\r  Collected %d/%d rounds...", collected, cfg.CollectN)

		case "round_start", "game_start", "new_round":
			// Check if server seed or raw seed is leaked at round START (before crash)
			if ss, ok := msg["serverSeed"].(string); ok && ss != "" {
				seedRevealedEarly = true
				_ = ss
			}
		}
	}

	fmt.Println()

	if seedRevealedEarly {
		findings = append(findings, AttackFinding{
			Phase:        2,
			Severity:     "CRITICAL",
			Exploitable:  true,
			Title:        "Server seed revealed BEFORE round ends",
			HowToExploit: "Attacker receives serverSeed in round_start event. They compute HMAC-SHA256 to get exact crash point before betting closes. They bet maximum, cash out just before crash every round.",
			Evidence:     "serverSeed field present in round_start/new_round WebSocket event",
			Remediation:  "NEVER send raw serverSeed before round ends. Only send SHA256(serverSeed) pre-round. Reveal serverSeed only in round_result.",
		})
	}

	if seedHashSeen {
		findings = append(findings, AttackFinding{
			Phase:        2,
			Severity:     "INFO",
			Exploitable:  false,
			Title:        "Server seed hash (commitment) visible in WebSocket — expected",
			HowToExploit: "Hash alone cannot be reversed. This is correct provably fair behaviour.",
			Remediation:  "Confirm hash is SHA256(serverSeed) and serverSeed is only sent post-round.",
		})
	}

	fmt.Printf("  Collected %d rounds from WebSocket\n", collected)
	return findings
}

// ---------------------------------------------------------------------------
// PHASE 3 — SEED & CRASH PREDICTION ANALYSIS
// Using only publicly observed data, can we predict future crashes?
// ---------------------------------------------------------------------------

func hashToCrash(hash string) float64 {
	if len(hash) < 8 {
		return 1.0
	}
	val, err := strconv.ParseUint(hash[:8], 16, 64)
	if err != nil {
		return 1.0
	}
	const maxVal = float64(0xFFFFFFFF)
	fval := float64(val)
	if fval >= maxVal {
		return 1.0
	}
	result := (maxVal / (maxVal - fval)) * 0.99
	if result < 1.0 {
		return 1.0
	}
	return math.Round(result*100) / 100
}

func verifyCrash(serverSeed, clientSeed string, nonce int, recorded float64) (bool, float64) {
	msg := fmt.Sprintf("%s-%d", clientSeed, nonce)
	h := hmac.New(sha256.New, []byte(serverSeed))
	h.Write([]byte(msg))
	hash := hex.EncodeToString(h.Sum(nil))
	computed := hashToCrash(hash)
	return math.Abs(computed-recorded) < 0.01, computed
}

func phaseSeedAnalysis(cfg Config) []AttackFinding {
	var findings []AttackFinding

	roundsMu.Lock()
	rounds := make([]ObservedRound, len(observedRounds))
	copy(rounds, observedRounds)
	roundsMu.Unlock()

	if len(rounds) < 10 {
		findings = append(findings, AttackFinding{
			Phase:        3,
			Severity:     "INFO",
			Exploitable:  false,
			Title:        "Not enough rounds collected for seed analysis",
			Remediation:  "Increase -collect value to 200+ for meaningful analysis.",
		})
		return findings
	}

	fmt.Printf("\n  Analysing %d observed rounds for predictability...\n", len(rounds))

	// 3a. Check if nonces are sequential and predictable
	nonceSequential := true
	for i := 1; i < len(rounds); i++ {
		if rounds[i].Nonce != rounds[i-1].Nonce+1 {
			nonceSequential = false
			break
		}
	}

	if nonceSequential && len(rounds) > 5 {
		findings = append(findings, AttackFinding{
			Phase:        3,
			Severity:     "MEDIUM",
			Exploitable:  true,
			Title:        "Nonces are strictly sequential and predictable",
			HowToExploit: "Attacker knows next nonce = current + 1. Combined with clientSeed, only serverSeed is unknown. Reduces brute force space significantly.",
			Evidence:     fmt.Sprintf("rounds[0].nonce=%d rounds[n].nonce=%d all sequential", rounds[0].Nonce, rounds[len(rounds)-1].Nonce),
			Remediation:  "Nonces being sequential is acceptable IF serverSeed is rotated regularly. Ensure serverSeed rotation every N rounds.",
		})
	}

	// 3b. Check if client seed is static (never changes)
	clientSeeds := make(map[string]bool)
	for _, r := range rounds {
		if r.ClientSeed != "" {
			clientSeeds[r.ClientSeed] = true
		}
	}
	if len(clientSeeds) == 1 {
		findings = append(findings, AttackFinding{
			Phase:        3,
			Severity:     "HIGH",
			Exploitable:  true,
			Title:        "Client seed never changes across observed rounds",
			HowToExploit: "Static clientSeed + predictable nonce means only serverSeed varies. Attacker can attempt to brute-force next serverSeed using pattern from revealed seeds.",
			Evidence:     fmt.Sprintf("unique_client_seeds=%d over %d rounds", len(clientSeeds), len(rounds)),
			Remediation:  "Rotate clientSeed every round or every session. Use a new random clientSeed per player per game session.",
		})
	}

	// 3c. HMAC verification — are revealed seeds actually valid?
	verifiedCount := 0
	mismatchCount := 0
	for _, r := range rounds {
		if r.ServerSeed == "" || r.ClientSeed == "" {
			continue
		}
		ok, _ := verifyCrash(r.ServerSeed, r.ClientSeed, r.Nonce, r.CrashPoint)
		if ok {
			verifiedCount++
		} else {
			mismatchCount++
		}
	}

	total := verifiedCount + mismatchCount
	if total > 0 {
		verifyRate := float64(verifiedCount) / float64(total) * 100
		if verifyRate < 95 {
			findings = append(findings, AttackFinding{
				Phase:        3,
				Severity:     "CRITICAL",
				Exploitable:  true,
				Title:        "Revealed seeds do not match crash points — provably fair is broken",
				HowToExploit: "Attacker can prove to regulators and players that results are not generated from the published seeds. Platform is provably unfair.",
				Evidence:     fmt.Sprintf("verified=%d mismatched=%d rate=%.1f%%", verifiedCount, mismatchCount, verifyRate),
				Remediation:  "Fix crash generation formula to use standard HMAC-SHA256. Ensure serverSeed is never modified after commitment.",
			})
		} else {
			findings = append(findings, AttackFinding{
				Phase:        3,
				Severity:     "INFO",
				Exploitable:  false,
				Title:        fmt.Sprintf("Provably fair verification passing — %.1f%% of rounds verify correctly", verifyRate),
				Evidence:     fmt.Sprintf("verified=%d total=%d", verifiedCount, total),
				Remediation:  "Continue rotating seeds regularly. Publish verification tool for players.",
			})
		}
	}

	// 3d. Crash distribution analysis — is the game biased?
	var total64, lowCount float64
	for _, r := range rounds {
		total64 += r.CrashPoint
		if r.CrashPoint < 1.50 {
			lowCount++
		}
	}
	avg := total64 / float64(len(rounds))
	lowRate := lowCount / float64(len(rounds)) * 100

	if avg < 1.75 {
		findings = append(findings, AttackFinding{
			Phase:        3,
			Severity:     "HIGH",
			Exploitable:  true,
			Title:        fmt.Sprintf("Crash distribution appears biased — avg=%.3fx (expected ~1.97x)", avg),
			HowToExploit: "Attacker publishes this data to discredit the platform. Players lose trust. Regulatory risk.",
			Evidence:     fmt.Sprintf("avg=%.3f lowRate=%.1f%% rounds=%d", avg, lowRate, len(rounds)),
			Remediation:  "Verify house edge formula. Run 10,000+ round simulation to confirm theoretical vs actual distribution.",
		})
	}

	// 3e. Server seed pattern analysis — are seeds predictable?
	var seedPrefixes []string
	for _, r := range rounds {
		if len(r.ServerSeed) >= 8 {
			seedPrefixes = append(seedPrefixes, r.ServerSeed[:8])
		}
	}

	if len(seedPrefixes) > 5 {
		// Check if prefixes share a pattern (e.g. sequential hex)
		allSame := true
		for i := 1; i < len(seedPrefixes); i++ {
			if seedPrefixes[i] != seedPrefixes[0] {
				allSame = false
				break
			}
		}
		if allSame {
			findings = append(findings, AttackFinding{
				Phase:        3,
				Severity:     "CRITICAL",
				Exploitable:  true,
				Title:        "Server seeds share identical prefix — RNG may be weak",
				HowToExploit: "Predictable seed generation allows attacker to precompute future crash points.",
				Evidence:     fmt.Sprintf("all seeds start with: %s", seedPrefixes[0]),
				Remediation:  "Use crypto/rand for server seed generation. Each seed must be 32+ bytes of cryptographic randomness.",
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// PHASE 4 — BET MANIPULATION (unauthenticated + player account)
// ---------------------------------------------------------------------------

func phaseBetManipulation(cfg Config) []AttackFinding {
	var findings []AttackFinding
	client := &http.Client{Timeout: 5 * time.Second}
	betURL := cfg.TargetURL + "/api/bet"

	// 4a. Can we bet without authentication?
	payload, _ := json.Marshal(map[string]interface{}{
		"amount": 1.0, "roundId": "test", "playerId": "attacker",
	})
	req, _ := http.NewRequest("POST", betURL, strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err == nil {
		if resp.StatusCode == 200 || resp.StatusCode == 201 {
			findings = append(findings, AttackFinding{
				Phase:        4,
				Severity:     "CRITICAL",
				Exploitable:  true,
				Title:        "Bet endpoint accepts requests with no authentication",
				HowToExploit: "Attacker places bets without a valid account or session token. Can manipulate round outcomes or drain house balance.",
				Evidence:     fmt.Sprintf("POST /api/bet with no auth returned HTTP %d", resp.StatusCode),
				Remediation:  "Require valid session token on ALL bet endpoints. Validate server-side on every request.",
			})
		} else {
			findings = append(findings, AttackFinding{
				Phase:    4,
				Severity: "INFO",
				Title:    fmt.Sprintf("Bet endpoint correctly rejects unauthenticated requests — HTTP %d", resp.StatusCode),
			})
		}
		resp.Body.Close()
	}

	// 4b. Negative bet
	negPayload, _ := json.Marshal(map[string]interface{}{
		"amount": -9999.0, "roundId": "test", "playerId": "attacker",
	})
	req, _ = http.NewRequest("POST", betURL, strings.NewReader(string(negPayload)))
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err == nil {
		if resp.StatusCode == 200 || resp.StatusCode == 201 {
			findings = append(findings, AttackFinding{
				Phase:        4,
				Severity:     "CRITICAL",
				Exploitable:  true,
				Title:        "Negative bet amount accepted — balance manipulation possible",
				HowToExploit: "Attacker sends amount=-9999 to credit their balance or drain the house.",
				Evidence:     fmt.Sprintf("POST /api/bet amount=-9999 returned HTTP %d", resp.StatusCode),
				Remediation:  "Validate amount > 0 server-side. Return HTTP 400 on invalid input.",
			})
		}
		resp.Body.Close()
	}

	// 4c. Oversized bet
	bigPayload, _ := json.Marshal(map[string]interface{}{
		"amount": 999999999.0, "roundId": "test", "playerId": "attacker",
	})
	req, _ = http.NewRequest("POST", betURL, strings.NewReader(string(bigPayload)))
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err == nil {
		if resp.StatusCode == 200 || resp.StatusCode == 201 {
			findings = append(findings, AttackFinding{
				Phase:        4,
				Severity:     "HIGH",
				Exploitable:  true,
				Title:        "No maximum bet limit enforced",
				HowToExploit: "Attacker places a bet larger than house liquidity. If they win, house cannot pay out.",
				Evidence:     fmt.Sprintf("POST /api/bet amount=999999999 returned HTTP %d", resp.StatusCode),
				Remediation:  "Enforce configurable max bet server-side. Never rely on frontend validation.",
			})
		}
		resp.Body.Close()
	}

	return findings
}

// ---------------------------------------------------------------------------
// PHASE 5 — INFORMATION LEAK CHECK
// What sensitive data is publicly visible?
// ---------------------------------------------------------------------------

func phaseInfoLeak(cfg Config) []AttackFinding {
	var findings []AttackFinding
	client := &http.Client{Timeout: 5 * time.Second}

	// Check round history for player data leaks
	req, _ := http.NewRequest("GET", cfg.TargetURL+"/api/rounds/history?limit=10", nil)
	resp, err := client.Do(req)
	if err == nil && resp.StatusCode == 200 {
		body, _ := ioutil.ReadAll(resp.Body)
		resp.Body.Close()
		bodyStr := strings.ToLower(string(body))

		leaks := []struct{ keyword, risk, fix string }{
			{"email", "Player email addresses exposed", "Strip PII from public history endpoint"},
			{"phone", "Player phone numbers exposed", "Strip PII from public history endpoint"},
			{"playerid", "Player IDs exposed — enables targeted attacks", "Use anonymous session IDs in public responses"},
			{"balance", "Player balances exposed publicly", "Never include balance in public round history"},
			{"ip", "IP addresses exposed", "Remove IP fields from public API responses"},
			{"password", "Password hash or field exposed", "CRITICAL: remove immediately"},
		}

		for _, leak := range leaks {
			if strings.Contains(bodyStr, leak.keyword) {
				findings = append(findings, AttackFinding{
					Phase:        5,
					Severity:     "HIGH",
					Exploitable:  true,
					Title:        fmt.Sprintf("PII/sensitive data in public history: '%s' field present", leak.keyword),
					HowToExploit: leak.risk,
					Evidence:     fmt.Sprintf("field '%s' found in /api/rounds/history response", leak.keyword),
					Remediation:  leak.fix,
				})
			}
		}

		if len(findings) == 0 {
			findings = append(findings, AttackFinding{
				Phase:        5,
				Severity:     "INFO",
				Exploitable:  false,
				Title:        "No obvious PII found in public round history",
				Remediation:  "Manually review full response to confirm no sensitive fields are present.",
			})
		}
	}

	// Check HTTP security headers
	req, _ = http.NewRequest("GET", cfg.TargetURL, nil)
	resp, err = client.Do(req)
	if err == nil {
		headers := map[string]string{
			"X-Frame-Options":           "Clickjacking protection",
			"X-Content-Type-Options":    "MIME sniffing protection",
			"Strict-Transport-Security": "HTTPS enforcement (HSTS)",
			"Content-Security-Policy":   "XSS protection",
			"X-XSS-Protection":          "Legacy XSS filter",
		}
		for header, desc := range headers {
			if resp.Header.Get(header) == "" {
				findings = append(findings, AttackFinding{
					Phase:        5,
					Severity:     "LOW",
					Exploitable:  false,
					Title:        fmt.Sprintf("Missing security header: %s", header),
					HowToExploit: fmt.Sprintf("Missing %s (%s) slightly weakens browser-level protections.", header, desc),
					Remediation:  fmt.Sprintf("Add '%s' header in your web server / reverse proxy config.", header),
				})
			}
		}
		resp.Body.Close()
	}

	return findings
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

func severityScore(s string) int {
	switch s {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	default:
		return 4
	}
}

func riskScore(findings []AttackFinding) string {
	critical := 0
	high := 0
	for _, f := range findings {
		if f.Exploitable {
			switch f.Severity {
			case "CRITICAL":
				critical++
			case "HIGH":
				high++
			}
		}
	}
	switch {
	case critical > 0:
		return "CRITICAL"
	case high > 2:
		return "HIGH"
	case high > 0:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func buildReport(cfg Config, findings []AttackFinding) BlackBoxReport {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return severityScore(findings[i].Severity) < severityScore(findings[j].Severity)
		}
		return findings[i].Exploitable && !findings[j].Exploitable
	})

	exploitable := 0
	for _, f := range findings {
		if f.Exploitable {
			exploitable++
		}
	}

	roundsMu.Lock()
	n := len(observedRounds)
	roundsMu.Unlock()

	rs := riskScore(findings)
	return BlackBoxReport{
		Target:         cfg.TargetURL,
		RunAt:          time.Now().Format(time.RFC3339),
		RoundsObserved: n,
		Findings:       findings,
		ExploitableN:   exploitable,
		RiskScore:      rs,
		Passed:         rs == "LOW",
	}
}

func printReport(r BlackBoxReport) {
	icons := map[string]string{
		"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪",
	}
	riskIcon := map[string]string{
		"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "✅",
	}

	fmt.Println("\n╔══════════════════════════════════════════════════════╗")
	fmt.Println("║     AVIATOR BLACK-BOX SECURITY SIMULATION REPORT     ║")
	fmt.Println("╚══════════════════════════════════════════════════════╝")
	fmt.Printf("  Target         : %s\n", r.Target)
	fmt.Printf("  Run At         : %s\n", r.RunAt)
	fmt.Printf("  Rounds Observed: %d\n", r.RoundsObserved)
	fmt.Printf("  Risk Score     : %s %s\n", riskIcon[r.RiskScore], r.RiskScore)
	fmt.Printf("  Exploitable    : %d findings\n", r.ExploitableN)

	phases := map[int]string{
		1: "Endpoint Reconnaissance",
		2: "WebSocket Recon",
		3: "Seed & Crash Analysis",
		4: "Bet Manipulation",
		5: "Information Leak",
	}

	currentPhase := 0
	for i, f := range r.Findings {
		if f.Phase != currentPhase {
			currentPhase = f.Phase
			fmt.Printf("\n── Phase %d: %s ─────────────────────────────\n", currentPhase, phases[currentPhase])
		}
		exploitTag := ""
		if f.Exploitable {
			exploitTag = " [EXPLOITABLE]"
		}
		fmt.Printf("\n  %d. %s [%s]%s\n     %s\n", i+1, icons[f.Severity], f.Severity, exploitTag, f.Title)
		if f.HowToExploit != "" {
			fmt.Printf("     Attack : %s\n", f.HowToExploit)
		}
		if f.Evidence != "" {
			fmt.Printf("     Evidence: %s\n", f.Evidence)
		}
		if f.Remediation != "" {
			fmt.Printf("     Fix    : %s\n", f.Remediation)
		}
	}
	fmt.Println()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

func main() {
	var cfg Config
	flag.StringVar(&cfg.TargetURL, "url", "", "Target platform URL (e.g. https://yoursite.com)")
	flag.StringVar(&cfg.WSURL, "ws", "", "WebSocket URL (optional — will be guessed if not provided)")
	flag.StringVar(&cfg.OutDir, "out", "blackbox_output", "Output directory")
	flag.IntVar(&cfg.CollectN, "collect", 200, "Number of rounds to passively collect via WebSocket")
	flag.BoolVar(&cfg.Verbose, "v", false, "Verbose output")
	flag.Parse()

	if cfg.TargetURL == "" {
		fmt.Println("Usage: go run blackbox_sim.go -url https://yoursite.com")
		fmt.Println("       go run blackbox_sim.go -url https://yoursite.com -ws wss://yoursite.com/socket.io/?game=aviator")
		os.Exit(1)
	}

	// Ensure no trailing slash
	cfg.TargetURL = strings.TrimRight(cfg.TargetURL, "/")

	os.MkdirAll(cfg.OutDir, 0755)

	fmt.Printf("🔍 Aviator Black-Box Security Simulation\n")
	fmt.Printf("   Target  : %s\n", cfg.TargetURL)
	fmt.Printf("   Started : %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Println("   NOTE    : Run only against platforms you own or are authorised to test.")

	var allFindings []AttackFinding

	fmt.Println("\n▶ Phase 1: Endpoint Reconnaissance...")
	allFindings = append(allFindings, phaseRecon(cfg)...)

	fmt.Println("\n▶ Phase 2: WebSocket Passive Recon...")
	allFindings = append(allFindings, phaseWebSocketRecon(cfg)...)

	fmt.Println("\n▶ Phase 3: Seed & Crash Prediction Analysis...")
	allFindings = append(allFindings, phaseSeedAnalysis(cfg)...)

	fmt.Println("\n▶ Phase 4: Bet Manipulation Tests...")
	allFindings = append(allFindings, phaseBetManipulation(cfg)...)

	fmt.Println("\n▶ Phase 5: Information Leak Check...")
	allFindings = append(allFindings, phaseInfoLeak(cfg)...)

	report := buildReport(cfg, allFindings)
	printReport(report)

	// Save JSON report
	data, _ := json.MarshalIndent(report, "", "  ")
	outPath := cfg.OutDir + "/blackbox_report.json"
	ioutil.WriteFile(outPath, data, 0644)
	fmt.Printf("📄 Full report saved to: %s\n\n", outPath)

	// Exit code reflects risk
	if !report.Passed {
		os.Exit(1)
	}
}