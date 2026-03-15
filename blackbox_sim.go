package main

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

type Config struct {
	TargetURL string
	WSURL     string
	OutDir    string
	CollectN  int
	Verbose   bool
}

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

var (
	observedRounds []ObservedRound
	roundsMu       sync.Mutex
)

var commonEndpoints = []string{
	"/api/rounds/history",
	"/api/round/current",
	"/api/round/commitment",
	"/api/bet",
	"/api/player/balance",
	"/api/config",
	"/api/game/config",
	"/api/seed",
	"/api/seeds",
	"/api/provably-fair",
	"/socket.io/",
	"/ws",
	"/health",
	"/debug",
	"/admin",
	"/metrics",
	"/.env",
	"/config.json",
}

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

func phaseRecon(cfg Config) []AttackFinding {
	var findings []AttackFinding
	client := &http.Client{Timeout: 5 * time.Second}
	fmt.Println("\n  Probing public endpoints...")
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
			req, _ := http.NewRequest("GET", cfg.TargetURL+p, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			bodyBytes, _ := ioutil.ReadAll(resp.Body)
			body := string(bodyBytes)
			if len(body) > 200 {
				body = body[:200]
			}
			mu.Lock()
			results = append(results, result{p, resp.StatusCode, body})
			mu.Unlock()
		}(path)
	}
	wg.Wait()
	for _, r := range results {
		if r.status == 200 || r.status == 201 {
			sev, exploitable, howTo, fix := "LOW", false, "", ""
			switch {
			case strings.Contains(r.path, ".env"):
				sev, exploitable = "CRITICAL", true
				howTo = ".env publicly readable — contains secrets"
				fix = "Block in nginx: location ~* \\.env { deny all; }"
			case strings.Contains(r.path, "admin"):
				sev, exploitable = "HIGH", true
				howTo = "Admin panel reachable — brute force possible"
				fix = "Restrict to VPN/internal IP only"
			case strings.Contains(r.path, "debug"), strings.Contains(r.path, "metrics"):
				sev, exploitable = "HIGH", true
				howTo = "Exposes internal state"
				fix = "Disable in production"
			case strings.Contains(r.path, "seed"):
				sev, exploitable = "HIGH", true
				howTo = "May expose raw serverSeed — crash predictable"
				fix = "Only expose SHA256(serverSeed) pre-round"
			case strings.Contains(r.path, "config"):
				sev, exploitable = "MEDIUM", true
				howTo = "May expose house edge or internal params"
				fix = "Gate behind admin auth"
			}
			for _, kw := range []string{"password", "secret", "token", "balance", "email"} {
				if strings.Contains(strings.ToLower(r.body), kw) && sev == "LOW" {
					sev, exploitable = "MEDIUM", true
					howTo = fmt.Sprintf("Sensitive keyword '%s' in response", kw)
					fix = "Strip sensitive fields from public responses"
				}
			}
			findings = append(findings, AttackFinding{
				Phase: 1, Severity: sev, Exploitable: exploitable,
				Title:        fmt.Sprintf("Accessible: %s (HTTP %d)", r.path, r.status),
				HowToExploit: howTo, Remediation: fix,
				Evidence: fmt.Sprintf("HTTP %d", r.status),
			})
		}
	}
	fmt.Printf("  Found %d accessible endpoints\n", len(findings))
	return findings
}

func phaseWebSocketRecon(cfg Config) []AttackFinding {
	var findings []AttackFinding
	if cfg.WSURL == "" {
		cfg.WSURL = strings.Replace(cfg.TargetURL, "https://", "wss://", 1)
		cfg.WSURL += "/socket.io/?game=aviator&EIO=4&transport=websocket"
	}
	fmt.Printf("\n  Connecting to: %s\n", cfg.WSURL)
	conn, _, err := websocket.DefaultDialer.Dial(cfg.WSURL, nil)
	if err != nil {
		findings = append(findings, AttackFinding{
			Phase: 2, Severity: "INFO",
			Title:        "WebSocket not found at guessed URL",
			HowToExploit: "Attacker finds real WS URL via browser DevTools Network tab",
			Evidence:     fmt.Sprintf("tried=%s", cfg.WSURL),
			Remediation:  "Use -ws flag with exact WebSocket URL",
		})
		return findings
	}
	defer conn.Close()
	findings = append(findings, AttackFinding{
		Phase: 2, Severity: "MEDIUM", Exploitable: true,
		Title:        "WebSocket accessible without authentication",
		HowToExploit: "Attacker connects anonymously, collects unlimited round data",
		Remediation:  "Require session token to join WebSocket",
	})
	conn.WriteJSON(map[string]interface{}{"event": "join_game", "game": "aviator"})
	conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	collected := 0
	seedRevealedEarly := false
	for collected < cfg.CollectN {
		var msg map[string]interface{}
		if err := conn.ReadJSON(&msg); err != nil {
			break
		}
		event, _ := msg["event"].(string)
		switch event {
		case "round_result", "game_result", "crash":
			r := ObservedRound{Timestamp: time.Now().Unix()}
			if v, ok := msg["roundId"].(string); ok {
				r.RoundID = v
			}
			if v, ok := msg["crashPoint"].(float64); ok {
				r.CrashPoint = v
			}
			if v, ok := msg["serverSeed"].(string); ok {
				r.ServerSeed = v
			}
			if v, ok := msg["clientSeed"].(string); ok {
				r.ClientSeed = v
			}
			if v, ok := msg["nonce"].(float64); ok {
				r.Nonce = int(v)
			}
			if v, ok := msg["serverSeedHash"].(string); ok {
				r.ServerSeedHash = v
			}
			roundsMu.Lock()
			observedRounds = append(observedRounds, r)
			roundsMu.Unlock()
			collected++
			fmt.Printf("\r  Collected %d/%d rounds...", collected, cfg.CollectN)
		case "round_start", "game_start", "new_round":
			if v, ok := msg["serverSeed"].(string); ok && v != "" {
				seedRevealedEarly = true
			}
		}
	}
	fmt.Println()
	if seedRevealedEarly {
		findings = append(findings, AttackFinding{
			Phase: 2, Severity: "CRITICAL", Exploitable: true,
			Title:        "Server seed revealed BEFORE round ends",
			HowToExploit: "Attacker computes exact crash point before betting closes",
			Remediation:  "Never send raw serverSeed before round ends",
		})
	}
	return findings
}

func phaseSeedAnalysis(cfg Config) []AttackFinding {
	var findings []AttackFinding
	roundsMu.Lock()
	rounds := make([]ObservedRound, len(observedRounds))
	copy(rounds, observedRounds)
	roundsMu.Unlock()
	if len(rounds) < 10 {
		findings = append(findings, AttackFinding{
			Phase: 3, Severity: "INFO",
			Title:       "Not enough rounds for seed analysis",
			Remediation: "Increase -collect to 200+",
		})
		return findings
	}
	fmt.Printf("\n  Analysing %d rounds...\n", len(rounds))
	seq := true
	for i := 1; i < len(rounds); i++ {
		if rounds[i].Nonce != rounds[i-1].Nonce+1 {
			seq = false
			break
		}
	}
	if seq {
		findings = append(findings, AttackFinding{
			Phase: 3, Severity: "MEDIUM", Exploitable: true,
			Title:        "Nonces are sequential and predictable",
			HowToExploit: "Next nonce = current+1, reduces brute force space",
			Remediation:  "Acceptable if serverSeed rotates regularly",
		})
	}
	seeds := make(map[string]bool)
	for _, r := range rounds {
		if r.ClientSeed != "" {
			seeds[r.ClientSeed] = true
		}
	}
	if len(seeds) == 1 {
		findings = append(findings, AttackFinding{
			Phase: 3, Severity: "HIGH", Exploitable: true,
			Title:        "Client seed never changes",
			HowToExploit: "Static clientSeed + predictable nonce = only serverSeed unknown",
			Remediation:  "Rotate clientSeed every session",
		})
	}
	verified, mismatched := 0, 0
	for _, r := range rounds {
		if r.ServerSeed == "" || r.ClientSeed == "" {
			continue
		}
		ok, _ := verifyCrash(r.ServerSeed, r.ClientSeed, r.Nonce, r.CrashPoint)
		if ok {
			verified++
		} else {
			mismatched++
		}
	}
	if total := verified + mismatched; total > 0 {
		rate := float64(verified) / float64(total) * 100
		if rate < 95 {
			findings = append(findings, AttackFinding{
				Phase: 3, Severity: "CRITICAL", Exploitable: true,
				Title:        "Provably fair BROKEN — seeds do not match crash points",
				HowToExploit: "Attacker proves platform is not fair to regulators",
				Evidence:     fmt.Sprintf("verified=%d mismatched=%d rate=%.1f%%", verified, mismatched, rate),
				Remediation:  "Fix HMAC-SHA256 crash formula",
			})
		} else {
			findings = append(findings, AttackFinding{
				Phase: 3, Severity: "INFO",
				Title:    fmt.Sprintf("Provably fair OK — %.1f%% rounds verify", rate),
				Evidence: fmt.Sprintf("verified=%d total=%d", verified, total),
			})
		}
	}
	var total64, low float64
	for _, r := range rounds {
		total64 += r.CrashPoint
		if r.CrashPoint < 1.5 {
			low++
		}
	}
	avg := total64 / float64(len(rounds))
	if avg < 1.75 {
		findings = append(findings, AttackFinding{
			Phase: 3, Severity: "HIGH", Exploitable: true,
			Title:        fmt.Sprintf("Biased distribution avg=%.3fx expected ~1.97x", avg),
			HowToExploit: "Attacker publishes data — regulatory and trust risk",
			Remediation:  "Verify house edge = 0.99 in hashToCrash()",
		})
	}
	return findings
}

func phaseBetManipulation(cfg Config) []AttackFinding {
	var findings []AttackFinding
	client := &http.Client{Timeout: 5 * time.Second}
	betURL := cfg.TargetURL + "/api/bet"
	tests := []struct {
		name    string
		amount  float64
		sev     string
		exploit string
		fix     string
	}{
		{"Unauthenticated bet", 1.0, "CRITICAL", "Bet without account", "Require session token on all bet endpoints"},
		{"Negative bet", -9999.0, "CRITICAL", "Send amount=-9999 to credit own balance", "Validate amount > 0 server-side"},
		{"Oversized bet", 999999999.0, "HIGH", "Bet more than house liquidity", "Enforce max bet server-side"},
	}
	for _, t := range tests {
		payload, _ := json.Marshal(map[string]interface{}{
			"amount": t.amount, "roundId": "test", "playerId": "attacker",
		})
		req, _ := http.NewRequest("POST", betURL, strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err == nil {
			if resp.StatusCode == 200 || resp.StatusCode == 201 {
				findings = append(findings, AttackFinding{
					Phase: 4, Severity: t.sev, Exploitable: true,
					Title:        t.name + " ACCEPTED",
					HowToExploit: t.exploit,
					Evidence:     fmt.Sprintf("HTTP %d", resp.StatusCode),
					Remediation:  t.fix,
				})
			} else {
				findings = append(findings, AttackFinding{
					Phase: 4, Severity: "INFO",
					Title: fmt.Sprintf("%s rejected HTTP %d OK", t.name, resp.StatusCode),
				})
			}
			resp.Body.Close()
		}
	}
	return findings
}

func phaseInfoLeak(cfg Config) []AttackFinding {
	var findings []AttackFinding
	client := &http.Client{Timeout: 5 * time.Second}
	req, _ := http.NewRequest("GET", cfg.TargetURL+"/api/rounds/history?limit=10", nil)
	resp, err := client.Do(req)
	if err == nil && resp.StatusCode == 200 {
		body, _ := ioutil.ReadAll(resp.Body)
		resp.Body.Close()
		bodyLower := strings.ToLower(string(body))
		for _, kw := range []string{"email", "phone", "playerid", "balance", "password"} {
			if strings.Contains(bodyLower, kw) {
				findings = append(findings, AttackFinding{
					Phase: 5, Severity: "HIGH", Exploitable: true,
					Title:        fmt.Sprintf("PII exposed in public history: '%s'", kw),
					HowToExploit: "Attacker scrapes player data",
					Remediation:  "Strip all PII from public API responses",
				})
			}
		}
	}
	req, _ = http.NewRequest("GET", cfg.TargetURL, nil)
	resp, err = client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		for _, h := range []string{"X-Frame-Options", "X-Content-Type-Options", "Strict-Transport-Security", "Content-Security-Policy"} {
			if resp.Header.Get(h) == "" {
				findings = append(findings, AttackFinding{
					Phase: 5, Severity: "LOW",
					Title:       fmt.Sprintf("Missing security header: %s", h),
					Remediation: fmt.Sprintf("Add '%s' in nginx config", h),
				})
			}
		}
	}
	return findings
}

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

func buildReport(cfg Config, findings []AttackFinding) BlackBoxReport {
	sort.Slice(findings, func(i, j int) bool {
		return severityScore(findings[i].Severity) < severityScore(findings[j].Severity)
	})
	exploitable, critical, high := 0, 0, 0
	for _, f := range findings {
		if f.Exploitable {
			exploitable++
		}
		if f.Severity == "CRITICAL" {
			critical++
		}
		if f.Severity == "HIGH" {
			high++
		}
	}
	risk := "LOW"
	if critical > 0 {
		risk = "CRITICAL"
	} else if high > 2 {
		risk = "HIGH"
	} else if high > 0 {
		risk = "MEDIUM"
	}
	roundsMu.Lock()
	n := len(observedRounds)
	roundsMu.Unlock()
	return BlackBoxReport{
		Target: cfg.TargetURL, RunAt: time.Now().Format(time.RFC3339),
		RoundsObserved: n, Findings: findings,
		ExploitableN: exploitable, RiskScore: risk, Passed: risk == "LOW",
	}
}

func printReport(r BlackBoxReport) {
	icons := map[string]string{"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}
	ricon := map[string]string{"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "✅"}
	fmt.Println("\n╔══════════════════════════════════════════════════════╗")
	fmt.Println("║     AVIATOR BLACK-BOX SECURITY SIMULATION REPORT     ║")
	fmt.Println("╚══════════════════════════════════════════════════════╝")
	fmt.Printf("  Target     : %s\n  Run At     : %s\n  Rounds     : %d\n  Risk       : %s %s\n  Exploitable: %d\n",
		r.Target, r.RunAt, r.RoundsObserved, ricon[r.RiskScore], r.RiskScore, r.ExploitableN)
	phases := map[int]string{1: "Endpoint Recon", 2: "WebSocket Recon", 3: "Seed Analysis", 4: "Bet Manipulation", 5: "Info Leak"}
	cur := 0
	for i, f := range r.Findings {
		if f.Phase != cur {
			cur = f.Phase
			fmt.Printf("\n── Phase %d: %s ──────────────────────\n", cur, phases[cur])
		}
		tag := ""
		if f.Exploitable {
			tag = " [EXPLOITABLE]"
		}
		fmt.Printf("\n  %d. %s [%s]%s %s\n", i+1, icons[f.Severity], f.Severity, tag, f.Title)
		if f.HowToExploit != "" {
			fmt.Printf("     Attack  : %s\n", f.HowToExploit)
		}
		if f.Evidence != "" {
			fmt.Printf("     Evidence: %s\n", f.Evidence)
		}
		if f.Remediation != "" {
			fmt.Printf("     Fix     : %s\n", f.Remediation)
		}
	}
	fmt.Println()
}

func main() {
	var cfg Config
	flag.StringVar(&cfg.TargetURL, "url", "", "Target URL (e.g. https://yoursite.com)")
	flag.StringVar(&cfg.WSURL, "ws", "", "WebSocket URL (optional)")
	flag.StringVar(&cfg.OutDir, "out", "blackbox_output", "Output directory")
	flag.IntVar(&cfg.CollectN, "collect", 200, "Rounds to collect via WebSocket")
	flag.BoolVar(&cfg.Verbose, "v", false, "Verbose")
	flag.Parse()
	if cfg.TargetURL == "" {
		fmt.Println("Usage: go run blackbox_sim.go -url https://yoursite.com")
		os.Exit(1)
	}
	cfg.TargetURL = strings.TrimRight(cfg.TargetURL, "/")
	os.MkdirAll(cfg.OutDir, 0755)
	fmt.Printf("🔍 Aviator Black-Box Simulation\n   Target: %s\n   Started: %s\n",
		cfg.TargetURL, time.Now().Format("2006-01-02 15:04:05"))
	var all []AttackFinding
	fmt.Println("\n▶ Phase 1: Endpoint Reconnaissance...")
	all = append(all, phaseRecon(cfg)...)
	fmt.Println("\n▶ Phase 2: WebSocket Recon...")
	all = append(all, phaseWebSocketRecon(cfg)...)
	fmt.Println("\n▶ Phase 3: Seed Analysis...")
	all = append(all, phaseSeedAnalysis(cfg)...)
	fmt.Println("\n▶ Phase 4: Bet Manipulation...")
	all = append(all, phaseBetManipulation(cfg)...)
	fmt.Println("\n▶ Phase 5: Information Leak...")
	all = append(all, phaseInfoLeak(cfg)...)
	report := buildReport(cfg, all)
	printReport(report)
	data, _ := json.MarshalIndent(report, "", "  ")
	ioutil.WriteFile(cfg.OutDir+"/report.json", data, 0644)
	fmt.Printf("📄 Report saved: %s/report.json\n", cfg.OutDir)
	if !report.Passed {
		os.Exit(1)
	}
}
