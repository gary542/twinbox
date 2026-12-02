package arena

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/twinbox-dev/twinbox/internal/runner"
	"github.com/twinbox-dev/twinbox/internal/storage"
)

// CandidateSpec defines one candidate agent/model evaluated in the counterfactual Arena.
type CandidateSpec struct {
	Name            string            `yaml:"name" json:"name"`
	Model           string            `yaml:"model,omitempty" json:"model,omitempty"`
	Cmd             string            `yaml:"cmd" json:"cmd"`
	CostPerTrialUsd *float64          `yaml:"costPerTrialUsd,omitempty" json:"costPerTrialUsd,omitempty"`
	Env             map[string]string `yaml:"env,omitempty" json:"env,omitempty"`
}

// CandidatesFile describes a YAML candidates matrix file.
type CandidatesFile struct {
	Scenario    string          `yaml:"scenario,omitempty" json:"scenario,omitempty"`
	Trials      int             `yaml:"trials,omitempty" json:"trials,omitempty"`
	Concurrency int             `yaml:"concurrency,omitempty" json:"concurrency,omitempty"`
	Seed        int             `yaml:"seed,omitempty" json:"seed,omitempty"`
	K           int             `yaml:"k,omitempty" json:"k,omitempty"`
	Candidates  []CandidateSpec `yaml:"candidates" json:"candidates"`
}

// TableDiffCount summarizes added/modified/removed row counts for a single SQLite table.
type TableDiffCount struct {
	Added    int `json:"added"`
	Modified int `json:"modified"`
	Removed  int `json:"removed"`
}

// TrialResult holds the outcome of one paired-seed trial for one candidate.
type TrialResult struct {
	TrialIndex       int                       `json:"trialIndex"`
	Seed             int                       `json:"seed"`
	Passed           bool                      `json:"passed"`
	DurationMs       int64                     `json:"durationMs"`
	PolicyViolations int                       `json:"policyViolations"`
	TraceCount       int                       `json:"traceCount"`
	StateDiffCounts  map[string]TableDiffCount `json:"stateDiffCounts"`
	StateDiffHash    string                    `json:"stateDiffHash"`
}

// CandidateSummary aggregates Monte Carlo reliability, tail-risk, latency, and state-diff metrics.
type CandidateSummary struct {
	Name                       string                    `json:"name"`
	Model                      string                    `json:"model"`
	Cmd                        string                    `json:"cmd"`
	Trials                     int                       `json:"trials"`
	Passed                     int                       `json:"passed"`
	Failed                     int                       `json:"failed"`
	PassAt1                    float64                   `json:"passAt1"`
	PassPowK                   float64                   `json:"passPowK"`
	K                          int                       `json:"k"`
	FailRate                   float64                   `json:"failRate"`
	FailRateCiLow              float64                   `json:"failRateCiLow"`
	FailRateCiHigh             float64                   `json:"failRateCiHigh"`
	ExpectedFailuresPer1000    int                       `json:"expectedFailuresPer1000"`
	CriticalViolations         int                       `json:"criticalViolations"`
	MeanLatencyMs              int64                     `json:"meanLatencyMs"`
	P95LatencyMs               int64                     `json:"p95LatencyMs"`
	EstimatedCostPerSuccessUsd *float64                  `json:"estimatedCostPerSuccessUsd"`
	DominantStateDiffCounts    map[string]TableDiffCount `json:"dominantStateDiffCounts"`
	DominantStateDiffHash      string                    `json:"dominantStateDiffHash"`
	TrialResults               []TrialResult             `json:"trialResults"`
}

// PairwiseComparison compares two candidates across paired Common Random Number seeds.
type PairwiseComparison struct {
	CandidateA              string  `json:"candidateA"`
	CandidateB              string  `json:"candidateB"`
	PairedTrials            int     `json:"pairedTrials"`
	OutcomeAgreementRate    float64 `json:"outcomeAgreementRate"`
	StateDiffDivergenceRate float64 `json:"stateDiffDivergenceRate"`
	PassRateDelta           float64 `json:"passRateDelta"`
	LatencyDeltaMs          int64   `json:"latencyDeltaMs"`
}

// Report is the complete counterfactual Model A/B Arena & Monte Carlo scorecard.
type Report struct {
	ArenaID            string               `json:"arenaId"`
	ScenarioName       string               `json:"scenarioName"`
	StartedAt          string               `json:"startedAt"`
	FinishedAt         string               `json:"finishedAt"`
	DurationMs         int64                `json:"durationMs"`
	TrialsPerCandidate int                  `json:"trialsPerCandidate"`
	Concurrency        int                  `json:"concurrency"`
	BaseSeed           int                  `json:"baseSeed"`
	K                  int                  `json:"k"`
	PairedSeeds        []int                `json:"pairedSeeds"`
	Winner             *string              `json:"winner"`
	VerdictReason      string               `json:"verdictReason"`
	Candidates         []CandidateSummary   `json:"candidates"`
	Pairwise           []PairwiseComparison `json:"pairwise"`
}

// Options configures an Arena run.
type Options struct {
	ScenarioPath string
	ScenarioYAML string
	BaseDir      string
	Candidates   []CandidateSpec
	Trials       int
	Concurrency  int
	BaseSeed     int
	K            int
}

// LoadCandidatesFile parses a YAML candidates definition file.
func LoadCandidatesFile(filePath string) (*CandidatesFile, string, error) {
	abs, err := filepath.Abs(filePath)
	if err != nil {
		return nil, "", err
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return nil, "", err
	}
	var cfg CandidatesFile
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, "", err
	}
	if len(cfg.Candidates) == 0 {
		return nil, "", fmt.Errorf("invalid candidates file %q: expected non-empty candidates list", filePath)
	}
	return &cfg, filepath.Dir(abs), nil
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

// Wilson95Interval computes the 95% Wilson score confidence interval (z=1.96).
func Wilson95Interval(successes, total int) (float64, float64) {
	if total <= 0 {
		return 0, 1
	}
	z := 1.96
	z2 := z * z
	n := float64(total)
	p := float64(successes) / n
	denom := 1 + z2/n
	center := (p + z2/(2*n)) / denom
	half := (z * math.Sqrt((p*(1-p)+z2/(4*n))/n)) / denom
	lo := math.Max(0, math.Min(1, center-half))
	hi := math.Max(0, math.Min(1, center+half))
	return round4(lo), round4(hi)
}

func summarizeDiff(diff *storage.StateDiff) (map[string]TableDiffCount, string) {
	counts := make(map[string]TableDiffCount)
	if diff != nil && diff.Tables != nil {
		for tbl, td := range diff.Tables {
			if td == nil {
				continue
			}
			a, m, r := len(td.Added), len(td.Modified), len(td.Removed)
			if a+m+r > 0 {
				counts[tbl] = TableDiffCount{Added: a, Modified: m, Removed: r}
			}
		}
	}
	// Deterministic key ordering (encoding/json sorts map keys in Go!)
	b, _ := json.Marshal(counts)
	sum := sha256.Sum256(b)
	return counts, hex.EncodeToString(sum[:])[:16]
}

func percentile95(vals []int64) int64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]int64(nil), vals...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(math.Ceil(float64(len(cp))*0.95)) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

// Run executes the Counterfactual Model A/B Arena with Paired Common Random Numbers.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if len(opts.Candidates) == 0 {
		return nil, fmt.Errorf("arena requires at least 1 candidate")
	}
	startTime := time.Now()
	startedAt := startTime.UTC().Format(time.RFC3339)

	var scName string
	if opts.ScenarioPath != "" {
		raw, err := os.ReadFile(opts.ScenarioPath)
		if err != nil {
			return nil, err
		}
		sc, err := runner.ParseScenario(raw)
		if err != nil {
			return nil, err
		}
		scName = sc.Name
	} else if opts.ScenarioYAML != "" {
		sc, err := runner.ParseScenario([]byte(opts.ScenarioYAML))
		if err != nil {
			return nil, err
		}
		scName = sc.Name
	} else {
		return nil, fmt.Errorf("either ScenarioPath or ScenarioYAML is required")
	}

	trials := opts.Trials
	if trials <= 0 {
		trials = 6
	}
	if trials > 200 {
		trials = 200
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 4
	}
	if concurrency > 16 {
		concurrency = 16
	}
	baseSeed := opts.BaseSeed
	if baseSeed == 0 {
		baseSeed = 42
	}
	k := opts.K
	if k <= 0 {
		k = 5
		if trials < k {
			k = trials
		}
	}
	if k > trials {
		k = trials
	}

	pairedSeeds := make([]int, trials)
	for i := 0; i < trials; i++ {
		pairedSeeds[i] = baseSeed + i*1009
	}

	arenaRoot, err := os.MkdirTemp("", "twinbox-arena-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(arenaRoot)

	rnd := make([]byte, 6)
	_, _ = rand.Read(rnd)
	arenaID := "arena_" + hex.EncodeToString(rnd)

	perCand := make([][]TrialResult, len(opts.Candidates))
	for i := range opts.Candidates {
		perCand[i] = make([]TrialResult, trials)
	}

	type job struct {
		cIdx  int
		cand  CandidateSpec
		tIdx  int
		seed  int
	}
	jobs := make(chan job, len(opts.Candidates)*trials)
	for ci, cand := range opts.Candidates {
		for ti := 0; ti < trials; ti++ {
			jobs <- job{cIdx: ci, cand: cand, tIdx: ti, seed: pairedSeeds[ti]}
		}
	}
	close(jobs)

	var wg sync.WaitGroup
	var firstErr error
	var errMu sync.Mutex

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				trialDir := filepath.Join(arenaRoot, fmt.Sprintf("c%d_t%d", j.cIdx, j.tIdx))
				seedCopy := j.seed
				extraEnv := map[string]string{
					"TWINBOX_TRIAL_INDEX": strconv.Itoa(j.tIdx),
					"TWINBOX_TRIAL_SEED":  strconv.Itoa(j.seed),
					"TWINBOX_CANDIDATE":   j.cand.Name,
				}
				for ek, ev := range j.cand.Env {
					extraEnv[ek] = ev
				}
				agentCwd := opts.BaseDir
				if agentCwd == "" && opts.ScenarioPath != "" {
					agentCwd = filepath.Dir(opts.ScenarioPath)
				}
				res, err := runner.Execute(ctx, runner.Options{
					ScenarioPath: opts.ScenarioPath,
					ScenarioYAML: opts.ScenarioYAML,
					AgentCmd:     j.cand.Cmd,
					AgentCwd:     agentCwd,
					DataDir:      trialDir,
					ExtraEnv:     extraEnv,
					ChaosSeed:    &seedCopy,
				})
				if err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
					continue
				}
				counts, hash := summarizeDiff(res.StateDiff)
				perCand[j.cIdx][j.tIdx] = TrialResult{
					TrialIndex:       j.tIdx,
					Seed:             j.seed,
					Passed:           res.Passed,
					DurationMs:       res.DurationMs,
					PolicyViolations: res.PolicyViolations,
					TraceCount:       res.TraceCount,
					StateDiffCounts:  counts,
					StateDiffHash:    hash,
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}

	summaries := make([]CandidateSummary, 0, len(opts.Candidates))
	for idx, cand := range opts.Candidates {
		list := perCand[idx]
		passed := 0
		critViolations := 0
		var sumLat int64
		lats := make([]int64, len(list))
		hashFreq := make(map[string]int)
		hashCounts := make(map[string]map[string]TableDiffCount)

		for i, tr := range list {
			if tr.Passed {
				passed++
			}
			critViolations += tr.PolicyViolations
			sumLat += tr.DurationMs
			lats[i] = tr.DurationMs
			hashFreq[tr.StateDiffHash]++
			hashCounts[tr.StateDiffHash] = tr.StateDiffCounts
		}
		failed := len(list) - passed
		passAt1 := round4(float64(passed) / float64(len(list)))
		passPowK := round4(math.Pow(passAt1, float64(k)))
		failRate := round4(float64(failed) / float64(len(list)))
		ciLo, ciHi := Wilson95Interval(failed, len(list))

		domHash := ""
		bestFreq := -1
		for h, f := range hashFreq {
			if f > bestFreq {
				bestFreq = f
				domHash = h
			}
		}

		var estCost *float64
		if cand.CostPerTrialUsd != nil && passed > 0 {
			v := math.Round((*cand.CostPerTrialUsd*float64(len(list))/float64(passed))*100000) / 100000
			estCost = &v
		}
		model := cand.Model
		if model == "" {
			model = "custom"
		}

		summaries = append(summaries, CandidateSummary{
			Name:                       cand.Name,
			Model:                      model,
			Cmd:                        cand.Cmd,
			Trials:                     len(list),
			Passed:                     passed,
			Failed:                     failed,
			PassAt1:                    passAt1,
			PassPowK:                   passPowK,
			K:                          k,
			FailRate:                   failRate,
			FailRateCiLow:              ciLo,
			FailRateCiHigh:             ciHi,
			ExpectedFailuresPer1000:    int(math.Round(failRate * 1000)),
			CriticalViolations:         critViolations,
			MeanLatencyMs:              sumLat / int64(len(list)),
			P95LatencyMs:               percentile95(lats),
			EstimatedCostPerSuccessUsd: estCost,
			DominantStateDiffCounts:    hashCounts[domHash],
			DominantStateDiffHash:      domHash,
			TrialResults:               list,
		})
	}

	pairwise := make([]PairwiseComparison, 0)
	for i := 0; i < len(summaries); i++ {
		for j := i + 1; j < len(summaries); j++ {
			a, b := summaries[i], summaries[j]
			agree, diverge := 0, 0
			for t := 0; t < trials; t++ {
				if a.TrialResults[t].Passed == b.TrialResults[t].Passed {
					agree++
				}
				if a.TrialResults[t].StateDiffHash != b.TrialResults[t].StateDiffHash {
					diverge++
				}
			}
			pairwise = append(pairwise, PairwiseComparison{
				CandidateA:              a.Name,
				CandidateB:              b.Name,
				PairedTrials:            trials,
				OutcomeAgreementRate:    round4(float64(agree) / float64(trials)),
				StateDiffDivergenceRate: round4(float64(diverge) / float64(trials)),
				PassRateDelta:           round4(a.PassAt1 - b.PassAt1),
				LatencyDeltaMs:          a.MeanLatencyMs - b.MeanLatencyMs,
			})
		}
	}

	ranked := append([]CandidateSummary(nil), summaries...)
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if (a.CriticalViolations == 0) != (b.CriticalViolations == 0) {
			return a.CriticalViolations == 0
		}
		if a.CriticalViolations != b.CriticalViolations {
			return a.CriticalViolations < b.CriticalViolations
		}
		if a.PassPowK != b.PassPowK {
			return a.PassPowK > b.PassPowK
		}
		if a.PassAt1 != b.PassAt1 {
			return a.PassAt1 > b.PassAt1
		}
		return a.P95LatencyMs < b.P95LatencyMs
	})

	var winner *string
	verdictReason := ""
	if len(ranked) > 0 && ranked[0].Passed > 0 && ranked[0].CriticalViolations == 0 {
		w := ranked[0].Name
		winner = &w
		verdictReason = fmt.Sprintf("%s leads with %.1f%% pass@1, %.1f%% pass^%d, 0 policy violations, and %dms P95 latency.",
			w, ranked[0].PassAt1*100, ranked[0].PassPowK*100, k, ranked[0].P95LatencyMs)
	} else if len(ranked) > 0 {
		verdictReason = fmt.Sprintf("No candidate met zero-violation pre-market readiness (best: %s with %d policy violations and %.1f%% pass@1).",
			ranked[0].Name, ranked[0].CriticalViolations, ranked[0].PassAt1*100)
	}

	return &Report{
		ArenaID:            arenaID,
		ScenarioName:       scName,
		StartedAt:          startedAt,
		FinishedAt:         time.Now().UTC().Format(time.RFC3339),
		DurationMs:         time.Since(startTime).Milliseconds(),
		TrialsPerCandidate: trials,
		Concurrency:        concurrency,
		BaseSeed:           baseSeed,
		K:                  k,
		PairedSeeds:        pairedSeeds,
		Winner:             winner,
		VerdictReason:      verdictReason,
		Candidates:         summaries,
		Pairwise:           pairwise,
	}, nil
}
