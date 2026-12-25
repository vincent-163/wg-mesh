package mesh

import (
	"math"
	"time"
)

const (
	// Dual-window continuous-time EWMA loss & bandwidth estimator time constants:
	//   - Fast window (tau=15s): catches sudden ~5-20s burst degradation / traffic bursts within 1-2 ticks.
	//   - Slow window (tau=60s): tracks steady-state 60s loss/bandwidth and prevents premature ping-pong recovery.
	lossFastTauSec          = 15.0
	lossSlowTauSec          = 60.0
	bwFastTauSec            = 15.0
	bwSlowTauSec            = 60.0
	lossFastBlendWeight     = 0.65
	lossSlowBlendWeight     = 0.35
	lossMinEffectiveSamples = 2.0

	// Edge cost parameters:
	//   - loss <= 0.5% is treated as 0 (pure RTT, 100% compatible with zero-loss baselines).
	//   - loss is clamped at 95% to guarantee finite, overflow-free non-negative Dijkstra weights.
	//   - cost(r, p) = r / (1-p)^2 + 150 * p / (1-p)
	//     Reflects both ETX/retransmission latency amplification (1/(1-p)^2) and a retransmit/RTO floor
	//     so low-RTT high-loss links (e.g. 20ms @ 20% loss) are properly penalized against clean paths.
	lossNoiseFloor     = 0.005
	lossMaxClamp       = 0.95
	lossPenaltyFloorMs = 150.0

	// Probe sample weights: large-packet (~1320B random payload) probes carry higher weight than
	// small keepalive pings because ISP/GFW QoS drops & MTU blackholes primarily hit large frames.
	smallProbeLossWeight = 1.0
	largeProbeLossWeight = 1.5

	// Loss thresholds for hysteresis-protected routing decisions.
	lossDegradedThreshold       = 0.08 // >= 8% effective loss triggers accelerated relay/multipath failover
	lossImprovementMinDelta     = 0.05 // alternate path must be >= 5 percentage points cleaner
	lossLANOverrideThreshold    = 0.25 // LAN links stay protected unless suffering severe >= 25% loss
	relayOptimizeMinGainMs      = 50
	relayOptimizeStreakRequired = 6 // ~24s consecutive superiority before switching between healthy relays
)

// ewmaLossWindow implements a continuous-time decay-weighted EWMA over binary loss observations
// (0 = success, 1 = loss) using exponential decay exp(-dt / tau).
type ewmaLossWindow struct {
	tauSec       float64
	weightedLoss float64
	weightedTot  float64
	lastUpdate   time.Time
}

func (w *ewmaLossWindow) observe(isLoss bool, weight float64, now time.Time) {
	if weight <= 0 {
		weight = 1.0
	}
	if w.tauSec <= 0 {
		w.tauSec = lossSlowTauSec
	}
	if !w.lastUpdate.IsZero() {
		dt := now.Sub(w.lastUpdate).Seconds()
		if dt > 0 {
			decay := math.Exp(-dt / w.tauSec)
			w.weightedLoss *= decay
			w.weightedTot *= decay
		}
	}
	w.weightedTot += weight
	if isLoss {
		w.weightedLoss += weight
	}
	w.lastUpdate = now
}

func (w *ewmaLossWindow) rate() float64 {
	if w.weightedTot <= 1e-9 {
		return 0
	}
	denom := w.weightedTot
	if denom < lossMinEffectiveSamples {
		denom = lossMinEffectiveSamples
	}
	r := w.weightedLoss / denom
	if r < 0 {
		return 0
	}
	if r > 1 {
		return 1
	}
	return r
}

func (w *ewmaLossWindow) reset() {
	w.weightedLoss = 0
	w.weightedTot = 0
	w.lastUpdate = time.Time{}
}

// lossTracker combines a fast (~15s) and slow (60s) continuous-time EWMA loss estimator.
// Its effective rate responds rapidly to sudden bursts while requiring sustained clean probes
// over the slow window before declaring a degraded link fully recovered.
// Zero value is immediately usable.
type lossTracker struct {
	fast ewmaLossWindow
	slow ewmaLossWindow
}

func (lt *lossTracker) ensureInit() {
	if lt.fast.tauSec <= 0 {
		lt.fast.tauSec = lossFastTauSec
	}
	if lt.slow.tauSec <= 0 {
		lt.slow.tauSec = lossSlowTauSec
	}
}

func (lt *lossTracker) observe(isLoss bool, weight float64, now time.Time) {
	if lt == nil {
		return
	}
	lt.ensureInit()
	lt.fast.observe(isLoss, weight, now)
	lt.slow.observe(isLoss, weight, now)
}

func (lt *lossTracker) fastRate() float64 {
	if lt == nil || lt.fast.weightedTot <= 1e-9 {
		return 0
	}
	return lt.fast.rate()
}

func (lt *lossTracker) slowRate() float64 {
	if lt == nil || lt.slow.weightedTot <= 1e-9 {
		return 0
	}
	return lt.slow.rate()
}

// rate returns the blended effective loss ratio in [0, 1]:
//
//	p_eff = max(p_slow, 0.65*p_fast + 0.35*p_slow)
//
// This reacts promptly to fresh loss spikes via fast, while slow holds the rate up until the link
// stays clean long enough to avoid flapping back onto an intermittent path.
func (lt *lossTracker) rate() float64 {
	if lt == nil || lt.slow.weightedTot <= 1e-9 {
		return 0
	}
	f := lt.fast.rate()
	s := lt.slow.rate()
	blended := lossFastBlendWeight*f + lossSlowBlendWeight*s
	if s > blended {
		return s
	}
	return blended
}

func (lt *lossTracker) lossBP() uint16 {
	return lossFloatToBP(lt.rate())
}

func (lt *lossTracker) hasSamples() bool {
	return lt != nil && lt.slow.weightedTot > 1e-9
}

func (lt *lossTracker) reset() {
	if lt == nil {
		return
	}
	lt.fast.reset()
	lt.slow.reset()
}

// probeLossTimeout returns how long a single direct ping/large-probe may go unanswered before
// being counted as a loss sample by the EWMA estimator (clamped to [4s, 8s], 6s when RTT unknown).
// This lets loss detection react on the very next 4s probe tick without waiting the full 12s
// hard failure timeout used for failStreak.
func probeLossTimeout(rttMs int64) time.Duration {
	if rttMs <= 0 {
		return 6 * time.Second
	}
	d := time.Duration(rttMs*4) * time.Millisecond
	if d < 4*time.Second {
		return 4 * time.Second
	}
	if d > 8*time.Second {
		return 8 * time.Second
	}
	return d
}

// effectiveEdgeCostMs computes the loss-penalized additive Dijkstra edge cost in milliseconds:
//
//	p <= 0.005: cost = rttMs
//	p >  0.005: cost = round(rttMs / (1-p)^2 + 150 * p / (1-p))
//
// Strictly non-negative, monotonically increasing in both rttMs and lossRate, and reduces
// identically to raw rttMs when lossRate <= 0.5%.
func effectiveEdgeCostMs(rttMs int64, lossRate float64) int64 {
	if rttMs <= 0 {
		rttMs = 1
	}
	if math.IsNaN(lossRate) || math.IsInf(lossRate, 0) || lossRate <= lossNoiseFloor {
		return rttMs
	}
	p := lossRate
	if p > lossMaxClamp {
		p = lossMaxClamp
	}
	surv := 1.0 - p
	cost := float64(rttMs)/(surv*surv) + lossPenaltyFloorMs*p/surv
	out := int64(math.Round(cost))
	if out < rttMs {
		return rttMs
	}
	return out
}

func lossFloatToBP(lossRate float64) uint16 {
	if math.IsNaN(lossRate) || math.IsInf(lossRate, 0) || lossRate <= 0 {
		return 0
	}
	if lossRate >= 1 {
		return 10000
	}
	return uint16(math.Round(lossRate * 10000.0))
}

func lossBPToFloat(bp uint16) float64 {
	if bp == 0 {
		return 0
	}
	if bp >= 10000 {
		return 1.0
	}
	return float64(bp) / 10000.0
}

func lossFloatToPct1(lossRate float64) float64 {
	if math.IsNaN(lossRate) || math.IsInf(lossRate, 0) || lossRate <= 0 {
		return 0
	}
	if lossRate >= 1 {
		return 100.0
	}
	return math.Round(lossRate*1000.0) / 10.0
}

// combinePathLoss returns the end-to-end loss ratio across independent serial hops:
// 1 - prod(1 - p_i).
func combinePathLoss(hopLosses ...float64) float64 {
	surv := 1.0
	for _, p := range hopLosses {
		if math.IsNaN(p) || math.IsInf(p, 0) || p <= 0 {
			continue
		}
		if p >= 1 {
			return 1.0
		}
		surv *= (1.0 - p)
	}
	out := 1.0 - surv
	if out < 0 {
		return 0
	}
	if out > 1 {
		return 1
	}
	return out
}

func clampLossBP(bp uint16) uint16 {
	if bp > 10000 {
		return 10000
	}
	return bp
}

// ewmaRateWindow implements a continuous-time exponentially weighted moving average of
// throughput in bytes/second using time constant tauSec:
//
//	r(t) = r(t_prev) * exp(-dt / tau) + (deltaBytes / dt) * (1 - exp(-dt / tau))
type ewmaRateWindow struct {
	tauSec     float64
	rateBps    float64
	lastUpdate time.Time
}

func (w *ewmaRateWindow) observeDelta(deltaBytes uint64, dtSec float64, now time.Time) {
	if dtSec <= 0 {
		return
	}
	if w.tauSec <= 0 {
		w.tauSec = bwSlowTauSec
	}
	effDt := dtSec
	if effDt < 0.25 {
		effDt = 0.25
	}
	instRate := float64(deltaBytes) / effDt
	decay := math.Exp(-dtSec / w.tauSec)
	w.rateBps = w.rateBps*decay + instRate*(1.0-decay)
	if w.rateBps < 0.5 && deltaBytes == 0 {
		w.rateBps = 0
	}
	w.lastUpdate = now
}

func (w *ewmaRateWindow) rateAt(now time.Time) uint64 {
	if w.rateBps <= 0 || w.lastUpdate.IsZero() {
		return 0
	}
	tau := w.tauSec
	if tau <= 0 {
		tau = bwSlowTauSec
	}
	r := w.rateBps
	if !now.IsZero() {
		dt := now.Sub(w.lastUpdate).Seconds()
		if dt > 0 {
			r *= math.Exp(-dt / tau)
		}
	}
	if r < 1.0 || math.IsNaN(r) || math.IsInf(r, 0) {
		return 0
	}
	return uint64(math.Round(r))
}

func (w *ewmaRateWindow) reset() {
	w.rateBps = 0
	w.lastUpdate = time.Time{}
}

// bwTracker combines fast (15s) and slow (60s) continuous-time EWMA bandwidth estimators (bytes/sec).
// Zero value is immediately usable.
type bwTracker struct {
	fast ewmaRateWindow
	slow ewmaRateWindow
}

func (bt *bwTracker) ensureInit() {
	if bt.fast.tauSec <= 0 {
		bt.fast.tauSec = bwFastTauSec
	}
	if bt.slow.tauSec <= 0 {
		bt.slow.tauSec = bwSlowTauSec
	}
}

func (bt *bwTracker) observeDelta(deltaBytes uint64, dtSec float64, now time.Time) {
	if bt == nil || dtSec <= 0 {
		return
	}
	bt.ensureInit()
	bt.fast.observeDelta(deltaBytes, dtSec, now)
	bt.slow.observeDelta(deltaBytes, dtSec, now)
}

func (bt *bwTracker) fastRateAt(now time.Time) uint64 {
	if bt == nil {
		return 0
	}
	return bt.fast.rateAt(now)
}

func (bt *bwTracker) slowRateAt(now time.Time) uint64 {
	if bt == nil {
		return 0
	}
	return bt.slow.rateAt(now)
}

func (bt *bwTracker) reset() {
	if bt == nil {
		return
	}
	bt.fast.reset()
	bt.slow.reset()
}
