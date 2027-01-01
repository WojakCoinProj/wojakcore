# WojakCoin DAA V3 — Calm ASERT + Delayed RTT

## Intent

Wojak is **not** BCH/BTC: multipool hashrate can swing hard. But fixing that with
**ultra-short half-lives and continuous RTT** overshoots and destroys stability.

V3 goals:

1. **Normal mining** — stable block cadence via a **few-hour** absolute ASERT baseline  
2. **Near stall / difflock only** — **delayed RTT** eases *this* block after FTL+blocktime  
3. **Stable hashrate** — RTT stays completely idle  

Activates on mainnet at height **271000** (est. Monday, Dec 28, 2026) with the RTT layer disabled (`nAsertRttHalfLife = 0`).

## Why not the previous short-τ + continuous RTT draft

| Issue | Effect |
|-------|--------|
| τ ≈ 30 min baseline | Over-reacts to Poisson noise and multipool blips → overshoot |
| RTT from the first second past T | Constant messy swings; every slightly late block eases |
| BCH τ ≈ 2 days copied naively | Wrong scale discussion: BCH is *stable* hashrate; we want calm hours, not days of paralysis |

BCH’s multi-day half-life is correct for **stable** hash. Wojak uses a **shorter but still multi-hour** baseline so variance settles without panic, plus a **gated** RTT for difflock escape only.

## Design

### Layer 1 — Baseline absolute ASERT (`τ = 3 hours`)

```
base = anchor_target * 2^((t_tip − t_ref − (h_tip − h_ref + 1)·T) / τ)
```

- `T = 120 s`
- Anchor = block **270999** (fixed; no nBits error accumulation)
- Candidate `nTime` **ignored** for the schedule
- Integer **aserti3-2d** (BCH/eCash)

Under normal variance this is the only layer that matters. A 200× hash burst is braked by ASERT rising on the schedule; after they leave, baseline eases over hours—not locked forever like V2 clamps.

### Layer 2 — Delayed RTT (stall / difflock escape)

```
rtt_start = FTL + T = 15 min + 2 min = 17 min
if st > rtt_start:
    next = base * 2^((st − rtt_start) / τ_rtt)   # τ_rtt = 15 min
else:
    next = base   # RTT completely silent
```

- One block may sit through a full FTL window **without** RTT thrash  
- Only after **~17 minutes** of solvetime does difficulty start dropping on *this* block  
- Excess-only easing → no free swing for ordinary late blocks  
- Miners refresh GBT after the delay if stuck (difflock break)  
- Absolute schedule still uses the anchor only  

### What we do not claim

- **KMD assetchains** (e.g. POW-heavy modes with POS): stuck behaviour is largely
  **POS-ratio gating** (wallet rejects excess POW until a POS block), not a pure
  PoW RTT DAA. That mechanism does **not** exist on non-assetchain KMD/ARRR/HUSH/VRSC.
- **XEC-style dual wall** (baseline + explosive reject of too-close blocks) is an
  interesting *secondary* anti-burst idea; not implemented here. Baseline ASERT
  already brakes sustained 200×; delayed RTT only helps clear the resulting
  difflock, it does not try to be the attack wall.

## Parameters (mainnet)

| Param | Value | Role |
|-------|--------|------|
| `nAsertActivationHeight` | **271000** | Activates est. Monday, Dec 28, 2026 |
| `nAsertHalfLife` | **10800** (3 h) | Calm baseline |
| `nAsertRttStartDelay` | **1020** (15m+2m) | Unused on mainnet while RTT is disabled |
| `nAsertRttHalfLife` | **0** (disabled) | RTT disabled on mainnet (`UpdateTime()` / GBT safety) |
| Anchor | height **270999** | Absolute ASERT reference |

## Networks

| Network | Behaviour |
|---------|-----------|
| mainnet | V3 (baseline ASERT, RTT disabled) from 271000; V2 for 1000 ≤ h < 271000 |
| testnet | V3 always on |
| regtest | unchanged (`fPowNoRetargeting`) |

## References

- BCH **aserti3-2d** (absolute ASERT integer math)
- zawy12 difficulty-algorithms discussions (ASERT preferred over clamped SMA; continuous limits are harmful) — used selectively; **not** as a mandate for ultra-short τ on small coins
- Wojak V2 stall history (~29 min after 176499) — motivates delayed RTT, not continuous RTT

---

## DAA V3.1 — Faster 45-Minute ASERT Half-Life (Height 273600)

### Motivation

Live mainnet observation after the height **271000** activation showed why a **3-hour** half-life is too sluggish for WojakCoin's hashrate profile:

- When a dominant pool (~70% hashrate) dropped off at height 271000, difficulty took **~6.5 hours** (80 blocks, 271000–271079) to descend from 27.5M to 12.2M, producing 9 of the 10 gaps >10 minutes (max 25.1m).
- Once difficulty settled (blocks 271080–271171), average block spacing converged to **121.9s** with only one 10.2m gap—confirming ASERT itself works as designed, and that recovery speed was the bottleneck.

### Parameters

- **Activation height (mainnet):** `nAsertV2ActivationHeight = 273600` (est. Friday, Jan 1, 2027 (~10:48 AM PST))
- **Anchor:** block `273599` (parent timestamp = block `273598`)
- **Half-life:** `nAsertV2HalfLife = 2700 s` (**45 minutes** = 22.5 blocks)
- **RTT layer:** remains disabled on mainnet (`nAsertRttHalfLife = 0`)

### Why 45 minutes and why RTT stays off on mainnet

- Cuts recovery time after a 70% hashrate drop nearly **3×** (7.8h → 2.7h) and cuts >10-minute gaps during recovery by more than half (7.4 → 3.2), while keeping constant-hash variance virtually unchanged (SD 122.2s vs 120.7s) and avoiding the profit-hopping oscillation seen at ≤30m.
- Keeping RTT disabled on mainnet ensures `nBits` depends **only** on `pindexLast` and never on candidate `pblock->nTime`. Stratum pools and ASICs routinely roll `nTime` forward between `getblocktemplate` polls; any time-dependent `nBits` would cause `bad-diffbits` rejections during stalls even after fixing `UpdateTime()`. (`UpdateTime()` in `src/miner.cpp` is still updated to refresh `nBits` whenever `nAsertRttHalfLife > 0` for testnet/regtest hygiene.)
- Blocks before `271000` remain under legacy/V2 rules; blocks `271000..273599` remain bit-for-bit under 3h ASERT anchored at `270999`.
