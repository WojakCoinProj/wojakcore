// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <uint256.h>
#include <limits>

namespace Consensus {

enum DeploymentPos
{
    DEPLOYMENT_TESTDUMMY,
    DEPLOYMENT_TAPROOT, // Deployment of Schnorr/Taproot (BIPs 340-342)
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in versionbits.cpp
    MAX_VERSION_BITS_DEPLOYMENTS
};

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit;
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime;
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout;
    /** If lock in occurs, delay activation until at least this block
     *  height.  Note that activation will only occur on a retarget
     *  boundary.
     */
    int min_activation_height{0};

    /** Constant for nTimeout very far in the future. */
    static constexpr int64_t NO_TIMEOUT = std::numeric_limits<int64_t>::max();

    /** Special value for nStartTime indicating that the deployment is always active.
     *  This is useful for testing, as it means tests don't need to deal with the activation
     *  process (which takes at least 3 BIP9 intervals). Only tests that specifically test the
     *  behaviour during activation cannot use this. */
    static constexpr int64_t ALWAYS_ACTIVE = -1;

    /** Special value for nStartTime indicating that the deployment is never active.
     *  This is useful for integrating the code changes for a new feature
     *  prior to deploying it on some or all networks. */
    static constexpr int64_t NEVER_ACTIVE = -2;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
    int nSubsidyHalvingInterval;
    /* Block hash that is excepted from BIP16 enforcement */
    uint256 BIP16Exception;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;
    /** Block height at which Segwit (BIP141, BIP143 and BIP147) becomes active.
     * Note that segwit v0 script rules are enforced on all blocks except the
     * BIP 16 exception blocks. */
    /** Block height at which SegWit (BIP 141/143/147) becomes active (mainnet: 288200, testnet/regtest: 0). */
    int SegwitHeight;
    /** Block height at which Witness v2 Falcon-512 post-quantum signatures become active (requires SegWit; mainnet: 288200, testnet: 5000, regtest: 0). */
    int nFalcon512Height;
    /** Don't warn about unknown BIP 9 activations below this height.
     * This prevents us from warning about the CSV and segwit activations. */
    int MinBIP9WarningHeight;
    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * (nPowTargetTimespan / nPowTargetSpacing) which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t nRuleChangeActivationThreshold;
    uint32_t nMinerConfirmationWindow;
    BIP9Deployment vDeployments[MAX_VERSION_BITS_DEPLOYMENTS];
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    /** WojakCoin: DAA V2 fork activation height */
    int nDifficultyV2ForkHeight;
    /**
     * WojakCoin: Height of the first block whose *nBits* use DAA V3
     * (absolute ASERT baseline; delayed RTT disabled on mainnet).
     * Mainnet: 271000 (est. Monday, Dec 28, 2026).
     * 0 = always-on (testnet); negative = disabled (regtest / fPowNoRetargeting).
     */
    int nAsertActivationHeight;
    /**
     * Baseline absolute ASERT half-life (seconds). One half-life of schedule
     * lag → 2× target. Few hours keeps block cadence stable under normal
     * hashrate variance (not multipool panic-reactive).
     */
    int64_t nAsertHalfLife;
    /**
     * Delayed RTT: solvetime must exceed this many seconds past the parent
     * before RTT eases *this* block. Intended as FTL + blocktime so normal
     * mining never triggers RTT; only near-stall / difflock does.
     * 0 with nAsertRttHalfLife>0 would mean RTT from the first second (avoid).
     */
    int64_t nAsertRttStartDelay;
    /**
     * RTT half-life (seconds) applied only to *excess* solvetime after
     * nAsertRttStartDelay. 0 disables RTT entirely (pure baseline ASERT).
     */
    int64_t nAsertRttHalfLife;
    /**
     * WojakCoin: Height of the first block whose nBits use the faster ASERT
     * half-life (nAsertV2HalfLife) anchored at (nAsertV2ActivationHeight - 1).
     * Blocks in [nAsertActivationHeight, nAsertV2ActivationHeight - 1] remain
     * validated under nAsertHalfLife (3h) and anchor (nAsertActivationHeight - 1).
     * Mainnet: 273600 (est. Friday, Jan 1, 2027 (~10:48 AM PST)). Negative = disabled.
     */
    int nAsertV2ActivationHeight;
    /**
     * Faster absolute ASERT half-life (seconds) active from nAsertV2ActivationHeight.
     * 45 minutes (2700s = 22.5 blocks) cuts recovery time after large hashrate drops
     * ~3x compared to 3h while keeping constant-hash variance and hopping stability intact.
     */
    int64_t nAsertV2HalfLife;
    /** WojakCoin: Maximum reorg depth allowed */
    int nMaxReorgDepth;
    /** WojakCoin: Height at which reorg limit activates */
    int nReorgLimitActivationHeight;
    /** WojakCoin: Height at which 15-min max future block time activates (time-warp hardening) */
    int nMaxFutureBlockTimeActivationHeight;
    /** The best chain should have at least this much work */
    uint256 nMinimumChainWork;
    /** By default assume that the signatures in ancestors of this block are valid */
    uint256 defaultAssumeValid;

    /**
     * If true, witness commitments contain a payload equal to a Bitcoin Script solution
     * to the signet challenge. See BIP325.
     */
    bool signet_blocks{false};
    std::vector<uint8_t> signet_challenge;
};
} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
