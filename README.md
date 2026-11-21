<p align="center"><img src=".github/hero.svg" alt="chains" width="880"></p>

# Hanzo Chains

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/chains&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/chains&ref=main&action=edit)

VM plugin binaries for the Hanzo AI Network. Includes all standard Lux VMs plus Hanzo-specific chains.

## Standard VMs (from Lux)

aivm, bridgevm, dexvm, evm, graphvm, identityvm, keyvm, oraclevm, quantumvm, relayvm, servicenodevm, teleportvm, thresholdvm, zkvm

## Hanzo-Specific VMs

- **hanzo-evm** — Lux EVM with Hanzo AI precompiles (PQ crypto, threshold sigs, DEX, FHE, ZK, Graph)

## Build

```bash
make            # build all
make hanzo-evm  # build one
```

## Install

```bash
lpm install-github hanzoai/chains --pattern "hanzo-evm-{os}-{arch}"
```
