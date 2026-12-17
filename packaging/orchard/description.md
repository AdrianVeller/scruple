Scruple (XSL) is a minimalist, CPU-mineable UTXO cryptocurrency secured by post-quantum SQIsign signatures and RandomX proof of work. This app is the full desktop client, written in pure Rust.

- An HD wallet with 24-word recovery phrases, multisig and watch-only support
- An embedded full node that verifies the chain itself
- A solo and pool miner for the CPU
- A block explorer and charts for the chain it follows

The `scruple` command-line node is included and runs with `flatpak run --command=scruple money.scruple.wallet`. It shares the desktop wallet's chain data and wallets unless given other paths.
