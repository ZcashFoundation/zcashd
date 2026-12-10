(note: this is a temporary file, to be added-to by anybody, and moved to
release-notes at release time)

Notable changes
===============

The sections below that are new since zebra-compat-v1.3.0 come from the
upstream valargroup releases v1.3.1 to v1.3.6. Where they name a version from
v1.3.1 to v1.3.6, they mean one of those upstream releases, none of which was
published as a zebra-compat release.

Linux binary platform requirements
----------------------------------

The Linux x86_64 binaries need glibc 2.35 or newer, so they run on Ubuntu 22.04
and later and Debian 12 and later. The upstream v1.3.3 binaries needed glibc 2.42
and did not start on Ubuntu 24.04, Debian 12 or Debian 13 (``version
`GLIBC_2.42' not found``); v1.3.3 was withdrawn.

Release archive includes zcashd-wallet-tool
-------------------------------------------

The Linux release archive now contains `bin/zcashd-wallet-tool` beside
`bin/zcashd` and `bin/zcash-cli`. A new wallet refuses to create accounts until
its recovery phrase backup is confirmed, so `z_getnewaccount` fails with error
-18 ("Please acknowledge that you have backed up the wallet's emergency
recovery phrase by using zcashd-wallet-tool first."). Earlier archives did
not ship the tool, so the only way past this was starting zcashd with
`-walletrequirebackup=false`.

With zcashd running, run `bin/zcashd-wallet-tool` with the same `-datadir`,
`-conf` and RPC options you pass to `zcash-cli`. It shows the recovery phrase,
asks you to re-enter three of its words, and then confirms the backup through
`zcash-cli`, which it finds in the same directory. `SHA256SUMS.txt` covers the
archive, and the debug archive holds the tool's symbols as
`zcashd-wallet-tool.dbg`.

New wallets restart without -rescan after a quick catch-up
----------------------------------------------------------

A new wallet that caught up quickly and restarted within about ten minutes, for
example on a node restored from a snapshot, no longer fails to start with
"Ironwood witnesses cannot rewind to the rescan height. Restart with -rescan."
In v1.3.5 every later start failed the same way until zcashd was run once with
`-rescan`. The wallet saves its position only every ten minutes, so on restart
it rescans from the block it was created at. Its startup rescan skipped ahead
to the wallet's creation time, past the block where it had just rebuilt its
Ironwood note tree, and the tree could not move back to where the rescan began.
The rescan now starts no later than that block. Wallets already in this state
start normally after upgrading.

Sidecar sync after burst mining
------------------------------

The sidecar now fetches headers through its peer's tip after block announcements
arrive while a header request is pending. Out-of-order announcements could
previously leave it one or more blocks behind until another block was announced.

NU7 consensus support
---------------------

This release adds consensus support for the NU7 network upgrade (the ZIP 259
set, consensus branch ID `0x77190ad9`). NU7 activated on Testnet at height
4,465,026 on 2026-10-04, and zebra-compat-v1.2.0 and earlier sidecars cannot
follow Testnet past that height. Mainnet NU7 is scheduled at height 3,543,405,
matching Zebra's Mainnet schedule. Upgrade before that height to keep following
Mainnet.

Run this release behind Zebra 7.0.0 or later. From NU7 activation, Zebra and
the sidecar each disconnect a peer that advertises an older protocol version,
so both must be upgraded.

From NU7:

- **25-second blocks (ZIP 218).** The target spacing drops from 75 to 25
  seconds and the difficulty averaging window grows from 17 to 102 blocks. The
  halving interval triples and the block subsidy is divided by 3, so issuance
  per unit of time is unchanged, and the funding streams and lockbox follow the
  new schedule.
- **Per-block shielded limits (ZIP 218).** A block holds at most 330 Orchard
  actions, 330 Ironwood actions and 300 Sapling spends and outputs, within a
  combined budget of 330, and no Sprout JoinSplits.
- **Fee burning (ZIP 235).** 60% of each block's transaction fees are burned:
  the coinbase may claim only `F - floor(6F/10)` of the block's fees `F`.
- **Network Sustainability Mechanism (ZIP 237).** Burned fees are added to the
  NSM balance, which is paid back out to miners gradually from the reissuance
  height. `getblockchaininfo` reports it as `nsmValueBalanceZat`.
- **No v4 transactions (ZIP 2003).** v4 transactions, coinbase included, are
  invalid.

The protocol version is now 170190, the Mainnet NU7 version. The Rust crates
are Zakura Common 2.2.0, Zakura's forks of the Zcash protocol and cryptography
crates. A CI job checks zcashd's NU7 consensus values against Zakura's.

Action required for Sprout users BEFORE NU7 activation
------------------------------------------------------

- **Sprout funds become permanently unspendable at NU7.** ZIP 2003 makes v4
  transactions, the only ones that can spend Sprout notes, invalid. Move any
  Sprout funds to a Sapling or transparent address well before the activation
  height, with `z_sendmany` or the Sprout-to-Sapling migration
  (`z_setmigration`).
- **Do not rely on the migration's last rounds.** The migration stops creating
  transactions a few blocks before NU7, and skips any round whose transactions
  could still be unmined when NU7 activates.

Wallet changes from NU7
-----------------------

- Wallet transactions using Ironwood are v6. Other wallet transactions are v5, even with `-preferredtxversion=4`.
- The default expiry delta becomes 120 blocks, the same time as 40 blocks at
  the old spacing. `-txexpirydelta` still overrides it.
- Sprout spends and the Sprout-to-Sapling migration are refused with an error.
- A transaction with more than 300 Sapling spends and outputs is refused,
  because no block could hold it.

Deeper reorgs: wallet and pruning impact
----------------------------------------

Since zebra-compat-v1.2.0, zcashd accepts reorgs of up to 1000 blocks
(previously 99), matching Zebra's `MAX_BLOCK_REORG_HEIGHT`, so the sidecar
follows every reorg Zebra does. This has costs for wallets and pruned nodes:

- **Larger wallets.** The wallet keeps 1001 cached witnesses for each unspent
  Sprout or Sapling note (previously 100), about 10 times the memory and disk
  per note, and its Orchard note commitment tree keeps 1001 checkpoints. Since
  anyone who knows a Sapling address can send it notes, a wallet sent many small
  "dust" notes grows accordingly: at least about 600 MiB per ZEC the sender
  spends on fees.
- **One-way wallet upgrade.** zebra-compat-v1.1.0 and earlier abort on a
  wallet written by zebra-compat-v1.2.0 or later, once one of its notes has
  more than 100 cached witnesses. This corrects the zebra-compat-v1.2.0 release
  notes, which said that downgrading still worked. Back up `wallet.dat` before
  upgrading from zebra-compat-v1.1.0 or earlier.
- **Reorg tolerance builds up after upgrading.** A wallet upgraded from
  zebra-compat-v1.1.0 or earlier starts with only the last 100 blocks of
  history and reaches the full 1000 over the next 900 or so blocks. A reorg as
  deep as its history or deeper, in that window, stops the node; restart with
  `-rescan`.
- **Pruned nodes keep more blocks.** A pruned node keeps the last 1001 blocks
  (previously 288). With large blocks this can exceed the 550 MiB minimum
  `-prune` target, so allow at least 2 GiB. A recently upgraded pruned node has
  already pruned older blocks, so it cannot follow a reorg deeper than the
  blocks it has kept until it holds 1001 again.

Mempool around network upgrades
-------------------------------

Zebra penalizes a peer that relays a transaction it rejects (it bans the peer
once its misbehavior score reaches 100), and Zebra may be a few blocks ahead of
the sidecar. The mempool therefore also checks each transaction at the highest
height Zebra could check it at (3 blocks past the next block, or past the block
after Zebra's best header), and drops any it holds that are no longer valid
there.

So in the last few blocks before an upgrade activates, the mempool refuses new
transactions with `tx-invalid-at-relay-height`, and drops the ones it holds.
From activation, it accepts transactions for the new upgrade. From NU7 it also
refuses any transaction that exceeds a ZIP 218 per-block limit.

Mining
------

Block templates follow the ZIP 218 per-block limits, the ZIP 235 fee split and
ZIP 237 reissuance, and `getblocksubsidy` reports the NU7 amounts. Once
reissuance is active, `getblocktemplate` no longer builds the next block's
coinbase in advance, since it depends on that block's NSM balance.

Other fixes
-----------

- v6 transactions are standard from NU6.3. Previously the mempool rejected
  every v6 transaction relayed to it as `nu5-version`.
- Fixed a sync stall: when Zebra stopped answering a `getdata` at its 1 MB
  limit, the sidecar waited for the download timeout on each remaining block,
  and each wait was longer than the last.

NU6.3 (Ironwood) consensus support
----------------------------------

This release adds full consensus and node support for the NU6.3 network
upgrade, which introduces the Ironwood shielded pool (testnet activation
height 4134000; mainnet activation height 3428143). zcashd
validates and follows the chain across NU6.3 activation, including blocks
containing v6 transactions with Ironwood bundles, and exposes node-level
observability for the new pool: an "ironwood" value pool in `getblockchaininfo`
and `getblock`, `finalironwoodroot` in `getblock`, an ironwood section in
`z_gettreestate` and `z_getsubtreesbyindex`, and an "ironwood" bundle in
verbose `getrawtransaction`/`decoderawtransaction` output for v6 transactions.

Ironwood wallet shielding and transparent payouts
--------------------------------------------------

From NU6.3, `z_shieldcoinbase` can spend mature transparent mining rewards into
Ironwood. Ironwood uses the Orchard receiver in a Unified Address. The wallet
tracks balances and notes in the two pools separately. Address-filtered receipt
and unspent-note queries return only notes sent to the requested receivers.
Shielding to another wallet’s Unified Address uses its Sapling receiver when
present. Existing Orchard notes remain unavailable for spending through this
wallet after NU6.3.

For example, create a wallet-owned sweep address with `z_getaddressforaccount` using the
receiver list `["orchard"]`. Supply the account's actual address and the
transparent addresses and amounts for the payout job in these commands:

```sh
zcash-cli z_shieldcoinbase "$MINING_ADDRESS" "$SWEEP_ADDRESS" null 50
zcash-cli z_getoperationresult '["<shield-operation-id>"]'
zcash-cli z_getbalanceforaccount "$ACCOUNT"
zcash-cli z_sendmany "$SWEEP_ADDRESS" '[{"address":"<worker-1-taddr>","amount":1.25},{"address":"<worker-2-taddr>","amount":0.75}]' 1 null AllowRevealedRecipients
zcash-cli z_getoperationresult '["<payout-operation-id>"]'
```

Poll each operation until it finishes. Wait for the shield to confirm before
paying recipients. `remainingUTXOs` in the shielding result counts eligible
rewards left for a subsequent sweep. A payout can also have one destination.
The wallet pays the specified amounts, deducts the fee from the sweep account,
and returns change to its internal Ironwood receiver. Restoring an older wallet
backup requires the original blocks to rebuild the notes and their witnesses.

Use an Orchard-only sweep UA for the Ironwood payout path. Sending from a UA
with both Sapling and Orchard receivers keeps its usual funding and privacy
rules. It can spend Sapling with `AllowRevealedRecipients`, including after
the same account has received and spent Ironwood.

Pool sweepers that move transparent rewards with `z_sendmany` instead of
`z_shieldcoinbase` can send them to the sweep UA from NU6.3: transparent
funds to one of this wallet's Unified Addresses with an Orchard receiver
produce one Ironwood output, and any change returns to a transparent address.
As with `z_shieldcoinbase`, another wallet's Unified Address receives through
its Sapling receiver. Pass
`AllowRevealedSenders`, or `AllowFullyTransparent` when there is change. With
`-allowdeprecated=legacy_privacy`, an omitted policy allows it, as it does for
a Sapling address. Sending to more than one Unified Address, or from shielded
funds to a Unified Address, remains unsupported.

With stock s-nomp, set `zAddress` to the sweep UA. Its startup check uses
`z_validateaddress.ismine`. Its two-argument `z_sendmany` refill spends the
eligible balance, leaves 10,000 zatoshis (0.0001 ZEC) for the fee, and pays
one transparent address. This call requires ten confirmations and permits
revealed recipients. An explicit privacy policy still applies. The deprecated
`z_getbalance` RPC is enabled by default. `-allowdeprecated=none` disables it. Pass the same
confirmation count when estimating the refill balance. On the sweep UA this
RPC reports confirmed Ironwood funds from NU6.3. Historical Orchard remains
visible in `z_getbalanceforaccount`. [Stock s-nomp refill](https://github.com/s-nomp/s-nomp/blob/e6498056547d77d684097fe3024eb47110177e30/libs/paymentProcessor.js#L294-L306)

The stock fee covers zcashd's default policy for a refill of up to nine notes
(10 logical actions). For a refill spending 24 Ironwood notes to one standard
P2PKH output, the transaction has 25 logical actions. zcashd's default policy
requires 25,000 zatoshis. To accept the stock fee locally, set
`-txunpaidactionlimit` to at least 15 for this refill (the default is zero). A Zebra 7.2.0 or later peer requires 400 zatoshis per
action, so the stock fee covers exactly 25 actions. At **25 notes**, the same
refill needs **10,400 zatoshis** at the peer. Increasing zcashd's local limit
cannot make the peer relay it. Keep stock refills within 24 notes, or adapt the
pool software to split larger refills or reserve a fee that covers them.
A successful wallet operation reports local submission. Use the Zebra peer's
mempool to check relay and a mined block to confirm payment.

Stock Miningcore requests eight confirmations, sets a fixed fee of 10,000
zatoshis and batches up to 50 workers. Under zcashd's default relay policy
that fee covers up to eight standard P2PKH workers and two padded Ironwood
actions. With 50 such outputs and two Ironwood actions, the minimums are
52,000 zatoshis at default zcashd and 20,800 at a Zebra 7.2.0 or later peer.
Adapt Miningcore's fee calculation to the batch it submits. For example, 80
standard outputs and two Ironwood actions need 82,000 zatoshis at default
zcashd. The shielding source can be `"*"`. [Stock Miningcore payout handler](https://github.com/oliverw/miningcore/blob/a553f62301f44c6df80891e408b6526d1dd98692/src/Miningcore/Blockchain/Equihash/EquihashPayoutHandler.cs#L41-L123)

Size batches using the serialized transaction limit of 2,000,000 bytes, the
wallet's maximum fee, and its Orchard action limit (which also applies to
Ironwood notes). A payout with many recipients or many small input notes can
reach different limits. From NU7, a block can contain at most 330 Ironwood
actions. Check the returned operation result before retrying a batch.

Ironwood transfers the wallet supports from NU6.3
-------------------------------------------------

From NU6.3, v1.3.5 and this release create Ironwood transactions for exactly
three kinds of transfer:

- `z_shieldcoinbase` from mature transparent mining rewards into the pool,
  addressed to one of this wallet's Unified Addresses with an Orchard receiver.
- `z_sendmany` from transparent funds to one of this wallet's own Unified
  Addresses with an Orchard receiver. Any change returns to a transparent
  address.
- `z_sendmany` from this wallet's Ironwood funds to transparent recipients,
  one or many per call.

The wallet refuses any other transfer that would create an Orchard output or
spend Ironwood funds, with zcashd's own error:

```
This transfer to an Orchard receiver is unsupported from NU6.3. For Ironwood, use z_shieldcoinbase to shield rewards, z_sendmany from transparent funds to one of this wallet's Unified Addresses with transparent change, or z_sendmany to pay transparent recipients.
```

In particular, paying a shielded or Unified Address outside this wallet from
its Ironwood funds is refused this way. To move Ironwood funds out of the
wallet, pay a transparent address. Spending Orchard notes received before NU6.3
fails with "Historical Orchard notes cannot be spent from NU6.3."

A mainnet test on 2026-11-27 with a fresh v1.3.5 wallet mined every supported
transfer above at 1,000 zatoshis per logical action.

### Restarting a new wallet soon after it catches up

A new wallet that is restarted soon after it first catches up with the chain
can stop during startup with:

```
Ironwood witnesses cannot rewind to the rescan height. Restart with -rescan.
```

Start zcashd once with `-rescan`, which rebuilds the wallet's notes and
witnesses from the blocks, then restart it normally from then on.

Lower ZIP 317 fee
-----------------

The wallet now charges 1,000 zatoshis per logical action instead of ZIP 317's
5,000, so the minimum fee for a transaction (two grace actions) is 2,000
zatoshis instead of 10,000. The same rate sets the default fee of `z_sendmany`,
`z_shieldcoinbase`, `z_mergetoaddress` and the legacy sending RPCs, and the
count of unpaid actions that this node's mempool checks against
`-txunpaidactionlimit`. Zebra 7.2.0 and later accept 400 zatoshis per action, so
the wallet's transactions still reach Zebra's mempool. Transactions paying
between 400 and 1,000 zatoshis per action are accepted by Zebra but not by this
node's mempool.

An explicit fee is refused as a likely mistake only above the limit stock
zcashd applies: 4 times its 5,000 zatoshis per logical action, which is 20,000
per action or 20 times this wallet's fee. Every explicit fee that stock zcashd
accepted, including fees that pool software computes at ZIP 317's rate, is
still accepted. `-maxtxfee` (0.1 ZEC by default) still bounds a
transaction's total fee. An explicit fee below 1,000 zatoshis per action is
refused by this node's mempool. For pools:

- s-nomp's 0.0001 ZEC fee reserve now covers up to 10 logical actions. Refills
  of up to nine notes pay the conventional fee without `-txunpaidactionlimit`.
  A 24-note refill needs a limit of at least 15 (previously 23).
- Miningcore's fixed 0.0001 ZEC fee also covers 10 logical actions, up to eight
  workers per batch. A page of 50 transparent recipients with two Ironwood
  actions needs 52,000 zatoshis, so it still needs a larger fee.

P2P sidecar hard-lock
---------------------

This compatibility build is intended to run as a wallet/RPC sidecar behind
Zakura. It now refuses to start unless exactly one `-connect=<zakura-address>`
peer is configured, never opens a P2P listener, and rejects `-addnode`,
`-seednode`, `-bind`, and `-whitebind`. The `addnode` RPC is not registered and
returns `Method not found`.

This makes the sidecar's P2P isolation a binary guarantee. Zcashd can only dial
the single Zakura peer supplied at startup, and no public peer can connect
inbound to zcashd.

After publishing this sidecar release, update Zakura's pinned compatibility
manifest and installer checksums to this build.

Compatibility support policy
----------------------------

Unlike upstream zcashd, this compatibility build has no scheduled End of Life.
It no longer contains an End-of-Support height, emits height-based support
warnings, requires the upstream deprecation acknowledgment at startup, or
returns End-of-Service data from `getdeprecationinfo`.

Valargroup reserves the right to announce a future End of Life through a Zakura
compatibility release. Integrators are encouraged to migrate to
[Zakura](https://github.com/zakura-core/zakura) and monitor its
[CHANGELOG](https://github.com/zakura-core/zakura/blob/main/CHANGELOG.md).
