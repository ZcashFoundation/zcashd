(note: this is a temporary file, to be added-to by anybody, and moved to
release-notes at release time)

Notable changes
===============

The sections below that are new since zebra-compat-v1.3.0 come from the
upstream valargroup releases v1.3.1 to v1.4.1. Where they name a version from
v1.3.1 to v1.3.6, they mean one of those upstream releases, none of which was
published as a zebra-compat release.

Changes since zebra-compat-v1.4.0
---------------------------------

This release changes PQ transparent wallet behaviour and the release file
names. It has no consensus changes. The wallet changes matter only to sidecar
wallets that use PQ addresses.

- **PQ change goes to index 0.** PQ transparent change now always returns to
  the account's PQ address at index 0. zebra-compat-v1.4.0 sent it to the
  lowest index among the coins being spent.
- **`z_getaddressforaccount` issues only PQ index 0.** It no longer issues a
  new PQ address after a payment to the previous one settles. Pass
  `diversifier_index` 0 to show the address again. Higher indices that the
  wallet already issued can still be shown.
- **New `-recoverlegacypq` option.** Use it once after restoring a backup that
  might lack PQ addresses issued above index 0 by zebra-compat-v1.4.0. It
  implies `-rescan`. See "Recovering older PQ addresses" below.
- **Release files are named `zcashd-zebra-compat-*`.** The
  zebra-compat-v1.4.0 files were named `zcashd-zakura-compat-*`. Update any
  script that downloads them by name.

The wallet changes follow a clarification of ZIP 333 that was still under review
when this release was prepared ([zcash/zips#1577](https://github.com/zcash/zips/pull/1577)).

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

NU8 consensus support on Mainnet and Testnet
--------------------------------------------

[ZIP 280](https://zips.z.cash/zip-0280) schedules NU8 (consensus branch ID
`0x42e13092`) at Mainnet block 3,685,000 and Testnet block 4,726,000.
Upgrade both the sidecar and its Zebra peer before Mainnet activation. Mainnet
NU8 needs Zebra 8.0.0 or later. Zebra disconnects older sidecars at activation,
leaving them unable to sync.

The sidecar advertises protocol version 170210, which meets the NU8 minimum
on Mainnet (170210) and Testnet (170200).

From NU8:

- **v7 transactions (ZIP 248).** Blocks may contain v7 transactions, which
  carry their value balances as value pool deltas. v5 and v6 transactions
  stay valid and must commit to the NU8 branch ID.
- **Post-quantum transparent outputs (ZIP 273, ZIP 274).** v7 transactions
  may create and spend PQ outputs, which Bonsai signatures authorize.
- **Explicit fees (ZIP 2002).** A v7 transaction states its fee as a value
  pool delta.
- **NSM removals (ZIP 233).** A v7 transaction may remove value from
  circulation into the Network Sustainability Mechanism balance.
- **No new Sapling value (ZIP 219).** No transaction may move value into the
  Sapling pool, and a coinbase may not create Sapling outputs. Sapling funds
  can still be spent out of the pool.
- **Dev fund lockbox (ZIP 1018).** On Mainnet the 8% grants share goes to the
  Future Dev and Legal Defense Fund Lockbox from block 3,685,000 through
  6,132,389. On Testnet the grants stream ended before NU8.

ZIP 273 and ZIP 274 make deployment of Bonsai depend on independent review
and the outcome of an external audit. The activation height alone does not
establish that these conditions have been met.

Wallet changes from NU8:

- The wallet refuses a transaction that moves value into Sapling from another
  pool (ZIP 219). This covers `z_sendmany`, and `z_shieldcoinbase` and
  `z_mergetoaddress` to a Sapling address.
- When a transaction spends from another pool, the wallet does not send change
  to Sapling. It sends change to a transparent address if the privacy policy
  allows revealing recipients, and otherwise refuses the transaction.
- `z_getaddressforaccount` leaves the Sapling receiver out of new unified
  addresses by default.
- `z_shieldcoinbase` and other sends to a Sapling-only address fail, because
  ZIP 219 forbids new Sapling deposits. Pools that shield coinbase to Sapling
  must switch to Ironwood using a Unified Address with an Orchard receiver.
- **PQ addresses (ZIP 333, ZIP 316 Revision 2).** `z_getaddressforaccount`
  accepts the receiver type `"pq"` on Mainnet, Testnet and Regtest.
  It derives a post-quantum (PQ) transparent
  key and returns a Revision 2 Unified Address that holds its PQ receiver, and
  optionally an Orchard receiver. The optional fourth argument `pq_key_mode`
  chooses `"regular"` (the default) or `"high-volume"` keys; an account's first
  PQ address fixes the mode. The wallet issues only external index 0. Request
  that index explicitly to reuse the address. Previously issued higher indices
  can still be displayed. `z_listunifiedreceivers` returns the PQ
  receiver as a PQ lookup string, and `listaddresses` and `z_listaccounts` list
  PQ addresses. `z_listaddresses` still lists no Unified Address.
- **PQ balances.** The wallet watches index 0 and all previously stored keys.
  Settlement alone never requires another key or an unlock. `z_getbalanceforaccount`
  adds a `"pq"` pool, `z_gettotalbalance` adds `"pq"` once the wallet has
  derived a PQ key, `z_listunspent` lists PQ coins with `"pool": "pq"`, and
  `z_viewtransaction` and `gettransaction` (`"pqdetails"`) show PQ inputs and
  outputs. The legacy RPCs (`getbalance`, `listunspent`) and the
  `"transparent"`, `"private"` and `"total"` balances leave PQ coins out. A PQ
  coinbase coin is spendable at depth 100.
- **Recovering older PQ addresses.** For a backup that might lack higher
  indices issued by an earlier wallet, first restore each account and its
  original PQ key mode, including index 0. Start with `-recoverlegacypq` on
  an unpruned node. This implies `-rescan` and searches one key past each
  consecutive payment with at least 100 confirmations. Unlock encrypted wallets
  to finish discovery. Keep the option on if recovery is interrupted, then omit
  it on subsequent starts. All derived keys remain watched. The seed alone
  cannot tell you which indices were issued.
- **PQ sends (ZIP 248, ZIP 273, ZIP 274).** `z_sendmany` pays PQ addresses and
  PQ lookup strings, and spends PQ coins from a PQ address; `z_mergetoaddress`
  merges the PQ coins of one account into one of its PQ addresses. Ironwood
  notes can pay PQ receivers, and a PQ coin that pays a Unified Address with PQ
  and Orchard receivers pays the Orchard receiver in Ironwood. PQ transparent change returns to the issued
  index 0 of a spent account, even for historical inputs. Change from a PQ
  coinbase coin goes to the account's Ironwood address, and `z_shieldcoinbase`
  shields PQ coinbase into Ironwood. The wallet builds a v7 transaction only
  when a send has a PQ input or output. Every other send stays v5 or v6.
  `wallet.dat` counts the signatures of each PQ key. The wallet refuses to sign
  past the ZIP 274 limit (2^21 regular, 2^28 high-volume). The wallet refuses
  a PQ payment below 57 zatoshis and adds PQ change below 57 zatoshis to the
  fee. The wallet also refuses to create a transaction above 320,000 bytes,
  which Zebra's mempool refuses too, or a fourth chained unconfirmed
  transaction. Zebra has no limit on chained transactions.
- **A PQ wallet needs this release.** The first PQ key raises the wallet's
  minimum version to this release, so older releases, including v6.20.1, refuse
  to open the wallet (`DB_TOO_NEW`) instead of hiding its PQ funds. Back up
  `wallet.dat` before creating a PQ address.
- **400-zatoshi mempool floor.** The mempool now charges 400 zatoshis per ZIP
  317 logical action, as Zebra does, for `-txunpaidactionlimit`, low-fee
  eviction and block template selection, and caps the size-based minimum relay
  fee at 800 zatoshis. The wallet still pays 1,000 zatoshis per action. The
  mempool counts 160 legacy input bytes per action at every height, including
  two extra bytes per v7 legacy input. The wallet and Zebra move from 150 to
  160 bytes at NU8. ZIP 317 revision 3 counts 800 PQ input bytes
  per action. Legacy and PQ inputs can share a partial action. A 7,903-byte
  single-key PQ input counts as 10 actions, costing 10,000 zatoshis by default
  with a relay minimum of 4,000. Each PQ output still counts as 42 bytes.

Mempool changes from NU8:

- The mempool admits and relays v7 transactions with this policy: at most
  320,000 bytes on every network, PQ input scripts of at most 166,912 bytes, PQ
  dust below 57 zatoshis, and at most 3 connected unconfirmed transactions
  (`-limitancestorcount` and `-limitdescendantcount` default to 3).
- v5 and v6 inputs are checked with the flags that blocks use.
- The mempool no longer refuses transactions that expire within 3 blocks
  (`tx-expiring-soon`); it drops a transaction when the tip reaches its expiry
  height.

RPC changes from NU8:

- A v7 coinbase has an empty `vin`. Find the coinbase through
  the new top-level `coinbase` object, not through `vin[0].coinbase`.

Known limits of this release, which a later release addresses:

- A v7 send spends no Sprout notes and no Orchard notes from before NU6.3, and
  an Ironwood spend needs at least one confirmation. When PQ coins are selected
  beside legacy coins or notes, a payment to a Unified Address with PQ and
  Orchard receivers goes to the PQ receiver.
- `signrawtransaction` refuses v7 transactions.
- `z_importviewingkey` refuses every unified viewing key; its error now names
  the key's ZIP 316 revision.
- A wallet watches PQ keys only for accounts that have a PQ address. After a
  restore from the seed, create a PQ address in the account's key mode before
  rescanning.
- `gettxout` returns null for every PQ output. `getaddressdeltas`,
  `getaddressmempool` and `getspentinfo` cover transparent outputs only. A
  node that indexed NU8 blocks under `-insightexplorer` with an older binary
  needs `-reindex` to index PQ coins.
- Before NU6.3, `z_shieldcoinbase` to an Orchard-only unified address fails
  with a misleading `AllowRevealedRecipients` error instead of saying that
  Orchard needs NU6.3.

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

The mempool checks each transaction for the next block only, and keeps only
transactions for the next block's consensus branch. It no longer refuses
transactions near an activation with `tx-invalid-at-relay-height`, and a better
header no longer purges it. Zebra can ban a peer that relays invalid
transactions, but for 50 minutes on each side of an activation it doesn't
penalize one for a transaction that commits to the adjacent upgrade's consensus
branch. From NU7 the mempool also refuses any transaction that exceeds a ZIP 218
per-block limit.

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

This node's mempool and the Zebra peer both require 400 zatoshis per logical
action, so the stock fee covers 25 actions. A refill spending 24 Ironwood notes
to one standard P2PKH output has 25 logical actions and needs no
`-txunpaidactionlimit`. At **25 notes**, the same refill needs **10,400
zatoshis**. Increasing zcashd's local limit cannot make the peer relay it. Keep
stock refills within 24 notes, or adapt the pool software to split larger
refills or reserve a fee that covers them.
A successful wallet operation reports local submission. Use the Zebra peer's
mempool to check relay and a mined block to confirm payment.

Stock Miningcore requests eight confirmations, sets a fixed fee of 10,000
zatoshis and batches up to 50 workers. At 400 zatoshis per action, the rate of
this node's mempool and the Zebra peer, that fee covers up to 23 standard
P2PKH workers and two padded Ironwood actions. With 50 such outputs and two
Ironwood actions, the minimum is 20,800 zatoshis. Adapt Miningcore's fee
calculation to the batch it submits. For example, 80 standard outputs and two
Ironwood actions need 32,800 zatoshis. The shielding source can be `"*"`. [Stock Miningcore payout handler](https://github.com/oliverw/miningcore/blob/a553f62301f44c6df80891e408b6526d1dd98692/src/Miningcore/Blockchain/Equihash/EquihashPayoutHandler.cs#L41-L123)

Size batches using the wallet's transaction size limit of 320,000 bytes, the
wallet's maximum fee, and its Orchard action limit (which also applies to
Ironwood notes). A payout with many recipients or many small input notes can
reach different limits. From NU7, a block can contain at most 330 Ironwood
actions. Check the returned operation result before retrying a batch.

v6 Ironwood transfers from NU6.3
--------------------------------

From NU6.3, the wallet supports three kinds of v6 Ironwood transfer. From NU8,
it also supports the v7 transfers under “Wallet changes from NU8” above.

- `z_shieldcoinbase` from mature transparent mining rewards into the pool,
  addressed to one of this wallet's Unified Addresses with an Orchard receiver.
- `z_sendmany` from transparent funds to one of this wallet's own Unified
  Addresses with an Orchard receiver. Any change returns to a transparent
  address.
- `z_sendmany` from this wallet's Ironwood funds to transparent recipients,
  one or many per call.

For v6, the wallet refuses any other transfer that would pay an Orchard
receiver or spend Ironwood funds and reports this error:

```
This transfer to an Orchard receiver is unsupported from NU6.3. For Ironwood, use z_shieldcoinbase to shield rewards, z_sendmany from transparent funds to one of this wallet's Unified Addresses with transparent change, or z_sendmany to pay transparent recipients.
```

To send Ironwood funds to another wallet in a v6 transaction, pay a
transparent address. The wallet refuses to spend Orchard notes received before
NU6.3 with "Historical Orchard notes cannot be spent from NU6.3."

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
`z_shieldcoinbase`, `z_mergetoaddress` and the legacy sending RPCs. This
node's mempool counts unpaid actions at 400 zatoshis per action, as Zebra
does, so both accept the same fees.

An explicit fee is refused as a likely mistake only above the limit stock
zcashd applies: 4 times its 5,000 zatoshis per logical action, which is 20,000
per action or 20 times this wallet's fee. Every explicit fee that stock zcashd
accepted, including fees that pool software computes at ZIP 317's rate, is
still accepted. `-maxtxfee` (0.1 ZEC by default) still bounds a
transaction's total fee. An explicit fee below 400 zatoshis per action is
refused by this node's mempool. For pools:

- s-nomp's 0.0001 ZEC fee reserve covers 25 logical actions at the mempool's
  400 zatoshis per action, so refills of up to 24 notes need no
  `-txunpaidactionlimit`.
- Miningcore's fixed 0.0001 ZEC fee also covers 25 logical actions, up to 23
  workers per batch with two Ironwood actions. A page of 50 transparent
  recipients with two Ironwood actions needs 20,800 zatoshis, so it still
  needs a larger fee.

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

Configured Testnet options (testing only)
-----------------------------------------

With `-testnet`, the new `-testnetmagic=<8 hex digits>` option joins a private
fork of Testnet, such as a Zakura configured Testnet, and enables `-nuparams`
and `-allowunshieldedcoinbase` on Testnet; without `-testnetmagic`, zcashd
refuses both. The fork writes its magic into `testnet3` block files, so give it
a `-datadir` of its own.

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
