(note: this is a temporary file, to be added-to by anybody, and moved to
release-notes at release time)

Notable changes
===============

Next release (beta7), changes since 6.25.0-beta6
------------------------------------------------

- **Upgrading from ycashd 4.5.0.** This release opens a 4.5.0 data directory only with `-reindex`: without it, it
  stops at start-up with `Error loading block database. Please restart with -reindex to recover.` and changes nothing.
  The steps: stop ycashd 4.5.0; back up `wallet.dat` (or the whole data directory, if you may go back to 4.5.0); start
  this release once with `-reindex` (on mainnet it rebuilds the chain from the block files on disk, which takes hours;
  wallet RPCs answer `This wallet operation is disabled while reindexing` until it is done); then start it as usual.
  `wallet.dat` is kept as it is: the transparent and Sapling keys, addresses, transactions and balances are the
  same, and both kinds of funds spend (`qa/rpc-tests/legacy_upgrade.py`, run with `YCASHD_LEGACY=<ycashd 4.5.0>`).
  The step is one-way: ycashd 4.5.0 refuses the directory afterwards with the same `-reindex` message, so to go back,
  restore the backup or reindex again with 4.5.0.
- **"Sapling withdraw-only" is now called "Sapling no-deposit".** Only names change: no height, verdict, score or
  branch ID does. `getblockchaininfo` has `saplingNoDeposit` in place of `saplingWithdrawOnly` (the same `height` and
  `nextblock`), the reject reason is `bad-txns-sapling-no-deposit` in place of `bad-txns-sapling-withdraw-only`, and
  the regtest option is `-saplingnodepositheight` in place of `-saplingwithdrawonlyheight`. The old names are not kept:
  a program that reads the field or the reason must know the new one, and the old option does nothing, so a
  regtest that still passes it runs WITHOUT the rule: check that `getblockchaininfo` has `saplingNoDeposit`. Log lines say
  "Sapling no-deposit"; the wallet's refusal texts begin "Sapling no longer accepts new funds:"; a send's refusal also gives the amount in YEC. A data directory of 6.25.0-beta6 opens without `-reindex`, and
  6.25.0-beta6 opens it again afterwards. A data directory (or a snapshot) that this release first made, or
  rebuilt with `-reindex`, is refused by 6.25.0-beta6 once its chain has reached the height. A directory whose two
  records (this release's and 6.25.0-beta6's) hold different heights is refused until `-reindex`. On regtest this
  happens when the height was changed, or `-saplingnodepositheight` was not given, while the chain was below it.
- **Yugen: no local HTTPS forwarder is needed any more.** The Yugen account's wallet engine (`yewd-yugen`,
  `-yugenwallet`, by default the `-yugenprover` binary) now reaches the mailbox hosts over HTTPS itself: give
  `-yugenhosts=https://…` directly. A host whose certificate is not valid
  for its name, or not issued by a public CA (the Mozilla root store), is refused. Any change to the
  `-yugenhosts` value makes the account read the hosts again from the start; a change of a host's scheme,
  name or port also changes the account's short address (letter case and a written-out default port do not). Keep a copy of the data directory before the first start of this release.
- **`rpcversion` is 15. Update the clients too**: YecWallet, YEW and lightwalletd of 6.25.0-beta6 accept at most 14 and
  refuse this node's Yellowback.
- `getblockchaininfo` has a new object `pqfeatures` on a network with a PQREADY height: which of shared signatures, Falcon
  multisig and Bonsai the node has and whether a wallet may use them in the next block (doc/yellowback-rpc.md).
- **`getaddressutxos` no longer lists coins that were created and spent in the same block** (`-insightexplorer` or
  `-lightwalletd`). At its first start this release checks the address index once and erases such rows; no `-reindex` is
  needed. The check takes seconds on the fast testnet and about half a minute on mainnet, longer on a slow disk, and
  about 400 MB of memory for a moment; `debug.log` has `address unspent index checked`. After `-reindex` it runs at the
  next start. A node that goes back to an older release and then forward again is not checked a second time: use
  `-reindex` then.
- **`-insightexplorer` is refused when the insight indexes lack blocks**, for example after a run without the option that
  changed the chain: `-reindex` or `-reindex-chainstate` builds new ones, and the node still starts without the option, except that a
  data directory built with `-insightexplorer` or `-lightwalletd` and started without the option and with
  `-reindex-chainstate` is refused ("You need to rebuild the database using -reindex").
  Every start with the option looks for the blocks, about two seconds for 3.1 million blocks, longer on a slow disk. Refused although
  the indexes are right: after this release without the option and then 6.25.0-beta6 with it, and after
  `-reindex-chainstate` without the option. Not found: blocks that an earlier release without the option only disconnected,
  or disconnected and connected again.
- **The fast testnet's peer protocol version is 270400**, advertised at once. From the block before the first-use height of the
  new features, nodes of the fast testnet disconnect peers below it. Mainnet keeps 270200 and has no new minimum.

Next release (PQREADY), changes since 6.24.1-beta6
-------------------------------------------------

- **Sapling no-deposit from its own height** (called withdraw-only up to 6.25.0-beta6). From a height `W` set by a release, value may leave the Sapling
  pool and may not enter it: a transaction whose Sapling value balance is negative is invalid
  (`bad-txns-sapling-no-deposit`). Sapling notes keep working: they can be sent to transparent, post-quantum,
  Yugen or other Sapling addresses, with Sapling change. What ends at `W`: sends from transparent or
  post-quantum coins to a Sapling address, `z_shieldcoinbase` into Sapling, the Yugen to Sapling route, and
  Yellowback vault and bond spends paid to a Sapling address; the wallet refuses each by name before it makes
  a proof. The Sprout to Sapling migration (`-migration`) stops at `W` and says so once in the log. On the fast testnet `W` is 536,224 (step 2 plus 1,152 blocks); no other network sets it, and regtest takes
  `-saplingnodepositheight`. It never comes before the post-quantum-only coinbase height or the Yugen
  height. `W` has no branch ID, so it ships in a mandatory release well before the height: upgrade before
  `W`. A node upgraded after its chain passed `W` asks for `-reindex` at start-up. Pools pay miners at
  transparent, post-quantum or Yugen addresses from `W` (doc/pool-operators-pq-payouts.md). Details:
  doc/yugen-node.md, "Sapling no-deposit".

Next release (beta4), changes since 6.22.0-beta3
------------------------------------------------

- **Pool quote agent: one fetch and one `yed_setquote` per block.** `yellowback-quote` polled every
  30 s, and every `yed_setquote` rebuilds the node's block template (2-3 rebuilds per 75 s block).
  `poll_seconds` now defaults to 75 (configurable; 60-75 s suits the 75 s block), still pushing on
  every poll so the tag's price is never older than one poll; `silence_seconds` is 180 so one missed
  fetch keeps a source. A node where Yellowback is not active yet is reported once and asked again
  every poll. Agent only; no node change (beta4 item 3b; `doc/yellowback-mining.md` §4).
- **Snapshot restores: a mainnet restore with the node check is no longer refused.** In beta3,
  `contrib/bootstrap/ycash-bootstrap` with `--ycashd`/`--cli` refused every mainnet restore: before
  Vault is active `vault_getinfo.dbtip` is null, and the tool recorded no vault state hash where the
  bundle carries the empty state's. It now compares `vault_getinfo.statehash` (the empty state's
  hash before Vault is active, as the publisher records it and `FORMAT.md` defines it) and still
  refuses a vault database at a different block. The README's exit statuses are corrected (1: an
  option refused before the restore starts). Proven against the signed mainnet bundle at
  3,105,000 (ycash-dd #200, ycash6 #139).
- **Security tooling: chrono RUSTSEC-2026-0543 is recorded as informational until 2027-02-15.**
  chrono is unmaintained (no vulnerability, no fixed version) and reaches the attestor agent's lock
  file only through a Windows-only dependency; the attestor agent is not built for Windows. Accepted
  by the Yellowback lead architect on 2026-11-18 (ycash-dd #201, ycash6 #140). No change to the node.
