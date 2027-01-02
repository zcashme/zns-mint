# Changelog

## A reorg builds the registry from the chain again (#905)

2027-01-02

The registry kept every name's past records, and the anchor pool a copy of its anchors at each change, only to go back after a reorg. Both are gone. After a reorg the mint now scans from its birthday to the fork point, with the code boot uses, and takes the registry from that scan. It does nothing else until the scan ends. A Name Note order asks the wallet whether one of its transactions was mined, where it used to search the registry's past. Codes, sales, orders and refunds behave in a reorg as before. The boot log line `boot: wallet born complete from the origin checkpoint` is gone.

## note.rs reads in order, and rseed does its own hashing (#903)

2027-01-02

`NameNote` had two `impl` blocks with other types between them. It now has one, with `decode` next to `encode`, and the file goes from the small types to the ones built from them, with its constants at the top. `name_note_rseed` had one caller, `NameNote::rseed`, and is now part of it. `Expiry::parse` and `Term::parse` no longer repeat checks that turning the text into a number already makes, `Term::duration` takes a number of years, so it no longer answers zero for a forever term, and neither type derives `Hash`, which nothing used. Memos, rseeds and the terms and expiries accepted are unchanged.

## A protected name is stored once, as it is read (#899)

2027-01-02

`ProtectedNames::from_rows` compared two rows for the same name and kept the stronger protection. A name cannot be in `zn_names` twice, so each row now goes straight into the map. `Name` no longer derives `Hash`, which nothing used. Which names are protected, and until when, is unchanged.

## One function reads an address (#901)

2027-01-02

`decode_controller_ua` and `decode_record_ua` both called `decode_ua`, and differed only in that a Name Note's address could be Sapling-only. No Name Note on chain has such an address, so `decode_ua` is now the only one, it is public, and it always asks for an Orchard receiver. A Name Note whose address has none is no longer read as a Name Note. Requests and OTP responses are read as before.

## An undo goes straight to upstream's method (#894)

2026-12-28

`Wallet::truncate_to` wrapped upstream's `truncate_to_height` to return the tip as a full block record, and the main loop, its only caller, took just the height back out. The main loop now calls `truncate_to_height` itself, and `truncate_to` is gone. Undoing blocks is unchanged.

## The test for a live lock is written once (#892)

2026-12-28

Whether a lock is in force was worked out by hand in five places, three different ways. All five now ask `is_locked_at`, which is upstream's name for the same test, and `lock_is_live` is renamed `output_is_locked` to match. The height a new transaction aims at, the tip plus one, is also written once, as `target_height()`.

## put_blocks_after asks the wallet for its tip (#890)

2026-12-28

`put_blocks_after` checked that new blocks continue from the wallet's last block by reading `blocks` itself, with a separate branch for a wallet that holds none. It now compares against `tip()`, which already covers both. The check refuses the same blocks with the same errors.

## The height an undo goes to is decided once (#888)

2026-12-28

`truncate_to_height` now picks the highest place the wallet can stand at or below the request, a block it holds or its origin, in one expression, so `common_truncation_height` and `truncate_to_origin` are gone. A wallet that holds no blocks stays at its origin and says so, where it used to echo back any height it was asked for. `truncate_to` returns `tip()` after the undo, so it can no longer fail once the undo has happened, and `block_metadata_at` is gone.

## The wallet anchors at exactly the confirmation depth (#884)

2026-12-28

`get_target_and_anchor_heights` walked down from the confirmation depth to the nearest checkpoint, which `zcash_client_backend` 0.26 no longer allows. It now returns that depth when the Sapling and Ironwood trees both hold a checkpoint there, and `None` otherwise. The mint spends as before, because every block has a checkpoint.

## The wallet counts confirmations with upstream's rule (#882)

2026-12-28

Choosing notes, the balance and `get_received_outputs` each worked out by hand how long a note must wait before it can be spent. All three now ask `ConfirmationsPolicy::confirmations_until_spendable`. A note an account sends to its own external address now needs the untrusted number of confirmations, which is the same one confirmation under the mint's policy.

## The wallet has one birthday (#880)

2026-12-28

The wallet kept a copy of its birthday height for each account in `account_birthdays`, next to the birthday itself. The copies are gone, and every answer about a birthday comes from `birthday`. `rewind_to_chain_state`, the only thing that could change a copy, now refuses because the wallet keeps no blocks to rescan.

## The wallet has one tip (#878)

2026-12-28

The wallet saved its newest height in `zebra_tip` as well as in its list of blocks, and undoing blocks left the saved number behind until the next block was read. The number is gone, and every answer about the tip comes from the blocks the wallet has read. Zebra's height stays with the run loop, which decides what to read next.

## The wallet no longer turns on transparent support (#876)

2026-12-28

The mint built `zcash_client_backend` with `transparent-inputs`, which is for wallets that receive and spend transparent coins. The mint's accounts hold only Ironwood notes and the vault sweep pays a Unified Address, so the feature is off and the 20 wallet methods it required are gone. Payments to sellers' transparent addresses are still read from the block itself.

## The wallet keeps its birthday as one value (#874)

2026-12-28

The wallet kept the block before its birthday in a field called `seed`, apart from the birthday itself, and stepped between the two by hand. It now keeps upstream's `AccountBirthday`, which holds that block's chain state and derives the birthday from it. Nothing the mint does changes.

## The mint never reads its own payments as requests (#679)

2026-12-28

A name can point at the Treasury's own address, and a code sent there came back in the next block as a correct reply, so anyone could take that name. The block intake now skips every output the scanner marks as change, which is any payment the Treasury funded itself. Customers' payments and owners' replies spend no Treasury notes, so they are read as before.

## Startup waits for Zebra instead of crashing (#872)

2026-12-25

A start reads every block since the birthday, and one failed read crashed the mint and threw all of it away. Startup now reads blocks with `canonical_block`, which waits and asks again when the error is temporary, as the run loop already did. `get_block`, which asks only once, is now private to the zcash module's chain file, so no other caller can skip the retry.

## One rule decides whether an owner's request gets a code (#870)

2026-12-25

The run loop wrote that rule out three times for requests in a block, once for list and auction, once for delist, and once for update and release. All five now go through one block, as they already did from the mempool, and the same requests get a code as before. Every refusal there is logged as "challenge fee kept", with its reason.

## The registry hands over the Name Note it authorizes (#868)

2026-12-25

When a code came back, the run loop matched on the kind of request again to get a Name Note the registry had already worked out and thrown away. `allows_challenge` is now `authorize_challenge` and returns that Name Note, so only the registry decides which rule answers which request. The rules themselves are unchanged.

## The mint builds its transactions on MTP (#866)

2026-12-25

Refunds, codes and the vault sweep were built with the computer's clock, which upstream uses to refuse an address past its own expiry time, so whoever ran the machine could move that clock and stop those payments. `MtpTracker` is now the clock upstream is given, and it also stamps each Name Note's wallet entry, so the mint no longer reads the computer's clock. MTP runs a few minutes behind, so an address can still be paid for a few minutes after it expires.

## A refused buy shows the reservation's own time (#864)

2026-12-25

The refund for a buy of a reserved name added an estimated lag of about 6 minutes to the MTP time the reservation ends, so the message showed a time the mint does not use and nobody can check against the chain. It now shows that MTP time as it is. MTP runs a few minutes behind a wall clock, so the name is free slightly later than a reader may expect; when a reservation ends is unchanged.

## Owners' codes and buyers' codes no longer share a list (#862)

2026-12-25

`codes_sent` held the codes owners send back to the mint and the codes buyers add to a seller's price, so every lookup compared whole memos and clearing it had to ask both `OtpQueue` and `Market`. It now holds only owners' codes, found by the code itself, and a buyer's code is sent as soon as its sale opens, so `Market::codes` is gone. A buyer's code is sent once: if it is lost or cannot be built, it is not sent again, and the buyer can ask again when the sale expires.

## A refund stays in one queue until it settles (#860)

2026-12-25

A refund left `RefundQueue` once it was built, so the run loop kept its own `refunds_sent` list to resend it, put it back if it expired and drop it after a reorg. The queue now holds each refund, with the transactions built to pay it, from the refusal until one of them settles, so `refunds_sent`, `paid` and `readmit` are gone and `RefundRequest` is now `Refund`. When a refund is sent, resent or built again is unchanged.

## A quote is always a price (#858)

2026-12-25

`Oracle::quote` returned nothing for a price above the money supply, which the oracle's $1 floor and the 99-year limit already rule out, and for an update that adds no years, so a claim and a renewal each carried a branch that could not run. It now always returns a price: nothing for an update that adds no years, and never more than the money supply, so #172's rule that a quote cannot panic still holds. Prices and refunds are unchanged.

## The OTP queue remembers which payments got a code (#856)

2026-12-25

A challenge left the queue as soon as it ended, so the run loop kept its own `challenged` list to stop one payment getting two codes, and a mempool copy read after its block could still get a second one. A challenge now holds every payment made for it and stays until they are all mined, `open` refuses a payment it already has, and the mempool skips a mined payment, so the list, `holds_name`, `paid_by` and `sent_to` are gone. A block's requests are read before its responses, two different requests in one transaction each get a code, and a code is not sent once its name has changed controller.

## A reorg no longer strands a paid name, a paid sale or a refund (#854)

2026-12-24

After a rewind, a Name Note sent for a cancelled order still held its name against any later order, a sale the buyer had already paid for was wiped, and the run loop forgot a refund as soon as it was mined, so a paid name waited for an old transaction to expire, a buyer could pay and get no name, and a refund undone by a reorg was never sent again. A sent Name Note now counts only while an order asks for that note and that payment, and the rewind keeps a sale whose payment is still on the chain, with the sale's order dated from the payment's block. A refund is remembered until it is deeper than the wallet can rewind and is sent again on each tip while unmined.

## One rule decides whether a controller's request gets a code (#840)

2026-12-22

The mempool, the block and the relay loop asked `NameRecord::allows_challenge` whether to send a code, while the Respond asked the `authorize_*` rules, so an update past the 99-year horizon got a code and was refused only once it was answered. `Registry::allows_challenge` now asks the verb's `authorize_*` rule, and `authorize_release` refuses a name due for release as the old rule did. With one rule, a list, an auction or a delist gets its code from the mempool too, before it is mined.

## Every registry rule refuses a request with a RequestRefusal (#838)

2026-12-22

The registry's rules refused a request with an `Option`, a `ListRefusal` or a `BuyRefusal`, so a refused update, release or claim gave no reason. All seven now return `Result` with one `RequestRefusal` (`Unavailable`, `NotController`, `InvalidTerms`, `NotStarted`), and the buy and claim arms no longer check for a record themselves before asking the rule. Every refund and kept fee is the same as before; only log lines change wording.

## A list, an auction or a delist is judged by the registry's rule when it arrives (#836)

2026-12-21

Main checked inline, when a list, an auction or a delist arrived, the owner, release and terms rules that `authorize_list`, `authorize_auction` and `authorize_delist` apply again at the Respond, and the delist copy left out the release-due check. The three rules now return `Result` with a `ListRefusal` that reads as its reason (`NotOwner`, `ReleaseDue`, `NotListed`, `BadTerms`), and both arms ask them first, so a delist for a name due for release keeps its fee when it arrives instead of after its code is answered. The log lines name the registry's reason; the fee is kept for the same requests as before.

## The Respond arm matches a challenge's verb once (#834)

2026-12-21

When a Respond's code was right, the Respond arm matched the challenge's request on its five verbs twice, once for the `authorize_*` rule that builds the Name Note and once for the `Confirmation` that goes with it, with the refusal handling between them. One match now builds both for each verb, so a verb's rule and its wording sit together, and the amount the thank-you note hands back is worked out before it as `refund_amount`. The same Name Notes, wording and refusals come out in the same order.

## A challenge's claim and buy arms say they never run (#832)

2026-12-21

A challenge is only opened for an update, a release, a list, an auction or a delist, but `OtpChallenge` holds a `Request`, so `encode` wrote a claim and a sale Relay that were never sent, `allows_challenge` answered `false` and the Respond arm skipped them with `continue`. Each of those arms is now an `unreachable!` that says a claim or a buy never has a challenge. Nothing the mint does changes.

## A claim is decided at its block, and RequestQueue is gone (#830)

2026-12-21

Since #828 every request but a claim was decided when its block was applied, and a claim waited in `RequestQueue`, the queue's only content, to be decided at the tip with the tip's time and a rate read there. A claim is now decided when its block is applied, under the same checks, refunds and log lines, with that block's median time and the oracle's current rate, the same rate its block's Responds are priced at. `RequestQueue`, `Boot::requests` and the tip loop over it are gone; with one block per pass nothing changes.

## A mined update or release is decided at its block (#828)

2026-12-21

A mined update or release waited in `RequestQueue` until the tip rules, where its challenge was decided with the tip's height and time, while a list, an auction or a delist was decided when its block was applied. It is now decided when its block is applied, with that block's height and median time, under the same checks and log lines, so `RequestQueue` holds only claims. With one block per pass nothing changes; across a catch-up, the request is judged as of its own block and its 30 minutes start from that block's time.

## A Respond is parsed once (#826)

2026-12-21

`MintInbound::decode` parsed a Respond, kept its name, address and raw memo, and `OtpQueue::answer` parsed the same memo again for its code. Each `treasury::Response` now carries its code with its name and address, `read_response` returns that one value, and `MintInbound::Response` holds it, so `answer` takes the parsed Respond and no longer needs the network. Nothing about which Responds are accepted, how the code is compared or where refunds go changes.

## The run loop's select! only waits (#824)

2026-12-21

The whole mempool path was written inside the `select!` arm that waits for the next tip or mempool transaction, where rustfmt leaves code unformatted. The `select!` now gives back the mempool item and the path that handles it follows as ordinary code, in the same order and with the same `continue`s. Nothing about what the mint does or when it does it changes.

## The chain tip is a stream the zcash module keeps (#822)

2026-12-21

Main owned the tip session and pinned a new wait on every pass so a mempool event could not drop a reconnect, while the mempool already kept its own retry in a stream. `CanonicalBlockSource::chain_tip` is now a stream like `mempool`, yielding the tip height, so main waits on both the same way, and `Boot` no longer hands main a `ChainClient`. After a tip stream failure the tip read from lightwalletd is applied at once and the stream resubscribes after `RETRY_PAUSE`, which also delays the first subscription at boot by that pause; Zebra sends the current tip to a new subscriber, so no block is missed.

## A Name Note order is built only on its name's last Name Note (#820)

2026-12-21

The build loop dropped a Name Note order whose predecessor was no longer the name's record, but `drop_predecessor_spent` already drops those after every block and rewind, and every order is built on the record of its moment, so the drop never ran. It is now an `expect`: an order that tried to spend a Name Note that is already spent stops the mint instead of vanishing with a `debug` line.

## A send is challenged once (#818)

2026-12-21

A challenge left the OTP queue as soon as it ended, so a request seen again was challenged again: since #816 every `D_OTP` while it stayed in the mempool, and once more when it was mined after its mempool challenge expired. The run loop now keeps the txid of each send it challenges until the wallet holds it mined, skips a mempool transaction it already challenged before decrypting it, and no longer opens a challenge for that send when it is mined, which replaces the list of requests answered during one pass. A transaction gets at most one challenge for each name it carries, and a request whose challenge ended unanswered is not challenged again: its controller sends a new one.

## The mempool comes from Zebra's mempool stream, which starts with what the mempool holds (#816)

2026-12-21

The mint read the mempool from the indexer's `mempool_change` stream, which carried only txids, and a request that entered the mempool while the stream was being reopened was never seen there. It now reads lightwalletd's `GetMempoolStream`, which sends every transaction in the mempool when it opens, then each new one in full, and ends at each block; the zcash module reopens it after a 5-second pause, so main reads one stream that never ends. A request still in the mempool when its challenge expires is now challenged again, and regtest runs Zebra 8.0.0 with zallet 0.1.0-beta.5, the first zallet that reads Zebra 8.0.0's state.

## A Name Note's fee and change come from upstream's change strategy (#814)

2026-12-20

A Name Note was priced with the mint's own formula, which always counted a Treasury change output, while the change output was only built when the change was above zero. It is now priced by upstream's `SingleOutputChangeStrategy`, as refunds already are, which decides the fee and the change output for one shape and keeps a zero-value change output when the fee notes cover the fee exactly. Change below the dust threshold makes the mint select more input instead of building a change note worth less than an action.

## A Name Note's fee is one covering note when the Treasury has one (#812)

2026-12-20

A Name Note piled up the Treasury's notes oldest first to pay its fee, so notes worth just over the marginal fee, paid to the Treasury by anyone, were spent first and each raised the fee by as much as it paid. The wallet now implements upstream's `select_single_spendable_note` with a direct search, and a Name Note spends the oldest note that covers its fee alone, piling notes up only when no single note does.

## The mint builds on the NU8 releases of librustzcash (#810)

2026-12-20

The librustzcash crates come from crates.io again, `zcash_client_backend` 0.26.0 and its siblings, instead of the git commit #783 pinned before they were released, and `zcash_primitives` is the ZNS fork at `zns-zcash_primitives-v0.32.1`, which 0.26.0 requires. Both forks are patched in from git commits that keep the upstream package names, since a Cargo patch replaces a crate only with one of the same name. The wallet answers 0.26.0's new post-quantum methods with no keys, and every proposal is bounded at upstream's default transaction size.

## A received transaction enters the wallet with its memos (#808)

2026-12-20

Each block was decrypted twice more beside the wallet's scan, once for Name Notes and once for Treasury requests, and the memos were used once and dropped. Each transaction the scan finds the wallet in now goes through upstream's `decrypt_and_store_transaction`, and the mint reads Name Notes and requests back from the wallet's stored memos under the same rules as before. The mempool still decrypts its own transactions.

## A Name Note's fee notes come from the wallet's note selection (#806)

2026-12-20

A Name Note took every unspent Treasury note, sorted them all by value and walked the list to pay its fee, with no value threshold, so every small output paid to the Treasury added to each build's work. It now asks the wallet's `select_spendable_notes`, the selection refunds, codes and the sweep use through upstream's `propose_transfer`, which skips notes worth no more than the marginal fee and stops once the fee and the confirmation are covered. Notes are taken in the wallet's selection order rather than largest first, so a build may spend more fee notes than before.

## A Name Note order keeps no record of its transaction (#804)

2026-12-20

A Name Note order kept its own state, `Authorized`, `Sent` or `Seen`, and its transaction reached the wallet only once Zebra accepted it; `Seen` orders were never removed. Now every Name Note is stored in the wallet when it is built, the wallet says whether its transaction is live, the registry says whether its note landed, and an order leaves the queue once its note is deeper than the wallet can rewind. The run loop keeps the txid of each Name Note it built and builds none for a name while the wallet holds one unmined and unexpired, so a second claim for one name can no longer be built while the first can still be mined, and a note orphaned by a reorg is sent again at once.

## The run loop keeps each code it sent (#801)

2026-12-19

A challenge and a buy each kept a `relayed` flag holding what Zebra answered when the code's transaction was submitted, and neither answer is final: an accepted code that left the mempool was never sent again, and a refused one was built a second time though Zebra could still mine the first. Both flags are gone: a code counts as sent once its transaction is built, the run loop keeps its txid with the code's memo, and on every tip it submits the same transaction again while the wallet holds it unmined and unexpired. The market's `Phase` enum is gone with its flag: a sale holds its code, its pay-to address and the block its payment was seen in.
## SealedTo is gone, and every sealing key is the ID key sealing key (#802)

2026-12-19

Both networks finished the bootstrap hops on 2026-12-16, so `SealedTo::Measurement` was left for keygen alone, though nothing can open a capsule sealed under it. `derive_sealing_key` now takes no argument and makes the request `SealedTo::IdKey` made, so the live capsules still open, and keygen calls it like every other program. `seal_seed` checks that the launch's ID key is the seed's own in every build but `non-tee`, which cannot build in release.

## The wallet says whether a challenge's Request is mined (#798)

2026-12-19

`OtpChallenge` kept a `mined` flag that `paid_by` set, a second copy of what the wallet holds for the Request's transaction, and the two could disagree. The flag is gone: when a Respond carries the right code, the run loop asks the wallet whether the challenge's Request is mined, as it did before #791. A Request mined while the block step refused it (a buy open, a Name Note pending, or the record not allowing the challenge) now counts as mined, and the Respond is then judged by the checks that follow, which refuse it for the same reasons.

## A refund is paid once, and built again only if it expires unmined (#796)

2026-12-19

A refund used to leave the queue once Zebra accepted it and stay due when Zebra refused it, so one that left the mempool unmined was never sent again, and one Zebra refused and then mined was built and paid a second time. The run loop now keeps the txid of each refund it builds, whatever Zebra answers, and asks the wallet about it on every tip: mined, the refund is done; unmined past its expiry height, it is due again. The daily sweep waits while a refund is due or sent.

## Every refund says why it was sent (#795)

2026-12-19

When the mint refused a code sent back to it, the refund carried no memo, so its owner saw an amount and could not tell a mistyped code from a request that cannot happen. The refund now says why: the code did not match one the mint is waiting for, a buy of the name is in progress, the renewal costs more than was paid, the name has changed since the request was made, or another request for the name came first. A wrong code, a code with no live challenge and a right code that arrives before its request is mined share one sentence, so a refund never tells a guesser that a code was right, and since no refund is sent without a memo, `RefundQueue::admit` and the optional note are gone.

## Action is gone, and each verb is its own variant (#793)

2026-12-19

`Action`, `Listing` and `Ask` are gone: `NameNote`, `Request` and a code's `Response` have one variant per wire verb, each memo codec writes and reads its own verbs, and the code matches those types itself, so a new verb fails to compile until every match decides. The ZEC amount and t1 address codecs are written out where they are used, on upstream's `COIN` and `encode_transparent_address_p`, with the same rules as before. Memos read and write the same bytes, and the `NameNote order sent` and `OTP sent` log lines no longer carry an `action` field.

## A challenge is found by name, action and address (#791)

2026-12-18

Every step of an OTP challenge finds it by name, action and address, and for a list its terms, which is what a Respond names. Two update Requests that differ only in term now share one challenge, and a wrong Respond for a list no longer counts against listings with other terms. A Respond that is not accepted is refunded to its memo's address, including a right code that arrives before its Request is mined.

## Price requests send a User-Agent, so Coinbase answers (#789)

2026-12-17

Coinbase refuses a request without a User-Agent header with `400 "User-Agent
header is required."`, and the mint sent none, so every Coinbase price fetch
failed and the price came from the other eight exchanges. Every price request
now sends `User-Agent: zns-mint`.

## The mint and zns-migrate seal only under the seed's ID key (#787)

2026-12-16

The mint, and zns-migrate's source, target and sign roles, now derive the ID
key sealing key on every launch, and refuse a launch without an ID block.
Only genesis keygen still seals under the measurement. A capsule sealed under
the measurement no longer opens, so a guest moves to a release launched with
an ID block before it runs this one.

## The Treasury's dust threshold is its own action fee (#786)

2026-12-16

The Treasury takes its dust threshold from its fee rule, 1,000 zatoshis,
instead of the pre-ZIP 2009 fee of 5,000. It now spends notes worth 1,001
to 5,000 zatoshis and makes change down to 1,000, so fewer refunds need
another input or fail to build. Notes worth 1,000 or less are still never
spent.

## The mint accepts Revision 2 addresses and writes each address as given (#785)

2026-12-16

Requests and Name Notes may carry a Revision 0 (`u1…`) or Revision 2
(`zu1…`, `tu1…`) unified address, kept as `zcash_address`'s container and
written back in the form it came in. A controller still needs an Orchard
receiver, and a Revision 0 address with a post-quantum receiver is
refused instead of being written as one boot can't read. The resolver must
read Revision 2 Name Notes before this goes live.

## The mint follows NU8 (#783)

2026-12-15

The mint builds on `zcash_protocol` 0.12, `zcash_primitives` 0.32 and
`orchard` 0.17, the first releases that know NU8, which activates on
Mainnet at block 3,685,000. From that height it signs with NU8's branch
ID, `0x42E13092`, and it reads NU8 blocks: a V7 coinbase, V7
transactions and post-quantum transparent inputs and outputs. Before, a
block with a V7 coinbase failed to parse and the mint stopped following
the chain.

- `zns-orchard-v0.17.0` and `zns-zcash_primitives-v0.32.0` carry the
  Name Note output onto the NU8 releases. `zcash_client_backend` has no
  release for them yet, so it and the other librustzcash crates come from
  commit `99b07e29`, the one `zcash_primitives` 0.32.0 was released from.
- A mempool transaction that spends a post-quantum transparent input waits
  for a block, as one spending a legacy transparent input does.
- A chain discontinuity in the wallet now names what broke, as upstream's
  `ScanError` does: the heights, the stored and scanned block hashes, or
  the tree sizes.
- Fees and the dust threshold are unchanged: 1,000 zatoshis per action,
  and 5,000 for dust until #782.

## A Dutch auction can't start more than 99 years ahead (#780)

2026-12-14

A Dutch listing whose start block is more than 99 years away, the same
horizon as an expiry, is refused and its fee kept.

## A refused claim's or buy's refund says why (#777, #778)

2026-12-14

A refund for a refused claim now carries a memo saying why: the name is
protected and needs an access code, is already registered, already has a
claim pending, or was paid below its price. A refused buy's refund says
the auction hasn't started or another buyer reserved the name, with the
time in UTC, instead of `ZNS:wait` or `ZNS:held`. Each quotes the
payment's TxID as proof, like a confirmation.

## Every Name Note's transaction carries a confirmation (#774)

2026-12-14

Each Name Note's transaction sends the person it concerns a memo saying
what happened, quoting the TxID of their payment as proof. For an
update, release, list or delist, the returned answer payment rides in
that same output. A sale quotes the buy request, since the payment to
the seller is transparent.

## A claim, update or buy to a Registry address is refused and its payment kept (#771, #773)

2026-12-14

A claim, an update's new address or a buyer's address that the Registry
receives at is refused, and its payment is kept: a refund would go to
that same address. An update is refused before its OTP challenge opens,
whether the mint first sees it in the mempool or in a block, so no
challenge is relayed for an update that cannot land.
`RegistryKeys::receives` checks the address's Orchard receiver with
orchard's `FullViewingKey::scope_for_address` and its Sapling receiver
with sapling-crypto's
`DiversifiableFullViewingKey::decrypt_diversifier`, both scopes each.
The Registry's viewing key is public, so anyone could derive such an
address; a name that points at one strands every payment sent to it, and
a later Registry output in a claim transaction would leave the Registry
with no replacement anchor.

## zns-migrate checks each attestation report once (#763)

2026-12-13

`migrate/src/attest.rs` is gone. `source`, `target` and `sign` call
`zns_canon::attestation::stored` directly and compare the measurement and
guest policy with the upgrade document. Its refusal of a zero measurement
and a zero policy could no longer fail: canon refuses both before it
returns a report. Every check and every error a migration or a signature
can meet is unchanged.

## zns-migrate sign takes the upgrade document (#758)

2026-12-13

`zns-migrate sign` signs an ID block only for an upgrade document the
deployment workflow attested, and checks it the way the source of a
migration does: its own measurement and policy are the document's source,
and the capsule's seed fingerprint and hash are the document's. It signs
the document's target measurement and policy. So the org approves each
signature for one hop, as it approves each migration, and a release the
workflow built is no longer enough.

- `sign` takes `--upgrade-document`, `--attestation-bundle`,
  `--input-capsule` and `--out-dir`. `--measurement` and `--tag` are gone.
- zns-migrate no longer has a `testnet` feature, and canon no longer checks
  an attested subject's name; only `sign` used them (#751).

## The seed is sealed only under its own ID key (#755)

2026-12-13

A capsule sealed with the ID key sealing key (#743) can be opened by any
image launched under the same ID key. `seal_seed` now reads the launch's
own report and refuses to seal unless the launch's ID key is the one
derived from the seed, so a host cannot launch a release under its own
ID key and receive the seed in a capsule it can open.

- The mint's boot, keygen and zns-migrate choose the sealing key from
  their launch, like `zns-migrate sign` (#751): no ID block means the
  measurement key, an ID block means the ID key.
- A guest launched without an ID block, as every live guest is, keeps
  exactly today's key.

## The mint no longer reads or spends Sapling (#753)

2026-12-13

The Treasury reads requests paid in Ironwood only, and the wallet keeps
no Sapling notes, nullifiers, spends or memos. Refunds spend Ironwood
only, like OTP relays (#752) and the vault sweep. From NU8, ZIP 219
closes the Sapling pool to new value, and the Treasury's address has
had no Sapling receiver since #750.

- A request paid to a Sapling receiver of an earlier Treasury address
  is not read: no name and no refund. The payment stays in the
  Treasury, where the mint does not see it.
- The Treasury's existing Sapling notes are abandoned. They are not
  counted in `zns_mint_treasury_zec`, so the gauge falls by their value.
- Still Sapling-shaped: the scanner trial-decrypts Sapling outputs with
  the full viewing keys, because upstream builds a key without its
  Sapling part only in test builds; the wallet keeps the Sapling note
  commitment tree that upstream's `WalletCommitmentTrees` requires; and
  boot still loads the Sapling parameters, because upstream's
  transaction builder takes a Sapling prover.
- The published Registry viewing key does not change.

## migrate: the sign role signs a release's ID block with the seed's ID key (#751)

2026-12-13

`zns-migrate sign` reads one release's `zns-<network>-snp-measurement.txt`,
96 lowercase hex digits and a newline. It requires the zns-deployment release
workflow to have attested that file for `--tag`, under the name for the
network zns-migrate was built for, then unseals `--input-capsule` with the key
of its own launch and writes `id-block.bin` and `id-auth.bin` to `--out-dir`:
the ID block for that measurement and `LAUNCH_POLICY`, signed with the seed's
ID key. It does not overwrite them. zns-migrate gains a `testnet` feature that
names its network. `zns-canon` gains `upgrade::verify_zcashme_named_asset`,
which also requires the attested subject with that digest to carry the given
name, so one network's release file does not pass for the other's, and
`SealedTo::for_this_launch`, which picks `IdKey` when the guest's own report
carries an ID key digest and `Measurement` when it does not. Source and target
do not change. No release runs `sign` yet; the image must also build
zns-migrate with `--features testnet` for testnet.

## A request needs a controller with an Orchard receiver (#752)

2026-12-13

A request or an OTP response is read only if its controller address has
an Orchard receiver. A Sapling receiver beside it is still accepted, and
the name shows it. A Sapling-only controller is refused, so the mint
never pays a controller in Sapling: an OTP relay spends Ironwood only and
pays the controller's Orchard receiver. From NU8, ZIP 219 lets the mint
fund a Sapling payment only from Sapling notes it already holds.

- A refused request is an unrecognized payment, and the payment is kept:
  its only address is the Sapling-only controller.
- A Name Note is read as before. A name whose recorded controller is
  Sapling-only gets no OTP relay; no live name has one.

## treasury: the published address has no Sapling receiver (#750)

2026-12-13

The Treasury's published address is upstream's
`UnifiedAddressRequest::ORCHARD`: one Orchard receiver at diversifier
index 0, with no Sapling and no transparent receiver. From NU8, ZIP 219
lets a payer reach a Sapling receiver only from Sapling notes, and asks
wallets not to give out new addresses with one.

- On mainnet the address string changes, and with it the identity
  document and the attestation report data; anyone pinning the old
  report data must update.
- Where diversifier index 0 is not a valid Sapling diversifier, as for
  the mainnet Treasury key, the address is the one published before
  #366.
- Payments to the earlier addresses are still read, Sapling ones
  included.

## canon: the sealing key can be bound to the launch's ID key (#743)

2026-12-13

`sealing::derive_sealing_key` takes a `SealedTo`. `SealedTo::Measurement` is
the request every caller made before, byte for byte, and keygen, zns-migrate
and the mint's boot pass it, so no capsule changes. `SealedTo::IdKey` mixes in
the guest policy and the TCB version, not the measurement, so every image
launched with an ID block signed by the same ID key derives the same key on the
same chip. The firmware always mixes in that ID key. Before it derives, it reads
the guest's own report and refuses a launch without an ID block, where every
image would derive the same key, or with an author key. The TCB is
`sealing_tcb()`, the level both hosts ran on 2026-12-13 (bootloader 9, TEE 0,
SNP 28, microcode 21), encoded by the `sev` crate for the generation the report
names, so a firmware update does not change the key. Nothing derives an
`IdKey` key yet.

## canon: the seed's ID key signs SEV-SNP ID blocks (#741)

2026-12-12

`zns-canon` gains `id_key`. `IdKey::from_seed` derives an ECDSA P-384 key
from the seed: HKDF-SHA-384 with info `ZNS_ID_KEY_V1` gives 56 bytes `c`,
and the private key is `(c mod (n - 1)) + 1` (FIPS 186-5, appendix A.2.1).
`id_block` builds the 96-byte ID block of AMD 56860 Table 73 for a measurement
and a policy. `IdKey::sign` returns the 4096-byte ID authentication structure
of Table 74, with no author key, in the signature and key layouts of Tables 141
and 142. `IdKey::digest` is the `ID_KEY_DIGEST` a report from a guest launched
under that block carries. Nothing calls it yet.

## migrate: the upgrade's facts come from the signed upgrade.bin (#737)

2026-12-12

`zns-migrate` reads every upgrade field from `--upgrade-document`, the bytes
the `zns-deployment` release workflow attests. `--manifest` is gone, and so is
the TOML parsing that ran before any signature check. `zns-canon` gains
`upgrade::decode`, the strict inverse of `canonical_encoding`, and
`upgrade::authorize_document`, which decodes the document and then checks its
attestation; it replaces `authorize_manifest`. The bytes the guests exchange
and `manifest_hash` do not change. The guest init must stop passing
`--manifest` in the same release.

## The mint module is gone: note, sync and zcash::mtp hold its parts (#733)

2026-12-11

`mint/src/mint.rs` and `mint/src/mint/` are gone. What they held moved:

- `mint::note` is `note`, with `note::assemble`. `Name`, `Action`,
  `NameCommitment`, `MAX_NAME_LEN` and `JULIAN_YEAR` are in `note`.
- `NameNote`, `Expiry`, `Term`, `DecryptedNameNote` and
  `decrypt_name_notes`, which `mint` re-exported, are under `note` only.
- `Request`, `MintInbound`, `decrypt_treasury_memos` and
  `decrypt_treasury_transaction` are in `note::request`.
- `mint::mtp` is `zcash::mtp`.
- `mint::apply_block` is `sync::apply`.
- `mint::relay` is `treasury::relay`, and `treasury::challenge` is private.
- `TREASURY_ACCOUNT` and `REGISTRY_ACCOUNT` are at the library root, and
  `MIN_TREASURY_BALANCE` is in `treasury`.
- `mint` no longer re-exports `UnifiedAddress` and `Timestamp`.

The birthday block's MTP is the new field `Boot::birthday`, not a global
in the MTP clock: `MtpTracker::born` and `MtpTracker::current_day` are
gone, and the run loop computes the day from the two. The Registry applies
each transaction through `Registry::apply_transaction`, which takes the
new `registry::RegistryOutput`; `accept_claim`, `accept_transition` and
`follow_spends` are private, and `adopt_anchors` is gone.
`Action::is_sale`, which had no callers, is gone. No behaviour changes.

## The Sapling parameters load before the sync (#727)

2026-12-10

Boot loads the Sapling proving parameters right after the seed step, before
the anchor check and the sync. A missing or corrupt parameter file now
refuses boot in seconds, not after the sync and the price fetch. The
parameters still load before both attestations. They are held in memory
during the sync.

## The keygen report is a plain read, and verification decides (#717)

2026-12-10

Boot reads `keys/zns_attestation.bin` with `fs::read`, as keygen does, and
`attestation::verify` decides whether it is the genuine report for this
capsule. The no-follow open, the regular-file check and
`ATTESTATION_REPORT_LEN` are gone, and the mint no longer depends on
`libc`. A wrong-size report now fails verification with `expected 1184
bytes, got N`. A pipe or an endless file at that path, such as a symlink to
`/dev/zero`, would block boot or exhaust its memory rather than fail it;
only the host, which writes the state disk, can put one there.

## The identity document is written in one place (#715)

2026-12-10

Boot builds, writes and logs `zns_mint_identity.json` once for both builds.
Hardware builds still get and verify the attestation report first, and the
build, never a runtime fallback, picks the mode. `non-tee` builds now log the
same line as hardware builds; the document's `mode` field still says `dev`.

## The custody manifest is one type (#712)

2026-12-10

`custody::Manifest` holds the four fields boot reads from
`zns_custody_manifest.toml`, as `NetworkType`, `SeedFingerprint`, `TxId`
and `BlockHeight`. It parses the file once, and a bad field refuses boot
with its reason. `Custody`, `Anchor` and their error enums are gone, and
`GenesisRecord::new` takes the manifest. Boot no longer converts a field
itself. A malformed seed fingerprint now refuses boot when the manifest is
read, before the capsule is opened. Boot compares the manifest's
fingerprint with the capsule's once; the later check of the unsealed seed
is gone, since unsealing already checks the seed against the capsule. No
signed byte changes, and the genesis vectors now parse their manifest the
way boot does.

## A tip pass no longer waits on HTTPS (#704)

2026-12-09

The price round and the protected-names read start when a tip arrives and
run beside the pass. Each updates its own value when it comes back, and the
pass reads the latest one. A newly protected name takes effect one block
later than before. `PendingRead` is gone. The mint has one HTTPS client,
made at boot.

canon and keygen move from `ureq` 2 to 3.6, so the mint links one crypto
library and boot no longer picks one. The mint asks for TLS 1.2 itself. The
AMD certificate fetch refuses a body over 1 MiB, where it used to cut it off.

## The owner's buy of her own name completes (#702)

2026-12-09

`Market::poll` only signs the sale notes for paid buys. It no longer
re-checks the record, which `Market::reconcile` checks after every block.
One case changes: an owner who buys her own name and pays now gets the
sale, which ends the listing. Before, the buy was dropped with no sale.

## The listing sits under the registry, and the Market under the treasury (#700)

2026-12-09

`mint/sale.rs` is gone. The listing a list note carries (`Listing`, `Ask`,
`AuctionTerms`, `BuyTerms`, `listable` and the terms text) is
`registry/listing.rs`. The open buys (`Market`, `BuyOtp` and the payment
arithmetic) are `treasury/market.rs`. No behaviour changes.

## A keygen-shaped transaction refills the anchor pool (#698)

2026-12-09

A transaction with 40 zero-value Registry outputs and no Name Note now
fills the pool's empty slots, in action order, up to 40. Before, the pool
took anchors only until it first held 40, so a lost anchor was lost for
good. The pool no longer records when it was first filled: boot asks
whether it has ever held an anchor. A resolver that rebuilds the pool must
apply the same rule.

## Each component states its own refusal (#696)

2026-12-09

`MarketRefusal` is three enums: `BuyRefusal` from the registry, `ListRefusal`
from the listing check, and `MarketRefusal` for the Market's own. `InFlight`,
`ReturnedIntent` and `returned_intent` are gone. `Market::open_buy` takes the
buy's terms, and `Market::allows_buy` says whether a buy is already on the
name. No behaviour changes.

## The run loop decides a list, a delist and a buy (#694)

2026-12-09

`Market::admit`, `propose_list` and `propose_delist` are gone. The run loop's
block step asks the registry, the Name Notes and the Market, then opens the
challenge or the buy. `Market::poll` no longer takes a closure about Name
Notes. The Market holds only open buys. No behaviour changes.

## OtpMemo is gone, and each challenge carries its own payment and controller (#693)

2026-12-09

`OtpQueue` holds one `OtpChallenge` per challenge, with its request's txid,
its controller and whether its code went out. `OtpMemo` is deleted:
`MintInbound::Response` carries the name, address and memo, and the queue
reads the memo itself. No behaviour changes.

## A challenge encodes its own Relay, and OtpMemo is only the Respond (#691)

2026-12-08

`OtpChallenge::memo` is `OtpChallenge::encode`, which writes the Relay from
the challenge itself. `OtpMemo` is only the Respond as received, in
`treasury/otp.rs`, with one `terms` field for a list or auction. The memo
encoders return `MemoBytes`. No behaviour changes.

## reconcile_seen is mark_seen and drop_predecessor_spent (#689)

2026-12-08

`NameNoteQueue::reconcile_seen` is two methods: `mark_seen` and
`drop_predecessor_spent`. The second checks whether the chain confirmed the
note itself, so it never drops a confirmed note, whichever runs first. No
behaviour changes.

## The registry no longer reads the mint's note decisions (#686)

2026-12-08

`Registry::authorize_challenge` is gone. The run loop asks whether a note is
decided for the name itself, beside the buy check, then asks the record
(`NameRecord::allows_challenge`, now public). No behaviour changes.

## The registry's authorize rules take the transition, not the OTP challenge (#683)

2026-12-08

`authorize_update`, `authorize_release`, `authorize_list` and
`authorize_delist` take the transition's own fields, as `authorize_claim`
does, so the registry no longer reads an OTP challenge. No behaviour changes.

## Pricing sits under the treasury, and name protection under the registry (#681)

2026-12-08

`mint::pricing` is `treasury::pricing`, and `mint::presale` is
`registry::protection`. No behaviour changes. Log lines that said
`pre-sale` now say `protected names`, for example
`protected name does not parse; skipping it`.

## Canon names networks by upstream's NetworkType, and boot no longer converts it (#660)

2026-12-03

`canon::Network` was a copy of `zcash_protocol::consensus::NetworkType`, and
boot matched the build's `NETWORK.network_type()` into it, then matched it
again into the genesis `NetworkId`. Canon now takes `NetworkType` directly:
`canon::network_label` is the one spelling of each network, and
`genesis::NetworkId` converts both ways with `NetworkType` (`From` one way,
`TryFrom` the other, refusing regtest). Boot's `network()` and
`genesis_network()` are gone. `zns-canon` depends on `zcash_protocol`. No
value changes: the labels, the genesis byte and the published documents are
the same, and the identity and genesis vectors pin them.

## Canon holds what verifiers recompute, and vector tests check it against the outside (#658)

2026-12-03

Four facts an outside verifier recomputes move into `zns-canon` as public,
ungated code. Their bytes do not change: each new function reproduces what
the code it replaces wrote, and a vector pins that output.

- `canon::identity::report_data` and `canon::identity::document`: the
  identity commitment and `zns_mint_identity.json`, from private
  hardware-only functions in `boot.rs`. The document takes a typed
  `canon::Network` and an explicit `identity::Mode` (`Hardware { report }`
  or `Dev`), so a caller cannot publish a misspelled network or the wrong
  mode by passing a string or an absent report.
- `canon::Network`: the one spelling of each network (`mainnet`, `testnet`,
  `regtest`). zns-keygen and the regtest dev keys write it into the custody
  manifest, boot checks the manifest against it, and the identity and
  genesis documents publish it. Before, keygen, the dev keys, boot and the
  genesis document each spelled it themselves. The strings do not change.
- `canon::genesis::document` and `GenesisRecord::new`:
  `zns_genesis_record.json` and the record it publishes, both from private
  hardware-only functions in `boot.rs`. The network label comes from the
  record's own `NetworkId`, and the anchor txid stays in display order.
- `canon::access_code::code`: the six digits for a name, from the mint's
  `AccessCodeDerivationKey::derive`, which now calls it. `zns-mint` drops
  its `hmac` and `sha2` dependencies, and canon moves to the versions the
  mint used, `hmac 0.13` and `sha2 0.11` with `zeroize`: the HMAC state,
  which can stand in for its key, is wiped when dropped. Before, only the
  mint's own derivation wiped it; now `seed_scalar`, `purpose` and
  `purpose_key` do too. No output changes.
- `canon::upgrade::{DEPLOYMENT_REPOSITORY, DEPLOYMENT_WORKFLOW}` and
  `ZcashmeRelease::deployment`: the release a migration trusts, from
  constants in `zns-migrate`.

Five vector tests in `integration-tests/tests/` check them, and the verifiers
canon already held, against something from outside the code. CI runs them
on every pull request, and clippy now covers `integration-tests`. Each
contract keeps its cases in `tests/fixtures/<contract>/vectors.json`, read
strictly, so a mistake fails at load instead of quietly checking less. A
verifier's file must hold both an accept case and a refuse case, and a refuse
case is `{"refuse": "<message>"}`, the verifier's whole message, or
`{"refuse_starting": "<prefix>"}` where the message ends in an upstream
crate's text; a blank reason or a prefix shorter than our own text does
not load. An empty list of cases, a key the test does not know, and a case
without a `source` do not load either.

- `identity`: the documents boot wrote before the move.
- `genesis`: from the custody manifest's anchor text, through
  `Anchor::read` and `GenesisRecord::new`, to the document boot wrote before
  the move and the `report_data` its attestation binds. A swap to internal
  byte order anywhere on that path fails it.
- `access_code`: zns-keygen's scalar and public key, the spec's purpose
  step and its `alice`/`bob` codes, and the independent Python vector from
  seed to code through the mint's own key. The mint's gate,
  `AccessCodeDerivationKey::accepts`, takes the right code and refuses one
  digit off, no code, and another name's code.
- `attestation`: the real AMD Milan report and VCEK verify; a flipped bit,
  a VLEK key, a masked signature and a Turin ASK are refused, each for its
  own reason; the launch check admits only policy `0x30000` at or above each
  SNP floor. When no pinned ARK verifies the chain, the error now names both
  links that can fail (ASK under the ARK, VCEK under the ASK) instead of only
  the first.
- `release`: the real zns-deployment v0.1.2 release verifies; the real
  `cli/cli` v2.96.0 release is refused for its source repository.

The five data files come back byte for byte from before the unit tests were
deleted.

`mint/tests/fixtures/canon-vectors-v1.json` is deleted, and with it
`mint/tests/`. It was zns-resolver's acceptance file for its own copy of the
anchor-lineage rule; zns-resolver keeps its vendored copy. The mint's lineage
is checked on chain by `happy_path` and `reorg`, which read Name Notes with
zns-verify, never the mint's decoder.

## The build's network lives at the library root, and everything else reads it (#654)

2026-12-03

`Network` and `NETWORK` move from `boot.rs` to `lib.rs`, beside the
guard that allows one network per build. Modules import them from the
crate root (`crate::NETWORK`, `zns_mint::NETWORK`) instead of reaching
up into `boot`, so `mint` and `zcash` no longer import anything from
`boot`. The custody label and the genesis `NetworkId` are read from
`NETWORK.network_type()` instead of switching on the feature flags
again; the genesis switch names its regtest case, which `non-tee` keeps
from compiling. No value changes: the label, the genesis byte and the
consensus parameters are the same in the mainnet, testnet and regtest
builds.

## An echo refund goes to the controller the code was sent to (#652)

2026-12-01

An OTP response is refunded, less `CHALLENGE_FEE`, when the mint refuses
it or returns part of it. Once its code is known to be right, the refund
now goes to the controller the code was relayed to: the mint cannot know
who paid, only who received the code. Before, every refund went to the
UA in the echo memo, which for an update is the new owner: a term-`none`
update returned its echo to the new owner (#650), and a renewal that
moved the name and did not cover its price returned the echo to an
address that never became the owner (#651). The same holds for a reply
that arrives before its request is in the wallet, a right code that
repeats other terms, and a transition the registry refuses. A response
whose code is wrong, that arrives while a buy holds the name, or whose
challenge is no longer live (expired, dropped for another transition on
the name, or lost to a reorg), still goes back to the memo address. A
relayed challenge now records its controller. Refunds already sent to the new address cannot be recalled.

## The unit tests are gone (#640, #642)

2026-12-01

214 of the mint's 218 unit tests are deleted (#640), with the harness
that ran upstream's wallet scenarios (`wallet::testing`),
`OtpCode::for_test`, `Market::is_paid`, and the two `test-dependencies`
dev-dependencies; `Cargo.lock` loses 239 lines. The rest follow (#642):
every unit test in `zns-canon`, `zns-keygen`, `zns-migrate` and
`zns-mint`, the five data files under `canon/src/testdata` and
`migrate/src/testdata`, the `toml` dev-dependency of `zns-keygen`, and
the 10 harness tests in `integration-tests/` (log parsers, config
templates and two key vectors).

The repository has no unit tests; `cargo test --workspace` runs none, and
the regtest suite is the two scenario tests in `integration-tests/tests/`.
Gone with the unit tests are the only tests of the attestation, capsule,
upgrade and migration checks, of `zns-keygen` and `zns-migrate` (the
regtest suite runs neither), of the access-code derivation, and of the
attestation commitment and genesis document the mint writes at boot.
`mint/tests/fixtures/canon-vectors-v1.json` stays, but nothing now
regenerates or checks it. No behaviour changes.

## A tree state becomes a ChainState by upstream's conversion (#638)

2026-11-27

The mint turns Zebra's `GetTreeState` answer into a `ChainState` with
`zcash_client_backend`'s `TreeState::to_chain_state` instead of its own
decoder. An empty tree string is still refused first, as before. A
malformed hash or height is now reported as `BadCheckpoint` with
upstream's message; boot stops on it as it did. The mint no longer
depends on `zcash_encoding`.

## A stream verdict is not retried; an unreadable mempool change is skipped (#636)

2026-11-27

- Opening the tip or mempool stream retries only while Zebra is
  unavailable. A verdict from Zebra stops the mint: `FATAL: Zebra refused
  the tip stream` at start, the tip wait's `FATAL` after a repair, and
  `FATAL: mempool watcher ended` for the mempool stream. Before, the
  open was retried every five seconds without end.
- A mempool change the mint cannot decode is skipped with a warning.
  It used to close the stream and reopen it after five seconds.

## An answer the mint decoded and rejected is not retried (#635)

2026-11-27

`is_retryable` retries only a gRPC status that is not one of Zebra's
verdicts. `BadNodeData` and `BadCheckpoint` are final, as they were
before #184: since #612 an answer arrives whole, so Zebra sends a
rejected one again. A block, tip or header the mint cannot read now
reaches the caller's `FATAL` instead of being fetched every five
seconds while the mint applies nothing.

## zns-keygen has no access-code subcommand (#634)

2026-11-27

`zns-keygen access-code` is gone, with both its modes. Codes are issued
with the issuer's tool, which checks each name the way the mint parses
it; keygen's `code <name>` checked only for an empty name. The mint's
access-code public key, which the issuer's tool takes as input, is not
printed by anything now. keygen no longer depends on `hmac`, `sha2` or
`x25519-dalek`.

## A tip Zebra cannot give after catch-up is fatal (#632)

2026-11-27

After catch-up, a tip that `canonical_tip` cannot give stops the mint
with `FATAL: Zebra could not answer its tip`, as it already did in the
tip wait. It used to skip the rule pass, and the skip repeated on every
block while the mint applied no rules. `canonical_tip` still retries
`unavailable`, the only failure Zebra sends for its tip.

## send_transaction builds its request with RawTransaction::new (#630)

2026-11-27

`send_transaction` builds its request with `zebra-indexer-proto`'s
`RawTransaction::new`, which holds Zebra's size limit. A transaction over
the limit is `Refused` without asking Zebra; it was already refused by
Zebra's `invalid_argument`. Six tests that restated one line of a private
helper each are deleted.

## A SendTransaction refusal is a SubmitOutcome, not a TransportError (#628)

2026-11-27

`SubmitOutcome` says what Zebra's answer means for the mint: `Accepted`
(Zebra's mempool holds the transaction) or `Refused`. `RpcError` and
`TransportError::Rpc` are gone, so a SendTransaction refusal is no longer
a `TransportError`. `send_transaction` logs Zebra's reason with the
txid where it reads it. Every answer leads to the same outcome as before,
and "transaction already exists in mempool" is still `Accepted`.

## Zebra is reached over gRPC only (#612)

2026-11-26

The mint makes no JSON-RPC calls. It talks to Zebra over two gRPC
services on the loopback interface:

- the Indexer, on port 8230 (testnet 18230), as before: blocks, the
  tip stream and the mempool stream;
- `CompactTxStreamer`, on port 9067 (testnet 19067), new: the latest
  block (`GetLatestBlock`), tree states (`GetTreeState`), transaction
  lookup (`GetTransaction`) and broadcast (`SendTransaction`).

Before, those four went over JSON-RPC on port 8232 (testnet 18232) as
`getblockchaininfo`, `z_gettreestate`, `getrawtransaction` and
`sendrawtransaction`.

**zebrad must serve `CompactTxStreamer`.** Set
`lightwalletd_listen_addr = "127.0.0.1:9067"` (testnet
`127.0.0.1:19067`) under `[rpc]` in `zebrad.toml`. Without it boot
stops with
`FATAL: Zebra CompactTxStreamer gRPC unreachable or timed out`.

**A dropped connection retries.** The mint retries every gRPC error
except the seven that are Zebra's own verdict on the request
(`InvalidArgument`, `NotFound`, `AlreadyExists`, `PermissionDenied`,
`FailedPrecondition`, `Unimplemented`, `Unauthenticated`). Before, it
retried three codes, and a connection reset reported under another
code, as happens when zebrad restarts, could stop the mint.

**Log lines.**

- `boot: zebra json-rpc liveness ok` is now
  `boot: zebra CompactTxStreamer liveness ok`.
- `FATAL: JSON-RPC getblockchaininfo failed, Zebra is unreachable` is
  gone; `FATAL: CompactTxStreamer GetLatestBlock failed` is new.
- `sendrawtransaction named a different transaction` is now
  `SendTransaction named a different transaction`.

## Block times are read over the Indexer (#610)

2026-11-25

The mint reads the 11 block times it needs at boot, and after a reorg,
from blocks fetched over Zebra's Indexer gRPC `GetBlock`. It no longer
calls `getblockheader`.

## A name is held for its term (#606)

2026-11-25

The mint releases a name when its paid term ends, and for no other
reason. Before, it also released a name one year after the name's
latest Name Note, so a name bought for several years, or forever,
had to be updated every year to be kept.

- A name bought for N years is held for N years with nothing to do.
- A forever name is never released by the mint. Only its controller
  can release it.
- `ZNS:update:none:<name>:<ua>` still changes the address a name
  points at. It no longer renews anything.
- An update, release, list, delist or buy is no longer refused because
  a year has passed since the name's last note. It is still refused
  once the term has ended.
- In `canon-vectors-v1.json`, every record loses
  `release_deadline_secs` and every event loses `mtp_secs`.
- `mint::LIVENESS_INTERVAL` is renamed `mint::JULIAN_YEAR`. Its value
  is unchanged; it is the length of one year of a term.

A resolver or client that applies the one-year rule itself must drop
it, and a wallet should stop asking holders to check in each year.

## An ordinary new block costs one block download (#600)

2026-11-24

To find where its chain and Zebra's meet, the mint fetches the block
above its own tip and checks that block's parent. When the parent is
the mint's tip, which is the ordinary case, that block is applied
directly. Before, every pass downloaded the mint's own tip block again
first.

- The log lines `ancestor hash unavailable; retrying` and
  `ancestor left the best chain mid-walk; re-converging`, and
  `FATAL: Zebra returned an invalid ancestor hash`, are gone.
- A chain that moves during the search logs
  `the chain moved under the fork-point walk; re-converging`.

## A broadcast Name Note is signed again only after it has expired (#574)

2026-11-20

The mint signs a broadcast Name Note again once the tip has reached
the transaction's expiry height, when the original can no longer be
mined. Before, it signed again one block earlier, while the original
could still confirm.

For a claim, both transactions could then be mined. The second was
refused, but it had spent a claim anchor that was not replaced, and a
second fee. The pool holds 40 claim anchors and cannot be refilled.

A rebuilt claim now uses the same anchor as the original.

## Boot fetches no subtree roots (#568, #570)

2026-11-20

The mint builds its wallet from the commitment-tree frontiers at its
starting block and no longer calls `z_getsubtreesbyindex`. It scans
every block in order from there, so the frontiers give it every
witness it needs.

- Boot no longer depends on Zebra's subtree index, and does not stop
  while Zebra rebuilds it.
- The `sapling_roots` and `ironwood_roots` fields are gone from the
  log line `boot: wallet born complete from the origin checkpoint`.

## zns_mint_serving is removed (#550)

2026-11-20

The gauge `zns_mint_serving` (#409) is no longer published. `/metrics`
answering at all means the wallet scan has finished.

Anything that waits for the gauge must wait for `/metrics` to answer.
A guest image that still waits for the gauge during a migration never
finishes the handover, so the image must change before it carries
this mint.

## Three unused items leave canon (#546)

2026-11-17

Removed from `canon`:

- `upgrade::authorize_artifact` and `UpgradeError::ArtifactHash`.
  `UpgradeManifest::artifact_hash` and `authorize_manifest` stay.
- `genesis::Anchor::rewrite`. Nothing in this repository writes
  `keys/zns_custody_manifest.toml` any more.
- `sealing::Attestation::report_data`. `Attestation::new` takes the
  report bytes alone.

## zns-rebind is removed (#535)

2026-11-17

The `zns-rebind` tool (#493) is deleted. It has run on mainnet and on
testnet, and both now start from the block of its anchor transaction.
No code in this repository can read the old Name Notes any more.

## The mainnet vault moves to a new address (#519)

2026-11-15

The mainnet Treasury sweep pays
`u1u0zxet96mm6chufy5y3mg5n93x69ht98js44rs4448xwcfk5l6xrx6zl34439vpup6fz040v4ensc3npx6jsk679e7kksdf7qv5mq53n`,
a Unified Address with one Orchard receiver. The testnet vault, the
1 ZEC minimum and the 0.01 ZEC left behind are unchanged.

The address is compiled in, so the vault moves with the release that
carries this change.

## New prices: nine length tiers, and forever costs four years (#517)

2026-11-15

Yearly prices in USD, by the length of the name:

| Length | Before | Now | Forever, now |
|---|---|---|---|
| 1 | 10,000 | 12,480 | 49,920 |
| 2 | 2,500 | 2,720 | 10,880 |
| 3 | 800 | 920 | 3,680 |
| 4 | 400 | 472 | 1,888 |
| 5 | 100 | 188 | 752 |
| 6 | 20 | 112 | 448 |
| 7 | 20 | 48 | 192 |
| 8 | 20 | 32 | 128 |
| 9 | 20 | 24 | 96 |
| 10 or more | 20 | 18 | 72 |

- Forever costs four yearly prices. Before, it cost three.
- A term of N years still costs N yearly prices.
- A renewal, or a change to forever, is priced from this table. Names
  already claimed keep their expiry.

A wallet or SDK that carries its own copy of the table must update
it. A payment below the price is refunded, less the refund fee.

## zns-rebind waits out short reorgs and node outages (#507, #510, #516)

2026-11-15

Three changes to the one-time `zns-rebind` tool (#493):

- It reads only blocks 3 deep, so a reorg of one or two blocks no
  longer ends a run.
- A transaction the node refuses, or that expires unmined, is built
  again after its expiry. Before, a refused anchor transaction or
  sweep ended the run.
- Tip and block reads retry while Zebra is unreachable, and up to four
  blocks are fetched ahead while one is applied.

## A block is judged at its own median time (#511)

2026-11-15

The median time of a block is the median of the 11 blocks before it,
as the Zcash protocol and Zebra define it. Before, the mint included
the block itself, which is the next block's median time. Everything
judged at a block moves one block earlier: OTP and buy expiry, whether
a response was in time, the deadline a Name Note sets, and the start
of each chain day.

An update, list, auction or delist that was approved in time is no
longer dropped when a later block's median passes the name's deadline.
The mint keeps the order until it lands, and the release waits for it.
Before, such an order was dropped with its payment and code spent, and
the name was released. The log line
`transition dropped: the tip median would release the name` is gone.

A resolver or client that recomputes deadlines from the chain must use
the same definition, or it will differ from the mint by one block at a
boundary.

## Fees are fixed: 1,000 zatoshis per action, 100,000 for a challenge (#513)

2026-11-14

The mint no longer reads its fee rate from the node.

- **Challenge fee.** An update, release, list, auction, delist or buy
  request costs 100,000 zatoshis. Before, it cost 100 actions at the
  node's rate, 500,000 zatoshis on mainnet. A request that pays more
  is still accepted.
- **Refund fee.** A refund withholds 100,000 zatoshis; before, 500,000
  on mainnet. A payment of 100,000 zatoshis or less is kept.
- **Network fee.** Every transaction the mint builds pays 1,000
  zatoshis per action under ZIP 317; before, the node's rate, 5,000 on
  mainnet. Notes of 5,000 zatoshis or less are still treated as dust.
- **Zebra.** The mint no longer calls `getstandardfee`, and boot no
  longer stops when that call fails. The log lines
  `boot: fee rate read`, `fee rate changed` and
  `fee rate unavailable; keeping the last rate` are gone.

A wallet that computed the challenge fee from the node should send
100,000 zatoshis. The rate no longer follows the network, so changing
it takes a new release.

## A wrong access code on a protected name keeps the payment (#508)

2026-11-14

A claim on a protected name that pays the price with a wrong access
code keeps its whole payment. Before, it was refunded less 1% of the
price and the refund fee.

The code is now the last thing checked, and only for a claim that
would otherwise succeed:

- no code on a protected name: refunded, less the refund fee;
- a payment below the price: refunded, less the refund fee, whatever
  the code;
- a name already registered, or queued for an earlier payment:
  refunded, less the refund fee, whatever the code;
- the price paid, the name free, and a wrong code: the payment is
  kept.

The 1% penalty is gone. The log line `wrong access code` is now
`access code refused; payment kept`, with the claim's `ua`, so the
payer of a mistaken payment can be found.

A wallet should warn that a mistyped code on a protected name forfeits
the payment.

## A claim on a free name registers, whatever its transaction expiry (#501)

2026-11-13

The rule that refused a claim "built before a release" is removed. It
refused a claim whose transaction expiry fell within the expiry window
after the name's latest release. The mint builds a claim only after it
has applied the release, so the rule could fire only after a reorg,
and there it could refuse a paid claim on a free name.

The claim rule is now: one claim anchor spent, no Name Note spent, one
successor anchor, and the name free.

In `canon-vectors-v1.json` the scenario `claim_inside_release_window`
and the claim event's `expiry_height` field are removed. The resolver
dropped the same rule in zcashme/zns-resolver#73.

## Every access code is rotated (#502)

2026-11-13

`canon::access_code::PURPOSE` changes from `access-code-v1` to
`zns-access-code-v1`. Every access code issued before stops working
once a mint built from this commit is live. New codes derive from the
same keys; no key ceremony is needed.

- Reference vectors: `alice` is `575692` (was `352582`), `bob` is
  `577225` (was `131624`).
- The issuer derives and sends out every code again. A tool that
  derives codes must build against this `canon`, or it keeps printing
  the old ones.
- A holder of an unused old code for a protected name needs a new one.

## One mempool challenge per name at a time (#500)

2026-11-13

A request seen in the mempool is challenged at once only when no
challenge on its name is open. Before, only an identical request was
held back, so repeated requests on one name with different addresses
or terms each cost the Treasury a challenge.

- A request held back this way is not refused. It is challenged when
  it is mined, about one block later.
- `/metrics` gains the counter `zns_mint_otp_dead_relays_total`: sent
  challenges that expired with their request never mined. The counter
  does not distinguish a request delayed in the mempool from one
  deliberately abandoned after its challenge was sent.

## Marketplace: a sale is signed one block after its payment (#496)

2026-11-13

The mint signs the sale note on the first tip after the block that
holds the buyer's payment. Before, it signed in the same pass that saw
the payment, so a one-block reorg of that block could move the name to
the buyer with the seller unpaid.

A name moves one block later than before, and a paid buy holds its
name for one more block.

## zns-rebind moves every live name to a bound Name Note (#493)

2026-11-13

`zns-rebind` is a one-time tool for the change to bound Name Notes
(#482). It claims every live name again in the new format and gives
the mint a new birthday. It takes no arguments and runs once, with the
old mint stopped and `keys/` writable, before the new mint first
boots.

1. It unseals the seed as the mint does and reads every live name,
   with its address and expiry, from the chain.
2. It sends one transaction with 40 new claim anchors. The block that
   mines it is the new birthday.
3. It claims each live name again as a bound Name Note, with the same
   address and expiry, at most 28 per block.
4. It sweeps the Treasury's older notes into one note.
5. It checks that the new registry holds exactly the live names, then
   rewrites `anchor_txid` and `birthday` in
   `keys/zns_custody_manifest.toml`. No other field changes.

- The Treasury needs at least 0.05 ZEC in Ironwood. It pays miner fees
  only; holders are charged nothing.
- The old Name Notes are not spent. They fall before the new birthday.
- Each name's history under the new birthday starts with a claim.
  Earlier updates are not replayed.
- A run that fails can be run again. It sends a new anchor transaction
  and claims every name again.

The tool ran on testnet at height 4,619,162 (3 names) and on mainnet
at height 3,575,820 (393 names). A resolver starts from that height.
Holders do nothing: addresses and expiries carry over.

## The wallet scans from the birthday (#488)

2026-11-13

On every network the wallet starts at the block before the `birthday`
in `keys/zns_custody_manifest.toml`, and the birthday is the first
block it scans. Before, mainnet and testnet started 100 blocks
earlier.

- Funds sent to the Treasury before the birthday are not seen.
  Everything the mint needs has to be created at or after it.
- A reorg can rewind the mint no further than the block before the
  birthday.
- The heights in the `boot:` log lines move up by 100.

## Name Notes are bound notes (#482)

2026-11-12

A Name Note is an ordinary Ironwood note whose randomness is derived
from its record. Before, the mint set the note's commitment randomness
(`rcm` and `ψ`) directly through a modified Orchard builder, and a
reader needed that modified code to decrypt and check a Name Note.

**Derivation.**

```
rseed = BLAKE2b-256(
    personalization = "ZNS___Name_Notes",
    input = 0x01 ‖ I2LEOSP64(len(fields)) ‖ fields ‖ prev)
```

- `fields` is the memo text between `ZNS:` and the last `:`, that is
  `verb:name:ua:expiry`, with `:terms` appended for a list or an
  auction.
- `prev` is 32 bytes: the predecessor Name Note's commitment (`cmx`)
  as its action published it, or zeros for a claim.

Orchard derives everything else from the rseed as for any Ironwood
note.

**The memo.** The text and layout are unchanged, but the last field
changes meaning: it was the predecessor's `rcm` and is now the
predecessor's on-chain `cmx`. A claim still carries 64 zeros.

**Reading a Name Note.** It decrypts under the standard Ironwood
domain with the Registry viewing key. It counts when its memo decodes
as a Name Note, its rseed equals the rseed derived from that memo, its
value is zero, and its recipient is the Registry address. Its
nullifier is the standard one.

- A name's identity is the `cmx` its note was mined with. It is known
  only once the transaction is built.
- A claim transaction has two zero-value outputs to the Registry: the
  Name Note and the successor claim anchor.
- In `canon-vectors-v1.json`, every claim, update and release event
  gains a `cmx`, and each record's `commitment` is that `cmx`. The
  file name is unchanged.
- The Orchard and `zcash_primitives` forks move to tags that cannot
  build the old notes.

This mint cannot read the old Name Notes. On a chain that holds them
it must not start until `zns-rebind` (#493) has moved every live name.
A resolver must verify the new binding, link notes by `cmx`, and
rescan; `zns-verify` 0.2.1 has `verify_bound_name_note`.

## Marketplace: the seller names the address a sale pays (#479)

2026-11-12

A listing pays whatever transparent address `<t1>` the owner writes in
`ZNS:list` or `ZNS:auction`. Before, `<t1>` had to be the transparent
receiver of the address the name points at, so an owner with a
shielded-only address could not list at all.

- The listing's `<ua>` must still be the owner's.
- The owner's answer to the challenge must repeat the same `<t1>` and
  price; an answer with another `<t1>` is refused.
- The same rule applies when the mint reads a list note from the chain
  and when a buy opens.

A wallet should show `<t1>` clearly before the owner lists: it is
where the buyer's payment goes. A resolver that checks `<t1>` against
the owner's transparent receiver must drop that check.

## A reorg drops every open buy (#478)

2026-11-12

On a reorg of any depth, every open buy is dropped, along with every
open challenge. The buyer sends `ZNS:buy` again. Before, a buy opened
below the fork point survived the reorg with its code.

Names and listings rewind with the chain as before. A payment made to
a seller against a code issued before a reorg matches nothing, so a
wallet should request a new code after a reorg before paying.

## A restart keeps names and listings and drops everything pending (#476)

2026-11-12

At boot the mint applies blocks and rebuilds nothing else. Names and
listings come back in full from their Name Notes. Every open challenge
(update, release, list, delist) and every open buy is gone; the owner
or the buyer sends a new request. Before, boot replayed old list,
delist and buy requests and their payments to rebuild them.

- A buy code is random. Before, it was derived from the access-code
  key and the buy transaction. `ZNS:buyotp` and `ZNS:dutch` are
  unchanged, but a wallet cannot compute a code; it reads it from the
  reply.
- If a buyer has paid the seller and the mint restarts before it
  writes the sale note, the sale does not complete. The payment went
  to the seller, so the mint has nothing to refund.

After a restart a wallet should request a new code and should not
answer or pay against an old one. An operator should not restart the
mint while a buy is paid and not yet settled.

## Marketplace: listings are Name Notes (#471)

2026-11-11

A listing is written to the chain. A name is listed exactly when its
current confirmed Name Note is a list or auction note. Before, listings
lived in the mint's memory and were rebuilt from history at boot.

**Three new Name Notes**, each spending the name's current note:

- `ZNS:list:<name>:<ua>:<expiry>:<t1>:<price>:<prev>`
- `ZNS:auction:<name>:<ua>:<expiry>:<t1>:<start>:<min>:<start-block>:<end-block>:<prev>`
- `ZNS:delist:<name>:<ua>:<expiry>:<prev>`

A list note has 8 fields and an auction note 11; every other note
keeps 6. For a list or an auction, the note's commitment also covers
the terms (`<t1>:<price>`, or `<t1>:<start>:<min>:<start-block>:<end-block>`),
as one more length-prefixed field before the predecessor. Every other
verb hashes as before.

**Rules.**

- When the owner answers a list, auction or delist challenge, the mint
  queues the note. The listing starts or ends when that note confirms,
  not when the answer is mined.
- Any later note for the name ends its listing: an update, a release,
  a sale or a delist.
- A list or delist note must carry the name's owner and expiry
  forward. A sale must spend a list or auction note and carry its
  expiry forward, binding the name to the buyer. A note that breaks
  these rules releases the name, as a wrong predecessor does.
- An ended auction's note stays the name's current note and quotes no
  price after its end block.
- A reorg rewinds a listing with the name's record.
- The log line `update dropped: the tip median would release the name`
  is now `transition dropped: …`, with an `action` field.

A resolver must read `list`, `auction` and `delist` notes, and their
extra commitment field, to follow a name through a listing.

## The ZEC rate is the best for the buyer of the last 120 price rounds (#467)

2026-11-11

Prices convert from USD at the highest ZEC price among the last 120
price rounds that returned a price. The mint runs one round per tip
pass, about one per block. Before, it used one rate per chain day, the
time-weighted average of the previous day, so a buyer quoted at
today's spot price could pay too little and be refunded.

- A payment at the spot price of any of those 120 rounds is meant to be
  enough. The mint rounds the zatoshis per USD up, so a client should
  compute the amount the same way or add a small margin.
- A round with no price changes nothing and does not push an old round
  out. During an exchange outage the rate stays where it was.
- The window is held in memory. After a restart it holds the boot round
  alone and refills one round per pass.
- `zns_mint_oracle_zats_per_usd` now moves during the day.
- The log line `pricing observation dropped: non-positive` is
  `pricing round dropped: non-positive`.

The price table and the way a round picks its price are unchanged.

## Sealing keys take no context (#461)

2026-11-11

In `canon`:

- `sealing::derive_sealing_key()` takes no argument. It took a context
  that was never sent to the chip.
- `sealing::dev_sealing_key()` (`non-tee` builds) takes no argument.
- `capsule::CAPSULE_KEY_CONTEXT` is removed.

The hardware sealing key is unchanged, and every production
`keys/zns_seed.capsule` opens as before. The `non-tee` development key
does change: a dev capsule sealed by an earlier build no longer opens
and has to be written again.

## Two retired ceremony file names are forgotten (#459)

2026-11-10

`zns_mint.conf` and `ceremony_state.toml` are file names no release
writes any more.

- `zns-migrate` starts an attempt when its transport directory holds a
  file with either name. Before, it refused with
  `already contains zns_mint.conf`. `transport::MINT_CONF_FILE` and
  `transport::CEREMONY_STATE_FILE` are removed.
- `zns-keygen`, when it clears an unfinished ceremony, deletes only
  `keys/zns_seed.capsule` and `keys/zns_attestation.bin`.

## canon, keygen, migrate and the integration tests join this repository (#451)

2026-11-10

`zns-canon`, `zns-keygen`, `zns-migrate` and `zns-integration-tests`
move into this repository, which becomes one Cargo workspace. No memo,
Name Note, price, metric or log line changes.

- The mint crate moves from the repository root to `mint/`. The other
  crates are `canon/`, `keygen/`, `migrate/` and `integration-tests/`.
- The binaries are built from this repository with `-p zns-mint`,
  `-p zns-keygen` or `-p zns-migrate`, against one `Cargo.lock`.
  Binary and feature names are unchanged. A keygen feature in a
  workspace build is written `--features zns-keygen/testnet`.
- `zns-keygen` builds only on x86_64 Linux, so a build at the root on
  another host needs `-p`.
- The integration harness builds the mint from this checkout.
  `ZNS_MINT_DIR` is no longer read; `ZNS_MINT_BIN` still is.

An image build that pinned four repositories pins this one, at one
commit. Because the tools now share a lock file, an image built from
this commit differs from one built from the separate repositories.

## List, auction and delist codes are random (#447)

2026-11-09

The code in a list, auction or delist challenge is random, like the
code for an update or a release. Before, it was derived from the
access-code key, so whoever issues pre-sale access codes could compute
it and list a name they do not own.

- An answer is accepted only after the mint has sent the challenge.
  A wrong code counts only against challenges that were sent.
- A list or delist challenge is dropped when any change to the name is
  queued or a buy opens on it, and on a reorg. The owner then sends the
  request again.
- A code that clashes with an open one is drawn again. The log lines
  `list fee kept: that code is already open` and
  `delist fee kept: that code is already open` are gone.
- `zns_mint_request_state` covers list and delist challenges.

The memo formats, the fees and the refunds are unchanged.

## Auction log lines say "auction" (#443)

2026-11-09

Three log lines from #423 are reworded. The memo formats and the codes
are unchanged.

- `list fee kept: the clock does not fall` is
  `list fee kept: bad auction terms`.
- `list fee kept: the clock has ended` is
  `list fee kept: the auction has ended`.
- `buy returned: the clock has not started` is
  `buy returned: the auction has not started`.

## A backlog of tip announcements costs one pass (#441)

2026-11-09

When several tip announcements from Zebra are waiting, the mint takes
the newest and runs one pass. Before, it ran a full pass for each,
with a price round and a pre-sale read every time.

`FATAL: Zebra returned an invalid canonical tip` now reads
`FATAL: Zebra could not answer its tip`.

## OTP challenges are sent as soon as a request reaches the mempool (#418)

2026-11-08

The mint sends the challenge for an update or a release when the
request enters Zebra's mempool. Before, it waited for the request to be
mined, at least one block.

A request is challenged from the mempool when:

- its transaction has no transparent inputs;
- its payment covers the challenge fee;
- no challenge for the same request is already open;
- no buy is open on the name;
- the registry allows the request: the name is live, no Name Note is
  pending, and the request satisfies the controller and term rules.

A request with transparent inputs waits until it is mined. Underpaid
or unauthorized requests do not receive a challenge. A transaction
gets at most one challenge from the mempool.

- A response counts only once its request is mined. A response mined
  before its request is refunded, less the refund fee, and the code
  stays valid; the controller sends the response again.
- A repeat of the same request (name, verb, address, term) takes over
  the open code. It does not get a new one.
- The mint reads Zebra's `MempoolChange` stream and calls
  `getrawtransaction`. If the stream task ends, the mint stops with
  `FATAL: mempool watcher ended`.

This delivers the code sooner. A change to a name is still authorized
only by confirmed transactions. A wallet should wait for the request to
be mined before sending the response.

## Unprotected names can be claimed without an access code (#375)

2026-11-07

A claim needs an access code only when its name is protected in the
pre-sale table at the tip's median time. Before, every claim needed a
code and a name on the list.

- Unprotected name: the claim goes ahead as
  `ZNS:claim:<term>:<name>:<ua>`. A code on such a claim is ignored.
- Protected name with the right code: unchanged.
- Protected name with no code: refunded, less the refund fee.

The memo grammar is unchanged. Protection depends on the last
successful read of the table, so a name listed after that read is open
until the next read succeeds.

## A failed submission is retried and no longer stops the mint (#433)

2026-11-07

- An error while sending a transaction is logged and the send is
  retried after a pause. Before, some errors stopped the mint with
  `FATAL: <label> submission failed`.
- The mint reads block times from the raw form of `getblockheader`.
  The verbose form could fail with `missing Sapling tree` if a reorg
  landed during the call, which stopped the mint.

## A resent transaction the node already holds counts as accepted (#430)

2026-11-07

When the mint sends a transaction Zebra already has in its mempool,
Zebra answers `transaction already exists in mempool`. The mint now
reads that as accepted. Before, it looked for wording Zebra 7.0.0 never
sends and treated the resend as rejected, so the order, refund or
challenge behind it was built again.

The special case for error code `-27` is removed; Zebra 7.0.0 never
returns it.

## The pinned block and the host-clock check are removed (#427)

2026-11-07

This reverses two requirements added in #379.

- Boot no longer asks Zebra for a pinned historical block (mainnet
  3,353,606, testnet 4,238,000). The log line `pinned block present`
  and the two `FATAL` lines about the pinned block are gone.
- A block's time is no longer compared with the mint host's clock. A
  wrong host clock does not stop the mint.
- Every applied block must still be after the median time of the 11
  blocks before it and at most 90 minutes past it. That rule now
  applies from the first block; before, it applied once 11 block times
  had been recorded.

## Two birthday checks leave the reorg path (#424)

2026-11-06

The mint no longer stops with
`FATAL: canonical fork crossed the mint birthday` or
`FATAL: wallet rewind crossed the mint birthday`. A rewind is bounded
by the wallet's retained checkpoints, which can include history before
the birthday. The walk still stops the mint if it reaches a height
the wallet holds no block for.

## Marketplace: Dutch auctions (#423)

2026-11-06

A name can be listed on a falling price in place of a fixed one.

**Listing.** The owner sends
`ZNS:auction:<name>:<ua>:<t1>:<start>:<min>:<start-block>:<end-block>`,
with the start price above the minimum and the end block after the
start block. The fee, the `<t1>` rule and the challenge step are those
of `ZNS:list`; the challenge is
`ZNS:otp:<code>:<name>:auction:<ua>:<t1>:<start>:<min>:<start-block>:<end-block>`.
A name has one listing, fixed or auction.

**Price.** The price falls in a straight line, in whole zatoshis, from
the start price at the start block to the minimum at the end block. The
end block is the last one that sells; the listing is removed on the
block after it.

**Buying.** The buyer sends `ZNS:buy:<name>:<ua>` as for a fixed
listing.

- The first buy in a block wins. The mint replies
  `ZNS:dutch:<code>:<name>:<ua>:<price>:<until>`, with the price of the
  block the buy was mined in and a deadline 10 minutes after that
  block's median time.
- The buyer pays the seller's `<t1>` the price plus the code before the
  deadline, and the mint writes the same `ZNS:sale` note as for a fixed
  listing.
- A buy that arrives while another holds the name is refunded, less the
  refund fee, with the memo `ZNS:held:<name>:<until>`.
- A buy before the start block is refunded the same way with
  `ZNS:wait:<name>:<start-block>`.

These are the first refunds that carry a memo. A buy on a fixed listing
that does not open still keeps its fee.

A wallet that supports buying must read `ZNS:dutch`, and should
recognise `ZNS:held` and `ZNS:wait` on a refund from the Treasury.

## Marketplace: a name can be listed, delisted and bought (#413)

2026-11-03

A name can change hands on chain. The buyer pays the seller directly;
the mint never holds the sale price.

**Listing.** The owner sends the Treasury
`ZNS:list:<name>:<ua>:<t1>:<price>`, or `ZNS:delist:<name>:<ua>` to
take a listing down.

- `<ua>` is the address the name points at. `<t1>` is a transparent
  P2PKH address and must be the transparent receiver of that address.
  `<price>` is in ZEC with at most eight decimals.
- The mint answers with a challenge sent to the owner,
  `ZNS:otp:<code>:<name>:list:<ua>:<t1>:<price>` or
  `ZNS:otp:<code>:<name>:delist:<ua>`. The listing changes when the
  owner sends that memo back within 30 minutes. The payment carrying
  the reply is refunded, less the refund fee.

**Buying.** The buyer sends `ZNS:buy:<name>:<ua>`, where `<ua>` is the
address the name will point at.

- The mint replies to that address with `ZNS:buyotp:<code>:<name>:<ua>`.
- The buyer pays the listed `<t1>` one transparent output of the price
  plus the code in zatoshis. Code `123456` adds 0.00123456 ZEC.
- When that payment is mined within 30 minutes, the mint writes a new
  kind of Name Note, `ZNS:sale:<name>:<ua>:<expiry>:<prev>`. It spends
  the seller's note and binds the name to the buyer for the rest of the
  term. The name stays live throughout.

**Fees.** A list, a delist and a buy each cost the challenge fee, 100
actions at the node's rate. The fee is kept, also when the request is
refused.

**While a buy is open** on a name, it cannot be updated, released,
listed or delisted, and the mint does not release it at the end of its
term. Open update and release challenges on it are dropped.

A listing ends when its owner no longer holds the name.

A resolver must accept `ZNS:sale` notes: the name has a new holder and
the same expiry. The verb is `sale` so that a new holder can be told
from an address change.

## A gauge tells a finished scan from a serving mint (#409)

2026-11-01

`/metrics` gains `zns_mint_serving`, with no labels. It is `0` once
boot's wallet scan has finished and `1` once the tip stream is open. A
mint still booting does not export it. A migration uses it to see that
a new guest has finished scanning before it takes over.

## One less node call per block (#408)

2026-10-31

The mint applies each block onto the commitment trees its wallet
already holds. Before, it fetched the tree state from Zebra
(`z_gettreestate`) before every block, at boot and live.

The log lines `previous chain state unavailable; retrying` and
`the chain moved under the tree-state fetch; re-converging` are gone.
An unexpected block height stops the mint with
`FATAL: block height does not follow the applied cursor`. A wrong
parent hash stops it with
`FATAL: fetched block does not continue the applied cursor`.

## Sapling payments, and names at any shielded address (#366)

2026-10-30

**Payments.** The mint reads requests paid to the Treasury's Sapling
receiver as well as its Ironwood receiver. Before, a request paid in
Sapling was kept and never read.

**Addresses.** A name can point at a Unified Address with an Orchard or
a Sapling receiver. Before, the address needed an Orchard receiver, and
a claim naming a Sapling-only address was dropped with its payment
kept. A resolver will now see Name Notes whose address has no Orchard
receiver.

**Treasury address.** The Treasury's published address always carries
both an Orchard and a Sapling receiver. On mainnet the address string
changes, and with it the identity document and the attestation report
data; anyone pinning the old report data must update. Payments to the
earlier address are still read.

**Pools.**

- An OTP challenge to a Sapling-only controller is funded from the
  Treasury's Sapling notes, with no fallback to Ironwood. It waits
  while the Treasury has no spendable Sapling funds.
- A refund may spend either pool.
- The vault sweep spends Ironwood only. Sapling funds stay in the
  Treasury.

## The challenge fee and the refund fee are a hundred actions (#405)

2026-10-29

**Challenge fee.** Starting an update or a release costs 100 times the
node's fee per action: 500,000 zatoshis at 5,000 per action, and
100,000 zatoshis at 1,000 per action, which Zebra reports on mainnet
from height 3,590,000. Before, it cost 1 USD at the daily ZEC rate,
rounded up to the next 100,000 zatoshis. The fee follows the node's
rate on each tip and no longer depends on the price of ZEC.

**Refund fee.** A refund withholds the same 100 actions. Before, it
withheld 10. A payment of 100 actions or less is kept with no refund.

A wallet that computed the challenge fee from the USD price must pay
the new amount. A request that pays less is kept, not refunded.

## Payment decisions are logged (#404)

2026-10-28

Five outcomes that used to be silent are logged at INFO with the
payment's `txid` and `name`. All except `wrong access code` also
include the amount:

- `quote above the money supply; payment kept`
- `wrong access code`
- `claim not authorized; payment kept`
- `challenge not authorized`
- `below the challenge fee`

At this point, a wrong access code still refunds the payment less the
1% penalty and the refund fee (#372). It does not keep the whole
payment; that changes in #508.

Access codes and OTP codes are never logged. Repeated `wrong access
code` lines for one name suggest someone is guessing its code.

## The Zcash crates move to their stable NU7 releases (#390)

2026-10-26

The mint builds on the stable NU7 releases of the Zcash crates
(`zcash_primitives` 0.31, `zcash_client_backend` 0.25, `zcash_keys`
0.17, `zcash_protocol` 0.11) and on `zns-orchard-v0.16.0`. Name Notes
are byte-identical.

- From NU7 a transaction expires 120 blocks after its target, not 40.
  A broadcast Name Note waits for the expiry its own transaction
  carries.
- The rule that refuses a claim built before a release follows the same
  number: the window after a release is 40 blocks, and 120 from NU7.
  In `canon-vectors-v1.json`, one `expiry_height` changes from 240 to
  220. A resolver applying this rule must use the height-dependent
  window.
- The minimum Rust version is 1.89.

## One OTP challenge per term; a payment keeps its rate (#381)

2026-10-26

**Challenges.** A challenge is identified by its whole request: name,
verb, address and term. Before, the term was left out, so a second
update request for the same name and address joined the first
challenge, and the term applied was the one from whichever request
arrived first. A stranger's term-less update request could absorb an
owner's paid renewal.

- Two update requests with different terms are two challenges with two
  codes. The controller answers the code for the term they want and
  pays that term's price.
- The response memo is unchanged and carries no term; the code selects
  the challenge. A wrong code counts against every relayed challenge
  the response names.
- A response to a challenge with a term keeps the whole payment once it
  covers the price. A response to a term-less update or a release gets
  its payment back, less the refund fee.
- A right code that arrives while a Name Note is already queued for the
  name is refunded, less the refund fee.

**Pricing.** A claim or a challenge fee is priced at the ZEC rate read
before the pass's price round, the same rate an OTP response is priced
at. Before, a payment seen just before the daily rate was published
could be repriced at the new rate and refused.

## An OTP response is decided at the block that carries it (#384)

2026-10-26

The mint rules on an OTP response when it applies the response's block,
using that block's median time. Before, it held the response until the
next tip pass and used the tip's time.

- The right code always spends its challenge. If the response is then
  refused (a renewal that pays too little, or a name now due for
  release), the payment is refunded less the refund fee and the
  controller requests a new OTP. Before, the same OTP could be sent
  again within its 30 minutes.
- A challenge expires at the first block whose median time reaches or
  passes its 30-minute deadline, before that block's responses are read.
- A response counts only against challenges relayed before its block. A
  response mined before its challenge was relayed is refunded and is not
  counted as a wrong code.

A wallet should not resend an OTP after a refused response.

## The keygen report must cover the capsule file on disk (#387)

2026-10-26

On an attested build, boot always verifies `keys/zns_attestation.bin`
against the seed capsule file on disk. A missing or unreadable report
stops boot with `FATAL: cannot read keys/zns_attestation.bin: …`. A
readable report made for a different capsule file stops boot with
`FATAL: keygen attestation report failed verification`.

Before, a capsule whose hash differed from the one recorded in
`keys/zns_custody_manifest.toml` skipped this check, so any changed
capsule file bypassed attestation.

A capsule resealed by a migration needs a matching report beside it.
`zns-migrate target` writes one from zcashme/zns-migrate#29.

## Refused payments are refunded (#372)

2026-10-26

The mint sends a refused payment back to the Unified Address written in
its memo, less a refund fee. Before, every refused payment was kept.

A claim is refunded when:

- it carries no access code, or names a name that is not on the pre-sale
  list;
- it pays less than the price;
- it pays the price with a wrong access code, in which case 1% of the
  price is also withheld;
- the name is already registered, or an earlier payment is queued for it.

The amount is judged before the access code, so the refund does not
reveal whether a cheap guess at a code was right.

An OTP response is refunded when no live challenge matches its code,
when a renewal or upgrade pays less than its price, or when the name
became due for release after the challenge was issued.

- The refund fee is 10 actions at the node's rate: 50,000 zatoshis at
  5,000 per action. A payment no larger than the fee is kept.
- A payment whose memo does not parse is kept.
- A refund is built on the tip after its payment's block and retried
  each tip until the node accepts it. It carries no memo.
- Queued refunds are held in memory. A restart loses them, and a refund
  whose payment block is orphaned is dropped.
- The daily sweep waits while any refund is queued.

Operators can follow refunds in the log lines `payment refund`,
`payment kept`, `refund built` and `refund not built`.

## One bad row no longer blocks the protected-names table (#386)

2026-10-26

A row of `zn_names` whose name is not a valid name, or whose `expiry_at`
does not decode, is skipped with a warning and the other rows load.
Before, one such row failed the whole read, which at boot meant the mint
did not start.

- A skipped row does not protect its name. Watch for
  `pre-sale name does not parse; skipping it` and
  `pre-sale row did not decode; skipping it`.
- A failed read, a short read, a missing row count, or a body that is
  not a JSON array still refuses the table.

## Several claims can be in flight at once (#385)

2026-10-26

A claim spends the first claim anchor the wallet can still spend.
Before, every claim took the first anchor in the pool, so one claim
waiting to be mined held up all the others until it confirmed or
expired.

The log line `no claim anchor in the pool` is now
`no spendable claim anchor`, with the pool size in `anchors`.

## A name's open challenges end when a Name Note is queued for it (#374)

2026-10-26

When the mint queues a Name Note for a name (a claim, an authorized
update or release, or a release at the end of a term), every open OTP
challenge on that name is dropped at once. Before, a competing challenge
stayed in the queue, unanswerable, until its 30 minutes ran out.

- An OTP for a name stops working as soon as another change to that name
  is queued, not when that change confirms.
- `zns_mint_request_state` no longer reads `2` for such a challenge.
- The OTP memo format, the 30-minute window and the limit of six wrong
  codes are unchanged.

## Block header times are checked, and the node must serve a pinned block (#379)

2026-10-24

The mint takes its clocks (terms, OTP expiry, the chain day) from block
header times its node supplies. It now bounds those times and checks the
node is on the expected chain.

- At boot on mainnet and testnet, Zebra must serve one pinned block over
  `getblockheader`: mainnet height 3,353,606, testnet height 4,238,000.
  The mint hashes the header itself. A missing or different block stops
  boot with `FATAL: pinned block <h> unavailable` or
  `FATAL: block <h> is not the pinned block`.
- Every header read must be at most 2 hours ahead of the mint's own
  clock. Once the tracker holds the full 11-header window, the next
  block's time must also be after its preceding median and at most
  90 minutes past it. The initial backfill headers are checked against
  the host clock while that window fills. A failed check stops the mint.

The host clock has to be roughly right: a clock more than 2 hours behind
the chain stops the mint.

## Transactions pay the fee rate the node reports (#380)

2026-10-24

Every transaction the mint builds (OTP challenges, Name Notes, the vault
sweep) pays the per-action rate from Zebra's `getstandardfee`, under
ZIP 317 accounting. Before, it paid a fixed 5,000 zatoshis per action,
five times what Zebra recommends from mainnet height 3,590,000.

- Zebra must serve `getstandardfee` with estimator `version` 0. Boot
  reads it once and stops with `FATAL: fee rate unavailable from Zebra`
  if the read fails. There is no fallback rate.
- The rate is read again on every tip pass. A change is logged as
  `fee rate changed`; a failed read keeps the last rate.
- Notes worth 5,000 zatoshis or less are still treated as dust, whatever
  the rate. If dust followed the rate, anyone could stall relays and
  sweeps by sending the Treasury one tiny note.

This is the fee the mint pays, not a fee users pay.

## A confirmed update always renews the name (#377)

2026-10-23

An update Name Note that spends the name's current note renews the name,
whatever the median time of the block that confirms it. Before, an
update that confirmed after the term or the liveness deadline had passed
released the name, so an owner could pay for an update and lose the name
to a slow confirmation.

- The mint still refuses to sign an update once the tip's median time
  has reached the term or the deadline. A queued update that reaches
  that point unsigned is dropped, with the log line
  `update dropped: the tip median would release the name`.
- A broadcast Name Note enters a waiting state and keeps its name
  reserved between broadcasts. This first version allows signing again
  one block before the transaction's expiry; #574 corrects that boundary.
- `zns_mint_request_state` reads `1` for a name whose Name Note is
  broadcast and not yet confirmed.

A resolver must apply the same rule: a confirmed update that spends the
current note is a renewal, even past the old deadline.

## The protected-names table is read on every tip pass (#373)

2026-10-23

The mint reads the pre-sale table `zn_names` on every tip pass. Before,
it read it at boot and then once per chain day, so a name protected
during the day stayed open to anyone until the next day.

- The read is one request, `?select=name,expiry_at` with
  `prefer: count=exact`. The paged read and the `id` column are gone.
- The timeout is 3 seconds for the request and the body, and the body
  may be up to 4 MiB. A slow table host can delay a tip pass by what is
  left of those 3 seconds.
- A failed read keeps the last table and logs
  `pre-sale read failed; the last table stands`.
- `pre-sale fetch: table loaded` is logged at DEBUG, not INFO.

The Supabase project's "Max Rows" setting must be at least the size of
the table. Below that the server truncates the reply, the count check
fails, and every read is refused.

## The vault sweep pays a real vault address on each network (#354)

2026-10-15

The daily Treasury sweep pays a Unified Address chosen by network.
Before, it paid a placeholder transparent address on every network.

- Mainnet:
  `u1eqcql0r460xjqk49maglfxa02mfuetaed4h0nkf0lum4m6ay6t9gjpuxhuuygfeuz3d9sfgcjpz7uev2gsk5nnpf6g0uh0rn2uq0gz44`
- Testnet and regtest:
  `utest1v5p9lqxsshgrhdcj3gsg60vglxlkhwmhpvhtv3884pgwxktas9s95ws5qvypv4qyxadd5gjhzp4vczpd95flh307x42ssrynp9az3j4fyhz8knacwkzf8xk2f9726480ym2ntmv3ftk9z7gy5a8tarndrm0p992dx7gsczewsglqnpxg`
- The sweep still leaves 0.01 ZEC in the Treasury.
- `treasury::VAULT_ADDRESS` is removed. The address is compiled in, so
  it changes only with a new build.

## The metrics page shows which names have a request in flight (#343)

2026-10-15

`/metrics` gains `zns_mint_request_state{name="<name>"}`, one sample for
each name the mint has something open for.

- `1`: the mint holds the next move. A request awaits its decision, a
  challenge awaits relay, or a Name Note is not yet seen on chain.
- `2`: an OTP challenge was relayed and awaits the controller's response,
  and nothing else holds the name.
- A name with nothing open has no sample. There is no `0`. The chain is
  the record of what became of the request.
- `name` is the only label. The value is refreshed once per tip pass.

The mint now serves `/metrics` and `/health` itself, on `0.0.0.0:9464`
as before. A frontend can poll this metric to tell a user whose move it
is; a name that goes absent has either landed or been refused, so read
the outcome from the resolver.

## First production release (2026-10-15)

2026-10-15

The mint went live on mainnet for early access. This entry records how
it behaved on that day; every later entry is a change from here.

**Requests.** A request is a shielded payment to the Treasury address
with a memo.

- Claim: `ZNS:claim:<code>:<term>:<name>:<ua>`. Every claim needs the
  name's six-digit access code and the name listed in the pre-sale
  table. The first payment in block order that covers the price gets
  the name.
- Update: `ZNS:update:<term|none>:<name>:<ua>` changes the address a
  name points at, adds years, or converts it to forever.
- Release: `ZNS:release:<name>:<ua>` gives a name up.
- An update or release is answered with a challenge,
  `ZNS:otp:<code>:<name>:<action>:<ua>`, sent to the address the name
  already points at. The controller sends that memo back to authorize
  the change.
- A name is 1 to 63 lowercase letters and digits. A term is `forever`
  or `1y` to `99y`.

**Prices.** Per year, in USD: 10,000, 2,500, 800, 400 and 100 for names
of 1 to 5 characters, and 20 for 6 or more. Forever costs three yearly
prices. Prices convert to ZEC at a daily rate taken from several
exchanges. Starting an update or release costs 1 USD, rounded up to the
next 100,000 zatoshis. There are no refunds: a refused or late payment
stays in the Treasury.

**OTP.** A code is six random digits, valid for 30 minutes. Six wrong
codes retire the challenge. Challenges are issued only for requests in
confirmed blocks.

**Release.** The mint releases a name itself when its term ends, or
when a year passes with no update.

**Sweep.** Once per chain day the Treasury's funds move to the vault,
if at least 1 ZEC moves, leaving 0.01 ZEC behind.

**Boot.** The mint runs in an AMD SEV-SNP guest beside its Zebra node.
At boot it reads `keys/zns_custody_manifest.toml`, verifies the keygen
attestation report, unseals the seed capsule, checks the ceremony's
anchor transaction on chain, scans from its birthday to the tip, and
writes an identity document with its own attestation report. Any
failed check stops it.

**Zebra.** The mint needs Zebra's Indexer gRPC (port 8230, testnet
18230) for blocks and the tip stream, and JSON-RPC for
`getblockchaininfo`, `z_gettreestate`, `z_getsubtreesbyindex`,
`getblockheader` and `sendrawtransaction`.

**State.** Requests, challenges and queued Name Notes are held in
memory. A restart rebuilds names and balances from the chain, and loses
whatever was pending.
