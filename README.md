# OUTAG check-in program

The Solana program behind [OUTAG](https://web-production-488772c2.up.railway.app). A phone signs a check-in without a
connection, other phones carry it, and this program records it once somebody brings it online. Whoever submits a
check-in pays for it and cannot change a byte of it.

|                        |                                                                    |
| ---------------------- | ------------------------------------------------------------------ |
| Program on Solana      | `8RJeDScPeogorKCwSY9HY2RvJoGuCfVUUYUBGM45qmJL`                     |
| SHA-256 of the program | `8c582160ec76d9c62d440ab2274b3beab6e305cbfd4eeaabdcd682e960eb99f4` |
| Wallet that pays       | `AukpyCS1hCdCLjye8D1sNEz55E5rEhgcakhduy5T8DBL`                     |

## Check that this source is what runs

With the Solana CLI 4.1.2 (`cargo-build-sbf` 4.1.0, platform-tools v1.54):

```sh
cargo build-sbf --arch v3 --no-default-features --features mainnet
sha256sum target/deploy/outag_checkin.so

solana program dump -u mainnet-beta 8RJeDScPeogorKCwSY9HY2RvJoGuCfVUUYUBGM45qmJL onchain.so
sha256sum onchain.so
```

Both lines show the SHA-256 above. Other versions of the tools can give other bytes.

The program can be replaced by the wallet that deployed it. `solana program show -u mainnet-beta <program>` names that
wallet and the slot of the last deployment.

## What it does

`check_in` (tag 0) records a check-in. Accounts: payer (signer, writable), record (writable), system program,
instructions sysvar. The instruction right before it has to be the Ed25519 program, checking both signatures inside the
data of this very instruction. The program refuses

1. a format it does not know, or a byte too many
2. a record made for another network
3. an event that ends before it starts or lasts longer than 31 days, or a lifetime outside of one hour to seven days
4. a code shown outside of the event
5. a code from more than 120 seconds in the future
6. a record whose lifetime is over
7. signatures that were not checked, or were checked over other bytes
8. an account that does not belong to this event and phone
9. a second check-in of the same phone at the same event

The number is the error code. `close` (tag 1) gives the deposit of a record back to the wallet that paid it, once no
check-in for that event can pass any more. Anybody may send it. It refuses a record that is still open (10) and any
other receiver (11).

## Bytes

Integers are little endian.

**Event**: version `u8` = 2, network `u8` (1 mainnet, 2 devnet, 3 localnet), mode `u8` (0 code on a screen, 1 stamp for
one phone), site key 32, starts at `i64`, ends at `i64`, lifetime of a record `u32` in seconds, length of the name `u8`,
name of 1 to 48 bytes. The id of the event is the SHA-256 of these bytes.

**Code of the site**: `OUTAG/SITE/v2\0`, event, shown at `i64`. With a stamp the key of the phone follows, 32 bytes. The
site key signs this.

**Check-in**: `OUTAG/INTENT/v2\0`, kind `u8` = 1, signature of the site 64, code of the site without the key of the phone,
key of the phone 32. The phone signs this. The id of the check-in is the first 16 bytes of its SHA-256.

**Instruction**: tag `u8` = 0, signature of the phone 64, check-in.

**Record**, at the address of `["checkin", id of the event, key of the phone]`, 138 bytes: tag `u8` = 1, mode `u8`, id of
the event 32, key of the phone 32, payer 32, shown at `i64`, recorded at `i64`, closes at `i64`, id of the check-in 16.

## What a record does not prove

It proves that the site signed the code and that the phone signed it in time. A photo of a code on a screen works from
anywhere, so it does not prove that somebody was there. A stamp for one phone is stronger. How many phones carried a
record is not on chain.

## Use

The source is published so that everybody can read and check it. No license for any other use is given.
