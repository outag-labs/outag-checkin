//! OUTAG check-ins. One record for each pair of event and phone.
//!
//! - `check_in` takes a record that a phone signed offline. The bytes hold the event, the code the site showed and the
//!   signature of the site over that code, so nothing has to be registered here beforehand. Whoever submits pays and
//!   cannot change a byte.
//! - `close` gives the deposit of a record back to whoever paid it, once no check-in for that event can pass any more.
//!
//! The layout of the bytes is in README.md.
#![no_std]
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    no_allocator, nostd_panic_handler, program_entrypoint,
    sysvars::{clock::Clock, instructions::Instructions, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, Transfer};

program_entrypoint!(process, 6);
no_allocator!();
nostd_panic_handler!();

const ED25519: Address = Address::from_str_const("Ed25519SigVerify111111111111111111111111111");

#[cfg(feature = "mainnet")]
const NETWORK: u8 = 1;
#[cfg(all(feature = "localnet", not(feature = "mainnet")))]
const NETWORK: u8 = 3;
#[cfg(not(any(feature = "mainnet", feature = "localnet")))]
const NETWORK: u8 = 2;

// The instruction: tag, the signature of the phone, then the intent that it signed.
const PHONE_SIG: usize = 1;
const INTENT: usize = 65;
const INTENT_DOMAIN: &[u8; 16] = b"OUTAG/INTENT/v2\0";
const KIND: usize = INTENT + 16;
const SITE_SIG: usize = KIND + 1;
const SITE: usize = SITE_SIG + 64;
const SITE_DOMAIN: &[u8; 14] = b"OUTAG/SITE/v2\0";
// The event as the site describes it. Its hash is the id of the event.
const EVENT: usize = SITE + 14;
const E_NETWORK: usize = EVENT + 1;
const E_MODE: usize = EVENT + 2;
const E_KEY: usize = EVENT + 3;
const E_START: usize = EVENT + 35;
const E_END: usize = EVENT + 43;
const E_TTL: usize = EVENT + 51;
const E_NAME_LEN: usize = EVENT + 55;
const E_NAME: usize = EVENT + 56;
const NAME_MAX: usize = 48;

const HOUR: i64 = 3600;
const LONGEST_EVENT: i64 = 31 * 24 * HOUR;
const LONGEST_TTL: i64 = 7 * 24 * HOUR;
/// How far the clock of a site may run ahead of the chain.
const AHEAD: i64 = 120;

// A record.
const R_TAG: u8 = 1;
const R_LEN: usize = 138;
const R_MODE: usize = 1;
const R_EVENT: usize = 2;
const R_SIGNER: usize = 34;
const R_PAYER: usize = 66;
const R_SHOWN: usize = 98;
const R_RECORDED: usize = 106;
const R_CLOSES: usize = 114;
const R_ID: usize = 122;

#[repr(u32)]
enum Refused {
    Format = 1,
    Network = 2,
    Rules = 3,
    CodeOutsideEvent = 4,
    TooEarly = 5,
    Expired = 6,
    Unverified = 7,
    WrongRecord = 8,
    AlreadyRecorded = 9,
    StillOpen = 10,
    WrongPayer = 11,
}
impl From<Refused> for ProgramError {
    fn from(e: Refused) -> Self {
        ProgramError::Custom(e as u32)
    }
}
fn need(ok: bool, or: Refused) -> ProgramResult {
    if ok {
        Ok(())
    } else {
        Err(or.into())
    }
}

fn process(program: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    match data.first() {
        Some(0) => check_in(program, accounts, data),
        Some(1) if data.len() == 1 => close(program, accounts),
        _ => Err(Refused::Format.into()),
    }
}

/// Accounts: payer (signer, writable), record (writable), system program, instructions sysvar.
fn check_in(program: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [payer, record, _system, sysvar, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    need(data.len() > E_NAME, Refused::Format)?;
    let name = data[E_NAME_LEN] as usize;
    let shown_at = E_NAME + name;
    let signer_at = shown_at + 8;
    need(
        name >= 1
            && name <= NAME_MAX
            && data.len() == signer_at + 32
            && data[INTENT..KIND] == INTENT_DOMAIN[..]
            && data[KIND] == 1
            && data[SITE..EVENT] == SITE_DOMAIN[..]
            && data[EVENT] == 2
            && data[E_MODE] <= 1,
        Refused::Format,
    )?;
    need(data[E_NETWORK] == NETWORK, Refused::Network)?;

    let start = i64_at(data, E_START);
    let end = i64_at(data, E_END);
    let ttl = u32::from_le_bytes([data[E_TTL], data[E_TTL + 1], data[E_TTL + 2], data[E_TTL + 3]]) as i64;
    let shown = i64_at(data, shown_at);
    // The bound on `start` keeps every sum below far away from an overflow.
    need(
        start > 0
            && start < 1 << 40
            && end > start
            && end - start <= LONGEST_EVENT
            && ttl >= HOUR
            && ttl <= LONGEST_TTL,
        Refused::Rules,
    )?;
    need(shown >= start && shown < end, Refused::CodeOutsideEvent)?;
    let now = Clock::get()?.unix_timestamp;
    need(now >= shown - AHEAD, Refused::TooEarly)?;
    need(now < shown + ttl, Refused::Expired)?;

    // With a stamp the site signs the key of the phone too, which follows the code in the same bytes.
    let site_len = if data[E_MODE] == 1 { signer_at + 32 } else { signer_at } - SITE;
    verified(program, sysvar, data, signer_at, site_len)?;

    let event = sha256(&data[EVENT..shown_at]);
    let signer = &data[signer_at..signer_at + 32];
    let (address, bump) = Address::find_program_address(&[b"checkin", &event, signer], program);
    need(&address == record.address(), Refused::WrongRecord)?;
    need(!record.owned_by(program) && record.is_data_empty(), Refused::AlreadyRecorded)?;

    // Somebody may have sent lamports to the address before, which a plain create would trip over.
    let bump = [bump];
    let seeds = [Seed::from(b"checkin"), Seed::from(&event), Seed::from(signer), Seed::from(&bump)];
    let signers = [Signer::from(&seeds)];
    let missing = Rent::get()?.try_minimum_balance(R_LEN)?.saturating_sub(record.lamports());
    if missing > 0 {
        Transfer { from: payer, to: record, lamports: missing }.invoke()?;
    }
    Allocate { account: record, space: R_LEN as u64 }.invoke_signed(&signers)?;
    Assign { account: record, owner: program }.invoke_signed(&signers)?;

    let id = sha256(&data[INTENT..]);
    let mut out = record.try_borrow_mut()?;
    out[0] = R_TAG;
    out[R_MODE] = data[E_MODE];
    out[R_EVENT..R_SIGNER].copy_from_slice(&event);
    out[R_SIGNER..R_PAYER].copy_from_slice(signer);
    out[R_PAYER..R_SHOWN].copy_from_slice(payer.address().as_ref());
    out[R_SHOWN..R_RECORDED].copy_from_slice(&shown.to_le_bytes());
    out[R_RECORDED..R_CLOSES].copy_from_slice(&now.to_le_bytes());
    out[R_CLOSES..R_ID].copy_from_slice(&(end + ttl).to_le_bytes());
    out[R_ID..R_LEN].copy_from_slice(&id[..16]);
    Ok(())
}

/// The runtime has checked both signatures before this program runs, if the instruction before this one asked for it.
/// What it checked is only known from the offsets it was given. They have to point at the bytes of this very
/// instruction and at the places this program reads, so they are compared as a whole.
fn verified(program: &Address, sysvar: &AccountView, data: &[u8], signer_at: usize, site_len: usize) -> ProgramResult {
    let all = Instructions::try_from(sysvar)?;
    let current = all.load_current_index();
    // Called from another program, the current instruction would be the one of that program.
    let this = all.load_instruction_at(current as usize)?;
    need(current > 0 && this.get_program_id() == program && this.get_instruction_data() == data, Refused::Unverified)?;
    let before = all.load_instruction_at(current as usize - 1)?;
    let mut expected = [0u8; 30];
    expected[0] = 2;
    offsets(&mut expected[2..16], PHONE_SIG, signer_at, INTENT, data.len() - INTENT, current);
    offsets(&mut expected[16..30], SITE_SIG, E_KEY, SITE, site_len, current);
    need(
        before.get_program_id() == &ED25519 && before.get_instruction_data() == &expected[..],
        Refused::Unverified,
    )
}
fn offsets(to: &mut [u8], signature: usize, key: usize, message: usize, len: usize, index: u16) {
    let fields = [signature as u16, index, key as u16, index, message as u16, len as u16, index];
    for (slot, field) in to.chunks_exact_mut(2).zip(fields) {
        slot.copy_from_slice(&field.to_le_bytes());
    }
}

/// Accounts: record (writable), the wallet that paid for it (writable). Anybody may send this.
fn close(program: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let [record, payer, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    {
        let data = record.try_borrow()?;
        need(record.owned_by(program) && data.len() == R_LEN && data[0] == R_TAG, Refused::WrongRecord)?;
        need(payer.address().as_ref() == &data[R_PAYER..R_SHOWN], Refused::WrongPayer)?;
        need(Clock::get()?.unix_timestamp >= i64_at(&data, R_CLOSES), Refused::StillOpen)?;
    }
    let total = payer.lamports().checked_add(record.lamports()).ok_or(ProgramError::ArithmeticOverflow)?;
    payer.set_lamports(total);
    record.set_lamports(0);
    record.close()
}

fn i64_at(data: &[u8], at: usize) -> i64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[at..at + 8]);
    i64::from_le_bytes(b)
}
fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let parts: [&[u8]; 1] = [bytes];
    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    // SAFETY: `parts` is a list of one slice and `out` has the 32 bytes that are written.
    unsafe {
        solana_define_syscall::definitions::sol_sha256(parts.as_ptr() as *const u8, 1, out.as_mut_ptr());
    }
    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        let _ = (parts, &mut out);
        unimplemented!()
    }
    out
}
