// SPDX-License-Identifier: GPL-3.0-or-later
//! Keeps "no such name" answers short-lived in the caches below Remap
//! (ADR-0047).
//!
//! Any name may be mapped a moment after somebody looked it up. The answer
//! they got came from upstream with a lifetime of up to a day, and until it
//! ran out the system's cache hid the new mapping.

use hickory_proto::rr::RecordType;

/// The longest time a client may keep an upstream's "no such name" answer.
pub(crate) const NEGATIVE_ANSWER_SECONDS: u32 = 5;

const HEADER_BYTES: usize = 12;
const QUESTION_TAIL_BYTES: usize = 4;
const RECORD_HEAD_BYTES: usize = 10;

/// Lowers the lifetime of every authority record in a negative answer.
///
/// Only an answer that carries its zone's `SOA` as authority is negative
/// (RFC 2308), and clients take the lifetime from that record. The rest of the
/// packet keeps its exact bytes, and a lifetime is never raised. A signature
/// stays valid, since it covers the original lifetime and not the remaining
/// one. A packet that cannot be walked to the end of its authority section is
/// returned unchanged.
pub(crate) fn shorten_negative_answer(mut packet: Vec<u8>) -> Vec<u8> {
    let Some(lifetimes) = negative_lifetimes(&packet) else {
        return packet;
    };
    for offset in lifetimes {
        if let Some(bytes) = packet.get_mut(offset..offset + 4) {
            let current = bytes
                .iter()
                .fold(0, |sum, byte| sum << 8 | u32::from(*byte));
            bytes.copy_from_slice(&current.min(NEGATIVE_ANSWER_SECONDS).to_be_bytes());
        }
    }
    packet
}

/// Where each authority record keeps its lifetime, if one of them is a `SOA`.
fn negative_lifetimes(packet: &[u8]) -> Option<Vec<usize>> {
    let questions = short(packet, 4)?;
    let answers = short(packet, 6)?;
    let authorities = short(packet, 8)?;
    let mut offset = HEADER_BYTES;
    for _ in 0..questions {
        offset = after_name(packet, offset)?.checked_add(QUESTION_TAIL_BYTES)?;
    }
    for _ in 0..answers {
        offset = after_record(packet, after_name(packet, offset)?)?;
    }
    let mut lifetimes = Vec::new();
    let mut negative = false;
    for _ in 0..authorities {
        let head = after_name(packet, offset)?;
        negative |= short(packet, head)? == u16::from(RecordType::SOA);
        lifetimes.push(head + 4);
        offset = after_record(packet, head)?;
    }
    negative.then_some(lifetimes)
}

fn after_record(packet: &[u8], head: usize) -> Option<usize> {
    let length = usize::from(short(packet, head + 8)?);
    let end = head.checked_add(RECORD_HEAD_BYTES + length)?;
    (end <= packet.len()).then_some(end)
}

/// Steps over one name, which ends at its root label or at a pointer.
fn after_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        match *packet.get(offset)? {
            0 => return Some(offset + 1),
            length @ 1..=63 => offset += usize::from(length) + 1,
            192.. => return Some(offset + 2),
            _ => return None,
        }
    }
}

fn short(packet: &[u8], offset: usize) -> Option<u16> {
    let bytes = packet.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::{A, NS, SOA};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    use super::{NEGATIVE_ANSWER_SECONDS, shorten_negative_answer};

    type Checked = Result<(), Box<dyn std::error::Error>>;

    fn unanswered(lifetime: u32) -> Result<Message, Box<dyn std::error::Error>> {
        let name = Name::from_ascii("next.wireworks.internal.")?;
        let mut message = Message::error_msg(7, OpCode::Query, ResponseCode::NXDomain);
        message.add_query(Query::query(name, RecordType::A));
        message.add_authority(Record::from_rdata(
            Name::root(),
            lifetime,
            RData::SOA(SOA::new(
                Name::from_ascii("a.root-servers.net.")?,
                Name::from_ascii("nstld.verisign-grs.com.")?,
                2_026_122_800,
                1800,
                900,
                604_800,
                86_400,
            )),
        ));
        Ok(message)
    }

    #[test]
    fn a_missing_name_is_forgotten_within_seconds() -> Checked {
        let original = unanswered(86_400)?;
        let shortened = Message::from_vec(&shorten_negative_answer(original.to_vec()?))?;
        assert_eq!(shortened.authorities[0].ttl, NEGATIVE_ANSWER_SECONDS);
        assert_eq!(shortened.authorities[0].data, original.authorities[0].data);
        assert_eq!(shortened.response_code, ResponseCode::NXDomain);
        assert_eq!(shortened.queries, original.queries);
        Ok(())
    }

    #[test]
    fn a_shorter_lifetime_is_never_raised() -> Checked {
        let packet = unanswered(2)?.to_vec()?;
        assert_eq!(shorten_negative_answer(packet.clone()), packet);
        Ok(())
    }

    #[test]
    fn a_found_name_keeps_its_exact_answer() -> Checked {
        let name = Name::from_ascii("example.com.")?;
        let mut message = Message::response(7, OpCode::Query);
        message.add_query(Query::query(name.clone(), RecordType::A));
        message.add_answer(Record::from_rdata(
            name.clone(),
            3600,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
        ));
        message.add_authority(Record::from_rdata(
            name,
            3600,
            RData::NS(NS(Name::from_ascii("ns.example.com.")?)),
        ));
        let packet = message.to_vec()?;
        assert_eq!(shorten_negative_answer(packet.clone()), packet);
        Ok(())
    }

    #[test]
    fn a_cut_off_packet_is_passed_on_unchanged() -> Checked {
        let packet = unanswered(86_400)?.to_vec()?;
        for length in 0..packet.len() {
            let cut = packet[..length].to_vec();
            assert_eq!(shorten_negative_answer(cut.clone()), cut);
        }
        Ok(())
    }
}
