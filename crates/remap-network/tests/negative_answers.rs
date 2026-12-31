// SPDX-License-Identifier: GPL-3.0-or-later
//! Over real UDP sockets, Remap passes on "no such name" with a lifetime of
//! seconds, and answers as soon as the mapping exists (ADR-0047). What a
//! system's own cache does with that lifetime is not covered here.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use remap_core::{Mapping, MappingTarget, NamePattern, RegistrySnapshot};
use remap_network::{DnsRuntime, DnsRuntimeConfig, SnapshotStore};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::timeout;

const ONE_DAY: u32 = 86_400;

/// Answers one query the way the root servers answer for `.internal`.
async fn deny_once(socket: UdpSocket) -> Result<(), String> {
    let mut buffer = vec![0_u8; 4096];
    let (size, peer) = socket
        .recv_from(&mut buffer)
        .await
        .map_err(|error| error.to_string())?;
    let request = Message::from_vec(&buffer[..size]).map_err(|error| error.to_string())?;
    let mut response = Message::error_msg(request.id, request.op_code, ResponseCode::NXDomain);
    response.add_queries(request.queries.iter().cloned());
    let authority = SOA::new(Name::root(), Name::root(), 1, 1800, 900, 604_800, ONE_DAY);
    response.add_authority(Record::from_rdata(
        Name::root(),
        ONE_DAY,
        RData::SOA(authority),
    ));
    let encoded = response.to_vec().map_err(|error| error.to_string())?;
    socket
        .send_to(&encoded, peer)
        .await
        .map_err(|error| error.to_string())?;
    Ok(())
}

async fn ask(server: SocketAddr, name: &str) -> Result<Message, Box<dyn Error>> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut request = Message::query();
    request.add_query(Query::query(Name::from_ascii(name)?, RecordType::A));
    socket.send_to(&request.to_vec()?, server).await?;
    let mut buffer = vec![0_u8; 4096];
    let (size, _peer) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer)).await??;
    Ok(Message::from_vec(&buffer[..size])?)
}

#[tokio::test]
async fn a_missing_name_is_passed_on_with_a_short_lifetime() -> Result<(), Box<dyn Error>> {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let config = DnsRuntimeConfig::new(
        (Ipv4Addr::LOCALHOST, 0).into(),
        vec![upstream.local_addr()?],
    );
    let denial = tokio::spawn(deny_once(upstream));
    let snapshots = SnapshotStore::empty();
    let runtime = DnsRuntime::bind(&config, snapshots.clone())?;
    let address = runtime.local_addr();
    let (shutdown, receiver) = watch::channel(false);
    let serving = tokio::spawn(runtime.serve(receiver));

    let early = ask(address, "next.wireworks.internal.").await?;
    denial.await??;
    assert_eq!(early.response_code, ResponseCode::NXDomain);
    assert_eq!(early.authorities.len(), 1);
    assert_eq!(early.authorities[0].ttl, 5);

    let mapping = Mapping::new(
        NamePattern::parse("next.wireworks.internal")?,
        MappingTarget::DnsAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    assert!(snapshots.publish(RegistrySnapshot::new(1, vec![mapping])?));
    let mapped = ask(address, "next.wireworks.internal.").await?;
    assert_eq!(mapped.response_code, ResponseCode::NoError);
    assert_eq!(mapped.answers.len(), 1);

    shutdown.send(true)?;
    timeout(Duration::from_secs(5), serving).await???;
    Ok(())
}
