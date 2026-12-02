use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_IPV6: u8 = 0x04;

async fn handshake(
    upstream: SocketAddr,
    credentials: Option<(&str, &str)>,
) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(upstream).await?;
    let method = if credentials.is_some() {
        AUTH_USERPASS
    } else {
        AUTH_NONE
    };
    stream.write_all(&[SOCKS_VERSION, 0x01, method]).await?;

    let mut chosen = [0u8; 2];
    stream.read_exact(&mut chosen).await?;
    if chosen != [SOCKS_VERSION, method] {
        return Err(io::Error::other(
            "SOCKS5 upstream rejected authentication method",
        ));
    }

    if let Some((username, password)) = credentials {
        let user_bytes = username.as_bytes();
        let pass_bytes = password.as_bytes();
        let mut auth = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
        auth.push(0x01);
        auth.push(user_bytes.len() as u8);
        auth.extend_from_slice(user_bytes);
        auth.push(pass_bytes.len() as u8);
        auth.extend_from_slice(pass_bytes);
        stream.write_all(&auth).await?;

        let mut auth_reply = [0u8; 2];
        stream.read_exact(&mut auth_reply).await?;
        if auth_reply != [0x01, 0x00] {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "SOCKS5 upstream rejected credentials",
            ));
        }
    }
    Ok(stream)
}

fn write_addr(buf: &mut Vec<u8>, addr: SocketAddr) {
    match addr {
        SocketAddr::V4(v4) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

async fn read_reply_addr(stream: &mut TcpStream, require_numeric: bool) -> io::Result<SocketAddr> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS_VERSION || header[1] != 0x00 {
        return Err(io::Error::other(format!(
            "SOCKS5 request failed with reply code {}",
            header[1]
        )));
    }
    let ip = match header[3] {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        0x03 if !require_numeric => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut domain).await?;
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        _ => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "SOCKS5 UDP relay must return an IP address",
            ));
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port)))
}

pub async fn connect(
    upstream: SocketAddr,
    credentials: Option<(&str, &str)>,
    target: SocketAddr,
) -> io::Result<TcpStream> {
    let mut stream = handshake(upstream, credentials).await?;
    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[SOCKS_VERSION, CMD_CONNECT, 0x00]);
    write_addr(&mut req, target);
    stream.write_all(&req).await?;
    let _ = read_reply_addr(&mut stream, false).await?;
    Ok(stream)
}

pub async fn udp_associate(
    upstream: SocketAddr,
    credentials: Option<(&str, &str)>,
) -> io::Result<(TcpStream, SocketAddr)> {
    let mut stream = handshake(upstream, credentials).await?;
    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[SOCKS_VERSION, CMD_UDP_ASSOCIATE, 0x00]);
    let zero_addr = if upstream.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    write_addr(&mut req, zero_addr);
    stream.write_all(&req).await?;
    let relay = read_reply_addr(&mut stream, true).await?;
    Ok((stream, relay))
}

pub fn encode_udp_datagram(dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(22 + payload.len());
    buf.extend_from_slice(&[0x00, 0x00, 0x00]);
    write_addr(&mut buf, dst);
    buf.extend_from_slice(payload);
    buf
}

pub fn decode_udp_datagram(packet: &[u8]) -> io::Result<(SocketAddr, &[u8])> {
    if packet.len() < 4 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "truncated SOCKS5 UDP header",
        ));
    }
    if packet[2] != 0x00 {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "fragmented SOCKS5 UDP datagrams are not supported",
        ));
    }
    match packet[3] {
        ATYP_IPV4 => {
            if packet.len() < 10 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "truncated SOCKS5 IPv4 UDP packet",
                ));
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Ok((SocketAddr::new(IpAddr::V4(ip), port), &packet[10..]))
        }
        ATYP_IPV6 => {
            if packet.len() < 22 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "truncated SOCKS5 IPv6 UDP packet",
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            Ok((SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port), &packet[22..]))
        }
        _ => Err(io::Error::new(
            ErrorKind::InvalidData,
            "unsupported SOCKS5 UDP address type",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_datagram_round_trips_ipv4_and_ipv6() {
        for addr in ["192.0.2.53:53", "[2001:db8::53]:5353"] {
            let dst: SocketAddr = addr.parse().unwrap();
            let payload = b"hello-netd-udp";
            let encoded = encode_udp_datagram(dst, payload);
            let (decoded_dst, decoded_payload) = decode_udp_datagram(&encoded).unwrap();
            assert_eq!(decoded_dst, dst);
            assert_eq!(decoded_payload, payload);
        }
        let mut fragmented = encode_udp_datagram("192.0.2.1:80".parse().unwrap(), b"x");
        fragmented[2] = 1;
        assert_eq!(
            decode_udp_datagram(&fragmented).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
    }
}
