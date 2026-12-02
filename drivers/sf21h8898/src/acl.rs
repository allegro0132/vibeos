//! DPNS ingress TCAM. Mode 4 includes both Ethernet addresses and eight
//! programmable two-byte slices from the original wire header.
use crate::hnat::{update, wait, write};
const ANY: [u8; 36] = [255; 36];
pub struct Guard {
    key: [u8; 36],
    mask: [u8; 36],
}
impl Guard {
    pub fn new(port: u8) -> Self {
        let mut g = Self {
            key: [0; 36],
            mask: ANY,
        };
        g.field(138, 5, port as u64);
        g
    }
    fn field(&mut self, bit: usize, width: usize, value: u64) {
        for i in 0..width {
            let n = bit + i;
            self.mask[n / 8] &= !(1 << (n % 8));
            self.key[n / 8] |= (((value >> i) & 1) as u8) << (n % 8);
        }
    }
    pub fn source(&mut self, mac: [u8; 6]) {
        self.field(
            42,
            48,
            mac.into_iter().fold(0, |v, b| v << 8 | u64::from(b)),
        );
    }
    #[cfg(feature = "local-offload")]
    pub fn drop_wan_ipv4(index: usize) -> Result<(), &'static str> {
        let mut bare = Self::new(4);
        bare.bytes(0, &[8, 0]);
        bare.key[0] = 1;
        bare.install(index)
    }
    #[cfg(feature = "local-offload")]
    pub fn isolate_local_sockets(active: bool) -> Result<(), &'static str> {
        // The NAT table keys on the TCP tuple, not the ingress port. When a
        // local socket is installed, send physical LAN input through its
        // source-address check. Restore native LAN acceleration after teardown.
        if !active {
            return Self::drop_wan_ipv4(1);
        }
        let mut lan = Self::new(5);
        lan.key[0] = 2;
        lan.install(1)
    }
    pub fn bytes(&mut self, index: usize, bytes: &[u8]) {
        // Extracted halfwords are little-endian in the TCAM key.
        for (i, byte) in bytes.iter().enumerate() {
            let slot = 20 + ((index + i) ^ 1);
            self.key[slot] = *byte;
            self.mask[slot] = 0;
        }
    }
    // Admit one power-of-two range in the IPv4 total-length extractor.
    // Values above this conservative bound go through software PMTU handling.
    pub fn max_ipv4_length(&mut self, mtu: u16) {
        self.bytes(4, &[0, 0]);
        let ignored = (1u16 << (mtu + 1).ilog2()) - 1;
        for (i, byte) in ignored.to_be_bytes().into_iter().enumerate() {
            self.mask[20 + ((4 + i) ^ 1)] = byte;
        }
    }
    pub fn ignore_psh(&mut self, flags_word: usize) {
        self.mask[20 + ((flags_word + 1) ^ 1)] |= 8;
    }
    pub fn transport(&mut self, udp: bool) {
        self.field(38, 2, 0);
        self.field(40, 2, u64::from(udp));
    }
    pub fn trap_ttl(port: u8, index: usize, at: usize) -> Result<(), &'static str> {
        let mut rule = Self::new(port);
        rule.key[0] = 2;
        rule.bytes(at, &[0]);
        rule.mask[20 + (at ^ 1)] = 1;
        rule.install(index)
    }
    pub fn install(&self, index: usize) -> Result<(), &'static str> {
        let row = index / 2;
        for (i, (key, mask)) in self
            .key
            .chunks_exact(9)
            .zip(self.mask.chunks_exact(9))
            .enumerate()
        {
            let bank = 27 + 4 * (index % 2) + i;
            for (address, data) in [(row * 2, key), (row * 2 + 1, mask)] {
                write(0x190040, u32::from_le_bytes(data[..4].try_into().unwrap()));
                write(0x190044, u32::from_le_bytes(data[4..8].try_into().unwrap()));
                write(0x190048, u32::from(data[8]));
                command(bank, address)?;
            }
        }
        write(0x190040, 8);
        command(35, row)
    }
}
// IPv6 mode 7 spans all eight slices of one row. Preserve the L2 tuple
// and match the entire IP pair before permitting a host-route lookup.
pub struct V6Guard {
    key: [u8; 72],
    mask: [u8; 72],
}
impl V6Guard {
    fn any() -> Self {
        Self {
            key: [0; 72],
            mask: [255; 72],
        }
    }
    fn field(&mut self, bit: usize, width: usize, value: u128) {
        for i in 0..width {
            let n = bit + i;
            self.mask[n / 8] &= !(1 << (n % 8));
            self.key[n / 8] |= (((value >> i) & 1) as u8) << (n % 8);
        }
    }
    pub fn ethernet(port: u8, src: [u8; 6], dst: [u8; 6]) -> Self {
        let mut g = Self::any();
        for (at, mac) in [(31, src), (79, dst)] {
            g.field(
                at,
                48,
                mac.into_iter().fold(0, |v, b| (v << 8) | u128::from(b)),
            );
        }
        g.field(127, 5, u128::from(port));
        g.field(448, 16, 0x86dd);
        g
    }
    pub(super) fn addresses(&mut self, src: [u8; 16], dst: [u8; 16]) {
        self.field(137, 128, u128::from_be_bytes(src));
        self.field(265, 128, u128::from_be_bytes(dst));
    }
    pub fn route(&mut self, src: [u8; 16], dst: [u8; 16], next: u8, hop: u8, length: (u16, u32)) {
        self.addresses(src, dst);
        self.field(
            480 + length.1 as usize,
            16 - length.1 as usize,
            u128::from(length.0 >> length.1),
        );
        self.field(512, 16, (u128::from(next) << 8) | u128::from(hop));
    }
    pub fn ports(&mut self, sport: u16, dport: u16) {
        self.field(393, 16, u128::from(sport));
        self.field(409, 16, u128::from(dport));
    }
    pub fn tcp_data(&mut self) {
        // Third auxiliary word after EtherType: TCP offset/flags at byte 66.
        self.field(496, 3, 0);
        self.field(500, 12, 0x501);
    }
    pub fn install(&self, row: usize) -> Result<(), &'static str> {
        write_row(27, row, &self.key, &self.mask)?;
        write(0x190040, 13);
        command(35, row)
    }
}
pub fn write_row(first: usize, row: usize, key: &[u8], mask: &[u8]) -> Result<(), &'static str> {
    for (i, (key, mask)) in key.chunks_exact(9).zip(mask.chunks_exact(9)).enumerate() {
        for (address, data) in [(row * 2, key), (row * 2 + 1, mask)] {
            write(0x190040, u32::from_le_bytes(data[..4].try_into().unwrap()));
            write(0x190044, u32::from_le_bytes(data[4..8].try_into().unwrap()));
            write(0x190048, u32::from(data[8]));
            command(first + i, address)?;
        }
    }
    Ok(())
}
pub fn mode(bank: usize, row: usize, mode: u32) -> Result<(), &'static str> {
    write(0x190040, mode);
    command(bank, row)
}
fn command(bank: usize, address: usize) -> Result<(), &'static str> {
    write(0x19003c, (1 << 24) | ((bank as u32) << 16) | address as u32);
    wait(0x19003c, 1 << 31)
}
pub fn reset() -> Result<(), &'static str> {
    write(0x190004, 8);
    wait(0x190004, 8)?;
    update(0x2c000, 3 << 25, 1 << 16);
    Ok(())
}
/// Mode 7 supplies the parsed IPv4 source address, freeing a wire extractor
/// for IPv6 TCP flags. A miss in either family always goes to the CPU.
pub fn native(
    ports: u8,
    prefixes: [[u8; 3]; 2],
    router: [[u8; 6]; 2],
    mtu: u16,
) -> Result<(), &'static str> {
    reset()?;
    update(0x190008, 7 << 9, 3 << 9);
    extractors([12, 14, 18, 66, 20, 22, 46, 16]);
    let mut trap = V6Guard::any();
    trap.key[0] = 2;
    // Both IP families select the same mode-7 TCAM table ID.
    trap.install(15)?;
    let mut ttl = V6Guard::any();
    ttl.key[0] = 2;
    ttl.field(448, 16, 0x0800);
    ttl.field(537, 7, 0); // TTL zero or one
    ttl.install(0)?;
    if ports.count_ones() == 1 {
        ipv4_pair(1, ports.trailing_zeros() as u8, prefixes[0], None, mtu)?;
        ipv4_pair(3, 4, prefixes[1], None, mtu)?;
    } else {
        ipv4_pair(13, 4, prefixes[1], Some((None, router[1])), mtu)?;
    }
    update(
        0x2c000,
        (0x3f << 19) | (3 << 25) | (1 << 16),
        (7 << 19) | (7 << 22) | (3 << 25),
    );
    write(0x2c004, (1 << 4) | u32::from(ports));
    Ok(())
}
pub(super) fn ipv4_pair(
    first: usize,
    port: u8,
    prefix: [u8; 3],
    macs: Option<(Option<([u8; 6], u8)>, [u8; 6])>,
    mtu: u16,
) -> Result<(), &'static str> {
    for (i, proto) in [17u8, 6].into_iter().enumerate() {
        let mut rule = V6Guard::any();
        rule.field(127, 5, port.into());
        if let Some((source, dest)) = macs {
            if let Some((_, host)) = source {
                rule.field(137, 8, u128::from(host));
            }
            for (at, mac) in [(31, source.map(|s| s.0)), (79, Some(dest))] {
                if let Some(mac) = mac {
                    rule.field(
                        at,
                        48,
                        mac.into_iter().fold(0u128, |v, b| (v << 8) | u128::from(b)),
                    );
                }
            }
        }
        if mtu < 1500 {
            let bits = (mtu + 1).ilog2() as usize;
            rule.field(560 + bits, 16 - bits, 0);
        }
        let [a, b, c] = prefix;
        rule.field(145, 24, u32::from_be_bytes([0, a, b, c]).into());
        rule.field(448, 16, 0x0800);
        rule.field(472, 8, 0x45);
        rule.field(512, 14, 0); // unfragmented, DF may be set
        rule.field(527, 1, 0);
        rule.field(528, 8, proto.into());
        if proto == 6 {
            rule.field(544, 3, 0);
            rule.field(548, 12, 0x501);
        }
        rule.install(first + i)?;
    }
    Ok(())
}
pub fn start(ppp: bool) -> Result<(), &'static str> {
    reset()?;
    update(0x190008, 7 << 9, 3 << 9);
    // The parser numbers bits from the MSB of the first 128 wire bytes.
    // Its two-byte extractor selects the high bit of the wire halfword.
    let offsets = if ppp {
        [12, 14, 16, 18, 20, 22, 46, 54]
    } else {
        [12, 14, 16, 28, 20, 22, 46, 26]
    };
    extractors(offsets);
    let mut trap = Guard {
        key: [0; 36],
        mask: ANY,
    };
    trap.key[0] = 2;
    trap.install(31)?;
    update(
        0x2c000,
        (0x3f << 19) | (3 << 25) | (1 << 16),
        (4 << 19) | (1 << 25),
    );
    write(0x2c004, (1 << 4) | (1 << 5));
    Ok(())
}

// Mode 7 retains the parsed station IP and both MACs while the wire
// extractors distinguish a native frame from an 802.1Q or PPPoE frame.
pub(crate) fn encapsulated(ports: u8, offsets: [u32; 8]) -> Result<(), &'static str> {
    reset()?;
    update(0x190008, 7 << 9, 3 << 9);
    extractors(offsets);
    let mut miss = V6Guard::any();
    miss.key[0] = 2;
    miss.install(15)?;
    update(
        0x2c000,
        (0x3f << 19) | (3 << 25) | (1 << 16),
        (7 << 19) | (7 << 22) | (3 << 25),
    );
    write(0x2c004, (1 << 4) | u32::from(ports));
    Ok(())
}

impl V6Guard {
    pub(crate) fn ingress(port: u8, dest: [u8; 6], source: Option<[u8; 6]>) -> Self {
        let mut rule = Self::any();
        rule.field(127, 5, port.into());
        for (bit, mac) in [(79, Some(dest)), (31, source)] {
            if let Some(mac) = mac {
                rule.field(
                    bit,
                    48,
                    mac.into_iter().fold(0, |n, b| (n << 8) | u128::from(b)),
                );
            }
        }
        rule
    }
    pub(crate) fn match_bits(&mut self, bit: usize, width: usize, value: u32) {
        self.field(bit, width, value.into());
    }
    pub(crate) fn slice(&mut self, index: usize, value: u16, mask: u16) {
        for bit in 0..16 {
            if mask & (1 << bit) != 0 {
                self.field(448 + index * 16 + bit, 1, ((value >> bit) & 1).into());
            }
        }
    }
}

fn extractors(offsets: [u32; 8]) {
    for (i, words) in offsets.chunks(3).enumerate() {
        let mut reg = if i == 0 { 1 << 31 } else { 0 };
        for (n, offset) in words.iter().enumerate() {
            reg |= (1023 - 8 * offset) << (10 * n);
        }
        write(0x80044 + 4 * i, reg);
    }
}
