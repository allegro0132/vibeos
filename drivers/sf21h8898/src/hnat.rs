//! SF21H8898 DPNS internal NAPT RAM, hash RAM and five-tuple lookup port.
extern crate alloc;
use alloc::vec::Vec;
use core::{arch::asm, ptr};
mod encapsulation;
mod ipv6;
mod segments;
pub use segments::{SegmentEngine, SegmentPeer};
const BASE: usize = 0x11000000;
const NAT: usize = 0x188000;
pub(crate) fn read(reg: usize) -> u32 {
    unsafe { ptr::read_volatile((BASE + reg) as *const u32) }
}
pub(crate) fn write(reg: usize, value: u32) {
    unsafe {
        ptr::write_volatile((BASE + reg) as *mut u32, value);
        asm!("fence iorw, iorw");
    }
}
pub(crate) fn update(reg: usize, mask: u32, value: u32) {
    write(reg, (read(reg) & !mask) | value)
}
pub(crate) fn wait(reg: usize, bits: u32) -> Result<(), &'static str> {
    for _ in 0..100_000 {
        if read(reg) & bits == 0 {
            return Ok(());
        }
    }
    Err("DPNS timeout")
}
fn table(bank: u32, index: u16, words: &[u32]) -> Result<u32, &'static str> {
    wait(NAT + 0x3c, 1 << 31)?;
    for (i, &word) in words.iter().enumerate() {
        write(NAT + 0x40 + 4 * i, word)
    }
    write(
        NAT + 0x3c,
        (u32::from(!words.is_empty()) << 24) | (bank << 16) | u32::from(index),
    );
    wait(NAT + 0x3c, 1 << 31)?;
    Ok(read(NAT + 0x80))
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    pub inside: u32,
    pub remote: u32,
    pub outside: u32,
    pub sport: u16,
    pub dport: u16,
    pub mapped: u16,
    pub udp: bool,
}
impl Flow {
    fn key(self, reverse: bool) -> (u32, u16, u32, u16) {
        if reverse {
            (self.remote, self.dport, self.outside, self.mapped)
        } else {
            (self.inside, self.sport, self.remote, self.dport)
        }
    }
    fn hash_input(self, reverse: bool) -> [u8; 37] {
        let (src, sp, dst, dp) = self.key(reverse);
        let mut key = [0u8; 37];
        key[0] = self.udp as u8;
        key[1..3].copy_from_slice(&sp.to_be_bytes());
        key[15..19].copy_from_slice(&src.to_be_bytes());
        key[19..21].copy_from_slice(&dp.to_be_bytes());
        key[33..37].copy_from_slice(&dst.to_be_bytes());
        key
    }
    fn hash(self, reverse: bool) -> u16 {
        hash_key(self.hash_input(reverse))
    }
    fn entry(self, inside_port: u8) -> [u32; 6] {
        [
            self.remote,
            u32::from(self.dport) | (self.inside << 16),
            (self.inside >> 16) | (u32::from(self.sport) << 16),
            (u32::from(self.mapped) << 4) | ((self.udp as u32) << 20) | (1 << 21),
            0,
            (4 << 15) | (u32::from(inside_port) << 20),
        ]
    }
    fn lookup(self, reverse: bool) -> Result<Option<u32>, &'static str> {
        let (s, sp, d, dp) = self.key(reverse);
        let key = [
            d,
            0,
            0,
            0,
            s,
            0,
            0,
            0,
            (u32::from(sp) << 16) | u32::from(dp),
            0,
            (self.udp as u32) | ((reverse as u32) << 3),
        ];
        for (i, word) in key.into_iter().enumerate() {
            write(NAT + 0x400 + 4 * i, word)
        }
        write(NAT + 0x38, 1);
        wait(NAT + 0x38, 1)?;
        Ok((read(NAT + 0x81c) & (1 << 16) != 0).then(|| (read(NAT + 0x818) >> 5) & 0xffff))
    }
}

fn hash_key(key: [u8; 37]) -> u16 {
    crc16(key, 0x1021) & 0xfff
}
fn crc16<const N: usize>(key: [u8; N], polynomial: u16) -> u16 {
    let mut crc = 0u16;
    for byte in key {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ polynomial
            } else {
                crc << 1
            }
        }
    }
    crc
}

#[derive(Clone, Copy)]
struct HashPosition {
    bank: u32,
    index: u16,
}
impl HashPosition {
    fn free(flow: Flow, reverse: bool) -> Result<Option<Self>, &'static str> {
        let key = flow.hash_input(reverse);
        // Hardware subtable sizes and CRC selectors in SE_NAT_CONFIG0/1.
        let banks = [
            (0, 0x0000, 0xfff, 0x1021),
            (0, 0x1000, 0x7ff, 0x8005),
            (0, 0x1800, 0x7ff, 0xa097),
            (1, 0x0000, 0x3ff, 0x8bb7),
            (1, 0x0400, 0x3ff, 0xc867),
            (1, 0x0800, 0x3ff, 0x3d65),
            (1, 0x0c00, 0x1ff, 0x0589),
            (1, 0x0e00, 0x1ff, 0x509d),
        ];
        for (offset, base, mask, polynomial) in banks {
            let bank = if reverse { 0 } else { 2 } + offset;
            let index = base | (crc16(key, polynomial) & mask);
            if table(bank, index, &[])? == 0 {
                return Ok(Some(Self { bank, index }));
            }
        }
        Ok(None)
    }
    fn set(self, row: u16) -> Result<(), &'static str> {
        table(self.bank, self.index, &[u32::from(row)]).map(|_| ())
    }
}

// Exercise both lookup directions while traffic is still trapped to the CPU.
// Slot zero has special empty-hash semantics on this part. Use slot one.
pub fn probe() -> Result<(), &'static str> {
    update(NAT + 4, 7, 1 | 1 << 6 | 0xffff_0000);
    update(NAT + 8, 0x87ff_ffff, 0x01000000 | 0xfac688);
    write(NAT + 0x24, 0x7ff);
    wait(NAT + 0x24, 0x7ff)?;
    let f = Flow {
        inside: 0xc0000201,
        remote: 0xc6336401,
        outside: 0xcb007101,
        sport: 21001,
        dport: 31001,
        mapped: 41001,
        udp: true,
    };
    let result = (|| {
        table(8, 0, &[f.outside])?;
        table(4, 1, &f.entry(5))?;
        table(2, f.hash(false), &[1])?;
        table(0, f.hash(true), &[1])?;
        if f.lookup(false)? != Some(2) {
            return Err("SNAT lookup");
        }
        if f.lookup(true)? != Some(2) {
            return Err("DNAT lookup");
        }
        if (Flow {
            dport: f.dport + 1,
            ..f
        })
        .lookup(false)?
        .is_some()
        {
            return Err("five-tuple alias");
        }
        ipv6::probe()
    })();
    write(NAT + 0x24, 0x7ff);
    wait(NAT + 0x24, 0x7ff)?;
    result
}

fn se_table(id: u32, index: u16, data: &[u32]) -> Result<u32, &'static str> {
    wait(0x18003c, 1 << 31)?;
    for (i, &word) in data.iter().enumerate() {
        write(0x180040 + 4 * i, word)
    }
    write(
        0x18003c,
        ((!data.is_empty() as u32) << 24) | (id << 16) | u32::from(index),
    );
    wait(0x18003c, 1 << 31)?;
    Ok(read(0x180080))
}
fn mac_num(mac: [u8; 6]) -> u64 {
    mac.into_iter().fold(0, |v, b| (v << 8) | u64::from(b))
}
fn mac_entry(index: u16, mac: [u8; 6], port: u8, term: bool, vid: u16) -> Result<(), &'static str> {
    let addr = mac_num(mac);
    let mut entry = [0u32; 5];
    entry[0] = ((if term { 2 } else { 1 }) << 22) | (2 << 24) | ((term as u32) << 26);
    entry[1] = 1 << (9 + port);
    entry[2] = (addr << 4) as u32;
    entry[3] = (addr >> 28) as u32 | (u32::from(vid) << 20);
    entry[4] = 2;
    se_table(7, index, &entry)?;
    {
        // Equal MACs on different VIDs share a hash and occupy different layers.
        let mut base = 0;
        let mut hash = None;
        for (layer, width) in [10, 9, 9, 8, 8, 7, 7, 7, 6, 6].into_iter().enumerate() {
            if layer == 3 {
                base = 0;
            }
            let bank = if layer < 3 { 5 } else { 6 };
            let poly = if layer % 2 == 0 { 0x1021 } else { 0x8005 };
            let offset = base + (crc16(mac, poly) & ((1 << width) - 1));
            let prior = se_table(bank, offset, &[])?;
            if prior == 0 || prior == u32::from(index) {
                hash = Some((bank, offset));
                break;
            }
            base += 1 << width;
        }
        let (bank, offset) = hash.ok_or("MAC hash occupied")?;
        se_table(bank, offset, &[u32::from(index)])?;
        write(0x198100, addr as u32);
        write(0x198104, (addr >> 32) as u32 | (u32::from(vid) << 16));
        write(0x198108, 0);
        write(0x180030, 1);
        wait(0x180030, 1)?;
        let r = read(0x198184);
        if r & (1 << 22) == 0 || ((r >> 9) & 0x7ff) != index as u32 {
            return Err("termination MAC lookup");
        }
    }
    Ok(())
}

// Bank 0 has 4096 physical rows. Hash payload zero denotes an empty bucket.
pub const IPV6_ROW: u16 = 4095;
pub const IPV6_SLOTS: usize = 4;
pub const CAPACITY: usize = 2 * (IPV6_ROW as usize - IPV6_SLOTS);

fn ipv4_location(slot: usize) -> (u32, u16, usize) {
    let row = (slot / 2 + 1) as u16;
    (4 + (slot % 2) as u32, row, 2 * usize::from(row) + slot % 2)
}
const METER_COUNT: usize = 512;

#[derive(Clone, Copy, Default)]
pub struct Meter {
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
}
impl Meter {
    fn collect(&mut self, slot: usize) {
        for direction in 0..2 {
            // Reading the packet counter latches its byte count and clears the row.
            let packets = read(0x381000 + 4 * (2 * slot + direction));
            if packets == 0 {
                continue;
            }
            let low = read(0x38301c);
            let high = read(0x383020);
            self.packets[direction] += u64::from(packets);
            self.bytes[direction] += (u64::from(high) << 32) | u64::from(low);
        }
    }
}
struct Binding {
    inside_mac: [u8; 6],
    metered: bool,
    meter: Meter,
    hashes: [HashPosition; 2],
    flow: Flow,
    expires: u64,
    inside_port: u8,
}
pub struct Engine {
    host_terminated: bool,
    host_v6_until: [u64; IPV6_SLOTS],
    pub host_station: [u8;6],
    pub host_rx: [u64;2],
    host_hint: [u16;512],
    strict_family: u8,
    switch_at: u64,
    demand: (u64,u8),
    host_peer: [u8;6],
    strict_until: u64,
    v6_lan: [Option<([u8;6],u8)>; IPV6_SLOTS],
    pub direct_packets: [[u64;2];2],
    pub trace_retire: bool,
    retired: [Option<(Flow,u64,u64,usize)>;64],
    retire_cursor: usize,
    // FIN, RST, SYN, expiry, unknown, already in DMA, max delay (ms).
    pub rejected_v4: [u64;7],
    pub host_rejected: u64,
    pub v6_hits: u64,
    pub v4_hits: u64,
    pub v6_probe: Option<(u64,u64)>,
    pub v6_fault: bool,
    entries: Vec<Option<Binding>>,
    next_sample: u64,
    next_binding_expiry: u64,
    pub lan_port: u8,
    lan_mask: u8,
    tags: [u16; 6],
    lan_intfs: [u8; 6],
    session: Option<u16>,
    ppp_clients: [Option<(u8, [u8; 6], u32, u16, bool)>; 7],
    station_rules: [Option<([u8; 6], u8, u32)>; 6],
    ipv6_rules: [Option<usize>; IPV6_SLOTS],
    prefix: [u8; 3],
    mtu: u16,
    v6_ready: bool,
    pub v6_meter: [Meter; IPV6_SLOTS],
    v6_pair: [Option<ipv6::Flow>; IPV6_SLOTS],
    router_macs: [[u8; 6]; 2],
    routes: [Option<(u32, u64)>; 32],
    stations: [Option<([u8; 6], u8)>; 64],
    lengths: [Option<(u16, bool)>; 7],
    #[cfg(feature = "local-offload")]
    local_isolated: bool,
    pub installed: u64,
    pub visits: u64,
}
impl Engine {
    pub fn start(
        lan: [u8; 6],
        wan: [u8; 6],
        inside: u32,
        outside: u32,
        session: Option<u16>,
        ethernet_prefixes: [[u8; 3]; 2],
    ) -> Result<Self, &'static str> {
        Self::start_on(
            lan,
            wan,
            inside,
            outside,
            session,
            ethernet_prefixes,
            5,
            1500,
        )
    }
    pub fn start_on(
        lan: [u8; 6],
        wan: [u8; 6],
        inside: u32,
        outside: u32,
        session: Option<u16>,
        ethernet_prefixes: [[u8; 3]; 2],
        lan_port: u8,
        mtu: u16,
    ) -> Result<Self, &'static str> {
        if lan_port > 5 {
            return Err("invalid LAN port");
        }
        Self::start_ports(
            lan,
            wan,
            inside,
            outside,
            session,
            ethernet_prefixes,
            1 << lan_port,
            mtu,
        )
    }
    pub fn start_ports(
        lan: [u8; 6],
        wan: [u8; 6],
        inside: u32,
        outside: u32,
        session: Option<u16>,
        ethernet_prefixes: [[u8; 3]; 2],
        lan_mask: u8,
        mtu: u16,
    ) -> Result<Self, &'static str> {
        Self::start_tagged(
            lan,
            wan,
            inside,
            outside,
            session,
            ethernet_prefixes,
            lan_mask,
            mtu,
            [0; 6],
        )
    }
    pub fn start_tagged(
        lan: [u8; 6],
        wan: [u8; 6],
        inside: u32,
        outside: u32,
        session: Option<u16>,
        ethernet_prefixes: [[u8; 3]; 2],
        lan_mask: u8,
        mtu: u16,
        tags: [u16; 6],
    ) -> Result<Self, &'static str> {
        let tagged = tags.iter().any(|&v| v != 0);
        if lan_mask == 0 || lan_mask & !0x2f != 0 || tags.iter().any(|&v| v > 4094) {
            return Err("invalid DPNS LAN membership");
        }
        let lan_port = lan_mask.trailing_zeros() as u8;
        Self::ports(lan_mask, false)?;
        write(0x383024, (1 << 8) | (1 << 4) | 1);
        crate::acl::reset()?;
        write(0x190004, 2);
        wait(0x190004, 2)?;
        update(0x190008, 7 << 3, 1 << 3);
        // Keep the two physical ports on their CPU path while installing tables.
        write(0x180004, (1 << 5) | (1 << 6) | (1 << 7) | (1 << 9));
        wait(0x180004, 0xffff_ffff)?;
        update(0x180010, 0xf, 0xc9);
        write(0x18000c, 0x48208208);
        update(0x24004, 0, (1 << 9) | (1 << 20));
        update(0xc004, (1 << 11) | (3 << 1), (2 << 1) | (1 << 5));
        update(0x180008, 1 << 19, (1 << 27) | (1 << 8));
        // Enable egress lookup, TPID and action tables for the two untagged links.
        update(
            0x180010,
            (1 << 30) | (1 << 14),
            (1 << 31) | (7 << 24) | (3 << 15) | (1 << 8),
        );
        se_table(14, 1, &[0x0fff_ffff])?;
        let members = u32::from(lan_mask) | (1 << 4) | (1 << 6);
        se_table(13, 0, &[0x00fffff1, members << 19, 0])?;
        // The isolation RAM has 64 keys, including packet-family metadata.
        // Both bitmap fields must include the native pair and the CPU port.
        let isolation = u64::from(members) | (u64::from(members) << 27);
        for index in 0..64 {
            se_table(17, index, &[isolation as u32, (isolation >> 32) as u32])?;
        }
        for port in (0..7u16).filter(|p| members & (1 << p) != 0) {
            se_table(10, port, &[0x8100])?;
            se_table(11, port, &[0x81008100])?;
            se_table(12, port, &[0x17, 0, u32::from(port)])?;
            let base = usize::from(port) * 0x2000;
            for queue in 0..8 {
                write(base + 0x100000 + queue * 32, 0x11f00);
                write(base + 0x100018 + queue * 32, 0x5ee);
            }
            for (offset, val) in [
                (0x101030, 0x03020100),
                (0x101034, 0x08080808),
                (0x101070, 0x06050400),
                (0x101074, 0x08080807),
                (0x101140, 24),
            ] {
                write(base + offset, val);
            }
            if read(base + 0x101144) & 16 != 0 {
                write(base + 0x101144, 0x2f)
            }
        }
        write(0x148004, 6);
        write(0x148008, 0x07fe07ff);
        write(0x14800c, 0x00280024);
        for (r, v) in [
            (0x28004, 0x06060606),
            (0x28008, 0x06060606),
            (0x2800c, 0x06060606),
            (0x28010, 0x3d3d3d3d),
        ] {
            write(r, v);
        }
        for (idx, mac) in [lan, wan].into_iter().enumerate() {
            let vid = if idx == 1 {
                tags[4]
            } else {
                tags[usize::from(lan_port)]
            };
            let value = u64::from(vid)
                | (u64::from(session.is_some()) << 61)
                | (1u64 << 63)
                | ((idx as u64) << 62)
                | (mac_num(mac) << 12);
            se_table(9, idx as u16, &[value as u32, (value >> 32) as u32, 0, 0])?;
            mac_entry(1 + idx as u16, mac, 6, true, vid)?;
        }
        let mut lan_intfs = [0u8; 6];
        let mut next_intf = 2u8;
        for p in (0..6).filter(|p| lan_mask & (1 << p) != 0) {
            if tags[p] == tags[usize::from(lan_port)] {
                continue;
            }
            if let Some(other) = (0..p).find(|&q| lan_mask & (1 << q) != 0 && tags[q] == tags[p]) {
                lan_intfs[p] = lan_intfs[other];
                continue;
            }
            // Keep station MAC rows (starting at 4) separate from router terminations.
            let intf = next_intf;
            next_intf += 1;
            lan_intfs[p] = intf;
            let value = (1u64 << 63)
                | (u64::from(session.is_some()) << 61)
                | (mac_num(lan) << 12)
                | u64::from(tags[p]);
            se_table(9, intf.into(), &[value as u32, (value >> 32) as u32, 0, 0])?;
            mac_entry(68 + u16::from(intf), lan, 6, true, tags[p])?;
        }
        if tagged {
            Self::tag_egress(lan_mask, tags)?;
        }
        if let Some(id) = session {
            if tagged || lan_mask.count_ones() > 1 {
                let (offsets, _) = Self::ppp_offsets(tags, lan_mask);
                crate::acl::encapsulated(lan_mask, offsets)?;
            } else {
                crate::acl::start(true)?;
                write(0x2c004, (1 << 4) | u32::from(lan_mask));
            }
            se_table(16, 1, &[0x21, 0x11000000 | u32::from(id)])?;
        }
        if tagged && session.is_none() {
            Self::tagged_guards(lan_mask, tags, ethernet_prefixes, [lan, wan], mtu)?;
        } else if session.is_none() {
            if lan_mask.count_ones() > 1 || mtu == 1500 {
                crate::acl::native(lan_mask, ethernet_prefixes, [lan, wan], mtu)?;
            } else {
                Self::guard_pair(true, ethernet_prefixes, lan_port, mtu)?;
            }
        }
        update(NAT + 0x18, 0xf << 8, 1 << 8); // separate DNAT and SNAT counters
        table(8, 0, &[outside])?;
        table(9, 0, &[outside])?;
        write(8, inside);
        update(0x28, 255, 0x48);
        update(
            0xbc,
            (1 << 29) | (7 << 24) | (7 << 19),
            (1 << 24) | (1 << 19) | (1 << 18),
        );
        update(0x1800c0, 0x3ffff, (1 << 17) | (u32::from(tags[4]) << 5) | 4);
        update(0, 1 << 24, 0);
        update(0x20000, 1 << 16, 1 << 19);
        update(0x1c00c, 0, (1 << 25) | (1 << 26));
        write(0x28000, 0x17666);
        Ok(Self {
            entries: Vec::new(),
            next_sample: 0,
            next_binding_expiry: u64::MAX,
            lan_port,
            lan_mask,
            tags,
            lan_intfs,
            session,
            ppp_clients: [None; 7],
            station_rules: [None; 6],
            ipv6_rules: [None; IPV6_SLOTS],
            prefix: ethernet_prefixes[0],
            mtu,
            v6_meter: [Meter::default(); IPV6_SLOTS],
            v6_ready: (!tagged || Self::same_tag_depth(tags, lan_mask))
                && session.is_none()
                && mtu == 1500,
            v6_pair: [None; IPV6_SLOTS],
            router_macs: [lan, wan],
            routes: [None; 32],
            stations: [None; 64],
            lengths: [None; 7],
            #[cfg(feature = "local-offload")]
            local_isolated: false,
            host_terminated: false,
            host_v6_until: [0; IPV6_SLOTS],
            host_station:[0;6], host_rx:[0;2], host_hint:[0;512], strict_family:0,switch_at:0,demand:(0,0), host_peer:[0;6], strict_until:0, v6_lan:[None;IPV6_SLOTS], direct_packets:[[0;2];2], trace_retire:false, retired:[None;64], retire_cursor:0, rejected_v4:[0;7], host_rejected:0,
            v6_hits: 0, v4_hits: 0, v6_probe: None, v6_fault: false,
            installed: 0,
            visits: 0,
        })
    }
    pub fn host_terminated(&self) -> bool { self.host_terminated }

    /// Host-terminated PPP. Only MAC4 and the CPU may look up rows.
    /// All reverse bindings target the CPU, never a physical LAN.
    #[cfg(any(feature = "local-offload", feature = "host-tx"))]
    pub fn enable_host_ppp(&mut self, source:u32, peer:[u8;6]) -> Result<(), &'static str> {
        if self.session.is_none() || self.tags != [0; 6] || self.installed != 0 {
            return Err("host TX requires a fresh untagged PPP session");
        }
        Self::ports(0x2f, false)?;
        // Rotate the destination MAC across resets of the table so delayed
        // DMA descriptors cannot acquire authority in a new session.
        use core::sync::atomic::{AtomicU32,Ordering};
        static EPOCH:AtomicU32=AtomicU32::new(1);
        let epoch=EPOCH.fetch_add(1,Ordering::Relaxed).to_be_bytes();
        self.host_station=[2,0x52,epoch[0],epoch[1],epoch[2],epoch[3]];
        self.host_peer = peer;
        self.host_guard(peer)?;
        se_table(1, 6, &[(1 << 19) | (2 << 17) | (1 << 15) | (6 << 10)])?;
        write(8, source); // SNAT classifier must match the WAN socket source.
        // Interface 1 inserts PPP IPv4. Reserve interface 7 for PPP IPv6.
        let value = (7u64 << 61) | (mac_num(self.router_macs[1]) << 12);
        se_table(9, 7, &[value as u32, (value >> 32) as u32, 0, 0])?;
        se_table(16, 7, &[0x57, 0x11000000 | u32::from(self.session.unwrap())])?;
        self.v6_ready = true;
        self.host_terminated = true;
        Ok(())
    }
    fn host_guard(&self, peer:[u8;6]) -> Result<(), &'static str> {
        crate::acl::encapsulated(0x2f, [12,14,16,18,20,22,24,26])?;
        // Both lengths must agree before the PPP header is stripped.
        // Unmatched sizes take the ordinary software decapsulation path.
        for family in 0..2 {
            let min=40+20*family as u16;
            for (i,n) in [self.mtu.min(1492),self.mtu.min(1492)-12,1460,1440,1400,min,min+12].into_iter().enumerate() {
                if n>self.mtu {continue;}
                let mut g=crate::acl::V6Guard::ingress(4,self.router_macs[1],Some(peer));
                g.match_bits(436,12,0);
                g.match_bits(29,2,0); // parsed TCP
                for (slot,val) in [0x8864,0x1100,self.session.unwrap(),n+2,if family==0 {0x21} else {0x57}].into_iter().enumerate() {
                    g.slice(slot,val,0xffff);
                }
                if family==0 {
                    g.slice(5,0x4500,0xff00);
                    g.slice(6,n,0xffff);
                } else {
                    g.slice(5,0x6000,0xf000);
                    g.slice(7,n-40,0xffff);
                }
                g.install(1+7*family+i)?;
            }
        }
        Self::ports(0,true)?; // MAC4 only
        Ok(())
    }

    // Eight shared wire extractors. Never enable the general CPU guard
    // with a physical return row present. Other families miss to software.
    fn strict_guard(&mut self, family:u8, now:u64, until:u64) -> Result<bool,&'static str> {
        if !self.host_terminated || self.mtu < 1280 {return Ok(false);}
        if self.strict_family == family {
            self.strict_until=self.strict_until.max(until);
            return Ok(true);
        }
        if self.strict_family != 0 {
            // Bound classifier churn. Prefer a sustained burst over idle
            // rows of the other family, withdrawing them before switching.
            if now<self.switch_at {return Ok(false);}
            if now.saturating_sub(self.demand.0)>100 { self.demand=(now,0); }
            self.demand.1+=1;
            if self.demand.1<16 {return Ok(false);}
            Self::ports(0x2f,false)?;
            for i in 0..IPV6_SLOTS {
                if self.v6_lan[i].is_some() {self.remove_ipv6(i)?;}
            }
            for i in 0..self.entries.len() {
                if let Some(b)=self.entries[i].as_ref().filter(|b|b.inside_port!=6) {
                    let f=b.flow;
                    self.retire_tcp(false,f.inside,f.sport,f.remote,f.dport)?;
                }
            }
        }
        self.demand=(now,0);
        self.switch_at=now.saturating_add(750);
        Self::ports(0x2f,false)?;
        let v6=family==6;
        crate::acl::encapsulated(0x2f,[12,14,16,18,20,22,if v6{26}else{24},if v6{74}else{54}])?;
        for (i,n) in [self.mtu.min(1492),1480,1460,1440,1400,1280,576].into_iter().enumerate(){
            if n>self.mtu {continue;}
            let mut g=crate::acl::V6Guard::ingress(4,self.router_macs[1],Some(self.host_peer));
            g.match_bits(436,12,0);
            g.match_bits(29,2,0);
            for (slot,val) in [0x8864,0x1100,self.session.unwrap(),n+2,if v6{0x57}else{0x21}].into_iter().enumerate(){
                g.slice(slot,val,0xffff);
            }
            g.slice(5,if v6{0x6000}else{0x4500},if v6{0xf000}else{0xff00});
            g.slice(6,if v6{n-40}else{n},0xffff);
            g.slice(7,0x5010,0xfff7); // no options, reserved bits or control flags
            g.install(i+1)?;
        }
        Self::ports(0,true)?;
        self.strict_family=family;
        self.strict_until=until;
        Ok(true)
    }

    pub fn install_direct4(&mut self, flow:Flow, mac:[u8;6], port:u8, now:u64, until:u64)
        -> Result<bool,&'static str> {
        if port>=4 || flow.udp || flow.dport!=443 || until<=now || until-now>1000
            || !self.strict_guard(4,now,until)? {return Ok(false);}
        self.install_inner(flow,mac,port,self.host_peer,until,||true,true)
    }

    fn ports(lan_mask: u8, fast: bool) -> Result<(), &'static str> {
        for p in (0..6u16).filter(|p| (lan_mask | (1 << 4)) & (1 << p) != 0) {
            se_table(
                1,
                p,
                &[if fast {
                    (1 << 19) | (2 << 17) | (1 << 15) | (6 << 10)
                } else {
                    0xa0000
                }],
            )?;
        }
        Ok(())
    }
    pub fn clear(&mut self) -> Result<(), &'static str> {
        Self::ports(self.lan_mask, false)?;
        for index in 0..IPV6_SLOTS {
            self.remove_ipv6(index)?;
        }
        #[cfg(any(feature = "local-offload", feature = "host-tx"))]
        se_table(1, 6, &[0xa0000])?;
        write(NAT + 0x24, 0xff);
        wait(NAT + 0x24, 0xff)?;
        write(0x190004, 2);
        wait(0x190004, 2)?;
        self.routes.fill(None);
        self.entries.clear();
        Ok(())
    }
    pub fn expire(&mut self, now: u64) -> Result<(), &'static str> {
        // Remove idle reverse hashes even when no more IPv6 TX arrives.
        // Otherwise the first packet after idle would hit an expired row.
        if self.host_terminated {
            for i in 0..IPV6_SLOTS {
                if self.v6_pair[i].is_some() && now >= self.host_v6_until[i] {
                    self.collect_meters(now);
                    self.remove_ipv6(i)?;
                }
            }
        }
        for (i, route) in self.routes.iter_mut().enumerate() {
            if route.is_some_and(|(_, until)| now >= until) {
                route_write(i, 0, 0)?;
                *route = None;
            }
        }
        if self.strict_family!=0 && now>=self.strict_until
            && self.v6_lan.iter().all(Option::is_none)
            && self.entries.iter().flatten().all(|b|b.inside_port==6) {
            Self::ports(0x2f,false)?;
            self.host_guard(self.host_peer)?;
            self.strict_family=0;
        }
        if now < self.next_binding_expiry {
            return Ok(());
        }
        self.next_binding_expiry = u64::MAX;
        for (i, b) in self.entries.iter_mut().enumerate() {
            if let Some(entry) = b {
                if now < entry.expires {
                    self.next_binding_expiry = self.next_binding_expiry.min(entry.expires);
                    continue;
                }
                if self.trace_retire && entry.inside_port == 6 {
                    self.retired[self.retire_cursor] = Some((entry.flow, now, crate::ethernet::completed_rx_frontier(), 3));
                    self.retire_cursor = (self.retire_cursor + 1) % 64;
                }
                let (bank, row, _) = ipv4_location(i);
                table(bank, row, &[0; 6])?;
                for hash in entry.hashes {
                    hash.set(0)?;
                }
                *b = None;
            }
        }
        #[cfg(feature = "local-offload")]
        self.restore_native_lan()?;
        Ok(())
    }
    pub fn install(
        &mut self,
        flow: Flow,
        inside: [u8; 6],
        remote: [u8; 6],
        until: u64,
    ) -> Result<(), &'static str> {
        self.install_on(flow, inside, self.lan_port, remote, until, || true)
            .map(|_| ())
    }
    pub fn multiple_lans(&self) -> bool {
        self.lan_mask.count_ones() > 1
    }
    fn free_rule_pair(&mut self) -> Result<Option<usize>, &'static str> {
        for i in 0..6 {
            if self.ipv6_rules.contains(&Some(i)) {
                continue;
            }
            if let Some((mac, port, ip)) = self.station_rules[i] {
                if self
                    .entries
                    .iter()
                    .flatten()
                    .any(|b| b.inside_mac == mac && b.inside_port == port && b.flow.inside == ip)
                {
                    continue;
                }
                for row in [1 + 2 * i, 2 + 2 * i] {
                    crate::acl::mode(35, row, 0)?;
                }
                self.station_rules[i] = None;
            }
            return Ok(Some(i));
        }
        Ok(None)
    }
    pub fn install_on(
        &mut self,
        flow: Flow,
        inside: [u8; 6],
        inside_port: u8,
        remote: [u8; 6],
        until: u64,
        authorize: impl FnOnce() -> bool,
    ) -> Result<bool, &'static str> {
        self.install_inner(flow,inside,inside_port,remote,until,authorize,false)
    }
    fn install_inner(&mut self,flow:Flow,inside:[u8;6],inside_port:u8,remote:[u8;6],
        until:u64,authorize:impl FnOnce()->bool,direct:bool) -> Result<bool,&'static str> {
        if self.host_terminated && !direct && (inside_port != 6 || flow.udp || flow.inside != flow.outside
            || flow.sport != flow.mapped) { return Ok(false); }
        if let Some(binding) = self.entries.iter_mut().flatten().find(|b| b.flow == flow) {
            if binding.inside_port == 6 && inside_port == 6 && authorize() {
                binding.expires = until;
            }
            return Ok(false);
        }
        // An identity (host) row and a physical DNAT row must never
        // compete for the same reverse key, including ACKs with SACK.
        if self.host_terminated && self.entries.iter().flatten()
            .any(|b| b.flow.key(true)==flow.key(true)) {return Ok(false);}
        let slot = self
            .entries
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.entries.len());
        if slot >= CAPACITY {
            return Ok(false);
        }
        let (bank, index, identity) = ipv4_location(slot);
        if slot == self.entries.len() && self.entries.try_reserve(1).is_err() {
            return Ok(false);
        }
        let Some(snat) = HashPosition::free(flow, false)? else {
            return Ok(false);
        };
        let Some(dnat) = HashPosition::free(flow, true)? else {
            return Ok(false);
        };
        if inside_port != 6 && (inside_port > 5 || self.lan_mask & (1 << inside_port) == 0) {
            return Ok(false);
        }
        if inside_port == 6 && !self.host_terminated && (self.lan_mask != 1 << 5 || self.tags != [0; 6]) {
            return Ok(false);
        }
        let pri = self.station(inside, inside_port)?;
        let public = self.station(remote, 4)?;
        if !authorize() {
            return Ok(false);
        }
        if self.session.is_none()
            && self.lan_mask.count_ones() > 1
            && !self
                .station_rules
                .contains(&Some((inside, inside_port, flow.inside)))
        {
            let Some(i) = self.free_rule_pair()? else {
                return Ok(false);
            };
            if self.tags.iter().any(|&v| v != 0) {
                Self::tag_station(
                    1 + 2 * i,
                    inside_port,
                    self.tags,
                    self.lan_mask,
                    Some((inside, flow.inside)),
                    self.router_macs[0],
                    self.prefix,
                    self.mtu,
                )?;
            } else {
                crate::acl::ipv4_pair(
                    1 + 2 * i,
                    inside_port,
                    self.prefix,
                    Some((Some((inside, flow.inside as u8)), self.router_macs[0])),
                    self.mtu,
                )?;
            }
            self.station_rules[i] = Some((inside, inside_port, flow.inside));
        }
        #[cfg(feature = "local-offload")]
        if inside_port == 6 && !self.host_terminated && !self.local_isolated {
            crate::acl::Guard::isolate_local_sockets(true)?;
            self.local_isolated = true;
        }
        let mut data = flow.entry(inside_port);
        let lan_intf = u32::from(
            self.lan_intfs
                .get(usize::from(inside_port))
                .copied()
                .unwrap_or(0),
        );
        data[3] |= lan_intf << 28;
        data[4] |= lan_intf >> 4;
        data[3] |= 1 << 22; // source router interface index on SNAT, LAN index 0 on DNAT
        data[4] |= (u32::from(pri) << 2) | (u32::from(public) << 13);
        let metered = slot < METER_COUNT
            && self
                .v6_pair
                .iter()
                .enumerate()
                .all(|(i, v)| v.is_none() || slot != METER_COUNT - 1 - i);
        if metered {
            // Nine-bit MIB identity spans the NAPT row's word 4/5 boundary.
            data[4] |= 1 << 28 | ((slot as u32 & 7) << 29);
            data[5] |= slot as u32 >> 3;
            Meter::default().collect(slot);
        }
        table(bank, index, &data)?;
        snat.set(index)?;
        dnat.set(index)?;
        if flow.lookup(false)? != Some(identity as u32)
            || flow.lookup(true)? != Some(identity as u32)
        {
            return Err("live flow lookup");
        }
        if slot == self.entries.len() {
            self.entries.push(None);
        }
        self.entries[slot] = Some(Binding {
            inside_mac: inside,
            metered,
            meter: Meter::default(),
            hashes: [snat, dnat],
            flow,
            expires: until,
            inside_port,
        });
        self.next_binding_expiry = self.next_binding_expiry.min(until);
        self.installed += 1;
        if !self.host_terminated { Self::ports(self.lan_mask, true)?; }
        Ok(true)
    }
    #[cfg(feature = "local-offload")]
    fn restore_native_lan(&mut self) -> Result<(), &'static str> {
        if self.local_isolated && self.entries.iter().flatten().all(|b| b.inside_port != 6) {
            crate::acl::Guard::isolate_local_sockets(false)?;
            self.local_isolated = false;
        }
        Ok(())
    }
    #[cfg(feature = "local-offload")]
    pub fn local_binding(&self, private_port: u16, peer_port: u16, now: u64) -> bool {
        self.entries.iter().flatten().any(|b| {
            b.inside_port == 6
                && b.expires > now
                && b.flow.sport == private_port
                && b.flow.dport == peer_port
        })
    }
    #[cfg(feature = "local-offload")]
    pub fn retire_local(&mut self) -> Result<(), &'static str> {
        for i in 0..self.entries.len() {
            if let Some(b) = self.entries[i].as_ref().filter(|b| b.inside_port == 6) {
                let f = b.flow;
                self.retire_tcp(false, f.inside, f.sport, f.remote, f.dport)?;
            }
        }
        Ok(())
    }
    #[cfg(feature = "local-offload")]
    pub fn local_ingress(&mut self, sid: u16, peer: [u8; 6], mtu: u16) -> Result<(), &'static str> {
        crate::acl::Guard::drop_wan_ipv4(0)?;
        // The DMA descriptor supplies a logical ingress port for pipeline lookup.
        se_table(1, 6, &[(1 << 19) | (2 << 17) | (1 << 15) | (6 << 10)])?;
        for length in [mtu, mtu - 20, 40] {
            self.ppp_guard(length, sid, peer, false)?;
        }
        Ok(())
    }
    fn station(&mut self, mac: [u8; 6], port: u8) -> Result<u16, &'static str> {
        if let Some(i) = self.stations.iter().position(|s| *s == Some((mac, port))) {
            return Ok(i as u16 + 4);
        }
        let i = self
            .stations
            .iter()
            .position(Option::is_none)
            .ok_or("MAC table full")?;
        let index = i as u16 + 4;
        mac_entry(
            index,
            mac,
            port,
            false,
            self.tags.get(usize::from(port)).copied().unwrap_or(0),
        )?;
        self.stations[i] = Some((mac, port));
        Ok(index)
    }
    pub fn route(
        &mut self,
        ip: u32,
        mac: [u8; 6],
        out: usize,
        until: u64,
    ) -> Result<(), &'static str> {
        if self.host_terminated { return Err("host PPP only"); }
        if self.routes.iter().flatten().any(|&(addr, _)| addr == ip) {
            return Ok(());
        }
        let Some(slot) = self.routes.iter().position(Option::is_none) else {
            return Ok(());
        };
        let port = [self.lan_port, 4][out];
        let index = self.station(mac, port)?;
        let key = u128::from(index)
            | (u128::from(port) << 11)
            | ((out as u128) << 16)
            | (u128::from(ip) << 28);
        route_write(
            slot,
            key,
            ((1u128 << 72) - 1) ^ (u128::from(u32::MAX) << 28),
        )?;
        self.routes[slot] = Some((ip, until));
        update(0, 0, 1 << 24);
        update(0x20000, (1 << 19) | (1 << 16), 0);
        Self::ports(self.lan_mask, true)
    }
    pub fn ppp_guard(
        &mut self,
        length: u16,
        id: u16,
        peer: [u8; 6],
        udp: bool,
    ) -> Result<(), &'static str> {
        if self.host_terminated { return Err("host PPP only"); }
        if self.lengths.contains(&Some((length, udp))) {
            return Ok(());
        }
        let Some(i) = self.lengths.iter().position(Option::is_none) else {
            return Ok(());
        };
        let mut lan = crate::acl::Guard::new(self.lan_port);
        lan.bytes(0, &[8, 0, 0x45]);
        lan.bytes(4, &length.to_be_bytes());
        lan.transport(udp);
        lan.bytes(11, &[if udp { 17 } else { 6 }]);
        if !udp {
            lan.bytes(12, &[0x50, 0x10]);
            lan.ignore_psh(12);
        }
        lan.install(2 * i + 2)?;
        let mut wan = crate::acl::Guard::new(4);
        wan.source(peer);
        wan.bytes(0, &[0x88, 0x64, 0x11, 0]);
        wan.bytes(4, &id.to_be_bytes());
        wan.bytes(6, &(length + 2).to_be_bytes());
        wan.bytes(8, &[0, 0x21, 0x45]);
        wan.transport(udp);
        if !udp {
            wan.bytes(14, &[0x50, 0x10]);
            wan.ignore_psh(14);
        }
        wan.install(2 * i + 3)?;
        self.lengths[i] = Some((length, udp));
        Ok(())
    }
    pub fn ethernet_guards(tcp_controls: bool, prefixes: [[u8; 3]; 2]) -> Result<(), &'static str> {
        Self::guard_pair(tcp_controls, prefixes, 5, 1500)
    }
    fn guard_pair(
        tcp_controls: bool,
        prefixes: [[u8; 3]; 2],
        lan_port: u8,
        mtu: u16,
    ) -> Result<(), &'static str> {
        crate::acl::start(false)?;
        write(0x2c004, (1 << 4) | (1 << lan_port));
        for (i, p) in [lan_port, 4].into_iter().enumerate() {
            crate::acl::Guard::trap_ttl(p, i, 10)?;
        }
        for (side, port) in [lan_port, 4].into_iter().enumerate() {
            for (n, proto) in [17, 6].into_iter().enumerate() {
                let mut rule = crate::acl::Guard::new(port);
                rule.bytes(0, &[8, 0, 0x45]);
                rule.bytes(11, &[proto]);
                if mtu < 1500 {
                    rule.max_ipv4_length(mtu);
                }
                rule.bytes(14, &prefixes[side][..2]);
                rule.bytes(6, &prefixes[side][2..]);
                if tcp_controls && proto == 6 {
                    // Permit only a 20-byte TCP header carrying ACK or PSH+ACK.
                    // The software owner receives SYN, FIN, RST and all TCP options.
                    rule.bytes(12, &[0x50, 0x10]);
                    rule.ignore_psh(12);
                }
                rule.install(2 + side * 4 + n)?;
            }
        }
        Ok(())
    }
    pub fn trace_control(&mut self, flow: Flow, flags:u8, now:u64) {
        if !self.trace_retire || !self.host_live(flow, now) { return; }
        let reason = if flags & 4 != 0 {1} else if flags & 2 != 0 {2} else {0};
        self.retired[self.retire_cursor] = Some((flow, now, crate::ethernet::completed_rx_frontier(), reason));
        self.retire_cursor = (self.retire_cursor + 1) % 64;
    }
    pub fn trace_miss(&mut self, flow: Flow, now:u64) {
        if !self.trace_retire { return; }
        for i in 1..=64 {
            if let Some((f,t,frontier,reason)) = self.retired[(self.retire_cursor+64-i)%64] {
                if f == flow && now.saturating_sub(t) < 5000 {
                    self.rejected_v4[reason] += 1;
                    self.rejected_v4[5] += u64::from(crate::ethernet::rx_ordinal() <= frontier);
                    self.rejected_v4[6] = self.rejected_v4[6].max(now.saturating_sub(t));
                    return;
                }
            }
        }
        self.rejected_v4[4] += 1;
    }
    pub fn retire_tcp(
        &mut self,
        reverse: bool,
        src: u32,
        sport: u16,
        dst: u32,
        dport: u16,
    ) -> Result<(), &'static str> {
        for (slot, binding) in self.entries.iter_mut().enumerate() {
            if binding
                .as_ref()
                .is_some_and(|b| !b.flow.udp && b.flow.key(reverse) == (src, sport, dst, dport))
            {
                let hashes = binding.as_ref().unwrap().hashes;
                let (bank, row, _) = ipv4_location(slot);
                table(bank, row, &[0; 6])?;
                for hash in hashes {
                    hash.set(0)?;
                }
                *binding = None;
            }
        }
        #[cfg(feature = "local-offload")]
        self.restore_native_lan()?;
        Ok(())
    }
    pub fn collect_meters(&mut self, now: u64) {
        if now < self.next_sample {
            return;
        }
        self.next_sample = now.saturating_add(100);
        for (index, pair) in self.v6_pair.iter().enumerate() {
            if pair.is_some() {
                let before = self.v6_meter[index].packets;
                self.v6_meter[index].collect(METER_COUNT - 1 - index);
                if self.v6_lan[index].is_some() {
                    for j in 0..2 {self.direct_packets[1][j]+=self.v6_meter[index].packets[j]-before[j];}
                }
                for (a,b) in self.v6_meter[index].packets.iter().zip(before) { self.v6_hits += a-b; }
            }
        }
        for (slot, binding) in self.entries.iter_mut().take(METER_COUNT).enumerate() {
            if let Some(binding) = binding.as_mut().filter(|b| b.metered) {
                let before = binding.meter.packets;
                binding.meter.collect(slot);
                if self.host_terminated && binding.inside_port!=6 {
                    for j in 0..2 {self.direct_packets[0][j]+=binding.meter.packets[j]-before[j];}
                }
                for (a,b) in binding.meter.packets.iter().zip(before) { self.v4_hits += a-b; }
            }
        }
    }
    /// A port hint is never a permit. Compare both endpoints, host port and
    /// deadline against the current row, including after slot reuse.
    pub fn host_live(&mut self, flow:Flow, now:u64)->bool {
        let hint=&mut self.host_hint[usize::from(flow.sport)%512];
        let live=|entry:&Option<Binding>| entry.as_ref().is_some_and(|b|
            b.inside_port==6 && b.flow==flow && now<b.expires);
        if self.entries.get(usize::from(*hint)).is_some_and(live) {return true;}
        if let Some(slot)=self.entries.iter().position(live) {
            *hint=slot as u16;
            return true;
        }
        false
    }
    pub fn binding(&self, flow: Flow, now: u64) -> Option<(usize, Option<Meter>)> {
        self.entries.iter().enumerate().find_map(|(slot, binding)| {
            let binding = binding.as_ref()?;
            (binding.flow == flow && now < binding.expires).then_some((
                ipv4_location(slot).2,
                binding.metered.then_some(binding.meter),
            ))
        })
    }
    pub fn sample(&mut self) {
        for n in 0..(2 * (self.entries.len() + 1)).div_ceil(32) {
            self.visits += u64::from(read(0x189000 + 4 * n).count_ones());
        }
    }
}

fn route_write(slot: usize, key: u128, mask: u128) -> Result<(), &'static str> {
    let slice = 16 - slot % 8;
    let row = 3 - slot / 8;
    for (bank, address, data) in [
        (slice, row * 2, key),
        (slice, row * 2 + 1, mask),
        (17, row, 0),
    ] {
        write(0x190040, data as u32);
        write(0x190044, (data >> 32) as u32);
        write(0x190048, (data >> 64) as u32);
        write(0x19003c, (1 << 24) | ((bank as u32) << 16) | address as u32);
        wait(0x19003c, 1 << 31)?;
    }
    Ok(())
}
#[cfg(any(feature="local-offload",feature="host-tx"))]
pub fn translated_return(meta: [u32; 3]) -> bool {
    // Original ingress MAC4, destination host port 6, tunnel present and
    // normal delivery (up_reason zero). TNP does not attest to an L4 checksum.
    meta[0] & 0xfff == (6 << 6 | 4) && meta[2] & (1 << 6) != 0 && meta[2] >> 24 == 0
}

pub fn mib(index: u16) -> u32 {
    let delta = read(0x380000 + 4 * usize::from(index));
    if index == 362 {
        use core::sync::atomic::{AtomicU32,Ordering};
        static PPP: AtomicU32 = AtomicU32::new(0);
        return PPP.fetch_add(delta,Ordering::Relaxed).wrapping_add(delta);
    }
    delta
}

pub fn counters() {
    use core::fmt::Write;
    for (k, idx) in [
        ("ivlan-drop", 144),
        ("ivlkp-drop", 152),
        ("l2-hit", 163),
        ("l2-sa", 164),
        ("l2-drop", 166),
        ("nat-hit", 174),
        ("nat-dnat", 179),
        ("nat-drop", 259),
        ("nat-up", 260),
        ("nat-fwd", 261),
        ("l3-drop", 266),
        ("evlan-drop", 312),
        ("modify-drop", 355),
        ("tmu-drop", 258),
        ("ppp-add", 362),
        ("ppp-del", 363),
    ] {
        let _ = write!(crate::Console, " {k}={}", read(0x380000 + 4 * idx));
    }
    let _ = crate::Console.write_str("\r\n");
    for i in 0..374 {
        let v = read(0x380000 + 4 * i);
        if v != 0 {
            let _ = write!(crate::Console, " {i}:{v}");
        }
    }
    let _ = crate::Console.write_str("\r\n");
}
